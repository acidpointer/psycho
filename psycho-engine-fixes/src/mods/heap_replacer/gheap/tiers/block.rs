//! Reclaimable extent allocator for medium game-heap allocations.
//!
//! Requests from 3,585 bytes through 1 MiB share independently reserved 1 MiB
//! variable extents. An exhausted pool class grows into its own fixed-size
//! spill extent instead of mixing small lifetimes into that variable tier.
//! Spill growth tries 1 MiB extents first and then one 64 KiB commit unit.
//! Below the pool overflow headroom, new OS-backed spills use only the
//! smaller extent. All extents still share the existing fixed shard slots.
//! Larger requests use 64 KiB-rounded, request-sized extents. Keeping
//! these bands separate prevents a long-lived small object from pinning a
//! transition buffer or unrelated small-class overflow.
//!
//! Four shards mix thread and request bits for the first probe. An advisory
//! mask per spill class steers requests toward existing exact capacity. A
//! stale mask can only change search order. All shards remain eligible.
//! Concurrent misses recheck variable capacity under a growth-only lock.
//! Each shard has a segregated-fit extent index. Inside a variable extent, two-level
//! segregated bitmaps select one fitting cell in constant bounded work; all
//! cell and start metadata is allocated once when the extent is created.
//! Exact spill reserves its out-of-band FIFO once and initializes one link
//! per issued cell. Large extents use one live record. Large requests prefer a matching
//! 64 KiB size bin across shards before occupying a larger extent.
//! A 64 KiB page table encodes shard and extent ownership for constant-time
//! free and size dispatch.
//!
//! Cell metadata and free indexes remain out of band. Normal free never writes
//! user bytes and never releases an extent, preserving zombie readability.
//! Fully empty VirtualAlloc extents are returned only while the coordinated
//! engine-memory lifecycle holds its destruction barriers. Default-heap tail
//! extents cannot be released independently and remain mapped.
//!
//! A new VirtualAlloc extent is reserved and committed by one Win32 call, with
//! the previous reserve-then-lazy-commit sequence as its failure fallback.
//! Filling a 1 MiB extent therefore makes one mapping call instead of up to
//! sixteen 64 KiB commits.
//!
//! Frequent 1 MiB extents use normal OS placement, which clusters them without
//! an address-map walk. The much rarer large extents use the OS top-down
//! primitive so transition buffers preserve low/mid contiguous VAS through one
//! atomic cold-path reservation rather than racing the pool tier for a hint.

use super::address_index::{
    MAX_EXTENTS, MAX_EXTENTS_PER_SHARD, NO_EXTENT, SHARD_COUNT, map_extent_address,
    owner_for_address, unmap_extent_address,
};
use super::geometry::{NUM_POOL_CLASSES, POOL_MAX_SIZE};

use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

use libc::c_void;
use libpsycho::os::windows::winapi::virtual_release;
#[cfg(test)]
use libpsycho::os::windows::winapi::{MemoryState, virtual_commit, virtual_query, virtual_reserve};

use super::mapping;
use parking_lot::Mutex;

/// Largest request handled by the medium tier.
pub const BLOCK_SIZE: usize = 16 * 1024 * 1024;
const SMALL_EXTENT_SIZE: usize = 1024 * 1024;
const EXTENT_GRANULARITY: usize = 64 * 1024;
const COMMIT_CHUNK: usize = EXTENT_GRANULARITY;
const SMALL_EXTENT_MAX_ALLOC: usize = SMALL_EXTENT_SIZE;
pub const MIN_CELL: u32 = 4 * 1024;
pub const CELL_ALIGN: u32 = 16;
pub const BLOCK_MAX_ALLOC: usize = BLOCK_SIZE;

static INIT_LOGGED: AtomicBool = AtomicBool::new(false);
const NO_CELL: u32 = u32::MAX;
const VARIABLE_FIRST_LOG2: usize = 11;
const VARIABLE_LAST_LOG2: usize = 20;
const VARIABLE_FIRST_LEVELS: usize = VARIABLE_LAST_LOG2 - VARIABLE_FIRST_LOG2 + 1;
const VARIABLE_SECOND_LEVELS: usize = 32;
const VARIABLE_BIN_COUNT: usize = VARIABLE_FIRST_LEVELS * VARIABLE_SECOND_LEVELS;
const VARIABLE_START_SHIFT: usize = 11;
const VARIABLE_START_SLOTS: usize = SMALL_EXTENT_SIZE >> VARIABLE_START_SHIFT;
const MIN_VARIABLE_REQUEST: u32 = POOL_MAX_SIZE as u32 + 1;
const MAX_VARIABLE_CELLS: usize = SMALL_EXTENT_SIZE / POOL_MAX_SIZE;
const NO_USED_CELL: u16 = u16::MAX;
const SMALL_AVAILABLE_BINS: usize = VARIABLE_BIN_COUNT;
const LARGE_FIRST_UNIT: usize = SMALL_EXTENT_SIZE / EXTENT_GRANULARITY + 1;
const LARGE_AVAILABLE_BINS: usize = BLOCK_SIZE / EXTENT_GRANULARITY - LARGE_FIRST_UNIT + 1;
const LARGE_AVAILABLE_WORDS: usize = LARGE_AVAILABLE_BINS.div_ceil(u32::BITS as usize);
const AVAILABLE_BIN_COUNT: usize = SMALL_AVAILABLE_BINS + LARGE_AVAILABLE_BINS;
const NO_AVAILABLE_BIN: u16 = u16::MAX;

#[derive(Clone, Copy)]
struct Cell {
    offset: u32,
    size: u32,
    free: bool,
    addr_prev: u32,
    addr_next: u32,
    free_prev: u32,
    free_next: u32,
}

struct Block {
    base: *mut u8,
    size: u32,
    backing: BlockBacking,
    kind: ExtentKind,
    committed: usize,
    cells: Vec<Cell>,
    free_slots: Vec<u32>,
    free_heads: Vec<u32>,
    free_first_bitmap: u16,
    free_second_bitmap: Vec<u32>,
    used_by_start: Vec<u16>,
    live_allocations: u32,
    live_bytes: usize,
    mode: BlockMode,
}

/// Allocation policy inside an extent.
///
/// Variable extents retain the coalescing allocator used for ordinary medium
/// requests. Exact spill extents are created only for an exhausted pool class
/// and use bounded, out-of-band FIFO metadata. Large extents are request-sized
/// and therefore need only one live bit rather than variable-cell indexes.
enum BlockMode {
    Variable,
    Exact(ExactState),
    Large(LargeState),
}

struct ExactState {
    item_size: u32,
    class_index: u8,
    // Physical cell limit. The vector's length counts issued cells and its
    // reserved capacity may exceed the number of cells that fit the extent.
    cell_limit: usize,
    free_head: u32,
    free_tail: u32,
    links: Vec<u32>,
    live_cells: u32,
}

#[derive(Clone, Copy)]
struct ExactSpillGrowth {
    size: usize,
    reserve_vas: bool,
}

struct LargeState {
    live: bool,
    usable_size: u32,
}

const EXACT_NONE: u32 = u32::MAX;
const EXACT_ALLOCATED: u32 = u32::MAX - 1;

impl ExactState {
    fn try_new(extent_size: u32, class_index: u8, item_size: u32) -> Option<Self> {
        if item_size == 0 {
            return None;
        }
        let cell_limit = (extent_size / item_size) as usize;
        let mut links = Vec::new();
        links.try_reserve_exact(cell_limit).ok()?;
        Some(Self {
            item_size,
            class_index,
            cell_limit,
            free_head: EXACT_NONE,
            free_tail: EXACT_NONE,
            links,
            live_cells: 0,
        })
    }

    #[inline]
    fn has_capacity(&self) -> bool {
        self.free_head != EXACT_NONE || self.links.len() < self.cell_limit
    }

    fn alloc(&mut self) -> Option<u32> {
        let index = if self.free_head != EXACT_NONE {
            let index = self.free_head;
            self.free_head = self.links[index as usize];
            if self.free_head == EXACT_NONE {
                self.free_tail = EXACT_NONE;
            }
            self.links[index as usize] = EXACT_ALLOCATED;
            index
        } else {
            let index = self.links.len();
            if index >= self.cell_limit {
                return None;
            }
            // The full cell limit was reserved before publication. This
            // push cannot grow the allocation or touch unissued links.
            self.links.push(EXACT_ALLOCATED);
            index as u32
        };
        self.live_cells += 1;
        Some(index * self.item_size)
    }

    fn free(&mut self, offset: u32) -> bool {
        if !offset.is_multiple_of(self.item_size) {
            return false;
        }
        let index = offset / self.item_size;
        if self.links.get(index as usize) != Some(&EXACT_ALLOCATED) {
            return false;
        }
        self.links[index as usize] = EXACT_NONE;
        if self.free_head == EXACT_NONE {
            self.free_head = index;
            self.free_tail = index;
        } else {
            debug_assert_ne!(self.free_tail, EXACT_NONE);
            self.links[self.free_tail as usize] = index;
            self.free_tail = index;
        }
        self.live_cells -= 1;
        true
    }

    fn usable_size(&self, offset: u32) -> Option<u32> {
        if !offset.is_multiple_of(self.item_size) {
            return None;
        }
        let index = (offset / self.item_size) as usize;
        (self.links.get(index) == Some(&EXACT_ALLOCATED)).then_some(self.item_size)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BlockBacking {
    VirtualAlloc,
    DefaultHeapTail,
}

impl BlockBacking {
    const fn label(self) -> &'static str {
        match self {
            Self::VirtualAlloc => "virtualalloc",
            Self::DefaultHeapTail => "default-tail",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExtentKind {
    Small,
    Large,
}

impl ExtentKind {
    const fn for_request(size: usize) -> Self {
        if size <= SMALL_EXTENT_MAX_ALLOC {
            Self::Small
        } else {
            Self::Large
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Small => "small",
            Self::Large => "large",
        }
    }
}

unsafe impl Send for Block {}
unsafe impl Sync for Block {}

/// Round a variable-tier request to a two-level segregated class.
///
/// Thirty-two subdivisions per power-of-two range cap internal rounding below
/// 3.125%. In return, every free cell in the selected class is guaranteed to
/// satisfy the request, so allocation never scans cells or grows metadata.
fn round_variable_request(size: u32) -> u32 {
    let size = size.max(MIN_VARIABLE_REQUEST);
    let first = (u32::BITS - 1 - size.leading_zeros()) as usize;
    let base = 1u32 << first;
    let step = base / VARIABLE_SECOND_LEVELS as u32;
    round_up(size, step.max(CELL_ALIGN))
}

fn variable_bin(size: u32) -> (usize, usize) {
    debug_assert!(((1u32 << VARIABLE_FIRST_LOG2)..=SMALL_EXTENT_SIZE as u32).contains(&size));
    let first_log2 = (u32::BITS - 1 - size.leading_zeros()) as usize;
    let first = first_log2.saturating_sub(VARIABLE_FIRST_LOG2);
    let base = 1u32 << first_log2;
    let step = base / VARIABLE_SECOND_LEVELS as u32;
    let second = ((size - base) / step) as usize;
    (
        first.min(VARIABLE_FIRST_LEVELS - 1),
        second.min(VARIABLE_SECOND_LEVELS - 1),
    )
}

fn variable_bin_lower(first: usize, second: usize) -> u32 {
    let base = 1u32 << (first + VARIABLE_FIRST_LOG2);
    base + second as u32 * (base / VARIABLE_SECOND_LEVELS as u32)
}

fn variable_bin_index(first: usize, second: usize) -> usize {
    first * VARIABLE_SECOND_LEVELS + second
}

impl Block {
    fn try_new(
        base: *mut u8,
        size: u32,
        backing: BlockBacking,
        kind: ExtentKind,
        committed: usize,
    ) -> Option<Self> {
        let mut cells = Vec::new();
        cells.try_reserve_exact(MAX_VARIABLE_CELLS).ok()?;
        cells.push(Cell {
            offset: 0,
            size,
            free: true,
            addr_prev: NO_CELL,
            addr_next: NO_CELL,
            free_prev: NO_CELL,
            free_next: NO_CELL,
        });
        let mut free_slots = Vec::new();
        free_slots.try_reserve_exact(MAX_VARIABLE_CELLS).ok()?;
        let mut used_by_start = Vec::new();
        used_by_start.try_reserve_exact(VARIABLE_START_SLOTS).ok()?;
        used_by_start.resize(VARIABLE_START_SLOTS, NO_USED_CELL);
        let mut free_heads = Vec::new();
        free_heads.try_reserve_exact(VARIABLE_BIN_COUNT).ok()?;
        free_heads.resize(VARIABLE_BIN_COUNT, NO_CELL);
        let mut free_second_bitmap = Vec::new();
        free_second_bitmap
            .try_reserve_exact(VARIABLE_FIRST_LEVELS)
            .ok()?;
        free_second_bitmap.resize(VARIABLE_FIRST_LEVELS, 0);
        let mut block = Self {
            base,
            size,
            backing,
            kind,
            committed,
            cells,
            free_slots,
            free_heads,
            free_first_bitmap: 0,
            free_second_bitmap,
            used_by_start,
            live_allocations: 0,
            live_bytes: 0,
            mode: BlockMode::Variable,
        };
        block.add_free(0);
        Some(block)
    }

    fn new_large(base: *mut u8, size: u32, backing: BlockBacking, committed: usize) -> Self {
        Self::new_without_variable_cells(
            base,
            size,
            backing,
            ExtentKind::Large,
            committed,
            BlockMode::Large(LargeState {
                live: false,
                usable_size: 0,
            }),
        )
    }

    fn new_without_variable_cells(
        base: *mut u8,
        size: u32,
        backing: BlockBacking,
        kind: ExtentKind,
        committed: usize,
        mode: BlockMode,
    ) -> Self {
        Self {
            base,
            size,
            backing,
            kind,
            committed,
            cells: Vec::new(),
            free_slots: Vec::new(),
            free_heads: Vec::new(),
            free_first_bitmap: 0,
            free_second_bitmap: Vec::new(),
            used_by_start: Vec::new(),
            live_allocations: 0,
            live_bytes: 0,
            mode,
        }
    }

    fn convert_empty_to_exact(&mut self, state: ExactState) -> bool {
        if !matches!(self.mode, BlockMode::Variable) || self.live_allocations != 0 {
            return false;
        }
        self.cells = Vec::new();
        self.free_slots = Vec::new();
        self.free_heads = Vec::new();
        self.free_first_bitmap = 0;
        self.free_second_bitmap = Vec::new();
        self.used_by_start = Vec::new();
        self.live_allocations = 0;
        self.live_bytes = 0;
        self.mode = BlockMode::Exact(state);
        true
    }

    #[inline]
    fn contains(&self, ptr: *const c_void) -> bool {
        let address = ptr as usize;
        let base = self.base as usize;
        address >= base && address < base + self.size as usize
    }

    fn largest_free(&self) -> Option<u32> {
        match &self.mode {
            BlockMode::Variable => {
                if self.free_first_bitmap == 0 {
                    return None;
                }
                let first =
                    u16::BITS as usize - 1 - self.free_first_bitmap.leading_zeros() as usize;
                let second_bits = self.free_second_bitmap[first];
                debug_assert_ne!(second_bits, 0);
                let second = u32::BITS as usize - 1 - second_bits.leading_zeros() as usize;
                Some(variable_bin_lower(first, second))
            }
            // Exact extents are intentionally absent from the variable-size
            // availability index and are reached by their pool class only.
            BlockMode::Exact(_) => None,
            BlockMode::Large(state) => (!state.live).then_some(self.size),
        }
    }

    fn is_empty(&self) -> bool {
        match &self.mode {
            BlockMode::Variable => self.live_allocations == 0,
            BlockMode::Exact(state) => state.live_cells == 0,
            BlockMode::Large(state) => !state.live,
        }
    }

    fn live_allocations(&self) -> usize {
        match &self.mode {
            BlockMode::Variable => self.live_allocations as usize,
            BlockMode::Exact(state) => state.live_cells as usize,
            BlockMode::Large(state) => usize::from(state.live),
        }
    }

    fn live_bytes(&self) -> usize {
        match &self.mode {
            BlockMode::Variable => self.live_bytes,
            BlockMode::Exact(state) => state.live_cells as usize * state.item_size as usize,
            BlockMode::Large(state) => {
                if state.live {
                    state.usable_size as usize
                } else {
                    0
                }
            }
        }
    }

    fn exact_class(&self) -> Option<u8> {
        match &self.mode {
            BlockMode::Exact(state) => Some(state.class_index),
            _ => None,
        }
    }

    fn add_free(&mut self, index: u32) {
        let size = self.cells[index as usize].size;
        let (first, second) = variable_bin(size);
        let bin = variable_bin_index(first, second);
        let head = self.free_heads[bin];
        self.cells[index as usize].free_prev = NO_CELL;
        self.cells[index as usize].free_next = head;
        if head != NO_CELL {
            self.cells[head as usize].free_prev = index;
        }
        self.free_heads[bin] = index;
        self.free_second_bitmap[first] |= 1u32 << second;
        self.free_first_bitmap |= 1u16 << first;
    }

    fn remove_free(&mut self, index: u32) {
        let size = self.cells[index as usize].size;
        let (first, second) = variable_bin(size);
        let bin = variable_bin_index(first, second);
        let previous = self.cells[index as usize].free_prev;
        let next = self.cells[index as usize].free_next;
        if previous == NO_CELL {
            debug_assert_eq!(self.free_heads[bin], index);
            self.free_heads[bin] = next;
        } else {
            self.cells[previous as usize].free_next = next;
        }
        if next != NO_CELL {
            self.cells[next as usize].free_prev = previous;
        }
        self.cells[index as usize].free_prev = NO_CELL;
        self.cells[index as usize].free_next = NO_CELL;
        if self.free_heads[bin] == NO_CELL {
            self.free_second_bitmap[first] &= !(1u32 << second);
            if self.free_second_bitmap[first] == 0 {
                self.free_first_bitmap &= !(1u16 << first);
            }
        }
    }

    fn take_slot(&mut self, cell: Cell) -> Option<u32> {
        if let Some(index) = self.free_slots.pop() {
            self.cells[index as usize] = cell;
            Some(index)
        } else {
            if self.cells.len() >= MAX_VARIABLE_CELLS {
                return None;
            }
            let index = self.cells.len() as u32;
            self.cells.push(cell);
            Some(index)
        }
    }

    fn retire_slot(&mut self, index: u32) {
        debug_assert!(self.free_slots.len() < self.free_slots.capacity());
        self.free_slots.push(index);
    }

    fn take_suitable_free(&mut self, requested: u32) -> Option<u32> {
        let (requested_first, requested_second) = variable_bin(requested);
        let same_first = self.free_second_bitmap[requested_first] & (u32::MAX << requested_second);
        let (first, second) = if same_first != 0 {
            (requested_first, same_first.trailing_zeros() as usize)
        } else {
            let lower_mask = (1u16 << (requested_first + 1)) - 1;
            let higher_first = self.free_first_bitmap & !lower_mask;
            if higher_first == 0 {
                return None;
            }
            let first = higher_first.trailing_zeros() as usize;
            let second = self.free_second_bitmap[first].trailing_zeros() as usize;
            (first, second)
        };
        let index = self.free_heads[variable_bin_index(first, second)];
        if index == NO_CELL {
            return None;
        }
        debug_assert!(self.cells[index as usize].size >= requested);
        self.remove_free(index);
        Some(index)
    }

    fn alloc(&mut self, requested: u32) -> Option<u32> {
        debug_assert!(matches!(self.mode, BlockMode::Variable));
        let requested = round_variable_request(requested);
        let picked_index = self.take_suitable_free(requested)?;
        let picked = self.cells[picked_index as usize];
        let start_slot = picked.offset as usize >> VARIABLE_START_SHIFT;
        if start_slot >= self.used_by_start.len() || self.used_by_start[start_slot] != NO_USED_CELL
        {
            self.add_free(picked_index);
            return None;
        }

        let remainder = picked.size - requested;
        if remainder >= MIN_CELL {
            let Some(new_index) = self.take_slot(Cell {
                offset: picked.offset + requested,
                size: remainder,
                free: true,
                addr_prev: picked_index,
                addr_next: picked.addr_next,
                free_prev: NO_CELL,
                free_next: NO_CELL,
            }) else {
                self.add_free(picked_index);
                return None;
            };
            self.cells[picked_index as usize].size = requested;
            self.cells[picked_index as usize].addr_next = new_index;
            if picked.addr_next != NO_CELL {
                self.cells[picked.addr_next as usize].addr_prev = new_index;
            }
            self.add_free(new_index);
        }

        self.cells[picked_index as usize].free = false;
        self.used_by_start[start_slot] = picked_index as u16;
        self.live_allocations += 1;
        self.live_bytes = self
            .live_bytes
            .saturating_add(self.cells[picked_index as usize].size as usize);
        Some(picked_index)
    }

    fn alloc_offset(&mut self, requested: u32) -> Option<(u32, u32)> {
        match &mut self.mode {
            // Exact extents can only be issued through their class FIFO.
            BlockMode::Exact(_) => None,
            BlockMode::Large(state) => {
                if state.live || requested > self.size {
                    return None;
                }
                state.live = true;
                state.usable_size = requested;
                Some((0, requested))
            }
            BlockMode::Variable => {
                let cell_index = self.alloc(requested)?;
                let cell = self.cells[cell_index as usize];
                Some((cell.offset, cell.size))
            }
        }
    }

    fn free(&mut self, offset: u32) -> bool {
        match &mut self.mode {
            BlockMode::Exact(state) => return state.free(offset),
            BlockMode::Large(state) => {
                if offset != 0 || !state.live {
                    return false;
                }
                state.live = false;
                state.usable_size = 0;
                return true;
            }
            BlockMode::Variable => {}
        }
        let start_slot = offset as usize >> VARIABLE_START_SHIFT;
        let Some(&encoded) = self.used_by_start.get(start_slot) else {
            return false;
        };
        if encoded == NO_USED_CELL {
            return false;
        }
        let index = encoded as u32;
        if self.cells[index as usize].offset != offset || self.cells[index as usize].free {
            return false;
        }
        self.used_by_start[start_slot] = NO_USED_CELL;
        self.live_allocations -= 1;
        self.live_bytes = self
            .live_bytes
            .saturating_sub(self.cells[index as usize].size as usize);
        self.cells[index as usize].free = true;

        let previous = self.cells[index as usize].addr_prev;
        if previous != NO_CELL && self.cells[previous as usize].free {
            self.remove_free(previous);
            let previous_cell = self.cells[previous as usize];
            let current_cell = self.cells[index as usize];
            self.cells[previous as usize].size = previous_cell.size + current_cell.size;
            self.cells[previous as usize].addr_next = current_cell.addr_next;
            if current_cell.addr_next != NO_CELL {
                self.cells[current_cell.addr_next as usize].addr_prev = previous;
            }
            self.retire_slot(index);
            return self.coalesce_right_then_index(previous);
        }
        self.coalesce_right_then_index(index)
    }

    fn coalesce_right_then_index(&mut self, index: u32) -> bool {
        let next = self.cells[index as usize].addr_next;
        if next != NO_CELL && self.cells[next as usize].free {
            self.remove_free(next);
            let current = self.cells[index as usize];
            let right = self.cells[next as usize];
            self.cells[index as usize].size = current.size + right.size;
            self.cells[index as usize].addr_next = right.addr_next;
            if right.addr_next != NO_CELL {
                self.cells[right.addr_next as usize].addr_prev = index;
            }
            self.retire_slot(next);
        }
        self.add_free(index);
        true
    }

    fn usable_size(&self, ptr: *const c_void) -> Option<u32> {
        let offset = (ptr as usize).checked_sub(self.base as usize)? as u32;
        match &self.mode {
            BlockMode::Variable => {
                let encoded = *self
                    .used_by_start
                    .get(offset as usize >> VARIABLE_START_SHIFT)?;
                if encoded == NO_USED_CELL {
                    return None;
                }
                let cell = self.cells.get(encoded as usize)?;
                (cell.offset == offset && !cell.free).then_some(cell.size)
            }
            BlockMode::Exact(state) => state.usable_size(offset),
            BlockMode::Large(state) => (offset == 0 && state.live).then_some(state.usable_size),
        }
    }

    fn ensure_committed(&mut self, end: usize) -> bool {
        if end <= self.committed {
            return true;
        }
        let target = round_up_usize(end, COMMIT_CHUNK).min(self.size as usize);
        let length = target - self.committed;
        let base = unsafe { self.base.add(self.committed) };
        let success = unsafe { mapping::commit(base.cast(), length) == base.cast() };
        if success {
            self.committed = target;
        }
        success
    }
}

struct BlockHeap {
    blocks: Vec<Option<Block>>,
    free_slots: Vec<u16>,
    available_head: [u16; AVAILABLE_BIN_COUNT],
    available_next: [u16; MAX_EXTENTS_PER_SHARD],
    available_prev: [u16; MAX_EXTENTS_PER_SHARD],
    available_bin: [u16; MAX_EXTENTS_PER_SHARD],
    small_first_bitmap: u16,
    small_second_bitmap: [u32; VARIABLE_FIRST_LEVELS],
    large_word_bitmap: u8,
    large_bitmap: [u32; LARGE_AVAILABLE_WORDS],
    exact_head: [u16; NUM_POOL_CLASSES],
    exact_next: [u16; MAX_EXTENTS_PER_SHARD],
    exact_linked: [bool; MAX_EXTENTS_PER_SHARD],
    shard_bit: u8,
    allow_default_tail: bool,
}

unsafe impl Send for BlockHeap {}
unsafe impl Sync for BlockHeap {}

impl BlockHeap {
    const fn empty() -> Self {
        Self {
            blocks: Vec::new(),
            free_slots: Vec::new(),
            available_head: [NO_EXTENT; AVAILABLE_BIN_COUNT],
            available_next: [NO_EXTENT; MAX_EXTENTS_PER_SHARD],
            available_prev: [NO_EXTENT; MAX_EXTENTS_PER_SHARD],
            available_bin: [NO_AVAILABLE_BIN; MAX_EXTENTS_PER_SHARD],
            small_first_bitmap: 0,
            small_second_bitmap: [0; VARIABLE_FIRST_LEVELS],
            large_word_bitmap: 0,
            large_bitmap: [0; LARGE_AVAILABLE_WORDS],
            exact_head: [NO_EXTENT; NUM_POOL_CLASSES],
            exact_next: [NO_EXTENT; MAX_EXTENTS_PER_SHARD],
            exact_linked: [false; MAX_EXTENTS_PER_SHARD],
            shard_bit: 0,
            allow_default_tail: true,
        }
    }

    #[cfg(test)]
    fn without_default_tail() -> Self {
        Self {
            allow_default_tail: false,
            ..Self::empty()
        }
    }

    fn prepare_metadata(&mut self) -> bool {
        self.blocks.try_reserve_exact(MAX_EXTENTS_PER_SHARD).is_ok()
            && self
                .free_slots
                .try_reserve_exact(MAX_EXTENTS_PER_SHARD)
                .is_ok()
    }

    fn remove_availability(&mut self, slot: u16) {
        let bin = self.available_bin[slot as usize];
        if bin == NO_AVAILABLE_BIN {
            return;
        }
        let bin = bin as usize;
        let previous = self.available_prev[slot as usize];
        let next = self.available_next[slot as usize];
        if previous == NO_EXTENT {
            debug_assert_eq!(self.available_head[bin], slot);
            self.available_head[bin] = next;
        } else {
            self.available_next[previous as usize] = next;
        }
        if next != NO_EXTENT {
            self.available_prev[next as usize] = previous;
        }
        self.available_prev[slot as usize] = NO_EXTENT;
        self.available_next[slot as usize] = NO_EXTENT;
        self.available_bin[slot as usize] = NO_AVAILABLE_BIN;
        if self.available_head[bin] != NO_EXTENT {
            return;
        }
        if bin < SMALL_AVAILABLE_BINS {
            let first = bin / VARIABLE_SECOND_LEVELS;
            let second = bin % VARIABLE_SECOND_LEVELS;
            self.small_second_bitmap[first] &= !(1u32 << second);
            if self.small_second_bitmap[first] == 0 {
                self.small_first_bitmap &= !(1u16 << first);
            }
        } else {
            let large = bin - SMALL_AVAILABLE_BINS;
            let word = large / u32::BITS as usize;
            let bit = large % u32::BITS as usize;
            self.large_bitmap[word] &= !(1u32 << bit);
            if self.large_bitmap[word] == 0 {
                self.large_word_bitmap &= !(1u8 << word);
            }
        }
    }

    fn add_availability(&mut self, slot: u16) {
        let Some(block) = self.blocks.get(slot as usize).and_then(Option::as_ref) else {
            return;
        };
        let Some(size) = block.largest_free() else {
            return;
        };
        debug_assert_eq!(self.available_bin[slot as usize], NO_AVAILABLE_BIN);
        let bin = match block.kind {
            ExtentKind::Small => {
                let (first, second) = variable_bin(size);
                self.small_second_bitmap[first] |= 1u32 << second;
                self.small_first_bitmap |= 1u16 << first;
                variable_bin_index(first, second)
            }
            ExtentKind::Large => {
                let units = size as usize / EXTENT_GRANULARITY;
                let large = units.saturating_sub(LARGE_FIRST_UNIT);
                debug_assert!(large < LARGE_AVAILABLE_BINS);
                let word = large / u32::BITS as usize;
                let bit = large % u32::BITS as usize;
                self.large_bitmap[word] |= 1u32 << bit;
                self.large_word_bitmap |= 1u8 << word;
                SMALL_AVAILABLE_BINS + large
            }
        };
        let head = self.available_head[bin];
        self.available_prev[slot as usize] = NO_EXTENT;
        self.available_next[slot as usize] = head;
        if head != NO_EXTENT {
            self.available_prev[head as usize] = slot;
        }
        self.available_head[bin] = slot;
        self.available_bin[slot as usize] = bin as u16;
    }

    // The dispatcher can defer an oversized fit while this shard retains
    // ownership of both its availability index and the extent metadata.
    fn large_fit(&self, size: usize) -> Option<(u16, bool)> {
        let capacity = round_up(size as u32, EXTENT_GRANULARITY as u32);
        let slot = self.find_available(ExtentKind::Large, capacity)?;
        let block = self.blocks[slot as usize].as_ref()?;
        Some((slot, block.size > capacity))
    }

    fn find_available(&self, kind: ExtentKind, requested: u32) -> Option<u16> {
        let bin = match kind {
            ExtentKind::Small => {
                let (requested_first, requested_second) = variable_bin(requested);
                let same_first =
                    self.small_second_bitmap[requested_first] & (u32::MAX << requested_second);
                if same_first != 0 {
                    variable_bin_index(requested_first, same_first.trailing_zeros() as usize)
                } else {
                    let lower_mask = (1u16 << (requested_first + 1)) - 1;
                    let higher_first = self.small_first_bitmap & !lower_mask;
                    if higher_first == 0 {
                        return None;
                    }
                    let first = higher_first.trailing_zeros() as usize;
                    variable_bin_index(
                        first,
                        self.small_second_bitmap[first].trailing_zeros() as usize,
                    )
                }
            }
            ExtentKind::Large => {
                let units = requested as usize / EXTENT_GRANULARITY;
                let requested_large = units.saturating_sub(LARGE_FIRST_UNIT);
                if requested_large >= LARGE_AVAILABLE_BINS {
                    return None;
                }
                let requested_word = requested_large / u32::BITS as usize;
                let requested_bit = requested_large % u32::BITS as usize;
                let same_word = self.large_bitmap[requested_word] & (u32::MAX << requested_bit);
                let (word, bit) = if same_word != 0 {
                    (requested_word, same_word.trailing_zeros() as usize)
                } else {
                    let higher_words = if requested_word + 1 >= LARGE_AVAILABLE_WORDS {
                        0
                    } else {
                        let lower_mask = (1u8 << (requested_word + 1)) - 1;
                        self.large_word_bitmap & !lower_mask
                    };
                    if higher_words == 0 {
                        return None;
                    }
                    let word = higher_words.trailing_zeros() as usize;
                    (word, self.large_bitmap[word].trailing_zeros() as usize)
                };
                SMALL_AVAILABLE_BINS + word * u32::BITS as usize + bit
            }
        };
        let slot = self.available_head[bin];
        (slot != NO_EXTENT).then_some(slot)
    }

    fn take_slot(&mut self) -> Option<u16> {
        if let Some(slot) = self.free_slots.pop() {
            self.available_next[slot as usize] = NO_EXTENT;
            self.available_prev[slot as usize] = NO_EXTENT;
            self.available_bin[slot as usize] = NO_AVAILABLE_BIN;
            self.exact_next[slot as usize] = NO_EXTENT;
            self.exact_linked[slot as usize] = false;
            return Some(slot);
        }
        if self.blocks.len() >= MAX_EXTENTS_PER_SHARD {
            return None;
        }
        let slot = self.blocks.len() as u16;
        self.blocks.push(None);
        Some(slot)
    }

    fn register_exact(&mut self, slot: u16, class_index: u8) {
        if self.exact_linked[slot as usize] {
            return;
        }
        let head = &mut self.exact_head[class_index as usize];
        if *head == NO_EXTENT {
            EXACT_AVAILABLE[class_index as usize].fetch_or(self.shard_bit, Ordering::Relaxed);
        }
        self.exact_next[slot as usize] = *head;
        *head = slot;
        self.exact_linked[slot as usize] = true;
    }

    fn unregister_exact(&mut self, slot: u16, class_index: u8) {
        if !self.exact_linked[slot as usize] {
            return;
        }
        let mut current = self.exact_head[class_index as usize];
        let mut previous = NO_EXTENT;
        while current != NO_EXTENT {
            let next = self.exact_next[current as usize];
            if current == slot {
                if previous == NO_EXTENT {
                    self.exact_head[class_index as usize] = next;
                } else {
                    self.exact_next[previous as usize] = next;
                }
                self.exact_next[current as usize] = NO_EXTENT;
                self.exact_linked[current as usize] = false;
                if self.exact_head[class_index as usize] == NO_EXTENT {
                    EXACT_AVAILABLE[class_index as usize]
                        .fetch_and(!self.shard_bit, Ordering::Relaxed);
                }
                return;
            }
            previous = current;
            current = next;
        }
    }

    fn new_block(&mut self, request: usize, shard: usize) -> Option<u16> {
        let kind = ExtentKind::for_request(request);
        let extent_size = match kind {
            ExtentKind::Small => SMALL_EXTENT_SIZE,
            ExtentKind::Large => round_up_usize(request, EXTENT_GRANULARITY),
        };
        self.reserve_block(
            kind,
            extent_size,
            shard,
            None,
            |base, backing, committed| match kind {
                ExtentKind::Small => {
                    Block::try_new(base, extent_size as u32, backing, kind, committed)
                }
                ExtentKind::Large => Some(Block::new_large(
                    base,
                    extent_size as u32,
                    backing,
                    committed,
                )),
            },
        )
    }

    /// Reserve and publish backing storage with the shard lock held.
    ///
    /// New OS-backed extents are reserved and committed by one call. The
    /// creating request commits a whole large or 64 KiB extent immediately,
    /// so only a 1 MiB small extent commits earlier than its lazy schedule.
    /// That moves commit charge forward, at most 960 KiB per extent. VAS
    /// placement is unchanged, and untouched pages remain demand-zero. If the
    /// combined call fails, the previous reserve-only order and lazy commit
    /// run unchanged. `make_block` receives the committed prefix length.
    fn reserve_block(
        &mut self,
        kind: ExtentKind,
        extent_size: usize,
        shard: usize,
        exact_spill_admission: Option<bool>,
        make_block: impl FnOnce(*mut u8, BlockBacking, usize) -> Option<Block>,
    ) -> Option<u16> {
        let reserve_vas = exact_spill_admission.unwrap_or(true);
        if !reserve_vas && !self.allow_default_tail {
            return None;
        }
        let slot = self.take_slot()?;

        let mut pointer = if self.allow_default_tail {
            super::vanilla_large_heap::try_alloc_default_tail(
                extent_size,
                EXTENT_GRANULARITY,
                "extent",
                false,
            )
        } else {
            null_mut()
        };
        let mut backing = BlockBacking::VirtualAlloc;
        if !pointer.is_null() {
            backing = BlockBacking::DefaultHeapTail;
        }
        if pointer.is_null() && !reserve_vas {
            self.free_slots.push(slot);
            return None;
        }
        let mut committed = 0;
        if pointer.is_null() {
            // Win32 documents top-down placement as slower when allocation
            // counts are high. Small-extent growth can create hundreds of
            // reservations during load, so it uses normal clustered OS
            // placement directly.
            pointer = match kind {
                ExtentKind::Small => unsafe { mapping::reserve_commit(None, extent_size) },
                ExtentKind::Large => mapping::reserve_commit_top_down(extent_size),
            };
            if !pointer.is_null() {
                committed = extent_size;
            } else {
                pointer = match kind {
                    ExtentKind::Small => reserve_extent(None, extent_size),
                    ExtentKind::Large => reserve_extent_top_down(extent_size),
                };
            }
        }
        if pointer.is_null() && kind == ExtentKind::Large {
            pointer = reserve_extent(None, extent_size);
        }
        if pointer.is_null() {
            self.free_slots.push(slot);
            log_reserve_failure(
                extent_size,
                self.live_count(),
                exact_spill_admission.is_some(),
            );
            return None;
        }

        let base = pointer.cast::<u8>();
        let Some(block) = make_block(base, backing, committed) else {
            if backing == BlockBacking::VirtualAlloc {
                let _ = unsafe { virtual_release(pointer) };
            }
            self.free_slots.push(slot);
            log::error!(
                "[BLOCK] Extent metadata allocation failed: shard={} slot={} size={}KB source={}",
                shard,
                slot,
                extent_size / 1024,
                backing.label(),
            );
            return None;
        };
        if !map_extent_address(shard, slot, base, extent_size) {
            if backing == BlockBacking::VirtualAlloc {
                let _ = unsafe { virtual_release(pointer) };
            }
            self.free_slots.push(slot);
            log::error!(
                "[BLOCK] Extent ownership collision: shard={} slot={} base=0x{:08X} size={}KB",
                shard,
                slot,
                base as usize,
                extent_size / 1024,
            );
            return None;
        }

        self.blocks[slot as usize] = Some(block);
        self.add_availability(slot);
        log::trace!(
            "[BLOCK] {} extent added: shard {} slot {}, 0x{:08X}, {}KB, {}, {} live",
            kind.label(),
            shard,
            slot,
            base as usize,
            extent_size / 1024,
            backing.label(),
            self.live_count(),
        );
        Some(slot)
    }

    fn new_exact_block(
        &mut self,
        class_index: u8,
        item_size: u32,
        shard: usize,
        growth: Option<ExactSpillGrowth>,
    ) -> Option<u16> {
        let reusable = self.blocks.iter().position(|entry| {
            matches!(
                entry,
                Some(block)
                    if block.kind == ExtentKind::Small
                        && block.is_empty()
                        && matches!(block.mode, BlockMode::Variable)
            )
        });
        let slot = match reusable {
            Some(slot) => {
                let extent_size = self.blocks[slot].as_ref()?.size;
                let state = ExactState::try_new(extent_size, class_index, item_size)?;
                let converted = self.blocks[slot].as_mut()?.convert_empty_to_exact(state);
                if !converted {
                    return None;
                }
                let slot = slot as u16;
                self.remove_availability(slot);
                slot
            }
            None => {
                let growth = growth?;
                self.reserve_block(
                    ExtentKind::Small,
                    growth.size,
                    shard,
                    Some(growth.reserve_vas),
                    |base, backing, committed| {
                        let state =
                            ExactState::try_new(growth.size as u32, class_index, item_size)?;
                        Some(Block::new_without_variable_cells(
                            base,
                            growth.size as u32,
                            backing,
                            ExtentKind::Small,
                            committed,
                            BlockMode::Exact(state),
                        ))
                    },
                )?
            }
        };
        self.register_exact(slot, class_index);
        log::trace!(
            "[BLOCK] Exact spill extent ready: shard {} slot {}, class {}, item size {}, base 0x{:08X}",
            shard,
            slot,
            class_index,
            item_size,
            self.blocks[slot as usize]
                .as_ref()
                .map(|block| block.base as usize)
                .unwrap_or(0),
        );
        Some(slot)
    }

    fn alloc_exact_existing(&mut self, class_index: u8, item_size: u32) -> *mut c_void {
        let slot = self.exact_head[class_index as usize];
        let Some(block) = self.blocks.get_mut(slot as usize).and_then(Option::as_mut) else {
            return null_mut();
        };
        let BlockMode::Exact(state) = &mut block.mode else {
            return null_mut();
        };
        if state.class_index != class_index || state.item_size != item_size {
            return null_mut();
        }
        // The FIFO rejects exhaustion itself. Capture its new availability
        // once, and publish a full extent only after a successful commit.
        let Some(offset) = state.alloc() else {
            return null_mut();
        };
        let full = !state.has_capacity();
        if !block.ensure_committed(offset as usize + item_size as usize) {
            let _ = block.free(offset);
            log_commit_failure(block.base as usize, offset as usize, item_size as usize);
            return null_mut();
        }
        // SAFETY: the cell index is within the extent and its bytes are committed.
        let pointer = unsafe { block.base.add(offset as usize).cast() };
        if full {
            self.unregister_exact(slot, class_index);
        }
        pointer
    }

    #[cfg(test)]
    fn alloc_exact(&mut self, class_index: u8, item_size: u32, shard: usize) -> *mut c_void {
        self.alloc_exact_with_growth(
            class_index,
            item_size,
            shard,
            Some(ExactSpillGrowth {
                size: SMALL_EXTENT_SIZE,
                reserve_vas: true,
            }),
        )
    }

    fn alloc_exact_with_growth(
        &mut self,
        class_index: u8,
        item_size: u32,
        shard: usize,
        growth: Option<ExactSpillGrowth>,
    ) -> *mut c_void {
        let existing = self.alloc_exact_existing(class_index, item_size);
        if !existing.is_null() {
            return existing;
        }
        if self
            .new_exact_block(class_index, item_size, shard, growth)
            .is_none()
        {
            return null_mut();
        }
        self.alloc_exact_existing(class_index, item_size)
    }

    fn live_count(&self) -> usize {
        self.blocks.iter().filter(|block| block.is_some()).count()
    }

    fn alloc(&mut self, size: usize, shard: usize) -> *mut c_void {
        self.alloc_with_growth(size, Some(shard))
    }

    fn alloc_with_growth(&mut self, size: usize, grow_shard: Option<usize>) -> *mut c_void {
        let kind = ExtentKind::for_request(size);
        let rounded = match kind {
            ExtentKind::Small => round_variable_request(size as u32),
            ExtentKind::Large => round_up(size as u32, CELL_ALIGN),
        };
        let required_capacity = match kind {
            ExtentKind::Small => rounded,
            ExtentKind::Large => round_up(size as u32, EXTENT_GRANULARITY as u32),
        };
        let slot = self
            .find_available(kind, required_capacity)
            .or_else(|| grow_shard.and_then(|shard| self.new_block(size, shard)));
        let Some(slot) = slot else {
            return null_mut();
        };
        self.alloc_from_slot(slot, rounded)
    }

    fn alloc_from_slot(&mut self, slot: u16, rounded: u32) -> *mut c_void {
        self.remove_availability(slot);
        let result = match self.blocks.get_mut(slot as usize).and_then(Option::as_mut) {
            Some(block) => match block.alloc_offset(rounded) {
                Some((offset, size)) => {
                    if !block.ensure_committed(offset as usize + size as usize) {
                        let _ = block.free(offset);
                        log_commit_failure(block.base as usize, offset as usize, size as usize);
                        null_mut()
                    } else {
                        unsafe { block.base.add(offset as usize).cast() }
                    }
                }
                None => null_mut(),
            },
            None => null_mut(),
        };
        self.add_availability(slot);
        result
    }

    fn free_if_owned(&mut self, slot: u16, ptr: *mut c_void) -> Option<bool> {
        // The directory may have been read before retirement. Keep an
        // invalidated owner fail-closed under the shard lock.
        let Some(block) = self.blocks.get_mut(slot as usize).and_then(Option::as_mut) else {
            return Some(false);
        };
        if !block.contains(ptr) {
            return Some(false);
        }
        let offset = (ptr as usize - block.base as usize) as u32;
        if let BlockMode::Exact(state) = &mut block.mode {
            // Exact extents never enter the variable/large bins. Only a
            // first return to a full extent changes the class list.
            let was_full = !state.has_capacity();
            let freed = state.free(offset);
            if freed && was_full {
                let class = state.class_index;
                self.register_exact(slot, class);
            }
            return Some(freed);
        }

        // Removal uses the recorded bin, which still describes the old
        // capacity until we republish the slot under this same lock.
        let freed = block.free(offset);
        self.remove_availability(slot);
        self.add_availability(slot);
        Some(freed)
    }

    fn size_of(&self, slot: u16, ptr: *const c_void) -> Option<usize> {
        let block = self.blocks.get(slot as usize)?.as_ref()?;
        if !block.contains(ptr) {
            return None;
        }
        block.usable_size(ptr).map(|size| size as usize)
    }

    fn live_size_if_owned(&self, slot: u16, ptr: *const c_void) -> Option<Option<usize>> {
        let block = self.blocks.get(slot as usize)?.as_ref()?;
        if !block.contains(ptr) {
            return None;
        }
        Some(block.usable_size(ptr).map(|size| size as usize))
    }

    fn committed_bytes(&self) -> usize {
        self.blocks
            .iter()
            .flatten()
            .map(|block| block.committed)
            .sum()
    }

    fn accumulate_snapshot(&self, snapshot: &mut BlockSnapshot) {
        for block in self.blocks.iter().flatten() {
            snapshot.slots += 1;
            snapshot.live_allocations += block.live_allocations();
            let live = block.live_bytes();
            snapshot.live_bytes += live;
            snapshot.committed_bytes += block.committed;
            match block.backing {
                BlockBacking::VirtualAlloc => snapshot.virtual_alloc_slots += 1,
                BlockBacking::DefaultHeapTail => snapshot.default_tail_slots += 1,
            }
            if block.is_empty() {
                if block.backing == BlockBacking::VirtualAlloc {
                    snapshot.empty_virtual_alloc_slots += 1;
                    snapshot.reclaimable_reserved_bytes += block.size as usize;
                    snapshot.reclaimable_committed_bytes += block.committed;
                }
            } else {
                snapshot.partially_live_slots += 1;
                snapshot.stranded_committed_bytes += block.committed.saturating_sub(live);
                let reserved = block.size as usize;
                match block.mode {
                    BlockMode::Variable => snapshot.variable_slack_bytes += reserved - live,
                    BlockMode::Exact(_) => snapshot.exact_slack_bytes += reserved - live,
                    BlockMode::Large(_) => {
                        let required = round_up_usize(live, EXTENT_GRANULARITY);
                        snapshot.large_rounding_bytes += required - live;
                        snapshot.large_oversized_bytes += reserved - required;
                    }
                }
            }
        }
    }

    fn retire_empty(&mut self, shard: usize) -> BlockRetirement {
        let mut result = BlockRetirement::default();
        for slot in 0..self.blocks.len() {
            let empty = matches!(
                self.blocks[slot].as_ref(),
                Some(block) if block.is_empty()
                    && block.backing == BlockBacking::VirtualAlloc
            );
            if !empty {
                continue;
            }
            self.remove_availability(slot as u16);
            let Some(block) = self.blocks[slot].take() else {
                continue;
            };
            result.eligible_slots += 1;
            let base = block.base as usize;
            let reserved = block.size as usize;
            if let Err(error) = unsafe { virtual_release(block.base.cast()) } {
                log::error!(
                    "[BLOCK] Empty extent release failed: reason=engine-cleanup shard={} slot={} base=0x{:08X} err={:?}",
                    shard,
                    slot,
                    base,
                    error,
                );
                self.blocks[slot] = Some(block);
                self.add_availability(slot as u16);
                result.release_failures += 1;
                continue;
            }
            unmap_extent_address(shard, slot as u16, block.base, reserved);
            if let Some(class_index) = block.exact_class() {
                self.unregister_exact(slot as u16, class_index);
            }
            self.free_slots.push(slot as u16);
            result.slots_retired += 1;
            result.reserved_bytes += reserved;
            result.committed_bytes += block.committed;
        }
        result
    }
}

#[derive(Clone, Copy, Default)]
pub struct BlockSnapshot {
    pub slots: usize,
    pub virtual_alloc_slots: usize,
    pub default_tail_slots: usize,
    pub empty_virtual_alloc_slots: usize,
    pub partially_live_slots: usize,
    pub live_allocations: usize,
    pub live_bytes: usize,
    pub committed_bytes: usize,
    pub reclaimable_reserved_bytes: usize,
    pub reclaimable_committed_bytes: usize,
    pub stranded_committed_bytes: usize,
    /// Unoccupied reservation in live variable extents, potentially reusable.
    pub variable_slack_bytes: usize,
    /// Unoccupied reservation in live exact spills, including cell tails.
    pub exact_slack_bytes: usize,
    /// Padding from the large object's usable size to its 64 KiB bin.
    pub large_rounding_bytes: usize,
    /// Reservation pinned by using a larger bin than the live object needs.
    pub large_oversized_bytes: usize,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct BlockRetirement {
    pub eligible_slots: usize,
    pub slots_retired: usize,
    pub reserved_bytes: usize,
    pub committed_bytes: usize,
    pub release_failures: usize,
}

impl BlockRetirement {
    fn merge(&mut self, other: Self) {
        self.eligible_slots += other.eligible_slots;
        self.slots_retired += other.slots_retired;
        self.reserved_bytes += other.reserved_bytes;
        self.committed_bytes += other.committed_bytes;
        self.release_failures += other.release_failures;
    }
}

static HEAPS: [Mutex<BlockHeap>; SHARD_COUNT] = [
    Mutex::new(BlockHeap::empty()),
    Mutex::new(BlockHeap::empty()),
    Mutex::new(BlockHeap::empty()),
    Mutex::new(BlockHeap::empty()),
];

static FAIL_COUNT: AtomicU64 = AtomicU64::new(0);

// Each shard updates only its own bit on empty/nonempty list transitions
// under its mutex. Readers always take that mutex before accessing a slot.
const _: () = assert!(SHARD_COUNT.is_power_of_two() && SHARD_COUNT <= u8::BITS as usize);
static EXACT_AVAILABLE: [AtomicU8; NUM_POOL_CLASSES] =
    [const { AtomicU8::new(0) }; NUM_POOL_CLASSES];

pub fn init() -> bool {
    for (shard, heap) in HEAPS.iter().enumerate() {
        let mut heap = heap.lock();
        heap.shard_bit = 1 << shard;
        if !heap.prepare_metadata() {
            drop(heap);
            log::error!(
                "[BLOCK] Fixed shard metadata allocation failed: shard={}",
                shard,
            );
            return false;
        }
    }
    if !INIT_LOGGED.swap(true, Ordering::AcqRel) {
        log::info!(
            "[BLOCK] Block allocator ready: {} shards, {}MB small extents, 64KB-aligned large extents, {} slots total",
            SHARD_COUNT,
            SMALL_EXTENT_SIZE / 1024 / 1024,
            MAX_EXTENTS,
        );
    }
    true
}

#[inline]
fn lock_shard(shard: usize) -> parking_lot::MutexGuard<'static, BlockHeap> {
    #[cfg(test)]
    let start = benchmark::probe_start();
    // A burst may have just one matching extent. Give its short FIFO
    // operation a bounded chance to finish even when waiters are queued.
    // Never spin through a slow mapping or bypass the mutex's handoff.
    let heap = &HEAPS[shard];
    let guard = heap.try_lock().unwrap_or_else(|| {
        for _ in 0..4 {
            std::hint::spin_loop();
            if let Some(guard) = heap.try_lock() {
                return guard;
            }
        }
        heap.lock()
    });
    #[cfg(test)]
    if let Some(start) = start {
        benchmark::probe_end(start);
    }
    guard
}

#[inline]
pub fn alloc(size: usize) -> *mut c_void {
    if size == 0 || size > BLOCK_MAX_ALLOC {
        return null_mut();
    }
    let preferred = preferred_shard(size);
    // Keep the common local reuse to one lock. Only a local miss consults the
    // other fixed shards; none may reserve before all existing capacity has
    // been considered. Guards end between shards and before native recovery.
    let mut oversized = 0u8;
    for step in 0..SHARD_COUNT {
        let shard = (preferred + step) % SHARD_COUNT;
        let mut heap = lock_shard(shard);
        let pointer = if size > SMALL_EXTENT_MAX_ALLOC {
            let Some((slot, larger)) = heap.large_fit(size) else {
                continue;
            };
            // A large extent holds one object. Its entire tail would be
            // pinned until free, even if a later shard has an exact fit.
            if larger {
                oversized |= 1 << step;
                continue;
            }
            heap.alloc_from_slot(slot, round_up(size as u32, CELL_ALIGN))
        } else {
            heap.alloc_with_growth(size, None)
        };
        if !pointer.is_null() {
            return pointer;
        }
    }
    // Remember only shard order. A slot may have been reused or retired
    // while unlocked, so search its shard again before allowing growth.
    while oversized != 0 {
        let step = oversized.trailing_zeros() as usize;
        oversized &= oversized - 1;
        let shard = (preferred + step) % SHARD_COUNT;
        let pointer = lock_shard(shard).alloc_with_growth(size, None);
        if !pointer.is_null() {
            return pointer;
        }
    }
    if size <= SMALL_EXTENT_MAX_ALLOC {
        return grow_variable(preferred, size);
    }
    alloc_with_growth(preferred, size)
}

// Workers can both finish the reuse pass before either publishes a new
// 1 MiB extent. Serialize only that miss path. Enter with no shard held,
// drop each shard before probing the next, and exit before any recovery.
static VARIABLE_GROWTH: Mutex<()> = Mutex::new(());

#[cold]
fn grow_variable(preferred: usize, size: usize) -> *mut c_void {
    let _growth = VARIABLE_GROWTH.lock();
    for step in 0..SHARD_COUNT {
        let shard = (preferred + step) % SHARD_COUNT;
        let pointer = lock_shard(shard).alloc_with_growth(size, None);
        if !pointer.is_null() {
            return pointer;
        }
    }
    alloc_with_growth(preferred, size)
}

fn alloc_with_growth(preferred: usize, size: usize) -> *mut c_void {
    for step in 0..SHARD_COUNT {
        let shard = (preferred + step) % SHARD_COUNT;
        let pointer = lock_shard(shard).alloc(size, shard);
        if !pointer.is_null() {
            return pointer;
        }
    }
    null_mut()
}

/// Allocate from a dedicated exact-size spill extent after a pool class has
/// exhausted all of its lazy slabs.
///
/// Spill extents retain block-tier ownership and retirement semantics, but
/// never admit unrelated sizes. Their fixed out-of-band queue performs no
/// routine metadata allocation and preserves freed payload bytes.
#[inline]
pub(crate) fn alloc_pool_spill(class_index: u8, item_size: u32) -> *mut c_void {
    if class_index as usize >= NUM_POOL_CLASSES
        || !(1..=POOL_MAX_SIZE).contains(&(item_size as usize))
    {
        return null_mut();
    }
    // A small overflow burst can fit a single extent. Start at the next
    // advertised shard in circular order, but keep growth worker-directed.
    let mask = EXACT_AVAILABLE[class_index as usize].load(Ordering::Relaxed) as usize;
    let start = if mask.is_power_of_two() {
        mask.trailing_zeros() as usize
    } else if mask == 0 {
        preferred_shard(item_size as usize)
    } else {
        let preferred = preferred_shard(item_size as usize);
        let circular = (mask | (mask << SHARD_COUNT)) >> preferred;
        preferred + circular.trailing_zeros() as usize
    };
    for step in 0..SHARD_COUNT {
        let shard = (start + step) % SHARD_COUNT;
        let pointer = lock_shard(shard).alloc_exact_existing(class_index, item_size);
        if !pointer.is_null() {
            return pointer;
        }
    }
    // Only after all exact FIFOs miss may an empty variable extent be
    // converted. Reuse that reservation before asking any shard to grow.
    let preferred = preferred_shard(item_size as usize);
    for step in 0..SHARD_COUNT {
        let shard = (preferred + step) % SHARD_COUNT;
        let pointer =
            lock_shard(shard).alloc_exact_with_growth(class_index, item_size, shard, None);
        if !pointer.is_null() {
            return pointer;
        }
    }
    grow_pool_spill(preferred, class_index, item_size)
}

// Serializing only new spill growth makes the next admission sample observe
// the previous reservation (including backing whose rollback failed).
static EXACT_SPILL_GROWTH: Mutex<()> = Mutex::new(());

#[cold]
fn grow_pool_spill(preferred: usize, class_index: u8, item_size: u32) -> *mut c_void {
    let _growth = EXACT_SPILL_GROWTH.lock();
    for step in 0..SHARD_COUNT {
        let shard = (preferred + step) % SHARD_COUNT;
        let pointer =
            lock_shard(shard).alloc_exact_with_growth(class_index, item_size, shard, None);
        if !pointer.is_null() {
            return pointer;
        }
    }

    // Include the requested out-of-band links in the admission estimate.
    // The live process map includes all already-reserved backing and metadata.
    let link_bytes = (SMALL_EXTENT_SIZE / item_size as usize) * std::mem::size_of::<u32>();
    let full_extent_allowed =
        super::vas::check_overflow_headroom(SMALL_EXTENT_SIZE + link_bytes).is_ok();

    for growth in [
        ExactSpillGrowth {
            size: SMALL_EXTENT_SIZE,
            reserve_vas: full_extent_allowed,
        },
        ExactSpillGrowth {
            size: COMMIT_CHUNK,
            reserve_vas: true,
        },
    ] {
        for step in 0..SHARD_COUNT {
            let shard = (preferred + step) % SHARD_COUNT;
            let pointer = lock_shard(shard).alloc_exact_with_growth(
                class_index,
                item_size,
                shard,
                Some(growth),
            );
            if !pointer.is_null() {
                return pointer;
            }
        }
    }
    null_mut()
}

#[inline]
pub fn free_if_owned(ptr: *mut c_void) -> Option<bool> {
    let (shard, slot) = owner_for_address(ptr.cast_const())?;
    lock_shard(shard).free_if_owned(slot, ptr)
}

#[inline]
pub fn size_of(ptr: *const c_void) -> Option<usize> {
    let (shard, slot) = owner_for_address(ptr)?;
    let size = HEAPS[shard].lock().size_of(slot, ptr);
    // Once the page directory identifies this tier, a concurrent retirement
    // cannot turn the pointer into foreign ownership. Zero is the allocator's
    // existing fail-closed result for an invalid owned size query.
    Some(size.unwrap_or(0))
}

#[inline]
pub fn live_size_if_owned(ptr: *const c_void) -> Option<Option<usize>> {
    let (shard, slot) = owner_for_address(ptr)?;
    Some(
        HEAPS[shard]
            .lock()
            .live_size_if_owned(slot, ptr)
            .unwrap_or(None),
    )
}

pub fn snapshot() -> BlockSnapshot {
    let mut snapshot = BlockSnapshot::default();
    for heap in &HEAPS {
        heap.lock().accumulate_snapshot(&mut snapshot);
    }
    snapshot
}

pub fn try_snapshot() -> Option<BlockSnapshot> {
    let mut snapshot = BlockSnapshot::default();
    for heap in &HEAPS {
        let guard = heap.try_lock()?;
        guard.accumulate_snapshot(&mut snapshot);
    }
    Some(snapshot)
}

pub(crate) fn retire_empty_after_engine_cleanup() -> BlockRetirement {
    retire_all_blocking()
}

pub fn committed_bytes() -> usize {
    HEAPS.iter().map(|heap| heap.lock().committed_bytes()).sum()
}

pub fn fail_count() -> u64 {
    FAIL_COUNT.load(Ordering::Relaxed)
}

fn retire_all_blocking() -> BlockRetirement {
    let mut result = BlockRetirement::default();
    for (shard, heap) in HEAPS.iter().enumerate() {
        result.merge(heap.lock().retire_empty(shard));
    }
    result
}

fn preferred_shard(size: usize) -> usize {
    let thread = libpsycho::os::windows::winapi::get_current_thread_id() as usize;
    first_probe(thread, size)
}

#[inline]
fn first_probe(thread: usize, size: usize) -> usize {
    // Captured Windows IDs are multiples of four. Fold in the next bits
    // while retaining low bits for unaligned IDs. Multiplicative hashing
    // uses high product bits so page-aligned sizes also influence placement.
    let worker = thread ^ (thread >> 2) ^ (thread >> 8);
    let bin = (size as u32).wrapping_mul(0x9e37_79b9) >> (u32::BITS - SHARD_COUNT.ilog2());
    (worker ^ bin as usize) & (SHARD_COUNT - 1)
}

fn reserve_extent(address: Option<*const c_void>, size: usize) -> *mut c_void {
    unsafe { mapping::reserve(address, size) }
}

/// Ask the OS to select the highest suitable extent atomically.
///
/// The pool tier grows downward through exact-address reservations. A manual
/// `VirtualQuery` walk here both revisits every pool mapping and races the pool
/// for the free range it just observed. `MEM_TOP_DOWN` performs selection and
/// reservation in one Win32 operation, preserving high placement without
/// adding address-map work proportional to the current mapping count.
fn reserve_extent_top_down(size: usize) -> *mut c_void {
    mapping::reserve_top_down(size)
}

#[cold]
fn log_reserve_failure(size: usize, live: usize, use_cached_vas: bool) {
    let failures = FAIL_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if !failures.is_power_of_two() {
        return;
    }
    let error = std::io::Error::last_os_error();
    let vas = if use_cached_vas {
        super::vas::cached().map(|(summary, _)| summary)
    } else {
        super::vas::sample()
    };
    if let Some(vas) = vas {
        log::warn!(
            "[BLOCK] Extent reserve failed: size={}KB err={} failures={} live={} largest=0x{:08X}+{}MB free={}MB",
            size / 1024,
            error,
            failures,
            live,
            vas.largest_base,
            vas.largest_free / super::vas::MB,
            vas.total_free / super::vas::MB,
        );
    }
}

#[cold]
fn log_commit_failure(base: usize, offset: usize, size: usize) {
    let failures = FAIL_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if failures.is_power_of_two() {
        log::warn!(
            "[BLOCK] Extent commit failed: base=0x{:08X} offset={} size={} err={} failures={}",
            base,
            offset,
            size,
            std::io::Error::last_os_error(),
            failures,
        );
    }
}

#[inline]
fn round_up(value: u32, alignment: u32) -> u32 {
    (value + alignment - 1) & !(alignment - 1)
}

#[inline]
fn round_up_usize(value: usize, alignment: usize) -> usize {
    (value + alignment - 1) & !(alignment - 1)
}

#[cfg(test)]
#[path = "block_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "block_benchmark.rs"]
pub(crate) mod benchmark;
