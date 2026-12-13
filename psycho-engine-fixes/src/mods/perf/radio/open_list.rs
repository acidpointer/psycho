//! Exact logarithmic open list for radio door-graph searches.
//!
//! # Purpose
//!
//! The teleport-door A* template keeps its open list at search `+0x1FF4`: a
//! fitness range (`+0x00`) and 20 bucket heads, each a fitness-sorted doubly
//! linked list (node `+0x28` addresses the pointer that references the node,
//! node `+0x2C` is the next node). The constructor `0x006B9470` stores range
//! -1.0 and nothing in the executable changes it, so bucket selection
//! `0x006F4790` puts every node whose fitness is not below -1.0 into bucket 19.
//! Insert `0x006F4390` then walks that single list from its head, calling the
//! x87 fitness helper twice per step. Each insertion is linear in the open
//! nodes cheaper than the new one, and a search is quadratic in its open-list
//! size. Exhaustive radio searches through a worldspace's doors hold hundreds
//! to thousands of open nodes.
//!
//! # Behavior
//!
//! For one admitted radio search at a time, this module owns that search's
//! open list through the seven direct calls in the template (one start insert,
//! one neighbor insert, three unlinks, two pops; the executable has no other
//! reference to these three functions). The native order is reproduced
//! exactly: ascending fitness (`g + h` rounded to `f32` by the same x87
//! sequence as `0x006B9710`), and among equal fitness the most recent insert
//! first, because the native walk stops at the first node that is not cheaper.
//! Unlinking a node that is not queued is a no-op, as natively. Fitness is
//! constant while a node is queued: the admitted expansion and the native
//! node update change cost only after unlinking (`0x006F3E30`) and set the
//! heuristic only on new nodes.
//!
//! A fitness that natively selects another bucket (NaN or below -1.0) cannot
//! occur through the admitted expansion's costs, but is still handled: the
//! queued nodes are written into native bucket 19 in exact native order and
//! the rest of that search runs the native functions.
//!
//! # Ownership and lifecycle
//!
//! The outermost radio scan leases the queue state. A search is admitted at
//! its start insert when it is a proven radio query tuple whose every
//! expansion is the verified inlined expansion, and its native buckets are
//! empty. The state is reset at each admitted start insert and cleared when
//! the scan ends. Other searches, threads, and providers use the native list.
//! All three search constructions (`0x006C9B58`, `0x006D4D72`, `0x006D52B7`)
//! place the search on the caller's stack, so the active list address cannot
//! belong to another thread; a different search starting at the same address
//! passes through the start insert, which resets or releases ownership.
//!
//! # Failure and cost
//!
//! Each hooked call costs one atomic load when no radio search is active.
//! Queue operations are O(log n). Storage is retained between scans; growth
//! allocates only when a search exceeds the largest earlier open list.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

use anyhow::Context;
use libc::c_void;
use libpsycho::os::windows::hook::{
    callsite::Rel32CallHookContainer, transaction::ModificationTransaction,
};
use parking_lot::{Mutex, MutexGuard};
use rustc_hash::FxBuildHasher;

const INSERT_ADDR: usize = 0x006F4390;
const REMOVE_ADDR: usize = 0x006F4430;
const POP_ADDR: usize = 0x006F46F0;
/// `AStarSearch::AddStartNode`: the first open-list operation of a search.
const START_INSERT_CALL: usize = 0x006F3D65;
/// `AStarSearch::StepSearch` neighbor insert.
const NEIGHBOR_INSERT_CALL: usize = 0x006F4166;
/// `GetOrCreateAStarNode` (two) and `StepSearch` unlinks.
const REMOVE_CALLS: [usize; 3] = [0x006F3E97, 0x006F3F0A, 0x006F4116];
/// `StepSearch` pops.
const POP_CALLS: [usize; 2] = [0x006F3FFC, 0x006F41E2];

/// Offset of the open list in the search object.
const OPEN_LIST_OFFSET: usize = 0x1FF4;
const BUCKET_COUNT: usize = 20;
/// The bucket every fitness of at least -1.0 selects under range -1.0.
const LAST_BUCKET: usize = 19;
const NODE_SLOT: usize = 0x28;
const NODE_NEXT: usize = 0x2C;

type InsertFn = unsafe extern "thiscall" fn(*mut u8, *mut u8);
type RemoveFn = unsafe extern "thiscall" fn(*mut u8, *mut u8);
type PopFn = unsafe extern "thiscall" fn(*mut u8) -> *mut u8;

static START_INSERT_HOOK: Rel32CallHookContainer<InsertFn> = Rel32CallHookContainer::new();
static NEIGHBOR_INSERT_HOOK: Rel32CallHookContainer<InsertFn> = Rel32CallHookContainer::new();
static REMOVE_HOOKS: [Rel32CallHookContainer<RemoveFn>; 3] = [
    Rel32CallHookContainer::new(),
    Rel32CallHookContainer::new(),
    Rel32CallHookContainer::new(),
];
static POP_HOOKS: [Rel32CallHookContainer<PopFn>; 2] =
    [Rel32CallHookContainer::new(), Rel32CallHookContainer::new()];

static QUEUE: Mutex<OpenQueue> = Mutex::new(OpenQueue::new());
/// Native open list owned by `ACTIVE_QUEUE`; zero when none.
static ACTIVE_LIST: AtomicUsize = AtomicUsize::new(0);
/// Leased queue serving `ACTIVE_LIST`; valid while that value is nonzero.
static ACTIVE_QUEUE: AtomicPtr<OpenQueue> = AtomicPtr::new(std::ptr::null_mut());

/// Queued nodes of the owned search, in exact native pop order.
pub(super) struct OpenQueue {
    /// Insert sequence number; later inserts pop first among equal fitness.
    sequence: u32,
    /// Min-heap of (order key, node). Entries whose key no longer matches
    /// `members` were unlinked or reinserted and are skipped on pop.
    heap: BinaryHeap<Reverse<(u64, usize)>>,
    /// Queued node to its current order key.
    members: HashMap<usize, u64, FxBuildHasher>,
}

/// Exclusive use of the queue state for one outermost scan.
pub(super) struct QueueLease(MutexGuard<'static, OpenQueue>);

impl QueueLease {
    /// Lease the queue without blocking; `None` when another scan holds it.
    pub(super) fn acquire() -> Option<Self> {
        QUEUE.try_lock().map(Self)
    }

    /// Pointer published in the scan context while this lease is alive.
    pub(super) fn as_ptr(&mut self) -> *mut OpenQueue {
        &mut *self.0
    }
}

impl Drop for QueueLease {
    fn drop(&mut self) {
        release();
        self.0.clear();
    }
}

impl OpenQueue {
    const fn new() -> Self {
        Self {
            sequence: 0,
            heap: BinaryHeap::new(),
            members: HashMap::with_hasher(FxBuildHasher),
        }
    }

    fn clear(&mut self) {
        self.sequence = 0;
        self.heap.clear();
        self.members.clear();
    }

    /// Queue `node`; `false` (nothing queued) when its fitness selects a
    /// native bucket other than the last one.
    ///
    /// # Safety
    /// `node` must be a live search node with readable cost and heuristic.
    unsafe fn push(&mut self, node: *mut u8) -> bool {
        // SAFETY: caller contract.
        let Some(order) = order_of(unsafe { fitness_bits(node) }) else {
            return false;
        };
        let Some(next) = self.sequence.checked_add(1) else {
            return false;
        };
        let key = (u64::from(order) << 32) | u64::from(!self.sequence);
        self.sequence = next;
        self.members.insert(node as usize, key);
        self.heap.push(Reverse((key, node as usize)));
        true
    }

    fn remove(&mut self, node: *mut u8) {
        self.members.remove(&(node as usize));
    }

    fn pop(&mut self) -> *mut u8 {
        while let Some(Reverse((key, node))) = self.heap.pop() {
            if self.members.get(&node) == Some(&key) {
                self.members.remove(&node);
                return node as *mut u8;
            }
        }
        std::ptr::null_mut()
    }

    /// Write the queued nodes into native bucket 19 in pop order and empty
    /// this queue.
    ///
    /// # Safety
    /// `list` must be the owned native open list with every bucket empty, and
    /// every queued node live with zeroed links.
    unsafe fn spill(&mut self, list: *mut u8) {
        let mut queued: Vec<(u64, usize)> = self
            .members
            .iter()
            .map(|(&node, &key)| (key, node))
            .collect();
        queued.sort_unstable();
        // SAFETY: caller contract; this is the native insert's link layout.
        unsafe {
            let mut slot = list.add(4 + LAST_BUCKET * 4).cast::<usize>();
            for &(_, node) in &queued {
                let node = node as *mut u8;
                node.add(NODE_SLOT).cast::<usize>().write(slot as usize);
                node.add(NODE_NEXT).cast::<usize>().write(0);
                slot.write(node as usize);
                slot = node.add(NODE_NEXT).cast();
            }
        }
        self.clear();
    }
}

/// Native-order key part for a fitness, or `None` outside bucket 19.
/// Ascending key equals ascending IEEE fitness; zero signs compare equal.
fn order_of(bits: u32) -> Option<u32> {
    let fitness = f32::from_bits(bits);
    // Bucket 19 holds exactly the fitness values that are not below -1.0
    // (range -1.0 is not greater than them); NaN selects bucket 0.
    if fitness.is_nan() || fitness < -1.0 {
        return None;
    }
    let bits = if fitness == 0.0 { 0 } else { bits };
    Some(if bits & 0x8000_0000 != 0 {
        !bits
    } else {
        bits | 0x8000_0000
    })
}

/// `g + h` rounded to `f32` exactly as the native fitness helper `0x006B9710`
/// computes it: x87 load, add, and single-precision store on this thread.
#[unsafe(naked)]
unsafe extern "C" fn fitness_bits(_node: *const u8) -> u32 {
    core::arch::naked_asm!(
        "mov ecx, [esp + 4]",
        "push eax",
        "fld dword ptr [ecx]",
        "fadd dword ptr [ecx + 4]",
        "fstp dword ptr [esp]",
        "pop eax",
        "ret",
    );
}

/// Install the seven open-list call bridges, all or none.
/// They start inert; only an admitted radio search changes their behavior.
pub(super) fn install() -> anyhow::Result<()> {
    super::verify_call_target(START_INSERT_CALL, INSERT_ADDR, "open-list start insert")?;
    super::verify_call_target(NEIGHBOR_INSERT_CALL, INSERT_ADDR, "open-list insert")?;
    for call in REMOVE_CALLS {
        super::verify_call_target(call, REMOVE_ADDR, "open-list unlink")?;
    }
    for call in POP_CALLS {
        super::verify_call_target(call, POP_ADDR, "open-list pop")?;
    }
    // SAFETY: each verified caller is a direct call to the native function
    // with exactly the detour's thiscall signature and stack cleanup.
    unsafe {
        START_INSERT_HOOK.init(
            "radio_open_list_start_insert",
            START_INSERT_CALL as *mut c_void,
            start_insert,
        )?;
        NEIGHBOR_INSERT_HOOK.init(
            "radio_open_list_insert",
            NEIGHBOR_INSERT_CALL as *mut c_void,
            insert,
        )?;
        for (hook, call) in REMOVE_HOOKS.iter().zip(REMOVE_CALLS) {
            hook.init("radio_open_list_unlink", call as *mut c_void, remove)?;
        }
        for (hook, call) in POP_HOOKS.iter().zip(POP_CALLS) {
            hook.init("radio_open_list_pop", call as *mut c_void, pop)?;
        }
    }
    let mut transaction = ModificationTransaction::new();
    transaction.enable_callsite(&START_INSERT_HOOK)?;
    transaction.enable_callsite(&NEIGHBOR_INSERT_HOOK)?;
    for hook in &REMOVE_HOOKS {
        transaction.enable_callsite(hook)?;
    }
    for hook in &POP_HOOKS {
        transaction.enable_callsite(hook)?;
    }
    transaction.commit();
    Ok(())
}

fn release() {
    ACTIVE_LIST.store(0, Ordering::Release);
    ACTIVE_QUEUE.store(std::ptr::null_mut(), Ordering::Release);
}

/// The leased queue when `list` is the owned search's open list.
fn owned(list: *mut u8) -> Option<*mut OpenQueue> {
    if list.is_null() || ACTIVE_LIST.load(Ordering::Acquire) != list as usize {
        return None;
    }
    let queue = ACTIVE_QUEUE.load(Ordering::Acquire);
    (!queue.is_null()).then_some(queue)
}

/// Write the owned queue back to the native list and stop owning it.
///
/// # Safety
/// `queue` serves `list` (see [`owned`]).
unsafe fn hand_back(queue: *mut OpenQueue, list: *mut u8) {
    release();
    // SAFETY: only the scan thread owns a list (stack-resident search), so
    // this is the sole access; the buckets were empty at admission and only
    // this queue has held the search's nodes since.
    unsafe { (*queue).spill(list) };
}

/// Whether the search owning `list` is an admitted radio search on this
/// scan thread with an empty native list.
///
/// # Safety
/// `list` is the live open list passed by the native start insert.
unsafe fn admits(list: *mut u8, context: &super::ScanContext) -> bool {
    let Some(bindings) = context.provider else {
        return false;
    };
    let search = list.wrapping_sub(OPEN_LIST_OFFSET);
    // SAFETY: the native start insert passes `search + 0x1FF4` of a live
    // TeleportDoorSearch; the tuple check reads only fixed query fields.
    unsafe {
        super::radio_query_fields_match(search)
            && super::provider::expands_every_node(&bindings)
            && (0..BUCKET_COUNT).all(|bucket| list.add(4 + bucket * 4).cast::<usize>().read() == 0)
    }
}

unsafe extern "thiscall" fn start_insert(list: *mut u8, node: *mut u8) {
    let context = super::RADIO_SCAN_CONTEXT.with(std::cell::Cell::get);
    if context.depth != 0 && !context.queue.is_null() {
        // SAFETY: the context queue belongs to this thread's leased scan.
        let queue = context.queue;
        if ACTIVE_LIST.load(Ordering::Acquire) == list as usize {
            // A new search reuses the previous owned address.
            release();
        }
        // SAFETY: the native caller passes its live list and new start node.
        if unsafe { admits(list, &context) } {
            unsafe { (*queue).clear() };
            if unsafe { (*queue).push(node) } {
                ACTIVE_QUEUE.store(queue, Ordering::Release);
                ACTIVE_LIST.store(list as usize, Ordering::Release);
                return;
            }
        }
    }
    let native: InsertFn = unsafe { std::mem::transmute(INSERT_ADDR) };
    // SAFETY: unchanged native call.
    unsafe { native(list, node) }
}

unsafe extern "thiscall" fn insert(list: *mut u8, node: *mut u8) {
    if let Some(queue) = owned(list) {
        // SAFETY: owned list; the native caller passes a live unqueued node.
        if unsafe { (*queue).push(node) } {
            return;
        }
        unsafe { hand_back(queue, list) };
    }
    let native: InsertFn = unsafe { std::mem::transmute(INSERT_ADDR) };
    // SAFETY: unchanged native call; a handed-back list is native again.
    unsafe { native(list, node) }
}

unsafe extern "thiscall" fn remove(list: *mut u8, node: *mut u8) {
    if let Some(queue) = owned(list) {
        // SAFETY: owned list; only the scan thread reaches it.
        unsafe { (*queue).remove(node) };
        return;
    }
    let native: RemoveFn = unsafe { std::mem::transmute(REMOVE_ADDR) };
    // SAFETY: unchanged native call.
    unsafe { native(list, node) }
}

unsafe extern "thiscall" fn pop(list: *mut u8) -> *mut u8 {
    if let Some(queue) = owned(list) {
        // SAFETY: owned list; only the scan thread reaches it.
        return unsafe { (*queue).pop() };
    }
    let native: PopFn = unsafe { std::mem::transmute(POP_ADDR) };
    // SAFETY: unchanged native call.
    unsafe { native(list) }
}

/// Log the installation outcome once at the install boundary.
pub(super) fn install_logged() {
    match install().context("open-list bridges") {
        Ok(()) => log::info!("[RADIO] Radio door searches use an exact logarithmic open list"),
        Err(error) => {
            log::warn!("[RADIO] Native open list retained for radio searches: {error:#}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Native node layout: cost +0x00, heuristic +0x04, links +0x28/+0x2C.
    #[repr(C, align(4))]
    struct Node([u8; 0x38]);

    fn node(cost: f32, heuristic: f32) -> Box<Node> {
        let mut node = Box::new(Node([0; 0x38]));
        node.0[0..4].copy_from_slice(&cost.to_le_bytes());
        node.0[4..8].copy_from_slice(&heuristic.to_le_bytes());
        node
    }

    fn ptr(node: &mut Node) -> *mut u8 {
        node.0.as_mut_ptr()
    }

    #[test]
    fn pops_cheapest_first_and_latest_first_among_equal_fitness() {
        let mut queue = OpenQueue::new();
        let mut a = node(10.0, 1.0);
        let mut b = node(4.0, 1.0);
        let mut c = node(10.0, 1.0);
        let mut d = node(9.5, 1.5);
        let mut e = node(f32::INFINITY, 1.0);
        for n in [&mut a, &mut b, &mut c, &mut d, &mut e] {
            assert!(unsafe { queue.push(ptr(n)) });
        }
        // b (5), then the 11.0 ties newest first: d, c, a; then infinity.
        let expected = [
            ptr(&mut b),
            ptr(&mut d),
            ptr(&mut c),
            ptr(&mut a),
            ptr(&mut e),
        ];
        for want in expected {
            assert_eq!(queue.pop(), want);
        }
        assert!(queue.pop().is_null());
    }

    #[test]
    fn unlink_drops_a_queued_node_ignores_others_and_reinsert_counts_as_newest() {
        let mut queue = OpenQueue::new();
        let mut a = node(3.0, 1.0);
        let mut b = node(3.0, 1.0);
        let mut c = node(1.0, 1.0);
        let mut outside = node(0.0, 1.0);
        unsafe {
            assert!(queue.push(ptr(&mut a)));
            assert!(queue.push(ptr(&mut b)));
            assert!(queue.push(ptr(&mut c)));
        }
        queue.remove(ptr(&mut outside));
        queue.remove(ptr(&mut c));
        // Unlink then reinsert a with the same fitness: now newest of the tie.
        queue.remove(ptr(&mut a));
        assert!(unsafe { queue.push(ptr(&mut a)) });
        assert_eq!(queue.pop(), ptr(&mut a));
        assert_eq!(queue.pop(), ptr(&mut b));
        assert!(queue.pop().is_null());
    }

    #[test]
    fn fitness_outside_the_last_native_bucket_is_refused() {
        let mut queue = OpenQueue::new();
        let mut nan = node(f32::NAN, 1.0);
        let mut low = node(-3.0, 1.0);
        let mut edge = node(-2.0, 1.0);
        let mut zero = node(-1.0, 1.0);
        unsafe {
            assert!(!queue.push(ptr(&mut nan)));
            assert!(!queue.push(ptr(&mut low)));
            // -1.0 itself still selects bucket 19; so does a zero sum.
            assert!(queue.push(ptr(&mut edge)));
            assert!(queue.push(ptr(&mut zero)));
        }
        assert_eq!(queue.pop(), ptr(&mut edge));
        assert_eq!(queue.pop(), ptr(&mut zero));
        assert!(queue.pop().is_null());
    }

    #[test]
    fn spill_writes_native_bucket_19_links_in_pop_order() {
        let mut queue = OpenQueue::new();
        // Range -1.0 followed by 20 empty bucket heads.
        let mut list = [0usize; 1 + BUCKET_COUNT];
        list[0] = (-1.0f32).to_bits() as usize;
        let list_ptr = list.as_mut_ptr().cast::<u8>();
        let mut a = node(7.0, 1.0);
        let mut b = node(2.0, 1.0);
        let mut c = node(7.0, 1.0);
        let mut gone = node(1.0, 1.0);
        unsafe {
            assert!(queue.push(ptr(&mut a)));
            assert!(queue.push(ptr(&mut b)));
            assert!(queue.push(ptr(&mut c)));
            assert!(queue.push(ptr(&mut gone)));
        }
        queue.remove(ptr(&mut gone));
        unsafe { queue.spill(list_ptr) };

        let head = unsafe { list_ptr.add(4 + LAST_BUCKET * 4) } as usize;
        assert!(list[1..1 + LAST_BUCKET].iter().all(|&bucket| bucket == 0));
        assert_eq!(list[1 + LAST_BUCKET], ptr(&mut b) as usize);
        let link = |n: &mut Node, offset: usize| {
            usize::from_le_bytes(n.0[offset..offset + 4].try_into().unwrap())
        };
        let (pb, pc, pa) = (ptr(&mut b), ptr(&mut c), ptr(&mut a));
        assert_eq!(link(&mut b, NODE_SLOT), head);
        assert_eq!(link(&mut b, NODE_NEXT), pc as usize);
        assert_eq!(link(&mut c, NODE_SLOT), pb as usize + NODE_NEXT);
        assert_eq!(link(&mut c, NODE_NEXT), pa as usize);
        assert_eq!(link(&mut a, NODE_SLOT), pc as usize + NODE_NEXT);
        assert_eq!(link(&mut a, NODE_NEXT), 0);
        assert_eq!(link(&mut gone, NODE_SLOT), 0);
        assert!(queue.pop().is_null());
    }
}
