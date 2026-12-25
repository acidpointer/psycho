//! Geometry membership when the light has no fence. B9F581 skips the
//! relink entirely, so a set of geometry identities is sufficient. The
//! head and tail are equality witnesses only, never cached dereferences.
//! Only the Ready thread, under the shared scratch lease, may consult this
//! frame's sets. Native retirement, fence changes and teardown revoke them.

use super::LIMIT;

// Share one 512 KiB arena among lights encountered in the same object walk.
// A full directory or arena leaves the remaining queries on the native path.
const LIGHTS: usize = 128;
const CAPACITY: usize = LIMIT * 2;

#[derive(Clone, Copy, Default)]
struct List {
    light: usize,
    head: usize,
    tail: usize,
    count: usize,
    start: usize,
    size: usize,
}

pub(super) struct FrameIndex {
    lists: [List; LIGHTS],
    next: usize,
    keys: [usize; CAPACITY],
}

// The capacity is always a power of two. At most three quarters of a set
// can be occupied, so every probe ends at a matching key or a free slot.
fn slot(keys: &[usize], key: usize) -> usize {
    let mask = keys.len() - 1;
    let mut index = key.wrapping_mul(0x9e37_79b9) >> mask.leading_zeros();
    while keys[index] != 0 && keys[index] != key {
        index = (index + 1) & mask;
    }
    index
}

impl FrameIndex {
    // Invalidate descriptors together. Only the ranges reused this frame
    // need clearing, immediately before a new set is built.
    pub(super) fn reset(&mut self) {
        self.lists.fill(List::default());
        self.next = 0;
    }

    /// Returns None for a cold, changed or unsupported list. No result
    /// authorizes a node move. In particular, never return a cached link.
    ///
    /// Safety: light owns a live, stable geometry list for this search.
    /// The caller checks the writer guard before and after the lease.
    pub(super) unsafe fn contains(&mut self, light: usize, target: usize) -> Option<bool> {
        let header = (light + 0xe0) as *const usize;
        let (head, tail, count) =
            unsafe { (header.read(), header.add(1).read(), header.add(2).read()) };
        if !(33..=LIMIT).contains(&count) || head == 0 || tail == 0 || target == 0 {
            return None;
        }
        let start = light.wrapping_mul(0x9e37_79b9) >> (usize::BITS - LIGHTS.ilog2());
        let index = (0..LIGHTS)
            .map(|i| (start + i) & (LIGHTS - 1))
            .find(|&i| self.lists[i].light == light || self.lists[i].light == 0)?;
        let list = &mut self.lists[index];
        if list.light == 0 {
            // One isolated deep search does not justify indexing a whole list.
            list.light = light;
            return None;
        }

        if list.size != 0 {
            let keys = &mut self.keys[list.start..list.start + list.size];
            if list.tail == tail && list.count == count && list.head == head {
                return Some(keys[slot(keys, target)] == target);
            }
            // The only membership growth is C1B4A0 AddHead. Use the live
            // head to verify the splice. An intervening retirement invalidates
            // the directory even if the pool immediately recycles the link.
            if count == list.count + 1
                && list.tail == tail
                && count <= list.size * 3 / 4
                && unsafe { super::prepended(head, list.head) }
            {
                let key = unsafe { (head as *const usize).add(2).read() };
                keys[slot(keys, key)] = key;
                list.head = head;
                list.count = count;
                return Some(keys[slot(keys, target)] == target);
            }
        }

        let size = count.next_power_of_two() * 2;
        if size > list.size {
            if self.next + size > CAPACITY {
                return None;
            }
            list.start = self.next;
            self.next += size;
        }
        // Publish only a complete list. No callback or pointer to engine
        // storage escapes this walk. Check the backlink and terminal too.
        list.size = 0;
        let keys = &mut self.keys[list.start..list.start + size];
        keys.fill(0);
        let mut next = head;
        let mut previous = 0;
        for _ in 0..count {
            if next == 0 || next & 3 != 0 {
                return None;
            }
            let link = next as *const usize;
            if unsafe { link.add(1).read() } != previous {
                return None;
            }
            let key = unsafe { link.add(2).read() };
            keys[slot(keys, key)] = key;
            previous = next;
            next = unsafe { link.read() };
        }
        if next != 0 || previous != tail {
            return None;
        }
        list.head = head;
        list.tail = tail;
        list.count = count;
        list.size = size;
        Some(keys[slot(keys, target)] == target)
    }
}
