//! Same-list aid substitution before native inventory publication.
//!
//! A resolved, metadata-free single stack must identify one winning list
//! of equally eligible entries. The plan replaces one scratch-local form
//! pointer. FNV owns chance-none, levels and native RNG. A bounded read-only
//! walk rejects unknown or ambiguous provenance.

use std::num::{NonZeroU16, NonZeroU32};

use super::item::aid_candidate;
use super::leveled;
use crate::loot::native_memory::{at_word, read, word};
use crate::loot::protection::apply_item_loss;
use crate::loot::{Candidate, Decision, LootPolicy, Opportunity, RollKey, Slot, Stack, StackKind};

const MAX_ENTRIES: usize = 32;
const MAX_EFFECTS: usize = 32;
const MAX_ORIGIN_DEPTH: u8 = 16;
const MAX_ORIGIN_ENTRIES: usize = 256;

/// A native scratch result that can be matched against its authored pool.
pub(super) struct AidRoll {
    row: usize,
    item: usize,
    original: Stack,
}

/// Identify a single plain aid stack in FNV's private container.
pub(super) fn aid_roll(scratch: usize) -> Option<AidRoll> {
    let link = read::<8>(scratch, 4)?;
    if at_word(&link, 4)? != 0 {
        return None;
    }
    let row = at_word(&link, 0)? as usize;
    let stack = read::<12>(row, 0)?;
    let count = NonZeroU32::new(at_word(&stack, 0)?)?;
    let item = at_word(&stack, 4)? as usize;
    if count.get() > i16::MAX as u32 || at_word(&stack, 8)? != 0 {
        return None;
    }
    let (form, unit_value) = aid_candidate(item)?;
    Some(AidRoll {
        row,
        item,
        original: Stack {
            form,
            count,
            group: form,
            unit_value,
        },
    })
}

impl AidRoll {
    /// Return the one form-pointer write selected within the scarcity budget.
    pub(super) fn substitute(
        self,
        root: usize,
        policy: LootPolicy,
        key: RollKey,
    ) -> Option<(usize, u32)> {
        let mut remaining = MAX_ORIGIN_ENTRIES;
        let list = roll_origin(root, self.item, MAX_ORIGIN_DEPTH, &mut remaining)??;
        let mut pool = Pool::default();
        self.collect(list, &mut pool)?;
        Some((
            self.row.checked_add(4)?,
            pool.select(
                self.original,
                apply_item_loss(self.original.form, policy),
                key,
            )?,
        ))
    }

    fn collect(&self, list: usize, pool: &mut Pool) -> Option<()> {
        let mut node = list.checked_add(leveled::ENTRIES)?;
        let mut shape = None;
        for _ in 0..MAX_ENTRIES {
            let link = read::<8>(node, 0)?;
            let entry = read::<12>(at_word(&link, 0)? as usize, 0)?;
            let form = at_word(&entry, 0)?;
            let count_and_level = at_word(&entry, 4)?;
            if at_word(&entry, 8)? != 0
                || leveled::is_list(read::<1>(form as usize, 4)?[0])
                || (count_and_level & 0xffff) != self.original.count.get()
                || shape.is_some_and(|first| first != count_and_level)
            {
                return None;
            }
            shape = Some(count_and_level);
            if form as usize != self.item
                && let Some((id, value)) = aid_candidate(form as usize)
                && value <= self.original.unit_value
                && same_family(self.item, form as usize) == Some(true)
            {
                pool.add(
                    form,
                    Stack {
                        form: id,
                        unit_value: value,
                        ..self.original
                    },
                )?;
            }
            node = at_word(&link, 4)? as usize;
            if node == 0 {
                return Some(());
            }
        }
        None
    }
}

// Inner None proves absence. Outer None means the recipe cannot prove a
// single origin, including a cycle that exhausts depth or entries.
fn roll_origin(
    list: usize,
    item: usize,
    depth: u8,
    remaining: &mut usize,
) -> Option<Option<usize>> {
    let child_depth = depth.checked_sub(1)?;
    let head = list.checked_add(leveled::ENTRIES)?;
    let mut node = head;
    let mut origin = None;
    loop {
        *remaining = remaining.checked_sub(1)?;
        let link = read::<8>(node, 0)?;
        let entry = at_word(&link, 0)? as usize;
        let next = at_word(&link, 4)? as usize;
        if entry == 0 {
            return (node == head && next == 0).then_some(None);
        }

        let row = read::<12>(entry, 0)?;
        let form = at_word(&row, 0)? as usize;
        let form_type = read::<1>(form, 4)?[0];
        let match_list = if form == item {
            Some(list)
        } else if leveled::is_list(form_type) {
            if form_type != leveled::FORM_TYPE {
                return None;
            }
            let leaf = roll_origin(form, item, child_depth, remaining)?;
            if leaf.is_some() && (at_word(&row, 4)? & 0xFFFF != 1 || at_word(&row, 8)? != 0) {
                return None;
            }
            leaf
        } else {
            None
        };

        if let Some(leaf) = match_list {
            if origin.is_some_and(|previous| previous != leaf) {
                return None;
            }
            origin = Some(leaf);
        }
        if next == 0 {
            break;
        }
        node = next;
    }

    if origin.is_some() {
        // Preserve the admission rules of flat substitution on every ancestor.
        let header = read::<0x14>(list, 0x30)?;
        if header[0x0D] & !3 != 0 || at_word(&header, 0x10)? != 0 {
            return None;
        }
    }
    Some(origin)
}

fn same_family(original: usize, alternative: usize) -> Option<bool> {
    if read::<1>(original, 0xBC)? != read::<1>(alternative, 0xBC)?
        || word(original, 0xA0)? != word(alternative, 0xA0)?
        || read::<8>(original, 0xC0)? != read::<8>(alternative, 0xC0)?
    {
        return Some(false);
    }
    let mut left = original.checked_add(0x40)?;
    let mut right = alternative.checked_add(0x40)?;
    for _ in 0..MAX_EFFECTS {
        let l = read::<8>(left, 0)?;
        let r = read::<8>(right, 0)?;
        if word(at_word(&l, 0)? as usize, 0x14)? != word(at_word(&r, 0)? as usize, 0x14)? {
            return Some(false);
        }
        left = at_word(&l, 4)? as usize;
        right = at_word(&r, 4)? as usize;
        if left == 0 || right == 0 {
            return Some(left == right);
        }
    }
    None
}

struct Pool {
    candidates: [Candidate; MAX_ENTRIES],
    pointers: [u32; MAX_ENTRIES],
    len: usize,
}

impl Default for Pool {
    fn default() -> Self {
        const UNUSED: Candidate = Candidate {
            stack: Stack {
                form: NonZeroU32::MIN,
                count: NonZeroU32::MIN,
                group: NonZeroU32::MIN,
                unit_value: 0,
            },
            weight: NonZeroU16::MIN,
        };
        Self {
            candidates: [UNUSED; MAX_ENTRIES],
            pointers: [0; MAX_ENTRIES],
            len: 0,
        }
    }
}

impl Pool {
    fn add(&mut self, pointer: u32, stack: Stack) -> Option<()> {
        match self.index(stack.form) {
            Ok(index) if self.pointers[index] == pointer => {
                let weight = &mut self.candidates[index].weight;
                *weight = NonZeroU16::new(weight.get().checked_add(1)?)?;
            }
            Ok(_) => return None,
            Err(index) if self.len < MAX_ENTRIES => {
                self.candidates.copy_within(index..self.len, index + 1);
                self.pointers.copy_within(index..self.len, index + 1);
                self.candidates[index] = Candidate {
                    stack,
                    weight: NonZeroU16::MIN,
                };
                self.pointers[index] = pointer;
                self.len += 1;
            }
            Err(_) => return None,
        }
        Some(())
    }

    fn index(&self, form: NonZeroU32) -> Result<usize, usize> {
        self.candidates[..self.len].binary_search_by_key(&form, |candidate| candidate.stack.form)
    }

    fn select(&self, original: Stack, policy: LootPolicy, key: RollKey) -> Option<u32> {
        let opportunity = Opportunity::Eligible(Slot {
            original,
            alternatives: &self.candidates[..self.len],
            kind: StackKind::Counted,
            minimum_count: 0,
        });
        let Decision::Substitute(selected) = policy.decide(opportunity, key) else {
            return None;
        };
        self.index(selected.form)
            .ok()
            .map(|index| self.pointers[index])
    }
}
