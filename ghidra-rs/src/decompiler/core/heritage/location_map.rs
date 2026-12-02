//! The containers of the heritage algorithm: which address ranges were heritaged and when
//! ([`LocationMap`]), the disjoint ranges of the current pass ([`TaskList`], [`MemRange`]) and the
//! work-list of the phi-node placement ([`PriorityQueue`]) (`heritage.hh`, `heritage.cc`).

use std::collections::BTreeMap;
use std::ops::Bound;

use crate::decompiler::core::address::Address;
use crate::decompiler::core::ir::BlockId;
use crate::decompiler::core::space_manager::AddrSpaceManager;

/// Label for the extent of an address range that has been heritaged (`LocationMap::SizePass`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SizePass {
    /// Size of the range in bytes.
    pub size: i32,
    /// The pass in which the range was heritaged.
    pub pass: i32,
}

/// How an added range intersected the ranges already in a [`LocationMap`] (the `intersect` code of
/// `LocationMap::add`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Intersect {
    /// Code 0: the only intersection is with a range from the same pass (or none).
    SamePass,
    /// Code 1: a partial intersection with something from an earlier pass.
    Partial,
    /// Code 2: the range is contained in a range from an earlier pass.
    Contained,
}

/// The element of a [`LocationMap`] that holds a range that was just added.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Added {
    /// The first address of the element.
    pub addr: Address,
    /// Its size and the pass it carries.
    pub extent: SizePass,
    /// How the added range intersected what was there.
    pub intersect: Intersect,
}

/// Map object for keeping track of which address ranges have been heritaged (`LocationMap`).
///
/// An address range is added with [`add`](Self::add), which includes the pass when it was entered;
/// [`find_pass`](Self::find_pass) says whether an address has been heritaged and in which pass.
#[derive(Clone, Debug, Default)]
pub struct LocationMap {
    themap: BTreeMap<Address, SizePass>,
}

impl LocationMap {
    /// The first key after `k`.
    fn next_key(&self, k: &Address) -> Option<Address> {
        self.themap.range((Bound::Excluded(*k), Bound::Unbounded)).next().map(|(k, _)| *k)
    }

    /// Update the map so that `(addr, size)` lies inside a single element and return that element
    /// (`add`). The element's pass is the smallest pass of any element it replaced.
    ///
    /// The search starts at the element *before* `lower_bound(addr)`, as in C++. When no key is
    /// below `addr` the first element is therefore stepped over if `addr` does not start inside
    /// it, so a range that overlaps only the first element from the left is not merged with it.
    pub fn add(&mut self, spaces: &AddrSpaceManager, addr: Address, size: i32, pass: i32) -> Added {
        let (mut addr, mut size, mut pass) = (addr, size, pass);
        let before = self.themap.range(..addr).next_back().map(|(k, _)| *k);
        let mut iter = match before {
            Some(k) => Some(k),
            None => self.themap.range(addr..).next().map(|(k, _)| *k),
        };
        if let Some(k) = iter {
            if addr.overlap(spaces, 0, &k, self.themap[&k].size).is_none() {
                iter = self.next_key(&k);
            }
        }
        let mut intersect = Intersect::SamePass;
        if let Some(k) = iter {
            let sp = self.themap[&k];
            if let Some(wh) = addr.overlap(spaces, 0, &k, sp.size) {
                if wh + size <= sp.size {
                    intersect = if sp.pass < pass { Intersect::Contained } else { Intersect::SamePass };
                    return Added { addr: k, extent: sp, intersect }; // Completely contained in previous element
                }
                addr = k;
                size += wh;
                if sp.pass < pass {
                    intersect = Intersect::Partial; // Partial overlap with old element
                    pass = sp.pass;
                }
                iter = self.next_key(&k);
                self.themap.remove(&k);
            }
        }
        while let Some(k) = iter {
            let sp = self.themap[&k];
            let Some(wh) = k.overlap(spaces, 0, &addr, size) else { break };
            if wh + sp.size > size {
                size = wh + sp.size;
            }
            if sp.pass < pass {
                intersect = Intersect::Partial;
                pass = sp.pass;
            }
            iter = self.next_key(&k);
            self.themap.remove(&k);
        }
        let extent = SizePass { size, pass };
        self.themap.insert(addr, extent);
        Added { addr, extent, intersect }
    }

    /// The first address of the element describing the range that contains `addr`, if it was
    /// heritaged (`find`).
    ///
    /// The candidate is the last key at or before `addr`, so the distance from it is never
    /// negative and needs no space (it cannot wrap).
    pub fn find(&self, addr: &Address) -> Option<Address> {
        let (k, sp) = self.themap.range(..=*addr).next_back()?; // First range before or equal to address
        Self::covers(k, sp, addr).then_some(*k)
    }

    fn covers(key: &Address, sp: &SizePass, addr: &Address) -> bool {
        key.space == addr.space && addr.offset - key.offset < sp.size as i64 as u64
    }

    /// The pass when the range containing `addr` was heritaged, or -1 if it was not
    /// (`findPass`).
    pub fn find_pass(&self, addr: &Address) -> i32 {
        match self.themap.range(..=*addr).next_back() {
            Some((k, sp)) if Self::covers(k, sp, addr) => sp.pass,
            _ => -1,
        }
    }

    /// The extent of the element that starts at `key`.
    pub fn get(&self, key: &Address) -> Option<SizePass> {
        self.themap.get(key).copied()
    }

    /// Remove the element that starts at `key` (`erase`).
    pub fn erase(&mut self, key: &Address) -> Option<SizePass> {
        self.themap.remove(key)
    }

    /// The heritaged ranges in address order (`begin`..`end`).
    pub fn iter(&self) -> impl Iterator<Item = (&Address, &SizePass)> {
        self.themap.iter()
    }

    /// Does the map hold no range?
    pub fn is_empty(&self) -> bool {
        self.themap.is_empty()
    }

    /// Clear the map of heritaged ranges (`clear`).
    pub fn clear(&mut self) {
        self.themap.clear();
    }
}

/// Properties of a single address range of a [`MemRange`].
pub mod mem_range_flags {
    /// The range covers addresses that have not been seen in previous passes.
    pub const NEW_ADDRESSES: u32 = 1;
    /// The range covers addresses that were seen in previous passes.
    pub const OLD_ADDRESSES: u32 = 2;
}

/// An address range to be processed (`MemRange`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemRange {
    /// Starting address of the range.
    pub addr: Address,
    /// Number of bytes in the range.
    pub size: i32,
    /// Property flags, see [`mem_range_flags`].
    pub flags: u32,
}

impl MemRange {
    /// A range with the given properties.
    pub fn new(addr: Address, size: i32, flags: u32) -> MemRange {
        MemRange { addr, size, flags }
    }

    /// Does this range cover addresses that have not been seen in previous passes?
    pub fn new_addresses(&self) -> bool {
        self.flags & mem_range_flags::NEW_ADDRESSES != 0
    }

    /// Does this range cover addresses that were seen in previous passes?
    pub fn old_addresses(&self) -> bool {
        self.flags & mem_range_flags::OLD_ADDRESSES != 0
    }

    /// Clear specific properties from the range (`clearProperty`).
    pub fn clear_property(&mut self, val: u32) {
        self.flags &= !val;
    }
}

/// A list of address ranges that need to be converted to SSA form (`TaskList`).
///
/// The disjoint list of ranges is built up and processed in a single pass. The container is fed
/// ranges that may overlap but are already in address order and takes the union of overlapping
/// ranges. An element is addressed by its index.
#[derive(Clone, Debug, Default)]
pub struct TaskList {
    tasklist: Vec<MemRange>,
}

impl TaskList {
    /// Add a range; the ranges fed in must be sorted (`add`). If the range intersects the last
    /// range of the list that range is extended to cover it and the properties are ORed in,
    /// otherwise the range becomes a new last element.
    pub fn add(&mut self, spaces: &AddrSpaceManager, addr: Address, size: i32, fl: u32) {
        if let Some(entry) = self.tasklist.last_mut() {
            if let Some(over) = addr.overlap(spaces, 0, &entry.addr, entry.size) {
                let relsize = size + over;
                if relsize > entry.size {
                    entry.size = relsize;
                }
                entry.flags |= fl;
                return;
            }
        }
        self.tasklist.push(MemRange::new(addr, size, fl));
    }

    /// Insert a range, which must be disjoint from the others, before position `pos`; returns
    /// the position of the new range (`insert`).
    pub fn insert(&mut self, pos: usize, addr: Address, size: i32, fl: u32) -> usize {
        self.tasklist.insert(pos, MemRange::new(addr, size, fl));
        pos
    }

    /// Remove the range at `pos` (`erase`).
    pub fn erase(&mut self, pos: usize) -> MemRange {
        self.tasklist.remove(pos)
    }

    /// The number of ranges.
    pub fn len(&self) -> usize {
        self.tasklist.len()
    }

    /// Is the list empty?
    pub fn is_empty(&self) -> bool {
        self.tasklist.is_empty()
    }

    /// The range at `pos`.
    pub fn get(&self, pos: usize) -> MemRange {
        self.tasklist[pos]
    }

    /// Replace the range at `pos`.
    pub fn set(&mut self, pos: usize, range: MemRange) {
        self.tasklist[pos] = range;
    }

    /// The ranges in order.
    pub fn iter(&self) -> impl Iterator<Item = &MemRange> {
        self.tasklist.iter()
    }

    /// Clear all ranges in the list (`clear`).
    pub fn clear(&mut self) {
        self.tasklist.clear();
    }
}

/// Priority queue for the phi-node (`MULTIEQUAL`) placement algorithm (`PriorityQueue`): a set of
/// stacks of blocks indexed by a priority (the depth in the dominator tree).
#[derive(Clone, Debug)]
pub struct PriorityQueue {
    queue: Vec<Vec<BlockId>>,
    curdepth: i32,
}

impl Default for PriorityQueue {
    fn default() -> Self {
        PriorityQueue { queue: Vec::new(), curdepth: -2 }
    }
}

impl PriorityQueue {
    /// Reset to an empty queue with room for priorities `0..=maxdepth` (`reset`).
    pub fn reset(&mut self, maxdepth: i32) {
        if self.curdepth == -1 && i64::from(maxdepth) == self.queue.len() as i64 - 1 {
            return; // Already reset
        }
        self.queue.clear();
        self.queue.resize(maxdepth as usize + 1, Vec::new());
        self.curdepth = -1;
    }

    /// Insert a block with the given priority (`insert`).
    pub fn insert(&mut self, bl: BlockId, depth: i32) {
        self.queue[depth as usize].push(bl);
        if depth > self.curdepth {
            self.curdepth = depth;
        }
    }

    /// Pop the block at the top of the highest priority non-empty stack (`extract`). Must not be
    /// called on an empty queue.
    pub fn extract(&mut self) -> Option<BlockId> {
        if self.curdepth < 0 {
            return None;
        }
        let res = self.queue[self.curdepth as usize].pop();
        while self.queue[self.curdepth as usize].is_empty() {
            self.curdepth -= 1;
            if self.curdepth < 0 {
                break;
            }
        }
        res
    }

    /// Is the queue empty (`empty`)?
    pub fn is_empty(&self) -> bool {
        self.curdepth == -1
    }
}
