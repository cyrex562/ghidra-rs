//! The interval map container of `rangemap.hh`.
//!
//! C++ `rangemap<recordtype>` stores records that occupy possibly overlapping intervals of a
//! linear domain, as a multiset of disjoint *sub-ranges* (the common refinement of every
//! record's interval) that each point at their record, plus a list that owns the records.
//! This port keeps the sub-range multiset and its zip/unzip/insert/erase algorithms exactly, but
//! the records themselves are owned elsewhere (the symbol table's arenas): the map is an index
//! from a record id `K` to its interval and sub-sort key.
//!
//! # Ordering
//!
//! Sub-ranges are ordered by `(last, subsort)`. C++ leaves the order of sub-ranges with equal
//! keys to `std::multiset::insert`; here it is defined: among records with equal
//! `(last, subsort)` the *most recently inserted record sorts first*. The record "list" of the
//! C++ class (`begin_list`/`end_list`) is the order of each record's final sub-range, and is
//! reproduced by [`RangeMap::records`].
//!
//! # Deviations
//!
//! When a record is erased, C++ asks only the *first* record of the following partition whether it
//! starts right after the erased interval; if a later record of that partition does, the
//! partitions are merged and that record is stretched back over the merged partition. The port
//! asks every record of the partition.
//!
//! When the interval of a new record ends exactly at the end of an existing sub-range, the C++
//! `insert` leaves its sub-range in place (`break`) but then falls into the trailing
//! `if (f <= b)` and inserts the same sub-range a second time. The port returns instead, so each
//! record has exactly one sub-range per partition. The duplicate is invisible to every caller
//! except by repeating a record in an iteration.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::ops::Bound;

/// An element of the linear domain of a [`RangeMap`]: ordered, with a successor and predecessor
/// that wrap at the ends of the domain like C++ unsigned arithmetic.
pub trait LineType: Copy + Ord + std::fmt::Debug {
    /// `i + 1`.
    fn succ(self) -> Self;
    /// `i - 1`.
    fn pred(self) -> Self;
}

impl LineType for u64 {
    fn succ(self) -> Self {
        self.wrapping_add(1)
    }
    fn pred(self) -> Self {
        self.wrapping_sub(1)
    }
}

impl LineType for u128 {
    fn succ(self) -> Self {
        self.wrapping_add(1)
    }
    fn pred(self) -> Self {
        self.wrapping_sub(1)
    }
}

/// How overlapping records at one point are sub-sorted (`subsorttype`).
pub trait Subsort: Copy + Ord + std::fmt::Debug {
    /// The earliest possible sub-sort (`subsorttype(false)`).
    const MIN: Self;
    /// The latest possible sub-sort (`subsorttype(true)`).
    const MAX: Self;
}

impl Subsort for () {
    const MIN: Self = ();
    const MAX: Self = ();
}

type Key<L, S> = (L, S, u64);

#[derive(Clone, Copy, Debug)]
struct Part<L, K> {
    /// Start of the disjoint sub-range (the key holds its end).
    first: L,
    /// Start of the full range occupied by the record.
    a: L,
    /// End of the full range occupied by the record.
    b: L,
    rec: K,
}

#[derive(Clone, Copy, Debug)]
struct RecInfo<L, S> {
    a: L,
    b: L,
    sub: S,
    tie: u64,
}

/// An interval map from a linear domain `L` to records identified by `K`.
#[derive(Clone, Debug)]
pub struct RangeMap<L: LineType, S: Subsort, K: Copy + Eq + Hash> {
    tree: BTreeMap<Key<L, S>, Part<L, K>>,
    order: BTreeMap<Key<L, S>, K>,
    info: HashMap<K, RecInfo<L, S>>,
    serial: u64,
}

impl<L: LineType, S: Subsort, K: Copy + Eq + Hash> Default for RangeMap<L, S, K> {
    fn default() -> Self {
        RangeMap { tree: BTreeMap::new(), order: BTreeMap::new(), info: HashMap::new(), serial: 0 }
    }
}

impl<L: LineType, S: Subsort, K: Copy + Eq + Hash> RangeMap<L, S, K> {
    /// An empty map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Does the map hold no records (`empty`)?
    pub fn is_empty(&self) -> bool {
        self.info.is_empty()
    }

    /// The number of records.
    pub fn len(&self) -> usize {
        self.info.len()
    }

    /// Remove every record (`clear`).
    pub fn clear(&mut self) {
        self.tree.clear();
        self.order.clear();
        self.info.clear();
    }

    /// Is `rec` in the map?
    pub fn contains(&self, rec: K) -> bool {
        self.info.contains_key(&rec)
    }

    /// The records in "list" order: by the end of the record's interval, then sub-sort, then
    /// most recent first (`begin_list`..`end_list`).
    pub fn records(&self) -> impl Iterator<Item = K> + '_ {
        self.order.values().copied()
    }

    /// First sub-range key at or after `(last, MIN)`: `tree.lower_bound(AddrRange(last))`.
    fn lower_bound(&self, last: L) -> Option<Key<L, S>> {
        self.tree.range((last, S::MIN, 0u64)..).next().map(|(k, _)| *k)
    }

    /// The key following `key` in the tree.
    fn next_key(&self, key: Key<L, S>) -> Option<Key<L, S>> {
        self.tree.range((Bound::Excluded(key), Bound::Unbounded)).next().map(|(k, _)| *k)
    }

    /// Remove the partition boundary after `i` (`zip`): sub-ranges ending at `i` go away and
    /// those starting at `i + 1` are extended back to cover them.
    fn zip(&mut self, i: L, start: Option<Key<L, S>>) {
        let Some(start) = start else { return };
        let f = self.tree[&start].first;
        let doomed: Vec<Key<L, S>> =
            self.tree.range(start..).take_while(|(k, _)| k.0 == i).map(|(k, _)| *k).collect();
        for k in doomed {
            self.tree.remove(&k);
        }
        let i1 = i.succ();
        for (_, p) in self.tree.range_mut(start..) {
            if p.first != i1 {
                break;
            }
            p.first = f;
        }
    }

    /// Insert a partition boundary after `i` (`unzip`): every sub-range that contains `i` is
    /// split into one ending at `i` and one starting at `i + 1`.
    fn unzip(&mut self, i: L, start: Key<L, S>) {
        if start.0 == i {
            return;
        }
        let plus1 = i.succ();
        let keys: Vec<Key<L, S>> = self
            .tree
            .range(start..)
            .take_while(|(_, p)| p.first <= i)
            .map(|(k, _)| *k)
            .collect();
        for k in keys {
            let p = self.tree.get_mut(&k).expect("key was just listed");
            let f = p.first;
            p.first = plus1;
            let (a, b, rec) = (p.a, p.b, p.rec);
            self.tree.insert((i, k.1, k.2), Part { first: f, a, b, rec });
        }
    }

    /// Insert a record occupying `[a, b]` (inclusive) with the given sub-sort (`insert`).
    ///
    /// `rec` must not already be in the map.
    pub fn insert(&mut self, rec: K, a: L, b: L, sub: S) {
        debug_assert!(!self.info.contains_key(&rec), "record inserted twice");
        self.serial += 1;
        let tie = u64::MAX - self.serial;
        self.info.insert(rec, RecInfo { a, b, sub, tie });
        self.order.insert((b, sub, tie), rec);

        let mut f = a;
        let low = self.lower_bound(f);
        if let Some(lk) = low {
            if self.tree[&lk].first < f {
                self.unzip(f.pred(), lk); // Left boundary refines an existing partition
            }
        }
        let mut cur = low;
        while let Some(lk) = cur {
            let pf = self.tree[&lk].first;
            if pf > b {
                break;
            }
            let pl = lk.0;
            if f <= pl {
                if f < pf {
                    self.tree.insert((pf.pred(), sub, tie), Part { first: f, a, b, rec });
                    f = pf;
                }
                if pl <= b {
                    self.tree.insert((pl, sub, tie), Part { first: f, a, b, rec });
                    if pl == b {
                        return; // The whole interval is in
                    }
                    f = pl.succ();
                } else {
                    // b < pl: everything left fits, but the partition must be refined
                    self.unzip(b, lk);
                    break;
                }
            }
            cur = self.next_key(lk);
        }
        if f <= b {
            self.tree.insert((b, sub, tie), Part { first: f, a, b, rec });
        }
    }

    /// Remove a record (`erase`). Returns `false` if it was not in the map.
    pub fn erase(&mut self, rec: K) -> bool {
        let Some(info) = self.info.remove(&rec) else { return false };
        let (a, b) = (info.a, info.b);
        self.order.remove(&(b, info.sub, info.tie));
        let mut leftsew = true;
        let mut rightsew = true;
        let mut rightoverlap = false;
        let mut leftoverlap = false;
        let low = self.lower_bound(a);
        let aminus1 = a.pred();
        {
            let before: Box<dyn Iterator<Item = (&Key<L, S>, &Part<L, K>)>> = match low {
                Some(lk) => Box::new(self.tree.range(..lk).rev()),
                None => Box::new(self.tree.iter().rev()),
            };
            for (k, p) in before {
                if k.0 != aminus1 {
                    break;
                }
                if p.b == aminus1 {
                    leftsew = false; // Still a split between a-1 and a
                    break;
                }
            }
        }
        let mut cur = low;
        while let Some(k) = cur {
            let p = self.tree[&k];
            let next = self.next_key(k);
            if p.rec == rec {
                self.tree.remove(&k);
            } else {
                if p.a < a {
                    leftoverlap = true; // a splits somebody else
                } else if p.a == a {
                    leftsew = false; // Somebody else splits at a
                }
                if b < p.b {
                    rightoverlap = true; // b splits somebody else
                } else if p.b == b {
                    rightsew = false; // Somebody else splits at b
                }
            }
            cur = next;
            match cur {
                Some(nk) if self.tree[&nk].first <= b => {}
                _ => break,
            }
        }
        if let Some(nk) = cur {
            // C++ looks only at the first record of the next partition; a second record that
            // starts at b + 1 would then be stretched back over the merged partition.
            let next_first = self.tree[&nk].first;
            let starts_at_b_plus_1 = self
                .tree
                .range(nk..)
                .take_while(|(k, p)| k.0 == nk.0 && p.first == next_first)
                .any(|(_, p)| p.a.pred() == b);
            if starts_at_b_plus_1 {
                rightsew = false;
            }
        }
        if leftsew && leftoverlap {
            let lb = self.lower_bound(aminus1);
            self.zip(aminus1, lb);
        }
        if rightsew && rightoverlap {
            let lb = self.lower_bound(b);
            self.zip(b, lb);
        }
        true
    }

    /// The records whose interval contains `point`, in sub-sort order, restricted to sub-sorts
    /// between `sub1` (which only matters when the point is the last byte of its sub-range, as
    /// in C++) and `sub2` inclusive (`find(point, sub1, sub2)`).
    pub fn find_between(
        &self,
        point: L,
        sub1: S,
        sub2: S,
    ) -> impl DoubleEndedIterator<Item = K> + '_ {
        let start = self.tree.range((point, sub1, 0u64)..).next();
        let range = match start {
            Some((k, p)) if p.first <= point => {
                let end = (k.0, sub2, u64::MAX);
                if *k <= end {
                    Some((*k, end))
                } else {
                    None
                }
            }
            _ => None,
        };
        range.into_iter().flat_map(move |(s, e)| self.tree.range(s..=e).map(|(_, p)| p.rec))
    }

    /// Every record whose interval contains `point`, in sub-sort order (`find(point)`).
    pub fn find(&self, point: L) -> impl DoubleEndedIterator<Item = K> + '_ {
        self.find_between(point, S::MIN, S::MAX)
    }

    /// A record of the first sub-range that overlaps `[point, end]`, if any
    /// (`find_overlap`).
    pub fn find_overlap(&self, point: L, end: L) -> Option<K> {
        let (_, p) = self.tree.range((point, S::MIN, 0u64)..).next()?;
        if p.first <= end {
            Some(p.rec)
        } else {
            None
        }
    }

    /// Number of sub-ranges (for tests of the partition invariants).
    #[cfg(test)]
    pub(crate) fn num_parts(&self) -> usize {
        self.tree.len()
    }

    /// Check that the sub-ranges are the common refinement of the records (for tests): each
    /// sub-range's record covers it, sub-ranges of a record tile its interval exactly, and
    /// every pair of sub-ranges is equal or disjoint.
    #[cfg(test)]
    pub(crate) fn check_invariants(&self) {
        let mut per_rec: HashMap<K, Vec<(L, L)>> = HashMap::new();
        for (k, p) in &self.tree {
            assert!(p.first <= k.0, "inverted sub-range");
            let info = &self.info[&p.rec];
            assert!(info.a <= p.first && k.0 <= info.b, "sub-range outside its record");
            per_rec.entry(p.rec).or_default().push((p.first, k.0));
        }
        for (rec, mut v) in per_rec {
            v.sort();
            let info = &self.info[&rec];
            assert_eq!(v[0].0, info.a, "record not covered from its start");
            assert_eq!(v.last().unwrap().1, info.b, "record not covered to its end");
            for w in v.windows(2) {
                assert!(w[0].1.succ() == w[1].0, "gap or overlap inside a record");
            }
        }
        let mut distinct: Vec<(L, L)> = self.tree.iter().map(|(k, p)| (p.first, k.0)).collect();
        distinct.sort();
        distinct.dedup();
        for w in distinct.windows(2) {
            assert!(w[0].1 < w[1].0, "partially overlapping sub-ranges");
        }
        assert_eq!(self.order.len(), self.info.len());
    }
}
