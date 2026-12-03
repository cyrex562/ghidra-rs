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
//! Sub-ranges are ordered by `(last, subsort)`. Where the keys of several sub-ranges are equal
//! the order is whatever `std::multiset::insert` produced, and the port reproduces that exactly
//! (libstdc++ and MSVC agree):
//!
//! * `insert(hint, x)` puts `x` before every existing equal element (at the lower bound), also
//!   when the hint is smaller than `x` and not adjacent to the insertion point, where libstdc++
//!   would use the upper bound (the stock goldens show the lower bound). `rangemap::insert` uses
//!   a hint for every piece that coincides with an existing partition, so an equal record
//!   inserted over an existing identical range sorts *before* it (newest first).
//! * `insert(x)` without a hint, which `rangemap::insert` uses for the trailing piece that lies
//!   in no existing partition, puts `x` at the upper bound: *after* every equal element. This is
//!   the case when the new interval ends strictly inside an existing partition (which `unzip`
//!   splits) or in a gap: the older record then sorts first.
//!
//! The sub-range tie component implements that: each piece takes a tie below or above the
//! equal-key group it joins.
//!
//! The record "list" of the C++ class (`begin_list`/`end_list`) is a linked list into which
//! `insert` splices the new record immediately *before* the record of the first sub-range whose key
//! is not less than `(b, subsort)` of the new record, and which is never re-sorted afterwards. It is
//! therefore not the records sorted by their own `(b, subsort)`: the sub-range found may be a
//! partial piece of a record that ends further on, and the new record then lands after records
//! whose keys are greater than its own. The port keeps that list ([`RangeMap::records`]) with the
//! same splice, since the order of the declarations of a function's locals is the order of this
//! list.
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

/// Starting tie component of a fresh equal-key group, and the gap between neighbours.
const TIE_MID: u64 = 1 << 63;
const TIE_STEP: u64 = 1 << 20;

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
struct RecInfo<L> {
    a: L,
    b: L,
}

/// The neighbours of a record in the record list.
#[derive(Clone, Copy, Debug)]
struct Links<K> {
    prev: Option<K>,
    next: Option<K>,
}

/// An interval map from a linear domain `L` to records identified by `K`.
#[derive(Clone, Debug)]
pub struct RangeMap<L: LineType, S: Subsort, K: Copy + Eq + Hash> {
    tree: BTreeMap<Key<L, S>, Part<L, K>>,
    /// The record list, front to back (`record`).
    links: HashMap<K, Links<K>>,
    head: Option<K>,
    tail: Option<K>,
    info: HashMap<K, RecInfo<L>>,
}

impl<L: LineType, S: Subsort, K: Copy + Eq + Hash> Default for RangeMap<L, S, K> {
    fn default() -> Self {
        RangeMap { tree: BTreeMap::new(), links: HashMap::new(), head: None, tail: None, info: HashMap::new() }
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
        self.links.clear();
        self.head = None;
        self.tail = None;
        self.info.clear();
    }

    /// Is `rec` in the map?
    pub fn contains(&self, rec: K) -> bool {
        self.info.contains_key(&rec)
    }

    /// The records in "list" order (`begin_list`..`end_list`): each record was spliced in before
    /// the record of the first sub-range not less than its own `(end, sub-sort)`.
    pub fn records(&self) -> impl Iterator<Item = K> + '_ {
        std::iter::successors(self.head, move |k| self.links[k].next)
    }

    /// Put `rec` into the record list immediately before `spot` (at the end for `None`).
    fn splice_before(&mut self, rec: K, spot: Option<K>) {
        let prev = match spot {
            Some(s) => self.links[&s].prev,
            None => self.tail,
        };
        self.links.insert(rec, Links { prev, next: spot });
        match prev {
            Some(p) => self.links.get_mut(&p).expect("listed record").next = Some(rec),
            None => self.head = Some(rec),
        }
        match spot {
            Some(s) => self.links.get_mut(&s).expect("listed record").prev = Some(rec),
            None => self.tail = Some(rec),
        }
    }

    /// Take `rec` out of the record list.
    fn unlink(&mut self, rec: K) {
        let Some(l) = self.links.remove(&rec) else { return };
        match l.prev {
            Some(p) => self.links.get_mut(&p).expect("listed record").next = l.next,
            None => self.head = l.next,
        }
        match l.next {
            Some(n) => self.links.get_mut(&n).expect("listed record").prev = l.prev,
            None => self.tail = l.prev,
        }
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
        self.info.insert(rec, RecInfo { a, b });

        let mut f = a;
        let low = self.lower_bound(f);
        if let Some(lk) = low {
            if self.tree[&lk].first < f {
                self.unzip(f.pred(), lk); // Left boundary refines an existing partition
            }
        }
        // Where does the new record go in the full list: before the record of the first sub-range
        // not less than (b, sub)
        let spot = self.tree.range((b, sub, 0u64)..).next().map(|(_, p)| p.rec);
        self.splice_before(rec, spot);
        let mut cur = low;
        while let Some(lk) = cur {
            let pf = self.tree[&lk].first;
            if pf > b {
                break;
            }
            let pl = lk.0;
            if f <= pl {
                if f < pf {
                    let t = self.lower_tie(pf.pred(), sub);
                    self.tree.insert((pf.pred(), sub, t), Part { first: f, a, b, rec });
                    f = pf;
                }
                if pl <= b {
                    let t = self.lower_tie(pl, sub);
                    self.tree.insert((pl, sub, t), Part { first: f, a, b, rec });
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
            let t = self.upper_tie(b, sub);
            self.tree.insert((b, sub, t), Part { first: f, a, b, rec });
        }
    }

    /// Tie component placing a new element after every element with key `(last, sub)`
    /// (`multiset::insert(x)`, the upper bound).
    fn upper_tie(&self, last: L, sub: S) -> u64 {
        match self.tree.range((last, sub, 0u64)..=(last, sub, u64::MAX)).next_back() {
            Some((k, _)) => k.2 + TIE_STEP,
            None => TIE_MID,
        }
    }

    /// Tie component placing a new element before every element with key `(last, sub)`: what
    /// `multiset::insert(hint, x)` does in `rangemap::insert`, whether or not the hint is adjacent
    /// to the insertion point.
    ///
    /// A hint that is smaller than the key and not adjacent (the element after it is smaller too)
    /// is the one case the C++ standard leaves to the library. libstdc++ then inserts at the upper
    /// bound (after the equal elements); the order of the declarations of registers that share a
    /// piece of storage in the stock goldens (`14001a7d0`, `140017db0`, `140022720` of
    /// `pe/funcs-O0.exe`) is that of the lower bound.
    fn lower_tie(&self, last: L, sub: S) -> u64 {
        match self.tree.range((last, sub, 0u64)..=(last, sub, u64::MAX)).next() {
            Some((k, _)) => k.2 - TIE_STEP,
            None => TIE_MID,
        }
    }

    /// Remove a record (`erase`). Returns `false` if it was not in the map.
    pub fn erase(&mut self, rec: K) -> bool {
        let Some(info) = self.info.remove(&rec) else { return false };
        let (a, b) = (info.a, info.b);
        self.unlink(rec);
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

    /// First sub-range after `point` that does not contain it (`find_end`).
    fn find_end(&self, point: L) -> Option<Key<L, S>> {
        let iter = self
            .tree
            .range((Bound::Excluded((point, S::MAX, u64::MAX)), Bound::Unbounded))
            .next()
            .map(|(k, p)| (*k, p.first))?;
        if point < iter.1 {
            return Some(iter.0);
        }
        // `point` is inside this sub-range: the first sub-range after the containing one
        self.tree
            .range((Bound::Excluded(((iter.0).0, S::MAX, u64::MAX)), Bound::Unbounded))
            .next()
            .map(|(k, _)| *k)
    }

    /// The records of the sub-ranges from the first one that belongs to a record that begins after
    /// `point`, in sub-range order to the end of the map (`find_first_after` and the `++iter` that
    /// follows it). The records of the sub-ranges that follow the first are not tested.
    pub fn find_first_after(&self, point: L) -> impl Iterator<Item = K> + '_ {
        let mut cur = self.find_end(point);
        let start = loop {
            let Some(k) = cur else { break None };
            if point < self.tree[&k].a {
                break Some(k); // skip records whose full range contains point (a <= point)
            }
            cur = self.next_key(k);
        };
        start.into_iter().flat_map(move |k| self.tree.range(k..).map(|(_, p)| p.rec))
    }

    /// The records of the sub-ranges from the last one that belongs to a record that ends before
    /// `point`, backward in sub-range order to the start of the map (`find_last_before` and the
    /// `--iter` that follows it). The records of the sub-ranges that precede the first are not
    /// tested.
    pub fn find_last_before(&self, point: L) -> impl Iterator<Item = K> + '_ {
        let begin = self.tree.range((point, S::MIN, 0u64)..).next().map(|(k, _)| *k);
        let before: Box<dyn Iterator<Item = (&Key<L, S>, &Part<L, K>)> + '_> = match begin {
            Some(k) => Box::new(self.tree.range(..k).rev()),
            None => Box::new(self.tree.iter().rev()),
        };
        let mut before = before;
        let start = before.find(|(_, p)| p.b < point).map(|(k, _)| *k);
        start.into_iter().flat_map(move |k| self.tree.range(..=k).rev().map(|(_, p)| p.rec))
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
        assert_eq!(self.links.len(), self.info.len());
    }
}
