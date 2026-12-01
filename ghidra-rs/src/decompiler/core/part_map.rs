//! A partition map: a value for every point of a linear space, changing at split points
//! (`partmap.hh`).
//!
//! The map holds an ordered set of *split points*, each with the value that applies from that
//! point up to (not including) the next split point, plus a *default* value for everything before
//! the first split point. C++ `partmap<_linetype,_valuetype>` is a thin wrapper over `std::map`;
//! so is this one, over [`BTreeMap`].
//!
//! New split points are created by [`PartMap::split`], which copies the value that was in effect.
//! "Copy" is `V::clone`, so a value type that must not duplicate everything (the context
//! database's `FreeArray` zeroes its "explicitly set" mask) implements `Clone` accordingly.

use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
use std::ops::Bound;

/// The result of [`PartMap::bounds`]: the value at a point and the split points around it.
#[derive(Debug)]
pub struct Bounds<'a, K, V> {
    /// The value in effect at the point.
    pub value: &'a V,
    /// The split point at or before the point, or `None` if the point precedes every split
    /// point (the default value applies).
    pub before: Option<&'a K>,
    /// The first split point after the point, or `None` if there is none.
    pub after: Option<&'a K>,
}

/// A partition of a linear space into ranges with a value each (`partmap`).
#[derive(Clone, Debug)]
pub struct PartMap<K: Ord + Clone, V: Clone> {
    database: BTreeMap<K, V>,
    default_value: V,
}

impl<K: Ord + Clone, V: Clone> PartMap<K, V> {
    /// An empty map whose default value is `default_value`.
    pub fn new(default_value: V) -> Self {
        PartMap { database: BTreeMap::new(), default_value }
    }

    /// The value at a point: that of the last split point at or before it, or the default
    /// (`getValue`).
    pub fn get_value(&self, pnt: &K) -> &V {
        self.database
            .range::<K, _>((Bound::Unbounded, Bound::Included(pnt)))
            .next_back()
            .map_or(&self.default_value, |(_, v)| v)
    }

    /// The value at a point together with its neighbouring split points (`bounds`).
    pub fn bounds(&self, pnt: &K) -> Bounds<'_, K, V> {
        let before = self
            .database
            .range::<K, _>((Bound::Unbounded, Bound::Included(pnt)))
            .next_back();
        let after = self
            .database
            .range::<K, _>((Bound::Excluded(pnt), Bound::Unbounded))
            .next()
            .map(|(k, _)| k);
        match before {
            Some((k, v)) => Bounds { value: v, before: Some(k), after },
            None => Bounds { value: &self.default_value, before: None, after },
        }
    }

    /// Introduce a split point at `pnt` and return its value (`split`). If there is no split
    /// point there already, the new one starts as a copy of the value in effect.
    pub fn split(&mut self, pnt: &K) -> &mut V {
        let init = if self.database.contains_key(pnt) {
            None
        } else {
            Some(self.get_value(pnt).clone())
        };
        match self.database.entry(pnt.clone()) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => e.insert(init.unwrap_or_else(|| self.default_value.clone())),
        }
    }

    /// The default value, in effect before the first split point (`defaultValue`).
    pub fn default_value(&self) -> &V {
        &self.default_value
    }

    /// Mutable access to the default value.
    pub fn default_value_mut(&mut self) -> &mut V {
        &mut self.default_value
    }

    /// Make `[pnt1, pnt2)` a single range with one value and return that value
    /// (`clearRange`): both points become split points and every split point strictly between
    /// them is removed. The value is that of the range's first split point.
    pub fn clear_range(&mut self, pnt1: &K, pnt2: &K) -> &mut V {
        self.split(pnt1);
        self.split(pnt2);
        if pnt1 < pnt2 {
            let inner: Vec<K> = self
                .database
                .range::<K, _>((Bound::Excluded(pnt1), Bound::Excluded(pnt2)))
                .map(|(k, _)| k.clone())
                .collect();
            for k in inner {
                self.database.remove(&k);
            }
        }
        self.split(pnt1)
    }

    /// All split points with their values, in order (`begin()`..`end()`).
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.database.iter()
    }

    /// The split points at or after `pnt` (`begin(pnt)`..`end()`).
    pub fn iter_from(&self, pnt: &K) -> impl Iterator<Item = (&K, &V)> {
        self.database.range::<K, _>((Bound::Included(pnt), Bound::Unbounded))
    }

    /// Mutable iteration over the split points at or after `pnt`.
    pub fn iter_from_mut(&mut self, pnt: &K) -> impl Iterator<Item = (&K, &mut V)> {
        self.database.range_mut::<K, _>((Bound::Included(pnt), Bound::Unbounded))
    }

    /// Mutable iteration over the split points in `[from, to)`, or to the end if `to` is
    /// `None`. A range with `to` before `from` is empty.
    pub fn iter_range_mut(
        &mut self,
        from: &K,
        to: Option<&K>,
    ) -> impl Iterator<Item = (&K, &mut V)> {
        let end = match to {
            Some(t) if t >= from => Bound::Excluded(t),
            Some(_) => Bound::Excluded(from),
            None => Bound::Unbounded,
        };
        // `Included(from)..Excluded(from)` is the empty range and does not panic.
        self.database.range_mut::<K, _>((Bound::Included(from), end))
    }

    /// Remove all split points (`clear`); the default value is kept.
    pub fn clear(&mut self) {
        self.database.clear();
    }

    /// `true` if there are no split points (`empty`).
    pub fn is_empty(&self) -> bool {
        self.database.is_empty()
    }

    /// The number of split points.
    pub fn len(&self) -> usize {
        self.database.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The commented-out `main` at the bottom of `partmap.hh`.
    #[test]
    fn header_example() {
        let mut data: PartMap<i32, u32> = PartMap::new(0);
        *data.split(&5) = 5;
        *data.split(&2) = 2;
        *data.split(&3) = 4;
        *data.split(&3) = 3;
        assert_eq!(*data.get_value(&6), 5);
        assert_eq!(*data.get_value(&8), 5);
        assert_eq!(*data.get_value(&4), 3);
        assert_eq!(*data.get_value(&1), 0);
        let vals: Vec<u32> = data.iter_from(&3).map(|(_, v)| *v).collect();
        assert_eq!(vals, vec![3, 5]);
    }

    #[test]
    fn split_copies_the_value_in_effect() {
        let mut m: PartMap<i32, String> = PartMap::new("dflt".to_string());
        assert_eq!(m.split(&10), "dflt"); // copy of the default
        m.split(&10).push('!');
        assert_eq!(m.split(&20), "dflt!"); // copy of the previous split value
        assert_eq!(m.split(&5), "dflt"); // before everything: copy of the default
        assert_eq!(m.len(), 3);
        assert!(!m.is_empty());
        assert_eq!(m.split(&10), "dflt!"); // existing point: no change
        assert_eq!(m.len(), 3);
    }

    #[test]
    fn bounds_cases() {
        let mut m: PartMap<i32, u32> = PartMap::new(7);
        let b = m.bounds(&3);
        assert_eq!((*b.value, b.before, b.after), (7, None, None));
        *m.split(&10) = 1;
        *m.split(&20) = 2;
        let b = m.bounds(&5); // no lower bound
        assert_eq!((*b.value, b.before, b.after), (7, None, Some(&10)));
        let b = m.bounds(&10); // exactly on a split point
        assert_eq!((*b.value, b.before, b.after), (1, Some(&10), Some(&20)));
        let b = m.bounds(&15);
        assert_eq!((*b.value, b.before, b.after), (1, Some(&10), Some(&20)));
        let b = m.bounds(&25); // no upper bound
        assert_eq!((*b.value, b.before, b.after), (2, Some(&20), None));
    }

    #[test]
    fn clear_range_collapses_interior_points() {
        let mut m: PartMap<i32, u32> = PartMap::new(0);
        for (k, v) in [(10, 1), (20, 2), (30, 3), (40, 4), (50, 5)] {
            *m.split(&k) = v;
        }
        *m.clear_range(&20, &40) = 99;
        let pts: Vec<(i32, u32)> = m.iter().map(|(k, v)| (*k, *v)).collect();
        assert_eq!(pts, vec![(10, 1), (20, 99), (40, 4), (50, 5)]);
        assert_eq!(*m.get_value(&35), 99);

        // Endpoints that are not split points yet are created from the value in effect.
        let mut m: PartMap<i32, u32> = PartMap::new(0);
        *m.split(&10) = 1;
        *m.clear_range(&15, &25) = 8;
        let pts: Vec<(i32, u32)> = m.iter().map(|(k, v)| (*k, *v)).collect();
        assert_eq!(pts, vec![(10, 1), (15, 8), (25, 1)]);
    }

    #[test]
    fn mutable_range_iteration() {
        let mut m: PartMap<i32, u32> = PartMap::new(0);
        for k in [1, 2, 3, 4, 5] {
            *m.split(&k) = k as u32;
        }
        for (_, v) in m.iter_range_mut(&2, Some(&4)) {
            *v += 100;
        }
        assert_eq!(m.iter().map(|(_, v)| *v).collect::<Vec<_>>(), vec![1, 102, 103, 4, 5]);
        for (_, v) in m.iter_range_mut(&4, None) {
            *v = 0;
        }
        assert_eq!(m.iter().map(|(_, v)| *v).collect::<Vec<_>>(), vec![1, 102, 103, 0, 0]);
        // empty and inverted ranges
        assert_eq!(m.iter_range_mut(&3, Some(&3)).count(), 0);
        assert_eq!(m.iter_range_mut(&4, Some(&2)).count(), 0);
        for (_, v) in m.iter_from_mut(&5) {
            *v = 9;
        }
        assert_eq!(*m.get_value(&5), 9);
    }

    #[test]
    fn clear_keeps_default() {
        let mut m: PartMap<i32, u32> = PartMap::new(3);
        *m.split(&1) = 1;
        m.clear();
        assert!(m.is_empty());
        assert_eq!(*m.get_value(&1), 3);
        *m.default_value_mut() = 4;
        assert_eq!(*m.default_value(), 4);
    }
}
