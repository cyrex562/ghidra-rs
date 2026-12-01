use crate::program::model::address::{
    Address, BoxedAddressIterator, AddressIteratorAdapter, AddressRange, AddressRangeIterator,
    AddressRangeIteratorAdapter, EmptyAddressIterator, EmptyAddressRangeIterator,
};
use crate::program::model::listing::Program;

/// Read-only view of an address set.
///
/// This mirrors Ghidra's `AddressSetView` contract.
pub trait AddressSetView {
    fn contains(&self, address: &Address) -> bool;
    fn contains_range(&self, start: &Address, end: &Address) -> bool;
    fn contains_set(&self, set: &dyn AddressSetView) -> bool;
    fn is_empty(&self) -> bool;
    fn min_address(&self) -> Option<Address>;
    fn max_address(&self) -> Option<Address>;
    fn num_address_ranges(&self) -> usize;
    fn address_ranges(&self) -> Box<dyn AddressRangeIterator>;
    fn address_ranges_ordered(&self, forward: bool) -> Box<dyn AddressRangeIterator>;
    fn address_ranges_from(&self, start: &Address, forward: bool) -> Box<dyn AddressRangeIterator>;
    fn num_addresses(&self) -> u64;
    fn addresses(&self, forward: bool) -> BoxedAddressIterator;
    fn addresses_from(&self, start: &Address, forward: bool) -> BoxedAddressIterator;
    fn intersects_set(&self, set: &dyn AddressSetView) -> bool;
    fn intersects_range(&self, start: &Address, end: &Address) -> bool;
    fn intersect(&self, set: &dyn AddressSetView) -> AddressSet;
    fn intersect_range(&self, start: &Address, end: &Address) -> AddressSet;
    fn union(&self, set: &dyn AddressSetView) -> AddressSet;
    fn subtract(&self, set: &dyn AddressSetView) -> AddressSet;
    fn xor(&self, set: &dyn AddressSetView) -> AddressSet;
    fn has_same_addresses(&self, set: &dyn AddressSetView) -> bool;
    fn first_range(&self) -> Option<AddressRange>;
    fn last_range(&self) -> Option<AddressRange>;
    fn range_containing(&self, address: &Address) -> Option<AddressRange>;
    fn find_first_address_in_common(&self, set: &dyn AddressSetView) -> Option<Address>;
}

/// Normalized set of addresses represented as sorted, non-overlapping ranges.
///
/// This mirrors Ghidra's `AddressSet` public behavior without using the Java
/// red-black-tree storage strategy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AddressSet {
    ranges: Vec<AddressRange>,
}

impl AddressSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_range(range: AddressRange) -> Self {
        let mut set = Self::new();
        set.add_range_object(&range);
        set
    }

    pub fn from_start_end(start: Address, end: Address) -> Self {
        let mut set = Self::new();
        set.add_range(&start, &end);
        set
    }

    pub fn from_address(address: Address) -> Self {
        Self::from_start_end(address.clone(), address)
    }

    /// Creates a new address set containing a single range, resolving spans across
    /// address spaces using the program's [`AddressFactory`](crate::program::model::address::AddressFactory).
    pub fn from_program_range(program: &dyn Program, start: &Address, end: &Address) -> Self {
        let mut set = Self::new();
        set.add_range_for_program(program, start, end);
        set
    }

    pub fn from_set(set: &dyn AddressSetView) -> Self {
        let mut new_set = Self::new();
        new_set.add_set(set);
        new_set
    }

    pub fn add_address(&mut self, address: &Address) {
        self.add_range(address, address);
    }

    pub fn add_range_object(&mut self, range: &AddressRange) {
        self.add_range(range.min_address(), range.max_address());
    }

    pub fn add_range(&mut self, start: &Address, end: &Address) {
        let new = AddressRange::new(start.clone(), end.clone());
        // `ranges` is sorted and normalized: only the neighbours that overlap or touch the new
        // range change, and they are found by binary search
        let lo = self.ranges.partition_point(|r| r.max_address() < new.min_address() && !can_merge(r, &new));
        let mut hi = lo;
        let mut merged = new;
        while let Some(r) = self.ranges.get(hi) {
            // `can_merge` is for the earlier range first
            let touches = if r.min_address() <= merged.min_address() {
                can_merge(r, &merged)
            } else {
                can_merge(&merged, r)
            };
            if !touches {
                break;
            }
            let min = merged.min_address().clone().min(r.min_address().clone());
            let max = merged.max_address().clone().max(r.max_address().clone());
            merged = AddressRange::new(min, max);
            hi += 1;
        }
        self.ranges.splice(lo..hi, std::iter::once(merged));
    }

    /// Adds a range of addresses to this set, resolving spans across address spaces using
    /// the program's [`AddressFactory`](crate::program::model::address::AddressFactory).
    pub fn add_range_for_program(&mut self, program: &dyn Program, start: &Address, end: &Address) {
        if start.space() == end.space() {
            self.add_range(start, end);
            return;
        }
        if let Some(factory) = program.get_address_factory() {
            self.add_set(&factory.get_address_set_range(start, end));
        }
    }

    pub fn add_set(&mut self, set: &dyn AddressSetView) {
        let mut incoming = Vec::new();
        let mut iterator = set.address_ranges();
        while let Some(range) = iterator.next() {
            incoming.push(range);
        }
        if incoming.len() > 32 && incoming.len() * 8 > self.ranges.len() {
            // a bulk merge: sort and merge once instead of splicing each range in
            self.ranges.extend(incoming);
            self.normalize();
        } else {
            for range in &incoming {
                self.add_range(range.min_address(), range.max_address());
            }
        }
    }

    pub fn delete_range_object(&mut self, range: &AddressRange) {
        self.delete_range(range.min_address(), range.max_address());
    }

    pub fn delete_range(&mut self, start: &Address, end: &Address) {
        let delete = AddressRange::new(start.clone(), end.clone());
        // only the ranges that reach into `delete` can change
        let lo = self.ranges.partition_point(|r| r.max_address() < delete.min_address());
        let hi = lo + self.ranges[lo..].partition_point(|r| r.min_address() <= delete.max_address());
        let mut new_ranges = Vec::new();
        for range in &self.ranges[lo..hi] {
            if !range.intersects(&delete) {
                new_ranges.push(range.clone());
                continue;
            }
            if delete.min_address() > range.min_address() {
                let left_end = delete.min_address().add(-1).unwrap();
                new_ranges.push(AddressRange::new(range.min_address().clone(), left_end));
            }
            if delete.max_address() < range.max_address() {
                let right_start = delete.max_address().add(1).unwrap();
                new_ranges.push(AddressRange::new(right_start, range.max_address().clone()));
            }
        }
        self.ranges.splice(lo..hi, new_ranges);
    }

    pub fn delete_set(&mut self, set: &dyn AddressSetView) {
        let mut iterator = set.address_ranges();
        while let Some(range) = iterator.next() {
            self.delete_range_object(&range);
        }
    }

    pub fn clear(&mut self) {
        self.ranges.clear();
    }

    pub fn to_list(&self) -> Vec<AddressRange> {
        self.ranges.clone()
    }

    pub fn print_ranges(&self) -> String {
        self.ranges
            .iter()
            .map(|range| format!("[{}, {}]", range.min_address(), range.max_address()))
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn delete_from_min(&mut self, to_address: &Address) {
        if let Some(min) = self.min_address() {
            if min <= *to_address {
                self.delete_range(&min, to_address);
            }
        }
    }

    pub fn delete_to_max(&mut self, from_address: &Address) {
        if let Some(max) = self.max_address() {
            self.delete_range(from_address, &max);
        }
    }

    fn normalize(&mut self) {
        if self.ranges.is_empty() {
            return;
        }
        self.ranges.sort();
        let mut normalized: Vec<AddressRange> = Vec::new();
        for range in self.ranges.drain(..) {
            if let Some(last) = normalized.last_mut() {
                if can_merge(last, &range) {
                    let max = last.max_address().max(range.max_address()).clone();
                    *last = AddressRange::new(last.min_address().clone(), max);
                    continue;
                }
            }
            normalized.push(range);
        }
        self.ranges = normalized;
    }
}

impl AddressSetView for AddressSet {
    fn contains(&self, address: &Address) -> bool {
        let index = self.ranges.partition_point(|r| r.max_address() < address);
        self.ranges.get(index).is_some_and(|range| range.contains(address))
    }

    fn contains_range(&self, start: &Address, end: &Address) -> bool {
        let range = AddressRange::new(start.clone(), end.clone());
        let index = self.ranges.partition_point(|r| r.max_address() < range.min_address());
        self.ranges.get(index).is_some_and(|existing| {
            existing.contains(range.min_address()) && existing.contains(range.max_address())
        })
    }

    fn contains_set(&self, set: &dyn AddressSetView) -> bool {
        let mut iterator = set.address_ranges();
        while let Some(range) = iterator.next() {
            if !self.contains_range(range.min_address(), range.max_address()) {
                return false;
            }
        }
        true
    }

    fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    fn min_address(&self) -> Option<Address> {
        self.ranges.first().map(|range| range.min_address().clone())
    }

    fn max_address(&self) -> Option<Address> {
        self.ranges.last().map(|range| range.max_address().clone())
    }

    fn num_address_ranges(&self) -> usize {
        self.ranges.len()
    }

    fn address_ranges(&self) -> Box<dyn AddressRangeIterator> {
        self.address_ranges_ordered(true)
    }

    fn address_ranges_ordered(&self, forward: bool) -> Box<dyn AddressRangeIterator> {
        if self.ranges.is_empty() {
            return Box::new(EmptyAddressRangeIterator);
        }
        let mut ranges = self.ranges.clone();
        if !forward {
            ranges.reverse();
        }
        Box::new(AddressRangeIteratorAdapter::new(ranges))
    }

    fn address_ranges_from(&self, start: &Address, forward: bool) -> Box<dyn AddressRangeIterator> {
        let mut ranges: Vec<_> = if forward {
            let first = self.ranges.partition_point(|r| r.max_address() < start);
            self.ranges[first..].to_vec()
        } else {
            let end = self.ranges.partition_point(|r| r.min_address() <= start);
            self.ranges[..end].to_vec()
        };
        if !forward {
            ranges.reverse();
        }
        Box::new(AddressRangeIteratorAdapter::new(ranges))
    }

    fn num_addresses(&self) -> u64 {
        self.ranges.iter().map(AddressRange::length).sum()
    }

    fn addresses(&self, forward: bool) -> BoxedAddressIterator {
        let mut addresses: Vec<_> = self
            .ranges
            .iter()
            .flat_map(|range| range.addresses())
            .collect();
        if !forward {
            addresses.reverse();
        }
        if addresses.is_empty() {
            Box::new(EmptyAddressIterator)
        } else {
            Box::new(AddressIteratorAdapter::from_vec(addresses))
        }
    }

    fn addresses_from(&self, start: &Address, forward: bool) -> BoxedAddressIterator {
        let candidates = if forward {
            &self.ranges[self.ranges.partition_point(|r| r.max_address() < start)..]
        } else {
            &self.ranges[..self.ranges.partition_point(|r| r.min_address() <= start)]
        };
        let mut addresses: Vec<_> = candidates
            .iter()
            .flat_map(|range| range.addresses())
            .filter(|address| {
                if forward {
                    address >= start
                } else {
                    address <= start
                }
            })
            .collect();
        if !forward {
            addresses.reverse();
        }
        if addresses.is_empty() {
            Box::new(EmptyAddressIterator)
        } else {
            Box::new(AddressIteratorAdapter::from_vec(addresses))
        }
    }

    fn intersects_set(&self, set: &dyn AddressSetView) -> bool {
        let mut iterator = set.address_ranges();
        while let Some(range) = iterator.next() {
            if self.intersects_range(range.min_address(), range.max_address()) {
                return true;
            }
        }
        false
    }

    fn intersects_range(&self, start: &Address, end: &Address) -> bool {
        let range = AddressRange::new(start.clone(), end.clone());
        let first = self.ranges.partition_point(|r| r.max_address() < range.min_address());
        self.ranges[first..]
            .iter()
            .take_while(|existing| existing.min_address() <= range.max_address())
            .any(|existing| existing.intersects(&range))
    }

    fn intersect(&self, set: &dyn AddressSetView) -> AddressSet {
        let mut result = AddressSet::new();
        let mut iterator = set.address_ranges();
        while let Some(range) = iterator.next() {
            result.add_set(&self.intersect_range(range.min_address(), range.max_address()));
        }
        result
    }

    fn intersect_range(&self, start: &Address, end: &Address) -> AddressSet {
        let target = AddressRange::new(start.clone(), end.clone());
        let mut result = AddressSet::new();
        let first = self.ranges.partition_point(|r| r.max_address() < target.min_address());
        for range in self.ranges[first..].iter().take_while(|r| r.min_address() <= target.max_address()) {
            if let Some(intersection) = range.intersect(&target) {
                // the pieces of a normalized set stay sorted and apart
                result.ranges.push(intersection);
            }
        }
        result
    }

    fn union(&self, set: &dyn AddressSetView) -> AddressSet {
        let mut result = self.clone();
        result.add_set(set);
        result
    }

    fn subtract(&self, set: &dyn AddressSetView) -> AddressSet {
        let mut result = self.clone();
        result.delete_set(set);
        result
    }

    fn xor(&self, set: &dyn AddressSetView) -> AddressSet {
        let union = self.union(set);
        let intersection = self.intersect(set);
        union.subtract(&intersection)
    }

    fn has_same_addresses(&self, set: &dyn AddressSetView) -> bool {
        let other = AddressSet::from_set(set);
        self.ranges == other.ranges
    }

    fn first_range(&self) -> Option<AddressRange> {
        self.ranges.first().cloned()
    }

    fn last_range(&self) -> Option<AddressRange> {
        self.ranges.last().cloned()
    }

    fn range_containing(&self, address: &Address) -> Option<AddressRange> {
        let index = self.ranges.partition_point(|r| r.max_address() < address);
        self.ranges.get(index).filter(|range| range.contains(address)).cloned()
    }

    fn find_first_address_in_common(&self, set: &dyn AddressSetView) -> Option<Address> {
        let intersection = self.intersect(set);
        intersection.min_address()
    }
}

fn can_merge(left: &AddressRange, right: &AddressRange) -> bool {
    if left.space() != right.space() {
        return false;
    }
    left.intersects(right)
        || left
            .max_address()
            .add(1)
            .map(|next| next >= *right.min_address())
            .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::address::{
        AddressFactory, AddressSpace, AddressSpaceType, DefaultAddressFactory,
    };
    use std::sync::Arc;

    #[test]
    fn add_merges_overlapping_and_adjacent_ranges() {
        let mut set = AddressSet::new();

        set.add_range(&addr(0x1000), &addr(0x1005));
        set.add_range(&addr(0x1006), &addr(0x1008));
        set.add_range(&addr(0x1003), &addr(0x1010));

        assert_eq!(set.num_address_ranges(), 1);
        assert!(set.contains_range(&addr(0x1000), &addr(0x1010)));
        assert_eq!(set.num_addresses(), 0x11);
    }

    #[test]
    fn delete_splits_ranges() {
        let mut set = AddressSet::from_start_end(addr(0x1000), addr(0x1009));

        set.delete_range(&addr(0x1003), &addr(0x1006));

        assert_eq!(set.to_list().len(), 2);
        assert!(set.contains_range(&addr(0x1000), &addr(0x1002)));
        assert!(set.contains_range(&addr(0x1007), &addr(0x1009)));
        assert!(!set.contains(&addr(0x1004)));
    }

    #[test]
    fn set_operations_return_normalized_results() {
        let left = AddressSet::from_start_end(addr(0x1000), addr(0x1009));
        let right = AddressSet::from_start_end(addr(0x1005), addr(0x100f));

        let intersection = left.intersect(&right);
        assert!(intersection.contains_range(&addr(0x1005), &addr(0x1009)));
        assert_eq!(intersection.num_addresses(), 5);

        let union = left.union(&right);
        assert_eq!(union.num_address_ranges(), 1);
        assert!(union.contains_range(&addr(0x1000), &addr(0x100f)));

        let subtract = left.subtract(&right);
        assert!(subtract.contains_range(&addr(0x1000), &addr(0x1004)));
        assert_eq!(subtract.num_addresses(), 5);

        let xor = left.xor(&right);
        assert!(xor.contains_range(&addr(0x1000), &addr(0x1004)));
        assert!(xor.contains_range(&addr(0x100a), &addr(0x100f)));
        assert!(!xor.contains(&addr(0x1007)));
    }

    #[test]
    fn iterators_support_order_and_start_address() {
        let mut set = AddressSet::new();
        set.add_range(&addr(0x1000), &addr(0x1002));
        set.add_range(&addr(0x2000), &addr(0x2001));

        let mut forward = set.addresses(true);
        assert_eq!(forward.next(), Some(addr(0x1000)));
        assert_eq!(forward.next(), Some(addr(0x1001)));

        let mut reverse = set.addresses(false);
        assert_eq!(reverse.next(), Some(addr(0x2001)));
        assert_eq!(reverse.next(), Some(addr(0x2000)));

        let mut from = set.address_ranges_from(&addr(0x1001), true);
        assert_eq!(from.next().unwrap().min_address(), &addr(0x1000));
        assert_eq!(from.next().unwrap().min_address(), &addr(0x2000));
    }

    #[test]
    fn range_lookup_and_first_common_address_match_view_contract() {
        let set = AddressSet::from_start_end(addr(0x1000), addr(0x1009));
        let other = AddressSet::from_start_end(addr(0x1005), addr(0x2000));

        assert_eq!(set.min_address(), Some(addr(0x1000)));
        assert_eq!(set.max_address(), Some(addr(0x1009)));
        assert_eq!(set.first_range().unwrap().min_address(), &addr(0x1000));
        assert_eq!(set.last_range().unwrap().max_address(), &addr(0x1009));
        assert!(set.range_containing(&addr(0x1002)).is_some());
        assert!(set.range_containing(&addr(0x1010)).is_none());
        assert_eq!(set.find_first_address_in_common(&other), Some(addr(0x1005)));
        assert!(set.has_same_addresses(&AddressSet::from_set(&set)));
    }

    fn addr(offset: i64) -> Address {
        let space = AddressSpace::new("ram", 32, 1, AddressSpaceType::Ram, 1);
        Address::new(space, offset)
    }

    struct TestProgram {
        factory: Arc<DefaultAddressFactory>,
    }

    impl crate::framework::model::DomainObject for TestProgram {}

    impl Program for TestProgram {
        fn get_name(&self) -> String {
            "test".to_string()
        }

        fn get_language_id(&self) -> String {
            "test:LE:32:default".to_string()
        }

        fn get_address_factory(&self) -> Option<Arc<dyn AddressFactory>> {
            Some(self.factory.clone())
        }
    }

    #[test]
    fn add_range_for_program_resolves_cross_space_ranges() {
        let ram = AddressSpace::new("ram", 32, 1, AddressSpaceType::Ram, 1);
        let other = AddressSpace::new("other", 32, 1, AddressSpaceType::Ram, 2);
        let factory = DefaultAddressFactory::new(vec![ram.clone(), other.clone()]);
        let program = TestProgram {
            factory: Arc::new(factory),
        };

        let start = Address::new(ram.clone(), 0x10);
        let end = Address::new(other.clone(), 0x5);

        let set = AddressSet::from_program_range(&program, &start, &end);

        assert!(set.contains_range(&start, &ram.max_address()));
        assert!(set.contains_range(&other.min_address(), &end));

        let mut same_space_set = AddressSet::new();
        let same_space_end = Address::new(ram.clone(), 0x20);
        same_space_set.add_range_for_program(&program, &start, &same_space_end);
        assert_eq!(same_space_set.num_address_ranges(), 1);
        assert!(same_space_set.contains_range(&start, &same_space_end));
    }

    /// Adds and deletes pseudo-random ranges in two spaces and checks every query against a
    /// plain set of offsets (the binary-searched fast paths must agree with it).
    #[test]
    fn random_edits_agree_with_a_plain_set_of_offsets() {
        use std::collections::BTreeSet;
        let spaces = [
            AddressSpace::new("ram", 32, 1, AddressSpaceType::Ram, 1),
            AddressSpace::new("other", 32, 1, AddressSpaceType::Ram, 2),
        ];
        let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = move |bound: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % bound
        };
        let mut set = AddressSet::new();
        let mut model: [BTreeSet<i64>; 2] = [BTreeSet::new(), BTreeSet::new()];
        for step in 0..600 {
            let which = next(2) as usize;
            let a = next(200) as i64;
            let b = a + next(12) as i64;
            let (start, end) = (Address::new(spaces[which].clone(), a), Address::new(spaces[which].clone(), b));
            if next(3) == 0 {
                set.delete_range(&start, &end);
                (a..=b).for_each(|o| {
                    model[which].remove(&o);
                });
            } else {
                set.add_range(&start, &end);
                model[which].extend(a..=b);
            }
            // normalized: sorted, apart, and the same addresses as the model
            let ranges = set.to_list();
            for pair in ranges.windows(2) {
                assert!(pair[0].max_address() < pair[1].min_address(), "step {step}: {ranges:?}");
                assert!(!can_merge(&pair[0], &pair[1]), "step {step}: adjacent ranges stayed apart");
            }
            let total: usize = model.iter().map(BTreeSet::len).sum();
            assert_eq!(set.num_addresses() as usize, total, "step {step}");
            for (space_index, space) in spaces.iter().enumerate() {
                for o in 0..215 {
                    let address = Address::new(space.clone(), o);
                    assert_eq!(set.contains(&address), model[space_index].contains(&o), "step {step} offset {o}");
                    assert_eq!(set.range_containing(&address).is_some(), model[space_index].contains(&o));
                }
            }
            let (q0, q1) = (next(200) as i64, next(20) as i64);
            let query = (Address::new(spaces[which].clone(), q0), Address::new(spaces[which].clone(), q0 + q1));
            assert_eq!(
                set.intersects_range(&query.0, &query.1),
                (q0..=q0 + q1).any(|o| model[which].contains(&o)),
                "step {step}"
            );
            assert_eq!(
                set.contains_range(&query.0, &query.1),
                (q0..=q0 + q1).all(|o| model[which].contains(&o)),
                "step {step}"
            );
            let clipped = set.intersect_range(&query.0, &query.1);
            assert_eq!(
                clipped.num_addresses() as usize,
                (q0..=q0 + q1).filter(|o| model[which].contains(o)).count(),
                "step {step}"
            );
        }
    }
}
