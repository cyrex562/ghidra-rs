//! Port of `ghidra.program.model.util.AcyclicCallGraphBuilder`: an acyclic function call graph,
//! for processing functions "bottom up" (callees before their callers).
//!
//! Java returns an `AbstractDependencyGraph<Address>` and lets a `ConcurrentGraphQ` hand its
//! independent values to worker threads. The `AbstractDependencyGraph` of this crate is only the
//! trait that cuts a dependency cycle (it has no concrete implementer), so the builder returns
//! the small concrete [`CallDependencyGraph`] below, which keeps the same two operations the
//! builder uses (`addValue`, `addDependency`) and answers the one question the callers ask of the
//! graph: the order to process it in ([`CallDependencyGraph::bottom_up_order`]). The order is
//! deterministic: of the functions that are ready, the one at the lowest address goes first.
//!
//! The walk, the start points and the treatment of thunks and cycles are Java's: a call that
//! would close a cycle (the callee is on the visit stack) adds no dependency.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::program::database::function::function_store::FunctionStore;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSetView};
use crate::program::model::symbol::Reference;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The values (function entry points) and dependencies (a caller depends on its callees) of an
/// acyclic call graph.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallDependencyGraph {
    values: BTreeSet<Address>,
    depends_on: BTreeMap<Address, BTreeSet<Address>>,
}

impl CallDependencyGraph {
    /// An empty graph.
    pub fn new() -> Self {
        Self::default()
    }

    /// `addValue`.
    pub fn add_value(&mut self, value: Address) {
        self.values.insert(value);
    }

    /// `addDependency(value1, value2)`: `value1` depends on `value2`. Both are added.
    pub fn add_dependency(&mut self, value1: Address, value2: Address) {
        self.values.insert(value1.clone());
        self.values.insert(value2.clone());
        self.depends_on.entry(value1).or_default().insert(value2);
    }

    /// `isEmpty`.
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// `size`: the number of values.
    pub fn size(&self) -> usize {
        self.values.len()
    }

    /// `contains`.
    pub fn contains(&self, value: &Address) -> bool {
        self.values.contains(value)
    }

    /// `getValues`.
    pub fn get_values(&self) -> &BTreeSet<Address> {
        &self.values
    }

    /// The values the `value` depends on (its callees in the graph).
    pub fn dependencies_of(&self, value: &Address) -> Vec<Address> {
        self.depends_on.get(value).map(|d| d.iter().cloned().collect()).unwrap_or_default()
    }

    /// The values in an order that visits every value after the values it depends on: the order
    /// in which a queue that hands out independent values would, one at a time, with the lowest
    /// address first among those that are ready. A graph with a cycle (the builder never makes
    /// one) ends with the remaining values in address order.
    pub fn bottom_up_order(&self) -> Vec<Address> {
        let mut remaining: BTreeMap<&Address, usize> = BTreeMap::new();
        let mut dependents: BTreeMap<&Address, Vec<&Address>> = BTreeMap::new();
        for value in &self.values {
            let count = self.depends_on.get(value).map_or(0, BTreeSet::len);
            remaining.insert(value, count);
        }
        for (value, deps) in &self.depends_on {
            for dep in deps {
                dependents.entry(dep).or_default().push(value);
            }
        }
        let mut ready: BTreeSet<&Address> = remaining.iter().filter(|(_, c)| **c == 0).map(|(v, _)| *v).collect();
        let mut order = Vec::with_capacity(self.values.len());
        let mut done: HashSet<&Address> = HashSet::new();
        while let Some(next) = ready.iter().next().copied() {
            ready.remove(next);
            done.insert(next);
            order.push(next.clone());
            if let Some(parents) = dependents.get(next) {
                for parent in parents {
                    if let Some(count) = remaining.get_mut(parent) {
                        *count -= 1;
                        if *count == 0 {
                            ready.insert(parent);
                        }
                    }
                }
            }
        }
        order.extend(self.values.iter().filter(|v| !done.contains(v)).cloned());
        order
    }
}

/// Builds a [`CallDependencyGraph`] from the call references of a program's functions.
pub struct AcyclicCallGraphBuilder<'p> {
    program: &'p ProgramDB,
    function_set: BTreeSet<Address>,
    /// The function entries in the order Java added them to its `HashSet` (`functionSet`).
    insertion_order: Vec<Address>,
    kill_thunks: bool,
}

/// `String.hashCode`.
fn java_string_hash(s: &str) -> i32 {
    s.encode_utf16().fold(0i32, |h, c| h.wrapping_mul(31).wrapping_add(i32::from(c)))
}

/// `GenericAddress.hashCode`: `(space.hashCode() << 16) ^ (int)(offset >> 32) ^ (int)offset`, where a
/// generic space's hash code is `name.hashCode() ^ type`.
fn java_address_hash(address: &Address) -> i32 {
    let space = address.space();
    let space_hash = java_string_hash(space.name()) ^ (space.space_type() as i32);
    let offset = address.offset();
    let low = ((offset >> 32) as i32) ^ (offset as i32);
    (space_hash << 16) ^ low
}

/// The order a Java `HashSet<Address>` iterates `entries` (given in insertion order, without
/// duplicates): by bucket (`(n - 1) & (h ^ h >>> 16)`, the table doubling from 16 when more than
/// three quarters full), the entries of one bucket in insertion order (a resize keeps the relative
/// order of the entries it splits).
fn java_hash_set_order(entries: &[Address]) -> Vec<Address> {
    let mut capacity = 16usize;
    while entries.len() > capacity / 4 * 3 {
        capacity *= 2;
    }
    let mut keyed: Vec<(usize, usize)> = entries
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let h = java_address_hash(a) as u32;
            (((h ^ (h >> 16)) as usize) & (capacity - 1), i)
        })
        .collect();
    keyed.sort_unstable();
    keyed.into_iter().map(|(_, i)| entries[i].clone()).collect()
}

/// `entries` with the later duplicates dropped.
fn first_occurrences(entries: Vec<Address>) -> Vec<Address> {
    let mut seen = HashSet::new();
    entries.into_iter().filter(|a| seen.insert(a.clone())).collect()
}

/// `getThunkedFunction(true)`: the entry of the function a chain of thunks ends at.
fn final_thunk_target(functions: &FunctionStore, entry: &Address) -> Address {
    let mut current = entry.clone();
    for _ in 0..=functions.function_count() {
        let Some(target) = functions.function_at(&current).and_then(|f| f.thunk_target()) else { break };
        let Some(next) = functions.function(target) else { break };
        current = next.entry().clone();
    }
    current
}

struct StackNode {
    address: Address,
    children: Vec<Address>,
    next_child: usize,
}

impl<'p> AcyclicCallGraphBuilder<'p> {
    /// The constructor over an address set: the functions whose entry point is in `set`; calls to
    /// or from functions outside it are ignored. `kill_thunks`: a thunk is replaced by the
    /// function it thunks.
    pub fn new(program: &'p ProgramDB, set: &dyn AddressSetView, kill_thunks: bool) -> Self {
        let store = program.get_function_store();
        let functions = store.read().unwrap_or_else(|p| p.into_inner());
        let mut function_set = BTreeSet::new();
        let mut insertion_order = Vec::new();
        for function in functions.functions() {
            if !set.contains(function.entry()) {
                continue;
            }
            let entry = if kill_thunks && function.is_thunk() {
                final_thunk_target(&functions, function.entry())
            } else {
                function.entry().clone()
            };
            insertion_order.push(entry.clone());
            function_set.insert(entry);
        }
        AcyclicCallGraphBuilder { program, function_set, insertion_order: first_occurrences(insertion_order), kill_thunks }
    }

    /// The constructor over a collection of functions, given by entry point.
    pub fn from_entries(program: &'p ProgramDB, entries: &[Address], kill_thunks: bool) -> Self {
        let store = program.get_function_store();
        let functions = store.read().unwrap_or_else(|p| p.into_inner());
        let insertion_order: Vec<Address> = entries
            .iter()
            .map(|entry| {
                let is_thunk = functions.function_at(entry).is_some_and(|f| f.is_thunk());
                if kill_thunks && is_thunk {
                    final_thunk_target(&functions, entry)
                } else {
                    entry.clone()
                }
            })
            .collect();
        let function_set = insertion_order.iter().cloned().collect();
        AcyclicCallGraphBuilder { program, function_set, insertion_order: first_occurrences(insertion_order), kill_thunks }
    }

    /// The entry points of the functions in the graph.
    pub fn functions(&self) -> &BTreeSet<Address> {
        &self.function_set
    }

    /// `getDependencyGraph`: callers depend on their callees.
    ///
    /// # Errors
    /// [`CancelledException`] if `monitor` is cancelled.
    pub fn get_dependency_graph(&self, monitor: &dyn TaskMonitor) -> Result<CallDependencyGraph, CancelledException> {
        let mut graph = CallDependencyGraph::new();
        let mut start_points: std::collections::VecDeque<Address> = self.find_start_points().into();
        let mut unprocessed: BTreeSet<Address> = self.function_set.clone();
        monitor.initialize(unprocessed.len() as i64);
        while !unprocessed.is_empty() {
            monitor.check_cancelled()?;
            let entry = Self::next_start_function(&mut start_points, &unprocessed);
            self.process_forward(&mut graph, &mut unprocessed, entry, monitor)?;
        }
        Ok(graph)
    }

    fn next_start_function(start_points: &mut std::collections::VecDeque<Address>, unprocessed: &BTreeSet<Address>) -> Address {
        while let Some(address) = start_points.pop_front() {
            if unprocessed.contains(&address) {
                return address;
            }
        }
        unprocessed.iter().next().cloned().expect("the caller checked that unprocessed is not empty")
    }

    /// The functions with no callers, or that are entry points, in the order Java's `HashSet` of
    /// them iterates (which decides where a cycle is cut).
    fn find_start_points(&self) -> Vec<Address> {
        java_hash_set_order(&self.insertion_order).into_iter().filter(|a| self.is_start_function(a)).collect()
    }

    fn is_start_function(&self, address: &Address) -> bool {
        let references = self.program.get_reference_store();
        let references = references.read().unwrap_or_else(|p| p.into_inner());
        for reference in references.references_to(address) {
            if reference.is_entry_point_reference() {
                return true;
            }
            if reference.reference_type().is_call() {
                return false;
            }
        }
        true
    }

    /// `initializeNode`: the callees of the function at `address` that are in the graph.
    fn children_of(&self, address: &Address) -> Vec<Address> {
        let store = self.program.get_function_store();
        let functions = store.read().unwrap_or_else(|p| p.into_inner());
        let Some(function) = functions.function_at(address) else { return Vec::new() };
        if let Some(target) = function.thunk_target().and_then(|t| functions.function(t)) {
            return vec![target.entry().clone()];
        }
        let references = self.program.get_reference_store();
        let references = references.read().unwrap_or_else(|p| p.into_inner());
        let mut children = Vec::new();
        let sources: Vec<Address> = function
            .body()
            .address_ranges()
            .flat_map(|range| references.source_addresses(range.min_address(), range.max_address()).cloned().collect::<Vec<_>>())
            .collect();
        for from in sources {
            for reference in references.flow_references_from(&from) {
                if !reference.reference_type().is_call() {
                    continue;
                }
                let mut to = reference.to_address();
                if self.kill_thunks && functions.function_at(&to).is_some_and(|f| f.is_thunk()) {
                    to = final_thunk_target(&functions, &to);
                }
                if self.function_set.contains(&to) {
                    children.push(to);
                }
            }
        }
        children
    }

    fn process_forward(
        &self,
        graph: &mut CallDependencyGraph,
        unprocessed: &mut BTreeSet<Address>,
        start: Address,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        let mut in_stack: HashSet<Address> = HashSet::new();
        let mut stack: Vec<StackNode> = Vec::new();
        in_stack.insert(start.clone());
        stack.push(StackNode { children: self.children_of(&start), address: start.clone(), next_child: 0 });
        graph.add_value(start);
        while let Some(current) = stack.last_mut() {
            monitor.check_cancelled()?;
            if current.next_child >= current.children.len() {
                unprocessed.remove(&current.address);
                monitor.increment_progress(1);
                in_stack.remove(&current.address);
                stack.pop();
                continue;
            }
            let child = current.children[current.next_child].clone();
            current.next_child += 1;
            if in_stack.contains(&child) {
                continue;
            }
            let parent = current.address.clone();
            if unprocessed.contains(&child) {
                in_stack.insert(child.clone());
                graph.add_value(child.clone());
                stack.push(StackNode { children: self.children_of(&child), address: child.clone(), next_child: 0 });
            }
            graph.add_dependency(parent, child);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(n: i64) -> Address {
        use crate::program::model::address::{AddressSpace, AddressSpaceType};
        thread_local! {
            static SPACE: std::sync::Arc<AddressSpace> = AddressSpace::new("RAM", 32, 1, AddressSpaceType::Ram, 1);
        }
        SPACE.with(|space| Address::new(space.clone(), n))
    }

    #[test]
    fn callees_come_before_their_callers() {
        let mut g = CallDependencyGraph::new();
        g.add_dependency(addr(0x10), addr(0x20));
        g.add_dependency(addr(0x10), addr(0x30));
        g.add_dependency(addr(0x20), addr(0x40));
        g.add_value(addr(0x05));
        let order = g.bottom_up_order();
        let pos = |n: i64| order.iter().position(|a| *a == addr(n)).unwrap();
        assert_eq!(order.len(), 5);
        assert!(pos(0x40) < pos(0x20));
        assert!(pos(0x20) < pos(0x10));
        assert!(pos(0x30) < pos(0x10));
        // ready values go lowest address first
        assert_eq!(order[0], addr(0x05));
    }

    #[test]
    fn a_cycle_ends_with_the_remaining_values_in_address_order() {
        let mut g = CallDependencyGraph::new();
        g.add_dependency(addr(1), addr(2));
        g.add_dependency(addr(2), addr(1));
        g.add_value(addr(3));
        assert_eq!(g.bottom_up_order(), vec![addr(3), addr(1), addr(2)]);
    }

    #[test]
    fn java_string_and_address_hashes() {
        assert_eq!(java_string_hash(""), 0);
        assert_eq!(java_string_hash("ram"), 112_670);
        // "RAM".hashCode() is 80894, the type of a RAM space is 1, and the offset 0x1000 has no high half
        assert_eq!(java_address_hash(&addr(0x1000)), ((80_894 ^ 1) << 16) ^ 0x1000);
    }

    #[test]
    fn a_hash_set_iterates_by_bucket_then_by_insertion() {
        // the spread hash of these entries is `offset ^ 0x3bff` in its low bits: 16 buckets, so the
        // bucket is `15 - offset` for offsets below 16
        let entries = vec![addr(5), addr(3), addr(9), addr(1)];
        assert_eq!(java_hash_set_order(&entries), vec![addr(9), addr(5), addr(3), addr(1)]);
        // 13 entries exceed three quarters of 16 buckets: the table doubles to 32 and the bucket is
        // `31 - offset`
        let many: Vec<Address> = (0..13).map(addr).collect();
        assert_eq!(java_hash_set_order(&many), (0..13).rev().map(addr).collect::<Vec<_>>());
    }

    #[test]
    fn an_empty_graph_has_no_order() {
        assert!(CallDependencyGraph::new().is_empty());
        assert!(CallDependencyGraph::new().bottom_up_order().is_empty());
    }

    mod program {
        use super::super::*;
        use crate::app::plugin::core::analysis::test_support::{all_memory, at, disassemble, x86_program, Block};
        use crate::program::model::address::AddressSet;
        use crate::program::model::symbol::SourceType;
        use crate::util::task::DummyMonitor;

        /// A at 0x1000 calls B at 0x1010 which calls C at 0x1020 (`call rel32; ret` each, C is
        /// just `ret`); D at 0x1030 is `jmp C`, made a thunk of C; E at 0x1040 calls D and A.
        fn program(test: &str, d_is_thunk: bool) -> Option<ProgramDB> {
            let mut text = vec![0u8; 0x60];
            text[0x00..0x06].copy_from_slice(&[0xe8, 0x0b, 0, 0, 0, 0xc3]); // 0x1000: call 0x1010
            text[0x10..0x16].copy_from_slice(&[0xe8, 0x0b, 0, 0, 0, 0xc3]); // 0x1010: call 0x1020
            text[0x20] = 0xc3; // 0x1020: ret
            text[0x30..0x35].copy_from_slice(&[0xe9, 0xeb, 0xff, 0xff, 0xff]); // 0x1030: jmp 0x1020
            text[0x40..0x45].copy_from_slice(&[0xe8, 0xeb, 0xff, 0xff, 0xff]); // 0x1040: call 0x1030
            text[0x45..0x4a].copy_from_slice(&[0xe8, 0xb6, 0xff, 0xff, 0xff]); // 0x1045: call 0x1000
            text[0x4a] = 0xc3;
            let program = x86_program(test, &[Block { name: ".text", start: 0x1000, bytes: &text, execute: true }])?;
            for (name, offset, end) in [("a", 0x1000, 0x1005), ("b", 0x1010, 0x1015), ("c", 0x1020, 0x1020), ("e", 0x1040, 0x104a)] {
                let body = AddressSet::from_start_end(at(&program, offset), at(&program, end));
                program.create_function(name, &at(&program, offset), &body, SourceType::Analysis).unwrap();
            }
            let body = AddressSet::from_start_end(at(&program, 0x1030), at(&program, 0x1034));
            let c = program.get_function_store().read().unwrap().function_at(&at(&program, 0x1020)).unwrap().id();
            if d_is_thunk {
                program.create_thunk_function("d", &at(&program, 0x1030), &body, c, SourceType::Analysis).unwrap();
            } else {
                program.create_function("d", &at(&program, 0x1030), &body, SourceType::Analysis).unwrap();
            }
            for offset in [0x1000, 0x1010, 0x1020, 0x1030, 0x1040] {
                disassemble(&program, offset);
            }
            Some(program)
        }

        fn offsets(order: &[Address]) -> Vec<i64> {
            order.iter().map(|a| a.offset()).collect()
        }

        #[test]
        fn a_chain_of_calls_is_ordered_callees_first() {
            let Some(program) = program("a_chain_of_calls_is_ordered_callees_first", false) else { return };
            let set = AddressSet::from_start_end(at(&program, 0x1000), at(&program, 0x1020));
            let graph = AcyclicCallGraphBuilder::new(&program, &set, true).get_dependency_graph(&DummyMonitor).unwrap();
            assert_eq!(offsets(&graph.bottom_up_order()), [0x1020, 0x1010, 0x1000]);
            assert_eq!(graph.dependencies_of(&at(&program, 0x1000)), [at(&program, 0x1010)]);
        }

        #[test]
        fn calls_to_or_from_functions_outside_the_set_are_ignored() {
            let Some(program) = program("calls_to_or_from_functions_outside_the_set_are_ignored", false) else { return };
            let set = AddressSet::from_start_end(at(&program, 0x1000), at(&program, 0x1010));
            let graph = AcyclicCallGraphBuilder::new(&program, &set, true).get_dependency_graph(&DummyMonitor).unwrap();
            assert_eq!(offsets(&graph.bottom_up_order()), [0x1010, 0x1000]);
            assert!(!graph.contains(&at(&program, 0x1020)));
        }

        #[test]
        fn a_thunk_is_replaced_by_the_function_it_thunks_when_thunks_are_killed() {
            let Some(program) = program("a_thunk_is_replaced_by_the_function_it_thunks_when_thunks_are_killed", true) else { return };
            let everything = all_memory(&program);
            let killed = AcyclicCallGraphBuilder::new(&program, &everything, true);
            assert!(!killed.functions().contains(&at(&program, 0x1030)), "the thunk is not a node");
            let graph = killed.get_dependency_graph(&DummyMonitor).unwrap();
            let order = offsets(&graph.bottom_up_order());
            // E calls the thunk, so it depends on C, and on A
            assert!(graph.dependencies_of(&at(&program, 0x1040)).contains(&at(&program, 0x1020)));
            let position = |n: i64| order.iter().position(|o| *o == n).unwrap();
            assert!(position(0x1020) < position(0x1010) && position(0x1010) < position(0x1000));
            assert!(position(0x1000) < position(0x1040));

            let kept = AcyclicCallGraphBuilder::new(&program, &everything, false);
            assert!(kept.functions().contains(&at(&program, 0x1030)), "without killing, the thunk is a node");
            let graph = kept.get_dependency_graph(&DummyMonitor).unwrap();
            assert!(graph.dependencies_of(&at(&program, 0x1040)).contains(&at(&program, 0x1030)));
            assert_eq!(graph.dependencies_of(&at(&program, 0x1030)), [at(&program, 0x1020)]);
        }

        #[test]
        fn a_function_from_entries_is_a_node_and_a_cancelled_monitor_ends_the_build() {
            let Some(program) = program("a_function_from_entries_is_a_node_and_a_cancelled_monitor_ends_the_build", false) else { return };
            let entries = [at(&program, 0x1010), at(&program, 0x1020)];
            let builder = AcyclicCallGraphBuilder::from_entries(&program, &entries, true);
            assert_eq!(builder.functions().len(), 2);
            let graph = builder.get_dependency_graph(&DummyMonitor).unwrap();
            assert_eq!(offsets(&graph.bottom_up_order()), [0x1020, 0x1010]);
            let cancelled = crate::app::plugin::core::analysis::test_support::CancelledMonitor;
            assert!(builder.get_dependency_graph(&cancelled).is_err());
        }
    }
}
