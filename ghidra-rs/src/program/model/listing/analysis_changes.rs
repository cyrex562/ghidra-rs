//! The program changes auto-analysis reacts to, accumulated by a program's stores until the
//! analysis manager takes them.
//!
//! Java's `AutoAnalysisManager` learns of these in two ways: commands call its `codeDefined`
//! (disassembly), and it listens to the program's `DomainObjectListener` for `CODE_ADDED` of
//! data and `FUNCTION_ADDED`/`FUNCTION_BODY_CHANGED`. Rust has neither a per-program manager
//! registry nor a change-event bus, and analyzers are not handed the manager, so a change an
//! analyzer makes would never reach it. The stores instead record each change into an
//! [`AnalysisChanges`] that [`Program::take_analysis_changes`](super::Program::take_analysis_changes)
//! drains; the manager drains it between tasks and schedules the analyzers by type. Data flows
//! one way, store to manager, with no listener graph.
use crate::program::model::address::{Address, AddressSet, AddressSetView};

/// The addresses that changed since the last drain, by what changed there.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnalysisChanges {
    /// Where instructions were created (the whole instruction, as Java's `codeDefined` set).
    pub code_added: AddressSet,
    /// Where data was defined (Java's `CODE_ADDED` event for `Data`).
    pub data_added: AddressSet,
    /// The entry points of functions created or whose body changed (Java's `FUNCTION_ADDED` and
    /// `FUNCTION_BODY_CHANGED` events, which call `functionDefined(entry)`).
    pub functions_added: AddressSet,
    /// The entry points of functions whose modifiers (inline, no-return, call fixup, ...)
    /// changed.
    pub function_modifiers_changed: AddressSet,
    /// The entry points of functions whose signature changed.
    pub function_signatures_changed: AddressSet,
}

impl AnalysisChanges {
    /// No changes.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether nothing changed.
    pub fn is_empty(&self) -> bool {
        self.code_added.is_empty()
            && self.data_added.is_empty()
            && self.functions_added.is_empty()
            && self.function_modifiers_changed.is_empty()
            && self.function_signatures_changed.is_empty()
    }

    /// Records instructions created over `start..=end`.
    pub fn record_code_added(&mut self, start: &Address, end: &Address) {
        self.code_added.add_range(start, end);
    }

    /// Records data defined over `start..=end`.
    pub fn record_data_added(&mut self, start: &Address, end: &Address) {
        self.data_added.add_range(start, end);
    }

    /// Records a function created, or whose body changed, at `entry`.
    pub fn record_function_added(&mut self, entry: &Address) {
        self.functions_added.add_address(entry);
    }

    /// Records a modifier change of the function at `entry`.
    pub fn record_function_modifier_changed(&mut self, entry: &Address) {
        self.function_modifiers_changed.add_address(entry);
    }

    /// Records a signature change of the function at `entry`.
    pub fn record_function_signature_changed(&mut self, entry: &Address) {
        self.function_signatures_changed.add_address(entry);
    }

    /// Moves everything in `other` into `self`.
    pub fn merge(&mut self, other: AnalysisChanges) {
        self.code_added.add_set(&other.code_added);
        self.data_added.add_set(&other.data_added);
        self.functions_added.add_set(&other.functions_added);
        self.function_modifiers_changed.add_set(&other.function_modifiers_changed);
        self.function_signatures_changed.add_set(&other.function_signatures_changed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::address::AddressSpaceType;
    use crate::program::model::address::AddressSpace;

    fn addr(offset: i64) -> Address {
        Address::new(AddressSpace::new("ram", 32, 1, AddressSpaceType::Ram, 0), offset)
    }

    #[test]
    fn records_by_kind_and_merges() {
        let mut a = AnalysisChanges::new();
        assert!(a.is_empty());
        a.record_code_added(&addr(0x10), &addr(0x13));
        a.record_function_added(&addr(0x10));
        let mut b = AnalysisChanges::new();
        b.record_data_added(&addr(0x20), &addr(0x23));
        b.record_function_signature_changed(&addr(0x10));
        b.record_function_modifier_changed(&addr(0x10));
        a.merge(b);
        assert_eq!(a.code_added.num_addresses(), 4);
        assert_eq!(a.data_added.num_addresses(), 4);
        assert_eq!(a.functions_added.num_addresses(), 1);
        assert_eq!(a.function_signatures_changed.num_addresses(), 1);
        assert_eq!(a.function_modifiers_changed.num_addresses(), 1);
        assert!(!a.is_empty());
    }
}
