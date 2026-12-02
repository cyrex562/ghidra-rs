//! Port of `ghidra.app.cmd.label.AddLabelCmd`: a command that adds a label at an address, in the
//! global namespace, in a given namespace, or in the lowest-level namespace of the address.
//!
//! The command works on a [`ProgramDB`] (as [`CreateFunctionCmd`](crate::app::cmd::function::create_function_cmd::CreateFunctionCmd)
//! does) through its symbol table; it also implements [`Command`] for the program trait object,
//! for callers that only hold a `&mut dyn Program`.
//!
//! # Not ported
//!
//! * A `null` name (Java: "a default label is added"): the symbol table has no way to create a
//!   dynamic label on request, so a name is required and an empty one fails with Java's message.

use std::sync::Arc;

use crate::framework::cmd::Command;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::listing::Program;
use crate::program::model::symbol::{Namespace, SourceType, Symbol, SymbolTable};

/// Command to add a label. Port of `AddLabelCmd`.
pub struct AddLabelCmd {
    addr: Address,
    name: String,
    namespace: Option<Arc<dyn Namespace>>,
    use_local_namespace: bool,
    source: SourceType,
    error_msg: String,
    symbol: Option<Arc<dyn Symbol>>,
}

impl AddLabelCmd {
    /// `AddLabelCmd(Address, String, Namespace, SourceType)`: a label in `namespace`.
    pub fn new(addr: Address, name: impl Into<String>, namespace: Option<Arc<dyn Namespace>>, source: SourceType) -> Self {
        AddLabelCmd {
            addr,
            name: name.into(),
            namespace,
            use_local_namespace: false,
            source,
            error_msg: String::new(),
            symbol: None,
        }
    }

    /// `AddLabelCmd(Address, String, boolean, SourceType)`: a label in the lowest level
    /// namespace of the address when `use_local_namespace`, else in the global namespace.
    pub fn with_local_namespace(
        addr: Address,
        name: impl Into<String>,
        use_local_namespace: bool,
        source: SourceType,
    ) -> Self {
        AddLabelCmd {
            addr,
            name: name.into(),
            namespace: None,
            use_local_namespace,
            source,
            error_msg: String::new(),
            symbol: None,
        }
    }

    /// `AddLabelCmd(Address, String, SourceType)`: a label in the global namespace.
    pub fn in_global_namespace(addr: Address, name: impl Into<String>, source: SourceType) -> Self {
        Self::new(addr, name, None, source)
    }

    /// `applyTo(Program)`: creates the label. An existing label of that name and namespace at the
    /// address is the result, as `SymbolTable.createLabel` answers it. False, with
    /// [`status_msg`](Self::status_msg) set, when the name or the address is not valid.
    pub fn apply(&mut self, program: &ProgramDB) -> bool {
        let symbols = program.get_symbol_table();
        let mut symbols = symbols.write().unwrap_or_else(|p| p.into_inner());
        if self.namespace.is_none() && self.use_local_namespace {
            self.namespace = symbols.get_namespace(&self.addr).ok().flatten();
        }
        if self.name.is_empty() {
            self.error_msg = "You must enter a valid label name".to_string();
            return false;
        }
        let created = match &self.namespace {
            Some(namespace) => symbols.create_label_in_namespace(&self.addr, &self.name, namespace.clone(), self.source),
            None => symbols.create_label(&self.addr, &self.name, self.source),
        };
        match created {
            Ok(symbol) => {
                self.symbol = Some(symbol);
                true
            }
            Err(e) => {
                self.error_msg = format!("Invalid name: {e}");
                false
            }
        }
    }

    /// `getStatusMsg`: why the last [`apply`](Self::apply) failed, empty if it did not.
    pub fn status_msg(&self) -> &str {
        &self.error_msg
    }

    /// `getName`.
    pub fn get_name(&self) -> &'static str {
        "Add Label"
    }

    /// `getLabelName`.
    pub fn get_label_name(&self) -> &str {
        &self.name
    }

    /// `getLabelAddr`.
    pub fn get_label_addr(&self) -> &Address {
        &self.addr
    }

    /// `setLabelAddr`.
    pub fn set_label_addr(&mut self, addr: Address) {
        self.addr = addr;
    }

    /// `setLabelName`.
    pub fn set_label_name(&mut self, name: impl Into<String>) {
        self.name = name.into();
    }

    /// `setNamespace`.
    pub fn set_namespace(&mut self, namespace: Option<Arc<dyn Namespace>>) {
        self.namespace = namespace;
    }

    /// `getSymbol`: the label of the last successful [`apply`](Self::apply).
    pub fn get_symbol(&self) -> Option<&Arc<dyn Symbol>> {
        self.symbol.as_ref()
    }
}

impl Command<dyn Program + 'static> for AddLabelCmd {
    fn apply_to(&mut self, program: &mut (dyn Program + 'static)) -> bool {
        match program.as_program_db() {
            Some(db) => self.apply(db),
            None => {
                self.error_msg = "No symbol table available for program.".to_string();
                false
            }
        }
    }

    fn status_msg(&self) -> Option<String> {
        Some(self.error_msg.clone())
    }

    fn name(&self) -> String {
        self.get_name().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};

    fn program(test: &str) -> Option<ProgramDB> {
        x86_program(test, &[Block { name: ".text", start: 0x1000, bytes: &[0xc3; 16], execute: true }])
    }

    fn names_at(program: &ProgramDB, offset: i64) -> Vec<String> {
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap();
        symbols.get_symbols(&at(program, offset)).unwrap().iter().map(|s| s.get_name().to_string()).collect()
    }

    #[test]
    fn a_label_is_added_in_the_global_namespace() {
        let Some(db) = program("a_label_is_added_in_the_global_namespace") else { return };
        let mut cmd = AddLabelCmd::in_global_namespace(at(&db, 0x1004), "start", SourceType::Analysis);
        assert!(cmd.apply(&db));
        assert_eq!(cmd.status_msg(), "");
        assert_eq!(cmd.get_symbol().map(|s| s.get_name().to_string()).as_deref(), Some("start"));
        assert_eq!(names_at(&db, 0x1004), ["start"]);
        assert_eq!(cmd.get_name(), "Add Label");
        assert_eq!(cmd.get_label_name(), "start");
        assert_eq!(*cmd.get_label_addr(), at(&db, 0x1004));
    }

    #[test]
    fn adding_a_label_that_exists_succeeds_and_keeps_one() {
        let Some(db) = program("adding_a_label_that_exists_succeeds_and_keeps_one") else { return };
        for _ in 0..2 {
            let mut cmd = AddLabelCmd::in_global_namespace(at(&db, 0x1000), "twice", SourceType::Analysis);
            assert!(cmd.apply(&db));
        }
        assert_eq!(names_at(&db, 0x1000), ["twice"]);
    }

    #[test]
    fn a_label_in_a_namespace_is_a_child_of_it() {
        let Some(db) = program("a_label_in_a_namespace_is_a_child_of_it") else { return };
        let namespace = {
            let symbols = db.get_symbol_table();
            let mut symbols = symbols.write().unwrap();
            let global = symbols.get_namespace_by_id(0).unwrap().unwrap();
            symbols.get_or_create_name_space(global, "switchD_1000", SourceType::Analysis).unwrap()
        };
        let mut cmd = AddLabelCmd::new(at(&db, 0x1008), "caseD_1", Some(namespace.clone()), SourceType::Analysis);
        assert!(cmd.apply(&db));
        let symbol = cmd.get_symbol().unwrap();
        assert_eq!(symbol.get_parent_id(), namespace.get_id());
    }

    #[test]
    fn local_namespace_with_no_enclosing_namespace_is_global() {
        let Some(db) = program("local_namespace_with_no_enclosing_namespace_is_global") else { return };
        let mut cmd = AddLabelCmd::with_local_namespace(at(&db, 0x100c), "local", true, SourceType::Analysis);
        assert!(cmd.apply(&db));
        assert_eq!(cmd.get_symbol().unwrap().get_parent_id(), 0);
    }

    #[test]
    fn an_empty_name_or_a_non_memory_address_fails_with_a_message() {
        let Some(db) = program("an_empty_name_or_a_non_memory_address_fails_with_a_message") else { return };
        let mut cmd = AddLabelCmd::in_global_namespace(at(&db, 0x1000), "", SourceType::Analysis);
        assert!(!cmd.apply(&db));
        assert_eq!(cmd.status_msg(), "You must enter a valid label name");

        let mut cmd = AddLabelCmd::in_global_namespace(crate::program::model::address::SpecialAddress::no_address(), "x", SourceType::Analysis);
        assert!(!cmd.apply(&db));
        assert!(cmd.status_msg().starts_with("Invalid name: "), "{}", cmd.status_msg());
    }

    #[test]
    fn the_command_applies_through_a_program_trait_object() {
        let Some(mut db) = program("the_command_applies_through_a_program_trait_object") else { return };
        let mut cmd = AddLabelCmd::in_global_namespace(at(&db, 0x1002), "via_trait", SourceType::Analysis);
        assert!(Command::<dyn Program + 'static>::apply_to(&mut cmd, &mut db));
        assert_eq!(names_at(&db, 0x1002), ["via_trait"]);
    }
}
