//! Port of `ghidra.app.cmd.label.SetLabelPrimaryCmd`: a command that makes a label the primary
//! symbol of its address.
//!
//! The command works on a [`ProgramDB`] through its symbol table, as
//! [`AddLabelCmd`](crate::app::cmd::label::add_label_cmd::AddLabelCmd) does.

use std::sync::Arc;

use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::symbol::{Namespace, SourceType, Symbol, SymbolTable, SymbolType, GLOBAL_NAMESPACE_ID};

/// Command to set the primary state of a label. Port of `SetLabelPrimaryCmd`.
pub struct SetLabelPrimaryCmd {
    addr: Address,
    name: String,
    namespace: Option<Arc<dyn Namespace>>,
    error_msg: Option<String>,
    symbol: Option<Arc<dyn Symbol>>,
}

impl SetLabelPrimaryCmd {
    /// `SetLabelPrimaryCmd(Address, String, Namespace)`: makes the label `name` of `namespace`
    /// (the global namespace when `None`) at `addr` primary.
    pub fn new(addr: Address, name: impl Into<String>, namespace: Option<Arc<dyn Namespace>>) -> Self {
        SetLabelPrimaryCmd { addr, name: name.into(), namespace, error_msg: None, symbol: None }
    }

    /// `applyTo(Program)`. When a function's symbol is primary at the address, it keeps that
    /// place: the label is deleted, the function symbol is renamed to the label's name and
    /// namespace, and a label with the old name is put back (unless one of the names is
    /// DEFAULT). False, with [`get_status_msg`](Self::get_status_msg) set, when the label does not
    /// exist or cannot be made primary.
    pub fn apply(&mut self, program: &ProgramDB) -> bool {
        let symbols = program.get_symbol_table();
        let mut symbols = symbols.write().unwrap_or_else(|p| p.into_inner());
        let old_symbol = match symbols.get_primary_symbol(&self.addr) {
            Ok(Some(symbol)) => symbol,
            _ => {
                self.error_msg = Some(format!("No Symbols at address: {}", self.addr));
                return false;
            }
        };

        let namespace_id = self.namespace.as_ref().map_or(GLOBAL_NAMESPACE_ID, |namespace| namespace.get_id());
        let found = symbols.get_symbols(&self.addr).unwrap_or_default().into_iter().find(|symbol| {
            symbol.get_name() == self.name && symbol.get_parent_id() == namespace_id
        });
        let Some(mut symbol) = found else {
            // no new symbol - not an error condition if the previous symbol was dynamic. The
            // assumption here is that the user has performed an operation that did not actually
            // change the state of the symbol, like changing the namespace of a default symbol,
            // which has no effect
            if !old_symbol.is_dynamic() {
                self.error_msg = Some(format!(
                    "Symbol {} does not exist in namespace {} at address {}",
                    self.name,
                    self.namespace.as_ref().map_or_else(|| "Global".to_string(), |namespace| namespace.get_name()),
                    self.addr
                ));
                return false;
            }
            return true;
        };
        if old_symbol.get_symbol_type() == SymbolType::Function {
            if old_symbol.get_id() == symbol.get_id() {
                self.symbol = Some(symbol);
                return true; // function symbol is already primary
            }
            // keep the function symbol and rename it to the new symbol name; (first have to
            // delete the new symbol).
            let old_name = old_symbol.get_name().to_string();
            let old_source = old_symbol.get_source();
            let mut old_parent_id = old_symbol.get_parent_id();
            let mut new_namespace_id = namespace_id;
            if namespace_id == old_symbol.get_id() {
                // local label promotion - switch names but not namespaces
                old_parent_id = namespace_id;
                new_namespace_id = old_symbol.get_parent_id();
            }
            let symbol_source = symbol.get_source();
            symbols.delete_symbol(symbol.get_id());
            if let Err(e) =
                symbols.set_symbol_name_and_namespace(old_symbol.get_id(), &self.name, Some(new_namespace_id), symbol_source)
            {
                self.error_msg = Some(format!("{e:?}"));
                return false;
            }
            symbol = symbols.get_symbol(old_symbol.get_id()).ok().flatten().unwrap_or(old_symbol);
            // If renamed oldSymbol is now Default source don't keep old name (handles special
            // Thunk rename case)
            if old_source != SourceType::Default && symbol.get_source() != SourceType::Default {
                // put the other symbol back using the old namespace and old source
                if let Ok(Some(old_parent)) = symbols.get_namespace_by_id(old_parent_id) {
                    let _ = symbols.create_label_in_namespace(&self.addr, &old_name, old_parent, old_source);
                }
            }
            self.symbol = Some(symbol);
            return true;
        }
        if !symbols.set_primary_symbol(symbol.get_id()).unwrap_or(false) {
            self.error_msg = Some(format!("Set primary not permitted for {}", symbol.get_name()));
            return false;
        }
        self.symbol = symbols.get_symbol(symbol.get_id()).ok().flatten().or(Some(symbol));
        true
    }

    /// `getStatusMsg`: why the last [`apply`](Self::apply) failed, `None` if it did not.
    pub fn get_status_msg(&self) -> Option<&str> {
        self.error_msg.as_deref()
    }

    /// `getName`.
    pub fn get_name(&self) -> &'static str {
        "Set Primary Label"
    }

    /// `getSymbol`: the transformed symbol (`None` if the command did not execute successfully).
    pub fn get_symbol(&self) -> Option<&Arc<dyn Symbol>> {
        self.symbol.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feature::fid::hash::test_support::{function_with_body, toy_address, toy_program};
    use crate::program::model::symbol::SymbolTable;

    fn create_label(program: &ProgramDB, offset: i64, name: &str, source: SourceType) {
        let symbols = program.get_symbol_table();
        symbols.write().unwrap().create_label(&toy_address(program, offset), name, source).unwrap();
    }

    fn primary_name(program: &ProgramDB, offset: i64) -> String {
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap();
        symbols.get_primary_symbol(&toy_address(program, offset)).unwrap().unwrap().get_name().to_string()
    }

    fn names(program: &ProgramDB, offset: i64) -> Vec<String> {
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap();
        let mut names: Vec<String> = symbols
            .get_symbols(&toy_address(program, offset))
            .unwrap()
            .iter()
            .map(|s| s.get_name().to_string())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_label_becomes_the_primary_symbol_of_a_data_address() {
        let program = toy_program(&[0x31, 0x00]);
        create_label(&program, 0x1000, "first", SourceType::Analysis);
        create_label(&program, 0x1000, "second", SourceType::Analysis);
        assert_eq!(primary_name(&program, 0x1000), "first");

        let mut cmd = SetLabelPrimaryCmd::new(toy_address(&program, 0x1000), "second", None);
        assert!(cmd.apply(&program), "{:?}", cmd.get_status_msg());
        assert_eq!(primary_name(&program, 0x1000), "second");
        assert_eq!(cmd.get_symbol().unwrap().get_name(), "second");
        assert_eq!(cmd.get_name(), "Set Primary Label");
    }

    #[test]
    fn an_address_with_no_symbol_fails() {
        let program = toy_program(&[0x31, 0x00]);
        let mut cmd = SetLabelPrimaryCmd::new(toy_address(&program, 0x1000), "x", None);
        assert!(!cmd.apply(&program));
        assert!(cmd.get_status_msg().unwrap().starts_with("No Symbols at address: "));
    }

    #[test]
    fn a_missing_label_fails() {
        let program = toy_program(&[0x31, 0x00]);
        create_label(&program, 0x1000, "first", SourceType::Analysis);
        let mut cmd = SetLabelPrimaryCmd::new(toy_address(&program, 0x1000), "nothere", None);
        assert!(!cmd.apply(&program));
        assert!(cmd.get_status_msg().unwrap().starts_with("Symbol nothere does not exist in namespace "));
        assert!(cmd.get_symbol().is_none());
    }

    #[test]
    fn an_already_primary_label_is_refused_as_java_does() {
        let program = toy_program(&[0x31, 0x00]);
        create_label(&program, 0x1000, "first", SourceType::Analysis);
        let mut cmd = SetLabelPrimaryCmd::new(toy_address(&program, 0x1000), "first", None);
        assert!(!cmd.apply(&program));
        assert_eq!(cmd.get_status_msg(), Some("Set primary not permitted for first"));
    }

    #[test]
    fn a_function_symbol_keeps_the_primary_place_and_takes_the_labels_name() {
        let program = toy_program(&[0x31, 0x00]);
        function_with_body(&program, 0x1000, &[(0x1000, 0x1001)]); // a function named "f"
        create_label(&program, 0x1000, "alias", SourceType::Analysis);
        assert_eq!(primary_name(&program, 0x1000), "f");

        let mut cmd = SetLabelPrimaryCmd::new(toy_address(&program, 0x1000), "alias", None);
        assert!(cmd.apply(&program), "{:?}", cmd.get_status_msg());
        // the function was renamed to the label's name, and the old name put back as a label
        assert_eq!(primary_name(&program, 0x1000), "alias");
        assert_eq!(names(&program, 0x1000), ["alias", "f"]);
        assert_eq!(program.function_name_at(&toy_address(&program, 0x1000)).as_deref(), Some("alias"));
    }

    #[test]
    fn a_function_symbol_that_is_already_primary_is_a_success() {
        let program = toy_program(&[0x31, 0x00]);
        function_with_body(&program, 0x1000, &[(0x1000, 0x1001)]);
        let mut cmd = SetLabelPrimaryCmd::new(toy_address(&program, 0x1000), "f", None);
        assert!(cmd.apply(&program));
        assert_eq!(names(&program, 0x1000), ["f"]);
    }
}
