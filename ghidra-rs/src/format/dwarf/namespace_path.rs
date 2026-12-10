//! Port of `ghidra.app.util.bin.format.dwarf.NamespacePath`: a chain of (name, symbol type)
//! elements that names a DWARF entry's namespace.
//! [`NamespacePath::get_namespace`] finds or creates the Ghidra namespace (or class) the path
//! names in a program.

use std::fmt;
use std::sync::{Arc, LazyLock};

use crate::program::database::program_db::ProgramDB;
use crate::program::database::symbol::namespace_ref::global_namespace;
use crate::program::model::symbol::{
    DefaultSymbolUtilities, Namespace, SourceType, SymbolType, SymbolUtilities,
};
use crate::util::msg::Msg;

/// `Namespace.DELIMITER`.
const DELIMITER: &str = "::";

static ROOT: LazyLock<Arc<NamespacePath>> =
    LazyLock::new(|| Arc::new(NamespacePath { parent: None, name: None, symbol_type: Some(SymbolType::Namespace) }));

/// A path of namespaces, each a name and the type of symbol it is.
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct NamespacePath {
    parent: Option<Arc<NamespacePath>>,
    name: Option<String>,
    symbol_type: Option<SymbolType>,
}

impl NamespacePath {
    /// `NamespacePath.ROOT`.
    pub fn root() -> Arc<NamespacePath> {
        Arc::clone(&ROOT)
    }

    /// `NamespacePath.create(parent, name, type)`: a child of `parent` (the root if `None`), whose
    /// name has its invalid symbol characters replaced.
    pub fn create(parent: Option<&Arc<NamespacePath>>, name: &str, symbol_type: Option<SymbolType>) -> Arc<NamespacePath> {
        Arc::new(NamespacePath {
            parent: Some(parent.cloned().unwrap_or_else(NamespacePath::root)),
            name: DefaultSymbolUtilities.replace_invalid_chars(Some(name), true),
            symbol_type,
        })
    }

    /// `isRoot()`.
    pub fn is_root(&self) -> bool {
        self.parent.is_none()
    }

    /// `getName()`; the root has none.
    pub fn get_name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// `getParent()`; the root has none.
    pub fn get_parent(&self) -> Option<&Arc<NamespacePath>> {
        self.parent.as_ref()
    }

    /// `getType()`.
    pub fn get_type(&self) -> Option<SymbolType> {
        self.symbol_type
    }

    /// `flattenSymbolTypeForDNI`: a class stays one, every other type is a plain namespace.
    fn flatten_symbol_type_for_dni(symbol_type: Option<SymbolType>) -> SymbolType {
        if symbol_type == Some(SymbolType::Class) {
            SymbolType::Class
        } else {
            SymbolType::Namespace
        }
    }

    /// `getNamespace(Program)`: this path as a [`Namespace`] of `program`, creating the missing
    /// elements (a namespace, or a class for a [`SymbolType::Class`] element). A namespace that is
    /// there and should be a class is converted to one; a class that should be a namespace stays
    /// one. Any other conflict, or a failure to create an element, is logged and the program's
    /// global namespace answers.
    pub fn get_namespace(&self, program: &ProgramDB) -> Arc<dyn Namespace> {
        let (Some(parent), Some(name)) = (&self.parent, self.name.as_deref()) else {
            return global_namespace();
        };
        let parent_namespace = parent.get_namespace(program);
        let target = Self::flatten_symbol_type_for_dni(self.symbol_type);
        let symbols = program.get_symbol_table();
        let mut symbols = symbols.write().unwrap_or_else(|p| p.into_inner());
        let existing = match symbols.get_first_non_function_namespace(parent_namespace.get_id(), name) {
            Ok(existing) => existing,
            Err(e) => {
                Msg::error("NamespacePath", &format!("Failed to create Ghidra namespace for {}: {e}", self.as_namespace_string()));
                return global_namespace();
            }
        };
        let failed = |e: &dyn fmt::Display| {
            Msg::error("NamespacePath", &format!("Failed to create Ghidra namespace for {}: {e}", self.as_namespace_string()));
            global_namespace()
        };
        let Some(existing) = existing else {
            return match symbols.create_namespace_symbol(parent_namespace.as_ref(), name, target, SourceType::Imported) {
                Ok(created) => created,
                Err(e) => failed(&e),
            };
        };
        let existing_type = existing.get_symbol().get_symbol_type();
        if existing_type == target {
            existing
        } else if existing_type == SymbolType::Namespace && target == SymbolType::Class {
            match symbols.convert_namespace_to_class(existing.get_id()) {
                Ok(true) => symbols
                    .get_namespace_by_id(existing.get_id())
                    .ok()
                    .flatten()
                    .unwrap_or_else(global_namespace),
                Ok(false) => existing,
                Err(e) => failed(&e),
            }
        } else if existing_type == SymbolType::Class && target == SymbolType::Namespace {
            // silently allow this
            existing
        } else {
            Msg::error("NamespacePath", &format!("Error getting Ghidra namespace for {}", self.as_namespace_string()));
            global_namespace()
        }
    }

    /// The path's elements from the root down, root included.
    fn in_order(&self) -> Vec<&NamespacePath> {
        let mut elements = vec![self];
        let mut current = self;
        while let Some(parent) = &current.parent {
            elements.push(parent);
            current = parent;
        }
        elements.reverse();
        elements
    }

    /// `asNamespaceString()`: every element's name (`ROOT` for the root) joined by `::`.
    pub fn as_namespace_string(&self) -> String {
        self.in_order()
            .iter()
            .map(|nsp| if nsp.is_root() { "ROOT" } else { nsp.name.as_deref().unwrap_or("") })
            .collect::<Vec<_>>()
            .join(DELIMITER)
    }

    /// `asFormattedString()`: the names of the non-root elements joined by `::`.
    pub fn as_formatted_string(&self) -> String {
        self.get_parts().join(DELIMITER)
    }

    /// `getParts()`: the names of the non-root elements, outermost first.
    pub fn get_parts(&self) -> Vec<String> {
        self.in_order()
            .iter()
            .filter(|nsp| !nsp.is_root())
            .map(|nsp| nsp.name.clone().unwrap_or_default())
            .collect()
    }
}

impl fmt::Display for NamespacePath {
    /// `toString()`: `ROOT(Namespace)::name(Class)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parts: Vec<String> = self
            .in_order()
            .iter()
            .map(|nsp| {
                let name = if nsp.is_root() { "ROOT" } else { nsp.name.as_deref().unwrap_or("") };
                match nsp.symbol_type {
                    Some(t) => format!("{name}({})", t.name()),
                    None => format!("{name}(unknown type)"),
                }
            })
            .collect();
        f.write_str(&parts.join(DELIMITER))
    }
}

impl PartialOrd for NamespacePath {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for NamespacePath {
    /// `compareTo`: the root sorts after everything, siblings by name, otherwise by parent.
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (&self.parent, &other.parent) {
            (None, None) => std::cmp::Ordering::Equal,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some(_), None) => std::cmp::Ordering::Less,
            (Some(parent), Some(other_parent)) => {
                if Arc::ptr_eq(parent, other_parent) {
                    self.name.cmp(&other.name)
                } else {
                    parent.cmp(other_parent)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_root_has_no_name_or_parts() {
        let root = NamespacePath::root();
        assert!(root.is_root());
        assert_eq!(root.get_name(), None);
        assert!(root.get_parts().is_empty());
        assert_eq!(root.as_namespace_string(), "ROOT");
        assert_eq!(root.as_formatted_string(), "");
        assert_eq!(root.to_string(), "ROOT(Namespace)");
    }

    #[test]
    fn children_extend_the_path_and_have_invalid_characters_replaced() {
        let outer = NamespacePath::create(None, "std", Some(SymbolType::Namespace));
        let inner = NamespacePath::create(Some(&outer), "my class", Some(SymbolType::Class));
        assert!(!inner.is_root());
        assert_eq!(inner.get_name(), Some("my_class"));
        assert_eq!(inner.get_type(), Some(SymbolType::Class));
        assert_eq!(inner.get_parts(), vec!["std".to_string(), "my_class".to_string()]);
        assert_eq!(inner.as_formatted_string(), "std::my_class");
        assert_eq!(inner.as_namespace_string(), "ROOT::std::my_class");
        assert_eq!(inner.to_string(), "ROOT(Namespace)::std(Namespace)::my_class(Class)");
        assert!(Arc::ptr_eq(inner.get_parent().unwrap(), &outer));
        assert!(Arc::ptr_eq(outer.get_parent().unwrap(), &NamespacePath::root()));
    }

    #[test]
    fn paths_are_equal_when_their_elements_are_and_siblings_order_by_name() {
        let a = NamespacePath::create(None, "a", Some(SymbolType::Namespace));
        let a2 = NamespacePath::create(None, "a", Some(SymbolType::Namespace));
        let b = NamespacePath::create(None, "b", Some(SymbolType::Namespace));
        assert_eq!(a, a2);
        assert_ne!(a, b);
        assert!(a < b);
        assert!(*a < *NamespacePath::root());
    }

    use crate::format::dwarf::dwarf_test_support::{fixture_program, FUNCS_O0_G};
    use crate::program::model::symbol::GLOBAL_NAMESPACE_ID;

    #[test]
    fn the_root_is_the_global_namespace() {
        let Some(db) = fixture_program("the_root_is_the_global_namespace", FUNCS_O0_G) else { return };
        assert_eq!(NamespacePath::root().get_namespace(&db).get_id(), GLOBAL_NAMESPACE_ID);
    }

    #[test]
    fn missing_elements_are_created_as_namespaces_and_classes_and_found_again() {
        let Some(db) = fixture_program("missing_elements_are_created_as_namespaces_and_classes_and_found_again", FUNCS_O0_G) else {
            return;
        };
        let outer = NamespacePath::create(None, "std", Some(SymbolType::Namespace));
        let class = NamespacePath::create(Some(&outer), "Stack", Some(SymbolType::Class));
        let made = class.get_namespace(&db);
        assert_eq!(made.get_symbol().get_symbol_type(), SymbolType::Class);
        assert_eq!(made.get_name(), "Stack");
        let parent = made.get_parent_namespace().unwrap();
        assert_eq!(parent.get_name(), "std");
        assert_eq!(parent.get_symbol().get_symbol_type(), SymbolType::Namespace);
        assert_eq!(parent.get_parent_namespace().unwrap().get_id(), GLOBAL_NAMESPACE_ID);
        // a second lookup finds them
        assert_eq!(class.get_namespace(&db).get_id(), made.get_id());
        assert_eq!(outer.get_namespace(&db).get_id(), parent.get_id());
    }

    #[test]
    fn a_namespace_asked_for_as_a_class_becomes_one_and_a_class_asked_for_as_a_namespace_stays() {
        let Some(db) = fixture_program(
            "a_namespace_asked_for_as_a_class_becomes_one_and_a_class_asked_for_as_a_namespace_stays",
            FUNCS_O0_G,
        ) else {
            return;
        };
        let as_namespace = NamespacePath::create(None, "Widget", Some(SymbolType::Namespace));
        let as_class = NamespacePath::create(None, "Widget", Some(SymbolType::Class));
        let first = as_namespace.get_namespace(&db);
        assert_eq!(first.get_symbol().get_symbol_type(), SymbolType::Namespace);
        let converted = as_class.get_namespace(&db);
        assert_eq!(converted.get_id(), first.get_id());
        assert_eq!(converted.get_symbol().get_symbol_type(), SymbolType::Class);
        // the other way round is silently allowed
        let again = as_namespace.get_namespace(&db);
        assert_eq!(again.get_id(), first.get_id());
        assert_eq!(again.get_symbol().get_symbol_type(), SymbolType::Class);
    }

    #[test]
    fn a_function_of_the_same_name_does_not_stand_in_for_the_namespace() {
        use crate::program::model::address::AddressSet;
        let Some(db) = fixture_program("a_function_of_the_same_name_does_not_stand_in_for_the_namespace", FUNCS_O0_G) else {
            return;
        };
        let at = crate::app::plugin::core::analysis::test_support::at(&db, 0x401156);
        db.create_function("Holder", &at, &AddressSet::from_address(at.clone()), SourceType::Imported).unwrap();
        let class = NamespacePath::create(None, "Holder", Some(SymbolType::Class)).get_namespace(&db);
        assert_eq!(class.get_symbol().get_symbol_type(), SymbolType::Class);
        assert_ne!(class.get_id(), GLOBAL_NAMESPACE_ID);
    }
}
