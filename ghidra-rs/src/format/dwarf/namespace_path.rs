//! Port of `ghidra.app.util.bin.format.dwarf.NamespacePath`: a chain of (name, symbol type)
//! elements that names a DWARF entry's namespace.
//!
//! # Not ported
//!
//! `getNamespace(Program)`, which finds or creates the Ghidra namespace (or class) the path
//! names. The program's symbol table has no namespaces to create (a symbol's parent is the global
//! namespace), so only paths of the root are resolvable; callers test [`NamespacePath::is_root`].

use std::fmt;
use std::sync::{Arc, LazyLock};

use crate::program::model::symbol::{DefaultSymbolUtilities, SymbolType, SymbolUtilities};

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
}
