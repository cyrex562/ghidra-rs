//! The [`Namespace`] objects a program database hands out for its namespace symbols.
//!
//! Java's `SymbolManager` returns `NamespaceDB` objects wrapping the namespace's symbol (and
//! `GlobalNamespace` for the root). Here a [`SymbolNamespace`] is the symbol plus its parent
//! chain, resolved when the namespace is looked up, and [`global_namespace`] is the root every
//! chain ends in.

use std::sync::Arc;

use crate::program::model::address::global_namespace::{GlobalNamespace, GLOBAL_NAMESPACE_NAME};
use crate::program::model::symbol::{Namespace, NamespaceType, Symbol, SymbolType, GLOBAL_NAMESPACE_ID};

/// A namespace stored as a symbol (`SymbolType::Namespace` or `Class`) of the program.
pub struct SymbolNamespace {
    symbol: Arc<dyn Symbol>,
    parent: Arc<dyn Namespace>,
}

impl SymbolNamespace {
    /// The namespace of `symbol`, inside `parent`.
    pub fn new(symbol: Arc<dyn Symbol>, parent: Arc<dyn Namespace>) -> Self {
        SymbolNamespace { symbol, parent }
    }
}

impl Namespace for SymbolNamespace {
    fn get_symbol(&self) -> Arc<dyn Symbol> {
        self.symbol.clone()
    }

    fn get_id(&self) -> i64 {
        self.symbol.get_id()
    }

    fn get_parent_namespace(&self) -> Option<Arc<dyn Namespace>> {
        Some(self.parent.clone())
    }

    fn get_type(&self) -> NamespaceType {
        match self.symbol.get_symbol_type() {
            SymbolType::Class => NamespaceType::Class,
            SymbolType::Library => NamespaceType::Library,
            _ => NamespaceType::Namespace,
        }
    }
}

/// The root of every program's namespace tree: id [`GLOBAL_NAMESPACE_ID`], named `Global`.
struct RootNamespace {
    symbol: Arc<dyn Symbol>,
}

impl Namespace for RootNamespace {
    fn get_symbol(&self) -> Arc<dyn Symbol> {
        self.symbol.clone()
    }

    fn get_name(&self) -> String {
        GLOBAL_NAMESPACE_NAME.to_string()
    }

    fn get_id(&self) -> i64 {
        GLOBAL_NAMESPACE_ID
    }

    fn get_parent_namespace(&self) -> Option<Arc<dyn Namespace>> {
        None
    }
}

/// A global namespace (`Program.getGlobalNamespace()`).
pub fn global_namespace() -> Arc<dyn Namespace> {
    Arc::new(RootNamespace { symbol: Arc::new(GlobalNamespace::empty().symbol()) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::database::symbol::symbol_db::SymbolDB;
    use crate::program::model::address::SpecialAddress;
    use crate::program::model::symbol::SourceType;

    #[test]
    fn global_namespace_is_the_root() {
        let global = global_namespace();
        assert!(global.is_global());
        assert_eq!(global.get_name(), "Global");
        assert!(global.get_parent_namespace().is_none());
        assert!(global.get_path_list(false).is_empty());
    }

    #[test]
    fn symbol_namespace_walks_to_its_parent() {
        let global = global_namespace();
        let outer: Arc<dyn Namespace> = Arc::new(SymbolNamespace::new(
            Arc::new(SymbolDB::new(
                3,
                "__DATA".into(),
                SpecialAddress::no_address(),
                SymbolType::Namespace,
                GLOBAL_NAMESPACE_ID,
                true,
                SourceType::Imported,
            )),
            global,
        ));
        let inner = SymbolNamespace::new(
            Arc::new(SymbolDB::new(
                4,
                "inner".into(),
                SpecialAddress::no_address(),
                SymbolType::Namespace,
                3,
                true,
                SourceType::Imported,
            )),
            outer,
        );
        assert_eq!(inner.get_id(), 4);
        assert!(!inner.is_global());
        assert_eq!(inner.get_type(), NamespaceType::Namespace);
        assert_eq!(inner.get_parent_namespace().unwrap().get_id(), 3);
        assert_eq!(inner.get_path_list(false), vec!["__DATA".to_string(), "inner".to_string()]);
    }
}
