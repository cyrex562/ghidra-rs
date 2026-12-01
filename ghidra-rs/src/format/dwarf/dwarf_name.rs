//! Port of `ghidra.app.util.bin.format.dwarf.DWARFName`: the naming information of a DWARF entry:
//! its (possibly modified) name, where it lives in the program's namespaces, and under which
//! organizational category its data type is filed.
//!
//! # Not ported
//!
//! `asNamespace(Program)` / `getParentNamespace(Program)`: see [`NamespacePath`], whose
//! `getNamespace(Program)` they delegate to.

use std::fmt;
use std::sync::Arc;

use crate::format::dwarf::namespace_path::NamespacePath;
use crate::program::model::data::category_path::{CategoryPath, ROOT};
use crate::program::model::symbol::SymbolType;

/// The naming information of a DWARF entry. See the module docs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DWARFName {
    parent: Option<Arc<DWARFName>>,
    organizational_category_path: CategoryPath,
    namespace_path: Arc<NamespacePath>,
    original_name: Option<String>,
}

impl DWARFName {
    /// `DWARFName.createRoot(CategoryPath)`.
    pub fn create_root(root_category: CategoryPath) -> Arc<DWARFName> {
        Arc::new(DWARFName {
            parent: None,
            organizational_category_path: root_category,
            namespace_path: NamespacePath::root(),
            original_name: None,
        })
    }

    /// `DWARFName.fromDataType(DataType)`, given the data type's category path and name.
    pub fn from_data_type(category_path: CategoryPath, name: &str) -> Arc<DWARFName> {
        Arc::new(DWARFName {
            parent: None,
            organizational_category_path: category_path,
            namespace_path: NamespacePath::create(None, name, None),
            original_name: Some(name.to_string()),
        })
    }

    /// `DWARFName.fromList(DWARFName, List<String>)`: a chain of namespaces below `parent`, and
    /// the innermost one.
    pub fn from_list(parent: &Arc<DWARFName>, names: &[String]) -> Arc<DWARFName> {
        let mut parent = Arc::clone(parent);
        for name in names {
            parent = Arc::new(DWARFName::child(&parent, Some(name.clone()), name, Some(SymbolType::Namespace)));
        }
        parent
    }

    fn child(parent: &Arc<DWARFName>, original_name: Option<String>, name: &str, symbol_type: Option<SymbolType>) -> DWARFName {
        DWARFName {
            parent: Some(Arc::clone(parent)),
            organizational_category_path: parent.organizational_category_path.clone(),
            namespace_path: NamespacePath::create(Some(&parent.namespace_path), name, symbol_type),
            original_name,
        }
    }

    /// `getParent()`; the root has none.
    pub fn get_parent(&self) -> Option<&Arc<DWARFName>> {
        self.parent.as_ref()
    }

    /// `isRoot()`.
    pub fn is_root(&self) -> bool {
        self.parent.is_none()
    }

    /// `getOrganizationalCategoryPath()`.
    pub fn get_organizational_category_path(&self) -> &CategoryPath {
        &self.organizational_category_path
    }

    /// `getNamespacePath()`.
    pub fn get_namespace_path(&self) -> &Arc<NamespacePath> {
        &self.namespace_path
    }

    /// `getParentCP()`: the category path of the parent.
    ///
    /// # Panics
    /// On the root, as Java throws a `NullPointerException`.
    pub fn get_parent_cp(&self) -> CategoryPath {
        self.parent.as_ref().expect("the root DWARFName has no parent").as_category_path()
    }

    /// `getName()`: the (possibly modified) name, empty for the root.
    pub fn get_name(&self) -> String {
        self.namespace_path.get_name().unwrap_or_default().to_string()
    }

    /// `replaceName(newName, newOriginalName)`.
    ///
    /// # Panics
    /// On the root.
    pub fn replace_name(&self, new_name: &str, new_original_name: Option<&str>) -> Arc<DWARFName> {
        Arc::new(DWARFName::child(
            self.parent.as_ref().expect("the root DWARFName has no parent"),
            new_original_name.map(str::to_string),
            new_name,
            self.get_type(),
        ))
    }

    /// `replaceType(SymbolType)`.
    ///
    /// # Panics
    /// On the root.
    pub fn replace_type(&self, new_type: Option<SymbolType>) -> Arc<DWARFName> {
        Arc::new(DWARFName::child(
            self.parent.as_ref().expect("the root DWARFName has no parent"),
            self.original_name.clone(),
            &self.get_name(),
            new_type,
        ))
    }

    /// `getType()`.
    pub fn get_type(&self) -> Option<SymbolType> {
        self.namespace_path.get_type()
    }

    /// `asCategoryPath()`: the organizational category extended by the namespace path.
    pub fn as_category_path(&self) -> CategoryPath {
        let parts = self.namespace_path.get_parts();
        if parts.is_empty() {
            self.organizational_category_path.clone()
        } else {
            let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
            self.organizational_category_path.extend(&parts)
        }
    }

    /// `asDataTypePath()`: the parent category path and the name, `None` for the root.
    pub fn as_data_type_path(&self) -> Option<(CategoryPath, String)> {
        (!self.is_root()).then(|| (self.get_parent_cp(), self.get_name()))
    }

    /// `isAnon()`: whether the entry had no name of its own.
    pub fn is_anon(&self) -> bool {
        self.original_name.is_none()
    }

    /// `getOriginalName()`.
    pub fn get_original_name(&self) -> Option<&str> {
        self.original_name.as_deref()
    }

    /// `isNameModified()`.
    pub fn is_name_modified(&self) -> bool {
        match &self.original_name {
            None => true,
            Some(original) => Some(original.as_str()) != self.namespace_path.get_name(),
        }
    }

    /// `createChild(childOriginalName, childName, childType)`.
    pub fn create_child(
        self: &Arc<Self>,
        child_original_name: Option<&str>,
        child_name: &str,
        child_type: Option<SymbolType>,
    ) -> Arc<DWARFName> {
        Arc::new(DWARFName::child(self, child_original_name.map(str::to_string), child_name, child_type))
    }

    /// The `CategoryPath.ROOT` category, for callers building root names.
    pub fn root_category() -> CategoryPath {
        ROOT.clone()
    }
}

impl fmt::Display for DWARFName {
    /// `toString()`: the organizational category and the namespace path.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} || {}", self.organizational_category_path.get_path(), self.namespace_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dwarf_root() -> Arc<DWARFName> {
        DWARFName::create_root(ROOT.extend(&["DWARF"]))
    }

    #[test]
    fn the_root_names_its_category_and_has_no_parent() {
        let root = dwarf_root();
        assert!(root.is_root());
        assert!(root.get_parent().is_none());
        assert_eq!(root.as_category_path().get_path(), "/DWARF");
        assert!(root.as_data_type_path().is_none());
        assert_eq!(root.to_string(), "/DWARF || ROOT(Namespace)");
    }

    #[test]
    fn a_child_is_filed_under_its_parents_namespaces_in_the_organizational_category() {
        let root = dwarf_root();
        let ns = root.create_child(Some("std"), "std", Some(SymbolType::Namespace));
        let func = ns.create_child(Some("foo"), "foo", Some(SymbolType::Function));
        assert_eq!(func.get_name(), "foo");
        assert_eq!(func.get_type(), Some(SymbolType::Function));
        assert_eq!(func.get_parent_cp().get_path(), "/DWARF/std");
        assert_eq!(func.as_category_path().get_path(), "/DWARF/std/foo");
        let (category, name) = func.as_data_type_path().unwrap();
        assert_eq!((category.get_path().as_str(), name.as_str()), ("/DWARF/std", "foo"));
        assert_eq!(func.get_namespace_path().get_parts(), vec!["std".to_string(), "foo".to_string()]);
    }

    #[test]
    fn anonymous_and_renamed_entries_report_their_names_as_modified() {
        let root = dwarf_root();
        let anon = root.create_child(None, "anon_struct.dwarf_10", Some(SymbolType::Class));
        assert!(anon.is_anon());
        assert!(anon.is_name_modified());
        let plain = root.create_child(Some("main"), "main", Some(SymbolType::Function));
        assert!(!plain.is_anon());
        assert!(!plain.is_name_modified());
        let renamed = plain.replace_name("main_1", Some("main"));
        assert!(renamed.is_name_modified());
        assert_eq!(renamed.get_original_name(), Some("main"));
        assert_eq!(renamed.get_type(), Some(SymbolType::Function));
        let retyped = plain.replace_type(None);
        assert_eq!(retyped.get_type(), None);
        assert_eq!(retyped.get_name(), "main");
    }

    #[test]
    fn from_list_chains_namespaces_below_a_parent() {
        let root = dwarf_root();
        let leaf = DWARFName::from_list(&root, &["a".to_string(), "b".to_string()]);
        assert_eq!(leaf.get_name(), "b");
        assert_eq!(leaf.get_namespace_path().as_formatted_string(), "a::b");
        assert_eq!(leaf.get_type(), Some(SymbolType::Namespace));
        assert!(Arc::ptr_eq(&DWARFName::from_list(&root, &[]), &root));
    }

    #[test]
    fn a_name_for_a_data_type_is_rooted_in_the_types_category() {
        let name = DWARFName::from_data_type(ROOT.extend(&["DWARF", "x"]), "int");
        assert!(name.is_root());
        assert_eq!(name.get_name(), "int");
        assert_eq!(name.get_original_name(), Some("int"));
        assert_eq!(name.get_organizational_category_path().get_path(), "/DWARF/x");
    }
}
