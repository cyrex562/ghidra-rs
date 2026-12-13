//! The named types of a program's data type store, each filed under its category path.
//!
//! # Rust shape
//!
//! Ghidra's `DataTypeManager` identifies a type by its category path and its name: two types may
//! share a name in different categories (`getDataType(CategoryPath, String)` finds exactly one,
//! `findDataTypes(String, List)` every one of a name). The store here is the keyed map that
//! identity needs, `(category path, name) -> T`, held as a map from a name to the entries of
//! that name in category-path order, so the by-name search of `findDataTypes` is one lookup. The
//! category is the path string (`/` for the root, as `CategoryPath.getPath`); the empty string
//! means the root as well and is stored as `/`. The values stay plain data: the store is cloned
//! into snapshots a decompile reads without holding the program.

use std::collections::HashMap;

use super::category_path::CategoryPath;
use super::function_definition_value::NamedTypeDefinition;

/// The named types of a program's data type store: what each named type a signature mentions is.
pub type NamedTypeStore = CategorizedTypes<NamedTypeDefinition>;

/// The root category path (`CategoryPath.ROOT.getPath()`).
pub const ROOT_CATEGORY: &str = "/";

/// The path string a category is stored under: the root is `/` whether it was given as `/` or as
/// the empty string.
pub fn normalize_category(category: &str) -> &str {
    if category.is_empty() {
        ROOT_CATEGORY
    } else {
        category
    }
}

/// The relative category path of the namespace whose names from the global namespace down are
/// `names`: each name escaped and preceded by `/` (`DataTypeUtilities.getRelativeCategoryPaths`),
/// the empty string for the global namespace.
pub fn relative_category_path(names: &[String]) -> String {
    let mut path = String::new();
    for name in names {
        path.push('/');
        path.push_str(&CategoryPath::escape_string(name));
    }
    path
}

/// The types of a data type store, by category path and name. `T` is what the store holds of a
/// type: the [`NamedTypeDefinition`] of a named type a signature mentions (see
/// [`NamedTypeStore`]), or a resolved `DataType`.
///
/// Compares equal when it holds the same types in the same categories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CategorizedTypes<T> {
    /// The entries of each name, as `(category path, value)` sorted by category path (the order
    /// `DataTypeComparator` gives types of one name).
    by_name: HashMap<String, Vec<(String, T)>>,
}

impl<T> Default for CategorizedTypes<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> CategorizedTypes<T> {
    /// An empty store.
    pub fn new() -> Self {
        Self { by_name: HashMap::new() }
    }

    /// The number of types held.
    pub fn len(&self) -> usize {
        self.by_name.values().map(Vec::len).sum()
    }

    /// Whether the store holds no type.
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    /// Files `value` under `category` and `name`, replacing the type already there; answers the
    /// replaced value.
    pub fn insert(&mut self, category: &str, name: &str, value: T) -> Option<T> {
        let category = normalize_category(category);
        let entries = self.by_name.entry(name.to_string()).or_default();
        match entries.binary_search_by(|(c, _)| c.as_str().cmp(category)) {
            Ok(at) => Some(std::mem::replace(&mut entries[at].1, value)),
            Err(at) => {
                entries.insert(at, (category.to_string(), value));
                None
            }
        }
    }

    /// Files `value` unless the store already holds a type of that category and name; true when
    /// it was filed.
    pub fn insert_if_absent(&mut self, category: &str, name: &str, value: T) -> bool {
        if self.contains(category, name) {
            return false;
        }
        self.insert(category, name, value);
        true
    }

    /// `DataTypeManager.getDataType(CategoryPath, String)`: the type of exactly this category and
    /// name.
    pub fn get(&self, category: &str, name: &str) -> Option<&T> {
        let category = normalize_category(category);
        let entries = self.by_name.get(name)?;
        let at = entries.binary_search_by(|(c, _)| c.as_str().cmp(category)).ok()?;
        Some(&entries[at].1)
    }

    /// Whether the store holds a type of exactly this category and name.
    pub fn contains(&self, category: &str, name: &str) -> bool {
        self.get(category, name).is_some()
    }

    /// `DataTypeManager.findDataTypes(String, List)`: every type called `name`, in whatever
    /// category, as `(category path, value)` in category-path order.
    pub fn find_data_types(&self, name: &str) -> &[(String, T)] {
        self.by_name.get(name).map_or(&[], Vec::as_slice)
    }

    /// Whether any category holds a type called `name`.
    pub fn contains_name(&self, name: &str) -> bool {
        self.by_name.contains_key(name)
    }

    /// The type a bare name stands for, as `DemangledDataType.findDataType` takes it when there is
    /// no namespace: the one in the root category, else the last of the name's types in category
    /// order. Answers its category path and value.
    pub fn find_by_name(&self, name: &str) -> Option<(&str, &T)> {
        let entries = self.by_name.get(name)?;
        let chosen = entries.iter().find(|(c, _)| c == ROOT_CATEGORY).or_else(|| entries.last())?;
        Some((chosen.0.as_str(), &chosen.1))
    }

    /// The value [`find_by_name`](Self::find_by_name) finds.
    pub fn get_by_name(&self, name: &str) -> Option<&T> {
        self.find_by_name(name).map(|(_, value)| value)
    }

    /// The type of `category` and `name` when the store holds that exactly, otherwise the type a
    /// bare `name` stands for: how a signature that names a type is looked up, whose category is
    /// the one its source filed the type under.
    pub fn get_or_by_name(&self, category: &str, name: &str) -> Option<&T> {
        self.get(category, name).or_else(|| self.get_by_name(name))
    }

    /// [`get_or_by_name`](Self::get_or_by_name), answering the category path the type found is filed
    /// under with it (the one asked for when the store holds the type exactly there).
    pub fn find_or_by_name(&self, category: &str, name: &str) -> Option<(&str, &T)> {
        let category = normalize_category(category);
        let entries = self.by_name.get(name)?;
        match entries.binary_search_by(|(c, _)| c.as_str().cmp(category)) {
            Ok(at) => Some((entries[at].0.as_str(), &entries[at].1)),
            Err(_) => self.find_by_name(name),
        }
    }

    /// Every type as `(category path, name, value)`, in no particular order across names.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str, &T)> {
        self.by_name
            .iter()
            .flat_map(|(name, entries)| entries.iter().map(move |(category, value)| (category.as_str(), name.as_str(), value)))
    }

    /// Files every type of `other` into this store, replacing a type of the same category and name.
    pub fn extend_from(&mut self, other: &CategorizedTypes<T>)
    where
        T: Clone,
    {
        for (category, name, value) in other.iter() {
            self.insert(category, name, value.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::data::function_definition_value::{CompositeValue, SignatureDataType};

    fn typedef(builtin: &str) -> NamedTypeDefinition {
        NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn(builtin.into()), length: 4 }
    }

    fn structure(length: i32) -> NamedTypeDefinition {
        NamedTypeDefinition::Structure(CompositeValue { length, alignment: 1, components: Vec::new() })
    }

    #[test]
    fn the_same_name_lives_in_two_categories() {
        let mut store = NamedTypeStore::new();
        assert!(store.insert("/", "Widget", structure(4)).is_none());
        assert!(store.insert("/Demangler/ui", "Widget", structure(0)).is_none());
        assert_eq!(store.len(), 2);
        assert_eq!(store.get("/", "Widget"), Some(&structure(4)));
        assert_eq!(store.get("/Demangler/ui", "Widget"), Some(&structure(0)));
        assert_eq!(store.get("/Demangler", "Widget"), None);
        // replacing is per category and name
        assert_eq!(store.insert("/Demangler/ui", "Widget", structure(8)), Some(structure(0)));
        assert_eq!(store.get("/", "Widget"), Some(&structure(4)));
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn the_empty_category_is_the_root() {
        let mut store = NamedTypeStore::new();
        store.insert("", "size_t", typedef("ulong"));
        assert_eq!(store.get("/", "size_t"), Some(&typedef("ulong")));
        assert!(store.contains("", "size_t"));
        assert!(!store.insert_if_absent("/", "size_t", typedef("uint")));
        assert_eq!(store.get("", "size_t"), Some(&typedef("ulong")));
    }

    #[test]
    fn find_data_types_lists_every_category_in_path_order() {
        let mut store = NamedTypeStore::new();
        store.insert("/b", "T", structure(2));
        store.insert("/", "T", structure(1));
        store.insert("/a/c", "T", structure(3));
        let found: Vec<&str> = store.find_data_types("T").iter().map(|(c, _)| c.as_str()).collect();
        assert_eq!(found, ["/", "/a/c", "/b"]);
        assert!(store.find_data_types("U").is_empty());
    }

    #[test]
    fn a_bare_name_prefers_the_root_category_else_the_last() {
        let mut store = NamedTypeStore::new();
        store.insert("/a", "T", structure(1));
        store.insert("/b", "T", structure(2));
        assert_eq!(store.find_by_name("T"), Some(("/b", &structure(2))));
        store.insert("/", "T", structure(9));
        assert_eq!(store.find_by_name("T"), Some(("/", &structure(9))));
        assert_eq!(store.get_or_by_name("/a", "T"), Some(&structure(1)));
        assert_eq!(store.get_or_by_name("/nowhere", "T"), Some(&structure(9)));
        assert_eq!(store.get_or_by_name("/a", "Nope"), None);
    }

    #[test]
    fn iteration_and_extension_carry_the_categories() {
        let mut one = NamedTypeStore::new();
        one.insert("/x", "A", typedef("int"));
        let mut two = NamedTypeStore::new();
        two.insert("/y", "A", typedef("long"));
        two.extend_from(&one);
        let mut all: Vec<(&str, &str)> = two.iter().map(|(c, n, _)| (c, n)).collect();
        all.sort();
        assert_eq!(all, [("/x", "A"), ("/y", "A")]);
    }
}
