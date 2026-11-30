//! The in-memory bookmark store of a [`ProgramDB`](crate::program::database::program_db::ProgramDB).
//!
//! Port of the behaviour of `BookmarkDBManager` (with `BookmarkDB`, `BookmarkTypeDB` and
//! `BookmarkTypes`) over an arena of records named by a [`BookmarkId`], the same shape as the
//! other program stores (`ListingStore`, `ReferenceStore`, `FunctionStore`). Java keeps one table
//! per bookmark type behind a record cache and reports changes through `ProgramEvent`s; here a
//! bookmark is a plain [`BookmarkRecord`] value looked up by id, and callers are told what
//! changed by the return values.
//!
//! Semantics kept from Java:
//! - a bookmark is identified by (address, type, category): [`BookmarkStore::set_bookmark`] on an
//!   existing one replaces its comment;
//! - a type is created on first use, takes the lowest unused type id, and keeps it for the life
//!   of the store; it "has bookmarks" while at least one exists, and removing the last bookmark
//!   of a type (or all of them) clears that flag;
//! - removing an address set (`removeBookmarks(AddressSetView, type, category, monitor)`) removes
//!   in address order, checking the monitor after each one, and clears the type's flag when it
//!   is left empty.
//!
//! Left out: a bookmark type's `Icon` (a UI resource with no model-side meaning here; its marker
//! colour and priority are kept), the `ProgramEvent`s (`BOOKMARK_ADDED`, ...), and the DB-table
//! persistence and old-version upgrades, which the program's in-memory stores do not use.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::listing::bookmark_type::MarkerColor;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// Names a bookmark in a [`BookmarkStore`]: assigned in creation order and never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BookmarkId(u64);

impl BookmarkId {
    /// The raw id (Java's `Bookmark.getId()`).
    pub fn value(self) -> i64 {
        self.0 as i64
    }
}

/// A bookmark. Port of `BookmarkDB`'s observable state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BookmarkRecord {
    id: BookmarkId,
    address: Address,
    type_id: i32,
    type_name: String,
    category: String,
    comment: String,
}

impl BookmarkRecord {
    /// The bookmark's id.
    pub fn id(&self) -> BookmarkId {
        self.id
    }

    /// The bookmarked address.
    pub fn address(&self) -> &Address {
        &self.address
    }

    /// The id of the bookmark's type.
    pub fn type_id(&self) -> i32 {
        self.type_id
    }

    /// The bookmark's type name (`getTypeString`).
    pub fn type_name(&self) -> &str {
        &self.type_name
    }

    /// The bookmark's category (empty for none).
    pub fn category(&self) -> &str {
        &self.category
    }

    /// The bookmark's comment.
    pub fn comment(&self) -> &str {
        &self.comment
    }
}

/// A bookmark type. Port of `BookmarkTypeDB`, without its icon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BookmarkTypeInfo {
    type_id: i32,
    name: String,
    has_bookmarks: bool,
    marker_color: Option<MarkerColor>,
    marker_priority: i32,
}

impl BookmarkTypeInfo {
    /// The type's id, its index in id order unless a gap was left.
    pub fn type_id(&self) -> i32 {
        self.type_id
    }

    /// The type's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether at least one bookmark of this type exists.
    pub fn has_bookmarks(&self) -> bool {
        self.has_bookmarks
    }

    /// The marker colour set by [`BookmarkStore::define_type`], if any.
    pub fn marker_color(&self) -> Option<MarkerColor> {
        self.marker_color
    }

    /// The marker priority set by [`BookmarkStore::define_type`], `-1` if none.
    pub fn marker_priority(&self) -> i32 {
        self.marker_priority
    }
}

/// Why a bookmark type could not be defined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidBookmarkType;

impl fmt::Display for InvalidBookmarkType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Invalid bookmark type parameters were specified")
    }
}

impl std::error::Error for InvalidBookmarkType {}

/// The bookmarks of one program. See the module docs.
#[derive(Debug, Default)]
pub struct BookmarkStore {
    next_id: u64,
    /// Types in id order (Java's `BookmarkTypes.bookmarkList`).
    types: Vec<BookmarkTypeInfo>,
    by_name: HashMap<String, usize>,
    records: BTreeMap<BookmarkId, BookmarkRecord>,
    by_address: BTreeMap<Address, BTreeSet<BookmarkId>>,
}

impl BookmarkStore {
    /// An empty store.
    pub fn new() -> Self {
        BookmarkStore { next_id: 1, ..Default::default() }
    }

    fn lowest_unused_type_id(&self) -> i32 {
        for (i, t) in self.types.iter().enumerate() {
            if t.type_id != i as i32 {
                return i as i32;
            }
        }
        self.types.len() as i32
    }

    fn add_type(&mut self, name: &str) -> usize {
        let type_id = self.lowest_unused_type_id();
        let info = BookmarkTypeInfo {
            type_id,
            name: name.to_string(),
            has_bookmarks: false,
            marker_color: None,
            marker_priority: -1,
        };
        self.types.push(info);
        self.types.sort_by_key(|t| t.type_id);
        self.by_name = self.types.iter().enumerate().map(|(i, t)| (t.name.clone(), i)).collect();
        self.by_name[name]
    }

    /// Defines (or redefines) a bookmark type's marker colour and priority, creating the type if
    /// it is new. Port of `defineType` (without the icon). The name is trimmed.
    ///
    /// # Errors
    /// [`InvalidBookmarkType`] if the trimmed name is empty.
    pub fn define_type(
        &mut self,
        type_name: &str,
        color: MarkerColor,
        priority: i32,
    ) -> Result<&BookmarkTypeInfo, InvalidBookmarkType> {
        let name = type_name.trim();
        if name.is_empty() {
            return Err(InvalidBookmarkType);
        }
        let index = match self.by_name.get(name) {
            Some(i) => *i,
            None => self.add_type(name),
        };
        let info = &mut self.types[index];
        info.marker_color = Some(color);
        info.marker_priority = priority;
        Ok(&self.types[index])
    }

    /// Every bookmark type, in id order. Port of `getBookmarkTypes`.
    pub fn types(&self) -> &[BookmarkTypeInfo] {
        &self.types
    }

    /// The type named `type_name`. Port of `getBookmarkType(String)`.
    pub fn get_type(&self, type_name: &str) -> Option<&BookmarkTypeInfo> {
        self.by_name.get(type_name).map(|i| &self.types[*i])
    }

    /// Whether any bookmark of type `type_name` exists. Port of `hasBookmarks(String)`.
    pub fn has_bookmarks(&self, type_name: &str) -> bool {
        self.get_type(type_name).is_some_and(|t| t.has_bookmarks)
    }

    /// Sets the bookmark of `type_name` and `category` at `addr` to `comment`, creating the
    /// bookmark (and the type, if new) when there is none. Port of `setBookmark`.
    pub fn set_bookmark(&mut self, addr: &Address, type_name: &str, category: &str, comment: &str) -> BookmarkId {
        let index = match self.by_name.get(type_name) {
            Some(i) => *i,
            None => self.add_type(type_name),
        };
        self.types[index].has_bookmarks = true;
        if let Some(id) = self.find(addr, type_name, category) {
            self.records.get_mut(&id).expect("indexed").comment = comment.to_string();
            return id;
        }
        let id = BookmarkId(self.next_id);
        self.next_id += 1;
        let record = BookmarkRecord {
            id,
            address: addr.clone(),
            type_id: self.types[index].type_id,
            type_name: type_name.to_string(),
            category: category.to_string(),
            comment: comment.to_string(),
        };
        self.records.insert(id, record);
        self.by_address.entry(addr.clone()).or_default().insert(id);
        id
    }

    fn find(&self, addr: &Address, type_name: &str, category: &str) -> Option<BookmarkId> {
        self.by_address
            .get(addr)?
            .iter()
            .copied()
            .find(|id| {
                let r = &self.records[id];
                r.type_name == type_name && r.category == category
            })
    }

    /// The bookmark with `id`. Port of `getBookmark(long)`.
    pub fn get(&self, id: BookmarkId) -> Option<&BookmarkRecord> {
        self.records.get(&id)
    }

    /// The bookmark of `type_name` and `category` at `addr`. Port of
    /// `getBookmark(Address, String, String)`.
    pub fn get_bookmark(&self, addr: &Address, type_name: &str, category: &str) -> Option<&BookmarkRecord> {
        self.find(addr, type_name, category).map(|id| &self.records[&id])
    }

    /// Every bookmark at `addr`, by type id then creation order. Port of `getBookmarks(Address)`.
    pub fn get_bookmarks(&self, addr: &Address) -> Vec<&BookmarkRecord> {
        let mut found: Vec<&BookmarkRecord> = self
            .by_address
            .get(addr)
            .into_iter()
            .flatten()
            .map(|id| &self.records[id])
            .collect();
        found.sort_by_key(|r| (r.type_id, r.id));
        found
    }

    /// The bookmarks of `type_name` at `addr`. Port of `getBookmarks(Address, String)`.
    pub fn get_bookmarks_of_type(&self, addr: &Address, type_name: &str) -> Vec<&BookmarkRecord> {
        self.get_bookmarks(addr).into_iter().filter(|r| r.type_name == type_name).collect()
    }

    /// The non-empty categories used by bookmarks of `type_name`, sorted. Port of
    /// `getCategories` (Java's order is a hash set's).
    pub fn get_categories(&self, type_name: &str) -> Vec<String> {
        let cats: BTreeSet<&str> = self
            .records
            .values()
            .filter(|r| r.type_name == type_name && !r.category.is_empty())
            .map(|r| r.category.as_str())
            .collect();
        cats.into_iter().map(str::to_string).collect()
    }

    /// The addresses bookmarked with type `type_name`. Port of `getBookmarkAddresses`.
    pub fn get_bookmark_addresses(&self, type_name: &str) -> AddressSet {
        let mut set = AddressSet::new();
        for r in self.records.values().filter(|r| r.type_name == type_name) {
            set.add_address(&r.address);
        }
        set
    }

    /// The number of bookmarks. Port of `getBookmarkCount()`.
    pub fn get_bookmark_count(&self) -> usize {
        self.records.len()
    }

    /// The number of bookmarks of `type_name`. Port of `getBookmarkCount(String)`.
    pub fn get_bookmark_count_of_type(&self, type_name: &str) -> usize {
        self.records.values().filter(|r| r.type_name == type_name).count()
    }

    /// Every bookmark of `type_name`, in creation order. Port of `getBookmarksIterator(String)`.
    pub fn bookmarks_of_type<'a>(&'a self, type_name: &'a str) -> impl Iterator<Item = &'a BookmarkRecord> + 'a {
        self.records.values().filter(move |r| r.type_name == type_name)
    }

    /// Every bookmark, by type id then creation order. Port of `getBookmarksIterator()`.
    pub fn bookmarks(&self) -> Vec<&BookmarkRecord> {
        let mut all: Vec<&BookmarkRecord> = self.records.values().collect();
        all.sort_by_key(|r| (r.type_id, r.id));
        all
    }

    /// Every bookmark from `start` on (or back from it, when not `forward`), in address order,
    /// each address's by type id then creation order. Port of `getBookmarksIterator(Address,
    /// boolean)`.
    pub fn bookmarks_from(&self, start: &Address, forward: bool) -> Vec<&BookmarkRecord> {
        let mut out = Vec::new();
        if forward {
            for (_, ids) in self.by_address.range(start.clone()..) {
                out.extend(self.sorted_at(ids));
            }
        } else {
            for (_, ids) in self.by_address.range(..=start.clone()).rev() {
                out.extend(self.sorted_at(ids));
            }
        }
        out
    }

    fn sorted_at(&self, ids: &BTreeSet<BookmarkId>) -> Vec<&BookmarkRecord> {
        let mut v: Vec<&BookmarkRecord> = ids.iter().map(|id| &self.records[id]).collect();
        v.sort_by_key(|r| (r.type_id, r.id));
        v
    }

    /// Removes bookmark `id`, clearing its type's flag if it was the last of its type. Port of
    /// `removeBookmark`. Returns whether it existed.
    pub fn remove_bookmark(&mut self, id: BookmarkId) -> bool {
        let Some(record) = self.do_remove(id) else { return false };
        self.clear_type_if_empty(&record.type_name);
        true
    }

    fn do_remove(&mut self, id: BookmarkId) -> Option<BookmarkRecord> {
        let record = self.records.remove(&id)?;
        if let Some(ids) = self.by_address.get_mut(&record.address) {
            ids.remove(&id);
            if ids.is_empty() {
                self.by_address.remove(&record.address);
            }
        }
        Some(record)
    }

    fn clear_type_if_empty(&mut self, type_name: &str) {
        if self.get_bookmark_count_of_type(type_name) == 0 {
            if let Some(i) = self.by_name.get(type_name).copied() {
                self.types[i].has_bookmarks = false;
            }
        }
    }

    /// Removes every bookmark of `type_name`. Port of `removeBookmarks(String)`.
    pub fn remove_bookmarks_of_type(&mut self, type_name: &str) {
        let ids: Vec<BookmarkId> = self.bookmarks_of_type(type_name).map(|r| r.id).collect();
        for id in ids {
            self.do_remove(id);
        }
        self.clear_type_if_empty(type_name);
    }

    /// Removes the bookmarks of `type_name` and `category`. Port of
    /// `removeBookmarks(String, String, TaskMonitor)`.
    ///
    /// # Errors
    /// [`CancelledException`] if the monitor is cancelled; those removed so far stay removed.
    pub fn remove_bookmarks_of_type_and_category(
        &mut self,
        type_name: &str,
        category: &str,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        if !self.has_bookmarks(type_name) {
            return Ok(());
        }
        let ids: Vec<BookmarkId> =
            self.bookmarks_of_type(type_name).filter(|r| r.category == category).map(|r| r.id).collect();
        for id in ids {
            self.remove_bookmark(id);
            monitor.check_cancelled()?;
        }
        Ok(())
    }

    /// Removes the bookmarks at addresses in `set`: of every type when `type_name` is `None`,
    /// else of that type, and only those of `category` when it is given. Port of the three
    /// `removeBookmarks(AddressSetView, ...)` overloads.
    ///
    /// # Errors
    /// [`CancelledException`] if the monitor is cancelled; those removed so far stay removed.
    pub fn remove_bookmarks_in_set(
        &mut self,
        set: &dyn AddressSetView,
        type_name: Option<&str>,
        category: Option<&str>,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        let names: Vec<String> = match type_name {
            Some(name) => self.get_type(name).filter(|t| t.has_bookmarks).map(|t| t.name.clone()).into_iter().collect(),
            None => self.types.iter().filter(|t| t.has_bookmarks).map(|t| t.name.clone()).collect(),
        };
        for name in names {
            let ids: Vec<BookmarkId> = {
                let mut v: Vec<&BookmarkRecord> = self
                    .bookmarks_of_type(&name)
                    .filter(|r| set.contains(&r.address) && category.map_or(true, |c| r.category == c))
                    .collect();
                v.sort_by(|a, b| a.address.cmp(&b.address).then(a.id.cmp(&b.id)));
                v.into_iter().map(|r| r.id).collect()
            };
            for id in ids {
                self.do_remove(id);
                monitor.check_cancelled()?;
            }
            self.clear_type_if_empty(&name);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::address::{AddressSpace, AddressSpaceType};
    use crate::util::task::DummyMonitor;

    fn at(offset: i64) -> Address {
        Address::new(AddressSpace::new("ram", 32, 1, AddressSpaceType::Ram, 0), offset)
    }

    /// A monitor that is already cancelled.
    struct Cancelled;
    impl TaskMonitor for Cancelled {
        fn is_cancelled(&self) -> bool {
            true
        }
        fn set_show_progress_value(&self, _show: bool) {}
        fn set_message(&self, _message: &str) {}
        fn get_message(&self) -> String {
            String::new()
        }
        fn set_progress(&self, _value: i64) {}
        fn initialize(&self, _max: i64) {}
        fn set_maximum(&self, _max: i64) {}
        fn get_maximum(&self) -> i64 {
            0
        }
        fn set_indeterminate(&self, _indeterminate: bool) {}
        fn is_indeterminate(&self) -> bool {
            false
        }
        fn check_cancelled(&self) -> Result<(), CancelledException> {
            Err(CancelledException::default())
        }
        fn increment_progress(&self, _amount: i64) {}
        fn get_progress(&self) -> i64 {
            -1
        }
        fn cancel(&self) {}
        fn add_cancelled_listener(&self, _listener: Box<dyn crate::util::task::CancelledListener>) {}
        fn remove_cancelled_listener(&self, _listener: &dyn crate::util::task::CancelledListener) {}
        fn set_cancel_enabled(&self, _enabled: bool) {}
        fn is_cancel_enabled(&self) -> bool {
            true
        }
        fn clear_cancelled(&self) {}
    }

    #[test]
    fn set_bookmark_replaces_the_comment_of_the_same_address_type_and_category() {
        let mut store = BookmarkStore::new();
        let a = store.set_bookmark(&at(0x10), "Analysis", "Bad Instruction", "first");
        let b = store.set_bookmark(&at(0x10), "Analysis", "Bad Instruction", "second");
        assert_eq!(a, b);
        assert_eq!(store.get_bookmark_count(), 1);
        assert_eq!(store.get(a).unwrap().comment(), "second");
        // another category or type is another bookmark
        let c = store.set_bookmark(&at(0x10), "Analysis", "Other", "x");
        let d = store.set_bookmark(&at(0x10), "Note", "Bad Instruction", "y");
        assert_eq!(store.get_bookmark_count(), 3);
        assert!(c != a && d != a && c != d);
        assert_eq!(store.get_bookmark(&at(0x10), "Analysis", "Bad Instruction").unwrap().id(), a);
        assert!(store.get_bookmark(&at(0x10), "Analysis", "Nope").is_none());
        assert!(store.get_bookmark(&at(0x11), "Analysis", "Bad Instruction").is_none());
    }

    #[test]
    fn types_are_created_on_first_use_with_the_lowest_unused_id() {
        let mut store = BookmarkStore::new();
        assert!(store.get_type("Note").is_none());
        assert!(!store.has_bookmarks("Note"));
        store.set_bookmark(&at(1), "Note", "", "n");
        store.set_bookmark(&at(1), "Error", "", "e");
        assert_eq!(store.get_type("Note").unwrap().type_id(), 0);
        assert_eq!(store.get_type("Error").unwrap().type_id(), 1);
        assert_eq!(store.types().iter().map(BookmarkTypeInfo::name).collect::<Vec<_>>(), ["Note", "Error"]);
        assert_eq!(store.get(store.get_bookmark(&at(1), "Error", "").unwrap().id()).unwrap().type_id(), 1);
    }

    #[test]
    fn define_type_sets_the_marker_and_rejects_a_blank_name() {
        let mut store = BookmarkStore::new();
        let info = store.define_type("  Todo  ", MarkerColor::rgb(1, 2, 3), 7).unwrap();
        assert_eq!(info.name(), "Todo");
        assert_eq!(info.marker_color(), Some(MarkerColor::rgb(1, 2, 3)));
        assert_eq!(info.marker_priority(), 7);
        assert!(!info.has_bookmarks());
        assert_eq!(store.define_type("   ", MarkerColor::rgb(0, 0, 0), 0).unwrap_err(), InvalidBookmarkType);
        // an undefined type has no marker
        store.set_bookmark(&at(1), "Info", "", "");
        assert_eq!(store.get_type("Info").unwrap().marker_color(), None);
        assert_eq!(store.get_type("Info").unwrap().marker_priority(), -1);
    }

    #[test]
    fn removing_the_last_bookmark_of_a_type_clears_its_flag_but_keeps_the_type() {
        let mut store = BookmarkStore::new();
        let a = store.set_bookmark(&at(1), "Note", "", "a");
        let b = store.set_bookmark(&at(2), "Note", "", "b");
        assert!(store.has_bookmarks("Note"));
        assert!(store.remove_bookmark(a));
        assert!(!store.remove_bookmark(a));
        assert!(store.has_bookmarks("Note"));
        assert!(store.remove_bookmark(b));
        assert!(!store.has_bookmarks("Note"));
        assert_eq!(store.get_type("Note").unwrap().type_id(), 0);
        // the id is reused by the same type, not another
        store.set_bookmark(&at(3), "Warning", "", "");
        assert_eq!(store.get_type("Warning").unwrap().type_id(), 1);
        assert!(store.get_bookmarks(&at(1)).is_empty());
    }

    #[test]
    fn queries_by_address_type_and_category() {
        let mut store = BookmarkStore::new();
        store.set_bookmark(&at(5), "Note", "b", "1");
        store.set_bookmark(&at(5), "Error", "x", "2");
        store.set_bookmark(&at(5), "Note", "a", "3");
        store.set_bookmark(&at(9), "Note", "", "4");
        let comments = |v: Vec<&BookmarkRecord>| v.iter().map(|r| r.comment().to_string()).collect::<Vec<_>>();
        assert_eq!(comments(store.get_bookmarks(&at(5))), ["1", "3", "2"]);
        assert_eq!(comments(store.get_bookmarks_of_type(&at(5), "Error")), ["2"]);
        assert_eq!(store.get_categories("Note"), ["a", "b"]);
        assert_eq!(store.get_bookmark_count_of_type("Note"), 3);
        assert_eq!(store.get_bookmark_count_of_type("Missing"), 0);
        let addrs = store.get_bookmark_addresses("Note");
        assert!(addrs.contains(&at(5)) && addrs.contains(&at(9)) && !addrs.contains(&at(6)));
        assert_eq!(comments(store.bookmarks()), ["1", "3", "4", "2"]);
        assert_eq!(comments(store.bookmarks_from(&at(6), true)), ["4"]);
        assert_eq!(comments(store.bookmarks_from(&at(8), false)), ["1", "3", "2"]);
    }

    #[test]
    fn removing_by_type_and_by_category() {
        let mut store = BookmarkStore::new();
        store.set_bookmark(&at(1), "Analysis", "A", "");
        store.set_bookmark(&at(2), "Analysis", "A", "");
        store.set_bookmark(&at(3), "Analysis", "B", "");
        store.set_bookmark(&at(4), "Note", "A", "");
        store.remove_bookmarks_of_type_and_category("Analysis", "A", &DummyMonitor).unwrap();
        assert_eq!(store.get_bookmark_count_of_type("Analysis"), 1);
        assert!(store.has_bookmarks("Analysis"));
        store.remove_bookmarks_of_type_and_category("Analysis", "B", &DummyMonitor).unwrap();
        assert!(!store.has_bookmarks("Analysis"));
        assert_eq!(store.get_bookmark_count(), 1);
        store.remove_bookmarks_of_type("Note");
        assert_eq!(store.get_bookmark_count(), 0);
        assert!(!store.has_bookmarks("Note"));
    }

    #[test]
    fn removing_an_address_set_filters_by_type_and_category() {
        let mut store = BookmarkStore::new();
        for (offset, ty, cat) in [(1, "Analysis", "A"), (2, "Analysis", "B"), (3, "Note", "A"), (50, "Analysis", "A")] {
            store.set_bookmark(&at(offset), ty, cat, "");
        }
        let low = AddressSet::from_start_end(at(0), at(10));
        // one type and category
        store.remove_bookmarks_in_set(&low, Some("Analysis"), Some("A"), &DummyMonitor).unwrap();
        assert_eq!(store.get_bookmark_count(), 3);
        assert!(store.get_bookmark(&at(1), "Analysis", "A").is_none());
        // one type, any category: Analysis@2 goes, Analysis@50 is outside the set
        store.remove_bookmarks_in_set(&low, Some("Analysis"), None, &DummyMonitor).unwrap();
        assert_eq!(store.get_bookmark_count(), 2);
        assert!(store.has_bookmarks("Analysis"));
        // an unknown type changes nothing
        store.remove_bookmarks_in_set(&low, Some("Nope"), None, &DummyMonitor).unwrap();
        assert_eq!(store.get_bookmark_count(), 2);
        // every type
        store.remove_bookmarks_in_set(&low, None, None, &DummyMonitor).unwrap();
        assert_eq!(store.get_bookmark_count(), 1);
        assert!(!store.has_bookmarks("Note"));
        let all = AddressSet::from_start_end(at(0), at(100));
        store.remove_bookmarks_in_set(&all, None, None, &DummyMonitor).unwrap();
        assert_eq!(store.get_bookmark_count(), 0);
        assert!(!store.has_bookmarks("Analysis"));
    }

    #[test]
    fn a_cancelled_monitor_stops_removal_after_the_first_bookmark() {
        let mut store = BookmarkStore::new();
        store.set_bookmark(&at(1), "Note", "A", "");
        store.set_bookmark(&at(2), "Note", "A", "");
        assert!(store.remove_bookmarks_of_type_and_category("Note", "A", &Cancelled).is_err());
        assert_eq!(store.get_bookmark_count(), 1);
        let all = AddressSet::from_start_end(at(0), at(100));
        assert!(store.remove_bookmarks_in_set(&all, None, None, &Cancelled).is_err());
        assert_eq!(store.get_bookmark_count(), 0);
    }
}
