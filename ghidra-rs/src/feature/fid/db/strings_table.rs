//! Port of `ghidra.feature.fid.db.StringsTable`.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, RwLock};

use crate::feature::fid::db::libraries_table::VERSION;
use crate::feature::fid::db::string_record::StringRecord;
use crate::framework::db::db_handle::DBHandle;
use crate::framework::db::field::{Field, FieldType};
use crate::framework::db::record::DBRecord;
use crate::framework::db::schema::Schema;
use crate::framework::db::table::Table;
use crate::util::universal_id_generator;

/// The name of the strings table in a FID database (`StringsTable.STRINGS_TABLE`).
pub const STRINGS_TABLE: &str = "Strings Table";

pub(crate) const STRING_VALUE_COL: usize = 0;

fn schema() -> Arc<Schema> {
    Arc::new(Schema::new(
        VERSION,
        FieldType::Long,
        "String ID".to_string(),
        vec![FieldType::String],
        vec!["String Value".to_string()],
        vec![],
    ))
}

/// The table of strings in a FID database. Function and relation records repeat the same strings
/// a great deal, so every string is interned here and the records hold the primary key instead of
/// the value.
///
/// Port of `ghidra.feature.fid.db.StringsTable`. Java finds a string's id through a secondary
/// index on the value column; this port builds the equivalent map from the table the first time
/// an id is looked up by value, and keeps it current as strings are added. Java's cache of
/// `StringRecord` objects (`DbCache`) is not kept: a record is a key and a value, so it is made
/// afresh from the table row on each lookup.
pub struct StringsTable {
    table: Arc<RwLock<Table>>,
    /// Value to the lowest primary key holding it; `None` until first needed.
    ids_by_value: Mutex<Option<HashMap<String, i64>>>,
}

impl StringsTable {
    /// Attaches to the strings table of `handle`.
    ///
    /// # Errors
    /// An [`io::Error`] if the database has no strings table or cannot be read.
    pub fn new(handle: &DBHandle) -> io::Result<Self> {
        let table = handle.open_table(STRINGS_TABLE)?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("{STRINGS_TABLE} not found"))
        })?;
        Ok(Self { table, ids_by_value: Mutex::new(None) })
    }

    /// Creates the strings table in a new database.
    ///
    /// # Errors
    /// An [`io::Error`] if the table cannot be created.
    pub fn create_table(handle: &mut DBHandle) -> io::Result<()> {
        handle.create_table(STRINGS_TABLE.to_string(), schema()).map(|_| ())
    }

    fn with_index<R>(&self, f: impl FnOnce(&mut HashMap<String, i64>) -> io::Result<R>) -> io::Result<R> {
        let mut guard = self.ids_by_value.lock().unwrap();
        if guard.is_none() {
            let table = self.table.read().unwrap();
            let mut index: HashMap<String, i64> = HashMap::new();
            let mut iterator = table.get_record_iterator()?;
            while let Some(record) = iterator.next()? {
                // records come in key order, so the first holder of a value has the lowest key
                if let Some(value) = record.get_string(STRING_VALUE_COL) {
                    index.entry(value.to_string()).or_insert_with(|| record.get_key().get_long_value());
                }
            }
            *guard = Some(index);
        }
        f(guard.as_mut().expect("index was just built"))
    }

    /// Returns the primary key of the string `value`, adding the string if it is not present.
    ///
    /// # Errors
    /// An [`io::Error`] if the table cannot be read or written.
    pub fn obtain_string_id(&self, value: &str) -> io::Result<i64> {
        self.with_index(|index| {
            if let Some(id) = index.get(value) {
                return Ok(*id);
            }
            let key = universal_id_generator::next_id().value();
            let mut record = DBRecord::new(schema(), Field::Long(Some(key)));
            record.set_string(STRING_VALUE_COL, Some(value.to_string()));
            self.table.write().unwrap().put_record(record)?;
            index.insert(value.to_string(), key);
            Ok(key)
        })
    }

    /// Adds the string `value` under the primary key `id`, for tests that need fixed ids.
    #[cfg(test)]
    pub(crate) fn put_string_with_id(&self, id: i64, value: &str) -> io::Result<()> {
        self.with_index(|index| {
            let mut record = DBRecord::new(schema(), Field::Long(Some(id)));
            record.set_string(STRING_VALUE_COL, Some(value.to_string()));
            self.table.write().unwrap().put_record(record)?;
            let lowest = index.entry(value.to_string()).or_insert(id);
            *lowest = (*lowest).min(id);
            Ok(())
        })
    }

    /// Returns the primary key of the string `value`, or `None` if it is not present.
    ///
    /// # Errors
    /// An [`io::Error`] if the table cannot be read.
    pub fn lookup_string_id(&self, value: &str) -> io::Result<Option<i64>> {
        self.with_index(|index| Ok(index.get(value).copied()))
    }

    /// Returns the string with primary key `string_id`, or `None` if there is none.
    pub fn lookup_string(&self, string_id: i64) -> Option<StringRecord> {
        let record = self.table.read().unwrap().get_record(&Field::Long(Some(string_id))).ok()??;
        Some(StringRecord::new(string_id, record.get_string(STRING_VALUE_COL).unwrap_or_default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings_table() -> (DBHandle, StringsTable) {
        let mut handle = DBHandle::new().unwrap();
        StringsTable::create_table(&mut handle).unwrap();
        let table = StringsTable::new(&handle).unwrap();
        (handle, table)
    }

    #[test]
    fn obtaining_the_same_string_twice_gives_the_same_id() {
        let (_handle, table) = strings_table();
        let a = table.obtain_string_id("memcpy").unwrap();
        let b = table.obtain_string_id("memcpy").unwrap();
        let c = table.obtain_string_id("memset").unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn lookup_string_returns_the_interned_value() {
        let (_handle, table) = strings_table();
        let id = table.obtain_string_id("/lib/libc.a").unwrap();
        let record = table.lookup_string(id).expect("string");
        assert_eq!(record.get_value(), "/lib/libc.a");
        assert_eq!(crate::program::database::db_object::DbObject::get_key(&record), id);
    }

    #[test]
    fn lookup_of_an_unknown_id_is_none() {
        let (_handle, table) = strings_table();
        table.obtain_string_id("x").unwrap();
        assert!(table.lookup_string(12345).is_none());
    }

    #[test]
    fn lookup_string_id_finds_present_values_only() {
        let (_handle, table) = strings_table();
        assert_eq!(table.lookup_string_id("memcpy").unwrap(), None);
        let id = table.obtain_string_id("memcpy").unwrap();
        assert_eq!(table.lookup_string_id("memcpy").unwrap(), Some(id));
        assert_eq!(table.lookup_string_id("memcp").unwrap(), None);
    }

    #[test]
    fn the_index_is_built_from_strings_already_in_the_table() {
        let (handle, table) = strings_table();
        let id = table.obtain_string_id("strlen").unwrap();
        // a second view of the same table, as when a database is reopened: no index yet
        let reopened = StringsTable::new(&handle).unwrap();
        assert_eq!(reopened.lookup_string_id("strlen").unwrap(), Some(id));
        assert_eq!(reopened.obtain_string_id("strlen").unwrap(), id);
    }

    #[test]
    fn the_empty_string_is_a_string_like_any_other() {
        let (_handle, table) = strings_table();
        let id = table.obtain_string_id("").unwrap();
        assert_eq!(table.lookup_string(id).unwrap().get_value(), "");
        assert_eq!(table.lookup_string_id("").unwrap(), Some(id));
    }
}
