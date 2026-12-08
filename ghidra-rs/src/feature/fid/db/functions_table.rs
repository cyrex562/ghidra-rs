//! Port of `ghidra.feature.fid.db.FunctionsTable`.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};

use crate::feature::fid::db::fid_db::FidDB;
use crate::feature::fid::db::function_record::{FunctionRecord, HAS_TERMINATOR_FLAG};
use crate::feature::fid::db::libraries_table::VERSION;
use crate::feature::fid::db::library_record::LibraryRecord;
use crate::feature::fid::db::strings_table::StringsTable;
use crate::feature::fid::hash::fid_hash_quad::FidHashQuad;
use crate::framework::db::db_handle::DBHandle;
use crate::framework::db::field::{Field, FieldType};
use crate::framework::db::record::DBRecord;
use crate::framework::db::schema::Schema;
use crate::framework::db::table::Table;
use crate::util::universal_id_generator;

/// The name of the functions table in a FID database (`FunctionsTable.FUNCTIONS_TABLE`).
pub const FUNCTIONS_TABLE: &str = "Functions Table";

pub(crate) const CODE_UNIT_SIZE_COL: usize = 0;
pub(crate) const FULL_HASH_COL: usize = 1;
pub(crate) const SPECIFIC_HASH_ADDITIONAL_SIZE_COL: usize = 2;
pub(crate) const SPECIFIC_HASH_COL: usize = 3;
pub(crate) const LIBRARY_ID_COL: usize = 4;
pub(crate) const NAME_ID_COL: usize = 5;
pub(crate) const ENTRY_POINT_COL: usize = 6;
pub(crate) const DOMAIN_PATH_ID_COL: usize = 7;
pub(crate) const FLAGS_COL: usize = 8;

fn schema() -> Arc<Schema> {
    Arc::new(Schema::new(
        VERSION,
        FieldType::Long,
        "Function ID".to_string(),
        vec![
            FieldType::Short,
            FieldType::Long,
            FieldType::Byte,
            FieldType::Long,
            FieldType::Long,
            FieldType::Long,
            FieldType::Long,
            FieldType::Long,
            FieldType::Byte,
        ],
        [
            "Code Unit Size",
            "Full Hash",
            "Specific Hash Additional Size",
            "Specific Hash",
            "Library ID",
            "Name ID",
            "Entry Point",
            "Domain Path ID",
            "Flags",
        ]
        .iter()
        .map(|n| n.to_string())
        .collect(),
        vec![],
    ))
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "FID database is closed")
}

/// The primary keys of the function records by the value of an indexed column, each list in
/// ascending key order (the order of Java's secondary index, which sorts by value then key).
struct Indexes {
    by_full_hash: BTreeMap<i64, Vec<i64>>,
    by_name_id: HashMap<i64, Vec<i64>>,
}

fn insert_sorted(keys: &mut Vec<i64>, key: i64) {
    if let Err(at) = keys.binary_search(&key) {
        keys.insert(at, key);
    }
}

/// The functions table of a FID database.
///
/// Port of `ghidra.feature.fid.db.FunctionsTable`. Java looks records up by full hash and by name
/// id through secondary indexes; this port builds the same two maps from the table the first time
/// one is needed and keeps them current as records are added. Java's cache of `FunctionRecord`
/// objects (`DbCache`) is not kept: a record is made afresh from the table row on each lookup
/// (two records are equal when their keys are).
pub struct FunctionsTable {
    table: Arc<RwLock<Table>>,
    strings: Arc<StringsTable>,
    /// The database that owns this table; the records made here refer back to it. Set once, when
    /// the owning [`FidDB`] has been allocated.
    fid_db: OnceLock<Weak<FidDB>>,
    indexes: Mutex<Option<Indexes>>,
}

impl FunctionsTable {
    /// Attaches to the functions table of `handle`.
    ///
    /// # Errors
    /// An [`io::Error`] if the database has no functions table or cannot be read.
    pub fn new(handle: &DBHandle, strings: Arc<StringsTable>) -> io::Result<Self> {
        let table = handle.open_table(FUNCTIONS_TABLE)?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("{FUNCTIONS_TABLE} not found"))
        })?;
        Ok(Self { table, strings, fid_db: OnceLock::new(), indexes: Mutex::new(None) })
    }

    /// Creates the functions table in a new database.
    ///
    /// # Errors
    /// An [`io::Error`] if the table cannot be created.
    pub fn create_table(handle: &mut DBHandle) -> io::Result<()> {
        handle.create_table(FUNCTIONS_TABLE.to_string(), schema()).map(|_| ())
    }

    /// Tells this table which database it belongs to (Java passes the `FidDB` to the
    /// constructor). Done once, by the owning database as it is created.
    pub(crate) fn attach(&self, fid_db: Weak<FidDB>) {
        let _ = self.fid_db.set(fid_db);
    }

    fn function_record(&self, record: DBRecord) -> io::Result<Arc<FunctionRecord>> {
        let fid_db = self.fid_db.get().and_then(Weak::upgrade).ok_or_else(closed)?;
        Ok(Arc::new(FunctionRecord::new(fid_db, record)))
    }

    fn with_indexes<R>(&self, f: impl FnOnce(&mut Indexes) -> io::Result<R>) -> io::Result<R> {
        let mut guard = self.indexes.lock().unwrap();
        if guard.is_none() {
            let table = self.table.read().unwrap();
            let mut indexes = Indexes { by_full_hash: BTreeMap::new(), by_name_id: HashMap::new() };
            let mut iterator = table.get_record_iterator()?;
            while let Some(record) = iterator.next()? {
                let key = record.get_key().get_long_value();
                // records come in key order, so each list is built in key order
                indexes
                    .by_full_hash
                    .entry(record.get_long(FULL_HASH_COL).unwrap_or(0))
                    .or_default()
                    .push(key);
                indexes.by_name_id.entry(record.get_long(NAME_ID_COL).unwrap_or(0)).or_default().push(key);
            }
            *guard = Some(indexes);
        }
        f(guard.as_mut().expect("indexes were just built"))
    }

    fn records_by_keys(&self, keys: &[i64]) -> io::Result<Vec<Arc<FunctionRecord>>> {
        let mut list = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(record) = self.table.read().unwrap().get_record(&Field::Long(Some(*key)))? {
                list.push(self.function_record(record)?);
            }
        }
        Ok(list)
    }

    /// All the records of the table, in primary key order.
    fn all_records(&self) -> io::Result<Vec<DBRecord>> {
        let table = self.table.read().unwrap();
        let mut iterator = table.get_record_iterator()?;
        let mut records = Vec::new();
        while let Some(record) = iterator.next()? {
            records.push(record);
        }
        Ok(records)
    }

    /// Returns the first full hash value in the table that is greater than or equal to `value`
    /// (compared as signed 64-bit values), or `None` if there is none. Useful for iterating over
    /// all the function records in full hash order.
    ///
    /// # Errors
    /// An [`io::Error`] if the table cannot be read.
    pub fn get_full_hash_value_at_or_after(&self, value: i64) -> io::Result<Option<i64>> {
        self.with_indexes(|indexes| Ok(indexes.by_full_hash.range(value..).next().map(|(hash, _)| *hash)))
    }

    /// Returns all the function records that have the specific hash `hash`. Java does this
    /// without an index too, so it examines every record.
    ///
    /// # Errors
    /// An [`io::Error`] if the table cannot be read.
    pub fn get_function_records_by_specific_hash(&self, hash: i64) -> io::Result<Vec<Arc<FunctionRecord>>> {
        let mut list = Vec::new();
        for record in self.all_records()? {
            if record.get_long(SPECIFIC_HASH_COL) == Some(hash) {
                list.push(self.function_record(record)?);
            }
        }
        Ok(list)
    }

    /// Returns all the function records that have the full hash `hash`, in primary key order.
    ///
    /// # Errors
    /// An [`io::Error`] if the table cannot be read.
    pub fn get_function_records_by_full_hash(&self, hash: i64) -> io::Result<Vec<Arc<FunctionRecord>>> {
        let keys = self.with_indexes(|indexes| Ok(indexes.by_full_hash.get(&hash).cloned().unwrap_or_default()))?;
        self.records_by_keys(&keys)
    }

    /// Creates a function record and returns it.
    ///
    /// `entry_point` is the address of the function in the library, `domain_path` the path of the
    /// program it came from, and `has_terminator` whether the function's body had a terminator in
    /// its flow.
    ///
    /// # Errors
    /// An [`io::Error`] if the record cannot be stored.
    pub fn create_function_record(
        &self,
        library_id: i64,
        hash_quad: &dyn FidHashQuad,
        name: &str,
        entry_point: i64,
        domain_path: &str,
        has_terminator: bool,
    ) -> io::Result<Arc<FunctionRecord>> {
        let key = universal_id_generator::next_id().value();
        let mut record = DBRecord::new(schema(), Field::Long(Some(key)));
        record.set_field(CODE_UNIT_SIZE_COL, Field::Short(Some(hash_quad.code_unit_size())));
        record.set_long(FULL_HASH_COL, hash_quad.full_hash());
        record.set_byte(SPECIFIC_HASH_ADDITIONAL_SIZE_COL, hash_quad.specific_hash_additional_size());
        record.set_long(SPECIFIC_HASH_COL, hash_quad.specific_hash());
        record.set_long(LIBRARY_ID_COL, library_id);
        let name_id = self.strings.obtain_string_id(name)?;
        record.set_long(NAME_ID_COL, name_id);
        record.set_long(ENTRY_POINT_COL, entry_point);
        record.set_long(DOMAIN_PATH_ID_COL, self.strings.obtain_string_id(domain_path)?);
        record.set_byte(FLAGS_COL, if has_terminator { HAS_TERMINATOR_FLAG as i8 } else { 0 });
        self.table.write().unwrap().put_record(record.clone())?;
        let full_hash = hash_quad.full_hash();
        if let Some(indexes) = self.indexes.lock().unwrap().as_mut() {
            insert_sorted(indexes.by_full_hash.entry(full_hash).or_default(), key);
            insert_sorted(indexes.by_name_id.entry(name_id).or_default(), key);
        }
        self.function_record(record)
    }

    /// Sets (`value` true) or clears the flag bits `flag_mask` of the function record
    /// `function_id`.
    ///
    /// # Errors
    /// An [`io::Error`] if the function record does not exist or the table cannot be written.
    pub fn modify_flags(&self, function_id: i64, flag_mask: i32, value: bool) -> io::Result<()> {
        let mut table = self.table.write().unwrap();
        let mut record = table
            .get_record(&Field::Long(Some(function_id)))?
            .ok_or_else(|| io::Error::other("Function record does not exist"))?;
        let mut flags = record.get_byte(FLAGS_COL).unwrap_or(0);
        if value {
            flags |= flag_mask as i8;
        } else {
            flags &= !(flag_mask as i8);
        }
        record.set_byte(FLAGS_COL, flags);
        table.put_record(record)
    }

    /// Returns the function records whose name contains `name_search`, by examining every
    /// record. The empty string matches all of them.
    ///
    /// # Errors
    /// An [`io::Error`] if the table cannot be read.
    pub fn get_function_records_by_name_substring(&self, name_search: &str) -> io::Result<Vec<Arc<FunctionRecord>>> {
        let mut list = Vec::new();
        for record in self.all_records()? {
            let function_record = self.function_record(record)?;
            if function_record.get_name().contains(name_search) {
                list.push(function_record);
            }
        }
        Ok(list)
    }

    /// Returns the function records whose whole name matches the regular expression `regex`, by
    /// examining every record.
    ///
    /// The expression is in the syntax of the `regex` crate, which differs from Java's in the
    /// less common constructs (no look-around, no back-references).
    ///
    /// # Errors
    /// An [`io::Error`] of kind `InvalidInput` if `regex` does not compile, or if the table
    /// cannot be read.
    pub fn get_function_records_by_name_regex(&self, regex: &str) -> io::Result<Vec<Arc<FunctionRecord>>> {
        // `Matcher.matches()` requires the whole name to match
        let matcher = regex::Regex::new(&format!("^(?:{regex})$"))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let mut list = Vec::new();
        for record in self.all_records()? {
            let function_record = self.function_record(record)?;
            if matcher.is_match(&function_record.get_name()) {
                list.push(function_record);
            }
        }
        Ok(list)
    }

    /// Returns the function record with primary key `function_id`, or `None` if there is none.
    ///
    /// # Errors
    /// An [`io::Error`] if the table cannot be read.
    pub fn get_function_by_id(&self, function_id: i64) -> io::Result<Option<Arc<FunctionRecord>>> {
        let record = self.table.read().unwrap().get_record(&Field::Long(Some(function_id)))?;
        record.map(|record| self.function_record(record)).transpose()
    }

    /// Returns the function records whose domain path contains `domain_path_search`, by
    /// examining every record. The empty string matches all of them.
    ///
    /// # Errors
    /// An [`io::Error`] if the table cannot be read.
    pub fn get_function_records_by_domain_path_substring(
        &self,
        domain_path_search: &str,
    ) -> io::Result<Vec<Arc<FunctionRecord>>> {
        let mut list = Vec::new();
        for record in self.all_records()? {
            let domain_path_id = record.get_long(DOMAIN_PATH_ID_COL).unwrap_or(0);
            let domain_path = self.strings.lookup_string(domain_path_id).map(|s| s.get_value()).unwrap_or_default();
            if domain_path.contains(domain_path_search) {
                list.push(self.function_record(record)?);
            }
        }
        Ok(list)
    }

    /// Returns the functions of `library` that are named exactly `name`, in primary key order.
    ///
    /// # Errors
    /// An [`io::Error`] if the table cannot be read.
    pub fn get_function_records_by_library_and_name(
        &self,
        library: &LibraryRecord,
        name: &str,
    ) -> io::Result<Vec<Arc<FunctionRecord>>> {
        let Some(string_id) = self.strings.lookup_string_id(name)? else {
            return Ok(Vec::new()); // no records with that name
        };
        let keys = self.with_indexes(|indexes| Ok(indexes.by_name_id.get(&string_id).cloned().unwrap_or_default()))?;
        let library_key = library.get_library_id();
        Ok(self
            .records_by_keys(&keys)?
            .into_iter()
            .filter(|function_record| function_record.get_library_id() == library_key)
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feature::fid::db::fid_db::test_support::empty_fid_db;
    use crate::feature::fid::db::function_record::{AUTO_PASS_FLAG, HAS_TERMINATOR_FLAG};
    use crate::feature::fid::db::library_record::LibraryRecord;
    use crate::program::model::lang::language_id::LanguageID;

    struct Quad(i64);
    impl FidHashQuad for Quad {
        fn code_unit_size(&self) -> i16 {
            9
        }
        fn full_hash(&self) -> i64 {
            self.0
        }
        fn specific_hash_additional_size(&self) -> i8 {
            2
        }
        fn specific_hash(&self) -> i64 {
            self.0 + 1
        }
    }

    fn add(db: &FidDB, library: &LibraryRecord, name: &str, hash: i64) -> i64 {
        db.create_new_function(library, &Quad(hash), name, 0x10, "/a/b.obj", true).unwrap().get_key()
    }

    fn setup() -> (Arc<FidDB>, LibraryRecord, LibraryRecord) {
        let db = empty_fid_db(true);
        let make = |variant: &str| {
            db.create_new_library("f", "1", variant, "11", &LanguageID::new("x86:LE:32:default").unwrap(), 1, 0, "", "")
                .unwrap()
        };
        let a = make("a");
        let b = make("b");
        (db, a, b)
    }

    fn keys(records: &[Arc<FunctionRecord>]) -> Vec<i64> {
        records.iter().map(|r| r.get_key()).collect()
    }

    #[test]
    fn full_hash_lookup_returns_ties_in_key_order() {
        let (db, a, _) = setup();
        let k1 = add(&db, &a, "one", 5);
        let k2 = add(&db, &a, "two", 5);
        let k3 = add(&db, &a, "three", 6);
        let tables = db.tables().unwrap();
        let found = tables.functions.get_function_records_by_full_hash(5).unwrap();
        let mut expected = vec![k1, k2];
        expected.sort();
        assert_eq!(keys(&found), expected);
        assert_eq!(keys(&tables.functions.get_function_records_by_full_hash(6).unwrap()), vec![k3]);
        assert!(tables.functions.get_function_records_by_full_hash(7).unwrap().is_empty());
    }

    #[test]
    fn full_hash_at_or_after_is_a_signed_range_query() {
        let (db, a, _) = setup();
        add(&db, &a, "neg", -10);
        add(&db, &a, "pos", 10);
        let tables = db.tables().unwrap();
        let f = &tables.functions;
        assert_eq!(f.get_full_hash_value_at_or_after(i64::MIN).unwrap(), Some(-10));
        assert_eq!(f.get_full_hash_value_at_or_after(-10).unwrap(), Some(-10));
        assert_eq!(f.get_full_hash_value_at_or_after(-9).unwrap(), Some(10));
        assert_eq!(f.get_full_hash_value_at_or_after(11).unwrap(), None);
    }

    #[test]
    fn specific_hash_lookup_finds_the_records() {
        let (db, a, _) = setup();
        let k = add(&db, &a, "x", 40);
        let tables = db.tables().unwrap();
        assert_eq!(keys(&tables.functions.get_function_records_by_specific_hash(41).unwrap()), vec![k]);
    }

    #[test]
    fn library_and_name_filters_on_both() {
        let (db, a, b) = setup();
        let ka = add(&db, &a, "memcpy", 1);
        let kb = add(&db, &b, "memcpy", 2);
        add(&db, &a, "other", 3);
        let tables = db.tables().unwrap();
        let f = &tables.functions;
        assert_eq!(keys(&f.get_function_records_by_library_and_name(&a, "memcpy").unwrap()), vec![ka]);
        assert_eq!(keys(&f.get_function_records_by_library_and_name(&b, "memcpy").unwrap()), vec![kb]);
        assert!(f.get_function_records_by_library_and_name(&b, "other").unwrap().is_empty());
        assert!(f.get_function_records_by_library_and_name(&a, "absent").unwrap().is_empty());
    }

    #[test]
    fn name_regex_must_match_the_whole_name() {
        let (db, a, _) = setup();
        add(&db, &a, "memcpy", 1);
        add(&db, &a, "memcpy_s", 2);
        let tables = db.tables().unwrap();
        let f = &tables.functions;
        assert_eq!(f.get_function_records_by_name_regex("mem.*").unwrap().len(), 2);
        assert_eq!(f.get_function_records_by_name_regex("memcpy").unwrap().len(), 1);
        assert_eq!(f.get_function_records_by_name_regex("cpy").unwrap().len(), 0);
        assert!(f.get_function_records_by_name_regex("(").is_err());
    }

    #[test]
    fn name_and_domain_path_substrings_and_empty_match_all() {
        let (db, a, _) = setup();
        add(&db, &a, "alpha", 1);
        add(&db, &a, "beta", 2);
        let tables = db.tables().unwrap();
        let f = &tables.functions;
        assert_eq!(f.get_function_records_by_name_substring("lph").unwrap().len(), 1);
        assert_eq!(f.get_function_records_by_name_substring("").unwrap().len(), 2);
        assert_eq!(f.get_function_records_by_domain_path_substring("a/b").unwrap().len(), 2);
        assert!(f.get_function_records_by_domain_path_substring("zzz").unwrap().is_empty());
    }

    #[test]
    fn modify_flags_sets_and_clears_bits_and_rejects_unknown_ids() {
        let (db, a, _) = setup();
        let k = add(&db, &a, "x", 1);
        let tables = db.tables().unwrap();
        let f = &tables.functions;
        f.modify_flags(k, AUTO_PASS_FLAG, true).unwrap();
        let r = f.get_function_by_id(k).unwrap().unwrap();
        assert!(r.auto_pass() && r.has_terminator());
        f.modify_flags(k, HAS_TERMINATOR_FLAG, false).unwrap();
        let r = f.get_function_by_id(k).unwrap().unwrap();
        assert!(r.auto_pass() && !r.has_terminator());
        assert!(f.modify_flags(k + 1, AUTO_PASS_FLAG, true).is_err());
    }

    #[test]
    fn get_function_by_id_is_none_for_a_missing_id() {
        let (db, _, _) = setup();
        let tables = db.tables().unwrap();
        assert!(tables.functions.get_function_by_id(12345).unwrap().is_none());
    }

    #[test]
    fn records_carry_the_hash_quad_and_entry_point() {
        let (db, a, _) = setup();
        let k = add(&db, &a, "x", 77);
        let r = db.get_function_by_id(k).unwrap();
        assert_eq!(r.code_unit_size(), 9);
        assert_eq!(r.full_hash(), 77);
        assert_eq!(r.specific_hash(), 78);
        assert_eq!(r.specific_hash_additional_size(), 2);
        assert_eq!(r.get_entry_point(), 0x10);
        assert_eq!(r.get_domain_path(), "/a/b.obj");
        assert_eq!(r.get_library_id(), a.get_library_id());
    }
}
