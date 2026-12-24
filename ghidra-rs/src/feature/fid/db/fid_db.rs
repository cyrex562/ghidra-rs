//! Port of `ghidra.feature.fid.db.FidDB`.

use crate::feature::fid::hash::fid_hash_quad::FidHashQuad;
use crate::feature::seam_stubs::GetFidDbError;
use crate::framework::db::db_handle::DBHandle;
use crate::program::model::lang::language_id::LanguageID;
use crate::util::msg::Msg;
use crate::util::read_only_exception::ReadOnlyException;
use crate::util::task::TaskMonitor;

use super::fid_file::FidFile;
use super::function_record::{
    FunctionRecord, AUTO_FAIL_FLAG, AUTO_PASS_FLAG, FORCE_RELATION_FLAG, FORCE_SPECIFIC_FLAG,
};
use super::functions_table::FunctionsTable;
use super::libraries_table::LibrariesTable;
use super::library_record::LibraryRecord;
use super::relation_type::RelationType;
use super::relations_table::RelationsTable;
use super::strings_table::StringsTable;

use std::fmt;
use std::io;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, RwLock};

/// Java: `FidDB.FID_CONTENT_TYPE`, the content type stamped on packed FID databases.
pub const FID_CONTENT_TYPE: &str = "Function ID Database";

fn read_only_to_io(e: ReadOnlyException) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, e.to_string())
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "FID database is closed")
}

/// The tables of an open database. They are dropped when the database is closed, matching Java's
/// `librariesTable = null` and friends.
pub(crate) struct Tables {
    pub(crate) libraries: LibrariesTable,
    pub(crate) strings: Arc<StringsTable>,
    pub(crate) functions: FunctionsTable,
    pub(crate) relations: RelationsTable,
}

/// An open Function ID database.
///
/// Port of `ghidra.feature.fid.db.FidDB`. Java's `FidDB implements Closeable`; the Rust
/// equivalent is the inherent [`FidDB::close`] below, which keeps the reference-counted
/// "open count" semantics that make `close` idempotent until the last user lets go. A database
/// is shared (`Arc<FidDB>`): the function records it hands out refer back to it, as in Java.
///
/// Opening reads the file read-only (see [`FidFile`]): `new DBHandle(File)` for an installed raw
/// file, and for a user's packed file the unpacked buffer file of `PackedDatabase.open`. Two
/// pieces of the Java class have no Rust counterpart yet and are called out where they bite:
///
/// * Java tracks `openTransaction`, the id of the long-running transaction it holds open while
///   the database is open for update. `DBHandle` has no `startTransaction`/`endTransaction`/
///   `save`/`saveAs` yet, so that field is elided and the two persistence entry points
///   ([`FidDB::save_database`], [`FidDB::save_raw_database_file`]) report that rather than
///   silently doing nothing. A database can be open for update only over an in-memory handle
///   ([`FidDB::from_handle`]).
/// * Java's package-private `createNewFidDatabase(File)` is omitted: every line of it goes
///   through `PackedDBHandle`'s save.
pub struct FidDB {
    fid_file: Arc<FidFile>,
    handle: DBHandle,
    tables: RwLock<Option<Arc<Tables>>>,
    open_for_update: bool,
    /// How many users have this open (Java: `AtomicInteger openCount`).
    open_count: AtomicI32,
}

impl FidDB {
    /// Opens the database of `fid_file`. Mirrors Java's `FidDB(FidFile, boolean)`.
    ///
    /// # Errors
    /// [`GetFidDbError::Version`] if a table has a different schema version than this software
    /// reads; [`GetFidDbError::Io`] if the file cannot be read, is not a database this port
    /// reads, or `open_for_update` is true for a packed file (updating one needs the packing
    /// and transaction machinery that is not ported).
    pub fn open(fid_file: &Arc<FidFile>, open_for_update: bool) -> Result<Arc<Self>, GetFidDbError> {
        // raw database files in the installation can never be opened for update
        let open_for_update = open_for_update && !fid_file.is_installed();
        if open_for_update {
            return Err(GetFidDbError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "opening a packed FID database for update is not supported: saving it needs PackedDatabase, \
                 which is not ported",
            )));
        }
        let handle = if fid_file.is_installed() {
            DBHandle::open_read_only_file(fid_file.get_file())?
        } else {
            DBHandle::open_packed_read_only(fid_file.get_file())?
        };
        Self::from_handle(Arc::clone(fid_file), handle, false)
    }

    /// Opens the database of `fid_file` only far enough to validate it and read its libraries,
    /// without materialising the strings, functions or relations tables, whose records are read
    /// only by a query. This is what Java's B-tree-backed `FidDB` constructor effectively costs;
    /// validating each shipped database with a full [`FidDB::open`] reads all of its records.
    ///
    /// Reports the errors [`FidDB::open`] does for the libraries table (version) and for a
    /// missing table.
    ///
    /// # Errors
    /// As [`FidDB::open`].
    pub fn read_libraries(fid_file: &Arc<FidFile>) -> Result<Vec<LibraryRecord>, GetFidDbError> {
        let handle = if fid_file.is_installed() {
            DBHandle::open_read_only_file(fid_file.get_file())?
        } else {
            DBHandle::open_packed_read_only(fid_file.get_file())?
        };
        let libraries = LibrariesTable::new(&handle)?;
        for name in [
            super::strings_table::STRINGS_TABLE,
            super::functions_table::FUNCTIONS_TABLE,
            RelationsTable::INFERIOR_RELATIONS_TABLE,
            RelationsTable::SUPERIOR_RELATIONS_TABLE,
        ] {
            if !handle.has_table(name) {
                return Err(GetFidDbError::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("{name} not found"),
                )));
            }
        }
        Ok(libraries.get_libraries()?)
    }

    /// Opens a FID database over an already-open handle.
    ///
    /// `open_for_update` is forced to false when the backing file is an installed raw database,
    /// mirroring Java's `openRawDatabaseFile`, which does the same before handing back a handle.
    ///
    /// # Errors
    /// As [`FidDB::open`], for the tables of `handle`.
    pub fn from_handle(
        fid_file: Arc<FidFile>,
        handle: DBHandle,
        open_for_update: bool,
    ) -> Result<Arc<Self>, GetFidDbError> {
        let open_for_update = open_for_update && !fid_file.is_installed();
        let libraries = LibrariesTable::new(&handle)?;
        let strings = Arc::new(StringsTable::new(&handle)?);
        let functions = FunctionsTable::new(&handle, Arc::clone(&strings))?;
        let relations = RelationsTable::new(&handle)?;
        let tables = Arc::new(Tables { libraries, strings, functions, relations });
        Ok(Arc::new_cyclic(|this| {
            tables.functions.attach(this.clone());
            Self {
                fid_file,
                handle,
                tables: RwLock::new(Some(tables)),
                open_for_update,
                open_count: AtomicI32::new(1),
            }
        }))
    }

    fn log_error(&self, message: &str, error: &dyn std::error::Error) {
        Msg::error_with_error(&self.to_string(), &message, error);
    }

    /// The tables, or `None` once the database has been closed.
    pub(crate) fn tables(&self) -> Option<Arc<Tables>> {
        self.tables.read().unwrap().clone()
    }

    fn functions_table(&self) -> io::Result<Arc<Tables>> {
        self.tables().ok_or_else(closed)
    }

    /// Saves this FidDB to a raw database file.
    ///
    /// Java: `handle.saveAs(file, false, monitor)`; `DBHandle.saveAs` does not write a file a
    /// FID database can be read back from.
    pub fn save_raw_database_file(
        &self,
        _file: &std::path::Path,
        _monitor: &dyn TaskMonitor,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "DBHandle.saveAs is not ported yet; cannot write a raw FID database file",
        ))
    }

    /// Returns the name of the underlying `FidFile`.
    pub fn get_name(&self) -> String {
        self.fid_file.get_name()
    }

    /// Returns the full file path of the underlying `FidFile`.
    pub fn get_path(&self) -> String {
        self.fid_file.get_path()
    }

    /// Indicates that an additional user wants to keep the database open. The database is closed
    /// only once every user has called [`FidDB::close`]. After the original open the count is one.
    pub fn increment_open_count(&self) {
        self.open_count.fetch_add(1, Ordering::SeqCst);
    }

    /// Returns the current open count (Java: the value behind `openCount`).
    pub fn open_count(&self) -> i32 {
        self.open_count.load(Ordering::SeqCst)
    }

    /// Indicates that this user of the FidDB no longer needs it open. Decrements the open count
    /// and, when it reaches zero, actually closes the database: its tables are dropped, and
    /// later queries find nothing.
    ///
    /// Java also ends the open transaction and closes the handle here; `DBHandle` exposes
    /// neither yet.
    pub fn close(&self) {
        if self.open_count.fetch_sub(1, Ordering::SeqCst) - 1 != 0 {
            return;
        }
        *self.tables.write().unwrap() = None;
    }

    /// Returns the string table of the database, or `None` once the database has been closed.
    pub fn get_strings_table(&self) -> Option<Arc<StringsTable>> {
        self.tables().map(|tables| Arc::clone(&tables.strings))
    }

    /// Returns all libraries that exist in this FID database, or an empty list on error.
    pub fn get_all_libraries(&self) -> Vec<LibraryRecord> {
        let Some(tables) = self.tables() else {
            return Vec::new();
        };
        let table = &tables.libraries;
        match table.get_libraries() {
            Ok(libraries) => libraries,
            Err(e) => {
                self.log_error("Error in FID database", &e);
                Vec::new()
            }
        }
    }

    /// Searches this database for functions given a specific library and exact name.
    ///
    /// Java returns `null` after logging an I/O error, which is modelled here as `None`; an
    /// successful-but-empty search still yields `Some(vec![])`.
    pub fn find_functions_by_library_and_name(
        &self,
        library: &LibraryRecord,
        name: &str,
    ) -> Option<Vec<Arc<FunctionRecord>>> {
        let tables = self.tables()?;
        let table = &tables.functions;
        match table.get_function_records_by_library_and_name(library, name) {
            Ok(list) => Some(list),
            Err(e) => {
                self.log_error(
                    "Serious problem searching for FID Functions by name and namespace",
                    &e,
                );
                None
            }
        }
    }

    /// Searches this database for functions that match a name substring.
    pub fn find_functions_by_name_substring(
        &self,
        name: &str,
    ) -> Option<Vec<Arc<FunctionRecord>>> {
        let tables = self.tables()?;
        let table = &tables.functions;
        match table.get_function_records_by_name_substring(name) {
            Ok(list) => Some(list),
            Err(e) => {
                self.log_error("Serious problem searching for FID Functions by name substring", &e);
                None
            }
        }
    }

    /// Searches this database for functions whose name matches the given regular expression.
    pub fn find_functions_by_name_regex(
        &self,
        regex: &str,
    ) -> Option<Vec<Arc<FunctionRecord>>> {
        let tables = self.tables()?;
        let table = &tables.functions;
        match table.get_function_records_by_name_regex(regex) {
            Ok(list) => Some(list),
            Err(e) => {
                self.log_error(
                    "Serious problem search for FID Functions by regular expression",
                    &e,
                );
                None
            }
        }
    }

    /// Searches this database for functions that match a domain path substring.
    pub fn find_functions_by_domain_path_substring(
        &self,
        domain_path: &str,
    ) -> Option<Vec<Arc<FunctionRecord>>> {
        let tables = self.tables()?;
        let table = &tables.functions;
        match table.get_function_records_by_domain_path_substring(domain_path) {
            Ok(list) => Some(list),
            Err(e) => {
                self.log_error("Serious problem searching for FID Functions by domain path", &e);
                None
            }
        }
    }

    /// Returns the first full hash value in the database greater than or equal to `value`, or
    /// `None` if there is no such hash. Useful for iterating over all function records in
    /// (arbitrarily, but deterministically) sorted full hash order.
    pub fn find_full_hash_value_at_or_after(&self, value: i64) -> Option<i64> {
        let tables = self.tables()?;
        let table = &tables.functions;
        match table.get_full_hash_value_at_or_after(value) {
            Ok(search) => search,
            Err(e) => {
                self.log_error("Serious problem searching for full hash values", &e);
                None
            }
        }
    }

    /// Returns all the function records that have the provided specific hash.
    pub fn find_functions_by_specific_hash(
        &self,
        specific_hash: i64,
    ) -> Option<Vec<Arc<FunctionRecord>>> {
        let tables = self.tables()?;
        let table = &tables.functions;
        match table.get_function_records_by_specific_hash(specific_hash) {
            Ok(list) => Some(list),
            Err(e) => {
                self.log_error("Serious problem searching for FID Functions by specific hash", &e);
                None
            }
        }
    }

    /// Returns all the function records that have the provided full hash.
    pub fn find_functions_by_full_hash(
        &self,
        full_hash: i64,
    ) -> Option<Vec<Arc<FunctionRecord>>> {
        let tables = self.tables()?;
        let table = &tables.functions;
        match table.get_function_records_by_full_hash(full_hash) {
            Ok(list) => Some(list),
            Err(e) => {
                self.log_error("Serious problem searching for FID Functions by full hash", &e);
                None
            }
        }
    }

    /// Returns libraries by name, restricted by `version` and `variant` when those are supplied
    /// (Java passes `null` for "any").
    pub fn find_libraries_by_name(
        &self,
        family: &str,
        version: Option<&str>,
        variant: Option<&str>,
    ) -> Option<Vec<LibraryRecord>> {
        let tables = self.tables()?;
        let table = &tables.libraries;
        match table.get_libraries_by_name(family, version, variant) {
            Ok(list) => Some(list),
            Err(e) => {
                self.log_error("Serious problem search for FID Libraries by name", &e);
                None
            }
        }
    }

    /// Returns true if a relation exists between a superior (caller) function and a full hash
    /// representing the inferior (callee) function.
    pub fn get_superior_full_relation(
        &self,
        superior_function: &FunctionRecord,
        inferior_function: &dyn FidHashQuad,
    ) -> bool {
        let Some(tables) = self.tables() else {
            return false;
        };
        let (libraries, relations) = (&tables.libraries, &tables.relations);
        match libraries
            .get_library_by_id(superior_function.get_library_id())
            .and_then(|library| match library {
                Some(_) => relations.get_superior_full_relation(superior_function, inferior_function),
                None => Ok(false),
            }) {
            Ok(found) => found,
            Err(e) => {
                self.log_error("Serious problem in getSuperiorFullRelation", &e);
                false
            }
        }
    }

    /// Returns true if a relation exists between an inferior (callee) function and a full hash
    /// representing the superior (caller) function.
    pub fn get_inferior_full_relation(
        &self,
        superior_function: &dyn FidHashQuad,
        inferior_function: &FunctionRecord,
    ) -> bool {
        let Some(tables) = self.tables() else {
            return false;
        };
        let (libraries, relations) = (&tables.libraries, &tables.relations);
        match libraries
            .get_library_by_id(inferior_function.get_library_id())
            .and_then(|library| match library {
                Some(_) => relations.get_inferior_full_relation(superior_function, inferior_function),
                None => Ok(false),
            }) {
            Ok(found) => found,
            Err(e) => {
                self.log_error("Serious problem in getInferiorFullRelation", &e);
                false
            }
        }
    }

    /// Returns a single function record given its id, or `None` if no such record exists.
    pub fn get_function_by_id(&self, function_id: i64) -> Option<Arc<FunctionRecord>> {
        let tables = self.tables()?;
        let table = &tables.functions;
        match table.get_function_by_id(function_id) {
            Ok(record) => record,
            Err(e) => {
                self.log_error("Serious problem finding Function record by ID", &e);
                None
            }
        }
    }

    /// Returns the library record in which the provided function record resides.
    pub fn get_library_for_function(
        &self,
        function_record: &FunctionRecord,
    ) -> Option<LibraryRecord> {
        let tables = self.tables()?;
        let table = &tables.libraries;
        match table.get_library_by_id(function_record.get_library_id()) {
            Ok(record) => record.map(LibraryRecord::new),
            Err(e) => {
                self.log_error("Serious problem finding Library for function", &e);
                None
            }
        }
    }

    pub fn get_db_handle(&self) -> &DBHandle {
        &self.handle
    }

    /// Creates a new library using the parameters supplied. `compiler_specs` and
    /// `source_languages` are the comma separated names of the allowed compiler specs and source
    /// languages; either may be empty to allow all.
    #[allow(clippy::too_many_arguments)]
    pub fn create_new_library(
        &self,
        library_family_name: &str,
        library_version: &str,
        library_variant: &str,
        ghidra_version: &str,
        language_id: &LanguageID,
        language_version: i32,
        language_minor_version: i32,
        compiler_specs: &str,
        source_languages: &str,
    ) -> Option<LibraryRecord> {
        if let Err(e) = self.check_update_allowed() {
            Msg::error(&self.to_string(), &e);
            return None;
        }
        let tables = self.tables()?;
        let table = &tables.libraries;
        match table.create_library(
            library_family_name,
            library_version,
            library_variant,
            ghidra_version,
            language_id,
            language_version,
            language_minor_version,
            compiler_specs,
            source_languages,
        ) {
            Ok(record) => Some(LibraryRecord::new(record)),
            Err(e) => {
                self.log_error("Serious problem creating FID Library record", &e);
                None
            }
        }
    }

    fn check_update_allowed(&self) -> Result<(), ReadOnlyException> {
        if !self.open_for_update {
            return Err(ReadOnlyException::new(&format!(
                "Attempted to modify Fid Database that is not open for update: {self}"
            )));
        }
        Ok(())
    }

    /// Creates a new function record in a specific library in this FID database.
    pub fn create_new_function(
        &self,
        library: &LibraryRecord,
        hash_quad: &dyn FidHashQuad,
        name: &str,
        entry_point: i64,
        domain_path: &str,
        has_terminator: bool,
    ) -> Option<Arc<FunctionRecord>> {
        if let Err(e) = self.check_update_allowed() {
            Msg::error(&self.to_string(), &e);
            return None;
        }
        let tables = self.tables()?;
        let table = &tables.functions;
        match table.create_function_record(
            library.get_library_id(),
            hash_quad,
            name,
            entry_point,
            domain_path,
            has_terminator,
        ) {
            Ok(record) => Some(record),
            Err(e) => {
                self.log_error("Serious problem creating FID Function record", &e);
                None
            }
        }
    }

    /// Creates a new relation record between a superior (caller) and inferior (callee) function.
    pub fn create_relation(
        &self,
        superior_function: &FunctionRecord,
        inferior_function: &FunctionRecord,
        relation_type: RelationType,
    ) {
        if let Err(e) = self.check_update_allowed() {
            Msg::error(&self.to_string(), &e);
            return;
        }
        let Some(tables) = self.tables() else {
            return;
        };
        let relations = &tables.relations;
        if let Err(e) =
            relations.create_relation(superior_function, inferior_function, relation_type)
        {
            self.log_error("Serious problem creating FID Relation record", &e);
        }
    }

    /// Creates only an inferior relation, used for special distinguishing parent relationships
    /// with common functions.
    pub fn create_inferior_relation(
        &self,
        superior_function: &FunctionRecord,
        inferior_function: &FunctionRecord,
    ) {
        if let Err(e) = self.check_update_allowed() {
            Msg::error(&self.to_string(), &e);
            return;
        }
        let Some(tables) = self.tables() else {
            return;
        };
        let relations = &tables.relations;
        if let Err(e) = relations.create_inferior_relation(superior_function, inferior_function) {
            self.log_error("Serious problem creating FID Inferior Relation record", &e);
        }
    }

    /// Modifies a single flag to a specific value across a list of functions.
    fn modify_flags(
        &self,
        func_list: &[Arc<FunctionRecord>],
        flag_mask: i32,
        value: bool,
    ) -> io::Result<()> {
        let tables = self.functions_table()?;
        let table = &tables.functions;
        for func_rec in func_list {
            table.modify_flags(func_rec.get_key(), flag_mask, value)?;
        }
        Ok(())
    }

    /// Modifies a flag of a `FunctionRecord` in the database and returns the reloaded record.
    ///
    /// Java first rejects records that belong to a different `FidDB` (`funcRec.getFidDb() != this`).
    /// That check is an object-identity comparison against the owning database, which a
    /// `FunctionRecord` stub cannot express without handing back a borrow of its owner, so it is
    /// dropped until `FunctionRecord` is ported.
    fn modify_function_flag(
        &self,
        func_rec: &FunctionRecord,
        flag_mask: i32,
        value: bool,
    ) -> io::Result<Arc<FunctionRecord>> {
        let tables = self.functions_table()?;
        let table = &tables.functions;
        let key = func_rec.get_key();
        table.modify_flags(key, flag_mask, value)?;
        table.get_function_by_id(key)?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "Could not recover modified FunctionRecord")
        })
    }

    fn set_flag_by_full_hash(&self, hash: i64, flag_mask: i32, value: bool) -> io::Result<()> {
        self.check_update_allowed().map_err(read_only_to_io)?;
        let func_list = self.find_functions_by_full_hash(hash).unwrap_or_default();
        self.modify_flags(&func_list, flag_mask, value)
    }

    fn set_flag_by_name(
        &self,
        library: &str,
        version: Option<&str>,
        variant: Option<&str>,
        function_name: &str,
        flag_mask: i32,
        value: bool,
    ) -> io::Result<()> {
        self.check_update_allowed().map_err(read_only_to_io)?;
        let library_list = self.find_libraries_by_name(library, version, variant).unwrap_or_default();
        for lib_rec in &library_list {
            let func_list =
                self.find_functions_by_library_and_name(lib_rec, function_name).unwrap_or_default();
            self.modify_flags(&func_list, flag_mask, value)?;
        }
        Ok(())
    }

    /// Changes the auto-pass property for all functions with the given full hash.
    pub fn set_auto_pass_by_full_hash(&self, hash: i64, value: bool) -> io::Result<()> {
        self.set_flag_by_full_hash(hash, AUTO_PASS_FLAG, value)
    }

    /// Changes the auto-fail property for all functions with the given full hash.
    pub fn set_auto_fail_by_full_hash(&self, hash: i64, value: bool) -> io::Result<()> {
        self.set_flag_by_full_hash(hash, AUTO_FAIL_FLAG, value)
    }

    /// Changes the force-specific property for all functions with the given full hash.
    pub fn set_force_specific_by_full_hash(&self, hash: i64, value: bool) -> io::Result<()> {
        self.set_flag_by_full_hash(hash, FORCE_SPECIFIC_FLAG, value)
    }

    /// Changes the force-relation property for all functions with the given full hash.
    pub fn set_force_relation_by_full_hash(&self, hash: i64, value: bool) -> io::Result<()> {
        self.set_flag_by_full_hash(hash, FORCE_RELATION_FLAG, value)
    }

    /// Changes the auto-pass property on the given record, returning the reloaded record.
    pub fn set_auto_pass_on_function(
        &self,
        func_rec: &FunctionRecord,
        value: bool,
    ) -> io::Result<Arc<FunctionRecord>> {
        self.check_update_allowed().map_err(read_only_to_io)?;
        self.modify_function_flag(func_rec, AUTO_PASS_FLAG, value)
    }

    /// Changes the auto-fail property on the given record, returning the reloaded record.
    pub fn set_auto_fail_on_function(
        &self,
        func_rec: &FunctionRecord,
        value: bool,
    ) -> io::Result<Arc<FunctionRecord>> {
        self.check_update_allowed().map_err(read_only_to_io)?;
        self.modify_function_flag(func_rec, AUTO_FAIL_FLAG, value)
    }

    /// Changes the force-specific property on the given record, returning the reloaded record.
    pub fn set_force_specific_on_function(
        &self,
        func_rec: &FunctionRecord,
        value: bool,
    ) -> io::Result<Arc<FunctionRecord>> {
        self.check_update_allowed().map_err(read_only_to_io)?;
        self.modify_function_flag(func_rec, FORCE_SPECIFIC_FLAG, value)
    }

    /// Changes the force-relation property on the given record, returning the reloaded record.
    pub fn set_force_relation_on_function(
        &self,
        func_rec: &FunctionRecord,
        value: bool,
    ) -> io::Result<Arc<FunctionRecord>> {
        self.check_update_allowed().map_err(read_only_to_io)?;
        self.modify_function_flag(func_rec, FORCE_RELATION_FLAG, value)
    }

    /// Changes the auto-pass property for all functions with the given name.
    pub fn set_auto_pass_by_name(
        &self,
        library: &str,
        version: Option<&str>,
        variant: Option<&str>,
        function_name: &str,
        value: bool,
    ) -> io::Result<()> {
        self.set_flag_by_name(library, version, variant, function_name, AUTO_PASS_FLAG, value)
    }

    /// Changes the auto-fail property for all functions with the given name.
    pub fn set_auto_fail_by_name(
        &self,
        library: &str,
        version: Option<&str>,
        variant: Option<&str>,
        function_name: &str,
        value: bool,
    ) -> io::Result<()> {
        self.set_flag_by_name(library, version, variant, function_name, AUTO_FAIL_FLAG, value)
    }

    /// Changes the force-specific property for all functions with the given name.
    pub fn set_force_specific_by_name(
        &self,
        library: &str,
        version: Option<&str>,
        variant: Option<&str>,
        function_name: &str,
        value: bool,
    ) -> io::Result<()> {
        self.set_flag_by_name(library, version, variant, function_name, FORCE_SPECIFIC_FLAG, value)
    }

    /// Changes the force-relation property for all functions with the given name.
    pub fn set_force_relation_by_name(
        &self,
        library: &str,
        version: Option<&str>,
        variant: Option<&str>,
        function_name: &str,
        value: bool,
    ) -> io::Result<()> {
        self.set_flag_by_name(library, version, variant, function_name, FORCE_RELATION_FLAG, value)
    }

    /// Saves the database. Java requires this after one or more transactions and before Ghidra
    /// exits, otherwise all changes are lost.
    ///
    /// A database that is not open for update has nothing to save and returns `Ok`, as in Java.
    /// Otherwise this reports that `DBHandle`'s transaction and save API is not ported yet rather
    /// than silently dropping the changes.
    pub fn save_database(&self, _comment: &str, _monitor: &dyn TaskMonitor) -> io::Result<()> {
        if !self.open_for_update {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "DBHandle.save and its transaction API are not ported yet; cannot save the FID database",
        ))
    }
}

impl fmt::Display for FidDB {
    /// Java: `toString()` returns `"FidDB: " + fidFile.getFile().getAbsolutePath()`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FidDB: {}", self.fid_file.get_path())
    }
}

/// Test-only helpers shared with sibling modules (`function_record`, `relations_table`, ...) that
/// need a real `Arc<FidDB>` to satisfy `FunctionRecord::new`'s back-reference.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::path::PathBuf;

    /// A `FidDB` over a new in-memory database holding all the FID tables, with no records. The
    /// backing file is a user's (not installed) one, so the database can be opened for update.
    pub(crate) fn empty_fid_db(open_for_update: bool) -> Arc<FidDB> {
        let mut handle = DBHandle::new().expect("new db handle");
        LibrariesTable::create_table(&mut handle).expect("create libraries table");
        StringsTable::create_table(&mut handle).expect("create strings table");
        FunctionsTable::create_table(&mut handle).expect("create functions table");
        RelationsTable::create_tables(&mut handle).expect("create relation tables");
        let fid_file = Arc::new(FidFile::new(PathBuf::from("/opt/ghidra/fid/vs2015.fidb"), false));
        FidDB::from_handle(fid_file, handle, open_for_update).expect("build fid db")
    }

    /// A `FidDB` over an in-memory database whose strings table holds `strings`, each under the
    /// id given.
    pub(crate) fn minimal_fid_db(strings: &[(i64, &str)]) -> Arc<FidDB> {
        let fid_db = empty_fid_db(false);
        let table = fid_db.get_strings_table().expect("open database");
        for (id, value) in strings {
            table.put_string_with_id(*id, value).expect("add string");
        }
        fid_db
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::empty_fid_db;
    use super::*;
    use crate::feature::fid::db::function_record::{AUTO_FAIL_FLAG, FORCE_SPECIFIC_FLAG};
    use crate::util::task::DummyMonitor;
    use std::path::PathBuf;

    struct HashQuad {
        full_hash: i64,
    }

    impl FidHashQuad for HashQuad {
        fn code_unit_size(&self) -> i16 {
            7
        }
        fn full_hash(&self) -> i64 {
            self.full_hash
        }
        fn specific_hash_additional_size(&self) -> i8 {
            3
        }
        fn specific_hash(&self) -> i64 {
            self.full_hash ^ 0x5555
        }
    }

    struct Fixture {
        db: Arc<FidDB>,
        library: LibraryRecord,
        /// memcpy, memmove, strlen (in the library) and orphan (in a library that does not exist)
        ids: [i64; 4],
    }

    fn create_library(db: &FidDB, family: &str, version: &str, variant: &str) -> LibraryRecord {
        db.create_new_library(
            family,
            version,
            variant,
            "11.0",
            &LanguageID::new("x86:LE:32:default").unwrap(),
            1,
            0,
            "windows",
            "",
        )
        .expect("create library")
    }

    fn fixture(open_for_update: bool) -> Fixture {
        // seeding needs an updateable database; the fixture is then reopened as asked
        let seeder = empty_fid_db(true);
        let library = create_library(&seeder, "vs2015", "14.0", "x86");
        let mut ids = [0; 4];
        for (slot, (name, hash, library_id)) in ids.iter_mut().zip([
            ("memcpy", 0x1111, library.get_library_id()),
            ("memmove", 0x1111, library.get_library_id()),
            ("strlen", 0x2222, library.get_library_id()),
            ("orphan", 0x3333, 99),
        ]) {
            let table = seeder.tables().unwrap();
            let record = table
                .functions
                .create_function_record(library_id, &HashQuad { full_hash: hash }, name, 0x401000, "/lib/libc", false)
                .expect("seed function");
            *slot = record.get_key();
        }
        let db = if open_for_update {
            seeder
        } else {
            // the same tables, as a read-only database: the handle is moved, not copied
            let FidDBParts { handle, file } = FidDBParts::take(seeder);
            FidDB::from_handle(file, handle, false).expect("reopen")
        };
        Fixture { db, library, ids }
    }

    /// The handle and file of a database that is not shared, so it can be reopened differently.
    struct FidDBParts {
        handle: DBHandle,
        file: Arc<FidFile>,
    }

    impl FidDBParts {
        fn take(db: Arc<FidDB>) -> Self {
            let db = Arc::try_unwrap(db).ok().expect("the seeder is not shared");
            Self { handle: db.handle, file: db.fid_file }
        }
    }

    fn flags_of(f: &Fixture, id: i64) -> i32 {
        let table = f.db.tables().unwrap();
        let record = table.functions.get_function_by_id(id).unwrap().expect("function");
        let mut flags = 0;
        for flag in [
            crate::feature::fid::db::function_record::HAS_TERMINATOR_FLAG,
            AUTO_PASS_FLAG,
            AUTO_FAIL_FLAG,
            FORCE_SPECIFIC_FLAG,
            FORCE_RELATION_FLAG,
        ] {
            let set = match flag {
                AUTO_PASS_FLAG => record.auto_pass(),
                AUTO_FAIL_FLAG => record.auto_fail(),
                FORCE_SPECIFIC_FLAG => record.is_force_specific(),
                FORCE_RELATION_FLAG => record.is_force_relation(),
                _ => record.has_terminator(),
            };
            if set {
                flags |= flag;
            }
        }
        flags
    }

    #[test]
    fn display_and_names_match_java_to_string() {
        let f = fixture(false);
        let expected_path = std::path::absolute(PathBuf::from("/opt/ghidra/fid/vs2015.fidb")).unwrap();
        // Java: "FidDB: " + fidFile.getFile().getAbsolutePath()
        assert_eq!(f.db.to_string(), format!("FidDB: {}", expected_path.display()));
        assert_eq!(f.db.get_path(), expected_path.to_string_lossy());
        assert_eq!(f.db.get_name(), "vs2015.fidb");
    }

    #[test]
    fn a_database_not_open_for_update_rejects_every_mutator() {
        let f = fixture(false);
        assert!(f
            .db
            .create_new_library("libc", "2.31", "glibc", "11.0", &LanguageID::new("x86:LE:64:default").unwrap(), 1, 0, "gcc", "")
            .is_none());
        let err = f.db.set_auto_pass_by_full_hash(0x1111, true).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("not open for update"));
        // ...and the flag really was not applied.
        assert_eq!(flags_of(&f, f.ids[0]), 0);
    }

    #[test]
    fn an_installed_file_is_forced_read_only() {
        // Java: openRawDatabaseFile() sets openForUpdate = false for installation files
        let seeder = empty_fid_db(false);
        let FidDBParts { handle, .. } = FidDBParts::take(seeder);
        let installed = Arc::new(FidFile::new(PathBuf::from("/opt/ghidra/fid/vs2015.fidbf"), true));
        let db = FidDB::from_handle(installed, handle, true).expect("open");
        assert!(db
            .create_new_library("libc", "2.31", "glibc", "11.0", &LanguageID::new("x86:LE:64:default").unwrap(), 1, 0, "gcc", "")
            .is_none());
        assert_eq!(
            db.set_auto_pass_by_full_hash(1, true).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn opening_a_packed_file_for_update_is_reported_as_unsupported() {
        let file = Arc::new(FidFile::new(PathBuf::from("/nonexistent/user.fidb"), false));
        match FidDB::open(&file, true) {
            Err(GetFidDbError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::Unsupported),
            Err(other) => panic!("unexpected error: {other}"),
            Ok(_) => panic!("a packed database cannot be opened for update"),
        }
    }

    #[test]
    fn opening_a_missing_file_is_an_io_error() {
        let file = Arc::new(FidFile::new(PathBuf::from("/nonexistent/missing.fidbf"), true));
        assert!(matches!(FidDB::open(&file, false), Err(GetFidDbError::Io(_))));
    }

    #[test]
    fn set_auto_pass_by_full_hash_applies_java_flag_mask_to_every_match() {
        let f = fixture(true);
        f.db.set_auto_pass_by_full_hash(0x1111, true).expect("set auto pass");
        // Java: FunctionRecord.AUTO_PASS_FLAG == 2, applied to both 0x1111 functions only.
        assert_eq!(flags_of(&f, f.ids[0]), 2);
        assert_eq!(flags_of(&f, f.ids[1]), 2);
        assert_eq!(flags_of(&f, f.ids[2]), 0);

        f.db.set_force_relation_by_full_hash(0x1111, true).expect("set force relation");
        assert_eq!(flags_of(&f, f.ids[0]), 2 | 16);

        f.db.set_auto_pass_by_full_hash(0x1111, false).expect("clear auto pass");
        assert_eq!(flags_of(&f, f.ids[0]), 16);
    }

    #[test]
    fn set_flag_on_function_returns_reloaded_record() {
        let f = fixture(true);
        let original = f.db.get_function_by_id(f.ids[2]).expect("strlen");
        let updated =
            f.db.set_force_specific_on_function(original.as_ref(), true).expect("set force specific");
        assert_eq!(updated.get_key(), f.ids[2]);
        assert_eq!(updated.get_name(), "strlen");
        assert!(updated.is_force_specific());
        assert_eq!(flags_of(&f, f.ids[2]), FORCE_SPECIFIC_FLAG);
    }

    #[test]
    fn set_flag_by_name_walks_matching_libraries() {
        let f = fixture(true);
        f.db.set_auto_fail_by_name("vs2015", Some("14.0"), None, "memcpy", true)
            .expect("set auto fail by name");
        assert_eq!(flags_of(&f, f.ids[0]), AUTO_FAIL_FLAG);
        assert_eq!(flags_of(&f, f.ids[1]), 0);

        // A version that matches no library leaves everything untouched.
        f.db.set_auto_fail_by_name("vs2015", Some("13.0"), None, "memmove", true)
            .expect("no matching library");
        assert_eq!(flags_of(&f, f.ids[1]), 0);
    }

    #[test]
    fn searches_find_what_was_created() {
        let f = fixture(false);
        let by_hash = f.db.find_functions_by_full_hash(0x1111).expect("search succeeded");
        assert_eq!(by_hash.iter().map(|r| r.get_name()).collect::<Vec<_>>(), vec!["memcpy", "memmove"]);
        let by_substring = f.db.find_functions_by_name_substring("mem").expect("search succeeded");
        assert_eq!(by_substring.len(), 2);
        assert_eq!(f.db.find_functions_by_name_regex("str.*").expect("regex").len(), 1);
        assert_eq!(f.db.find_functions_by_specific_hash(0x1111 ^ 0x5555).expect("search").len(), 2);
        assert_eq!(f.db.find_functions_by_domain_path_substring("libc").expect("search").len(), 4);
        assert_eq!(f.db.find_full_hash_value_at_or_after(0x1112), Some(0x2222));
        assert_eq!(f.db.find_full_hash_value_at_or_after(0x9999), None);
        assert_eq!(f.db.find_libraries_by_name("vs2015", Some("14.0"), None).expect("search").len(), 1);
        assert_eq!(f.db.get_all_libraries().len(), 1);
        let by_name = f.db.find_functions_by_library_and_name(&f.library, "memcpy").expect("search");
        assert_eq!(by_name.len(), 1);
        assert_eq!(by_name[0].get_key(), f.ids[0]);
    }

    #[test]
    fn get_library_for_function_resolves_through_the_libraries_table() {
        let f = fixture(false);
        let func = f.db.get_function_by_id(f.ids[0]).expect("memcpy");
        let library = f.db.get_library_for_function(func.as_ref()).expect("library for function");
        assert_eq!(library.get_library_family_name(), "vs2015");
        assert_eq!(library.get_library_version(), "14.0");

        // Java returns null when getLibraryByID finds no record.
        let orphan = f.db.get_function_by_id(f.ids[3]).expect("orphan");
        assert!(f.db.get_library_for_function(orphan.as_ref()).is_none());
    }

    #[test]
    fn relations_are_gated_on_the_owning_library_existing() {
        let f = fixture(true);
        let caller = f.db.get_function_by_id(f.ids[0]).expect("memcpy");
        let callee = f.db.get_function_by_id(f.ids[2]).expect("strlen");
        f.db.create_relation(caller.as_ref(), callee.as_ref(), RelationType::DirectCall);

        assert!(f.db.get_superior_full_relation(caller.as_ref(), callee.as_ref()));
        assert!(f.db.get_inferior_full_relation(caller.as_ref(), callee.as_ref()));

        // Java: getSuperiorFullRelation short-circuits to false when the superior function's
        // library id resolves to no record, even though the relation itself was written.
        let orphan = f.db.get_function_by_id(f.ids[3]).expect("orphan");
        f.db.create_relation(orphan.as_ref(), callee.as_ref(), RelationType::DirectCall);
        assert!(!f.db.get_superior_full_relation(orphan.as_ref(), callee.as_ref()));
    }

    #[test]
    fn create_new_function_and_library_round_trip() {
        let f = fixture(true);
        let library = f
            .db
            .create_new_library("libc", "2.31", "glibc", "11.0", &LanguageID::new("x86:LE:64:default").unwrap(), 1, 0, "gcc", "objc")
            .expect("create library");
        assert_eq!(library.get_library_family_name(), "libc");
        assert_eq!(library.get_ghidra_compiler_spec_id(), Some("gcc"));
        assert_eq!(library.get_ghidra_source_language_id(), Some("objc"));
        assert_eq!(f.db.get_all_libraries().len(), 2);

        let quad = HashQuad { full_hash: 0x4444 };
        let created = f
            .db
            .create_new_function(&library, &quad, "printf", 0x401000, "/lib/libc", true)
            .expect("create function");
        assert_eq!(created.get_name(), "printf");
        assert_eq!(created.get_library_id(), library.get_library_id());
        assert_eq!(created.get_domain_path(), "/lib/libc");
        assert!(created.has_terminator());
        assert_eq!(created.code_unit_size(), 7);
        assert_eq!(created.specific_hash_additional_size(), 3);
        assert_eq!(f.db.find_full_hash_value_at_or_after(0x4444), Some(0x4444));
        assert_eq!(f.db.find_functions_by_full_hash(0x4444).unwrap().len(), 1);
        assert_eq!(f.db.find_functions_by_library_and_name(&library, "printf").unwrap().len(), 1);
    }

    #[test]
    fn close_honours_the_open_count() {
        let f = fixture(false);
        assert_eq!(f.db.open_count(), 1);
        f.db.increment_open_count();
        assert_eq!(f.db.open_count(), 2);

        f.db.close();
        // Still open for the remaining user: tables intact.
        assert!(f.db.get_strings_table().is_some());
        assert_eq!(f.db.get_all_libraries().len(), 1);

        f.db.close();
        assert!(f.db.get_strings_table().is_none());
        // Java nulls the tables out; getAllLibraries then yields an empty list.
        assert!(f.db.get_all_libraries().is_empty());
        assert!(f.db.find_functions_by_full_hash(0x1111).is_none());
    }

    #[test]
    fn save_database_is_a_no_op_when_not_open_for_update() {
        let f = fixture(false);
        assert!(f.db.save_database("comment", &DummyMonitor).is_ok());

        let updateable = fixture(true);
        assert_eq!(
            updateable.db.save_database("comment", &DummyMonitor).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
}
