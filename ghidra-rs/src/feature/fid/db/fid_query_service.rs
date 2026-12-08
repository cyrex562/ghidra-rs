//! Port of `ghidra.feature.fid.db.FidQueryService`.

use crate::feature::fid::db::fid_db::FidDB;
use crate::feature::fid::db::fid_file::FidFile;
use crate::feature::fid::db::fid_program_id::FidProgramID;
use crate::feature::fid::db::fid_query_close_listener::FidQueryCloseListener;
use crate::feature::fid::db::function_record::FunctionRecord;
use crate::feature::fid::db::library_record::LibraryRecord;
use crate::feature::fid::hash::fid_hash_quad::FidHashQuad;
use crate::feature::seam_stubs::GetFidDbError;

use std::sync::Arc;

/// A set of open Fid databases appropriate for querying against a particular language.
///
/// Port of `ghidra.feature.fid.db.FidQueryService`. Java's `FidQueryService implements
/// Closeable`; the Rust equivalent is the inherent [`FidQueryService::close`] below. This object
/// must be closed when it is no longer needed, which in turn closes all of its open FID
/// databases and notifies any registered close listeners.
pub struct FidQueryService {
    fid_db_list: Vec<Arc<FidDB>>,
    listeners: Vec<Box<dyn FidQueryCloseListener>>,
}

impl FidQueryService {
    /// Builds a query service over every one of `fid_files` that is active and can process the
    /// program described by `program_id` (Java: `fidFile.isActive() &&
    /// fidFile.canProcess(programID)`). A program id with no language matches every file.
    ///
    /// Java's constructor is package-private -- it is only ever called by `FidFileManager` --
    /// so this is `pub(crate)`. Java assumes `fidFiles` have already been checked for version
    /// compatibility; that precondition is preserved here rather than re-validated.
    ///
    /// # Errors
    /// The first error opening one of the databases; those already opened are closed again.
    pub(crate) fn new(
        fid_files: &[Arc<FidFile>],
        program_id: &FidProgramID,
        open_for_update: bool,
    ) -> Result<Self, GetFidDbError> {
        let mut fid_db_list: Vec<Arc<FidDB>> = Vec::new();
        for fid_file in fid_files {
            if fid_file.is_active() && fid_file.can_process(program_id) {
                match fid_file.get_fid_db(open_for_update) {
                    Ok(fid_db) => fid_db_list.push(fid_db),
                    Err(e) => {
                        fid_db_list.iter().for_each(|opened| opened.close());
                        return Err(e);
                    }
                }
            }
        }
        Ok(Self { fid_db_list, listeners: Vec::new() })
    }

    /// A query service over databases that are already open. Closing the service closes them.
    pub(crate) fn with_databases(fid_db_list: Vec<Arc<FidDB>>) -> Self {
        Self { fid_db_list, listeners: Vec::new() }
    }

    /// The databases this service queries.
    pub fn get_fid_dbs(&self) -> &[Arc<FidDB>] {
        &self.fid_db_list
    }

    /// Adds a listener to be notified when this `FidQueryService` is closed.
    pub fn add_close_listener(&mut self, listener: Box<dyn FidQueryCloseListener>) {
        self.listeners.push(listener);
    }

    /// Removes the listener to be notified when this `FidQueryService` is closed.
    ///
    /// Java removes by `List.remove(Object)`, which is identity-based here since
    /// `FidQueryCloseListener` implementors don't override `equals`; matched by comparing the
    /// trait object's data pointer against `listener`'s.
    pub fn remove_close_listener(&mut self, listener: &dyn FidQueryCloseListener) {
        let target = std::ptr::addr_of!(*listener).cast::<()>();
        self.listeners
            .retain(|candidate| !std::ptr::eq(std::ptr::addr_of!(**candidate).cast::<()>(), target));
    }

    /// Returns a single function record given its id, or `None` if no such record exists,
    /// searching across all attached databases.
    ///
    /// Function record ids are generated so they are unique across libraries and databases.
    pub fn get_function_by_id(&self, function_id: i64) -> Option<Arc<FunctionRecord>> {
        self.fid_db_list.iter().find_map(|fid_db| fid_db.get_function_by_id(function_id))
    }

    /// Returns true if the relation exists between a superior (caller) function and a full hash
    /// representing the inferior (callee) function, searching across all attached databases.
    pub fn get_superior_full_relation(
        &self,
        superior_function: &FunctionRecord,
        inferior_function: &dyn FidHashQuad,
    ) -> bool {
        self.fid_db_list
            .iter()
            .any(|fid_db| fid_db.get_superior_full_relation(superior_function, inferior_function))
    }

    /// Returns true if the relation exists between an inferior (callee) function and a full hash
    /// representing the superior (caller) function, searching across all attached databases.
    pub fn get_inferior_full_relation(
        &self,
        superior_function: &dyn FidHashQuad,
        inferior_function: &FunctionRecord,
    ) -> bool {
        self.fid_db_list
            .iter()
            .any(|fid_db| fid_db.get_inferior_full_relation(superior_function, inferior_function))
    }

    /// Returns the library record in which the provided function record resides.
    pub fn get_library_for_function(&self, function_record: &FunctionRecord) -> Option<LibraryRecord> {
        self.fid_db_list.iter().find_map(|fid_db| fid_db.get_library_for_function(function_record))
    }

    /// Returns the first full hash value across all the databases that is greater than or equal
    /// to `value`. Mostly for debug or statistical analysis.
    pub fn find_full_hash_value_at_or_after(&self, value: i64) -> Option<i64> {
        self.fid_db_list.iter().filter_map(|fid_db| fid_db.find_full_hash_value_at_or_after(value)).min()
    }

    /// Returns all the function records that have the provided specific hash, searching across
    /// all attached databases.
    pub fn find_functions_by_specific_hash(&self, specific_hash: i64) -> Vec<Arc<FunctionRecord>> {
        let mut result = Vec::new();
        for fid_db in &self.fid_db_list {
            if let Some(list) = fid_db.find_functions_by_specific_hash(specific_hash) {
                result.extend(list);
            }
        }
        result
    }

    /// Returns all the function records that have the provided full hash, searching across all
    /// attached databases.
    pub fn find_functions_by_full_hash(&self, full_hash: i64) -> Vec<Arc<FunctionRecord>> {
        let mut result = Vec::new();
        for fid_db in &self.fid_db_list {
            if let Some(list) = fid_db.find_functions_by_full_hash(full_hash) {
                result.extend(list);
            }
        }
        result
    }

    /// Searches all databases for functions that match a name substring.
    pub fn find_functions_by_name_substring(&self, name: &str) -> Vec<Arc<FunctionRecord>> {
        let mut result = Vec::new();
        for fid_db in &self.fid_db_list {
            if let Some(list) = fid_db.find_functions_by_name_substring(name) {
                result.extend(list);
            }
        }
        result
    }

    /// Searches all databases for functions that match a domain path substring.
    pub fn find_functions_by_domain_path_substring(&self, domain_path: &str) -> Vec<Arc<FunctionRecord>> {
        let mut result = Vec::new();
        for fid_db in &self.fid_db_list {
            if let Some(list) = fid_db.find_functions_by_domain_path_substring(domain_path) {
                result.extend(list);
            }
        }
        result
    }

    /// Closes this `FidQueryService`, which in turn closes all of its open FID databases. Also
    /// notifies any registered listeners that it has been closed.
    ///
    /// Listeners are copied out and the listener list reset before notification, in case a
    /// listener tries to remove itself (or another listener) during the callback.
    pub fn close(&mut self) {
        let mut current_listeners = std::mem::take(&mut self.listeners);
        for listener in current_listeners.iter_mut() {
            listener.fid_query_closed(self);
        }
        self.listeners.clear();
        for fid_db in &self.fid_db_list {
            fid_db.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feature::fid::db::fid_db::test_support::empty_fid_db;
    use crate::program::model::lang::language_id::LanguageID;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct HashQuad(i64);

    impl FidHashQuad for HashQuad {
        fn code_unit_size(&self) -> i16 {
            7
        }
        fn full_hash(&self) -> i64 {
            self.0
        }
        fn specific_hash_additional_size(&self) -> i8 {
            3
        }
        fn specific_hash(&self) -> i64 {
            self.0 ^ 0x5555
        }
    }

    /// A database holding one library with one function per `(name, full hash)`; returns the
    /// database and the ids of the functions.
    fn database_with(functions: &[(&str, i64)]) -> (Arc<FidDB>, Vec<i64>) {
        let db = empty_fid_db(true);
        let library = db
            .create_new_library(
                "lib",
                "1",
                "x86",
                "11.0",
                &LanguageID::new("x86:LE:32:default").unwrap(),
                1,
                0,
                "",
                "",
            )
            .expect("library");
        let ids = functions
            .iter()
            .map(|(name, hash)| {
                db.create_new_function(&library, &HashQuad(*hash), name, 0x1000, "/lib/path", false)
                    .expect("function")
                    .get_id()
            })
            .collect();
        (db, ids)
    }

    #[test]
    fn new_skips_files_that_are_not_active() {
        let inactive = Arc::new(FidFile::new(PathBuf::from("/nonexistent/a.fidbf"), true));
        inactive.set_active(false);
        let service = FidQueryService::new(&[inactive], &FidProgramID::matching_all(), false)
            .expect("an inactive file is not opened");
        assert!(service.get_fid_dbs().is_empty());
    }

    #[test]
    fn new_reports_the_error_of_a_file_that_cannot_be_opened() {
        let missing = Arc::new(FidFile::new(PathBuf::from("/nonexistent/b.fidbf"), true));
        assert!(FidQueryService::new(&[missing], &FidProgramID::matching_all(), false).is_err());
    }

    #[test]
    fn get_function_by_id_searches_across_all_databases() {
        let (db_a, ids_a) = database_with(&[("alpha", 1)]);
        let (db_b, ids_b) = database_with(&[("beta", 2)]);
        let service = FidQueryService::with_databases(vec![db_a, db_b]);

        assert_eq!(service.get_function_by_id(ids_a[0]).map(|r| r.get_id()), Some(ids_a[0]));
        assert_eq!(service.get_function_by_id(ids_b[0]).map(|r| r.get_id()), Some(ids_b[0]));
        assert!(service.get_function_by_id(3).is_none());
    }

    #[test]
    fn find_functions_by_name_substring_aggregates_across_databases() {
        let (db_a, ids_a) = database_with(&[("xalpha", 1), ("other", 5)]);
        let (db_b, ids_b) = database_with(&[("xbeta", 2)]);
        let service = FidQueryService::with_databases(vec![db_a, db_b]);

        let mut found: Vec<i64> = service.find_functions_by_name_substring("x").iter().map(|r| r.get_id()).collect();
        found.sort();
        let mut expected = vec![ids_a[0], ids_b[0]];
        expected.sort();
        assert_eq!(found, expected);
    }

    #[test]
    fn find_functions_by_hash_aggregates_across_databases() {
        let (db_a, _) = database_with(&[("a", 77)]);
        let (db_b, _) = database_with(&[("b", 77), ("c", 78)]);
        let service = FidQueryService::with_databases(vec![db_a, db_b]);

        assert_eq!(service.find_functions_by_full_hash(77).len(), 2);
        assert_eq!(service.find_functions_by_specific_hash(77 ^ 0x5555).len(), 2);
        assert_eq!(service.find_functions_by_domain_path_substring("lib/pa").len(), 3);
    }

    #[test]
    fn find_full_hash_value_at_or_after_takes_the_minimum_across_databases() {
        let (db_a, _) = database_with(&[("a", 100)]);
        let (db_b, _) = database_with(&[("b", 42)]);
        let (db_c, _) = database_with(&[]);
        let service = FidQueryService::with_databases(vec![db_a, db_b, db_c]);

        assert_eq!(service.find_full_hash_value_at_or_after(0), Some(42));
        assert_eq!(service.find_full_hash_value_at_or_after(43), Some(100));
        assert_eq!(service.find_full_hash_value_at_or_after(101), None);
    }

    #[test]
    fn get_library_for_function_finds_the_owning_library() {
        let (db, ids) = database_with(&[("a", 1)]);
        let service = FidQueryService::with_databases(vec![Arc::clone(&db)]);
        let function = service.get_function_by_id(ids[0]).unwrap();
        let library = service.get_library_for_function(&function).expect("library");
        assert_eq!(library.get_library_family_name(), "lib");
    }

    #[test]
    fn close_closes_the_databases() {
        let (db, _) = database_with(&[]);
        db.increment_open_count();
        let before = db.open_count();
        let mut service = FidQueryService::with_databases(vec![Arc::clone(&db)]);
        service.close();
        assert_eq!(db.open_count(), before - 1);
    }

    struct RecordingListener {
        close_count: Arc<AtomicUsize>,
    }

    impl FidQueryCloseListener for RecordingListener {
        fn fid_query_closed(&mut self, _service: &FidQueryService) {
            self.close_count.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn close_notifies_registered_listeners() {
        let mut service = FidQueryService::with_databases(Vec::new());
        let close_count = Arc::new(AtomicUsize::new(0));
        service.add_close_listener(Box::new(RecordingListener { close_count: close_count.clone() }));

        service.close();

        assert_eq!(close_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn removed_listener_is_not_notified_on_close() {
        let mut service = FidQueryService::with_databases(Vec::new());
        let removed_count = Arc::new(AtomicUsize::new(0));
        let kept_count = Arc::new(AtomicUsize::new(0));

        service.add_close_listener(Box::new(RecordingListener { close_count: removed_count.clone() }));
        service.add_close_listener(Box::new(RecordingListener { close_count: kept_count.clone() }));

        // Raw pointer (not a live borrow) to the first listener, so it can be handed to
        // `remove_close_listener` without holding an immutable borrow of `service` across the
        // `&mut self` call.
        let removed: *const dyn FidQueryCloseListener = &*service.listeners[0];
        // SAFETY: the pointee is still owned by `service.listeners` at this point, so it's alive.
        service.remove_close_listener(unsafe { &*removed });

        service.close();

        assert_eq!(removed_count.load(Ordering::SeqCst), 0);
        assert_eq!(kept_count.load(Ordering::SeqCst), 1);
    }
}
