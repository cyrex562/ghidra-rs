//! Port of `ghidra.feature.fid.db.FidFileManager`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use crate::feature::fid::db::fid_file::{FidFile, FID_RAW_DATABASE_FILE_EXTENSION};
use crate::feature::fid::db::fid_program_id::FidProgramID;
use crate::feature::fid::db::fid_query_service::FidQueryService;
use crate::feature::seam_stubs::GetFidDbError;

/// Manages the set of [`FidFile`]s of the application: the databases delivered with Ghidra and
/// those users add. All users of FID databases get them through this, which is what guarantees
/// one open database per file.
///
/// Port of `ghidra.feature.fid.db.FidFileManager`. [`FidFileManager::get_instance`] is Java's
/// singleton, which finds the delivered files in the Ghidra distribution
/// ([`ghidra_distribution`](crate::app::plugin::processors::sleigh::sleigh_language_provider::ghidra_distribution)):
/// every `.fidbf` file in a module's `data` directory. Java also
///
/// * remembers the user-added files and the inactive files in the user's preferences, restoring
///   them when it loads;
/// * notifies change listeners when the set of files changes;
/// * creates new databases (`createNewFidDatabase`), which needs `PackedDBHandle`'s save.
///
/// None of these exist here: user-added files and the active flag last as long as the manager,
/// and there are no listeners.
pub struct FidFileManager {
    /// The Ghidra installation the delivered files are found in; `None` finds none.
    distribution: Option<PathBuf>,
    /// The files, `None` until loaded.
    fid_files: Mutex<Option<Vec<Arc<FidFile>>>>,
}

impl FidFileManager {
    /// The manager of the application (Java's `getInstance()`): the delivered files are those of
    /// the Ghidra distribution in use.
    pub fn get_instance() -> Arc<FidFileManager> {
        static INSTANCE: OnceLock<Arc<FidFileManager>> = OnceLock::new();
        Arc::clone(INSTANCE.get_or_init(|| {
            Arc::new(Self::for_distribution(
                crate::app::plugin::processors::sleigh::sleigh_language_provider::ghidra_distribution(),
            ))
        }))
    }

    /// A manager whose delivered files are the `.fidbf` files of the modules of the Ghidra
    /// installation at `distribution`, none if that is `None`.
    pub fn for_distribution(distribution: Option<PathBuf>) -> Self {
        Self { distribution, fid_files: Mutex::new(None) }
    }

    /// Every file under `dir` with the extension `extension`, in path order.
    fn find_files(dir: &Path, extension: &str, found: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                Self::find_files(&path, extension, found);
            } else if path.file_name().is_some_and(|n| n.to_string_lossy().ends_with(extension)) {
                found.push(path);
            }
        }
    }

    /// The delivered database files: the `.fidbf` files in the `data` directory of any module
    /// (`Application.findFilesByExtensionInApplication`). A module is a directory two levels
    /// below the installation's `Ghidra` directory, such as `Ghidra/Features/FunctionID`.
    fn find_delivered_fid_files(&self) -> Vec<PathBuf> {
        let mut found = Vec::new();
        let Some(distribution) = &self.distribution else { return found };
        let Ok(categories) = std::fs::read_dir(distribution.join("Ghidra")) else { return found };
        for category in categories.flatten() {
            let Ok(modules) = std::fs::read_dir(category.path()) else { continue };
            for module in modules.flatten() {
                Self::find_files(&module.path().join("data"), FID_RAW_DATABASE_FILE_EXTENSION, &mut found);
            }
        }
        found.sort();
        found
    }

    /// Runs `f` on the files, loading them first if that has not been done.
    fn with_files<R>(&self, f: impl FnOnce(&mut Vec<Arc<FidFile>>) -> R) -> R {
        let mut guard = self.fid_files.lock().unwrap();
        let files = guard.get_or_insert_with(|| {
            self.find_delivered_fid_files()
                .into_iter()
                .map(|path| Arc::new(FidFile::new(path, true)))
                .filter(FidFile::is_valid_file)
                .collect()
        });
        f(files)
    }

    /// Adds a user's packed database file. Returns the file, which is the existing one if the
    /// file was added before, or `None` if it is not a valid FID database.
    pub fn add_user_fid_file(&self, file: &Path) -> Option<Arc<FidFile>> {
        self.with_files(|files| {
            if let Some(existing) = files.iter().find(|f| f.get_file() == file) {
                return Some(Arc::clone(existing));
            }
            let fid_file = Arc::new(FidFile::new(file.to_path_buf(), false));
            if fid_file.is_valid_file() {
                files.push(Arc::clone(&fid_file));
                return Some(fid_file);
            }
            None
        })
    }

    /// All the files known to the application, in path order.
    pub fn get_fid_files(&self) -> Vec<Arc<FidFile>> {
        self.with_files(|files| {
            let mut sorted = files.clone();
            sorted.sort();
            sorted
        })
    }

    /// Loads the files, if that has not been done.
    pub fn load(&self) {
        self.with_files(|_| ());
    }

    /// True if the files have been loaded and there are some.
    pub fn has_fid_files(&self) -> bool {
        self.fid_files.lock().unwrap().as_ref().is_some_and(|files| !files.is_empty())
    }

    /// True if the files have been loaded and some of them were added by the user.
    pub fn has_user_fid_files(&self) -> bool {
        self.fid_files.lock().unwrap().as_ref().is_some_and(|files| files.iter().any(|f| !f.is_installed()))
    }

    /// True if the files have been loaded.
    pub fn has_loaded_fid_files(&self) -> bool {
        self.fid_files.lock().unwrap().is_some()
    }

    /// The files added by the user (packed databases), in path order.
    pub fn get_user_added_files(&self) -> Vec<Arc<FidFile>> {
        let mut user_files: Vec<Arc<FidFile>> =
            self.with_files(|files| files.iter().filter(|f| !f.is_installed()).cloned().collect());
        user_files.sort();
        user_files
    }

    /// Opens all the databases that can process the program described by `program_id` and
    /// returns a [`FidQueryService`] for querying them together. A program id that has no
    /// compiler spec does not filter the databases by compiler spec.
    ///
    /// # Errors
    /// [`GetFidDbError::Version`] if a database is not of the schema version this software
    /// reads; [`GetFidDbError::Io`] for other errors reading them.
    pub fn open_fid_query_service(
        &self,
        program_id: &FidProgramID,
        open_for_update: bool,
    ) -> Result<FidQueryService, GetFidDbError> {
        let files = self.with_files(|files| files.clone());
        FidQueryService::new(&files, program_id, open_for_update)
    }

    /// Removes `fid_file` from the application. The file itself is not deleted.
    pub fn remove_user_file(&self, fid_file: &Arc<FidFile>) {
        self.with_files(|files| files.retain(|f| f != fid_file));
    }

    /// True if any active file can process the program described by `program_id`.
    pub fn can_query(&self, program_id: &FidProgramID) -> bool {
        self.with_files(|files| files.clone()).iter().any(|f| f.is_active() && f.can_process(program_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::processors::sleigh::sleigh_language_provider::ghidra_distribution;

    #[test]
    fn a_manager_without_a_distribution_knows_no_files() {
        let manager = FidFileManager::for_distribution(None);
        assert!(!manager.has_loaded_fid_files());
        assert!(manager.get_fid_files().is_empty());
        assert!(manager.has_loaded_fid_files());
        assert!(!manager.has_fid_files());
        assert!(!manager.can_query(&FidProgramID::matching_all()));
    }

    #[test]
    fn invalid_databases_in_a_module_data_directory_are_left_out() {
        let dist = tempfile::tempdir().unwrap();
        let data = dist.path().join("Ghidra").join("Features").join("FunctionID").join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("bad.fidbf"), b"junk").unwrap();
        std::fs::write(data.join("note.txt"), b"not a database").unwrap();
        let manager = FidFileManager::for_distribution(Some(dist.path().to_path_buf()));
        assert!(manager.get_fid_files().is_empty());
    }

    #[test]
    fn user_files_that_are_not_databases_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mine.fidb");
        std::fs::write(&path, b"junk").unwrap();
        let manager = FidFileManager::for_distribution(None);
        assert!(manager.add_user_fid_file(&path).is_none());
        assert!(manager.get_user_added_files().is_empty());
        assert!(!manager.has_user_fid_files());
    }

    #[test]
    fn the_shipped_databases_are_found_valid_and_sorted() {
        let Some(dist) = ghidra_distribution() else {
            eprintln!("skipped: no Ghidra distribution (set GHIDRA_RS_GHIDRA_DIST)");
            return;
        };
        let manager = FidFileManager::for_distribution(Some(dist));
        let files = manager.get_fid_files();
        assert!(!files.is_empty());
        assert!(files.iter().all(|f| f.is_installed() && f.is_active()));
        let names: Vec<String> = files.iter().map(|f| f.get_path()).collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
        assert!(manager.has_fid_files() && !manager.has_user_fid_files());
        // removing a file takes it out of the manager only
        manager.remove_user_file(&files[0]);
        assert_eq!(manager.get_fid_files().len(), files.len() - 1);
        assert!(files[0].get_file().exists());
    }
}
