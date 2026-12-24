//! Port of `ghidra.feature.fid.db.FidFile`.

use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};

use crate::feature::fid::db::fid_db::FidDB;
use crate::feature::fid::db::fid_filter::FidFilter;
use crate::feature::fid::db::fid_program_id::FidProgramID;
use crate::feature::seam_stubs::GetFidDbError;
use crate::util::msg::Msg;

/// The extension of the packed database files users add (`FID_PACKED_DATABASE_FILE_EXTENSION`).
pub const FID_PACKED_DATABASE_FILE_EXTENSION: &str = ".fidb";

/// The extension of the raw database files shipped with Ghidra
/// (`FID_RAW_DATABASE_FILE_EXTENSION`).
pub const FID_RAW_DATABASE_FILE_EXTENSION: &str = ".fidbf";

/// A file that holds a Function ID database. Two kinds are supported: the read-only raw buffer
/// files that ship with Ghidra, and packed database files that users add.
///
/// Port of `ghidra.feature.fid.db.FidFile`. Files are opened read-only. Java can also open a
/// user's packed file for update, keeping one shared updateable `FidDB` per file, but that needs
/// the packing and transaction machinery (`PackedDatabase`, `DBHandle.startTransaction`) that is
/// not ported here, so asking for it is an error. For the same reason Java's `closingFidDB`
/// callback, which only clears that shared handle, is absent. Java's `setActive` also tells the
/// `FidFileManager`, which saves the inactive files to the user's preferences; there are no
/// preferences here, so the flag is only held.
#[derive(Debug)]
pub struct FidFile {
    file: PathBuf,
    is_installed: bool,
    is_active: AtomicBool,
    supported_languages: Mutex<Option<FidFilter>>,
}

impl FidFile {
    pub(crate) fn new(file: PathBuf, is_installed: bool) -> Self {
        Self {
            file,
            is_installed,
            is_active: AtomicBool::new(true),
            supported_languages: Mutex::new(None),
        }
    }

    /// Checks that the database can be opened, which logs and returns false if it cannot.
    pub(crate) fn is_valid_file(self: &Arc<Self>) -> bool {
        // Validation reads only the libraries (as Java's lazily-read B-trees do), not every record.
        match FidDB::read_libraries(self) {
            Ok(libraries) => {
                let mut supported = self.supported_languages.lock().unwrap();
                if supported.is_none() {
                    *supported = Some(FidFilter::for_libraries(&libraries));
                }
                true
            }
            Err(GetFidDbError::Version(_)) => {
                // version upgrades are not supported: let the user know
                Msg::show_error(
                    "FidFile",
                    "Failed to open FidDb",
                    &format!(
                        "Failed to open incompatible FidDb (may need to regenerate with this version of Ghidra): {}",
                        self.get_path()
                    ),
                );
                false
            }
            Err(GetFidDbError::Io(e)) => {
                Msg::error_with_error("FidFile", &format!("Failed to open FidDb: {}", self.get_path()), &e);
                false
            }
        }
    }

    /// Sets whether this file is used when Function ID analysis is performed.
    pub fn set_active(&self, active: bool) {
        self.is_active.store(active, AtomicOrdering::SeqCst);
    }

    /// Opens the database of this file. The caller closes it with [`FidDB::close`].
    ///
    /// # Errors
    /// [`GetFidDbError::Version`] if the database is not of the schema version this software
    /// reads; [`GetFidDbError::Io`] if it cannot be read, or if `open_for_update` is true for a
    /// file this port cannot update (see the type documentation).
    pub fn get_fid_db(self: &Arc<Self>, open_for_update: bool) -> Result<Arc<FidDB>, GetFidDbError> {
        let fid_db = FidDB::open(self, open_for_update)?;
        let mut supported = self.supported_languages.lock().unwrap();
        if supported.is_none() {
            *supported = Some(FidFilter::for_database(&fid_db));
        }
        Ok(fid_db)
    }

    /// The path of the file.
    pub fn get_file(&self) -> &Path {
        &self.file
    }

    /// Returns true if this is a read-only raw database file shipped with Ghidra.
    pub fn is_installed(&self) -> bool {
        self.is_installed
    }

    /// Returns true if this file is included when analysis runs.
    pub fn is_active(&self) -> bool {
        self.is_active.load(AtomicOrdering::SeqCst)
    }

    /// The absolute path of the file.
    pub fn get_path(&self) -> String {
        std::path::absolute(&self.file).unwrap_or_else(|_| self.file.clone()).to_string_lossy().into_owned()
    }

    /// The name of the file, with its extension.
    pub fn get_name(&self) -> String {
        self.file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
    }

    /// The name of the file, without its extension.
    pub fn get_base_name(&self) -> String {
        self.file.file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
    }

    /// Tests whether the database of this file supports the given language, compiler spec and
    /// source languages.
    ///
    /// Each language of the database maps to the compiler specs it supports: a language that is
    /// not in the database is not supported; a language with no compiler specs listed supports
    /// all of them; otherwise the program's compiler spec must be one listed. A program id with
    /// no compiler spec applies the file even if the spec would not match, and likewise one with
    /// no source languages. If the database lists source languages, at least one of the
    /// program's must be among them.
    pub fn can_process(self: &Arc<Self>, program_id: &FidProgramID) -> bool {
        let mut supported = self.supported_languages.lock().unwrap();
        if supported.is_none() {
            // opening the database sets the filter; a file that will not open supports nothing
            drop(supported);
            let valid = self.is_valid_file();
            supported = self.supported_languages.lock().unwrap();
            if !(valid && supported.is_some()) {
                *supported = Some(FidFilter::new());
            }
        }
        supported.as_ref().expect("the filter was just set").test(program_id)
    }
}

impl PartialEq for FidFile {
    fn eq(&self, other: &Self) -> bool {
        self.file == other.file
    }
}

impl Eq for FidFile {}

impl std::hash::Hash for FidFile {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.file.hash(state);
    }
}

impl PartialOrd for FidFile {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for FidFile {
    fn cmp(&self, other: &Self) -> Ordering {
        self.file.cmp(&other.file)
    }
}

impl std::fmt::Display for FidFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.get_name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_come_from_the_path() {
        let file = FidFile::new(PathBuf::from("/x/y/vs2019_x64.fidbf"), true);
        assert_eq!(file.get_name(), "vs2019_x64.fidbf");
        assert_eq!(file.get_base_name(), "vs2019_x64");
        assert!(file.is_installed());
        assert_eq!(file.to_string(), "vs2019_x64.fidbf");
    }

    #[test]
    fn files_are_active_until_deactivated_and_ordered_by_path() {
        let a = FidFile::new(PathBuf::from("/a.fidbf"), true);
        let b = FidFile::new(PathBuf::from("/b.fidbf"), true);
        assert!(a.is_active());
        a.set_active(false);
        assert!(!a.is_active());
        assert!(a < b);
        assert_eq!(a, FidFile::new(PathBuf::from("/a.fidbf"), false));
    }

    #[test]
    fn a_missing_file_is_not_valid_and_processes_nothing() {
        let file = Arc::new(FidFile::new(PathBuf::from("/nonexistent/none.fidbf"), true));
        assert!(!file.is_valid_file());
        let id = FidProgramID::new(crate::program::model::lang::language_id::LanguageID::new("x86:LE:32:default").unwrap(), None, None);
        assert!(!file.can_process(&id));
        assert!(file.get_fid_db(false).is_err());
    }

    #[test]
    fn a_file_that_is_not_a_database_is_not_valid() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("junk.fidbf");
        std::fs::write(&path, b"this is not a buffer file").unwrap();
        let file = Arc::new(FidFile::new(path, true));
        assert!(!file.is_valid_file());
    }

    fn shipped_fid_file() -> Option<Arc<FidFile>> {
        let dist = crate::app::plugin::processors::sleigh::sleigh_language_provider::ghidra_distribution()?;
        let path = dist.join("Ghidra/Features/FunctionID/data/vs2017_x64.fidbf");
        path.is_file().then(|| Arc::new(FidFile::new(path, true)))
    }

    #[test]
    fn the_light_open_reads_the_same_libraries_and_filter_as_the_full_open() {
        let Some(file) = shipped_fid_file() else {
            eprintln!("skipped: no Ghidra distribution (set GHIDRA_RS_GHIDRA_DIST)");
            return;
        };
        let full = FidDB::open(&file, false).expect("full open");
        let light = FidDB::read_libraries(&file).expect("light open");
        let full_libraries = full.get_all_libraries();
        assert!(!light.is_empty());
        assert_eq!(light.len(), full_libraries.len());
        for (a, b) in light.iter().zip(&full_libraries) {
            assert_eq!(a.get_library_family_name(), b.get_library_family_name());
            assert_eq!(a.get_library_version(), b.get_library_version());
            assert_eq!(a.get_library_variant(), b.get_library_variant());
            assert_eq!(a.get_ghidra_language_id(), b.get_ghidra_language_id());
        }
        assert_eq!(format!("{:?}", FidFilter::for_libraries(&light)), format!("{:?}", FidFilter::for_database(&full)));
        assert!(file.is_valid_file());
        assert!(file.can_process(&FidProgramID::matching_all()));
    }

    #[test]
    fn a_query_after_the_light_validation_sees_the_same_records() {
        let Some(file) = shipped_fid_file() else {
            eprintln!("skipped: no Ghidra distribution (set GHIDRA_RS_GHIDRA_DIST)");
            return;
        };
        let before = FidDB::open(&file, false).expect("open").find_full_hash_value_at_or_after(i64::MIN);
        assert!(file.is_valid_file());
        let after = file.get_fid_db(false).expect("open").find_full_hash_value_at_or_after(i64::MIN);
        assert!(before.is_some());
        assert_eq!(before, after);
    }
}
