//! Port of `ghidra.feature.fid.db.LibrariesTable`.

use std::io;
use std::sync::{Arc, RwLock};

use crate::feature::fid::db::library_record::LibraryRecord;
use crate::feature::seam_stubs::GetFidDbError;
use crate::framework::db::db_handle::DBHandle;
use crate::framework::db::field::{Field, FieldType};
use crate::framework::db::record::DBRecord;
use crate::framework::db::schema::Schema;
use crate::framework::db::table::Table;
use crate::program::model::lang::language_id::LanguageID;
use crate::util::exception::VersionException;
use crate::util::universal_id_generator;

/// The name of the libraries table in a FID database (`LibrariesTable.LIBRARIES_TABLE`).
pub const LIBRARIES_TABLE: &str = "Libraries Table";

/// The schema version of every FID table (`LibrariesTable.VERSION`).
///
/// There is no way to upgrade a FID database: changing this number means every database
/// distributed with Ghidra, and every user's, has to be recreated.
pub const VERSION: i32 = 6;

pub(crate) const LIBRARY_FAMILY_NAME_COL: usize = 0;
pub(crate) const LIBRARY_VERSION_COL: usize = 1;
pub(crate) const LIBRARY_VARIANT_COL: usize = 2;
pub(crate) const GHIDRA_VERSION_COL: usize = 3;
pub(crate) const GHIDRA_LANGUAGE_ID_COL: usize = 4;
pub(crate) const GHIDRA_LANGUAGE_VERSION_COL: usize = 5;
pub(crate) const GHIDRA_LANGUAGE_MINOR_VERSION_COL: usize = 6;
pub(crate) const LIBRARY_METADATA_COL: usize = 7;

fn schema() -> Arc<Schema> {
    Arc::new(Schema::new(
        VERSION,
        FieldType::Long,
        "Library ID".to_string(),
        vec![
            FieldType::String,
            FieldType::String,
            FieldType::String,
            FieldType::String,
            FieldType::String,
            FieldType::Int,
            FieldType::Int,
            FieldType::String,
        ],
        [
            "Library Family Name",
            "Library Version",
            "Library Variant",
            "Ghidra Version",
            "Ghidra Language ID",
            "Ghidra Language Version",
            "Ghidra Language Minor Version",
            "Library Metadata",
        ]
        .iter()
        .map(|n| n.to_string())
        .collect(),
        vec![],
    ))
}

/// The libraries table of a FID database.
///
/// Libraries are filtered primarily by language id, and optionally by compiler spec ids and by
/// source language ids. Both lists are stored in the metadata column (see
/// [`LIBRARY_METADATA_COL`]) as comma separated compiler spec ids, a `:`, then comma separated
/// source language ids. Databases from before source languages were recorded have no `:`, and
/// their column is read as compiler spec ids only. Either list may be empty, meaning that filter
/// is not applied.
///
/// Port of `ghidra.feature.fid.db.LibrariesTable`. Java's lookup of libraries by family name goes
/// through a secondary index on the family name column; a database holds a handful of libraries,
/// so this port scans them in key order, which yields the same order the index does.
pub struct LibrariesTable {
    table: Arc<RwLock<Table>>,
}

impl LibrariesTable {
    /// Attaches to the libraries table of `handle`, checking that its schema version is the one
    /// this software reads.
    ///
    /// # Errors
    /// [`GetFidDbError::Version`] if the table's schema version differs from [`VERSION`];
    /// [`GetFidDbError::Io`] if the database has no libraries table or cannot be read.
    pub fn new(handle: &DBHandle) -> Result<Self, GetFidDbError> {
        let table = handle.open_table(LIBRARIES_TABLE)?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("{LIBRARIES_TABLE} not found"))
        })?;
        let library_version = table.read().unwrap().get_schema().get_version();
        if library_version != VERSION {
            let message = format!(
                "Expected version {VERSION} for table {LIBRARIES_TABLE} but got {library_version}"
            );
            return Err(GetFidDbError::Version(VersionException::with_message_and_version(
                message,
                if library_version < VERSION {
                    VersionException::OLDER_VERSION
                } else {
                    VersionException::NEWER_VERSION
                },
                false,
            )));
        }
        Ok(Self { table })
    }

    /// Creates the libraries table in a new database.
    ///
    /// # Errors
    /// An [`io::Error`] if the table cannot be created.
    pub fn create_table(handle: &mut DBHandle) -> io::Result<()> {
        handle.create_table(LIBRARIES_TABLE.to_string(), schema()).map(|_| ())
    }

    /// Creates a new library record and returns it.
    ///
    /// `compiler_specs` is the comma separated names of the allowed compiler specs, and
    /// `source_languages` the comma separated names of the allowed source languages; either may
    /// be empty to allow all.
    ///
    /// # Errors
    /// An [`io::Error`] if the record cannot be stored.
    #[allow(clippy::too_many_arguments)]
    pub fn create_library(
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
    ) -> io::Result<DBRecord> {
        let key = universal_id_generator::next_id().value();
        let mut record = DBRecord::new(schema(), Field::Long(Some(key)));
        record.set_string(LIBRARY_FAMILY_NAME_COL, Some(library_family_name.to_string()));
        record.set_string(LIBRARY_VERSION_COL, Some(library_version.to_string()));
        record.set_string(LIBRARY_VARIANT_COL, Some(library_variant.to_string()));
        record.set_string(GHIDRA_VERSION_COL, Some(ghidra_version.to_string()));
        record.set_string(GHIDRA_LANGUAGE_ID_COL, Some(language_id.get_id_as_string().to_string()));
        record.set_int(GHIDRA_LANGUAGE_VERSION_COL, language_version);
        record.set_int(GHIDRA_LANGUAGE_MINOR_VERSION_COL, language_minor_version);
        record.set_string(LIBRARY_METADATA_COL, Some(format!("{compiler_specs}:{source_languages}")));
        self.table.write().unwrap().put_record(record.clone())?;
        Ok(record)
    }

    /// Returns all libraries in this database, in primary key order.
    ///
    /// # Errors
    /// An [`io::Error`] if the table cannot be read.
    pub fn get_libraries(&self) -> io::Result<Vec<LibraryRecord>> {
        let table = self.table.read().unwrap();
        let mut iterator = table.get_record_iterator()?;
        let mut list = Vec::new();
        while let Some(record) = iterator.next()? {
            list.push(LibraryRecord::new(record));
        }
        Ok(list)
    }

    /// Returns the libraries whose family name is `name`, restricted to those of `version` when
    /// it is given and to those of `variant` when it is given, in primary key order.
    ///
    /// # Errors
    /// An [`io::Error`] if the table cannot be read.
    pub fn get_libraries_by_name(
        &self,
        name: &str,
        version: Option<&str>,
        variant: Option<&str>,
    ) -> io::Result<Vec<LibraryRecord>> {
        let mut list = Vec::new();
        for library in self.get_libraries()? {
            if library.get_library_family_name() != name {
                continue;
            }
            if version.is_some_and(|v| library.get_library_version() != v) {
                continue;
            }
            if variant.is_some_and(|v| library.get_library_variant() != v) {
                continue;
            }
            list.push(library);
        }
        Ok(list)
    }

    /// Returns the library record with primary key `id`, or `None` if there is none.
    ///
    /// # Errors
    /// An [`io::Error`] if the table cannot be read.
    pub fn get_library_by_id(&self, id: i64) -> io::Result<Option<DBRecord>> {
        self.table.read().unwrap().get_record(&Field::Long(Some(id)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handle_with_libraries() -> (DBHandle, LibrariesTable) {
        let mut handle = DBHandle::new().unwrap();
        LibrariesTable::create_table(&mut handle).unwrap();
        let table = LibrariesTable::new(&handle).unwrap();
        (handle, table)
    }

    fn add(table: &LibrariesTable, family: &str, version: &str, variant: &str) -> i64 {
        let language = LanguageID::new("x86:LE:64:default").unwrap();
        table
            .create_library(family, version, variant, "10.3", &language, 2, 14, "windows", "")
            .unwrap()
            .get_key()
            .get_long_value()
    }

    #[test]
    fn a_new_database_has_no_libraries() {
        let (_handle, table) = handle_with_libraries();
        assert!(table.get_libraries().unwrap().is_empty());
        assert!(table.get_library_by_id(7).unwrap().is_none());
    }

    #[test]
    fn created_libraries_are_read_back_in_key_order() {
        let (_handle, table) = handle_with_libraries();
        let a = add(&table, "Visual Studio", "2019", "Release");
        let b = add(&table, "Visual Studio", "2019", "Debug");
        assert!(a < b, "ids come from the monotonic universal id generator");
        let libraries = table.get_libraries().unwrap();
        assert_eq!(libraries.len(), 2);
        assert_eq!(libraries[0].get_library_id(), a);
        assert_eq!(libraries[0].get_library_variant(), "Release");
        assert_eq!(libraries[1].get_library_id(), b);
        assert_eq!(libraries[1].get_ghidra_language_version(), 2);
        assert_eq!(libraries[1].get_ghidra_language_minor_version(), 14);
        assert_eq!(libraries[1].get_ghidra_version(), "10.3");
        assert_eq!(libraries[1].get_ghidra_language_id().get_id_as_string(), "x86:LE:64:default");
    }

    #[test]
    fn libraries_by_name_filter_on_optional_version_and_variant() {
        let (_handle, table) = handle_with_libraries();
        add(&table, "Visual Studio", "2019", "Release");
        add(&table, "Visual Studio", "2019", "Debug");
        add(&table, "Visual Studio", "2017", "Release");
        add(&table, "Other", "2019", "Release");
        assert_eq!(table.get_libraries_by_name("Visual Studio", None, None).unwrap().len(), 3);
        assert_eq!(table.get_libraries_by_name("Visual Studio", Some("2019"), None).unwrap().len(), 2);
        assert_eq!(
            table.get_libraries_by_name("Visual Studio", Some("2019"), Some("Debug")).unwrap().len(),
            1
        );
        assert_eq!(table.get_libraries_by_name("Visual Studio", None, Some("Release")).unwrap().len(), 2);
        assert!(table.get_libraries_by_name("Nothing", None, None).unwrap().is_empty());
    }

    #[test]
    fn library_by_id_returns_the_record_or_none() {
        let (_handle, table) = handle_with_libraries();
        let id = add(&table, "Visual Studio", "2019", "Release");
        let record = table.get_library_by_id(id).unwrap().expect("record");
        assert_eq!(record.get_string(LIBRARY_FAMILY_NAME_COL), Some("Visual Studio"));
        assert!(table.get_library_by_id(id + 1).unwrap().is_none());
    }

    #[test]
    fn metadata_column_holds_compiler_specs_then_source_languages() {
        let (_handle, table) = handle_with_libraries();
        let language = LanguageID::new("x86:LE:64:default").unwrap();
        let record = table
            .create_library("f", "v", "x", "10.3", &language, 1, 0, "windows,gcc", "objc")
            .unwrap();
        assert_eq!(record.get_string(LIBRARY_METADATA_COL), Some("windows,gcc:objc"));
    }

    #[test]
    fn attaching_to_a_database_without_the_table_fails_with_not_found() {
        let handle = DBHandle::new().unwrap();
        match LibrariesTable::new(&handle) {
            Err(GetFidDbError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::NotFound),
            other => panic!("expected a NotFound error, got {:?}", other.err()),
        }
    }

    #[test]
    fn attaching_to_another_schema_version_is_a_version_error() {
        let mut handle = DBHandle::new().unwrap();
        let other_version = Arc::new(Schema::new(
            VERSION + 1,
            FieldType::Long,
            "Library ID".to_string(),
            vec![],
            vec![],
            vec![],
        ));
        handle.create_table(LIBRARIES_TABLE.to_string(), other_version).unwrap();
        match LibrariesTable::new(&handle) {
            Err(GetFidDbError::Version(v)) => {
                assert_eq!(v.version_indicator(), VersionException::NEWER_VERSION);
                assert!(!v.is_upgradable());
            }
            other => panic!("expected a version error, got {:?}", other.err()),
        }
    }
}
