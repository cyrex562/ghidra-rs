use crate::framework::db::record::DBRecord;
use crate::program::model::lang::language_id::LanguageID;
use std::fmt;

/// Column layout of the `LibrariesTable`, mirrored here since `LibraryRecord` reads its
/// fields by index (Java: `import static ghidra.feature.fid.db.LibrariesTable.*`).
const LIBRARY_FAMILY_NAME_COL: usize = 0;
const LIBRARY_VERSION_COL: usize = 1;
const LIBRARY_VARIANT_COL: usize = 2;
const GHIDRA_VERSION_COL: usize = 3;
const GHIDRA_LANGUAGE_ID_COL: usize = 4;
const GHIDRA_LANGUAGE_VERSION_COL: usize = 5;
const GHIDRA_LANGUAGE_MINOR_VERSION_COL: usize = 6;
const LIBRARY_METADATA_COL: usize = 7;

/// Represents a library record in the FID database.
#[derive(Clone)]
pub struct LibraryRecord {
    /// The record is stored, no memoization is performed.
    record: DBRecord,
}

impl LibraryRecord {
    /// Creates a new library record.
    ///
    /// `record` is the database record on which to base this library.
    pub fn new(record: DBRecord) -> Self {
        Self { record }
    }

    /// Returns the library primary key.
    pub fn get_library_id(&self) -> i64 {
        self.record.get_key().get_long_value()
    }

    /// Returns the library family name.
    pub fn get_library_family_name(&self) -> &str {
        self.record.get_string(LIBRARY_FAMILY_NAME_COL).unwrap_or("")
    }

    /// Returns the library version string.
    pub fn get_library_version(&self) -> &str {
        self.record.get_string(LIBRARY_VERSION_COL).unwrap_or("")
    }

    /// Returns the library variant string.
    pub fn get_library_variant(&self) -> &str {
        self.record.get_string(LIBRARY_VARIANT_COL).unwrap_or("")
    }

    /// Returns the Ghidra version string (used to create the library).
    pub fn get_ghidra_version(&self) -> &str {
        self.record.get_string(GHIDRA_VERSION_COL).unwrap_or("")
    }

    /// Returns the Ghidra LanguageID (used to create the library).
    pub fn get_ghidra_language_id(&self) -> LanguageID {
        LanguageID::new(self.record.get_string(GHIDRA_LANGUAGE_ID_COL).unwrap_or(""))
            .expect("stored language id is never empty")
    }

    /// Returns the Ghidra language version (used to create the library).
    pub fn get_ghidra_language_version(&self) -> i32 {
        self.record.get_int(GHIDRA_LANGUAGE_VERSION_COL).unwrap_or(0)
    }

    /// Returns the Ghidra language minor version (used to create the library).
    pub fn get_ghidra_language_minor_version(&self) -> i32 {
        self.record.get_int(GHIDRA_LANGUAGE_MINOR_VERSION_COL).unwrap_or(0)
    }

    /// Returns the compiler spec ids (used to create the library) as a string of comma separated
    /// names. `None` indicates that all compiler spec ids are allowed.
    ///
    /// The metadata column holds the compiler spec ids, then a `:`, then the source language
    /// ids; databases from before source languages were recorded have no `:`.
    pub fn get_ghidra_compiler_spec_id(&self) -> Option<&str> {
        let raw = self.record.get_string(LIBRARY_METADATA_COL)?;
        let compiler_specs = raw.split_once(':').map_or(raw, |(specs, _)| specs);
        (!compiler_specs.is_empty()).then_some(compiler_specs)
    }

    /// Returns the source language ids (used to create the library) as a string of comma
    /// separated names. `None` means that all source language ids are allowed.
    pub fn get_ghidra_source_language_id(&self) -> Option<&str> {
        let raw = self.record.get_string(LIBRARY_METADATA_COL)?;
        let (_, source_languages) = raw.split_once(':')?;
        (!source_languages.is_empty()).then_some(source_languages)
    }
}

impl fmt::Display for LibraryRecord {
    /// Overridden Display (Java: `toString`) for pretty printing the library whilst debugging.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {}",
            self.get_library_family_name(),
            self.get_library_version(),
            self.get_library_variant()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::db::field::Field;
    use crate::framework::db::schema::Schema;
    use std::sync::Arc;

    fn build_record() -> DBRecord {
        let schema = Arc::new(Schema::new(
            0,
            crate::framework::db::field::FieldType::Long,
            "Key".to_string(),
            vec![
                crate::framework::db::field::FieldType::String,
                crate::framework::db::field::FieldType::String,
                crate::framework::db::field::FieldType::String,
                crate::framework::db::field::FieldType::String,
                crate::framework::db::field::FieldType::String,
                crate::framework::db::field::FieldType::Int,
                crate::framework::db::field::FieldType::Int,
                crate::framework::db::field::FieldType::String,
            ],
            vec![
                "LibraryFamilyName".to_string(),
                "LibraryVersion".to_string(),
                "LibraryVariant".to_string(),
                "GhidraVersion".to_string(),
                "GhidraLanguageID".to_string(),
                "GhidraLanguageVersion".to_string(),
                "GhidraLanguageMinorVersion".to_string(),
                "LibraryMetadata".to_string(),
            ],
            vec![],
        ));
        let mut record = DBRecord::new(schema, Field::Long(Some(42)));
        record.set_string(LIBRARY_FAMILY_NAME_COL, Some("libc".to_string()));
        record.set_string(LIBRARY_VERSION_COL, Some("2.31".to_string()));
        record.set_string(LIBRARY_VARIANT_COL, Some("glibc".to_string()));
        record.set_string(GHIDRA_VERSION_COL, Some("11.0".to_string()));
        record.set_string(GHIDRA_LANGUAGE_ID_COL, Some("x86:LE:64:default".to_string()));
        record.set_int(GHIDRA_LANGUAGE_VERSION_COL, 2);
        record.set_int(GHIDRA_LANGUAGE_MINOR_VERSION_COL, 1);
        record.set_string(LIBRARY_METADATA_COL, Some("gcc,windows:objc,swift".to_string()));
        record
    }

    fn with_metadata(metadata: Option<&str>) -> LibraryRecord {
        let mut record = build_record();
        record.set_string(LIBRARY_METADATA_COL, metadata.map(str::to_string));
        LibraryRecord::new(record)
    }

    #[test]
    fn accessors_read_expected_columns() {
        let lib = LibraryRecord::new(build_record());
        assert_eq!(lib.get_library_id(), 42);
        assert_eq!(lib.get_library_family_name(), "libc");
        assert_eq!(lib.get_library_version(), "2.31");
        assert_eq!(lib.get_library_variant(), "glibc");
        assert_eq!(lib.get_ghidra_version(), "11.0");
        assert_eq!(lib.get_ghidra_language_id().get_id_as_string(), "x86:LE:64:default");
        assert_eq!(lib.get_ghidra_language_version(), 2);
        assert_eq!(lib.get_ghidra_language_minor_version(), 1);
        assert_eq!(lib.get_ghidra_compiler_spec_id(), Some("gcc,windows"));
        assert_eq!(lib.get_ghidra_source_language_id(), Some("objc,swift"));
    }

    #[test]
    fn metadata_without_a_separator_is_compiler_specs_only() {
        // databases from before source languages were recorded
        let lib = with_metadata(Some("windows"));
        assert_eq!(lib.get_ghidra_compiler_spec_id(), Some("windows"));
        assert_eq!(lib.get_ghidra_source_language_id(), None);
    }

    #[test]
    fn empty_lists_and_a_null_column_mean_all_allowed() {
        assert_eq!(with_metadata(Some(":")).get_ghidra_compiler_spec_id(), None);
        assert_eq!(with_metadata(Some(":")).get_ghidra_source_language_id(), None);
        assert_eq!(with_metadata(Some(":objc")).get_ghidra_compiler_spec_id(), None);
        assert_eq!(with_metadata(Some("gcc:")).get_ghidra_source_language_id(), None);
        assert_eq!(with_metadata(None).get_ghidra_compiler_spec_id(), None);
        assert_eq!(with_metadata(None).get_ghidra_source_language_id(), None);
    }

    #[test]
    fn display_matches_java_to_string() {
        let lib = LibraryRecord::new(build_record());
        assert_eq!(lib.to_string(), "libc 2.31 glibc");
    }
}
