//! Reads the function definitions out of a data type archive (`.gdt`), as
//! `FileDataTypeManager`/`DataTypeManagerDB` hand them to `ApplyFunctionDataTypesCmd`.
//!
//! The archive is a packed `DataTypeManagerDB` database. The tables and columns read here are
//! the adapters' of `ghidra.program.database.data`: `Categories` (`CategoryDBAdapter`),
//! `Function Definitions` (`FunctionDefinitionDBAdapter`), `Function Parameters`
//! (`FunctionParameterAdapter`), `Calling Conventions` (`CallingConventionDBAdapter`) and, for
//! the types a signature mentions, `Built-in datatypes`, `Composite Data Types`, `Typedefs`,
//! `Enumeration Data Types`, `Pointers` and `Arrays`. A data type ID is `(table id << 56) | key`
//! (`DataTypeManagerDB.createKey`), with the special IDs `-1` (no type), `0` (`DataType.DEFAULT`)
//! and `-2` (`BadDataType`).
//!
//! # Rust shape
//!
//! The Java manager builds live `DataTypeDB` objects for every type; a function definition's
//! return and parameter types are all this reader needs, so each is resolved straight to a
//! [`SignatureDataType`] value (see
//! [`function_definition_value`](crate::program::model::data::function_definition_value)).
//! Nothing here writes, and the manager's upgrade paths are not run: an archive whose tables are
//! older than the adapters' current version is read through the column *names* it stores, and one
//! that lacks the table a column belongs to reports [`ArchiveError::MissingTable`].

use std::collections::HashMap;
use std::path::Path;

use thiserror::Error;

use crate::framework::db::read_only_database::{ReadOnlyDatabase, ReadOnlyDatabaseError, Record, TableSchema};
use crate::program::model::data::function_definition_value::{
    FunctionDefinitionValue, NamedTypeKind, ParameterValue, SignatureDataType, UNKNOWN_CALLING_CONVENTION,
};

/// `DataTypeManagerDB.DATA_TYPE_KIND_SHIFT`.
const DATA_TYPE_KIND_SHIFT: u32 = 56;
const BUILT_IN: i64 = 0;
const COMPOSITE: i64 = 1;
const ARRAY: i64 = 3;
const POINTER: i64 = 4;
const TYPEDEF: i64 = 5;
const FUNCTION_DEF: i64 = 6;
const ENUM: i64 = 8;

/// `DataTypeManager.NULL_DATATYPE_ID`.
const NULL_DATATYPE_ID: i64 = -1;
/// `DataTypeManager.DEFAULT_DATATYPE_ID`.
const DEFAULT_DATATYPE_ID: i64 = 0;
/// `DataTypeManager.BAD_DATATYPE_ID`.
const BAD_DATATYPE_ID: i64 = -2;

/// `CallingConventionDBAdapter.UNKNOWN_CALLING_CONVENTION_ID`.
const UNKNOWN_CALLING_CONVENTION_ID: i8 = 0;
/// `CallingConventionDBAdapter.DEFAULT_CALLING_CONVENTION_ID`.
const DEFAULT_CALLING_CONVENTION_ID: i8 = 1;

/// `FunctionDefinitionDBAdapter.FUNCTION_DEF_VARARG_FLAG`.
const FUNCTION_DEF_VARARG_FLAG: i8 = 0x1;
/// `FunctionDefinitionDBAdapter.FUNCTION_DEF_NORETURN_FLAG`.
const FUNCTION_DEF_NORETURN_FLAG: i8 = 0x2;

const MAX_TYPE_DEPTH: usize = 64;

/// Why an archive could not be read.
#[derive(Error, Debug)]
pub enum ArchiveError {
    /// The database layer could not read the file.
    #[error(transparent)]
    Database(#[from] ReadOnlyDatabaseError),
    /// A table the archive should hold is absent.
    #[error("data type archive has no `{0}` table")]
    MissingTable(&'static str),
    /// A table lacks a column the adapters read.
    #[error("table `{table}` has no `{column}` column")]
    MissingColumn {
        /// The table.
        table: &'static str,
        /// The column.
        column: &'static str,
    },
    /// A data type ID names a type the archive does not hold, or one this reader does not read.
    #[error("unreadable data type {id:#x}: {reason}")]
    DataType {
        /// The data type ID.
        id: i64,
        /// Why it could not be read.
        reason: String,
    },
}

/// The records of one table, by key, with the schema to look columns up in.
struct TableData {
    name: &'static str,
    schema: TableSchema,
    records: HashMap<i64, Record>,
    /// The keys in table order.
    keys: Vec<i64>,
}

impl TableData {
    fn load(db: &ReadOnlyDatabase, name: &'static str) -> Result<Option<Self>, ArchiveError> {
        let Some(records) = db.records(name)? else { return Ok(None) };
        let schema = db.schema(name).expect("a table with records has a schema").clone();
        let keys = records.iter().map(Record::key).collect();
        Ok(Some(TableData { name, schema, records: records.into_iter().map(|r| (r.key(), r)).collect(), keys }))
    }

    fn load_required(db: &ReadOnlyDatabase, name: &'static str) -> Result<Self, ArchiveError> {
        Self::load(db, name)?.ok_or(ArchiveError::MissingTable(name))
    }

    fn column(&self, column: &'static str) -> Result<usize, ArchiveError> {
        self.schema.column_index(column).ok_or(ArchiveError::MissingColumn { table: self.name, column })
    }
}

/// A data type archive opened for reading its function definitions.
pub struct DataTypeArchiveReader {
    categories: TableData,
    built_ins: Option<TableData>,
    composites: Option<TableData>,
    typedefs: Option<TableData>,
    enums: Option<TableData>,
    pointers: Option<TableData>,
    arrays: Option<TableData>,
    function_defs: Option<TableData>,
    parameters: Option<TableData>,
    calling_conventions: HashMap<i8, String>,
}

impl DataTypeArchiveReader {
    /// Opens the archive at `path` (a `.gdt` packed database).
    ///
    /// # Errors
    /// [`ArchiveError`] if the file is not a readable data type archive.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ArchiveError> {
        let db = ReadOnlyDatabase::open_packed(path)?;
        let calling_conventions = match TableData::load(&db, "Calling Conventions")? {
            Some(table) => {
                let name_col = table.column("Name")?;
                table
                    .records
                    .values()
                    .filter_map(|r| r.string(name_col).map(|n| (r.key() as i8, n.to_string())))
                    .collect()
            }
            None => HashMap::new(),
        };
        Ok(DataTypeArchiveReader {
            categories: TableData::load_required(&db, "Categories")?,
            built_ins: TableData::load(&db, "Built-in datatypes")?,
            composites: TableData::load(&db, "Composite Data Types")?,
            typedefs: TableData::load(&db, "Typedefs")?,
            enums: TableData::load(&db, "Enumeration Data Types")?,
            pointers: TableData::load(&db, "Pointers")?,
            arrays: TableData::load(&db, "Arrays")?,
            function_defs: TableData::load(&db, "Function Definitions")?,
            parameters: TableData::load(&db, "Function Parameters")?,
            calling_conventions,
        })
    }

    /// `FunctionDefinitionDBAdapter.getGenericCallingConventionName`: the name of the old
    /// `GenericCallingConvention` constant with ordinal `ordinal` (`unknown` for any other).
    fn generic_calling_convention_name(ordinal: i8) -> &'static str {
        match ordinal {
            1 => "__stdcall",
            2 => "__cdecl",
            3 => "__fastcall",
            4 => "__thiscall",
            5 => "__vectorcall",
            _ => UNKNOWN_CALLING_CONVENTION,
        }
    }

    /// `DataTypeManagerDB.getCallingConventionName(byte)`.
    fn calling_convention_name(&self, id: i8) -> String {
        match id {
            DEFAULT_CALLING_CONVENTION_ID => "default".to_string(),
            UNKNOWN_CALLING_CONVENTION_ID => UNKNOWN_CALLING_CONVENTION.to_string(),
            _ => self.calling_conventions.get(&id).cloned().unwrap_or_else(|| UNKNOWN_CALLING_CONVENTION.to_string()),
        }
    }

    /// `Category.getCategoryPath().getPath()` of category `id`: `/` for the root, else the names
    /// from the root joined by `/` behind a leading `/`.
    fn category_path(&self, mut id: i64) -> Result<String, ArchiveError> {
        let name_col = self.categories.column("Name")?;
        let parent_col = self.categories.column("Parent ID")?;
        let mut names = Vec::new();
        // the root category (ID 0) has no name in the path
        while id != 0 {
            let Some(record) = self.categories.records.get(&id) else {
                return Err(ArchiveError::DataType { id, reason: "category does not exist".to_string() });
            };
            names.push(record.string(name_col).unwrap_or("").to_string());
            id = record.long(parent_col);
            if names.len() > MAX_TYPE_DEPTH {
                return Err(ArchiveError::DataType { id, reason: "category tree is too deep".to_string() });
            }
        }
        names.reverse();
        Ok(format!("/{}", names.join("/")))
    }

    fn unreadable<T>(id: i64, reason: impl Into<String>) -> Result<T, ArchiveError> {
        Err(ArchiveError::DataType { id, reason: reason.into() })
    }

    fn record<'a>(table: &'a Option<TableData>, id: i64, what: &'static str) -> Result<(&'a TableData, &'a Record), ArchiveError> {
        let Some(table) = table else { return Self::unreadable(id, format!("archive has no {what} table")) };
        match table.records.get(&id) {
            Some(record) => Ok((table, record)),
            None => Self::unreadable(id, format!("no such {what}")),
        }
    }

    /// `DataTypeManagerDB.getDataType(long)` as a [`SignatureDataType`]; `None` for the ID of no
    /// type.
    fn resolve(&self, id: i64, depth: usize) -> Result<Option<SignatureDataType>, ArchiveError> {
        if depth > MAX_TYPE_DEPTH {
            return Self::unreadable(id, "data type nests too deeply");
        }
        match id {
            NULL_DATATYPE_ID => return Ok(None),
            DEFAULT_DATATYPE_ID => return Ok(Some(SignatureDataType::Default)),
            BAD_DATATYPE_ID => return Ok(Some(SignatureDataType::Bad)),
            _ => {}
        }
        let kind = id >> DATA_TYPE_KIND_SHIFT;
        let named = |table: &Option<TableData>, what: &'static str, kind: NamedTypeKind| {
            let (table, record) = Self::record(table, id, what)?;
            let name = record.string(table.column("Name")?).unwrap_or("").to_string();
            let category_col = table.column("Category ID")?;
            Ok::<_, ArchiveError>(SignatureDataType::Named { kind, category: self.category_path(record.long(category_col))?, name })
        };
        let resolved = match kind {
            BUILT_IN => {
                let (table, record) = Self::record(&self.built_ins, id, "built-in data type")?;
                SignatureDataType::BuiltIn(record.string(table.column("Name")?).unwrap_or("").to_string())
            }
            COMPOSITE => {
                let (table, record) = Self::record(&self.composites, id, "composite data type")?;
                let kind = if record.boolean(table.column("Is Union")?) { NamedTypeKind::Union } else { NamedTypeKind::Structure };
                let name = record.string(table.column("Name")?).unwrap_or("").to_string();
                let category = self.category_path(record.long(table.column("Category ID")?))?;
                SignatureDataType::Named { kind, category, name }
            }
            TYPEDEF => named(&self.typedefs, "typedef", NamedTypeKind::Typedef)?,
            ENUM => named(&self.enums, "enum", NamedTypeKind::Enum)?,
            FUNCTION_DEF => named(&self.function_defs, "function definition", NamedTypeKind::FunctionDefinition)?,
            POINTER => {
                let (table, record) = Self::record(&self.pointers, id, "pointer")?;
                let target = self.resolve(record.long(table.column("Data Type ID")?), depth + 1)?;
                SignatureDataType::Pointer {
                    target: target.map(Box::new),
                    length: record.integer(table.column("Length")?) as i32,
                }
            }
            ARRAY => {
                let (table, record) = Self::record(&self.arrays, id, "array")?;
                let Some(element) = self.resolve(record.long(table.column("Data Type ID")?), depth + 1)? else {
                    return Self::unreadable(id, "array without an element type");
                };
                SignatureDataType::Array { element: Box::new(element), count: record.integer(table.column("Dimension")?) as i32 }
            }
            other => return Self::unreadable(id, format!("data type table {other} is not read")),
        };
        Ok(Some(resolved))
    }

    /// Every function definition in the archive, in data type ID order
    /// (`Category.getDataTypes` filtered by `FunctionDefinition`, over every category).
    ///
    /// # Errors
    /// [`ArchiveError`] if a definition or a type it mentions cannot be read.
    pub fn function_definitions(&self) -> Result<Vec<FunctionDefinitionValue>, ArchiveError> {
        let Some(defs) = &self.function_defs else { return Ok(Vec::new()) };
        let name_col = defs.column("Name")?;
        let comment_col = defs.column("Comment")?;
        let category_col = defs.column("Category ID")?;
        let return_col = defs.column("Return Type ID")?;
        let flags_col = defs.column("Flags")?;
        let cc_col = defs.column("Call Conv ID")?;
        // `FunctionDefinitionDBAdapterV1` (read-only in Java, the archive is not upgraded): the
        // column holds the ordinal of the old `GenericCallingConvention`, not a name ID
        let generic_calling_conventions = defs.schema.version() < 2;

        // the parameters of each definition, by ordinal
        let mut parameters: HashMap<i64, Vec<(i32, ParameterValue)>> = HashMap::new();
        if let Some(table) = &self.parameters {
            let parent_col = table.column("Parent ID")?;
            let type_col = table.column("Data Type ID")?;
            let param_name_col = table.column("Name")?;
            let param_comment_col = table.column("Comment")?;
            let ordinal_col = table.column("Ordinal")?;
            for key in &table.keys {
                let record = &table.records[key];
                let data_type = self.resolve(record.long(type_col), 0)?.unwrap_or(SignatureDataType::Default);
                parameters.entry(record.long(parent_col)).or_default().push((
                    record.integer(ordinal_col) as i32,
                    ParameterValue {
                        name: record.string(param_name_col).unwrap_or("").to_string(),
                        data_type,
                        comment: record.string(param_comment_col).map(str::to_string),
                    },
                ));
            }
        }

        let mut definitions = Vec::with_capacity(defs.keys.len());
        for key in &defs.keys {
            let record = &defs.records[key];
            let flags = record.integer(flags_col) as i8;
            let mut params = parameters.remove(key).unwrap_or_default();
            params.sort_by_key(|(ordinal, _)| *ordinal);
            definitions.push(FunctionDefinitionValue {
                name: record.string(name_col).unwrap_or("").to_string(),
                category: self.category_path(record.long(category_col))?,
                comment: record.string(comment_col).map(str::to_string),
                // `getReturnType`: a missing type reads as `DataType.DEFAULT`
                return_type: self.resolve(record.long(return_col), 0)?.unwrap_or(SignatureDataType::Default),
                parameters: params.into_iter().map(|(_, p)| p).collect(),
                has_var_args: flags & FUNCTION_DEF_VARARG_FLAG != 0,
                has_no_return: flags & FUNCTION_DEF_NORETURN_FLAG != 0,
                calling_convention: if generic_calling_conventions {
                    Self::generic_calling_convention_name(record.integer(cc_col) as i8).to_string()
                } else {
                    self.calling_convention_name(record.integer(cc_col) as i8)
                },
            });
        }
        Ok(definitions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
    use std::path::PathBuf;

    /// A built-in archive of the distribution (`Application.findFilesByExtensionInApplication`).
    fn dist_archive(test: &str, file: &str) -> Option<PathBuf> {
        let dist = require_ghidra_distribution(test)?;
        let path = dist.join("Ghidra/Features/Base/data/typeinfo/generic").join(file);
        assert!(path.is_file(), "{} is missing from the distribution", path.display());
        Some(path)
    }

    fn find<'a>(defs: &'a [FunctionDefinitionValue], name: &str) -> Vec<&'a FunctionDefinitionValue> {
        defs.iter().filter(|d| d.name == name).collect()
    }

    /// The archive is a real packed database: it opens, and its function definitions are read with
    /// the prototypes stock Ghidra 12.2 applies to `printf`, `exit`, `abort` and `_init` (the
    /// `*.ghidra-signatures.tsv` goldens).
    #[test]
    fn generic_clib_64_function_definitions_have_the_golden_prototypes() {
        let Some(path) =
            dist_archive("generic_clib_64_function_definitions_have_the_golden_prototypes", "generic_clib_64.gdt")
        else {
            return;
        };
        let reader = DataTypeArchiveReader::open(&path).unwrap();
        let defs = reader.function_definitions().unwrap();
        assert!(defs.len() > 1000, "only {} function definitions", defs.len());

        let printf = find(&defs, "printf");
        assert!(!printf.is_empty());
        assert_eq!(printf[0].prototype_string(true), "int printf(char * __format, ...)");
        assert_eq!(printf[0].category, "/stdio.h/functions");

        // the archive's `exit` and `abort` carry no no-return flag: stock Ghidra's `noreturn` on
        // them comes from its known-no-return function names, not from the definition
        let exit = find(&defs, "exit");
        assert_eq!(exit[0].prototype_string(true), "void exit(int __status)");

        let abort = find(&defs, "abort");
        assert_eq!(abort[0].prototype_string(true), "void abort(void)");

        // `_init` takes the definition of `init` (a symbol also matches the definition named without its
        // leading underscore); the archive's own calling convention for it is unknown
        let init = find(&defs, "init");
        assert_eq!(init[0].prototype_string(true), "int init(EVP_PKEY_CTX * ctx)");
        assert_eq!(init[0].category, "/evp.h/functions");

        // an archive does not define each name once: an `_init` is not among them
        assert!(find(&defs, "_init").is_empty());
    }

    /// The Windows archives record calling conventions by the old `GenericCallingConvention`
    /// ordinal (`FunctionDefinitionDBAdapterV1`), which read as their names.
    #[test]
    fn windows_archive_calling_conventions_read_by_name() {
        let Some(dist) = require_ghidra_distribution("windows_archive_calling_conventions_read_by_name") else { return };
        let path = dist.join("Ghidra/Features/Base/data/typeinfo/win32/windows_vs12_32.gdt");
        let defs = DataTypeArchiveReader::open(&path).unwrap().function_definitions().unwrap();
        let wcsupr = find(&defs, "_wcsupr");
        assert_eq!(wcsupr[0].prototype_string(true), "wchar_t * __cdecl _wcsupr(wchar_t * _String)");
        assert!(defs.iter().any(|d| d.calling_convention == "__stdcall"));
    }

    /// Every archive of the distribution opens and yields its function definitions.
    #[test]
    fn every_distribution_archive_reads() {
        let Some(dist) = require_ghidra_distribution("every_distribution_archive_reads") else { return };
        let archives = crate::app::plugin::core::datamgr::util::data_type_archive_utility::ghidra_archives(&dist);
        assert!(archives.len() >= 5, "{archives:?}");
        for (name, path) in archives {
            let reader = DataTypeArchiveReader::open(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
            reader.function_definitions().unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }

    /// The 32-bit archive reads the same way (it is what non-64-bit programs are given).
    #[test]
    fn generic_clib_function_definitions_read() {
        let Some(path) = dist_archive("generic_clib_function_definitions_read", "generic_clib.gdt") else { return };
        let defs = DataTypeArchiveReader::open(&path).unwrap().function_definitions().unwrap();
        let printf = find(&defs, "printf");
        assert_eq!(printf[0].prototype_string(true), "int printf(char * __format, ...)");
    }
}
