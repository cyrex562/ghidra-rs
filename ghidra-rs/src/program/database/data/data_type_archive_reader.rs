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

use std::collections::{HashMap, HashSet};
use std::path::Path;

use thiserror::Error;

use crate::framework::db::read_only_database::{ReadOnlyDatabase, ReadOnlyDatabaseError, Record, TableSchema};
use crate::program::model::data::function_definition_value::{
    ComponentValue, CompositeValue, FunctionDefinitionValue, NamedTypeDefinition, NamedTypeKind, ParameterValue,
    SignatureDataType, UNKNOWN_CALLING_CONVENTION,
};
use crate::program::model::data::named_type_store::NamedTypeStore;

/// `DataTypeManagerDB.DATA_TYPE_KIND_SHIFT`.
const DATA_TYPE_KIND_SHIFT: u32 = 56;
const BUILT_IN: i64 = 0;
const COMPOSITE: i64 = 1;
const ARRAY: i64 = 3;
const POINTER: i64 = 4;
const TYPEDEF: i64 = 5;
const FUNCTION_DEF: i64 = 6;
const ENUM: i64 = 8;
/// `DataTypeManagerDB.BITFIELD`: a bit-field's ID encodes its base type and has no table.
const BITFIELD: i64 = 9;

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
    components: Option<TableData>,
    enum_values: Option<TableData>,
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
            components: TableData::load(&db, "Component Data Types")?,
            enum_values: TableData::load(&db, "Enumeration Values")?,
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

    /// The ID of each typedef, composite, enum and function definition of the archive, by kind, category and name.
    fn named_type_index(&self) -> Result<HashMap<(NamedTypeKind, String, String), i64>, ArchiveError> {
        let mut index = HashMap::new();
        let mut add = |table: &Option<TableData>,
                       kind_of: &dyn Fn(&TableData, &Record) -> Result<NamedTypeKind, ArchiveError>|
         -> Result<(), ArchiveError> {
            let Some(table) = table else { return Ok(()) };
            let name_col = table.column("Name")?;
            let category_col = table.column("Category ID")?;
            for key in &table.keys {
                let record = &table.records[key];
                let kind = kind_of(table, record)?;
                let category = self.category_path(record.long(category_col))?;
                index.insert((kind, category, record.string(name_col).unwrap_or("").to_string()), *key);
            }
            Ok(())
        };
        add(&self.typedefs, &|_, _| Ok(NamedTypeKind::Typedef))?;
        add(&self.enums, &|_, _| Ok(NamedTypeKind::Enum))?;
        add(&self.function_defs, &|_, _| Ok(NamedTypeKind::FunctionDefinition))?;
        add(&self.composites, &|table, record| {
            Ok(if record.boolean(table.column("Is Union")?) { NamedTypeKind::Union } else { NamedTypeKind::Structure })
        })?;
        Ok(index)
    }

    /// The defined components of composite `parent`, by ordinal
    /// (`ComponentDBAdapter.getComponentIdsInComposite`, `CompositeDB.initialize`). A bit-field
    /// component is left out: its ID encodes a base type and bit position, which this
    /// description does not carry.
    fn components_of(&self, parent: i64, by_parent: &HashMap<i64, Vec<i64>>) -> Result<Vec<ComponentValue>, ArchiveError> {
        let Some(table) = &self.components else { return Ok(Vec::new()) };
        let (offset_col, type_col, name_col, size_col, ordinal_col) = (
            table.column("Offset")?,
            table.column("Data Type ID")?,
            table.column("Field Name")?,
            table.column("Component Size")?,
            table.column("Ordinal")?,
        );
        let mut components = Vec::new();
        for key in by_parent.get(&parent).map(Vec::as_slice).unwrap_or(&[]) {
            let record = &table.records[key];
            let type_id = record.long(type_col);
            if type_id >> DATA_TYPE_KIND_SHIFT == BITFIELD {
                continue;
            }
            let length = record.integer(size_col) as i32;
            // `encodeStructure`: a component of length 0 is not sent
            if length == 0 {
                continue;
            }
            let Some(data_type) = self.resolve(type_id, 0)? else { continue };
            components.push(ComponentValue {
                ordinal: record.integer(ordinal_col) as i32,
                offset: record.integer(offset_col) as i32,
                field_name: record.string(name_col).filter(|n| !n.is_empty()).map(str::to_string),
                data_type,
                length,
                bit_field: None,
            });
        }
        components.sort_by_key(|c| c.ordinal);
        Ok(components)
    }

    /// The body of the named type of kind `kind` the archive holds under `id`.
    fn named_type_body(
        &self,
        kind: NamedTypeKind,
        id: i64,
        components_by_parent: &HashMap<i64, Vec<i64>>,
        definition_parameters: &std::cell::OnceCell<HashMap<i64, Vec<ParameterValue>>>,
    ) -> Result<Option<NamedTypeDefinition>, ArchiveError> {
        Ok(match kind {
            NamedTypeKind::Typedef => {
                let (table, record) = Self::record(&self.typedefs, id, "typedef")?;
                let target = self.resolve(record.long(table.column("Data Type ID")?), 0)?.unwrap_or(SignatureDataType::Default);
                let length = Self::own_length(&target);
                Some(NamedTypeDefinition::Typedef { target, length })
            }
            NamedTypeKind::Structure | NamedTypeKind::Union => {
                let (table, record) = Self::record(&self.composites, id, "composite data type")?;
                let value = CompositeValue {
                    length: record.integer(table.column("Length")?) as i32,
                    // the tables before version 5 hold no alignment: the decompiler computes it from the fields
                    alignment: table.schema.column_index("Alignment").map_or(1, |col| record.integer(col).max(1)) as i32,
                    components: self.components_of(id, components_by_parent)?,
                };
                Some(if kind == NamedTypeKind::Union {
                    NamedTypeDefinition::Union(value)
                } else {
                    NamedTypeDefinition::Structure(value)
                })
            }
            NamedTypeKind::Enum => {
                let (table, record) = Self::record(&self.enums, id, "enum")?;
                let length = record.integer(table.column("Size")?) as i32;
                let mut values = Vec::new();
                if let Some(value_table) = &self.enum_values {
                    let (name_col, value_col, enum_col) =
                        (value_table.column("Name")?, value_table.column("Value")?, value_table.column("Enum ID")?);
                    for key in &value_table.keys {
                        let record = &value_table.records[key];
                        if record.long(enum_col) == id {
                            values.push((record.string(name_col).unwrap_or("").to_string(), record.long(value_col)));
                        }
                    }
                }
                values.sort();
                let signed = values.iter().any(|(_, v)| *v < 0);
                Some(NamedTypeDefinition::Enum { length, signed, values })
            }
            NamedTypeKind::FunctionDefinition => {
                if definition_parameters.get().is_none() {
                    // the parameter table is read once, by the first definition that is asked for
                    let _ = definition_parameters.set(self.definition_parameters()?);
                }
                let parameters = definition_parameters.get().expect("set above");
                Some(NamedTypeDefinition::FunctionDefinition(self.definition_at(id, parameters)?))
            }
        })
    }

    /// The length a signature type has of itself: a pointer's, an array's, and `0` for a
    /// built-in or named type, whose size is the program data organization's or its own
    /// definition's.
    fn own_length(sig: &SignatureDataType) -> i32 {
        match sig {
            SignatureDataType::Pointer { length, .. } => *length,
            SignatureDataType::Array { element, count } => Self::own_length(element) * *count,
            _ => 0,
        }
    }

    /// The named types of the archive that `definitions` mention, directly or through the
    /// bodies of other named types: what `DataTypeManager.resolve` copies into the program's
    /// manager together with a function signature. Keyed by type name; where a typedef and a
    /// structure share a name the structure is kept (the typedef then adds nothing).
    ///
    /// A function definition mentioned as a pointee (an anonymous `_func_<n>` of a function
    /// pointer parameter, say) is described by its own signature, whose types are followed too.
    ///
    /// # Errors
    /// [`ArchiveError`] if a type or one of its components cannot be read.
    pub fn named_types_of(
        &self,
        definitions: &[FunctionDefinitionValue],
    ) -> Result<NamedTypeStore, ArchiveError> {
        let index = self.named_type_index()?;
        let mut components_by_parent: HashMap<i64, Vec<i64>> = HashMap::new();
        if let Some(table) = &self.components {
            let parent_col = table.column("Parent")?;
            for key in &table.keys {
                components_by_parent.entry(table.records[key].long(parent_col)).or_default().push(*key);
            }
        }
        let definition_parameters = std::cell::OnceCell::new();
        let mut out = NamedTypeStore::new();
        let mut seen: HashSet<(NamedTypeKind, String, String)> = HashSet::new();
        let mut work: Vec<SignatureDataType> = Vec::new();
        for definition in definitions {
            work.push(definition.return_type.clone());
            work.extend(definition.parameters.iter().map(|p| p.data_type.clone()));
        }
        while let Some(sig) = work.pop() {
            match sig {
                SignatureDataType::Pointer { target: Some(target), .. } => work.push(*target),
                SignatureDataType::Array { element, .. } => work.push(*element),
                SignatureDataType::Named { kind, category, name } => {
                    let key = (kind, category, name);
                    if !seen.insert(key.clone()) {
                        continue;
                    }
                    let Some(&id) = index.get(&key) else { continue };
                    let (_, category, name) = key;
                    let Some(body) = self.named_type_body(kind, id, &components_by_parent, &definition_parameters)? else { continue };
                    match &body {
                        NamedTypeDefinition::Typedef { target, .. } => work.push(target.clone()),
                        NamedTypeDefinition::Structure(c) | NamedTypeDefinition::Union(c) => {
                            work.extend(c.components.iter().map(|c| c.data_type.clone()))
                        }
                        NamedTypeDefinition::FunctionDefinition(d) => {
                            work.push(d.return_type.clone());
                            work.extend(d.parameters.iter().map(|p| p.data_type.clone()));
                        }
                        _ => {}
                    }
                    // a structure outranks a typedef of the same name
                    let is_composite = matches!(body, NamedTypeDefinition::Structure(_) | NamedTypeDefinition::Union(_));
                    if is_composite || !out.contains(&category, &name) {
                        out.insert(&category, &name, body);
                    }
                }
                _ => {}
            }
        }
        Ok(out)
    }

    /// The parameters of the function definitions, by definition key, each in ordinal order
    /// (`FunctionDefinitionDB.getArguments`).
    fn definition_parameters(&self) -> Result<HashMap<i64, Vec<ParameterValue>>, ArchiveError> {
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
        Ok(parameters
            .into_iter()
            .map(|(key, mut params)| {
                params.sort_by_key(|(ordinal, _)| *ordinal);
                (key, params.into_iter().map(|(_, p)| p).collect())
            })
            .collect())
    }

    /// The function definition of record `key` of the definitions table, with its `parameters`.
    fn definition_at(&self, key: i64, parameters: &HashMap<i64, Vec<ParameterValue>>) -> Result<FunctionDefinitionValue, ArchiveError> {
        let (defs, record) = Self::record(&self.function_defs, key, "function definition")?;
        let flags = record.integer(defs.column("Flags")?) as i8;
        // `FunctionDefinitionDBAdapterV1` (read-only in Java, the archive is not upgraded): the
        // column holds the ordinal of the old `GenericCallingConvention`, not a name ID
        let generic_calling_conventions = defs.schema.version() < 2;
        let cc = record.integer(defs.column("Call Conv ID")?) as i8;
        Ok(FunctionDefinitionValue {
            name: record.string(defs.column("Name")?).unwrap_or("").to_string(),
            category: self.category_path(record.long(defs.column("Category ID")?))?,
            comment: record.string(defs.column("Comment")?).map(str::to_string),
            // `getReturnType`: a missing type reads as `DataType.DEFAULT`
            return_type: self.resolve(record.long(defs.column("Return Type ID")?), 0)?.unwrap_or(SignatureDataType::Default),
            parameters: parameters.get(&key).cloned().unwrap_or_default(),
            has_var_args: flags & FUNCTION_DEF_VARARG_FLAG != 0,
            has_no_return: flags & FUNCTION_DEF_NORETURN_FLAG != 0,
            calling_convention: if generic_calling_conventions {
                Self::generic_calling_convention_name(cc).to_string()
            } else {
                self.calling_convention_name(cc)
            },
        })
    }

    /// Every function definition in the archive, in data type ID order
    /// (`Category.getDataTypes` filtered by `FunctionDefinition`, over every category).
    ///
    /// # Errors
    /// [`ArchiveError`] if a definition or a type it mentions cannot be read.
    pub fn function_definitions(&self) -> Result<Vec<FunctionDefinitionValue>, ArchiveError> {
        let Some(defs) = &self.function_defs else { return Ok(Vec::new()) };
        let parameters = self.definition_parameters()?;
        defs.keys.iter().map(|key| self.definition_at(*key, &parameters)).collect()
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

    /// The named types the Windows archive's `fflush`, `EnterCriticalSection` and `GetLastError`
    /// mention: `FILE` is a typedef of a structure with fields, `LPCRITICAL_SECTION` of a pointer to
    /// one, `DWORD` of `unsigned long`.
    #[test]
    fn windows_archive_named_types_of_signatures() {
        let Some(dist) = require_ghidra_distribution("windows_archive_named_types_of_signatures") else { return };
        let path = dist.join("Ghidra/Features/Base/data/typeinfo/win32/windows_vs12_64.gdt");
        let reader = DataTypeArchiveReader::open(&path).unwrap();
        let defs: Vec<_> = reader
            .function_definitions()
            .unwrap()
            .into_iter()
            .filter(|d| ["fflush", "EnterCriticalSection", "GetLastError"].contains(&d.name.as_str()))
            .collect();
        assert!(defs.len() >= 3);
        let types = reader.named_types_of(&defs).unwrap();

        let Some(NamedTypeDefinition::Typedef { target, .. }) = types.get_by_name("FILE") else { panic!("{:?}", types.get_by_name("FILE")) };
        assert!(matches!(target, SignatureDataType::Named { kind: NamedTypeKind::Structure, name, .. } if name == "_iobuf"));
        let Some(NamedTypeDefinition::Structure(iobuf)) = types.get_by_name("_iobuf") else { panic!() };
        assert!(iobuf.length > 0 && !iobuf.components.is_empty());

        // a typedef of a pointer, possibly through another typedef (`PRTL_CRITICAL_SECTION`)
        let mut target = match types.get_by_name("LPCRITICAL_SECTION") {
            Some(NamedTypeDefinition::Typedef { target, .. }) => target.clone(),
            other => panic!("{other:?}"),
        };
        while let SignatureDataType::Named { kind: NamedTypeKind::Typedef, name, .. } = &target {
            target = match types.get_by_name(name) {
                Some(NamedTypeDefinition::Typedef { target, .. }) => target.clone(),
                other => panic!("{name}: {other:?}"),
            };
        }
        assert!(matches!(target, SignatureDataType::Pointer { target: Some(_), .. }), "{target:?}");
        let Some(NamedTypeDefinition::Structure(section)) = types.get_by_name("_RTL_CRITICAL_SECTION") else { panic!() };
        assert_eq!(section.length, 40);

        let Some(NamedTypeDefinition::Typedef { target, .. }) = types.get_by_name("DWORD") else { panic!() };
        assert!(matches!(target, SignatureDataType::BuiltIn(name) if name == "ulong"), "{target:?}");
    }

    /// A function pointer parameter points at an anonymous function definition (`_func_<n>`),
    /// which `named_types_of` describes by its own signature (the `atexit` of the Windows
    /// archive takes a `void (*)(void)`).
    #[test]
    fn windows_archive_named_types_of_a_function_pointer_parameter() {
        let Some(dist) = require_ghidra_distribution("windows_archive_named_types_of_a_function_pointer_parameter") else { return };
        let path = dist.join("Ghidra/Features/Base/data/typeinfo/win32/windows_vs12_64.gdt");
        let reader = DataTypeArchiveReader::open(&path).unwrap();
        let defs: Vec<_> = reader.function_definitions().unwrap().into_iter().filter(|d| d.name == "atexit").collect();
        assert_eq!(defs.len(), 1);
        let SignatureDataType::Pointer { target: Some(target), .. } = &defs[0].parameters[0].data_type else {
            panic!("{:?}", defs[0].parameters)
        };
        let SignatureDataType::Named { kind: NamedTypeKind::FunctionDefinition, category, name } = &**target else { panic!("{target:?}") };
        assert!(name.starts_with("_func_"), "{name}");
        let types = reader.named_types_of(&defs).unwrap();
        let Some(NamedTypeDefinition::FunctionDefinition(pointee)) = types.get(category, name) else {
            panic!("{:?}", types.get(category, name))
        };
        assert_eq!(&pointee.name, name);
        assert!(pointee.parameters.is_empty());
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
