//! A read-only view of a database stored in a buffer file image, read in Java's on-disk format.
//!
//! # Why this exists
//!
//! The crate's [`DBHandle`](crate::framework::db::DBHandle)/[`BufferMgr`](crate::framework::db::BufferMgr)
//! stack is an in-memory working model: a `Table` keeps its records in memory and never writes the
//! B-tree node pages Java's `db` package does, and `BufferMgr` has no buffer *file* behind it. A
//! database that Ghidra wrote (a data type archive `.gdt`, a program `.gzf`) therefore cannot be
//! opened through it. This module reads the real format, from the Java sources it mirrors:
//!
//! * `db.buffers.LocalBufferFile`: the file is a sequence of `blockSize`-byte blocks; block 0 is
//!   the header (magic, file id, version, block size, free index, user parameters) and block
//!   `n + 1` holds buffer `n`, behind a five byte prefix (flags, buffer id).
//! * `db.DBParms`: buffer 0, laid out as a single-buffer chained buffer, holds the integer
//!   parameters, the first being the root buffer of the master table.
//! * `db.MasterTable` / `db.TableRecord`: the master table is a long-keyed table whose records
//!   name every other table, its schema and its root buffer.
//! * `db.Schema` and `db.Field`: the encoded field types and the packed field names.
//! * `db.NodeMgr`, `db.LongKeyInteriorNode`, `db.VarRecNode`, `db.FixedRecNode` (and their
//!   `FixedKey*` counterparts): the B-tree pages of a table, and `db.ChainedBuffer` for records
//!   stored indirectly.
//!
//! # Scope
//!
//! Tables keyed by a long (`LongKey*` nodes) or by a byte, short or int (`FixedKey*` nodes, which
//! lay a page out as the long-keyed ones do with a key of the field's length), with the
//! primitive, string and binary field types: every table of a data type archive. A table keyed
//! by a string or binary key, a sparse-column schema, or an obfuscated chained buffer is
//! reported as [`ReadOnlyDatabaseError::Unsupported`]. Secondary index tables (keyed by an
//! `IndexField`) are not listed: a scan of the indexed table does not need them. Nothing here
//! writes.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use thiserror::Error;

use crate::framework::store::local::item_deserializer::ItemDeserializer;

/// `LocalBufferFile.MAGIC_NUMBER`.
const MAGIC_NUMBER: u64 = 0x2f30_312c_3429_2c2a;
/// `LocalBufferFile.HEADER_FORMAT_VERSION`.
const HEADER_FORMAT_VERSION: i32 = 1;
/// `LocalBufferFile.BUFFER_PREFIX_SIZE`: flags byte and buffer id.
const BUFFER_PREFIX_SIZE: usize = 5;
/// `LocalBufferFile.EMPTY_BUFFER`.
const EMPTY_BUFFER: u8 = 0x01;

const LONGKEY_INTERIOR_NODE: u8 = 0;
const LONGKEY_VAR_REC_NODE: u8 = 1;
const LONGKEY_FIXED_REC_NODE: u8 = 2;
const FIXEDKEY_INTERIOR_NODE: u8 = 5;
const FIXEDKEY_VAR_REC_NODE: u8 = 6;
const FIXEDKEY_FIXED_REC_NODE: u8 = 7;
const CHAINED_BUFFER_INDEX_NODE: u8 = 8;
const CHAINED_BUFFER_DATA_NODE: u8 = 9;

/// `LongKeyNode.LONGKEY_NODE_HEADER_SIZE` and `FixedKeyNode.FIXEDKEY_NODE_HEADER_SIZE`: node type
/// and key count.
const NODE_HEADER_SIZE: usize = 5;
/// `LongKeyRecordNode.RECORD_LEAF_HEADER_SIZE` and `FixedKeyRecordNode.RECORD_LEAF_HEADER_SIZE`:
/// the header plus previous and next leaf ids.
const RECORD_LEAF_HEADER_SIZE: usize = NODE_HEADER_SIZE + 8;

/// `Schema.FIELD_EXTENSION_INDICATOR`.
const FIELD_EXTENSION_INDICATOR: i8 = -1;

/// Why a database could not be read.
#[derive(Error, Debug)]
pub enum ReadOnlyDatabaseError {
    /// The file could not be read.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// The bytes are not a well-formed database (Java's "Unrecognized file format",
    /// "Corrupt file" and the assertion failures of the node classes).
    #[error("corrupt database: {0}")]
    Corrupt(String),
    /// The database uses a feature this reader does not read (see the module docs).
    #[error("unsupported database feature: {0}")]
    Unsupported(String),
}

fn corrupt<T>(message: impl Into<String>) -> Result<T, ReadOnlyDatabaseError> {
    Err(ReadOnlyDatabaseError::Corrupt(message.into()))
}

/// The type of a record column (`db.Field` subclasses).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnType {
    /// `ByteField`.
    Byte,
    /// `ShortField`.
    Short,
    /// `IntField`.
    Int,
    /// `LongField`.
    Long,
    /// `StringField`: UTF-8, nullable.
    String,
    /// `BinaryField`: nullable.
    Binary,
    /// `BooleanField`.
    Boolean,
    /// `FixedField10`.
    Fixed10,
}

impl ColumnType {
    /// `Field.getField(byte)` for the plain (non-index) field types.
    fn from_encoded(encoded: u8) -> Result<Self, ReadOnlyDatabaseError> {
        if encoded & 0xF0 != 0 {
            return Err(ReadOnlyDatabaseError::Unsupported(format!("index field type 0x{encoded:02x}")));
        }
        match encoded & 0x0F {
            0 => Ok(ColumnType::Byte),
            1 => Ok(ColumnType::Short),
            2 => Ok(ColumnType::Int),
            3 => Ok(ColumnType::Long),
            4 => Ok(ColumnType::String),
            5 => Ok(ColumnType::Binary),
            6 => Ok(ColumnType::Boolean),
            7 => Ok(ColumnType::Fixed10),
            other => Err(ReadOnlyDatabaseError::Unsupported(format!("DB field type 0x{other:x}"))),
        }
    }

    /// The crate's table model's type for this column type.
    pub fn field_type(self) -> crate::framework::db::field::FieldType {
        use crate::framework::db::field::FieldType;
        match self {
            ColumnType::Byte => FieldType::Byte,
            ColumnType::Short => FieldType::Short,
            ColumnType::Int => FieldType::Int,
            ColumnType::Long => FieldType::Long,
            ColumnType::String => FieldType::String,
            ColumnType::Binary => FieldType::Binary,
            ColumnType::Boolean => FieldType::Boolean,
            ColumnType::Fixed10 => FieldType::Fixed(10),
        }
    }

    /// `Field.length()` of a fixed-length field; `None` for the variable-length ones.
    fn fixed_length(self) -> Option<usize> {
        match self {
            ColumnType::Byte | ColumnType::Boolean => Some(1),
            ColumnType::Short => Some(2),
            ColumnType::Int => Some(4),
            ColumnType::Long => Some(8),
            ColumnType::Fixed10 => Some(10),
            ColumnType::String | ColumnType::Binary => None,
        }
    }
}

/// One column value of a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// A `ByteField`.
    Byte(i8),
    /// A `ShortField`.
    Short(i16),
    /// An `IntField`.
    Int(i32),
    /// A `LongField`.
    Long(i64),
    /// A `BooleanField`.
    Boolean(bool),
    /// A `StringField`; `None` is the null string.
    String(Option<String>),
    /// A `BinaryField`; `None` is the null value.
    Binary(Option<Vec<u8>>),
    /// A `FixedField10`.
    Fixed10([u8; 10]),
}

impl Value {
    /// The equivalent [`Field`](crate::framework::db::field::Field) of the crate's table model.
    pub fn to_field(&self) -> crate::framework::db::field::Field {
        use crate::framework::db::field::Field;
        match self {
            Value::Byte(v) => Field::Byte(Some(*v)),
            Value::Short(v) => Field::Short(Some(*v)),
            Value::Int(v) => Field::Int(Some(*v)),
            Value::Long(v) => Field::Long(Some(*v)),
            Value::Boolean(v) => Field::Boolean(Some(*v)),
            Value::String(v) => Field::String(v.clone()),
            Value::Binary(v) => Field::Binary(v.clone()),
            Value::Fixed10(v) => Field::Fixed(Some(v.to_vec())),
        }
    }
}

/// A table's schema (`db.Schema`): its version, its key type and its named, typed columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableSchema {
    version: i32,
    key_type: ColumnType,
    key_name: String,
    column_names: Vec<String>,
    column_types: Vec<ColumnType>,
}

impl TableSchema {
    /// `Schema.getVersion`.
    pub fn version(&self) -> i32 {
        self.version
    }

    /// `Schema.getKeyName`.
    pub fn key_name(&self) -> &str {
        &self.key_name
    }

    /// The type of the table's key (`Schema.getKeyFieldType`): byte, short, int or long.
    pub fn key_type(&self) -> ColumnType {
        self.key_type
    }

    /// `Schema.getFields`: the column types in schema order.
    pub fn column_types(&self) -> &[ColumnType] {
        &self.column_types
    }

    /// The equivalent [`Schema`](crate::framework::db::schema::Schema) of the crate's table model.
    pub fn to_schema(&self) -> crate::framework::db::schema::Schema {
        crate::framework::db::schema::Schema::new(
            self.version,
            self.key_type.field_type(),
            self.key_name.clone(),
            self.column_types.iter().map(|t| t.field_type()).collect(),
            self.column_names.clone(),
            Vec::new(),
        )
    }

    /// `Schema.getFieldNames`.
    pub fn column_names(&self) -> &[String] {
        &self.column_names
    }

    /// The index of the column named `name`.
    pub fn column_index(&self, name: &str) -> Option<usize> {
        self.column_names.iter().position(|n| n == name)
    }

    /// The length in bytes of a key (`Field.length()` of the key field).
    fn key_length(&self) -> usize {
        self.key_type.fixed_length().expect("integer key types have a fixed length")
    }

    /// Whether the table's pages are `LongKey*` nodes (`Schema.useLongKeyNodes`) rather than
    /// `FixedKey*` ones.
    fn uses_long_key_nodes(&self) -> bool {
        self.key_type == ColumnType::Long
    }

    /// A key read from `key_length` bytes at `offset`, sign-extended.
    fn read_key(&self, data: &[u8], offset: usize) -> Result<i64, ReadOnlyDatabaseError> {
        let Some(bytes) = data.get(offset..offset + self.key_length()) else {
            return corrupt("read past the end of a buffer");
        };
        Ok(match self.key_type {
            ColumnType::Byte => i64::from(bytes[0] as i8),
            ColumnType::Short => i64::from(i16::from_be_bytes(bytes.try_into().expect("2 bytes"))),
            ColumnType::Int => i64::from(i32::from_be_bytes(bytes.try_into().expect("4 bytes"))),
            _ => i64::from_be_bytes(bytes.try_into().expect("8 bytes")),
        })
    }

    /// `Schema.getFixedLength` for a schema of fixed-length columns only.
    fn fixed_record_length(&self) -> Option<usize> {
        self.column_types.iter().try_fold(0usize, |sum, t| t.fixed_length().map(|l| sum + l))
    }

    /// `Schema(int, byte, byte[], String)`: the schema a `TableRecord` stores.
    fn decode(
        version: i32,
        encoded_key_type: i8,
        encoded_field_types: &[u8],
        packed_names: &str,
    ) -> Result<Self, ReadOnlyDatabaseError> {
        let key_type = match ColumnType::from_encoded(encoded_key_type as u8)? {
            key_type @ (ColumnType::Byte | ColumnType::Short | ColumnType::Int | ColumnType::Long) => key_type,
            _ => {
                return Err(ReadOnlyDatabaseError::Unsupported(format!(
                    "table key field type 0x{:02x} (only integer keys are read)",
                    encoded_key_type as u8
                )))
            }
        };
        let mut column_types = Vec::new();
        for &b in encoded_field_types {
            if b as i8 == FIELD_EXTENSION_INDICATOR {
                return Err(ReadOnlyDatabaseError::Unsupported("sparse record columns".to_string()));
            }
            column_types.push(ColumnType::from_encoded(b)?);
        }
        // `Schema.parseNames`: `;`-separated, the first name is the key's
        let mut names = packed_names.split(';').filter(|n| !n.is_empty()).map(str::to_string);
        let key_name = names.next().unwrap_or_default();
        let column_names: Vec<String> = names.collect();
        if column_names.len() != column_types.len() {
            return corrupt("field names and column types differ in length");
        }
        Ok(TableSchema { version, key_type, key_name, column_names, column_types })
    }
}

/// A record: its key and its column values in schema order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    key: i64,
    values: Vec<Value>,
}

impl Record {
    /// `DBRecord.getKey`.
    pub fn key(&self) -> i64 {
        self.key
    }

    /// The column values in schema order.
    pub fn values(&self) -> &[Value] {
        &self.values
    }

    /// The equivalent [`DBRecord`](crate::framework::db::record::DBRecord) of the crate's table
    /// model, under `schema` (which must be [`TableSchema::to_schema`] of this record's table).
    pub fn to_db_record(
        &self,
        schema: &std::sync::Arc<crate::framework::db::schema::Schema>,
    ) -> crate::framework::db::record::DBRecord {
        use crate::framework::db::field::{Field, FieldType};
        let key = match schema.get_key_type() {
            FieldType::Byte => Field::Byte(Some(self.key as i8)),
            FieldType::Short => Field::Short(Some(self.key as i16)),
            FieldType::Int => Field::Int(Some(self.key as i32)),
            _ => Field::Long(Some(self.key)),
        };
        let mut record =
            crate::framework::db::record::DBRecord::new(std::sync::Arc::clone(schema), key);
        for (index, value) in self.values.iter().enumerate() {
            record.set_field(index, value.to_field());
        }
        record
    }

    /// The value in column `index`.
    pub fn value(&self, index: usize) -> &Value {
        &self.values[index]
    }

    /// `DBRecord.getLongValue`.
    pub fn long(&self, index: usize) -> i64 {
        match self.values[index] {
            Value::Long(v) => v,
            _ => panic!("column {index} is not a long"),
        }
    }

    /// An integer column of any width (byte, short, int or long), widened to `i64`.
    pub fn integer(&self, index: usize) -> i64 {
        match self.values[index] {
            Value::Byte(v) => i64::from(v),
            Value::Short(v) => i64::from(v),
            Value::Int(v) => i64::from(v),
            Value::Long(v) => v,
            _ => panic!("column {index} is not an integer"),
        }
    }

    /// `DBRecord.getIntValue`.
    pub fn int(&self, index: usize) -> i32 {
        match self.values[index] {
            Value::Int(v) => v,
            _ => panic!("column {index} is not an int"),
        }
    }

    /// `DBRecord.getByteValue`.
    pub fn byte(&self, index: usize) -> i8 {
        match self.values[index] {
            Value::Byte(v) => v,
            _ => panic!("column {index} is not a byte"),
        }
    }

    /// `DBRecord.getShortValue`.
    pub fn short(&self, index: usize) -> i16 {
        match self.values[index] {
            Value::Short(v) => v,
            _ => panic!("column {index} is not a short"),
        }
    }

    /// `DBRecord.getBooleanValue`.
    pub fn boolean(&self, index: usize) -> bool {
        match self.values[index] {
            Value::Boolean(v) => v,
            _ => panic!("column {index} is not a boolean"),
        }
    }

    /// `DBRecord.getString`: `None` for the null string.
    pub fn string(&self, index: usize) -> Option<&str> {
        match &self.values[index] {
            Value::String(v) => v.as_deref(),
            _ => panic!("column {index} is not a string"),
        }
    }

    /// `DBRecord.getBinaryData`: `None` for the null value.
    pub fn binary(&self, index: usize) -> Option<&[u8]> {
        match &self.values[index] {
            Value::Binary(v) => v.as_deref(),
            _ => panic!("column {index} is not binary"),
        }
    }
}

/// What the master table records about a table (`db.TableRecord`).
#[derive(Debug, Clone)]
struct TableInfo {
    schema: TableSchema,
    root_buffer_id: i32,
    record_count: i32,
}

/// A read-only database. See the module docs.
pub struct ReadOnlyDatabase {
    bytes: Vec<u8>,
    block_size: usize,
    buffer_count: usize,
    tables: BTreeMap<String, TableInfo>,
    /// Tables whose schema this reader does not read, with why.
    unsupported_tables: BTreeMap<String, String>,
}

/// A big-endian cursor over a record's bytes (`db.Buffer` reads at increasing offsets).
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ReadOnlyDatabaseError> {
        let end = self.pos.checked_add(n).filter(|end| *end <= self.data.len());
        let Some(end) = end else { return corrupt("record runs past the end of its buffer") };
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn i32(&mut self) -> Result<i32, ReadOnlyDatabaseError> {
        Ok(i32::from_be_bytes(self.take(4)?.try_into().expect("4 bytes")))
    }

    fn value(&mut self, column: ColumnType) -> Result<Value, ReadOnlyDatabaseError> {
        Ok(match column {
            ColumnType::Byte => Value::Byte(self.take(1)?[0] as i8),
            ColumnType::Boolean => Value::Boolean(self.take(1)?[0] != 0),
            ColumnType::Short => Value::Short(i16::from_be_bytes(self.take(2)?.try_into().expect("2 bytes"))),
            ColumnType::Int => Value::Int(self.i32()?),
            ColumnType::Long => Value::Long(i64::from_be_bytes(self.take(8)?.try_into().expect("8 bytes"))),
            ColumnType::Fixed10 => Value::Fixed10(self.take(10)?.try_into().expect("10 bytes")),
            ColumnType::String => {
                let len = self.i32()?;
                if len < 0 {
                    Value::String(None)
                } else {
                    let bytes = self.take(len as usize)?;
                    Value::String(Some(
                        String::from_utf8(bytes.to_vec()).or_else(|_| corrupt("string field is not UTF-8"))?,
                    ))
                }
            }
            ColumnType::Binary => {
                let len = self.i32()?;
                if len < 0 {
                    Value::Binary(None)
                } else {
                    Value::Binary(Some(self.take(len as usize)?.to_vec()))
                }
            }
        })
    }
}

fn be_i32(data: &[u8], offset: usize) -> Result<i32, ReadOnlyDatabaseError> {
    match data.get(offset..offset + 4) {
        Some(b) => Ok(i32::from_be_bytes(b.try_into().expect("4 bytes"))),
        None => corrupt("read past the end of a buffer"),
    }
}

fn be_i64(data: &[u8], offset: usize) -> Result<i64, ReadOnlyDatabaseError> {
    match data.get(offset..offset + 8) {
        Some(b) => Ok(i64::from_be_bytes(b.try_into().expect("8 bytes"))),
        None => corrupt("read past the end of a buffer"),
    }
}

impl ReadOnlyDatabase {
    /// Opens the database held in a packed file (`PackedDatabase`'s file: `ItemSerializer`'s
    /// header followed by the zipped buffer file), as `PackedDatabase.unpackDatabase` would
    /// unpack it before `LocalBufferFile` opens the result.
    ///
    /// # Errors
    /// [`ReadOnlyDatabaseError`] if the file cannot be read, is not a packed file, or holds a
    /// database this reader does not read.
    pub fn open_packed(path: impl AsRef<Path>) -> Result<Self, ReadOnlyDatabaseError> {
        let mut deserializer = ItemDeserializer::new(path)?;
        let mut bytes = Vec::new();
        deserializer.save_item(&mut bytes, None)?;
        Self::from_buffer_file_bytes(bytes)
    }

    /// Opens the database held in a raw buffer file (`LocalBufferFile`, what `new DBHandle(File)`
    /// opens), such as the `.fidbf` files shipped with Ghidra.
    ///
    /// # Errors
    /// [`ReadOnlyDatabaseError`] if the file cannot be read or holds a database this reader does
    /// not read.
    pub fn open_buffer_file(path: impl AsRef<Path>) -> Result<Self, ReadOnlyDatabaseError> {
        Self::from_buffer_file_bytes(std::fs::read(path)?)
    }

    /// Opens a database from the bytes of its buffer file (`LocalBufferFile`).
    ///
    /// # Errors
    /// [`ReadOnlyDatabaseError`] if the bytes are not a database this reader reads.
    pub fn from_buffer_file_bytes(bytes: Vec<u8>) -> Result<Self, ReadOnlyDatabaseError> {
        // `LocalBufferFile.readHeader`
        if bytes.len() < 32 {
            return corrupt("buffer file header is truncated");
        }
        let magic = be_i64(&bytes, 0)? as u64;
        if magic != MAGIC_NUMBER {
            return corrupt("unrecognized file format");
        }
        if be_i32(&bytes, 16)? != HEADER_FORMAT_VERSION {
            return corrupt("unrecognized file format version");
        }
        let block_size = be_i32(&bytes, 20)?;
        if block_size as usize <= BUFFER_PREFIX_SIZE {
            return corrupt("invalid block size");
        }
        let block_size = block_size as usize;
        if bytes.len() % block_size != 0 {
            return corrupt("file length is not a whole number of blocks");
        }
        let buffer_count = bytes.len() / block_size - 1;
        let mut database = ReadOnlyDatabase {
            bytes,
            block_size,
            buffer_count,
            tables: BTreeMap::new(),
            unsupported_tables: BTreeMap::new(),
        };
        database.read_master_table()?;
        Ok(database)
    }

    /// The content of buffer `id` (`BufferMgr.getBuffer`).
    fn buffer(&self, id: i32) -> Result<&[u8], ReadOnlyDatabaseError> {
        if id < 0 || id as usize >= self.buffer_count {
            return corrupt(format!("buffer {id} does not exist"));
        }
        let start = (id as usize + 1) * self.block_size;
        let block = &self.bytes[start..start + self.block_size];
        if block[0] & EMPTY_BUFFER != 0 {
            return corrupt(format!("buffer {id} is empty"));
        }
        Ok(&block[BUFFER_PREFIX_SIZE..])
    }

    /// `DBParms` parameter 0, the master table's root buffer id.
    fn master_table_root(&self) -> Result<i32, ReadOnlyDatabaseError> {
        const NODE_TYPE_OFFSET: usize = 0;
        const DATA_LENGTH_OFFSET: usize = 1;
        const VERSION_OFFSET: usize = 5;
        const PARM_BASE_OFFSET: usize = 6;
        let parms = self.buffer(0)?;
        if parms[NODE_TYPE_OFFSET] != CHAINED_BUFFER_DATA_NODE || parms[VERSION_OFFSET] != 1 {
            return corrupt("unexpected database parameters buffer");
        }
        let size = (be_i32(parms, DATA_LENGTH_OFFSET)? - 1) / 4;
        if size < 1 {
            return corrupt("database parameters hold no master table root");
        }
        be_i32(parms, PARM_BASE_OFFSET)
    }

    /// `MasterTable`'s constructor: reads every `TableRecord`.
    fn read_master_table(&mut self) -> Result<(), ReadOnlyDatabaseError> {
        let root = self.master_table_root()?;
        if root < 0 {
            return Ok(()); // no tables
        }
        let schema = TableSchema {
            version: 0,
            key_type: ColumnType::Long,
            key_name: "TableNum".to_string(),
            column_names: [
                "TableName",
                "SchemaVersion",
                "RootBufferId",
                "KeyType",
                "FieldTypes",
                "FieldNames",
                "IndexColumn",
                "MaxKey",
                "RecordCount",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            column_types: vec![
                ColumnType::String,
                ColumnType::Int,
                ColumnType::Int,
                ColumnType::Byte,
                ColumnType::Binary,
                ColumnType::String,
                ColumnType::Int,
                ColumnType::Long,
                ColumnType::Int,
            ],
        };
        let mut tables = BTreeMap::new();
        for record in self.read_records(root, &schema)? {
            let Some(name) = record.string(0) else { return corrupt("table record without a name") };
            // a secondary index is a table keyed by an `IndexField` (its high nibble is the type
            // of the indexed table's key): it only speeds up lookups by a column, and a scan of
            // the indexed table needs none
            if record.byte(3) as u8 & 0xF0 != 0 {
                continue;
            }
            let field_types = record.binary(4).unwrap_or(&[]);
            let packed_names = record.string(5).unwrap_or("");
            let table_schema = match TableSchema::decode(record.int(1), record.byte(3), field_types, packed_names) {
                Ok(schema) => schema,
                // a table this reader cannot read is reported when it is asked for, not before
                Err(ReadOnlyDatabaseError::Unsupported(reason)) => {
                    self.unsupported_tables.insert(name.to_string(), reason);
                    continue;
                }
                Err(other) => return Err(other),
            };
            tables.insert(
                name.to_string(),
                TableInfo { schema: table_schema, root_buffer_id: record.int(2), record_count: record.int(8) },
            );
        }
        self.tables = tables;
        Ok(())
    }

    /// The names of the database's tables, in name order.
    pub fn table_names(&self) -> impl Iterator<Item = &str> {
        self.tables.keys().map(String::as_str)
    }

    /// `DBHandle.getTable(name).getSchema()`.
    pub fn schema(&self, table: &str) -> Option<&TableSchema> {
        self.tables.get(table).map(|t| &t.schema)
    }

    /// `Table.getRecordCount` as the master table records it.
    pub fn record_count(&self, table: &str) -> Option<i32> {
        self.tables.get(table).map(|t| t.record_count)
    }

    /// Every record of `table`, in key order (`Table.iterator()`); `None` if there is no such
    /// table.
    ///
    /// # Errors
    /// [`ReadOnlyDatabaseError::Corrupt`] if the table's pages are malformed.
    pub fn records(&self, table: &str) -> Result<Option<Vec<Record>>, ReadOnlyDatabaseError> {
        if let Some(reason) = self.unsupported_tables.get(table) {
            return Err(ReadOnlyDatabaseError::Unsupported(reason.clone()));
        }
        let Some(info) = self.tables.get(table) else { return Ok(None) };
        if info.root_buffer_id < 0 {
            return Ok(Some(Vec::new()));
        }
        Ok(Some(self.read_records(info.root_buffer_id, &info.schema)?))
    }

    /// Reads every record under the node in buffer `root`, in key order: interior nodes are
    /// followed child by child (each entry is a key and a child buffer id), and a leaf's records
    /// are read as `VarRecNode`/`FixedRecNode` lay them out.
    fn read_records(&self, root: i32, schema: &TableSchema) -> Result<Vec<Record>, ReadOnlyDatabaseError> {
        let mut records = Vec::new();
        self.read_node(root, schema, &mut records, 0)?;
        Ok(records)
    }

    fn read_node(
        &self,
        buffer_id: i32,
        schema: &TableSchema,
        records: &mut Vec<Record>,
        depth: usize,
    ) -> Result<(), ReadOnlyDatabaseError> {
        if depth > 64 {
            return corrupt("table tree is too deep");
        }
        let buf = self.buffer(buffer_id)?;
        let key_count = be_i32(buf, 1)?;
        if key_count < 0 {
            return corrupt("negative key count");
        }
        let key_count = key_count as usize;
        let key_length = schema.key_length();
        let (interior, var_rec, fixed_rec) = if schema.uses_long_key_nodes() {
            (LONGKEY_INTERIOR_NODE, LONGKEY_VAR_REC_NODE, LONGKEY_FIXED_REC_NODE)
        } else {
            (FIXEDKEY_INTERIOR_NODE, FIXEDKEY_VAR_REC_NODE, FIXEDKEY_FIXED_REC_NODE)
        };
        let node_type = buf[0];
        if node_type == interior {
            // an entry is a key and a child buffer id
            let entry_size = key_length + 4;
            for i in 0..key_count {
                let child = be_i32(buf, NODE_HEADER_SIZE + i * entry_size + key_length)?;
                self.read_node(child, schema, records, depth + 1)?;
            }
            Ok(())
        } else if node_type == var_rec {
            // an entry is the key, the offset of the record's data and an indirect-storage flag
            let entry_size = key_length + 4 + 1;
            for i in 0..key_count {
                let entry = RECORD_LEAF_HEADER_SIZE + i * entry_size;
                let key = schema.read_key(buf, entry)?;
                let data_offset = be_i32(buf, entry + key_length)?;
                let indirect = buf.get(entry + key_length + 4).copied().unwrap_or(0) != 0;
                if data_offset < 0 {
                    return corrupt("negative record offset");
                }
                let values = if indirect {
                    let chained = self.read_chained_buffer(be_i32(buf, data_offset as usize)?)?;
                    Self::read_values(&chained, 0, schema)?
                } else {
                    Self::read_values(buf, data_offset as usize, schema)?
                };
                records.push(Record { key, values });
            }
            Ok(())
        } else if node_type == fixed_rec {
            let Some(record_length) = schema.fixed_record_length() else {
                return corrupt("fixed-length record node for a variable-length schema");
            };
            let entry_size = key_length + record_length;
            for i in 0..key_count {
                let entry = RECORD_LEAF_HEADER_SIZE + i * entry_size;
                let key = schema.read_key(buf, entry)?;
                records.push(Record { key, values: Self::read_values(buf, entry + key_length, schema)? });
            }
            Ok(())
        } else {
            corrupt(format!("unexpected node type {node_type} in a table"))
        }
    }

    fn read_values(data: &[u8], offset: usize, schema: &TableSchema) -> Result<Vec<Value>, ReadOnlyDatabaseError> {
        let Some(rest) = data.get(offset..) else { return corrupt("record offset past the end of its buffer") };
        let mut cursor = Cursor { data: rest, pos: 0 };
        schema.column_types.iter().map(|t| cursor.value(*t)).collect()
    }

    /// The bytes of the chained buffer whose first buffer is `first_buffer_id`
    /// (`new ChainedBuffer(bufferMgr, id)`, read from offset 0 for its whole length).
    fn read_chained_buffer(&self, first_buffer_id: i32) -> Result<Vec<u8>, ReadOnlyDatabaseError> {
        const NODE_TYPE_OFFSET: usize = 0;
        const DATA_LENGTH_OFFSET: usize = 1;
        const NEXT_INDEX_ID_OFFSET: usize = 5;
        const INDEX_BASE_OFFSET: usize = 9;
        const DATA_BASE_OFFSET_NONINDEXED: usize = 5;
        const DATA_BASE_OFFSET_INDEXED: usize = 1;

        let first = self.buffer(first_buffer_id)?;
        let raw_size = be_i32(first, DATA_LENGTH_OFFSET)?;
        if raw_size < 0 {
            return Err(ReadOnlyDatabaseError::Unsupported("obfuscated chained buffer".to_string()));
        }
        let size = raw_size as usize;
        match first[NODE_TYPE_OFFSET] {
            CHAINED_BUFFER_DATA_NODE => first
                .get(DATA_BASE_OFFSET_NONINDEXED..DATA_BASE_OFFSET_NONINDEXED + size)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| ReadOnlyDatabaseError::Corrupt("chained buffer is truncated".into())),
            CHAINED_BUFFER_INDEX_NODE => {
                // `allocateIndex`
                let data_space = first.len() - DATA_BASE_OFFSET_INDEXED;
                let index_count = (size.max(1) - 1) / data_space + 1;
                let indexes_per_buffer = (first.len() - INDEX_BASE_OFFSET) / 4;
                let mut out = Vec::with_capacity(size);
                let mut index_buffer = first;
                let mut within_index = 0;
                for i in 0..index_count {
                    if within_index == indexes_per_buffer {
                        let next = be_i32(index_buffer, NEXT_INDEX_ID_OFFSET)?;
                        if next < 0 {
                            return corrupt("chained buffer index ends early");
                        }
                        index_buffer = self.buffer(next)?;
                        within_index = 0;
                    }
                    let data_id = be_i32(index_buffer, INDEX_BASE_OFFSET + within_index * 4)?;
                    within_index += 1;
                    let data = self.buffer(data_id)?;
                    let wanted = (size - i * data_space).min(data_space);
                    let Some(chunk) = data.get(DATA_BASE_OFFSET_INDEXED..DATA_BASE_OFFSET_INDEXED + wanted) else {
                        return corrupt("chained buffer data is truncated");
                    };
                    out.extend_from_slice(chunk);
                }
                Ok(out)
            }
            _ => corrupt("invalid chained buffer"),
        }
    }
}
