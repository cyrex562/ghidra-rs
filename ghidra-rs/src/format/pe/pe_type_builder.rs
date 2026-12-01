//! Shared helpers for building the `/PE` structure data types that the `toDataType()` methods of
//! the `ghidra.app.util.bin.format.pe` classes assemble.
//!
//! Java spells these as `struct.add(DWORD, "Name", null)` against the `StructConverter` singleton
//! constants; this module provides the same one-liners over the concrete Rust data types.

use std::io;

use crate::app::util::bin::struct_converter::ToDataTypeError;
use crate::program::model::data::array_data_type::ArrayDataType;
use crate::program::model::data::byte_data_type::ByteDataType;
use crate::program::model::data::category_path::CategoryPath;
use crate::program::model::data::char_data_type::CharDataType;
use crate::program::model::data::composite::Composite;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::dword_data_type::DWordDataType;
use crate::program::model::data::ibo32_data_type::IBO32DataType;
use crate::program::model::data::pointer32_data_type::Pointer32DataType;
use crate::program::model::data::pointer64_data_type::Pointer64DataType;
use crate::program::model::data::qword_data_type::QWordDataType;
use crate::program::model::data::structure_data_type::StructureDataType;
use crate::program::model::data::union_data_type::UnionDataType;
use crate::program::model::data::word_data_type::WordDataType;

/// `StructConverter.WORD`.
pub(crate) fn word() -> Box<dyn DataType> {
    Box::new(WordDataType::new(None))
}

/// `StructConverter.DWORD`.
pub(crate) fn dword() -> Box<dyn DataType> {
    Box::new(DWordDataType::new(None))
}

/// `StructConverter.QWORD`.
pub(crate) fn qword() -> Box<dyn DataType> {
    Box::new(QWordDataType::new(None))
}

/// `StructConverter.IBO32`.
pub(crate) fn ibo32() -> Box<dyn DataType> {
    Box::new(IBO32DataType::new())
}

/// `StructConverter.BYTE`.
pub(crate) fn byte() -> Box<dyn DataType> {
    Box::new(ByteDataType::new(None))
}

/// `new Pointer32DataType()`.
pub(crate) fn pointer32() -> Result<Box<dyn DataType>, ToDataTypeError> {
    let p = Pointer32DataType::new(None::<std::sync::Arc<dyn DataType>>).map_err(invalid)?;
    Ok(Box::new(p))
}

/// `new Pointer64DataType()`.
pub(crate) fn pointer64() -> Result<Box<dyn DataType>, ToDataTypeError> {
    let p = Pointer64DataType::new(None::<std::sync::Arc<dyn DataType>>).map_err(invalid)?;
    Ok(Box::new(p))
}

/// `new ArrayDataType(ASCII, len, 1)`.
pub(crate) fn ascii_array(len: i32) -> Result<Box<dyn DataType>, ToDataTypeError> {
    let array = ArrayDataType::new(std::sync::Arc::new(CharDataType::new(None)), len).map_err(invalid)?;
    Ok(Box::new(array))
}

/// `new ArrayDataType(BYTE, len, 1)`.
pub(crate) fn byte_array(len: i32) -> Result<Box<dyn DataType>, ToDataTypeError> {
    let array = ArrayDataType::new(std::sync::Arc::new(ByteDataType::new(None)), len).map_err(invalid)?;
    Ok(Box::new(array))
}

/// Converts a data-type construction failure message into the `toDataType` error type.
pub(crate) fn invalid(message: String) -> ToDataTypeError {
    ToDataTypeError::Io(io::Error::new(io::ErrorKind::InvalidInput, message))
}

/// `new StructureDataType(name, 0)`.
pub(crate) fn new_struct(name: &str) -> StructureDataType {
    StructureDataType::new(name, 0)
}

/// `new UnionDataType(name)`.
pub(crate) fn new_union(name: &str) -> UnionDataType {
    UnionDataType::new(name)
}

/// `composite.add(dataType, fieldName, comment)`.
pub(crate) fn add<C: Composite + ?Sized>(
    composite: &mut C,
    data_type: Box<dyn DataType>,
    field_name: &str,
    comment: Option<&str>,
) -> Result<(), ToDataTypeError> {
    composite
        .add_with_name(data_type, Some(field_name.to_string()), comment.map(str::to_string))
        .map(|_| ())
        .map_err(invalid)
}

/// `struct.setCategoryPath(new CategoryPath("/PE"))`, then boxes the structure.
pub(crate) fn finish_struct(mut s: StructureDataType) -> Result<Box<dyn DataType>, ToDataTypeError> {
    s.set_category_path(CategoryPath::parse("/PE").map_err(invalid)?)?;
    Ok(Box::new(s))
}

/// `union.setCategoryPath(new CategoryPath("/PE"))`, then boxes the union.
pub(crate) fn finish_union(mut u: UnionDataType) -> Result<Box<dyn DataType>, ToDataTypeError> {
    u.set_category_path(CategoryPath::parse("/PE").map_err(invalid)?)?;
    Ok(Box::new(u))
}
