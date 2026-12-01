//! Port of `ghidra.app.util.bin.format.pe.BoundImportForwarderRef`.
//!
//! ```text
//! typedef struct _IMAGE_BOUND_FORWARDER_REF {
//!     DWORD   TimeDateStamp;
//!     WORD    OffsetModuleName;
//!     WORD    Reserved;
//! } IMAGE_BOUND_FORWARDER_REF, *PIMAGE_BOUND_FORWARDER_REF;
//! ```

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::byte_array_converter::ByteArrayConverter;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::pe::pe_type_builder as tb;
use crate::program::model::data::data_type::DataType;
use crate::util::msg::Msg;
use crate::util::DataConverter;

/// Port of `BoundImportForwarderRef.NAME`.
pub const NAME: &str = "IMAGE_BOUND_FORWARDER_REF";
/// Port of `BoundImportForwarderRef.IMAGE_SIZEOF_BOUND_IMPORT_FORWARDER_REF`.
pub const IMAGE_SIZEOF_BOUND_IMPORT_FORWARDER_REF: i32 = 8;

/// Port of `ghidra.app.util.bin.format.pe.BoundImportForwarderRef`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundImportForwarderRef {
    time_date_stamp: i32,
    offset_module_name: i16,
    reserved: i16,
    module_name: Option<String>,
}

impl BoundImportForwarderRef {
    /// Port of the package-private `BoundImportForwarderRef(BinaryReader, int, int)`: reads the
    /// reference at `reader_index`; the module name is read from `bidd_index +
    /// OffsetModuleName`. A negative name offset is logged and leaves the name unset.
    pub fn read(reader: &BinaryReader, reader_index: u64, bidd_index: i64) -> io::Result<Self> {
        let time_date_stamp = reader.read_int(reader_index)?;
        let offset_module_name = reader.read_short(reader_index + 4)?;
        let reserved = reader.read_short(reader_index + 6)?;
        let mut module_name = None;
        if offset_module_name < 0 {
            Msg::error(
                "BoundImportForwarderRef",
                &format!("Invalid offsetModuleName {:x}", offset_module_name as i32),
            );
        } else {
            module_name = Some(reader.read_ascii_string((bidd_index + offset_module_name as i64) as u64)?);
        }
        Ok(BoundImportForwarderRef { time_date_stamp, offset_module_name, reserved, module_name })
    }

    /// Port of `getTimeDateStamp()`.
    pub fn get_time_date_stamp(&self) -> i32 {
        self.time_date_stamp
    }

    /// Port of `getOffsetModuleName()`.
    pub fn get_offset_module_name(&self) -> i16 {
        self.offset_module_name
    }

    /// Port of the package-private `setOffsetModuleName(short)`.
    pub fn set_offset_module_name(&mut self, offset: i16) {
        self.offset_module_name = offset;
    }

    /// Port of `getReserved()`.
    pub fn get_reserved(&self) -> i16 {
        self.reserved
    }

    /// Port of `getModuleName()`.
    pub fn get_module_name(&self) -> Option<&str> {
        self.module_name.as_deref()
    }
}

impl StructConverter for BoundImportForwarderRef {
    /// Port of `toDataType()`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        let mut s = tb::new_struct(NAME);
        tb::add(&mut s, tb::dword(), "TimeDateStamp", None)?;
        tb::add(&mut s, tb::word(), "OffsetModuleName", None)?;
        tb::add(&mut s, tb::word(), "Reserved", None)?;
        tb::finish_struct(s)
    }
}

impl ByteArrayConverter for BoundImportForwarderRef {
    /// Port of `toBytes(DataConverter)`.
    fn to_bytes(&self, dc: &dyn DataConverter) -> io::Result<Vec<u8>> {
        let mut bytes = vec![0u8; IMAGE_SIZEOF_BOUND_IMPORT_FORWARDER_REF as usize];
        dc.put_int_at(&mut bytes, 0, self.time_date_stamp);
        dc.put_short_at(&mut bytes, 4, self.offset_module_name);
        dc.put_short_at(&mut bytes, 6, self.reserved);
        Ok(bytes)
    }
}
