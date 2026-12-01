//! Port of `ghidra.app.util.bin.format.pe.BoundImportDescriptor`.
//!
//! ```text
//! typedef struct _IMAGE_BOUND_IMPORT_DESCRIPTOR {
//!     DWORD   TimeDateStamp;
//!     WORD    OffsetModuleName;
//!     WORD    NumberOfModuleForwarderRefs;
//!     // Array of zero or more IMAGE_BOUND_FORWARDER_REF follows
//! } IMAGE_BOUND_IMPORT_DESCRIPTOR,  *PIMAGE_BOUND_IMPORT_DESCRIPTOR;
//! ```

use std::fmt;
use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::byte_array_converter::ByteArrayConverter;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::pe::bound_import_forwarder_ref::{
    BoundImportForwarderRef, IMAGE_SIZEOF_BOUND_IMPORT_FORWARDER_REF,
};
use crate::format::pe::pe_type_builder as tb;
use crate::program::model::data::composite::Composite;
use crate::program::model::data::data_type::DataType;
use crate::util::msg::Msg;
use crate::util::DataConverter;

/// Port of `BoundImportDescriptor.NAME`.
pub const NAME: &str = "IMAGE_BOUND_IMPORT_DESCRIPTOR";
/// Port of `BoundImportDescriptor.IMAGE_SIZEOF_BOUND_IMPORT_DESCRIPTOR`.
pub const IMAGE_SIZEOF_BOUND_IMPORT_DESCRIPTOR: i32 = 8;

/// Port of `ghidra.app.util.bin.format.pe.BoundImportDescriptor`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BoundImportDescriptor {
    module_name: Option<String>,
    time_date_stamp: i32,
    offset_module_name: i16,
    number_of_module_forwarder_refs: i16,
    forwarders: Vec<BoundImportForwarderRef>,
}

impl BoundImportDescriptor {
    /// Port of the package-private `BoundImportDescriptor(BinaryReader, int, int)`: reads the
    /// descriptor at `reader_index`; names are read relative to `bidd_index`, the start of the
    /// bound-import directory. A negative name offset is logged and ends the parse of this
    /// descriptor early (no name, no forwarders), as in Java.
    pub fn read(reader: &BinaryReader, reader_index: u64, bidd_index: i64) -> io::Result<Self> {
        let time_date_stamp = reader.read_int(reader_index)?;
        let offset_module_name = reader.read_short(reader_index + 4)?;
        let number_of_module_forwarder_refs = reader.read_short(reader_index + 6)?;
        let mut d = BoundImportDescriptor {
            module_name: None,
            time_date_stamp,
            offset_module_name,
            number_of_module_forwarder_refs,
            forwarders: Vec::new(),
        };
        if offset_module_name < 0 {
            Msg::error(
                "BoundImportDescriptor",
                &format!("Invalid offsetModuleName {offset_module_name}"),
            );
            return Ok(d);
        }
        d.module_name = Some(reader.read_ascii_string((bidd_index + offset_module_name as i64) as u64)?);
        let mut index = reader_index + IMAGE_SIZEOF_BOUND_IMPORT_DESCRIPTOR as u64;
        for _ in 0..number_of_module_forwarder_refs {
            d.forwarders.push(BoundImportForwarderRef::read(reader, index, bidd_index)?);
            index += IMAGE_SIZEOF_BOUND_IMPORT_FORWARDER_REF as u64;
        }
        Ok(d)
    }

    /// Port of the package-private no-argument constructor: the all-zero terminator.
    pub fn new() -> Self {
        BoundImportDescriptor::default()
    }

    /// Port of the public `BoundImportDescriptor(String, int)`.
    pub fn with_name(name: impl Into<String>, time_date_stamp: i32) -> Self {
        BoundImportDescriptor {
            module_name: Some(name.into()),
            time_date_stamp,
            ..Default::default()
        }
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

    /// Port of `getNumberOfModuleForwarderRefs()`.
    pub fn get_number_of_module_forwarder_refs(&self) -> i16 {
        self.number_of_module_forwarder_refs
    }

    /// Port of `getModuleName()`.
    pub fn get_module_name(&self) -> Option<&str> {
        self.module_name.as_deref()
    }

    /// Port of `getBoundImportForwarderRef(int)`: `None` when `index` is past the end.
    pub fn get_bound_import_forwarder_ref(&self, index: usize) -> Option<&BoundImportForwarderRef> {
        self.forwarders.get(index)
    }

    /// Mutable access to a forwarder reference (Java mutates them through the package-private
    /// `setOffsetModuleName`).
    pub fn get_bound_import_forwarder_ref_mut(&mut self, index: usize) -> Option<&mut BoundImportForwarderRef> {
        self.forwarders.get_mut(index)
    }
}

impl fmt::Display for BoundImportDescriptor {
    /// Port of `toString()`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TimeStamp:{:x},", self.time_date_stamp)?;
        write!(
            f,
            "OffsetModuleName:{:x}[{}],",
            self.offset_module_name as u16,
            self.module_name.as_deref().unwrap_or("null")
        )?;
        write!(f, "NumberOfModuleForwarderRefs:{:x}", self.number_of_module_forwarder_refs as u16)?;
        writeln!(f)?;
        for r in &self.forwarders {
            write!(f, "\tTimeStamp:{:x},", r.get_time_date_stamp())?;
            write!(
                f,
                "\tOffsetModuleName:{:x}[{}],",
                r.get_offset_module_name() as u16,
                r.get_module_name().unwrap_or("null")
            )?;
            write!(f, "\tReserved:{:x}", r.get_reserved() as u16)?;
            writeln!(f)?;
        }
        Ok(())
    }
}

impl StructConverter for BoundImportDescriptor {
    /// Port of `toDataType()`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        let mut s = tb::new_struct(&format!("{NAME}_{}", self.forwarders.len()));
        tb::add(&mut s, tb::dword(), "TimeDateStamp", None)?;
        tb::add(&mut s, tb::word(), "OffsetModuleName", None)?;
        tb::add(&mut s, tb::word(), "NumberOfModuleForwarderRefs", None)?;
        for r in &self.forwarders {
            s.add(r.to_data_type()?).map_err(tb::invalid)?;
        }
        tb::finish_struct(s)
    }
}

impl ByteArrayConverter for BoundImportDescriptor {
    /// Port of `toBytes(DataConverter)`.
    fn to_bytes(&self, dc: &dyn DataConverter) -> io::Result<Vec<u8>> {
        let total = IMAGE_SIZEOF_BOUND_IMPORT_DESCRIPTOR as usize
            + self.number_of_module_forwarder_refs.max(0) as usize
                * IMAGE_SIZEOF_BOUND_IMPORT_FORWARDER_REF as usize;
        let mut bytes = vec![0u8; total];
        dc.put_int_at(&mut bytes, 0, self.time_date_stamp);
        dc.put_short_at(&mut bytes, 4, self.offset_module_name);
        dc.put_short_at(&mut bytes, 6, self.number_of_module_forwarder_refs);
        let mut pos = IMAGE_SIZEOF_BOUND_IMPORT_DESCRIPTOR as usize;
        for r in 0..self.number_of_module_forwarder_refs.max(0) as usize {
            let forwarder = self.forwarders.get(r).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "missing forwarder reference")
            })?;
            let ref_bytes = forwarder.to_bytes(dc)?;
            bytes[pos..pos + ref_bytes.len()].copy_from_slice(&ref_bytes);
            pos += ref_bytes.len();
        }
        Ok(bytes)
    }
}
