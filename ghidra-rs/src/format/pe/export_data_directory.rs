//! Port of `ghidra.app.util.bin.format.pe.ExportDataDirectory`.
//!
//! ```text
//! typedef struct _IMAGE_EXPORT_DIRECTORY {
//!     DWORD   Characteristics;
//!     DWORD   TimeDateStamp;
//!     WORD    MajorVersion;
//!     WORD    MinorVersion;
//!     DWORD   Name;
//!     DWORD   Base;
//!     DWORD   NumberOfFunctions;
//!     DWORD   NumberOfNames;
//!     DWORD   AddressOfFunctions;     // RVA from base of image
//!     DWORD   AddressOfNames;         // RVA from base of image
//!     DWORD   AddressOfNameOrdinals;  // RVA from base of image
//! } IMAGE_EXPORT_DIRECTORY, *PIMAGE_EXPORT_DIRECTORY;
//! ```
//!
//! **Markup not ported.** Java's `markup(...)` creates the directory structure, the export
//! function/name/ordinal tables (with `IBO32` operand references) and the name strings in the
//! listing. [`parse`](ExportDataDirectory::parse) is complete.

use std::fmt;
use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::pe::data_directory::DataDirectoryBase;
use crate::format::pe::export_info::ExportInfo;
use crate::format::pe::nt_header::{NTHeader, MAX_SANE_COUNT};
use crate::format::pe::pe_type_builder as tb;
use crate::program::model::data::data_type::DataType;
use crate::util::msg::Msg;

const NAME: &str = "IMAGE_DIRECTORY_ENTRY_EXPORT";

/// Port of `ExportDataDirectory.IMAGE_SIZEOF_EXPORT_DIRECTORY`.
pub const IMAGE_SIZEOF_EXPORT_DIRECTORY: i32 = 40;

/// Port of `ghidra.app.util.bin.format.pe.ExportDataDirectory`.
#[derive(Debug, Clone, Default)]
pub struct ExportDataDirectory {
    base: DataDirectoryBase,
    characteristics: i32,
    time_date_stamp: i32,
    major_version: i16,
    minor_version: i16,
    name: i32,
    export_base: i32,
    number_of_functions: i32,
    number_of_names: i32,
    address_of_functions: i32,
    address_of_names: i32,
    address_of_name_ordinals: i32,
    exports_start_rva: i32,
    exports_end_rva: i32,
    exports: Vec<ExportInfo>,
    export_name: Option<String>,
}

impl ExportDataDirectory {
    /// Port of `ExportDataDirectory(NTHeader, BinaryReader)`, which also runs
    /// `DataDirectory.processDataDirectory`.
    pub fn new(nt: &NTHeader, reader: &mut BinaryReader) -> io::Result<Self> {
        let base = DataDirectoryBase::read(reader)?;
        let mut directory = ExportDataDirectory { base, ..Default::default() };
        if directory.base.should_parse(nt, NAME, true) {
            directory.base.has_parsed = directory.parse(nt, reader)?;
        }
        Ok(directory)
    }

    /// Port of `getExports()`.
    pub fn get_exports(&self) -> &[ExportInfo] {
        &self.exports
    }

    /// Port of `getAddressOfFunctions()`.
    pub fn get_address_of_functions(&self) -> i32 {
        self.address_of_functions
    }

    /// Port of `getAddressOfNames()`.
    pub fn get_address_of_names(&self) -> i32 {
        self.address_of_names
    }

    /// Port of `getAddressOfNameOrdinals()`.
    pub fn get_address_of_name_ordinals(&self) -> i32 {
        self.address_of_name_ordinals
    }

    /// Port of `getNumberOfFunctions()`.
    pub fn get_number_of_functions(&self) -> i32 {
        self.number_of_functions
    }

    /// Port of `getNumberOfNames()`.
    pub fn get_number_of_names(&self) -> i32 {
        self.number_of_names
    }

    /// Port of `getName()`: the RVA of the library name.
    pub fn get_name(&self) -> i32 {
        self.name
    }

    /// Port of `getBase()`: the starting ordinal.
    pub fn get_base(&self) -> i32 {
        self.export_base
    }

    /// Port of `getCharacteristics()`.
    pub fn get_characteristics(&self) -> i32 {
        self.characteristics
    }

    /// Port of `getTimeDateStamp()`.
    pub fn get_time_date_stamp(&self) -> i32 {
        self.time_date_stamp
    }

    /// Port of `getMajorVersion()`.
    pub fn get_major_version(&self) -> i16 {
        self.major_version
    }

    /// Port of `getMinorVersion()`.
    pub fn get_minor_version(&self) -> i16 {
        self.minor_version
    }

    /// Port of `getExportName()`: the library name, or `None` if the directory was not parsed.
    pub fn get_export_name(&self) -> Option<&str> {
        self.export_name.as_deref()
    }

    /// Port of `getDirectoryName()`.
    pub fn get_directory_name(&self) -> String {
        NAME.to_string()
    }

    /// Port of `DataDirectory.getVirtualAddress()`.
    pub fn get_virtual_address(&self) -> i32 {
        self.base.virtual_address
    }

    /// Port of `DataDirectory.setVirtualAddress(int)`.
    pub fn set_virtual_address(&mut self, addr: i32) {
        self.base.virtual_address = addr;
    }

    /// Port of `DataDirectory.getSize()`.
    pub fn get_size(&self) -> i32 {
        self.base.size
    }

    /// Port of `DataDirectory.setSize(int)`.
    pub fn set_size(&mut self, size: i32) {
        self.base.size = size;
    }

    /// Port of `DataDirectory.hasParsedCorrectly()`.
    pub fn has_parsed_correctly(&self) -> bool {
        self.base.has_parsed
    }

    /// Port of `DataDirectory.getPointer()`.
    pub fn get_pointer(&self, nt: &NTHeader) -> i32 {
        self.base.get_pointer(nt)
    }

    /// Port of `ExportDataDirectory.parse()`. The reader's position is restored on every path,
    /// as Java's `finally` does. A structural failure (`return false` in Java) leaves the export
    /// list empty.
    pub fn parse(&mut self, nt: &NTHeader, reader: &mut BinaryReader) -> io::Result<bool> {
        let old_index = reader.get_pointer_index();
        let result = self.parse_at(nt, reader);
        reader.set_pointer_index(old_index);
        result
    }

    fn parse_at(&mut self, nt: &NTHeader, reader: &mut BinaryReader) -> io::Result<bool> {
        let ptr = self.base.get_pointer(nt);
        if ptr < 0 {
            return Ok(false);
        }

        reader.set_pointer_index(ptr as u64);

        self.characteristics = reader.read_next_int()?;
        self.time_date_stamp = reader.read_next_int()?;
        self.major_version = reader.read_next_short()?;
        self.minor_version = reader.read_next_short()?;
        self.name = reader.read_next_int()?;
        let name_ptr = nt.rva_to_pointer(self.name);
        self.export_base = reader.read_next_int()?;
        self.number_of_functions = reader.read_next_int()?;
        self.number_of_names = reader.read_next_int()?;
        self.address_of_functions = reader.read_next_int()?;
        self.address_of_names = reader.read_next_int()?;
        self.address_of_name_ordinals = reader.read_next_int()?;

        self.exports_start_rva = self.base.virtual_address;
        self.exports_end_rva = self.exports_start_rva.wrapping_add(self.base.size);

        self.export_name = Some(if name_ptr > 0 {
            reader.read_ascii_string(name_ptr as u64)?
        } else {
            String::new()
        });

        let mut pointer_to_functions = nt.rva_to_pointer(self.address_of_functions);
        if self.number_of_functions > 0 && pointer_to_functions < 0 {
            Msg::error("ExportDataDirectory", &format!("Invalid RVA {:x}", self.address_of_functions));
            self.number_of_functions = 0;
        }
        if self.number_of_functions > MAX_SANE_COUNT {
            Msg::error(
                "ExportDataDirectory",
                &format!("Large number of functions {:x}", self.number_of_functions),
            );
            self.number_of_functions = 0;
        }

        let pointer_to_names = nt.rva_to_pointer(self.address_of_names);
        if self.number_of_names > 0 && pointer_to_names < 0 {
            Msg::error("ExportDataDirectory", &format!("Invalid RVA {:x}", self.address_of_names));
            self.number_of_names = 0;
        }

        let pointer_to_ordinals = nt.rva_to_pointer(self.address_of_name_ordinals);
        if self.number_of_names > 0 && pointer_to_ordinals < 0 {
            Msg::error(
                "ExportDataDirectory",
                &format!("Invalid RVA {:x}", self.address_of_name_ordinals),
            );
            self.number_of_names = 0;
        }

        if self.number_of_names > MAX_SANE_COUNT {
            Msg::error("ExportDataDirectory", &format!("Large number of names {:x}", self.number_of_names));
            self.number_of_names = 0;
        }

        let image_base = nt.get_optional_header().get_image_base();
        let is64 = nt.get_optional_header().is64bit();

        let mut export_list: Vec<ExportInfo> = Vec::new();
        for i in 0..self.number_of_functions {
            let entry_point_rva = reader.read_int(pointer_to_functions as u64)?;
            pointer_to_functions += 4;
            if entry_point_rva == 0 {
                continue;
            }

            let mut addr = (entry_point_rva as u32 as i64).wrapping_add(image_base);
            if !is64 {
                addr &= 0xffff_ffff;
            }

            let mut lname = String::new();
            for j in 0..self.number_of_names {
                let jth_ordinal_val = reader.read_short(pointer_to_ordinals as u64 + (j as u64) * 2)? as i32;
                if jth_ordinal_val == i {
                    let jth_name_rva = reader.read_int(pointer_to_names as u64 + (j as u64) * 4)?;
                    let jth_name_ptr = nt.rva_to_pointer(jth_name_rva);
                    if jth_name_ptr < 0 {
                        Msg::error("ExportDataDirectory", &format!("Invalid RVA {jth_name_rva:x}"));
                        return Ok(false);
                    }
                    lname = reader.read_ascii_string(jth_name_ptr as u64)?;
                    break;
                }
            }

            let ordinal = i.wrapping_add(self.export_base);
            let mut cmt = format!("0x{entry_point_rva:x}  {ordinal}  {lname}");

            let mut forwarded = false;
            if entry_point_rva >= self.exports_start_rva && entry_point_rva < self.exports_end_rva {
                let entry_point_ptr = nt.rva_to_pointer(entry_point_rva);
                if entry_point_ptr < 0 {
                    Msg::error("ExportDataDirectory", &format!("Invalid RVA {entry_point_rva:x}"));
                    return Ok(false);
                }
                let forwarder = reader.read_ascii_string(entry_point_ptr as u64)?;
                cmt.push_str("  ");
                cmt.push_str(&format!("(forwarder -> {forwarder})"));
                forwarded = true;
            }

            export_list.push(ExportInfo::new(addr as u64, ordinal as u32, lname, cmt, forwarded));
        }

        self.exports = export_list;
        Ok(true)
    }
}

impl fmt::Display for ExportDataDirectory {
    /// Port of `toString()`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "\t\tExport Directory: [{}]", self.base.summary())?;
        for info in &self.exports {
            writeln!(f, "\t\t\t0x{:x}  {}  {}", info.address(), info.ordinal(), info.name())?;
        }
        Ok(())
    }
}

impl StructConverter for ExportDataDirectory {
    /// Port of `toDataType()`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        let mut s = tb::new_struct(NAME);
        tb::add(&mut s, tb::dword(), "Characteristics", None)?;
        tb::add(&mut s, tb::dword(), "TimeDateStamp", None)?;
        tb::add(&mut s, tb::word(), "MajorVersion", None)?;
        tb::add(&mut s, tb::word(), "MinorVersion", None)?;
        tb::add(&mut s, tb::ibo32(), "Name", None)?;
        tb::add(&mut s, tb::dword(), "Base", None)?;
        tb::add(&mut s, tb::dword(), "NumberOfFunctions", None)?;
        tb::add(&mut s, tb::dword(), "NumberOfNames", None)?;
        tb::add(&mut s, tb::ibo32(), "AddressOfFunctions", None)?;
        tb::add(&mut s, tb::ibo32(), "AddressOfNames", None)?;
        tb::add(&mut s, tb::ibo32(), "AddressOfNameOrdinals", None)?;
        tb::finish_struct(s)
    }
}
