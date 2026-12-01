//! Port of `ghidra.app.util.bin.format.pe.DelayImportDescriptor`.
//!
//! ```text
//! typedef struct ImgDelayDescr {
//!     DWORD           grAttrs;        // attributes
//!     RVA             rvaDLLName;     // RVA to dll name
//!     RVA             rvaHmod;        // RVA of module handle
//!     RVA             rvaIAT;         // RVA of the IAT
//!     RVA             rvaINT;         // RVA of the INT
//!     RVA             rvaBoundIAT;    // RVA of the optional bound IAT
//!     RVA             rvaUnloadIAT;   // RVA of optional copy of original IAT
//!     DWORD           dwTimeStamp;    // 0 if not bound, O.W. date/time stamp of DLL bound to
//! } ImgDelayDescr, * PImgDelayDescr;
//! ```
//!
//! **Differences from Java.** Java's `importByNameMap` is a `HashMap` keyed by `ThunkData`
//! *identity*; each [`ThunkData`] here owns its [`ImportByName`], so
//! [`get_import_by_name_map`](DelayImportDescriptor::get_import_by_name_map) derives the same
//! pairs from the import name table. A descriptor that imports by name from a DLL whose name
//! could not be read raises a `NullPointerException` in Java (`ImportInfo` upper-cases the DLL
//! name); that is reported here as an I/O error with the same effect: the directory is dropped.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::pe::import_by_name::ImportByName;
use crate::format::pe::import_info::ImportInfo;
use crate::format::pe::nt_header::NTHeader;
use crate::format::pe::pe_type_builder as tb;
use crate::format::pe::thunk_data::ThunkData;
use crate::program::model::data::data_type::DataType;
use crate::util::msg::Msg;

/// Port of `DelayImportDescriptor.NAME`.
pub const NAME: &str = "ImgDelayDescr";

/// `SymbolUtilities.ORDINAL_PREFIX`.
const ORDINAL_PREFIX: &str = "Ordinal_";

/// Port of `ghidra.app.util.bin.format.pe.DelayImportDescriptor`.
#[derive(Debug, Clone, Default)]
pub struct DelayImportDescriptor {
    gr_attrs: i32,
    sz_name: i64,
    phmod: i64,
    p_iat: i64,
    p_int: i64,
    p_bound_iat: i64,
    p_unload_iat: i64,
    dw_time_stamp: i32,
    dll_name: Option<String>,
    thunks_iat: Vec<ThunkData>,
    thunks_int: Vec<ThunkData>,
    thunks_bound_iat: Vec<ThunkData>,
    thunks_unload_iat: Vec<ThunkData>,
    delay_import_info_list: Vec<ImportInfo>,
    is_valid: bool,
}

impl DelayImportDescriptor {
    /// Port of the package-private `DelayImportDescriptor(NTHeader, BinaryReader, int)`.
    ///
    /// A descriptor whose `index` is not a valid file pointer, or whose thunk tables cannot be
    /// walked, comes back with [`is_valid`](Self::is_valid) false rather than as an error.
    pub fn read(nt: &NTHeader, reader: &BinaryReader, index: i32) -> io::Result<Self> {
        let mut d = DelayImportDescriptor::default();
        if !nt.check_pointer(index as i64) {
            Msg::error("DelayImportDescriptor", &format!("Invalid file index for {index:x}"));
            return Ok(d);
        }

        d.read_fields(reader, index as u64)?;
        d.read_name(nt, reader)?;

        let Some(iat) = d.read_thunks(nt, reader, d.p_iat, false)? else {
            return Ok(d);
        };
        d.thunks_iat = iat;
        let Some(int) = d.read_thunks(nt, reader, d.p_int, true)? else {
            return Ok(d);
        };
        d.thunks_int = int;
        let Some(bound) = d.read_thunks(nt, reader, d.p_bound_iat, false)? else {
            return Ok(d);
        };
        d.thunks_bound_iat = bound;
        let Some(unload) = d.read_thunks(nt, reader, d.p_unload_iat, false)? else {
            return Ok(d);
        };
        d.thunks_unload_iat = unload;

        d.is_valid = true;
        Ok(d)
    }

    /// `readThunks(NTHeader, BinaryReader, long, boolean)`. `Ok(None)` is Java's `null` return
    /// (an invalid thunk pointer).
    fn read_thunks(
        &mut self,
        nt: &NTHeader,
        reader: &BinaryReader,
        ptr: i64,
        is_name: bool,
    ) -> io::Result<Option<Vec<ThunkData>>> {
        let mut thunk_list: Vec<ThunkData> = Vec::new();
        if ptr == 0 {
            return Ok(Some(thunk_list));
        }

        let is64 = nt.get_optional_header().is64bit();
        let mut offset: i32 = 0;
        let mut thunk_ptr = if self.is_using_rva() {
            nt.rva_to_pointer_long(ptr)
        } else {
            nt.va_to_pointer_long(ptr)
        };

        loop {
            if !nt.check_pointer(thunk_ptr) {
                Msg::error("DelayImportDescriptor", &format!("Invalid thunkPtr for {ptr:x}"));
                return Ok(None);
            }

            let mut thunk = ThunkData::read(reader, thunk_ptr as i32 as u32 as u64, is64)?;
            if thunk.get_address_of_data() == 0 {
                thunk_list.push(thunk);
                break;
            }
            thunk_ptr += thunk.get_struct_size() as i64;

            if !is_name {
                thunk_list.push(thunk);
                continue;
            }

            let func_name: String;
            if thunk.is_ordinal() {
                func_name = format!("{ORDINAL_PREFIX}{}", thunk.get_ordinal());
            } else {
                let ibn_ptr = if self.is_using_rva() {
                    nt.rva_to_pointer_long(thunk.get_address_of_data())
                } else {
                    nt.va_to_pointer_long(thunk.get_address_of_data())
                };
                if ibn_ptr < 0 {
                    Msg::error(
                        "DelayImportDescriptor",
                        &format!("Invalid import pointer for {}", thunk.get_address_of_data()),
                    );
                    thunk_list.push(thunk);
                    return Ok(Some(thunk_list));
                }
                let ibn = ImportByName::read(reader, ibn_ptr as i32 as u32 as u64)?;
                func_name = ibn.get_name().to_string();
                thunk.set_import_by_name(ibn);
            }

            let Some(dll) = self.dll_name.clone() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "NullPointerException: delay-import DLL name is missing",
                ));
            };
            self.delay_import_info_list
                .push(ImportInfo::new(offset as u32, String::new(), dll, func_name, false));
            offset += thunk.get_struct_size();
            thunk_list.push(thunk);
        }
        Ok(Some(thunk_list))
    }

    /// `readName(NTHeader, BinaryReader)`.
    fn read_name(&mut self, nt: &NTHeader, reader: &BinaryReader) -> io::Result<()> {
        if self.sz_name == 0 {
            return Ok(());
        }
        let name_ptr = if self.is_using_rva() {
            nt.rva_to_pointer_long(self.sz_name)
        } else {
            nt.va_to_pointer_long(self.sz_name)
        };
        if !nt.check_pointer(name_ptr) {
            Msg::warn("DelayImportDescriptor", &format!("Invalid namePtr for {:x}", self.sz_name));
            return Ok(());
        }
        self.dll_name = Some(reader.read_ascii_string(name_ptr as i32 as u32 as u64)?);
        Ok(())
    }

    /// `readFields(BinaryReader, int)`.
    fn read_fields(&mut self, reader: &BinaryReader, index: u64) -> io::Result<()> {
        self.gr_attrs = reader.read_int(index)?;
        self.sz_name = reader.read_unsigned_int(index + 4)? as i64;
        self.phmod = reader.read_unsigned_int(index + 8)? as i64;
        self.p_iat = reader.read_unsigned_int(index + 12)? as i64;
        self.p_int = reader.read_unsigned_int(index + 16)? as i64;
        self.p_bound_iat = reader.read_unsigned_int(index + 20)? as i64;
        self.p_unload_iat = reader.read_unsigned_int(index + 24)? as i64;
        self.dw_time_stamp = reader.read_int(index + 28)?;
        Ok(())
    }

    /// Port of `isUsingRVA()`: bit 0 of `grAttrs` says the pointers are RVAs rather than VAs.
    pub fn is_using_rva(&self) -> bool {
        (self.gr_attrs & 1) == 1
    }

    /// Port of `getAttibutes()` (sic).
    pub fn get_attibutes(&self) -> i32 {
        self.gr_attrs
    }

    /// Port of `getPointerToDLLName()`.
    pub fn get_pointer_to_dll_name(&self) -> i64 {
        self.sz_name
    }

    /// Port of `getAddressOfModuleHandle()`.
    pub fn get_address_of_module_handle(&self) -> i64 {
        self.phmod
    }

    /// Port of `getAddressOfIAT()`.
    pub fn get_address_of_iat(&self) -> i64 {
        self.p_iat
    }

    /// Port of `getAddressOfINT()`.
    pub fn get_address_of_int(&self) -> i64 {
        self.p_int
    }

    /// Port of `getAddressOfBoundIAT()`.
    pub fn get_address_of_bound_iat(&self) -> i64 {
        self.p_bound_iat
    }

    /// Port of `getAddressOfOriginalIAT()`.
    pub fn get_address_of_original_iat(&self) -> i64 {
        self.p_unload_iat
    }

    /// Port of `getTimeStamp()`.
    pub fn get_time_stamp(&self) -> i32 {
        self.dw_time_stamp
    }

    /// Port of `getDLLName()`.
    pub fn get_dll_name(&self) -> Option<&str> {
        self.dll_name.as_deref()
    }

    /// Port of `getImportByNameMap()`: each by-name thunk of the import name table paired with
    /// its hint/name entry.
    pub fn get_import_by_name_map(&self) -> Vec<(&ThunkData, &ImportByName)> {
        self.thunks_int
            .iter()
            .filter_map(|t| t.get_import_by_name().map(|ibn| (t, ibn)))
            .collect()
    }

    /// Port of `getImportList()`.
    pub fn get_import_list(&self) -> &[ImportInfo] {
        &self.delay_import_info_list
    }

    /// Port of `getThunksIAT()`.
    pub fn get_thunks_iat(&self) -> &[ThunkData] {
        &self.thunks_iat
    }

    /// Port of `getThunksINT()`.
    pub fn get_thunks_int(&self) -> &[ThunkData] {
        &self.thunks_int
    }

    /// Port of `getThunksBoundIAT()`.
    pub fn get_thunks_bound_iat(&self) -> &[ThunkData] {
        &self.thunks_bound_iat
    }

    /// Port of `getThunksUnloadIAT()`.
    pub fn get_thunks_unload_iat(&self) -> &[ThunkData] {
        &self.thunks_unload_iat
    }

    /// Port of `sizeof()`: the 32-byte descriptor size.
    pub fn sizeof(&self) -> i32 {
        32
    }

    /// Port of `isValid()`.
    pub fn is_valid(&self) -> bool {
        self.is_valid
    }
}

impl StructConverter for DelayImportDescriptor {
    /// Port of `toDataType()`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        let mut s = tb::new_struct(NAME);
        tb::add(&mut s, tb::dword(), "grAttrs", None)?;
        tb::add(&mut s, tb::ibo32(), "szName", None)?;
        tb::add(&mut s, tb::ibo32(), "phmod", None)?;
        tb::add(&mut s, tb::ibo32(), "pIAT", None)?;
        tb::add(&mut s, tb::ibo32(), "pINT", None)?;
        tb::add(&mut s, tb::ibo32(), "pBoundIAT", None)?;
        tb::add(&mut s, tb::ibo32(), "pUnloadIAT", None)?;
        tb::add(&mut s, tb::dword(), "dwTimeStamp", None)?;
        tb::finish_struct(s)
    }
}
