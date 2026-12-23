//! Port of `ghidra.app.util.bin.format.pe.ImageRuntimeFunctionEntries_ARM`: the `.pdata`
//! `RUNTIME_FUNCTION` table of an ARM, ARM Thumb-2 or ARM64 PE.
//!
//! ```text
//! typedef struct _IMAGE_ARM_RUNTIME_FUNCTION_ENTRY {
//!   DWORD BeginAddress;
//!   union {
//!     DWORD UnwindData;
//!     struct {
//!       DWORD Flag : 2;
//!       DWORD FunctionLength : 11;
//!       DWORD Ret : 2;
//!       DWORD H : 1;
//!       DWORD Reg : 3;
//!       DWORD R : 1;
//!       DWORD L : 1;
//!       DWORD C : 1;
//!       DWORD StackAdjust : 10;
//!     } DUMMYSTRUCTNAME;
//!   } DUMMYUNIONNAME;
//! } IMAGE_ARM_RUNTIME_FUNCTION_ENTRY, * PIMAGE_ARM_RUNTIME_FUNCTION_ENTRY;
//! ```
//!
//! [`markup`](ImageRuntimeFunctionEntries::markup) lays each 8-byte entry down as
//! `_IMAGE_RUNTIME_FUNCTION_ENTRY` (the second word is an exception-information RVA, its two low
//! bits `00`) or as `_IMAGE_RUNTIME_FUNCTION_ENTRY_2` (packed unwind data). Java marks no function
//! from the table (the exception-information branch of the record's `markup` is empty).

use std::io;
use std::sync::Arc;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::app::util::importer::message_log::MessageLog;
use crate::format::pe::image_runtime_function_entries::ImageRuntimeFunctionEntries;
use crate::format::pe::pe_type_builder as tb;
use crate::format::pe::pe_utils;
use crate::format::seam_stubs::NTHeader;
use crate::program::model::address::Address;
use crate::program::model::data::composite::Composite;
use crate::program::model::data::data_type::DataType;
use crate::program::model::listing::program::Program;

/// Port of `ImageRuntimeFunctionEntries_ARM.ENTRY_SIZE`.
const ENTRY_SIZE: i32 = 0x08;

/// Port of the nested record `ImageRuntimeFunctionEntries_ARM.ImageRuntimeFunctionEntry_ARM`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageRuntimeFunctionEntryArm {
    /// `beginAddress`: the RVA of the function, its low (Thumb) bit cleared.
    pub begin_address: u64,
    /// `data`: the exception-information RVA or the packed unwind data, by the low two bits.
    pub data: i32,
}

impl ImageRuntimeFunctionEntryArm {
    /// Whether `data` is an exception-information RVA (low two bits zero) rather than packed
    /// unwind data.
    pub fn is_exception_info_rva(&self) -> bool {
        self.data & 0x3 == 0
    }
}

impl StructConverter for ImageRuntimeFunctionEntryArm {
    /// Port of the record's `toDataType()`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        if self.is_exception_info_rva() {
            let mut s = tb::new_struct("_IMAGE_RUNTIME_FUNCTION_ENTRY");
            s.set_packing_enabled(true);
            tb::add(&mut s, tb::ibo32(), "BeginAddress", None)?;
            tb::add(&mut s, tb::ibo32(), "ExceptionInfo", None)?;
            tb::finish_struct(s)
        } else {
            let mut s = tb::new_struct("_IMAGE_RUNTIME_FUNCTION_ENTRY_2");
            s.set_packing_enabled(true);
            tb::add(&mut s, tb::ibo32(), "BeginAddress", None)?;
            for (name, bits) in [
                ("Flag", 2),
                ("FunctionLength", 11),
                ("Ret", 2),
                ("H", 1),
                ("Reg", 3),
                ("R", 1),
                ("L", 1),
                ("C", 1),
                ("StackAdjust", 10),
            ] {
                s.add_bit_field(tb::dword(), bits, Some(name.to_string()), None).map_err(tb::invalid)?;
            }
            tb::finish_struct(s)
        }
    }
}

/// Port of `ghidra.app.util.bin.format.pe.ImageRuntimeFunctionEntries_ARM`.
#[derive(Debug, Clone, Default)]
pub struct ImageRuntimeFunctionEntriesArm {
    function_entries: Vec<ImageRuntimeFunctionEntryArm>,
}

impl ImageRuntimeFunctionEntriesArm {
    /// Port of `ImageRuntimeFunctionEntries_ARM(BinaryReader, int, NTHeader)`: reads `size / 8`
    /// entries from the reader's current position.
    pub fn new(reader: &mut BinaryReader, size: i32, _nt_header: &dyn NTHeader) -> io::Result<Self> {
        let mut function_entries = Vec::new();
        for _ in 0..(size / ENTRY_SIZE) {
            // low bit is set when thumb
            let begin_address = u64::from(reader.read_next_unsigned_int()?) & !0x1;
            let data = reader.read_next_int()?;
            function_entries.push(ImageRuntimeFunctionEntryArm { begin_address, data });
        }
        Ok(ImageRuntimeFunctionEntriesArm { function_entries })
    }

    /// The parsed entries, in table order.
    pub fn get_function_entries(&self) -> &[ImageRuntimeFunctionEntryArm] {
        &self.function_entries
    }
}

impl ImageRuntimeFunctionEntries for ImageRuntimeFunctionEntriesArm {
    /// Port of `markup(Program, Address, MessageLog)`.
    fn markup(
        &self,
        program: &dyn Program,
        header_start: Address,
        log: &MessageLog,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut addr = header_start;
        let mut exception_info_dt: Option<Arc<dyn DataType>> = None;
        let mut packed_unwind_dt: Option<Arc<dyn DataType>> = None;
        for entry in &self.function_entries {
            let slot = if entry.is_exception_info_rva() { &mut exception_info_dt } else { &mut packed_unwind_dt };
            if slot.is_none() {
                *slot = Some(Arc::from(entry.to_data_type()?));
            }
            if let Some(dt) = slot {
                pe_utils::create_data(program, &addr, Arc::clone(dt), log);
            }
            addr = addr.add(ENTRY_SIZE as i64)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(words: &[u32]) -> ImageRuntimeFunctionEntriesArm {
        struct NoNt;
        impl NTHeader for NoNt {
            fn get_name(&self) -> String {
                unimplemented!()
            }
            fn is_rva_resoltion_section_aligned(&self) -> bool {
                true
            }
            fn get_file_header(&self) -> &crate::format::pe::file_header::FileHeader {
                unimplemented!()
            }
            fn get_optional_header(&self) -> Box<dyn crate::format::seam_stubs::OptionalHeader> {
                unimplemented!()
            }
            fn to_data_type(&self) -> io::Result<Box<dyn DataType>> {
                unimplemented!()
            }
            fn rva_to_pointer(&self, _rva: i32) -> i32 {
                unimplemented!()
            }
            fn rva_to_pointer_long(&self, _rva: i64) -> i64 {
                unimplemented!()
            }
            fn check_pointer(&self, _ptr: i64) -> bool {
                unimplemented!()
            }
            fn check_rva(&self, _rva: i64) -> bool {
                unimplemented!()
            }
            fn va_to_pointer(&self, _va: i32) -> i32 {
                unimplemented!()
            }
        }
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut reader = BinaryReader::from_bytes(bytes, true);
        ImageRuntimeFunctionEntriesArm::new(&mut reader, (words.len() * 4) as i32, &NoNt).unwrap()
    }

    /// `size / 8` entries are read; the Thumb bit of `BeginAddress` is cleared; the low two bits of
    /// the second word choose the exception-information form.
    #[test]
    fn entries_are_read_with_the_thumb_bit_cleared() {
        let table = entries(&[0x1001, 0x2000, 0x1021, 0x2005, 0x1040]);
        let e = table.get_function_entries();
        assert_eq!(e.len(), 2, "a trailing partial entry is ignored");
        assert_eq!((e[0].begin_address, e[0].data), (0x1000, 0x2000));
        assert!(e[0].is_exception_info_rva());
        assert_eq!((e[1].begin_address, e[1].data), (0x1020, 0x2005));
        assert!(!e[1].is_exception_info_rva());
    }

    /// The two entry forms are two named `/PE` structures of 8 bytes: two image-base offsets, or an
    /// offset and the nine packed-unwind bit fields.
    #[test]
    fn the_two_forms_are_named_structures_of_eight_bytes() {
        let table = entries(&[0x1000, 0x2000, 0x1020, 0x2001]);
        let e = table.get_function_entries();
        let info = e[0].to_data_type().unwrap();
        assert_eq!((info.get_name(), info.get_length()), ("_IMAGE_RUNTIME_FUNCTION_ENTRY".to_string(), 8));
        let packed = e[1].to_data_type().unwrap();
        assert_eq!((packed.get_name(), packed.get_length()), ("_IMAGE_RUNTIME_FUNCTION_ENTRY_2".to_string(), 8));
    }
}
