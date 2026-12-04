//! Port of `ghidra.app.util.bin.format.pe.ImageRuntimeFunctionEntries_X86`: the `.pdata`
//! `RUNTIME_FUNCTION` table of an x86/x86-64 PE.
//!
//! ```text
//! typedef struct _IMAGE_RUNTIME_FUNCTION_ENTRY {
//!     DWORD BeginAddress;
//!     DWORD EndAddress;
//!     DWORD UnwindInfoAddressOrData;
//! } RUNTIME_FUNCTION, *PRUNTIME_FUNCTION;
//! ```
//!
//! [`markup`](ImageRuntimeFunctionEntries::markup) creates the `_IMAGE_RUNTIME_FUNCTION_ENTRY`
//! data for each entry, marks each (non-chained) begin address as a function with
//! [`mark_as_function`](crate::app::util::opinion::abstract_program_loader::mark_as_function) and
//! lays the entry's `UNWIND_INFO` down as `PEx64_UnwindInfo` data.

use std::io;

use crate::app::util::opinion::abstract_program_loader::mark_as_function;
use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::app::util::importer::message_log::MessageLog;
use crate::format::pe::image_runtime_function_entries::ImageRuntimeFunctionEntries;
use crate::format::pe::pe_type_builder as tb;
use crate::format::pe::pe_utils;
use crate::format::pe::pex64_unwind_info::PEx64UnwindInfo;
use crate::format::seam_stubs::NTHeader;
use crate::program::model::address::Address;
use crate::program::model::data::data_type::DataType;
use crate::program::model::listing::program::Program;
use std::sync::Arc;

/// Port of `ImageRuntimeFunctionEntries_X86.ENTRY_SIZE`.
const ENTRY_SIZE: i32 = 0x0C;

/// Port of the nested record `ImageRuntimeFunctionEntries_X86.ImageRuntimeFunctionEntry_X86`.
#[derive(Debug, Clone)]
pub struct ImageRuntimeFunctionEntryX86 {
    /// `beginAddress`: the RVA of the function's first instruction.
    pub begin_address: u64,
    /// `endAddress`: the RVA just past the function.
    pub end_address: u64,
    /// `unwindInfoAddressOrData`.
    pub unwind_info_address_or_data: u64,
    /// `unwindInfo`: the parsed `UNWIND_INFO`, absent when `unwindInfoAddressOrData` is zero.
    pub unwind_info: Option<Box<PEx64UnwindInfo>>,
}

impl ImageRuntimeFunctionEntryX86 {
    /// The record's canonical constructor, with an `UNWIND_INFO`.
    pub fn new(
        begin_address: u64,
        end_address: u64,
        unwind_info_address_or_data: u64,
        unwind_info: PEx64UnwindInfo,
    ) -> Self {
        ImageRuntimeFunctionEntryX86 {
            begin_address,
            end_address,
            unwind_info_address_or_data,
            unwind_info: Some(Box::new(unwind_info)),
        }
    }

    /// The record's canonical constructor, where `unwindInfo` may be `null`.
    pub fn with_optional_unwind_info(
        begin_address: u64,
        end_address: u64,
        unwind_info_address_or_data: u64,
        unwind_info: Option<PEx64UnwindInfo>,
    ) -> Self {
        ImageRuntimeFunctionEntryX86 {
            begin_address,
            end_address,
            unwind_info_address_or_data,
            unwind_info: unwind_info.map(Box::new),
        }
    }

    /// Port of the record's `markup(Program, MessageLog)`: marks the begin address as a function
    /// (unless the entry is chained) and lays the `UNWIND_INFO` down as data. Java dereferences
    /// `unwindInfo` unconditionally in the function check; a missing `UNWIND_INFO` is treated as
    /// "not chained" here instead of an NPE.
    pub fn markup(&self, program: &dyn Program, log: &MessageLog) {
        let chained = self
            .unwind_info
            .as_ref()
            .is_some_and(|info| info.has_chained_unwind_info());
        let Some(image_base) = program.get_image_base() else { return };
        if self.begin_address != 0 && !chained {
            if let Ok(addr) = image_base.add(self.begin_address as i64) {
                mark_as_function(program, None, &addr);
            }
        }
        if let Some(unwind_info) = &self.unwind_info {
            if let (Ok(start), Ok(data_type)) =
                (image_base.add(self.unwind_info_address_or_data as i64), unwind_info.to_data_type())
            {
                pe_utils::create_data(program, &start, Arc::from(data_type), log);
            }
        }
    }
}

impl StructConverter for ImageRuntimeFunctionEntryX86 {
    /// Port of the record's `toDataType()`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        let mut s = tb::new_struct("_IMAGE_RUNTIME_FUNCTION_ENTRY");
        tb::add(&mut s, tb::ibo32(), "BeginAddress", None)?;
        tb::add(&mut s, tb::dword(), "EndAddress", Some("Apply ImageBaseOffset32 to see reference"))?;
        tb::add(&mut s, tb::ibo32(), "UnwindInfoAddressOrData", None)?;
        tb::finish_struct(s)
    }
}

/// Port of `ghidra.app.util.bin.format.pe.ImageRuntimeFunctionEntries_X86`.
#[derive(Debug, Clone, Default)]
pub struct ImageRuntimeFunctionEntriesX86 {
    function_entries: Vec<ImageRuntimeFunctionEntryX86>,
}

impl ImageRuntimeFunctionEntriesX86 {
    /// Port of `ImageRuntimeFunctionEntries_X86(BinaryReader, int, NTHeader)`: reads `size /
    /// 12` entries from the reader's current position, following each non-zero
    /// `UnwindInfoAddressOrData` to its `UNWIND_INFO`.
    pub fn new(reader: &mut BinaryReader, size: i32, nt_header: &dyn NTHeader) -> io::Result<Self> {
        let mut function_entries = Vec::new();
        for _ in 0..(size / ENTRY_SIZE) {
            let begin_address = reader.read_next_unsigned_int()?;
            let end_address = reader.read_next_unsigned_int()?;
            let unwind_info_address_or_data = reader.read_next_unsigned_int()?;

            let unwind_info = if unwind_info_address_or_data != 0 {
                Some(PEx64UnwindInfo::read_unwind_info(
                    reader,
                    unwind_info_address_or_data as i64,
                    nt_header,
                )?)
            } else {
                None
            };
            function_entries.push(ImageRuntimeFunctionEntryX86::with_optional_unwind_info(
                begin_address,
                end_address,
                unwind_info_address_or_data,
                unwind_info,
            ));
        }
        Ok(ImageRuntimeFunctionEntriesX86 { function_entries })
    }

    /// The parsed entries, in table order.
    pub fn get_function_entries(&self) -> &[ImageRuntimeFunctionEntryX86] {
        &self.function_entries
    }
}

impl ImageRuntimeFunctionEntries for ImageRuntimeFunctionEntriesX86 {
    /// Port of `markup(Program, Address, MessageLog)`.
    fn markup(
        &self,
        program: &dyn Program,
        header_start: Address,
        log: &MessageLog,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut addr = header_start;
        let mut dt: Option<Arc<dyn DataType>> = None;
        for entry in &self.function_entries {
            if dt.is_none() {
                dt = Some(Arc::from(entry.to_data_type()?));
            }
            if let Some(dt) = &dt {
                pe_utils::create_data(program, &addr, Arc::clone(dt), log);
            }
            entry.markup(program, log);
            addr = addr.add(ENTRY_SIZE as i64)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{x86_program, Block};
    use crate::program::model::lang::language::Language as _;
    use crate::program::model::symbol::Reference as _;

    /// `CodeManager.addDataReferences` over the components of a structure: the two
    /// `ImageBaseOffset32` fields of a `.pdata` entry (`BeginAddress`, `UnwindInfoAddressOrData`)
    /// get a data reference from their own address, the `DWORD` between them none. This is the
    /// reference the clear-and-repair command finds on a function's entry to analyze it again.
    #[test]
    fn the_image_base_offsets_of_a_runtime_function_entry_get_data_references() {
        let mut entry_bytes = Vec::new();
        for value in [0x1000u32, 0x1010, 0x1008] {
            entry_bytes.extend_from_slice(&value.to_le_bytes());
        }
        entry_bytes.resize(0x20, 0);
        let Some(db) = x86_program(
            "the_image_base_offsets_of_a_runtime_function_entry_get_data_references",
            &[
                Block { name: ".text", start: 0x1000, bytes: &[0xc3; 0x20], execute: true },
                Block { name: ".pdata", start: 0x2000, bytes: &entry_bytes, execute: false },
            ],
        ) else {
            return;
        };
        let entry = ImageRuntimeFunctionEntryX86::with_optional_unwind_info(0x1000, 0x1010, 0x1008, None);
        let data_type: Arc<dyn DataType> = Arc::from(entry.to_data_type().unwrap());
        let at = |offset: i64| Address::new(db.get_language().get_default_space(), offset);
        db.create_data(&at(0x2000), data_type).unwrap();

        let refs = |to: i64| -> Vec<i64> {
            db.references_to(&at(to)).iter().map(|r| r.from_address().offset()).collect()
        };
        assert_eq!(refs(0x1000), vec![0x2000]);
        assert_eq!(refs(0x1008), vec![0x2008]);
        // the `EndAddress` DWORD is no address
        assert!(refs(0x1010).is_empty());
    }
}
