//! Ported from `ghidra.app.plugin.exceptionhandlers.gcc.structures.ehFrame.FdeTable`.
//!
//! Builds the Frame Description Entry (FDE) Table of an `.eh_frame_hdr` section: one
//! `fde_table_entry` structure of two encoded values per FDE, `initial_loc` (the address the FDE
//! covers) and `data_loc` (the address of the FDE in `.eh_frame`).
//!
//! # Divergences from the Java
//!
//! The structure is not added to a data type manager (the database program has none; see
//! [`ExceptionHandlerFrameHeader`](super::ExceptionHandlerFrameHeader)). The entry's component
//! offsets are read from the structure's fields: the first component is at offset 0 and the
//! second at the length of the first.

use std::sync::Arc;

use crate::app::cmd::data::CreateStructureCmd;
use crate::app::plugin::exceptionhandlers::gcc::gcc_analysis_class::add_memory_reference;
use crate::app::plugin::exceptionhandlers::gcc::sections::cie_source::{address_add, EhResult};
use crate::app::plugin::exceptionhandlers::gcc::sections::eh_frame_header_section::EhFrameHeaderSection;
use crate::app::plugin::exceptionhandlers::gcc::{DwarfDecodeContext, DwarfEHDecoder, ExceptionHandlerFrameException};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::composite::Composite;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::structure_data_type::StructureDataType;
use crate::program::model::listing::Program;
use crate::program::model::symbol::RefType;
use crate::program::seam_stubs::share_data_type;
use crate::util::task::TaskMonitor;

/// Class that builds the Frame Description Entry (FDE) Table for a Common Information Entry
/// (CIE).
///
/// Port of `FdeTable`.
pub struct FdeTable;

impl FdeTable {
    /// Builds the `fde_table_entry` data type for entries encoded by `decoder`: `initFdeTableDataType`.
    ///
    /// # Errors
    /// [`ExceptionHandlerFrameException`] if the decoder's data type has no fixed length.
    fn init_fde_table_data_type(program: &ProgramDB, decoder: &DwarfEHDecoder) -> EhResult<Arc<dyn DataType>> {
        let encoded_dt = decoder.get_data_type(program)?;

        if encoded_dt.get_length() <= 0 {
            return Err(ExceptionHandlerFrameException::with_message(format!(
                "Cannot build FDE structure with Dynamic or Void value type: {}",
                encoded_dt.get_name()
            ))
            .into());
        }

        if encoded_dt.has_language_dependant_length() {
            // Should avoid using value types whose size fluctuates with Data Organization
            return Err(ExceptionHandlerFrameException::with_message(format!(
                "Cannot build FDE structure with dynamically-sized value type: {}",
                encoded_dt.get_name()
            ))
            .into());
        }

        let mut entry = StructureDataType::new("fde_table_entry", 0);
        for (name, comment) in [("initial_loc", "Initial Location"), ("data_loc", "Data location")] {
            Composite::add_with_name(&mut entry, share_data_type(&encoded_dt), Some(name.to_string()), Some(comment.to_string()))
                .map_err(ExceptionHandlerFrameException::with_message)?;
        }
        Ok(Arc::new(entry))
    }

    /// Creates an FDE Table at the specified address: `create(Address, DwarfEHDecoder, long)`.
    ///
    /// # Errors
    /// [`MemoryAccessException`](crate::program::model::mem::MemoryAccessException) if the needed
    /// memory can't be read; [`ExceptionHandlerFrameException`] if the FDE table can't be
    /// decoded.
    pub fn create(
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
        addr: &Address,
        decoder: &DwarfEHDecoder,
        fde_table_cnt: i64,
    ) -> EhResult<()> {
        let fde_table_entry = Self::init_fde_table_data_type(program, decoder)?;
        let entry_length = i64::from(fde_table_entry.get_length());
        let component_length = entry_length / 2;

        monitor.set_message("Creating Frame Description Table Entries");
        monitor.set_show_progress_value(true);
        monitor.set_indeterminate(false);
        monitor.initialize(fde_table_cnt);

        // Create a new FDE structures beginning at startAddress
        let cur_mem_block = Program::get_memory(program).and_then(|memory| memory.get_block_by_name(EhFrameHeaderSection::EH_FRAME_HEADER_BLOCK_NAME));
        let Some(cur_mem_block) = cur_mem_block else {
            return Ok(());
        };
        let block_start = cur_mem_block.get_start();
        let mut cur_fde_table_cnt = 0i64;
        let mut addr = addr.clone();
        while addr < cur_mem_block.get_end() && cur_fde_table_cnt < fde_table_cnt {
            if monitor.is_cancelled() {
                return Ok(());
            }

            // Create a new FDE structure
            CreateStructureCmd::new(Arc::clone(&fde_table_entry), addr.clone()).apply(program);

            // Create references to the 'initial location' and 'data location'
            let loc_component_addr = addr.clone();
            let mut loc_decode_context = DwarfDecodeContext::with_eh_block(program, loc_component_addr.clone(), block_start.clone());
            let loc_addr = decoder.decode_address(&mut loc_decode_context)?;

            // this is an indirect reference to code from the table, so tag reference as an
            // indirect code flow
            add_memory_reference(program, &loc_component_addr, &loc_addr, RefType::Indirection);

            let data_component_addr = address_add(&addr, component_length)?;
            let mut data_decode_context = DwarfDecodeContext::with_eh_block(program, data_component_addr.clone(), block_start.clone());
            let data_addr = decoder.decode_address(&mut data_decode_context)?;

            add_memory_reference(program, &data_component_addr, &data_addr, RefType::Data);

            // Increment curAddress by number of bytes in a FDE Table entry
            cur_fde_table_cnt += 1;
            addr = address_add(&addr, entry_length)?;

            monitor.increment_progress(1);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
    use crate::app::plugin::exceptionhandlers::gcc::dwarf_decoder_factory::get_decoder;
    use crate::program::model::symbol::Reference;
    use crate::util::task::DummyMonitor;

    /// `.eh_frame_hdr` at 0x1000 whose table starts at 0x1010: two datarel|sdata4 entries
    /// (location, FDE) = (0x2000-0x1000, 0x1100-0x1000) and (0x2100-0x1000, 0x1200-0x1000).
    fn table_program(test: &str) -> Option<crate::program::database::program_db::ProgramDB> {
        let mut bytes = vec![0u8; 0x30];
        for (offset, value) in [(0x10usize, 0x1000i32), (0x14, 0x100), (0x18, 0x1100), (0x1c, 0x200)] {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        x86_program(test, &[Block { name: ".eh_frame_hdr", start: 0x1000, bytes: &bytes, execute: false }, Block { name: ".text", start: 0x2000, bytes: &[0x90; 0x200], execute: true }])
    }

    #[test]
    fn creates_an_entry_per_fde_with_its_references() {
        let Some(p) = table_program("creates_an_entry_per_fde_with_its_references") else { return };
        FdeTable::create(&p, &DummyMonitor, &at(&p, 0x1010), &get_decoder(0x3b), 2).unwrap();
        for offset in [0x1010, 0x1018] {
            let entry = p.defined_data_at(&at(&p, offset)).unwrap();
            assert_eq!((entry.length(), entry.data_type().get_name().as_str()), (8, "fde_table_entry"), "{offset:#x}");
        }
        assert!(p.defined_data_at(&at(&p, 0x1020)).is_none(), "only the counted entries");

        let loc = p.references_from(&at(&p, 0x1010));
        assert_eq!((loc.len(), loc[0].to_address(), loc[0].reference_type()), (1, at(&p, 0x2000), RefType::Indirection));
        let data = p.references_from(&at(&p, 0x1014));
        assert_eq!((data.len(), data[0].to_address(), data[0].reference_type()), (1, at(&p, 0x1100), RefType::Data));
        let second = p.references_from(&at(&p, 0x1018));
        assert_eq!(second[0].to_address(), at(&p, 0x2100));
    }

    #[test]
    fn a_table_stops_at_the_end_of_the_block() {
        let Some(p) = table_program("a_table_stops_at_the_end_of_the_block") else { return };
        FdeTable::create(&p, &DummyMonitor, &at(&p, 0x1010), &get_decoder(0x3b), 100).unwrap();
        // the block ends at 0x102f: entries at 0x1010, 0x1018, 0x1020 and 0x1028 start before it
        assert!(p.defined_data_at(&at(&p, 0x1028)).is_some());
        assert!(p.defined_data_at(&at(&p, 0x1030)).is_none());
    }

    #[test]
    fn a_decoder_without_a_fixed_size_cannot_build_the_entry() {
        let Some(p) = table_program("a_decoder_without_a_fixed_size_cannot_build_the_entry") else { return };
        for encoding in [0x01, 0xff] {
            let result = FdeTable::create(&p, &DummyMonitor, &at(&p, 0x1010), &get_decoder(encoding), 2);
            let message = result.unwrap_err().to_string();
            assert!(message.contains("Cannot build FDE structure with Dynamic or Void value type"), "{encoding:#x}: {message}");
        }
    }
}
