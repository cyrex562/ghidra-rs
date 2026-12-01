//! Ported from `ghidra.app.plugin.exceptionhandlers.gcc.sections.EhFrameHeaderSection`.
//!
//! Parses the exception handling structures within an `.eh_frame_hdr` memory section; contains
//! the frame header record and the FDE table.

use crate::app::cmd::comments::SetCommentCmd;
use crate::app::plugin::exceptionhandlers::gcc::dwarf_decoder_factory::get_decoder;
use crate::app::plugin::exceptionhandlers::gcc::gcc_analysis_class::add_memory_reference;
use crate::app::plugin::exceptionhandlers::gcc::sections::cie_source::{address_add, EhResult};
use crate::app::plugin::exceptionhandlers::gcc::structures::eh_frame::{ExceptionHandlerFrameHeader, FdeTable};
use crate::app::plugin::exceptionhandlers::gcc::{DwarfDecodeContext, DwarfEHDecoder};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::listing::{CommentType, Program};
use crate::program::model::symbol::RefType;
use crate::util::task::TaskMonitor;

/// The `.eh_frame_hdr` section.
///
/// Port of `class EhFrameHeaderSection`.
pub struct EhFrameHeaderSection<'a> {
    program: &'a ProgramDB,
}

impl<'a> EhFrameHeaderSection<'a> {
    /// `EH_FRAME_HEADER_BLOCK_NAME`.
    pub const EH_FRAME_HEADER_BLOCK_NAME: &'static str = ".eh_frame_hdr";

    /// Constructor for an eh frame header section in `program`.
    pub fn new(program: &'a ProgramDB) -> Self {
        EhFrameHeaderSection { program }
    }

    /// Analyzes and annotates the eh frame header: answers the number of records in the FDE
    /// table, or 0 if there was no EH frame header to analyze.
    ///
    /// # Errors
    /// [`MemoryAccessException`](crate::program::model::mem::MemoryAccessException) if memory
    /// couldn't be read/written while processing the header;
    /// [`CieSourceError::AddressOutOfBounds`](super::CieSourceError::AddressOutOfBounds) if one or
    /// more expected addresses weren't in the program;
    /// [`ExceptionHandlerFrameException`](crate::app::plugin::exceptionhandlers::gcc::ExceptionHandlerFrameException)
    /// if the FDE table can't be decoded.
    pub fn analyze(&self, monitor: &dyn TaskMonitor) -> EhResult<i32> {
        let mem_block = Program::get_memory(self.program).and_then(|memory| memory.get_block_by_name(Self::EH_FRAME_HEADER_BLOCK_NAME));

        match mem_block {
            Some(block) if !monitor.is_cancelled() => self.analyze_section(&block.get_start(), monitor),
            _ => Ok(0),
        }
    }

    fn analyze_section(&self, block_start: &Address, monitor: &dyn TaskMonitor) -> EhResult<i32> {
        monitor.set_message("Analyzing .eh_frame_hdr section");

        let mut cur_address = block_start.clone();

        let mut eh_frame_hdr = ExceptionHandlerFrameHeader::new();
        eh_frame_hdr.create(self.program, monitor, &cur_address)?;

        cur_address = address_add(&cur_address, i64::from(eh_frame_hdr.get_length()))?;

        // NOTE: The process... method calls that follow are order dependent. Each one is passed
        //       the address of the field it will process and returns the next address after that
        //       field, which will then be used by the next field's process method.

        cur_address = self.process_encoded_frame_pointer(&cur_address, &eh_frame_hdr, block_start)?;

        let fde_count_decoder = Self::get_fde_count_decoder(&eh_frame_hdr);
        let fde_count_address = cur_address.clone();

        cur_address = self.markup_encoded_fde_count(&fde_count_address, &fde_count_decoder)?;

        let fde_table_cnt = self.get_fde_table_count(&fde_count_address, block_start, &fde_count_decoder)?;
        if fde_table_cnt > 0 {
            self.create_fde_table(&cur_address, &eh_frame_hdr, fde_table_cnt, monitor)?;
        }
        Ok(fde_table_cnt)
    }

    /// Create the data field for the number of entries in the FDE table and add an identifying
    /// comment. Answers the next address after the FDE count field.
    fn markup_encoded_fde_count(&self, cur_address: &Address, fde_decoder: &DwarfEHDecoder) -> EhResult<Address> {
        let mut ctx = DwarfDecodeContext::new(self.program, cur_address.clone());
        fde_decoder.decode(&mut ctx)?; // we only parse to get the length of the integer

        // Create the Encoded FDE count member
        let enc_data_type = fde_decoder.get_data_type(self.program)?;

        // `CreateDataCmd`: data of a type with no length (void) is not created
        let _ = self.program.create_data_clearing_undefined(cur_address, enc_data_type);

        SetCommentCmd::new(cur_address.clone(), CommentType::Eol, Some("Encoded FDE count")).apply(self.program);

        address_add(cur_address, i64::from(ctx.get_encoded_length()))
    }

    fn get_fde_count_decoder(eh_frame_hdr: &ExceptionHandlerFrameHeader) -> DwarfEHDecoder {
        get_decoder(eh_frame_hdr.get_eh_frame_desc_entry_cnt_encoding())
    }

    /// Create the data field for the exception handler frame pointer. Also create the associated
    /// reference, and add an identifying comment. Answers the next address after the frame
    /// pointer field.
    fn process_encoded_frame_pointer(
        &self,
        cur_address: &Address,
        eh_frame_hdr: &ExceptionHandlerFrameHeader,
        block_start: &Address,
    ) -> EhResult<Address> {
        // Create the encoded Exception Handler Frame Pointer
        let frm_ptr_decoder = get_decoder(eh_frame_hdr.get_eh_frame_ptr_encoding());
        let mut ctx = DwarfDecodeContext::with_eh_block(self.program, cur_address.clone(), block_start.clone());
        let frm_ptr_addr = frm_ptr_decoder.decode_address(&mut ctx)?;

        add_memory_reference(self.program, cur_address, &frm_ptr_addr, RefType::Data);

        let frm_ptr_data_type = frm_ptr_decoder.get_data_type(self.program)?;

        let _ = self.program.create_data_clearing_undefined(cur_address, frm_ptr_data_type);

        SetCommentCmd::new(cur_address.clone(), CommentType::Eol, Some("Encoded eh_frame_ptr")).apply(self.program);

        address_add(cur_address, i64::from(ctx.get_encoded_length()))
    }

    fn get_fde_table_count(&self, count_address: &Address, block_start: &Address, fde_decoder: &DwarfEHDecoder) -> EhResult<i32> {
        let mut context = DwarfDecodeContext::with_eh_block(self.program, count_address.clone(), block_start.clone());
        Ok(fde_decoder.decode(&mut context)? as i32)
    }

    fn create_fde_table(
        &self,
        cur_address: &Address,
        eh_frame_hdr: &ExceptionHandlerFrameHeader,
        fde_table_cnt: i32,
        monitor: &dyn TaskMonitor,
    ) -> EhResult<()> {
        // Build the Frame Descriptor Entry Table
        let fde_tbl_decoder = get_decoder(eh_frame_hdr.get_eh_frame_table_encoding());

        FdeTable::create(self.program, monitor, cur_address, &fde_tbl_decoder, i64::from(fde_table_cnt))?;

        SetCommentCmd::new(cur_address.clone(), CommentType::Plate, Some("Frame Description Entry Table")).apply(self.program);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block, CancelledMonitor};
    use crate::program::model::symbol::Reference;
    use crate::util::task::DummyMonitor;

    /// An `.eh_frame_hdr` at 0x1000 as gcc lays it out for x86-64: version 1, `eh_frame_ptr`
    /// encoded pcrel|sdata4 (0x1b), the count udata4 (0x03), the table datarel|sdata4 (0x3b);
    /// the pointer (0x1100 - 0x1004), the count 2, two entries (location, FDE) for the code at
    /// 0x2000 and 0x2010 with FDEs at 0x1100 and 0x1118.
    fn eh_frame_hdr(test: &str) -> Option<ProgramDB> {
        let mut bytes = vec![1u8, 0x1b, 0x03, 0x3b];
        bytes.extend((0x1100i32 - 0x1004).to_le_bytes());
        bytes.extend(2u32.to_le_bytes());
        for (location, fde) in [(0x2000i32, 0x1100i32), (0x2010, 0x1118)] {
            bytes.extend((location - 0x1000).to_le_bytes());
            bytes.extend((fde - 0x1000).to_le_bytes());
        }
        x86_program(
            test,
            &[
                Block { name: ".eh_frame_hdr", start: 0x1000, bytes: &bytes, execute: false },
                Block { name: ".eh_frame", start: 0x1100, bytes: &[0; 0x40], execute: false },
                Block { name: ".text", start: 0x2000, bytes: &[0x90; 0x20], execute: true },
            ],
        )
    }

    #[test]
    fn the_header_pointer_count_and_table_are_marked_up() {
        let Some(p) = eh_frame_hdr("the_header_pointer_count_and_table_are_marked_up") else { return };
        let count = EhFrameHeaderSection::new(&p).analyze(&DummyMonitor).unwrap();
        assert_eq!(count, 2);

        // what stock Ghidra lays over a gcc x86-64 `.eh_frame_hdr`
        let layout: Vec<(i64, usize, String)> = (0x1000..0x1020)
            .filter_map(|offset| p.defined_data_at(&at(&p, offset)))
            .map(|d| (d.address().offset(), d.length(), d.data_type().get_name()))
            .collect();
        let expected: Vec<(i64, usize, String)> =
            [(0x1000, 4, "eh_frame_hdr"), (0x1004, 4, "dword"), (0x1008, 4, "dword"), (0x100c, 8, "fde_table_entry"), (0x1014, 8, "fde_table_entry")]
                .iter()
                .map(|&(a, l, n)| (a, l, n.to_string()))
                .collect();
        assert_eq!(layout, expected);

        assert_eq!(p.get_comment(CommentType::Plate, &at(&p, 0x1000)).as_deref(), Some("Exception Handler Frame Header"));
        assert_eq!(p.get_comment(CommentType::Eol, &at(&p, 0x1004)).as_deref(), Some("Encoded eh_frame_ptr"));
        assert_eq!(p.get_comment(CommentType::Eol, &at(&p, 0x1008)).as_deref(), Some("Encoded FDE count"));
        assert_eq!(p.get_comment(CommentType::Plate, &at(&p, 0x100c)).as_deref(), Some("Frame Description Entry Table"));

        // the pointer refers to .eh_frame; the table to the code (indirect) and to the FDEs
        assert_eq!(p.references_from(&at(&p, 0x1004))[0].to_address(), at(&p, 0x1100));
        assert_eq!(p.references_from(&at(&p, 0x100c))[0].to_address(), at(&p, 0x2000));
        assert_eq!(p.references_from(&at(&p, 0x1010))[0].to_address(), at(&p, 0x1100));
        assert_eq!(p.references_from(&at(&p, 0x1014))[0].to_address(), at(&p, 0x2010));
        assert_eq!(p.references_from(&at(&p, 0x1018))[0].to_address(), at(&p, 0x1118));
    }

    #[test]
    fn no_header_block_or_a_cancelled_monitor_has_no_fdes() {
        let Some(p) = x86_program("no_header_block_or_a_cancelled_monitor_has_no_fdes", &[Block { name: ".text", start: 0x1000, bytes: &[0; 8], execute: true }]) else {
            return;
        };
        assert_eq!(EhFrameHeaderSection::new(&p).analyze(&DummyMonitor).unwrap(), 0);
        let Some(q) = eh_frame_hdr("a_cancelled_monitor") else { return };
        assert_eq!(EhFrameHeaderSection::new(&q).analyze(&CancelledMonitor).unwrap(), 0);
        assert!(q.defined_data_at(&at(&q, 0x1000)).is_none());
    }

    #[test]
    fn a_header_without_fdes_has_no_table() {
        let Some(p) = x86_program(
            "a_header_without_fdes_has_no_table",
            &[Block { name: ".eh_frame_hdr", start: 0x1000, bytes: &[1, 0xff, 0xff, 0xff], execute: false }],
        ) else {
            return;
        };
        // the pointer and count encodings are omitted: nothing to decode, nothing to count
        assert_eq!(EhFrameHeaderSection::new(&p).analyze(&DummyMonitor).unwrap(), 0);
        assert_eq!(p.defined_data_at(&at(&p, 0x1000)).unwrap().data_type().get_name(), "eh_frame_hdr");
    }
}
