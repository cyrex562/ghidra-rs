//! Ported from
//! `ghidra.app.plugin.exceptionhandlers.gcc.structures.gccexcepttable.LSDACallSiteRecord`.
//!
//! Defines the bounds of a try-catch region.
//!
//! # Divergences from the Java
//!
//! The record reads the landing pad start from the LSDA header, which Java reaches through
//! `region.getLSDATable().getHeader()`; [`LSDACallSiteRecord::create`] is given it.

use crate::app::cmd::comments::SetCommentCmd;
use crate::app::plugin::exceptionhandlers::gcc::gcc_analysis_class::{add_memory_reference, create_and_comment_data};
use crate::app::plugin::exceptionhandlers::gcc::gcc_analysis_utils::read_uleb128_info;
use crate::app::plugin::exceptionhandlers::gcc::sections::cie_source::{address_add, EhResult};
use crate::app::plugin::exceptionhandlers::gcc::{DwarfDecodeContext, DwarfEHDecoder};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressRange};
use crate::program::model::data::unsigned_leb128_data_type::UnsignedLeb128DataType;
use crate::program::model::listing::{CommentType, Program};
use crate::program::model::symbol::RefType;
use crate::util::task::TaskMonitor;

/// Defines the bounds of a try-catch region.
///
/// Port of `class LSDACallSiteRecord extends GccAnalysisClass`.
#[derive(Debug, Clone, Default)]
pub struct LSDACallSiteRecord {
    next_address: Option<Address>,

    call_site_position: i64,
    call_site_length: i64,

    landing_pad_offset: i64,
    action_offset: i32,

    call_site_range: Option<AddressRange>,
    landing_pad_addr: Option<Address>,
}

impl LSDACallSiteRecord {
    /// Constructor for a call site record.
    ///
    /// Note: [`create`](Self::create) must be called after constructing an `LSDACallSiteRecord`
    /// to associate it with an address before any of its getters are called.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates data for a call site record at the indicated address and creates a comment to
    /// identify it as a call site record. `lp_start` is the landing pad start of the LSDA header
    /// and `decoder` decodes the dwarf encoded fields.
    ///
    /// Note: this method must get called before any of the getters. A cancelled monitor creates
    /// nothing.
    ///
    /// # Errors
    /// [`MemoryAccessException`](crate::program::model::mem::MemoryAccessException) if memory
    /// couldn't be accessed for the call site record.
    pub fn create(
        &mut self,
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
        addr: &Address,
        decoder: &DwarfEHDecoder,
        lp_start: &Address,
    ) -> EhResult<()> {
        if monitor.is_cancelled() {
            return Ok(());
        }

        let base_addr = addr.clone();
        monitor.set_message("Creating LSDA Call Site Record");

        let call_site_data_addr = addr.clone();
        let mut addr = self.create_call_site_position(program, addr, decoder)?;
        addr = self.create_call_site_length(program, &addr, decoder)?;
        let lp_data_addr = addr.clone();
        addr = self.create_landing_pad(program, &addr, decoder)?;

        addr = self.create_action(program, &addr)?;

        let call_site_base_addr = address_add(lp_start, self.call_site_position)?;
        let call_site_extent_addr = address_add(&call_site_base_addr, self.call_site_length - 1)?;

        self.call_site_range = Some(AddressRange::new(call_site_base_addr.clone(), call_site_extent_addr));

        let landing_pad_addr = address_add(lp_start, self.landing_pad_offset)?;
        self.landing_pad_addr = Some(landing_pad_addr.clone());

        SetCommentCmd::new(base_addr, CommentType::Plate, Some("(LSDA) Call Site Record")).apply(program);

        let memory = Program::get_memory(program);
        if memory.as_ref().is_some_and(|memory| memory.contains(&call_site_base_addr)) {
            add_memory_reference(program, &call_site_data_addr, &call_site_base_addr, RefType::Data);
        }

        if memory.as_ref().is_some_and(|memory| memory.contains(&landing_pad_addr)) {
            add_memory_reference(program, &lp_data_addr, &landing_pad_addr, RefType::Data);
        }

        self.next_address = Some(addr);
        Ok(())
    }

    /// Decodes the value at `addr`, creates it as data with `comment` and answers the value and
    /// the address after it.
    fn create_encoded_value(
        program: &ProgramDB,
        addr: &Address,
        decoder: &DwarfEHDecoder,
        comment: &str,
    ) -> EhResult<(i64, Address)> {
        let mut ctx = DwarfDecodeContext::new(program, addr.clone());

        let value = decoder.decode(&mut ctx)?;

        let encoded_len = ctx.get_encoded_length();

        let encoded_dt = decoder.get_data_type(program)?;

        create_and_comment_data(program, addr, encoded_dt, comment, CommentType::Eol);

        Ok((value, address_add(addr, i64::from(encoded_len))?))
    }

    fn create_call_site_position(&mut self, program: &ProgramDB, addr: &Address, decoder: &DwarfEHDecoder) -> EhResult<Address> {
        let (value, next) = Self::create_encoded_value(program, addr, decoder, "(LSDA Call Site) IP Offset")?;
        self.call_site_position = value;
        Ok(next)
    }

    fn create_call_site_length(&mut self, program: &ProgramDB, addr: &Address, decoder: &DwarfEHDecoder) -> EhResult<Address> {
        let (value, next) = Self::create_encoded_value(program, addr, decoder, "(LSDA Call Site) IP Range Length")?;
        self.call_site_length = value;
        Ok(next)
    }

    fn create_landing_pad(&mut self, program: &ProgramDB, addr: &Address, decoder: &DwarfEHDecoder) -> EhResult<Address> {
        let (value, next) = Self::create_encoded_value(program, addr, decoder, "(LSDA Call Site) Landing Pad Address")?;
        self.landing_pad_offset = value;
        Ok(next)
    }

    fn create_action(&mut self, program: &ProgramDB, addr: &Address) -> EhResult<Address> {
        let mut comment = "(LSDA Call Site) Action Table Offset".to_string();

        let uleb128 = read_uleb128_info(program, addr)?;

        self.action_offset = uleb128.as_long() as i32;

        if self.action_offset == 0 {
            comment.push_str(" (No action -- cleanup)");
        }

        create_and_comment_data(program, addr, UnsignedLeb128DataType::data_type(), &comment, CommentType::Eol);
        address_add(addr, i64::from(uleb128.get_length()))
    }

    /// Gets the next address indicating the address after this call site record, or `None` if
    /// this record hasn't been created at any address yet.
    pub fn get_next_address(&self) -> Option<&Address> {
        self.next_address.as_ref()
    }

    /// Get the call site addresses which make up the `try`.
    pub fn get_call_site(&self) -> Option<&AddressRange> {
        self.call_site_range.as_ref()
    }

    /// Get the landing pad address which indicates the `catch` for this call site.
    pub fn get_landing_pad(&self) -> Option<&Address> {
        self.landing_pad_addr.as_ref()
    }

    /// Gets the offset of the landing pad address from the landing pad start.
    pub fn get_landing_pad_offset(&self) -> i64 {
        self.landing_pad_offset
    }

    /// Get the offset into the action table for the first action record to be caught.
    pub fn get_action_offset(&self) -> i32 {
        self.action_offset
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block, CancelledMonitor};
    use crate::app::plugin::exceptionhandlers::gcc::dwarf_decoder_factory::get_decoder;
    use crate::program::model::symbol::Reference;
    use crate::util::task::DummyMonitor;

    /// A call site (position 0x10, length 4, landing pad 0x40, action 1) in uleb128 encoding.
    fn program(test: &str, action: u8) -> Option<ProgramDB> {
        x86_program(
            test,
            &[
                Block { name: ".gcc_except_table", start: 0x1000, bytes: &[0x10, 0x04, 0x40, action, 0, 0], execute: false },
                Block { name: ".text", start: 0x2000, bytes: &[0x90; 0x100], execute: true },
            ],
        )
    }

    #[test]
    fn a_record_has_a_call_site_a_landing_pad_and_an_action() {
        let Some(p) = program("a_record_has_a_call_site_a_landing_pad_and_an_action", 1) else { return };
        let mut record = LSDACallSiteRecord::new();
        record.create(&p, &DummyMonitor, &at(&p, 0x1000), &get_decoder(0x01), &at(&p, 0x2000)).unwrap();

        assert_eq!(record.get_call_site(), Some(&AddressRange::new(at(&p, 0x2010), at(&p, 0x2013))));
        assert_eq!(record.get_landing_pad(), Some(&at(&p, 0x2040)));
        assert_eq!(record.get_landing_pad_offset(), 0x40);
        assert_eq!(record.get_action_offset(), 1);
        assert_eq!(record.get_next_address(), Some(&at(&p, 0x1004)));

        for offset in 0x1000..0x1004 {
            assert_eq!(p.defined_data_at(&at(&p, offset)).unwrap().data_type().get_name(), "uleb128", "{offset:#x}");
        }
        assert_eq!(p.get_comment(CommentType::Eol, &at(&p, 0x1003)).as_deref(), Some("(LSDA Call Site) Action Table Offset"));
        assert_eq!(p.get_comment(CommentType::Plate, &at(&p, 0x1000)).as_deref(), Some("(LSDA) Call Site Record"));
        // the first field refers to the call site, the third to the landing pad
        assert_eq!(p.references_from(&at(&p, 0x1000))[0].to_address(), at(&p, 0x2010));
        assert_eq!(p.references_from(&at(&p, 0x1002))[0].to_address(), at(&p, 0x2040));
        assert!(p.references_from(&at(&p, 0x1001)).is_empty());
    }

    #[test]
    fn no_action_is_a_cleanup() {
        let Some(p) = program("no_action_is_a_cleanup", 0) else { return };
        let mut record = LSDACallSiteRecord::new();
        record.create(&p, &DummyMonitor, &at(&p, 0x1000), &get_decoder(0x01), &at(&p, 0x2000)).unwrap();
        assert_eq!(record.get_action_offset(), 0);
        assert_eq!(p.get_comment(CommentType::Eol, &at(&p, 0x1003)).as_deref(), Some("(LSDA Call Site) Action Table Offset (No action -- cleanup)"));
    }

    #[test]
    fn a_cancelled_monitor_creates_nothing() {
        let Some(p) = program("a_cancelled_monitor_creates_nothing", 1) else { return };
        let mut record = LSDACallSiteRecord::new();
        record.create(&p, &CancelledMonitor, &at(&p, 0x1000), &get_decoder(0x01), &at(&p, 0x2000)).unwrap();
        assert!(record.get_next_address().is_none());
        assert!(p.defined_data_at(&at(&p, 0x1000)).is_none());
    }
}
