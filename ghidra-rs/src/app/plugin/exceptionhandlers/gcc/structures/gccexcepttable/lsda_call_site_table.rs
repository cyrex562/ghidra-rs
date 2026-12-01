//! Ported from
//! `ghidra.app.plugin.exceptionhandlers.gcc.structures.gccexcepttable.LSDACallSiteTable`.
//!
//! Defines the specific program regions that may throw an exception within the context of the
//! LSDA.

use crate::app::cmd::comments::SetCommentCmd;
use crate::app::plugin::exceptionhandlers::gcc::dwarf_decoder_factory::get_decoder;
use crate::app::plugin::exceptionhandlers::gcc::sections::cie_source::{address_add, EhResult};
use crate::app::plugin::exceptionhandlers::gcc::structures::eh_frame::ExceptionHandlerFrameException;
use crate::app::plugin::exceptionhandlers::gcc::structures::gccexcepttable::{LSDAHeader, LSDACallSiteRecord};
use crate::app::plugin::exceptionhandlers::gcc::RegionDescriptor;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressRange};
use crate::program::model::listing::CommentType;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

/// The call site records of an LSDA.
///
/// Port of `class LSDACallSiteTable extends GccAnalysisClass`.
#[derive(Debug, Clone, Default)]
pub struct LSDACallSiteTable {
    bounds: Option<AddressRange>,
    next_address: Option<Address>,
    records: Vec<LSDACallSiteRecord>,
}

impl LSDACallSiteTable {
    /// Constructor for a call site table.
    ///
    /// Note: [`create`](Self::create) must be called after constructing an `LSDACallSiteTable`
    /// to associate it with an address before any of its getters are called.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a LSDA Call Site Table from the bytes at `addr`: `header` is the LSDA header that
    /// says where the table ends and how its values are encoded, and `region` the region of the
    /// function whose body the call sites should lie in.
    ///
    /// Note: this method must get called before any of the getters. A table whose header gives it
    /// no length, or a cancelled monitor, creates nothing.
    ///
    /// # Errors
    /// [`MemoryAccessException`](crate::program::model::mem::MemoryAccessException) if memory
    /// couldn't be accessed for the call site table.
    pub fn create(
        &mut self,
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
        region: &RegionDescriptor,
        header: &LSDAHeader,
        addr: &Address,
    ) -> EhResult<()> {
        self.records.clear();

        if monitor.is_cancelled() {
            return Ok(());
        }

        if header.get_call_site_table_length() <= 0 {
            return Ok(());
        }
        let lp_start = header
            .get_lp_start_address()
            .ok_or_else(|| ExceptionHandlerFrameException::with_message("the LSDA header has no landing pad start"))?;

        let base_addr = addr.clone();
        monitor.set_message("Creating GCC LSDA Call Site Table ");

        SetCommentCmd::new(base_addr.clone(), CommentType::Plate, Some("(LSDA) Call Site Table")).apply(program);

        let limit = address_add(&base_addr, i64::from(header.get_call_site_table_length()) - 1)?;

        let call_site_decoder = get_decoder(header.get_call_site_table_encoding());

        let mut addr = addr.clone();
        loop {
            let mut rec = LSDACallSiteRecord::new();
            rec.create(program, monitor, &addr, &call_site_decoder, lp_start)?;

            Self::verify_call_site_record(region, &rec);

            let next = rec.get_next_address().cloned();
            self.records.push(rec);

            let Some(next) = next else {
                return Err(ExceptionHandlerFrameException::with_message("a call site record was not created").into());
            };
            addr = next;
            if limit.subtract(&addr) <= 0 {
                break;
            }
        }

        self.bounds = Some(AddressRange::new(base_addr.clone(), address_add(&base_addr, i64::from(header.get_call_site_table_length()))?));

        self.next_address = Some(addr);
        Ok(())
    }

    /// Gets the end address of this call site table.
    pub fn get_table_end_address(&self) -> Option<Address> {
        self.bounds.as_ref().map(|bounds| bounds.max_address().clone())
    }

    /// Gets the next address indicating the address after this call site table, or `None` if
    /// this table hasn't been created at any address yet.
    pub fn get_next_address(&self) -> Option<&Address> {
        self.next_address.as_ref()
    }

    /// Gets all of the call site records in this table (empty if no address has been established
    /// for this table).
    pub fn get_call_site_records(&self) -> &[LSDACallSiteRecord] {
        &self.records
    }

    /// Reports a call site or landing pad that the function body doesn't hold.
    fn verify_call_site_record(region: &RegionDescriptor, rec: &LSDACallSiteRecord) {
        let Some(body) = region.get_range() else {
            return;
        };

        let contains_call_site = rec.get_call_site().is_some_and(|call_site| {
            body.min_address() <= call_site.min_address() && body.max_address() >= call_site.max_address()
        });
        let contains_landing_pad = rec.get_landing_pad().is_some_and(|landing_pad| body.contains(landing_pad));

        if contains_call_site && contains_landing_pad {
            return;
        }
        if !contains_call_site {
            Msg::error("LSDACallSiteTable", &"Function body does not fully contain the call site area");
        }
        if !contains_landing_pad {
            Msg::error("LSDACallSiteTable", &"Function body does not contain the landing pad");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block, CancelledMonitor};
    use crate::util::task::DummyMonitor;

    /// An LSDA at 0x1000 whose header is LPStart omitted, no type table, call site encoding
    /// uleb128 with a table of two records (8 bytes), and the records: (0x10, 4, lp 0x40, action 1)
    /// and (0x20, 8, lp 0, action 0).
    fn program(test: &str) -> Option<ProgramDB> {
        let mut bytes = vec![0xff, 0xff, 0x01, 0x08];
        bytes.extend([0x10, 0x04, 0x40, 0x01, 0x20, 0x08, 0x00, 0x00]);
        x86_program(
            test,
            &[
                Block { name: ".gcc_except_table", start: 0x1000, bytes: &bytes, execute: false },
                Block { name: ".text", start: 0x2000, bytes: &[0x90; 0x100], execute: true },
            ],
        )
    }

    fn region(p: &ProgramDB) -> RegionDescriptor {
        let mut region = RegionDescriptor::new(at(p, 0x1000));
        region.set_ip_range(AddressRange::new(at(p, 0x2000), at(p, 0x20ff)));
        region
    }

    #[test]
    fn records_are_created_until_the_table_length() {
        let Some(p) = program("records_are_created_until_the_table_length") else { return };
        let region = region(&p);
        let mut header = LSDAHeader::new();
        header.create(&p, &DummyMonitor, &region, &at(&p, 0x1000)).unwrap();

        let mut table = LSDACallSiteTable::new();
        table.create(&p, &DummyMonitor, &region, &header, header.get_next_address().unwrap()).unwrap();
        let records = table.get_call_site_records();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].get_call_site(), Some(&AddressRange::new(at(&p, 0x2010), at(&p, 0x2013))));
        assert_eq!(records[0].get_action_offset(), 1);
        assert_eq!(records[1].get_call_site(), Some(&AddressRange::new(at(&p, 0x2020), at(&p, 0x2027))));
        assert_eq!(records[1].get_landing_pad(), Some(&at(&p, 0x2000)));
        assert_eq!(records[1].get_action_offset(), 0);
        assert_eq!(table.get_next_address(), Some(&at(&p, 0x100c)));
        assert_eq!(table.get_table_end_address(), Some(at(&p, 0x100c)));
        // the first record's plate comment replaces the table's, which sits at the same address
        assert_eq!(p.get_comment(CommentType::Plate, &at(&p, 0x1004)).as_deref(), Some("(LSDA) Call Site Record"));
    }

    #[test]
    fn a_header_with_no_table_creates_nothing() {
        let Some(p) = x86_program("a_header_with_no_table_creates_nothing", &[Block { name: ".gcc_except_table", start: 0x1000, bytes: &[0xff, 0xff, 0x01, 0x00, 0, 0], execute: false }]) else {
            return;
        };
        let region = region(&p);
        let mut header = LSDAHeader::new();
        header.create(&p, &DummyMonitor, &region, &at(&p, 0x1000)).unwrap();
        let mut table = LSDACallSiteTable::new();
        table.create(&p, &DummyMonitor, &region, &header, &at(&p, 0x1004)).unwrap();
        assert!(table.get_call_site_records().is_empty());
        assert!(table.get_next_address().is_none());
        assert!(table.get_table_end_address().is_none());
    }

    #[test]
    fn a_cancelled_monitor_creates_nothing() {
        let Some(p) = program("a_cancelled_monitor_creates_nothing") else { return };
        let region = region(&p);
        let mut header = LSDAHeader::new();
        header.create(&p, &DummyMonitor, &region, &at(&p, 0x1000)).unwrap();
        let mut table = LSDACallSiteTable::new();
        table.create(&p, &CancelledMonitor, &region, &header, &at(&p, 0x1004)).unwrap();
        assert!(table.get_call_site_records().is_empty());
    }
}
