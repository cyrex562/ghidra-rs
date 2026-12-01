//! Ported from
//! `ghidra.app.plugin.exceptionhandlers.gcc.structures.gccexcepttable.LSDATable`.
//!
//! The Language Specific Data Area (LSDA) serves as a reference to the runtime for how to respond
//! to an exception. Each function that handles an exception (that is, has a 'catch' block) has an
//! LSDA, and each exception-prone fragment has a record within the LSDA. The runtime will walk up
//! the call stack as part of the Unwind routines, asking the LSDA if a function knows how to
//! handle the thrown exception; the default handler typically terminates the program.
//!
//! Unwind uses the personality function and the LSDA -- the return value tells Unwind whether the
//! function can handle the exception or not.
//!
//! The LSDA is comprised of:
//!
//! * A header that describes the bounds of exception handling support and encoding modes for
//!   values found later in the LSDA table
//! * A call site table that describes each location a 'throws' occurs and where a corresponding
//!   catch block resides, and the actions to take.
//! * An action table, that describes what the runtime needs to do during unwind
//!
//! The structures modeled here are described in detail in the C++ ABI.
//!
//! # Divergences from the Java
//!
//! Java's `create` first attaches the table to the region (`region.setLSDATable(this)`) and the
//! parts it builds look the header up through the region. Here the parts are given the header
//! they need, and the table is attached to the region when `create` ends, whether it ended in
//! success or in an error, so an error part-way leaves the region with the parts built before it
//! (as Java does).

use std::sync::Arc;

use crate::app::cmd::comments::SetCommentCmd;
use crate::app::plugin::exceptionhandlers::gcc::sections::cie_source::{address_add, EhResult};
use crate::app::plugin::exceptionhandlers::gcc::structures::eh_frame::ExceptionHandlerFrameException;
use crate::app::plugin::exceptionhandlers::gcc::structures::gccexcepttable::{
    LSDAActionRecord, LSDAActionTable, LSDACallSiteTable, LSDAHeader, LSDATypeTable,
};
use crate::app::plugin::exceptionhandlers::gcc::RegionDescriptor;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::listing::CommentType;
use crate::util::task::TaskMonitor;

/// A Language Specific Data Area.
///
/// Port of `class LSDATable`.
#[derive(Debug, Clone, Default)]
pub struct LSDATable {
    header: Option<LSDAHeader>,
    call_site_table: Option<Arc<LSDACallSiteTable>>,
    action_table: Option<Arc<LSDAActionTable>>,
    type_table: Option<Arc<LSDATypeTable>>,
}

impl LSDATable {
    /// Constructor for an LSDA exception table.
    ///
    /// Note: [`create`](Self::create) must be called after constructing an `LSDATable` to
    /// associate it with an address before any of its getters are called.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a LSDA Table from the bytes at `table_addr`. Parses the header, call site table,
    /// action table, and type table, and attaches the table to `region`.
    ///
    /// Note: this method must get called before any of the getters.
    ///
    /// # Errors
    /// [`MemoryAccessException`](crate::program::model::mem::MemoryAccessException) if memory
    /// couldn't be accessed for the LSDA table.
    pub fn create(
        mut self,
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
        table_addr: &Address,
        region: &mut RegionDescriptor,
    ) -> EhResult<()> {
        let result = self.create_parts(program, monitor, table_addr, region);
        region.set_lsda_table(Arc::new(self));
        result
    }

    fn create_parts(
        &mut self,
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
        table_addr: &Address,
        region: &RegionDescriptor,
    ) -> EhResult<()> {
        let base_address = table_addr.clone();

        let mut header = LSDAHeader::new();
        let created = header.create(program, monitor, region, table_addr);
        let header = self.header.insert(header);
        created?;

        let mut table_addr = header.get_next_address().cloned();

        let mut call_site_table = LSDACallSiteTable::new();
        let created = match &table_addr {
            Some(addr) => call_site_table.create(program, monitor, region, header, addr),
            None => Ok(()),
        };
        let call_site_table = self.call_site_table.insert(Arc::new(call_site_table));
        created?;

        table_addr = call_site_table.get_next_address().cloned();

        let mut max_action_offset = 0;
        let mut generate_action_table = false;
        for cs in call_site_table.get_call_site_records() {
            max_action_offset = max_action_offset.max(cs.get_action_offset());
            if i64::from(cs.get_action_offset()) != LSDAActionRecord::NO_ACTION {
                generate_action_table = true;
            }
        }

        if generate_action_table {
            let action_start = table_addr
                .clone()
                .ok_or_else(|| ExceptionHandlerFrameException::with_message("the call site table has no end address"))?;
            let max_table_addr = address_add(&action_start, i64::from(max_action_offset))?;

            let mut action_table = LSDAActionTable::new();
            let created = action_table.create(program, monitor, &action_start, &max_table_addr);
            let action_table = self.action_table.insert(Arc::new(action_table));
            created?;

            table_addr = action_table.get_next_address().cloned();
        }

        if header.get_ttype_encoding() != LSDAHeader::OMITTED_ENCODING_TYPE {
            // NOTICE: This builds from the bottom (TTypeBaseAddress) to top (tableAddr)
            if let Some(ttype_base_address) = header.get_ttype_base_address() {
                let mut type_table = LSDATypeTable::new();
                let created = type_table.create(program, monitor, header.get_ttype_encoding(), ttype_base_address, table_addr.as_ref());
                self.type_table = Some(Arc::new(type_table));
                created?;
            }
        }

        SetCommentCmd::new(base_address, CommentType::Plate, Some("Language-Specific Data Area")).apply(program);
        Ok(())
    }

    /// The LSDA header.
    pub fn get_header(&self) -> Option<&LSDAHeader> {
        self.header.as_ref()
    }

    /// The call site table for this LSDA.
    pub fn get_call_site_table(&self) -> Option<Arc<LSDACallSiteTable>> {
        self.call_site_table.clone()
    }

    /// The action table for this LSDA.
    pub fn get_action_table(&self) -> Option<Arc<LSDAActionTable>> {
        self.action_table.clone()
    }

    /// The type table for this LSDA.
    pub fn get_type_table(&self) -> Option<Arc<LSDATypeTable>> {
        self.type_table.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
    use crate::program::model::address::AddressRange;
    use crate::util::task::DummyMonitor;

    /// A function at 0x2000..0x20ff and its LSDA at 0x1000: LPStart omitted (0xff), TType udata4
    /// (0x03) with offset 0x11 (+2 for the bytes before the field: the type table ends at
    /// 0x1013), call site encoding uleb128, a call site table of 4 bytes holding one record
    /// (position 0x10, length 4, landing pad 0x40, action 1), then the action table (type filter
    /// 1, no next action) and a type table of two entries.
    ///
    /// ```text
    /// 1000: ff 03 11 01 04     header (5 bytes, offset field at 0x1002)
    /// 1005: 10 04 40 01        call site record
    /// 1009: 01 00              action record
    /// 100b: 00                 alignment pad
    /// 100c: 00 00 00 00        type entry 2 (null)
    /// 1010: 00 30 00 00        type entry 1 (0x3000)
    /// ```
    fn program(test: &str) -> Option<ProgramDB> {
        let mut bytes = vec![0u8; 0x20];
        bytes[..5].copy_from_slice(&[0xff, 0x03, 0x11, 0x01, 0x04]);
        bytes[5..9].copy_from_slice(&[0x10, 0x04, 0x40, 0x01]);
        bytes[9..11].copy_from_slice(&[0x01, 0x00]);
        bytes[0x10..0x14].copy_from_slice(&0x3000u32.to_le_bytes());
        x86_program(
            test,
            &[
                Block { name: ".gcc_except_table", start: 0x1000, bytes: &bytes, execute: false },
                Block { name: ".text", start: 0x2000, bytes: &[0x90; 0x100], execute: true },
                Block { name: ".data", start: 0x3000, bytes: &[0; 0x20], execute: false },
            ],
        )
    }

    fn region(p: &ProgramDB) -> RegionDescriptor {
        let mut region = RegionDescriptor::new(at(p, 0x1000));
        region.set_ip_range(AddressRange::new(at(p, 0x2000), at(p, 0x20ff)));
        region
    }

    #[test]
    fn a_table_has_a_header_call_sites_actions_and_types() {
        let Some(p) = program("a_table_has_a_header_call_sites_actions_and_types") else { return };
        let mut region = region(&p);
        LSDATable::new().create(&p, &DummyMonitor, &at(&p, 0x1000), &mut region).unwrap();

        let table = region.get_lsda_table().expect("attached to the region");
        let header = table.get_header().unwrap();
        // the TType offset 0x11 is from the start of the header's fields counted so far
        assert_eq!(header.get_ttype_offset(), 0x11 + 2);
        assert_eq!(header.get_ttype_base_address(), Some(&at(&p, 0x1013)));

        let call_sites = region.get_call_site_table().unwrap();
        assert_eq!(call_sites.get_call_site_records().len(), 1);
        assert_eq!(call_sites.get_call_site_records()[0].get_landing_pad(), Some(&at(&p, 0x2040)));

        // the action table starts where the call site table ends and runs to the action offset
        let actions = region.get_action_table().unwrap();
        assert_eq!(actions.get_address(), Some(&at(&p, 0x1009)));
        // the records start at or before the offset of the last action (1)
        assert_eq!(actions.get_action_records().len(), 1);
        assert_eq!(actions.get_action_record_at_offset(1).unwrap().get_action_type_filter(), 1);

        assert_eq!(p.get_comment(CommentType::Plate, &at(&p, 0x1000)).as_deref(), Some("Language-Specific Data Area"));
        let types = region.get_type_table().unwrap();
        assert_eq!(types.get_type_info_address(1), Some(&at(&p, 0x3000)));
        assert_eq!(types.get_type_info_address(2), Some(&at(&p, 0)));
        assert_eq!(types.get_type_info_address(3), None);
        let pad = p.defined_data_at(&at(&p, 0x100b)).unwrap();
        assert_eq!((pad.length(), pad.data_type().get_name().as_str()), (1, "byte[1]"));
    }

    #[test]
    fn a_table_without_call_sites_has_no_action_table() {
        let Some(p) = x86_program(
            "a_table_without_call_sites_has_no_action_table",
            &[Block { name: ".gcc_except_table", start: 0x1000, bytes: &[0xff, 0xff, 0x01, 0x00, 0, 0, 0, 0], execute: false }],
        ) else {
            return;
        };
        let mut region = region(&p);
        LSDATable::new().create(&p, &DummyMonitor, &at(&p, 0x1000), &mut region).unwrap();
        assert!(region.get_call_site_table().unwrap().get_call_site_records().is_empty());
        assert!(region.get_action_table().is_none());
    }

    #[test]
    fn an_error_part_way_leaves_the_parts_built_before_it() {
        // the call site table is 4 bytes long but the block ends two bytes in
        let Some(p) = x86_program(
            "an_error_part_way_leaves_the_parts_built_before_it",
            &[Block { name: ".gcc_except_table", start: 0x1000, bytes: &[0xff, 0xff, 0x01, 0x04, 0x10, 0x04], execute: false }],
        ) else {
            return;
        };
        let mut region = region(&p);
        assert!(LSDATable::new().create(&p, &DummyMonitor, &at(&p, 0x1000), &mut region).is_err());
        let table = region.get_lsda_table().expect("attached even though it failed");
        assert!(table.get_header().is_some());
        assert!(region.get_call_site_table().is_some());
        assert!(region.get_call_site_table().unwrap().get_call_site_records().is_empty());
    }
}
