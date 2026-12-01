//! Ported from `ghidra.app.plugin.exceptionhandlers.gcc.RegionDescriptor`.
//!
//! Holds information about a call frame: the exception-handling memory block it lives in, the
//! instruction-pointer range it protects, its LSDA table, and the FDE that describes it.
//!
//! # Divergences from the Java
//!
//! * **No `Address.NO_ADDRESS` sentinel.** The Java field defaults to `new
//!   AddressRangeImpl(Address.NO_ADDRESS, Address.NO_ADDRESS)`; the ported [`Address`] has no such
//!   sentinel, so `ip_range` defaults to `None` instead, and
//!   [`RegionDescriptor::get_range_start`]/[`RegionDescriptor::get_range_size`] answer
//!   `None`/`0` for the unset case rather than reporting a meaningless sentinel range.
//! * **The memory block is its start address.** Every use of `getEHMemoryBlock()` asks for
//!   `getStart()`, so the region records that address ([`RegionDescriptor::get_eh_memory_block_start`]).
//! * **`getLSDAAddress(Address)` keeps its unused parameter.** The Java getter declares an
//!   `Address addr` parameter it never reads -- every other getter on this class is zero-argument,
//!   so this is almost certainly a copy/paste mistake -- but this port preserves the signature
//!   faithfully rather than silently "fixing" the public API.
//! * **`getFrameDescriptorEntry()`/`getLSDATable()` return `Option`.** Java returns `null` when
//!   the field was never set (both start unset). The table and the entry are shared (`Arc`):
//!   a table is built by the FDE that creates the region and read by the analyzer afterwards.

use std::sync::Arc;

use crate::app::plugin::exceptionhandlers::gcc::structures::{
    FrameDescriptionEntry, LSDAActionTable, LSDACallSiteTable, LSDATable, LSDATypeTable,
};
use crate::program::model::address::{Address, AddressRange};

/// RegionDescriptor holds information about a call frame.
///
/// Port of `class RegionDescriptor`.
#[derive(Debug, Clone)]
pub struct RegionDescriptor {
    lsda_address: Option<Address>,
    lsda_table: Option<Arc<LSDATable>>,
    fde: Option<Arc<FrameDescriptionEntry>>,
    ip_range: Option<AddressRange>,
    eh_memory_start: Address,
}

impl RegionDescriptor {
    /// Constructor for a region descriptor in the exception handling memory block that starts at
    /// `eh_block_start`: `RegionDescriptor(MemoryBlock)`.
    pub fn new(eh_block_start: Address) -> Self {
        RegionDescriptor { lsda_address: None, lsda_table: None, fde: None, ip_range: None, eh_memory_start: eh_block_start }
    }

    /// Gets the start of the exception handling memory block associated with this region
    /// (`getEHMemoryBlock().getStart()`).
    pub fn get_eh_memory_block_start(&self) -> &Address {
        &self.eh_memory_start
    }

    /// Sets the address range of the IP (instructions) for this region: `setIPRange`.
    pub fn set_ip_range(&mut self, range: AddressRange) {
        self.ip_range = Some(range);
    }

    /// Gets the address range of the IP (instructions) for this region: `getRange`.
    pub fn get_range(&self) -> Option<AddressRange> {
        self.ip_range.clone()
    }

    /// Gets the start (minimum address) of the IP range for this region: `getRangeStart`.
    pub fn get_range_start(&self) -> Option<Address> {
        self.ip_range.as_ref().map(|range| range.min_address().clone())
    }

    /// Gets the size of the address range for the IP: `getRangeSize`.
    pub fn get_range_size(&self) -> u64 {
        self.ip_range.as_ref().map(|range| range.length()).unwrap_or(0)
    }

    /// Sets the address of the start of the LSDA: `setLSDAAddress`.
    pub fn set_lsda_address(&mut self, addr: Address) {
        self.lsda_address = Some(addr);
    }

    /// Gets the address of the start of the LSDA. `addr` is unused, matching the Java signature
    /// -- see the module docs. `getLSDAAddress(Address)`.
    pub fn get_lsda_address(&self, addr: &Address) -> Option<Address> {
        let _ = addr;
        self.lsda_address.clone()
    }

    /// Sets the LSDA table for this frame region: `setLSDATable`.
    pub fn set_lsda_table(&mut self, lsda_table: Arc<LSDATable>) {
        self.lsda_table = Some(lsda_table);
    }

    /// Gets the LSDA table for this frame region: `getLSDATable`.
    pub fn get_lsda_table(&self) -> Option<Arc<LSDATable>> {
        self.lsda_table.clone()
    }

    /// Gets the call site table for this region's frame: `getCallSiteTable`.
    pub fn get_call_site_table(&self) -> Option<Arc<LSDACallSiteTable>> {
        self.lsda_table.as_ref().and_then(|table| table.get_call_site_table())
    }

    /// Gets the action table for this region's frame, or `None` if it hasn't been set for this
    /// region: `getActionTable`.
    pub fn get_action_table(&self) -> Option<Arc<LSDAActionTable>> {
        self.lsda_table.as_ref().and_then(|table| table.get_action_table())
    }

    /// Gets the type table for this region's frame, or `None` if it hasn't been set for this
    /// region: `getTypeTable`.
    pub fn get_type_table(&self) -> Option<Arc<LSDATypeTable>> {
        self.lsda_table.as_ref().and_then(|table| table.get_type_table())
    }

    /// Sets the FDE associated with the region: `setFrameDescriptorEntry`.
    pub fn set_frame_descriptor_entry(&mut self, frame_description_entry: Arc<FrameDescriptionEntry>) {
        self.fde = Some(frame_description_entry);
    }

    /// Gets the FDE associated with this region: `getFrameDescriptorEntry`.
    pub fn get_frame_descriptor_entry(&self) -> Option<Arc<FrameDescriptionEntry>> {
        self.fde.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
    use crate::util::task::DummyMonitor;

    fn program(test: &str) -> Option<crate::program::database::program_db::ProgramDB> {
        x86_program(test, &[Block { name: ".gcc_except_table", start: 0x1000, bytes: &[0xff, 0xff, 0x01, 0x00, 0, 0, 0, 0], execute: false }])
    }

    #[test]
    fn a_new_region_has_only_its_block() {
        let Some(p) = program("a_new_region_has_only_its_block") else { return };
        let region = RegionDescriptor::new(at(&p, 0x1000));
        assert_eq!(region.get_eh_memory_block_start(), &at(&p, 0x1000));
        assert!(region.get_range().is_none());
        assert!(region.get_range_start().is_none());
        assert_eq!(region.get_range_size(), 0);
        assert!(region.get_lsda_address(&at(&p, 0)).is_none());
        assert!(region.get_lsda_table().is_none());
        assert!(region.get_call_site_table().is_none());
        assert!(region.get_action_table().is_none());
        assert!(region.get_type_table().is_none());
        assert!(region.get_frame_descriptor_entry().is_none());
    }

    #[test]
    fn the_range_and_the_lsda_address_are_kept() {
        let Some(p) = program("the_range_and_the_lsda_address_are_kept") else { return };
        let mut region = RegionDescriptor::new(at(&p, 0x1000));
        region.set_ip_range(AddressRange::new(at(&p, 0x2000), at(&p, 0x200f)));
        region.set_lsda_address(at(&p, 0x1004));
        assert_eq!(region.get_range_start(), Some(at(&p, 0x2000)));
        assert_eq!(region.get_range_size(), 16);
        assert_eq!(region.get_range(), Some(AddressRange::new(at(&p, 0x2000), at(&p, 0x200f))));
        // the argument is ignored
        assert_eq!(region.get_lsda_address(&at(&p, 0x9999)), Some(at(&p, 0x1004)));
    }

    #[test]
    fn the_tables_come_from_the_lsda_table() {
        let Some(p) = program("the_tables_come_from_the_lsda_table") else { return };
        let mut region = RegionDescriptor::new(at(&p, 0x1000));
        region.set_ip_range(AddressRange::new(at(&p, 0x2000), at(&p, 0x20ff)));
        LSDATable::new().create(&p, &DummyMonitor, &at(&p, 0x1000), &mut region).unwrap();
        assert!(region.get_lsda_table().is_some());
        assert!(region.get_call_site_table().is_some());
        // no call site has an action
        assert!(region.get_action_table().is_none());
    }
}
