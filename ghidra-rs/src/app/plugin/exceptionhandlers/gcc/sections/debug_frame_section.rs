//! Ported from `ghidra.app.plugin.exceptionhandlers.gcc.sections.DebugFrameSection`.
//!
//! Parses the exception handling structures within a `.debug_frame` memory section, which
//! contains call frame debugging information.

use std::sync::Arc;

use crate::app::plugin::exceptionhandlers::gcc::sections::abstract_frame_section::AbstractFrameSectionBase;
use crate::app::plugin::exceptionhandlers::gcc::sections::cie_source::{CieSource, CieSourceError, EhResult};
use crate::app::plugin::exceptionhandlers::gcc::structures::eh_frame::{Cie, FrameDescriptionEntry};
use crate::app::plugin::exceptionhandlers::gcc::RegionDescriptor;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::listing::Program;
use crate::program::model::mem::MemoryBlock;
use crate::util::task::TaskMonitor;

/// The `.debug_frame` sections: CIEs, each followed by the FDEs that use it.
///
/// Port of `class DebugFrameSection extends AbstractFrameSection`.
pub struct DebugFrameSection<'a> {
    base: AbstractFrameSectionBase<'a>,
}

impl<'a> DebugFrameSection<'a> {
    /// `DEBUG_FRAME_BLOCK_NAME`.
    pub const DEBUG_FRAME_BLOCK_NAME: &'static str = ".debug_frame";

    /// Constructor for a debug frame section: `monitor` is for indicating progress or allowing a
    /// task to be cancelled and `program` is the program containing this debug frame section.
    pub fn new(monitor: &'a dyn TaskMonitor, program: &'a ProgramDB) -> Self {
        DebugFrameSection { base: AbstractFrameSectionBase::new(monitor, program) }
    }

    /// Analyzes and annotates the debug frame section: answers the region descriptors that
    /// compose it, of every block whose name starts with `.debug_frame`.
    ///
    /// # Errors
    /// [`MemoryAccessException`](crate::program::model::mem::MemoryAccessException) if memory
    /// couldn't be read/written while processing the section;
    /// [`CieSourceError::AddressOutOfBounds`] if one or more expected addresses weren't in the
    /// program; [`ExceptionHandlerFrameException`](crate::app::plugin::exceptionhandlers::gcc::ExceptionHandlerFrameException)
    /// if the FDE table can't be decoded; [`CieSourceError::Cancelled`] if the monitor was
    /// cancelled.
    pub fn analyze(&mut self) -> EhResult<Vec<RegionDescriptor>> {
        let mut descriptors = Vec::new();

        let blocks = Program::get_memory(self.base.program).map(|memory| memory.get_blocks()).unwrap_or_default();

        let monitor = self.base.monitor;
        monitor.set_maximum(blocks.len() as i64);

        for block in &blocks {
            monitor.check_cancelled()?;
            monitor.increment_progress(1);
            if block.get_name().starts_with(Self::DEBUG_FRAME_BLOCK_NAME) {
                descriptors.extend(self.analyze_section(block.as_ref())?);
            }
        }

        Ok(descriptors)
    }

    fn analyze_section(&mut self, cur_mem_block: &dyn MemoryBlock) -> EhResult<Vec<RegionDescriptor>> {
        let monitor = self.base.monitor;
        let program = self.base.program;
        monitor.set_message(&format!("Analyzing {} section", cur_mem_block.get_name()));
        monitor.set_show_progress_value(true);
        monitor.set_indeterminate(false);

        let start_addr = cur_mem_block.get_start();
        let end = cur_mem_block.get_end();
        let mut cur_address = Some(start_addr.clone());

        let mut regions = Vec::new();

        monitor.set_maximum(end.subtract(&start_addr));

        while let Some(address) = cur_address.clone().filter(|address| *address < end) {
            if monitor.is_cancelled() {
                return Ok(regions);
            }

            // Get the Common Information Entry
            let cie = self.get_cie(&address)?;

            // Check for the end of the frame record.
            if cie.is_end_of_frame() {
                break;
            }

            cur_address = cie.get_next_address().cloned();

            // Add each Frame Description Entry (FDE) for the current CIE.
            let mut new_regions: Vec<RegionDescriptor> = Vec::new();

            while let Some(fde_address) = cur_address.clone().filter(|address| *address < end) {
                monitor.set_progress(fde_address.subtract(&start_addr));

                let mut fde = FrameDescriptionEntry::new();
                match fde.create(program, monitor, self, &fde_address) {
                    Ok(region) => {
                        if fde.is_end_of_frame() {
                            break;
                        }

                        if let Some(region) = region {
                            new_regions.push(region);
                            self.base.create_fde_comment(&fde_address);
                        }

                        cur_address = fde.get_next_address().cloned(); // This can be None.
                    }
                    Err(CieSourceError::ExceptionHandlerFrame(_)) => {
                        // May have run into another CIE.
                        cur_address = Some(fde_address);
                        break;
                    }
                    Err(other) => return Err(other),
                }
            }

            self.base.create_augmentation_data(&new_regions, &cie);

            regions.extend(new_regions);
        }
        Ok(regions)
    }
}

impl CieSource for DebugFrameSection<'_> {
    fn get_cie(&mut self, curr_address: &Address) -> EhResult<Arc<Cie>> {
        self.base.get_cie_or_create_if_missing(curr_address, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::address::AddressSetView as _;
    use crate::app::plugin::core::analysis::test_support::{at, disassemble, x86_program, Block, CancelledMonitor};
    use crate::program::model::address::AddressRange;
    use crate::program::model::listing::CommentType;
    use crate::util::task::DummyMonitor;

    /// A `.debug_frame` at 0x1000: a CIE (length 0x10, id 0xffffffff, version 1, no
    /// augmentation, code align 1, data align -8, return column 16, seven padding bytes) and an
    /// FDE (length 0x1c, the CIE pointer, which is the absolute address 0x1000 in a debug frame,
    /// pc begin 0x2000 and range 0x10 as pointer-size values, and eight bytes of instructions).
    fn debug_frame(test: &str) -> Option<ProgramDB> {
        let mut bytes = vec![0x10, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1, 0, 1, 0x78, 0x10, 0, 0, 0, 0, 0, 0, 0];
        // FDE at 0x1014: length 0x14, CIE pointer (absolute) 0x1000, pc begin 0x2000 (qword, as the
        // absptr decoder reads a pointer), range 0x10 (qword whose upper half is 0)
        bytes.extend(0x1cu32.to_le_bytes());
        bytes.extend(0x1000u32.to_le_bytes());
        bytes.extend(0x2000u64.to_le_bytes());
        bytes.extend(0x10u64.to_le_bytes());
        // the call frame instructions, then the terminator
        bytes.extend([0; 8]);
        bytes.extend([0; 4]);
        x86_program(
            test,
            &[
                Block { name: ".debug_frame", start: 0x1000, bytes: &bytes, execute: false },
                Block { name: ".text", start: 0x2000, bytes: &[0x90; 0x10], execute: true },
            ],
        )
    }

    #[test]
    fn a_debug_frame_cie_is_looked_up_as_in_the_debug_frame() {
        let Some(p) = debug_frame("a_debug_frame_cie_is_looked_up_as_in_the_debug_frame") else { return };
        let mut section = DebugFrameSection::new(&DummyMonitor, &p);
        let cie = section.get_cie(&at(&p, 0x1000)).unwrap();
        assert!(cie.is_in_debug_frame());
        assert_eq!(cie.get_augmentation_string(), Some(""));
        assert_eq!(p.get_comment(CommentType::Plate, &at(&p, 0x1000)).as_deref(), Some("Common Information Entry"));
    }

    #[test]
    fn only_blocks_named_debug_frame_are_analyzed() {
        let Some(p) = debug_frame("only_blocks_named_debug_frame_are_analyzed") else { return };
        disassemble(&p, 0x2000);
        let regions = DebugFrameSection::new(&DummyMonitor, &p).analyze().unwrap();
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0].get_range(), Some(AddressRange::new(at(&p, 0x2000), at(&p, 0x200f))));
        // no function (the release schedules disassembly at the FDE's start instead)
        assert!(p.get_function_store().read().unwrap().function_at(&at(&p, 0x2000)).is_none());
        let requests = p.take_deferred_analyses();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].name, "Disassemble");
        assert!(requests[0].set.contains(&at(&p, 0x2000)));
        assert_eq!(p.get_comment(CommentType::Plate, &at(&p, 0x1014)).as_deref(), Some("Frame Descriptor Entry"));
        // the FDE's CIE pointer is absolute in a debug frame
        let pointer = p.defined_data_at(&at(&p, 0x1018)).unwrap();
        assert_eq!(pointer.data_type().get_name(), "dword");
    }

    #[test]
    fn a_program_without_a_debug_frame_has_no_regions() {
        let Some(p) = x86_program("a_program_without_a_debug_frame_has_no_regions", &[Block { name: ".text", start: 0x1000, bytes: &[0; 8], execute: true }]) else {
            return;
        };
        assert!(DebugFrameSection::new(&DummyMonitor, &p).analyze().unwrap().is_empty());
    }

    #[test]
    fn a_cancelled_monitor_stops_the_analysis() {
        let Some(p) = debug_frame("a_cancelled_monitor_stops_the_analysis") else { return };
        let error = DebugFrameSection::new(&CancelledMonitor, &p).analyze().unwrap_err();
        assert!(matches!(error, CieSourceError::Cancelled(_)), "{error}");
    }
}
