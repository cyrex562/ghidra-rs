//! Ported from `ghidra.app.plugin.exceptionhandlers.gcc.sections.EhFrameSection`.
//!
//! Parses the call frame information exception handling structures within an `.eh_frame` memory
//! section.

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

/// The `.eh_frame` section: CIEs, each followed by the FDEs that use it.
///
/// Port of `class EhFrameSection extends AbstractFrameSection`.
pub struct EhFrameSection<'a> {
    base: AbstractFrameSectionBase<'a>,
}

impl<'a> EhFrameSection<'a> {
    /// `EH_FRAME_BLOCK_NAME`.
    pub const EH_FRAME_BLOCK_NAME: &'static str = ".eh_frame";

    /// Constructor for an eh frame section: `monitor` is for indicating progress or allowing a
    /// task to be cancelled and `program` is the program containing this eh frame section.
    pub fn new(monitor: &'a dyn TaskMonitor, program: &'a ProgramDB) -> Self {
        EhFrameSection { base: AbstractFrameSectionBase::new(monitor, program) }
    }

    /// Analyzes and annotates the eh frame section: answers the region descriptors for it, none
    /// when there is no `.eh_frame` block or the monitor is cancelled. `fde_table_count` is the
    /// number of exception handler FDEs (the `.eh_frame_hdr` table's).
    ///
    /// # Errors
    /// [`MemoryAccessException`](crate::program::model::mem::MemoryAccessException) if memory
    /// couldn't be read/written while processing the eh frame;
    /// [`CieSourceError::AddressOutOfBounds`] if one or more expected addresses weren't in the
    /// program; [`ExceptionHandlerFrameException`](crate::app::plugin::exceptionhandlers::gcc::ExceptionHandlerFrameException)
    /// if a problem was encountered determining eh frame data.
    pub fn analyze(&mut self, fde_table_count: i32) -> EhResult<Vec<RegionDescriptor>> {
        let _ = fde_table_count;
        let block = Program::get_memory(self.base.program).and_then(|memory| memory.get_block_by_name(Self::EH_FRAME_BLOCK_NAME));

        match block {
            Some(block) if !self.base.monitor.is_cancelled() => self.analyze_section(block.as_ref()),
            _ => Ok(Vec::new()),
        }
    }

    fn analyze_section(&mut self, cur_mem_block: &dyn MemoryBlock) -> EhResult<Vec<RegionDescriptor>> {
        let monitor = self.base.monitor;
        monitor.set_message(&format!("Analyzing {} section", cur_mem_block.get_name()));
        monitor.set_show_progress_value(true);
        monitor.set_indeterminate(false);
        let bytes_in_block = cur_mem_block.get_size();
        monitor.initialize(bytes_in_block as i64);

        let start_addr = cur_mem_block.get_start();
        let end = cur_mem_block.get_end();
        let program = self.base.program;

        let mut cur_address = Some(start_addr.clone());

        let mut regions: Vec<RegionDescriptor> = Vec::new();

        while let Some(address) = cur_address.clone().filter(|address| *address < end) {
            monitor.set_progress(address.subtract(&start_addr));

            // Get the Common Information Entry (CIE)
            let cie = self.get_cie(&address)?;

            // Check for the end of the frame record.
            if cie.is_end_of_frame() {
                break;
            }

            cur_address = cie.get_next_address().cloned();

            // Add each Frame Description Entry (FDE) for the current CIE.
            while let Some(fde_address) = cur_address.clone().filter(|address| *address < end) {
                monitor.set_progress(fde_address.subtract(&start_addr));

                let mut fde = FrameDescriptionEntry::new();
                match fde.create(program, monitor, self, &fde_address) {
                    Ok(region) => {
                        if fde.is_end_of_frame() {
                            break;
                        }

                        if let Some(region) = region {
                            regions.push(region);
                            self.base.create_fde_comment(&fde_address);
                            monitor.increment_progress(1);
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

            self.base.create_augmentation_data(&regions, &cie);
        }
        Ok(regions)
    }
}

impl CieSource for EhFrameSection<'_> {
    fn get_cie(&mut self, curr_address: &Address) -> EhResult<Arc<Cie>> {
        self.base.get_cie_or_create_if_missing(curr_address, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::address::AddressSetView as _;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block, CancelledMonitor, ZR_CIE};
    use crate::program::model::listing::CommentType;
    use crate::util::task::DummyMonitor;

    /// An `.eh_frame` at 0x1000: the `zR` CIE, then one FDE (length 0x14, CIE pointer 0x1c back to
    /// the CIE, pc begin = 0x2000 (pcrel sdata4 from 0x1020), range 0x10, augmentation length 0,
    /// three `DW_CFA_nop`s... padding) and the terminator.
    fn eh_frame(test: &str) -> Option<ProgramDB> {
        let mut bytes = ZR_CIE.to_vec();
        // FDE at 0x1018: length 0x14; CIE pointer at 0x101c = 0x1c (0x101c - 0x1c = 0x1000);
        // pc begin at 0x1020 = 0x2000 - 0x1020 = 0xfe0; range at 0x1024 = 0x10; aug length 0
        bytes.extend(0x14u32.to_le_bytes());
        bytes.extend(0x1cu32.to_le_bytes());
        bytes.extend(0x0fe0u32.to_le_bytes());
        bytes.extend(0x10u32.to_le_bytes());
        bytes.extend([0x00, 0x41, 0x0e, 0x10, 0x00, 0x00, 0x00, 0x00]);
        // terminator
        bytes.extend([0, 0, 0, 0]);
        x86_program(
            test,
            &[
                Block { name: ".eh_frame", start: 0x1000, bytes: &bytes, execute: false },
                Block { name: ".text", start: 0x2000, bytes: &[0x90; 0x10], execute: true },
            ],
        )
    }

    #[test]
    fn a_cie_and_its_fde_are_marked_up() {
        let Some(p) = eh_frame("a_cie_and_its_fde_are_marked_up") else { return };
        crate::app::plugin::core::analysis::test_support::disassemble(&p, 0x2000);
        let mut section = EhFrameSection::new(&DummyMonitor, &p);
        let regions = section.analyze(1).unwrap();
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0].get_range(), Some(crate::program::model::address::AddressRange::new(at(&p, 0x2000), at(&p, 0x200f))));
        assert_eq!(regions[0].get_eh_memory_block_start(), &at(&p, 0x1000));
        let fde = regions[0].get_frame_descriptor_entry().unwrap();
        assert!(fde.get_augmentation_ex_data_address().is_none());

        // the FDE: length, CIE pointer, pc begin, range (a dword: the instructions follow), and
        // the augmentation length and call frame instructions
        let layout: Vec<(i64, usize, String)> = (0x1018..0x1030)
            .filter_map(|offset| p.defined_data_at(&at(&p, offset)))
            .map(|d| (d.address().offset(), d.length(), d.data_type().get_name()))
            .collect();
        let expected: Vec<(i64, usize, String)> = [(0x1018, 4, "dword"), (0x101c, 4, "dword"), (0x1020, 4, "dword"), (0x1024, 4, "dword"), (0x1028, 1, "uleb128"), (0x1029, 7, "byte[7]")]
            .iter()
            .map(|&(a, l, n)| (a, l, n.to_string()))
            .collect();
        assert_eq!(layout, expected);

        // the terminator is marked as the end of the frame, the CIE and FDE are commented and
        // labelled, and no function is made where the FDE begins: the release (12.2) schedules
        // disassembly there when no function exists
        assert_eq!(p.get_comment(CommentType::Plate, &at(&p, 0x1030)).as_deref(), Some("END OF FRAME"));
        assert_eq!(p.get_comment(CommentType::Plate, &at(&p, 0x1000)).as_deref(), Some("Common Information Entry"));
        assert_eq!(p.get_comment(CommentType::Plate, &at(&p, 0x1018)).as_deref(), Some("Frame Descriptor Entry"));
        assert!(p.get_function_store().read().unwrap().function_at(&at(&p, 0x2000)).is_none());
        let requests = p.take_deferred_analyses();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].name, "Disassemble");
        assert_eq!(requests[0].priority, crate::app::services::analysis_priority::AnalysisPriority::format_analysis().priority());
        assert_eq!(requests[0].set.num_addresses(), 1);
        assert!(requests[0].set.contains(&at(&p, 0x2000)));
        let names: Vec<String> = [0x1000, 0x1018]
            .iter()
            .map(|&o| p.get_symbol_table().read().unwrap().stored_primary_symbol(&at(&p, o)).unwrap().unwrap().get_name().to_string())
            .collect();
        assert_eq!(names, ["cie_00001000", "fde_00001018"]);
    }

    #[test]
    fn the_fde_refers_to_its_cie_and_its_code() {
        use crate::program::model::symbol::Reference;
        let Some(p) = eh_frame("the_fde_refers_to_its_cie_and_its_code") else { return };
        EhFrameSection::new(&DummyMonitor, &p).analyze(1).unwrap();
        assert_eq!(p.references_from(&at(&p, 0x101c))[0].to_address(), at(&p, 0x1000));
        assert_eq!(p.references_from(&at(&p, 0x1020))[0].to_address(), at(&p, 0x2000));
    }

    #[test]
    fn no_eh_frame_block_or_a_cancelled_monitor_gives_no_regions() {
        let Some(p) = x86_program("no_eh_frame_block_or_a_cancelled_monitor_gives_no_regions", &[Block { name: ".text", start: 0x1000, bytes: &[0; 8], execute: true }]) else {
            return;
        };
        assert!(EhFrameSection::new(&DummyMonitor, &p).analyze(0).unwrap().is_empty());
        let Some(q) = eh_frame("a_cancelled_monitor") else { return };
        assert!(EhFrameSection::new(&CancelledMonitor, &q).analyze(1).unwrap().is_empty());
        assert!(q.defined_data_at(&at(&q, 0x1000)).is_none());
    }
}
