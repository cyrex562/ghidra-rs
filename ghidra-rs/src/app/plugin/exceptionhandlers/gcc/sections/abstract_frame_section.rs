//! Ported from `ghidra.app.plugin.exceptionhandlers.gcc.sections.AbstractFrameSection`.
//!
//! The part the sections that parse call frame information exception handling structures share:
//! the program and monitor they work on, the lookup of the common information entries (CIEs)
//! they have created, and the marking up of CIEs, FDEs and their augmentation data.
//!
//! # Rust shape
//!
//! `AbstractFrameSection` is an abstract class with instance state (monitor, program, a CIE map)
//! and two subclasses ([`EhFrameSection`](super::EhFrameSection) and
//! [`DebugFrameSection`](super::DebugFrameSection)), so the state and the methods that use only
//! it are [`AbstractFrameSectionBase`], which each section holds. The one thing a subclass
//! decides, which `Cie` lookup (`getCie`) is for the debug frame or not, is its
//! [`CieSource`](super::CieSource) implementation.

use std::collections::HashMap;
use std::sync::Arc;

use crate::app::cmd::comments::SetCommentCmd;
use crate::app::cmd::data::CreateArrayCmd;
use crate::app::plugin::exceptionhandlers::gcc::gcc_analysis_class::{address_to_string, label_address};
use crate::app::plugin::exceptionhandlers::gcc::sections::cie_source::EhResult;
use crate::app::plugin::exceptionhandlers::gcc::structures::eh_frame::Cie;
use crate::app::plugin::exceptionhandlers::gcc::RegionDescriptor;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::byte_data_type::ByteDataType;
use crate::program::model::listing::{CommentType, Program};
use crate::program::model::symbol::SymbolTable;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

/// The state and shared behaviour of the frame sections: a monitor, the program, and the CIEs
/// created so far by address.
///
/// Port of `abstract class AbstractFrameSection`.
pub struct AbstractFrameSectionBase<'a> {
    pub(crate) monitor: &'a dyn TaskMonitor,
    pub(crate) program: &'a ProgramDB,
    cie_map: HashMap<Address, Arc<Cie>>,
}

impl<'a> AbstractFrameSectionBase<'a> {
    /// Constructor for an individual frame section: `monitor` is for indicating progress or
    /// allowing a task to be cancelled and `program` is the program containing the section.
    pub fn new(monitor: &'a dyn TaskMonitor, program: &'a ProgramDB) -> Self {
        AbstractFrameSectionBase { monitor, program, cie_map: HashMap::new() }
    }

    /// Creates data structures for the specified Common Information Entry (CIE) and its Frame
    /// Description Entries (FDEs) as indicated by the regions: `createAugmentationData`.
    ///
    /// The augmentation data extends from the FDE's call frame augmentation data address, in
    /// steps of the CIE's code alignment, up to the next symbol or the end of the block.
    pub fn create_augmentation_data(&self, regions: &[RegionDescriptor], cie: &Cie) {
        for region in regions {
            let Some(frame) = region.get_frame_descriptor_entry() else {
                continue;
            };
            let Some(aug_data_ex_addr) = frame.get_augmentation_ex_data_address() else {
                continue;
            };
            let mut addr = aug_data_ex_addr.clone();

            let Some(block) = Program::get_memory(self.program).and_then(|memory| memory.get_block(aug_data_ex_addr)) else {
                continue;
            };

            let alignment = cie.get_code_alignment();
            if alignment <= 0 {
                // Java would not advance and never leave its loop
                continue;
            }
            let mut len = 0;
            loop {
                len += alignment;
                match addr.add(i64::from(alignment)) {
                    Ok(next) => addr = next,
                    Err(_) => break,
                }
                let has_symbol = self
                    .program
                    .get_symbol_table()
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .get_primary_symbol(&addr)
                    .ok()
                    .flatten()
                    .is_some();
                if has_symbol || !block.contains(&addr) {
                    break;
                }
            }

            if len > 0 {
                CreateArrayCmd::new(aug_data_ex_addr.clone(), len, ByteDataType::data_type(), 1).apply(self.program);
            }
        }
    }

    /// Creates the data for a common information entry (CIE) at the address and puts a label and
    /// comment on it; `is_in_debug_frame` indicates the frame containing this CIE is a debug
    /// frame: `createCie`.
    ///
    /// # Errors
    /// [`MemoryAccessException`](crate::program::model::mem::MemoryAccessException) if memory for
    /// the CIE couldn't be read; [`ExceptionHandlerFrameException`](crate::app::plugin::exceptionhandlers::gcc::ExceptionHandlerFrameException)
    /// if a problem was encountered.
    pub fn create_cie(&self, cur_address: &Address, is_in_debug_frame: bool) -> EhResult<Cie> {
        let mut cie = Cie::new(is_in_debug_frame);
        cie.create(self.program, self.monitor, cur_address)?;
        if cie.is_end_of_frame() {
            return Ok(cie);
        }
        self.create_cie_label(cur_address);
        self.create_cie_comment(cur_address);
        Ok(cie)
    }

    /// Retrieves the CIE created at the address, and creates a new one if there is none:
    /// `getCieOrCreateIfMissing`.
    ///
    /// # Errors
    /// As [`create_cie`](Self::create_cie).
    pub fn get_cie_or_create_if_missing(&mut self, cur_address: &Address, is_in_debug_frame: bool) -> EhResult<Arc<Cie>> {
        if let Some(cie) = self.cie_map.get(cur_address) {
            return Ok(Arc::clone(cie));
        }
        let cie = Arc::new(self.create_cie(cur_address, is_in_debug_frame)?);
        self.cie_map.insert(cur_address.clone(), Arc::clone(&cie));
        Ok(cie)
    }

    /// Creates a label indicating there is an CIE at the address: `createCieLabel`.
    pub fn create_cie_label(&self, cur_address: &Address) {
        let cie_label = format!("cie_{}", address_to_string(self.program, cur_address));
        if let Err(message) = label_address(self.program, cur_address, &cie_label) {
            // Output message and keep going even though couldn't create the label.
            Msg::info("AbstractFrameSection", &format!("Unable to label CIE -- {message}"));
        }
    }

    /// Creates a comment indicating there is an CIE at the address: `createCieComment`.
    pub fn create_cie_comment(&self, cur_address: &Address) {
        self.create_plate_comment(cur_address, "Common Information Entry");
    }

    /// Creates a comment indicating there is an FDE at the address: `createFdeComment`.
    pub fn create_fde_comment(&self, cur_address: &Address) {
        self.create_plate_comment(cur_address, "Frame Descriptor Entry");
    }

    fn create_plate_comment(&self, cur_address: &Address, fde_comment: &str) {
        SetCommentCmd::new(cur_address.clone(), CommentType::Plate, Some(fde_comment)).apply(self.program);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block, ZR_CIE};
    use crate::program::model::symbol::Symbol;
    use crate::util::task::DummyMonitor;

    #[test]
    fn a_cie_is_created_labelled_and_commented_once() {
        let Some(p) = x86_program("a_cie_is_created_labelled_and_commented_once", &[Block { name: ".eh_frame", start: 0x1000, bytes: &ZR_CIE, execute: false }]) else {
            return;
        };
        let mut base = AbstractFrameSectionBase::new(&DummyMonitor, &p);
        let cie = base.get_cie_or_create_if_missing(&at(&p, 0x1000), false).unwrap();
        assert_eq!(cie.get_augmentation_string(), Some("zR"));
        assert_eq!(p.get_comment(CommentType::Plate, &at(&p, 0x1000)).as_deref(), Some("Common Information Entry"));
        assert_eq!(
            p.get_symbol_table().read().unwrap().stored_primary_symbol(&at(&p, 0x1000)).unwrap().unwrap().get_name(),
            "cie_00001000"
        );

        // the second lookup is the same entry, not a new one
        let again = base.get_cie_or_create_if_missing(&at(&p, 0x1000), false).unwrap();
        assert!(Arc::ptr_eq(&cie, &again));
    }

    #[test]
    fn the_end_of_the_frame_is_not_labelled() {
        let Some(p) = x86_program("the_end_of_the_frame_is_not_labelled", &[Block { name: ".eh_frame", start: 0x1000, bytes: &[0; 8], execute: false }]) else {
            return;
        };
        let base = AbstractFrameSectionBase::new(&DummyMonitor, &p);
        let cie = base.create_cie(&at(&p, 0x1000), false).unwrap();
        assert!(cie.is_end_of_frame());
        assert_eq!(p.get_comment(CommentType::Plate, &at(&p, 0x1000)).as_deref(), Some("END OF FRAME"));
        assert!(p.get_symbol_table().read().unwrap().stored_primary_symbol(&at(&p, 0x1000)).unwrap().is_none());
    }

    #[test]
    fn an_existing_label_is_renamed() {
        let Some(p) = x86_program("an_existing_label_is_renamed", &[Block { name: ".eh_frame", start: 0x1000, bytes: &ZR_CIE, execute: false }]) else {
            return;
        };
        crate::app::plugin::core::analysis::test_support::label(&p, 0x1000, "old_name");
        let base = AbstractFrameSectionBase::new(&DummyMonitor, &p);
        base.create_cie_label(&at(&p, 0x1000));
        assert_eq!(
            p.get_symbol_table().read().unwrap().stored_primary_symbol(&at(&p, 0x1000)).unwrap().unwrap().get_name(),
            "cie_00001000"
        );
    }

    #[test]
    fn the_fde_comment_is_a_plate_comment() {
        let Some(p) = x86_program("the_fde_comment_is_a_plate_comment", &[Block { name: ".eh_frame", start: 0x1000, bytes: &ZR_CIE, execute: false }]) else {
            return;
        };
        AbstractFrameSectionBase::new(&DummyMonitor, &p).create_fde_comment(&at(&p, 0x1018 - 8));
        assert_eq!(p.get_comment(CommentType::Plate, &at(&p, 0x1010)).as_deref(), Some("Frame Descriptor Entry"));
    }
}
