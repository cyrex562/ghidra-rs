//! Ported from
//! `ghidra.app.plugin.exceptionhandlers.gcc.structures.ehFrame.ExceptionHandlerFrameHeader`.
//!
//! An Exception Handler Frame Header:
//!
//! ```text
//! struct eh_frame_hdr {
//!     unsigned char eh_frame_header_version
//!     unsigned char eh_frame_pointer_encoding
//!     unsigned char eh_frame_description_entry_count
//!     unsigned_char eh_handler_table_encoding
//! }
//! ```
//!
//! # Divergences from the Java
//!
//! `addToDataTypeManager` adds the structure to the program's data type manager with the REPLACE
//! conflict handler. The database program keeps its data types in the data themselves (each
//! defined data holds its type), so there is no manager to add to and the method is not ported.

use std::sync::Arc;

use crate::app::cmd::comments::SetCommentCmd;
use crate::app::cmd::data::CreateStructureCmd;
use crate::app::plugin::exceptionhandlers::gcc::datatype::DwarfEncodingModeDataType;
use crate::app::plugin::exceptionhandlers::gcc::gcc_analysis_utils::read_byte;
use crate::app::plugin::exceptionhandlers::gcc::sections::cie_source::{address_add, EhResult};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::byte_data_type::ByteDataType;
use crate::program::model::data::composite::Composite;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::structure_data_type::StructureDataType;
use crate::program::model::listing::CommentType;
use crate::util::task::TaskMonitor;

/// An Exception Handler Frame Header.
///
/// Port of `ExceptionHandlerFrameHeader`.
pub struct ExceptionHandlerFrameHeader {
    eh_frame_hdr_struct: Arc<dyn DataType>,
    eh_version: i32,
    eh_frame_ptr_encoding: i32,
    eh_frame_desc_entry_cnt_encoding: i32,
    eh_frame_table_encoding: i32,
}

impl ExceptionHandlerFrameHeader {
    /// Builds the `eh_frame_hdr` structure: `ExceptionHandlerFrameHeader(TaskMonitor, Program)`.
    pub fn new() -> Self {
        let mut structure = StructureDataType::new("eh_frame_hdr", 0);
        let mut add = |data_type: Box<dyn DataType>, name: &str, comment: &str| {
            Composite::add_with_name(&mut structure, data_type, Some(name.to_string()), Some(comment.to_string()))
                .expect("the eh_frame_hdr fields are fixed-length data types");
        };
        add(Box::new(ByteDataType::new(None)), "eh_frame_hdr_version", "Exception Handler Frame Header Version");
        add(Box::new(DwarfEncodingModeDataType::new(None)), "eh_frame_pointer_encoding", "Exception Handler Frame Pointer Encoding");
        add(Box::new(DwarfEncodingModeDataType::new(None)), "eh_frame_desc_entry_count_encoding", "Encoding of # of Exception Handler FDEs");
        add(Box::new(DwarfEncodingModeDataType::new(None)), "eh_frame_table_encoding", "Exception Handler Table Encoding");
        ExceptionHandlerFrameHeader {
            eh_frame_hdr_struct: Arc::new(structure),
            eh_version: 0,
            eh_frame_ptr_encoding: 0,
            eh_frame_desc_entry_cnt_encoding: 0,
            eh_frame_table_encoding: 0,
        }
    }

    /// Creates an Exception Handler Frame Header structure at the address specified by `addr`,
    /// returning without creating it when the monitor is cancelled: `create(Address)`.
    ///
    /// # Errors
    /// [`MemoryAccessException`](crate::program::model::mem::MemoryAccessException) if the memory
    /// needed for this frame header isn't in the program.
    pub fn create(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor, addr: &Address) -> EhResult<()> {
        if monitor.is_cancelled() {
            return Ok(());
        }

        // Create a new structure at the start of the .eh_frame_hdr section
        CreateStructureCmd::new(Arc::clone(&self.eh_frame_hdr_struct), addr.clone()).apply(program);

        // Set a comment on the newly created structure
        SetCommentCmd::new(addr.clone(), CommentType::Plate, Some("Exception Handler Frame Header")).apply(program);

        // Set the class members accordingly
        self.eh_version = i32::from(read_byte(program, addr)? as u8);
        self.eh_frame_ptr_encoding = i32::from(read_byte(program, &address_add(addr, 1)?)? as u8);
        self.eh_frame_desc_entry_cnt_encoding = i32::from(read_byte(program, &address_add(addr, 2)?)? as u8);
        self.eh_frame_table_encoding = i32::from(read_byte(program, &address_add(addr, 3)?)? as u8);
        Ok(())
    }

    /// The length of this frame header: `getLength()`.
    pub fn get_length(&self) -> i32 {
        self.eh_frame_hdr_struct.get_length()
    }

    /// The version indicator for this program's eh frame.
    pub fn get_eh_frame_version(&self) -> i32 {
        self.eh_version
    }

    /// The encoding of the eh frame description entry count.
    pub fn get_eh_frame_desc_entry_cnt_encoding(&self) -> i32 {
        self.eh_frame_desc_entry_cnt_encoding
    }

    /// The eh frame pointer encoding.
    pub fn get_eh_frame_ptr_encoding(&self) -> i32 {
        self.eh_frame_ptr_encoding
    }

    /// The eh handler table encoding.
    pub fn get_eh_frame_table_encoding(&self) -> i32 {
        self.eh_frame_table_encoding
    }
}

impl Default for ExceptionHandlerFrameHeader {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block, CancelledMonitor};
    use crate::util::task::DummyMonitor;

    #[test]
    fn the_structure_is_four_bytes_with_the_java_field_names() {
        let header = ExceptionHandlerFrameHeader::new();
        assert_eq!(header.get_length(), 4);
        assert_eq!(header.eh_frame_hdr_struct.get_name(), "eh_frame_hdr");
    }

    #[test]
    fn create_defines_the_structure_and_reads_the_encodings() {
        let Some(p) = x86_program(
            "create_defines_the_structure_and_reads_the_encodings",
            &[Block { name: ".eh_frame_hdr", start: 0x1000, bytes: &[1, 0x1b, 0x03, 0x3b, 0, 0, 0, 0], execute: false }],
        ) else {
            return;
        };
        let mut header = ExceptionHandlerFrameHeader::new();
        header.create(&p, &DummyMonitor, &at(&p, 0x1000)).unwrap();
        assert_eq!(
            (header.get_eh_frame_version(), header.get_eh_frame_ptr_encoding(), header.get_eh_frame_desc_entry_cnt_encoding(), header.get_eh_frame_table_encoding()),
            (1, 0x1b, 0x03, 0x3b)
        );
        let data = p.defined_data_at(&at(&p, 0x1000)).unwrap();
        assert_eq!((data.length(), data.data_type().get_name().as_str()), (4, "eh_frame_hdr"));
        assert_eq!(p.get_comment(CommentType::Plate, &at(&p, 0x1000)).as_deref(), Some("Exception Handler Frame Header"));
    }

    #[test]
    fn a_cancelled_monitor_creates_nothing() {
        let Some(p) = x86_program("a_cancelled_monitor_creates_nothing", &[Block { name: ".eh_frame_hdr", start: 0x1000, bytes: &[1, 0x1b, 0x03, 0x3b], execute: false }]) else {
            return;
        };
        let mut header = ExceptionHandlerFrameHeader::new();
        header.create(&p, &CancelledMonitor, &at(&p, 0x1000)).unwrap();
        assert!(p.defined_data_at(&at(&p, 0x1000)).is_none());
        assert_eq!(header.get_eh_frame_version(), 0);
    }
}
