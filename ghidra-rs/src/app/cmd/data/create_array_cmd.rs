//! Port of `ghidra.app.cmd.data.CreateArrayCmd`.
//!
//! # Rust shape
//!
//! The command applies to the [`ProgramDB`] whose listing it lays the array in. Java builds the
//! array with the program's data type manager (`new ArrayDataType(dt, n, len, dtm)`); this crate's
//! array type keeps no manager, so the array is built without one.

use std::sync::Arc;

use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::array_data_type::ArrayDataType;
use crate::program::model::data::data_type::DataType;

/// Command to create an array. All conflicting data will be cleared.
///
/// Port of `ghidra.app.cmd.data.CreateArrayCmd`.
pub struct CreateArrayCmd {
    msg: Option<String>,
    addr: Address,
    num_elements: i32,
    element_length: i32,
    data_type: Arc<dyn DataType>,
}

impl CreateArrayCmd {
    /// Constructs a new command for creating arrays: `CreateArrayCmd(Address, int, DataType,
    /// int)`.
    ///
    /// `num_elements` is the number of elements in the array to be created; `0` is permitted but
    /// a minimum length applies to all array instances. `element_length` is the size of an
    /// element, only used for a dynamic data type that can specify its length.
    pub fn new(addr: Address, num_elements: i32, data_type: Arc<dyn DataType>, element_length: i32) -> Self {
        CreateArrayCmd { msg: None, addr, num_elements, element_length, data_type }
    }

    /// Port of `getName()`.
    pub fn get_name(&self) -> &'static str {
        "Create Array"
    }

    /// Port of `getStatusMsg()`: why the last [`apply`](Self::apply) failed.
    pub fn get_status_msg(&self) -> Option<&str> {
        self.msg.as_deref()
    }

    /// Port of `applyTo(Program)`: clears the code units the array covers and defines the array
    /// there, unless an instruction is in the way or the array does not fit.
    pub fn apply(&mut self, program: &ProgramDB) -> bool {
        let array = match ArrayDataType::with_element_length(Arc::clone(&self.data_type), self.num_elements, self.element_length) {
            Ok(array) => array,
            Err(e) => {
                self.msg = Some(e);
                return false;
            }
        };
        let length = array.get_length();
        let end = match self.addr.add_no_wrap(i64::from(length) - 1) {
            Ok(end) => end,
            Err(_) => {
                self.msg = Some("Can't create data because length exceeds address space".to_string());
                return false;
            }
        };

        {
            let listing = program.get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            if listing.instructions_in(&self.addr, &end).next().is_some() {
                self.msg = Some("Can't create data because the current selection contains instructions".to_string());
                return false;
            }
        }
        program.get_listing_store().write().unwrap_or_else(|p| p.into_inner()).clear_code_units(&self.addr, &end);
        match program.create_data_with_length(&self.addr, Arc::new(array), length) {
            Ok(_) => true,
            Err(e) => {
                self.msg = Some(e.message().to_string());
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, disassemble, x86_program, Block};
    use crate::program::model::data::byte_data_type::ByteDataType;
    use crate::program::model::data::dword_data_type::DWordDataType;

    #[test]
    fn creates_an_array_over_the_bytes_and_clears_data_in_the_way() {
        let Some(p) = x86_program("creates_an_array_over_the_bytes_and_clears_data_in_the_way", &[Block { name: ".d", start: 0x1000, bytes: &[0x90; 16], execute: false }]) else {
            return;
        };
        p.create_data(&at(&p, 0x1004), DWordDataType::data_type()).unwrap();
        let mut cmd = CreateArrayCmd::new(at(&p, 0x1000), 8, ByteDataType::data_type(), 1);
        assert_eq!(cmd.get_name(), "Create Array");
        assert!(cmd.apply(&p), "{:?}", cmd.get_status_msg());
        let array = p.defined_data_at(&at(&p, 0x1000)).unwrap();
        assert_eq!((array.length(), array.data_type().get_name().as_str()), (8, "byte[8]"));
        assert!(p.defined_data_at(&at(&p, 0x1004)).is_none(), "the dword it covered is gone");
    }

    #[test]
    fn refuses_to_clear_instructions() {
        let Some(p) = x86_program("refuses_to_clear_instructions", &[Block { name: ".text", start: 0x1000, bytes: &[0x90, 0x90, 0xc3, 0, 0, 0, 0, 0], execute: true }]) else {
            return;
        };
        disassemble(&p, 0x1000);
        let mut cmd = CreateArrayCmd::new(at(&p, 0x1000), 4, ByteDataType::data_type(), 1);
        assert!(!cmd.apply(&p));
        assert_eq!(cmd.get_status_msg(), Some("Can't create data because the current selection contains instructions"));
        assert!(p.defined_data_at(&at(&p, 0x1000)).is_none());
    }

    #[test]
    fn an_array_past_the_end_of_memory_fails() {
        let Some(p) = x86_program("an_array_past_the_end_of_memory_fails", &[Block { name: ".d", start: 0x1000, bytes: &[0; 4], execute: false }]) else {
            return;
        };
        let mut cmd = CreateArrayCmd::new(at(&p, 0x1000), 8, ByteDataType::data_type(), 1);
        assert!(!cmd.apply(&p));
        assert!(cmd.get_status_msg().is_some());
    }
}
