//! Ported from `ghidra.app.plugin.exceptionhandlers.gcc.DwarfDecodeContext`.
//!
//! Organizational class to record vital data used by a
//! [`DwarfEHDecoder`](crate::app::plugin::exceptionhandlers::gcc::dwarf_eh_decoder::DwarfEHDecoder).
//!
//! # Rust shape
//!
//! The context borrows the [`ProgramDB`] the encoded data is in rather than holding a shared
//! `Program` handle. Java records the exception handling `MemoryBlock` and only ever asks it for
//! its start (`DW_EH_PE_datarel` is relative to it), so the context records that address
//! ([`DwarfDecodeContext::get_eh_block_start`]). Java's `Object decodedValue` is the decoded
//! integer, or `None` where the decoder produced no value (`DW_EH_PE_omit`).

use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;

/// Records the program and address of an encoded DWARF exception-handling value, plus the
/// optional exception-handling memory block start and associated function entry point, and the
/// decoded value once a decode has run.
#[derive(Clone)]
pub struct DwarfDecodeContext<'a> {
    program: &'a ProgramDB,
    addr: Address,
    eh_block_start: Option<Address>,
    function_entry_point: Option<Address>,
    decoded_value: Option<i64>,
    encoded_length: i32,
}

impl<'a> DwarfDecodeContext<'a> {
    /// Constructs a Dwarf decode context for `addr` within `program`: `DwarfDecodeContext(Program,
    /// Address)`.
    pub fn new(program: &'a ProgramDB, addr: Address) -> Self {
        Self {
            program,
            addr,
            eh_block_start: None,
            function_entry_point: None,
            decoded_value: None,
            encoded_length: 0,
        }
    }

    /// Constructs a Dwarf decode context for `addr` within `program`, recording the exception
    /// handling memory block (by its start address): `DwarfDecodeContext(Program, Address,
    /// MemoryBlock)`.
    pub fn with_eh_block(program: &'a ProgramDB, addr: Address, eh_block_start: Address) -> Self {
        Self { eh_block_start: Some(eh_block_start), ..Self::new(program, addr) }
    }

    /// Constructs a Dwarf decode context for `addr` within `program`, recording the associated
    /// function's entry point: `DwarfDecodeContext(Program, Address, Address)`.
    pub fn with_entry_point(program: &'a ProgramDB, addr: Address, entry_point: Address) -> Self {
        Self { function_entry_point: Some(entry_point), ..Self::new(program, addr) }
    }

    /// Gets the program containing the encoded data.
    pub fn get_program(&self) -> &'a ProgramDB {
        self.program
    }

    /// Gets the min address of the encoded data.
    pub fn get_address(&self) -> &Address {
        &self.addr
    }

    /// Sets the value and value-length after decode: `setDecodedValue(Object, int)`.
    pub fn set_decoded_value(&mut self, value: Option<i64>, encoded_length: i32) {
        self.decoded_value = value;
        self.encoded_length = encoded_length;
    }

    /// Gets the decoded value that is at the address, if a decode produced one.
    pub fn get_decoded_value(&self) -> Option<i64> {
        self.decoded_value
    }

    /// Gets the length of the encoded data that is at the address.
    pub fn get_encoded_length(&self) -> i32 {
        self.encoded_length
    }

    /// Gets the start of the exception handling memory block associated with this dwarf encoded
    /// data (`getEhBlock().getStart()`), if one was given.
    pub fn get_eh_block_start(&self) -> Option<&Address> {
        self.eh_block_start.as_ref()
    }

    /// Gets the associated function's entry point, if one was given.
    pub fn get_function_entry_point(&self) -> Option<&Address> {
        self.function_entry_point.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};

    #[test]
    fn a_new_context_records_only_the_address() {
        let Some(program) = x86_program("a_new_context_records_only_the_address", &[Block { name: ".eh", start: 0x1000, bytes: &[0; 8], execute: false }]) else {
            return;
        };
        let ctx = DwarfDecodeContext::new(&program, at(&program, 0x1004));
        assert_eq!(ctx.get_address(), &at(&program, 0x1004));
        assert_eq!(ctx.get_decoded_value(), None);
        assert_eq!(ctx.get_encoded_length(), 0);
        assert!(ctx.get_eh_block_start().is_none());
        assert!(ctx.get_function_entry_point().is_none());
    }

    #[test]
    fn the_block_and_the_entry_point_constructors_record_theirs() {
        let Some(program) = x86_program("the_block_and_the_entry_point_constructors_record_theirs", &[Block { name: ".eh", start: 0x1000, bytes: &[0; 8], execute: false }]) else {
            return;
        };
        let block = DwarfDecodeContext::with_eh_block(&program, at(&program, 0x1004), at(&program, 0x1000));
        assert_eq!(block.get_eh_block_start(), Some(&at(&program, 0x1000)));
        assert!(block.get_function_entry_point().is_none());
        let entry = DwarfDecodeContext::with_entry_point(&program, at(&program, 0x1004), at(&program, 0x2000));
        assert_eq!(entry.get_function_entry_point(), Some(&at(&program, 0x2000)));
        assert!(entry.get_eh_block_start().is_none());
    }

    #[test]
    fn set_decoded_value_records_the_value_and_its_length() {
        let Some(program) = x86_program("set_decoded_value_records_the_value_and_its_length", &[Block { name: ".eh", start: 0x1000, bytes: &[0; 8], execute: false }]) else {
            return;
        };
        let mut ctx = DwarfDecodeContext::new(&program, at(&program, 0x1000));
        ctx.set_decoded_value(Some(-5), 4);
        assert_eq!((ctx.get_decoded_value(), ctx.get_encoded_length()), (Some(-5), 4));
        ctx.set_decoded_value(None, 0);
        assert_eq!((ctx.get_decoded_value(), ctx.get_encoded_length()), (None, 0));
    }
}
