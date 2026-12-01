//! Ported from `ghidra.app.plugin.exceptionhandlers.gcc.GccAnalysisClass`.
//!
//! The helpers the parts of the gcc analysis share: creating the data of a structure field (with
//! its comment), and the text of an address as Ghidra shows it.
//!
//! # Rust shape
//!
//! `GccAnalysisClass` is an abstract class whose instance state is a task monitor, a program and
//! three data types (`ptrSize`, `ptrDT`, `dwordDT`) that its subclasses read and one of them
//! (`Cie`) writes. Nothing dispatches on it: each subclass carries the monitor and program it
//! needs as fields of its own, the `dword` type is [`DWordDataType::data_type`], and the one
//! `ptrSize` written (the CIE's pointer size) is a field of [`Cie`](super::structures::eh_frame::Cie).
//! Its two static methods are what is left, so this is a module of free functions (no type of that
//! name). `ptrDT` (`PointerDataType.getPointer(null, -1)`) is never read in Java and is dropped.

use std::sync::Arc;

use crate::app::cmd::comments::SetCommentCmd;
use crate::app::plugin::exceptionhandlers::gcc::dwarf_eh_decoder::default_space;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::dword_data_type::DWordDataType;
use crate::program::model::listing::CommentType;
use crate::program::model::symbol::{RefType, SourceType, Symbol, SymbolTable};

/// `GccAnalysisClass.NEWLINE`.
pub const NEWLINE: &str = "\n";

/// The double word data type the structures use for their lengths and pointers (`dwordDT`).
pub fn dword_data_type() -> Arc<dyn DataType> {
    DWordDataType::data_type()
}

/// Creates the specified data type at the supplied address: `createData(Program, Address,
/// DataType)`. It first tries creating without clearing (the code units should be clear) and,
/// where the listing refuses, creates the data over whatever undefined data is in the way, as the
/// `CreateDataCmd` Java falls back to does. A failure of both leaves the listing as it was.
pub fn create_data(program: &ProgramDB, addr: &Address, dt: Arc<dyn DataType>) {
    if program.create_data(addr, Arc::clone(&dt)).is_err() {
        let _ = program.create_data_clearing_undefined(addr, dt);
    }
}

/// Creates the specified data type at the supplied address and a comment of the specified type
/// there: `createAndCommentData`.
pub fn create_and_comment_data(
    program: &ProgramDB,
    addr: &Address,
    dt: Arc<dyn DataType>,
    comment: &str,
    comment_type: CommentType,
) {
    create_data(program, addr, dt);
    SetCommentCmd::create_comment(program, addr, comment, comment_type);
}

/// Adds a memory reference of `ref_type` from `from` to `to` with the analysis source and operand
/// index 0: `program.getReferenceManager().addMemoryReference(from, to, refType,
/// SourceType.ANALYSIS, 0)`. A reference the store refuses (a `from` that is not in memory) is
/// not added, where Java throws.
pub fn add_memory_reference(program: &ProgramDB, from: &Address, to: &Address, ref_type: RefType) {
    let references = program.get_reference_store();
    let _ = references
        .write()
        .unwrap_or_else(|p| p.into_inner())
        .add_memory_reference(from.clone(), to.clone(), ref_type, SourceType::Analysis, 0);
}

/// Labels `addr` with `name` from analysis: a label is created when no symbol is stored there,
/// and the primary symbol is renamed when one is (the `getPrimarySymbol(addr) == null ?
/// createLabel : setName` of `createCieLabel`, `createFdeLabel` and the LSDA header's label).
/// The primary symbol Java finds at an address that only has references is dynamic, and naming
/// it makes the label this creates.
///
/// # Errors
/// The reason the symbol table refused the name (Java's `InvalidInputException` or
/// `DuplicateNameException`).
pub fn label_address(program: &ProgramDB, addr: &Address, name: &str) -> Result<(), String> {
    let symbols = program.get_symbol_table();
    let mut symbols = symbols.write().unwrap_or_else(|p| p.into_inner());
    let stored = symbols.stored_primary_symbol(addr).map_err(|e| e.to_string())?;
    match stored {
        None => symbols.create_label(addr, name, SourceType::Analysis).map(|_| ()).map_err(|e| e.to_string()),
        Some(symbol) => symbols.set_symbol_name(symbol.get_id(), name, SourceType::Analysis).map_err(|e| e.to_string()),
    }
}

/// The text of `addr` as `Address.toString()` gives it: the offset in hex, padded to eight
/// digits, with the address space's name in front when it is not the default space.
pub fn address_to_string(program: &ProgramDB, addr: &Address) -> String {
    let in_default_space = default_space(program).is_some_and(|space| space == *addr.space());
    addr.format(!in_default_space, 8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
    use crate::program::model::data::byte_data_type::ByteDataType;

    #[test]
    fn create_data_defines_data_and_falls_back_over_undefined_data() {
        let Some(p) = x86_program("create_data_defines_data", &[Block { name: ".d", start: 0x1000, bytes: &[0; 16], execute: false }]) else {
            return;
        };
        let at = |n| at(&p, n);
        create_data(&p, &at(0x1000), dword_data_type());
        assert_eq!(p.defined_data_at(&at(0x1000)).unwrap().length(), 4);

        // defined data of a type that is not undefined stays: the fallback only clears undefined data
        create_data(&p, &at(0x1000), ByteDataType::data_type());
        assert_eq!(p.defined_data_at(&at(0x1000)).unwrap().data_type().get_name(), "dword");

        // undefined data in the way is replaced by the fallback
        use crate::program::model::data::undefined4_data_type::Undefined4DataType;
        p.create_data(&at(0x1008), Undefined4DataType::data_type()).unwrap();
        create_data(&p, &at(0x1008), dword_data_type());
        assert_eq!(p.defined_data_at(&at(0x1008)).unwrap().data_type().get_name(), "dword");
    }

    #[test]
    fn create_and_comment_data_sets_the_comment() {
        let Some(p) = x86_program("create_and_comment_data_sets_the_comment", &[Block { name: ".d", start: 0x1000, bytes: &[0; 16], execute: false }]) else {
            return;
        };
        let addr = at(&p, 0x1004);
        create_and_comment_data(&p, &addr, dword_data_type(), "(FDE) Length", CommentType::Eol);
        assert_eq!(p.defined_data_at(&addr).unwrap().length(), 4);
        assert_eq!(p.get_comment(CommentType::Eol, &addr).as_deref(), Some("(FDE) Length"));
    }

    #[test]
    fn addresses_print_as_eight_hex_digits_in_the_default_space() {
        let Some(p) = x86_program("addresses_print_as_eight_hex_digits_in_the_default_space", &[Block { name: ".d", start: 0x1000, bytes: &[0; 16], execute: false }]) else {
            return;
        };
        assert_eq!(address_to_string(&p, &at(&p, 0x402080)), "00402080");
        assert_eq!(NEWLINE, "\n");
    }
}
