//! Port of `ghidra.program.util.string.StringSearcher`: searches a program's memory for
//! character strings, optionally only those that are null terminated.
//!
//! The sizes of characters searched for are the program's: 16 bit characters if its data
//! organization's wide character is 2 bytes, 32 bit if 4 (and both, with every offset, when
//! `all_char_sizes` is set). 8 bit characters are always searched for.

use std::rc::Rc;
use std::sync::Arc;

use crate::program::model::address::Address;
use crate::program::model::data::data_organization_impl::DataOrganizationImpl;
use crate::program::model::data::data_type::DataType;
use crate::program::model::lang::compiler_spec::CompilerSpec;
use crate::program::model::listing::Program;
use crate::program::util::string::abstract_string_searcher::{AbstractStringSearcher, StringSearcherBase};
use crate::program::util::string::found_string_callback::FoundStringCallback;
use crate::util::ascii::{AsciiCharSetRecognizer, CharSetRecognizer, Sequence};

/// Searches a program for strings. Port of `ghidra.program.util.string.StringSearcher`.
pub struct StringSearcher {
    base: StringSearcherBase,
    require_null_termination: bool,
}

/// The wide character size of the program's data organization (the default organization's when
/// it has no compiler spec). Port of the `getWideCharSize()` calls of `shouldLookForUTF16/32`.
fn wide_char_size(program: &dyn Program) -> i32 {
    program
        .as_program_db()
        .and_then(|db| db.basic_compiler_spec())
        .map(|spec| spec.get_data_organization().get_wide_char_size())
        .unwrap_or_else(|| DataOrganizationImpl::get_default_organization(None).get_wide_char_size())
}

impl StringSearcher {
    /// Port of `StringSearcher(Program, int, int, boolean, boolean)`: searches for ASCII strings
    /// of at least `minimum_string_size` characters, starting at multiples of `alignment`.
    ///
    /// # Panics
    /// If `program` has no memory.
    pub fn new(
        program: &dyn Program,
        minimum_string_size: i32,
        alignment: i32,
        all_char_sizes: bool,
        require_null_termination: bool,
    ) -> Self {
        Self::with_char_set(
            program,
            Rc::new(AsciiCharSetRecognizer),
            minimum_string_size,
            alignment,
            all_char_sizes,
            require_null_termination,
        )
    }

    /// Port of `StringSearcher(Program, CharSetRecognizer, int, int, boolean, boolean)`.
    ///
    /// # Panics
    /// If `program` has no memory.
    pub fn with_char_set(
        program: &dyn Program,
        char_set: Rc<dyn CharSetRecognizer>,
        minimum_string_size: i32,
        alignment: i32,
        all_char_sizes: bool,
        require_null_termination: bool,
    ) -> Self {
        let wide = wide_char_size(program);
        let big_endian = program.get_language().is_some_and(|language| language.is_big_endian());
        let memory = program.get_memory().expect("a program searched for strings has memory");
        StringSearcher {
            base: StringSearcherBase::new(
                memory,
                big_endian,
                char_set,
                minimum_string_size,
                alignment,
                true,
                all_char_sizes || wide == 2,
                all_char_sizes || wide == 4,
            ),
            require_null_termination,
        }
    }
}

impl AbstractStringSearcher for StringSearcher {
    fn base(&self) -> &StringSearcherBase {
        &self.base
    }

    /// Reports the sequence unless null termination is required and it has none.
    fn process_sequence(
        &self,
        callback: &mut dyn FoundStringCallback,
        sequence: &Sequence,
        buffer_start: &Address,
        string_data_type: Arc<dyn DataType>,
    ) {
        if self.require_null_termination && !sequence.is_null_terminated() {
            return;
        }
        callback.string_found(&self.base.get_found_string(buffer_start, sequence, string_data_type));
    }
}

#[cfg(test)]
mod tests;
