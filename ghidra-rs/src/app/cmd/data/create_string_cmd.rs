//! Port of `ghidra.app.cmd.data.CreateStringCmd` (Ghidra 12.2 release): creates a string at an
//! address.
//!
//! The string data type is picked as the release does: a Unicode string for `unicode`, a
//! fixed-length `string` when a length is given, else a null terminated one
//! (`TerminatedCString`). The data is made over the program's listing with the clearing
//! behaviour of the command's [`ClearDataMode`].

use std::sync::Arc;

use crate::framework::cmd::Command;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::data_utilities::ClearDataMode;
use crate::program::model::data::string_data_type::StringDataType;
use crate::program::model::data::terminated_string_data_type::TerminatedStringDataType;
use crate::program::model::data::unicode_data_type::UnicodeDataType;
use crate::program::model::listing::Program;

/// Creates a string (`CreateStringCmd`).
pub struct CreateStringCmd {
    addr: Address,
    string_data_type: Arc<dyn DataType>,
    length: i32,
    clear_mode: ClearDataMode,
    msg: Option<String>,
}

impl CreateStringCmd {
    /// `getStringDataType(unicode, length)`: the data type of the string the command makes.
    fn get_string_data_type(unicode: bool, length: i32) -> Arc<dyn DataType> {
        if unicode {
            UnicodeDataType::data_type()
        } else if length > 0 {
            StringDataType::data_type()
        } else {
            TerminatedStringDataType::data_type()
        }
    }

    /// `CreateStringCmd(Address, AbstractStringDataType, int, ClearDataMode)`: `length` is the
    /// number of bytes the string covers, `-1` to let the data type decide.
    pub fn new(addr: Address, string_data_type: Arc<dyn DataType>, length: i32, clear_mode: ClearDataMode) -> Self {
        CreateStringCmd { addr, string_data_type, length, clear_mode, msg: None }
    }

    /// `CreateStringCmd(Address, int, boolean, ClearDataMode)`.
    pub fn with_clear_mode(addr: Address, length: i32, unicode: bool, clear_mode: ClearDataMode) -> Self {
        Self::new(addr, Self::get_string_data_type(unicode, length), length, clear_mode)
    }

    /// `CreateStringCmd(Address, int, boolean)`: the clear mode is `CLEAR_SINGLE_DATA`.
    pub fn with_unicode(addr: Address, length: i32, unicode: bool) -> Self {
        Self::with_clear_mode(addr, length, unicode, ClearDataMode::ClearSingleData)
    }

    /// `CreateStringCmd(Address)`: a null terminated string of the length its bytes make.
    pub fn at(addr: Address) -> Self {
        Self::with_unicode(addr, -1, false)
    }

    /// `CreateStringCmd(Address, int)`: an ASCII string of `length` bytes (`-1` for a null
    /// terminated one).
    pub fn with_length(addr: Address, length: i32) -> Self {
        Self::with_unicode(addr, length, false)
    }

    /// `applyTo` over a program that is only borrowed: makes the string (`DataUtilities.createData`);
    /// a failure to make it is the command's status message.
    pub fn apply_to_program(&mut self, program: &dyn Program) -> bool {
        let Some(db) = program.as_program_db() else {
            self.msg = Some("Unable to create a string in a program without a listing store".to_string());
            return false;
        };
        match apply_to_db(db, &self.addr, &self.string_data_type, self.length, self.clear_mode) {
            Ok(()) => true,
            Err(message) => {
                self.msg = Some(message);
                false
            }
        }
    }

    /// The data type of the string this command makes.
    pub fn string_data_type(&self) -> &Arc<dyn DataType> {
        &self.string_data_type
    }
}

impl Command<dyn Program + 'static> for CreateStringCmd {
    /// `applyTo`: makes the string (`DataUtilities.createData`); a failure to make it is
    /// the command's status message.
    fn apply_to(&mut self, program: &mut (dyn Program + 'static)) -> bool {
        self.apply_to_program(&*program)
    }

    fn status_msg(&self) -> Option<String> {
        self.msg.clone()
    }

    fn name(&self) -> String {
        "Create String".to_string()
    }
}

/// The creation of the string over the listing, by the clearing the mode asks for: all the undefined
/// data in the way, all the data in the way, or (a single code unit) only what the data
/// type replaces.
fn apply_to_db(
    db: &ProgramDB,
    addr: &Address,
    data_type: &Arc<dyn DataType>,
    length: i32,
    clear_mode: ClearDataMode,
) -> Result<(), String> {
    let created = match clear_mode {
        ClearDataMode::ClearAllUndefinedConflictData => {
            db.create_data_clearing_undefined_with_length(addr, Arc::clone(data_type), length)
        }
        ClearDataMode::ClearAllConflictData => {
            db.create_data_clearing_conflicts_with_length(addr, Arc::clone(data_type), length)
        }
        ClearDataMode::ClearSingleData => db.create_data_clearing_single_with_length(addr, Arc::clone(data_type), length),
        ClearDataMode::CheckForSpace | ClearDataMode::ClearAllDefaultConflictData => {
            db.create_data_with_length(addr, Arc::clone(data_type), length)
        }
    };
    created.map(|_| ()).map_err(|e| e.message().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_data_type_follows_the_unicode_flag_and_the_length() {
        let addr = Address::new(
            crate::program::model::address::AddressSpace::new(
                "RAM",
                32,
                1,
                crate::program::model::address::AddressSpaceType::Ram,
                0,
            ),
            0x1000,
        );
        let terminated = CreateStringCmd::at(addr.clone());
        assert_eq!(terminated.string_data_type().get_name(), "TerminatedCString");
        assert_eq!(terminated.name(), "Create String");
        let fixed = CreateStringCmd::with_length(addr.clone(), 5);
        assert_eq!(fixed.string_data_type().get_name(), "string");
        let unicode = CreateStringCmd::with_unicode(addr.clone(), -1, true);
        assert_eq!(unicode.string_data_type().get_name(), "unicode");
        // with a length of zero or less the ASCII string is the terminated one
        assert_eq!(CreateStringCmd::with_length(addr, 0).string_data_type().get_name(), "TerminatedCString");
    }

    #[test]
    fn the_string_is_made_over_the_listing_with_the_length_of_its_bytes() {
        use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
        let Some(mut db) = x86_program(
            "the_string_is_made_over_the_listing_with_the_length_of_its_bytes",
            &[Block { name: ".rodata", start: 0x3000, bytes: b"Rect\0Circle\0\0\0", execute: false }],
        ) else {
            return;
        };
        let program: &mut dyn Program = &mut db;
        let mut cmd = CreateStringCmd::at(at_of(program, 0x3000));
        assert!(cmd.apply_to(program), "{:?}", cmd.status_msg());
        let mut second = CreateStringCmd::with_length(at_of(program, 0x3005), 7);
        assert!(second.apply_to(program), "{:?}", second.status_msg());
        let db = program.as_program_db().unwrap();
        let first = db.defined_data_at(&at(db, 0x3000)).expect("a string");
        assert_eq!(first.data_type().get_name(), "TerminatedCString");
        assert_eq!(first.length(), 5);
        let second = db.defined_data_at(&at(db, 0x3005)).expect("a string");
        assert_eq!(second.data_type().get_name(), "string");
        assert_eq!(second.length(), 7);
    }

    #[test]
    fn a_string_of_another_type_at_the_address_is_replaced_in_clear_single_data_mode() {
        // `DataUtilities.createData(CLEAR_SINGLE_DATA)` clears the code unit and retries: a fixed
        // `string` an earlier pass left gives way to the terminated string asked for
        use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
        let Some(mut db) = x86_program(
            "a_string_of_another_type_at_the_address_is_replaced_in_clear_single_data_mode",
            &[Block { name: ".rodata", start: 0x3000, bytes: b"Rect\0Circle\0\0\0", execute: false }],
        ) else {
            return;
        };
        let program: &mut dyn Program = &mut db;
        let mut fixed = CreateStringCmd::with_length(at_of(program, 0x3000), 5);
        assert!(fixed.apply_to(program), "{:?}", fixed.status_msg());
        let mut terminated = CreateStringCmd::at(at_of(program, 0x3000));
        assert!(terminated.apply_to(program), "{:?}", terminated.status_msg());
        let db = program.as_program_db().unwrap();
        let data = db.defined_data_at(&at(db, 0x3000)).expect("a string");
        assert_eq!(data.data_type().get_name(), "TerminatedCString");
        assert_eq!(data.length(), 5);
    }

    #[test]
    fn a_string_over_an_instruction_fails_with_a_message() {
        use crate::app::plugin::core::analysis::test_support::{at, disassemble, x86_program, Block};
        let Some(mut db) = x86_program(
            "a_string_over_an_instruction_fails_with_a_message",
            &[Block { name: ".text", start: 0x401000, bytes: &[0x90, 0x90, 0xc3], execute: true }],
        ) else {
            return;
        };
        disassemble(&db, 0x401000);
        let target = at(&db, 0x401000);
        let program: &mut dyn Program = &mut db;
        let mut cmd = CreateStringCmd::with_length(target, 3);
        assert!(!cmd.apply_to(program));
        assert!(cmd.status_msg().is_some());
    }

    fn at_of(program: &dyn Program, offset: i64) -> Address {
        use crate::program::model::lang::Language;
        Address::new(program.get_language().expect("a language").get_default_space(), offset)
    }
}
