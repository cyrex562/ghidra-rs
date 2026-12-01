//! How the Mach-O load commands' `markup(Program, ...)` methods reach a program's listing.
//!
//! Java's load commands lay their data down with `DataUtilities.createData(program, addr,
//! dataType, -1, ClearDataMode.CHECK_FOR_SPACE)` and put comments on `program.getListing()`.
//! A [`ProgramDB`](crate::program::database::program_db::ProgramDB) keeps its code units in a
//! `ListingStore` rather than a full [`Listing`](crate::program::model::listing::Listing), so
//! `Program::get_listing` answers `None` for it and `DataUtilities` cannot create data in it.
//! The helpers here create the data (and comments) through the program database when the
//! program is one -- the same route `MachoProgramBuilder` and the ELF markup take -- and through
//! `DataUtilities` / the listing for any other [`Program`].
//!
//! `ProgramDB` stores no per-data settings, so the endian settings Java puts on the code
//! signature blobs (`StructConverter.setEndian(d, true)`) are applied only for programs whose
//! listing hands the data out ([`CreatedData::data`]).

use std::sync::Arc;

use crate::program::model::address::Address;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::data_utilities::{ClearDataMode, DataUtilities};
use crate::program::model::listing::comment_type::CommentType;
use crate::program::model::listing::data::Data;
use crate::program::model::listing::program::Program;

/// `DataUtilities`' static methods are default methods on a trait in this crate.
struct Du;
impl DataUtilities for Du {}

/// The data a markup step created.
pub(crate) struct CreatedData {
    /// The data's minimum address (Java's `Data.getMinAddress()`).
    pub address: Address,
    /// The data itself, for a program whose listing hands it out (not a `ProgramDB`).
    pub data: Option<Arc<dyn Data>>,
}

/// `DataUtilities.createData(program, addr, dataType, length, ClearDataMode.CHECK_FOR_SPACE)`.
///
/// Data of the same type and length already at `addr` is returned as it is (Java reconciles the
/// applied type with the existing data); undefined data in the way is cleared; anything else
/// that conflicts is an error.
///
/// # Errors
/// The message of Java's `CodeUnitInsertionException`.
pub(crate) fn create_data(
    program: &dyn Program,
    addr: &Address,
    data_type: Box<dyn DataType>,
    length: i32,
) -> Result<CreatedData, String> {
    if let Some(db) = program.as_program_db() {
        let data_type: Arc<dyn DataType> = Arc::from(data_type);
        if let Some(existing) = db.defined_data_at(addr) {
            if existing.data_type().get_name() == data_type.get_name()
                && (data_type.as_dynamic().is_some() || existing.length() as i32 == data_type.get_length())
            {
                return Ok(CreatedData { address: addr.clone(), data: None });
            }
        }
        return db
            .create_data_clearing_undefined_with_length(addr, data_type, length)
            .map(|data| CreatedData { address: data.address().clone(), data: None })
            .map_err(|e| e.to_string());
    }
    Du.create_data(program, addr, data_type, length, ClearDataMode::CheckForSpace)
        .map(|data| CreatedData { address: data.get_min_address(), data: Some(data) })
        .map_err(|e| e.to_string())
}

/// `program.getListing().setComment(addr, type, text)`.
///
/// # Errors
/// If the program has neither a listing nor a program database to put the comment in.
pub(crate) fn set_comment(
    program: &dyn Program,
    addr: &Address,
    comment_type: CommentType,
    text: &str,
) -> Result<(), String> {
    if let Some(db) = program.as_program_db() {
        db.set_comment(addr, comment_type, Some(text));
        return Ok(());
    }
    let mut listing = program.get_listing().ok_or("no listing")?;
    listing.set_comment(addr, comment_type, Some(text.to_string()));
    Ok(())
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::Arc;

    use crate::app::util::bin::byte_array_provider::ByteArrayProvider;
    use crate::app::util::importer::message_log::MessageLog;
    use crate::app::util::memory_block_utils::tests::test_language;
    use crate::app::util::memory_block_utils::{create_file_bytes, create_initialized_block};
    use crate::program::database::program_db::ProgramDB;
    use crate::program::model::address::factory::AddressFactory;
    use crate::program::model::address::AddressSpace;
    use crate::util::task::DummyMonitor;

    /// A 64-bit little-endian program whose block `.linkedit` holds `bytes` at `base`.
    pub(crate) fn program_with_bytes(bytes: Vec<u8>, base: i64) -> (ProgramDB, Arc<AddressSpace>) {
        let language = test_language(8, false);
        let space = language.get_address_factory().get_default_address_space().unwrap();
        let program = ProgramDB::new("p".into(), language).unwrap();
        let length = bytes.len() as i64;
        let file_bytes = create_file_bytes(&program, &ByteArrayProvider::new(bytes), &DummyMonitor).unwrap();
        create_initialized_block(
            &program,
            false,
            ".linkedit",
            &space.address(base),
            &file_bytes,
            0,
            length,
            None,
            None,
            true,
            false,
            false,
            &MessageLog::new(),
        )
        .unwrap()
        .unwrap();
        (program, space)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::program_with_bytes;
    use super::*;
    use crate::format::macho::struct_builder::{dword, fixed_string, uleb128};

    #[test]
    fn data_is_created_in_a_program_database_and_its_address_returned() {
        let (program, space) = program_with_bytes(vec![0x80, 0x01, 1, 2, 3, 4, b'a', b'b', 0, 9], 0x1000);
        let created = create_data(&program, &space.address(0x1000), uleb128().unwrap(), -1).unwrap();
        assert_eq!(created.address, space.address(0x1000));
        assert!(created.data.is_none(), "a program database hands out no data object");
        assert_eq!(program.defined_data_at(&space.address(0x1000)).unwrap().length(), 2, "0x80 0x01 is one uleb128");
        create_data(&program, &space.address(0x1002), dword(), -1).unwrap();
        // a dynamic type takes the length it measures: "ab\0"
        create_data(&program, &space.address(0x1006), fixed_string().unwrap(), -1).unwrap();
        assert_eq!(program.defined_data_at(&space.address(0x1006)).unwrap().length(), 3);
    }

    #[test]
    fn data_of_the_same_type_already_there_is_reused_and_a_conflicting_type_is_refused() {
        let (program, space) = program_with_bytes(vec![1, 2, 3, 4, 5, 6, 7, 8], 0x1000);
        let addr = space.address(0x1000);
        create_data(&program, &addr, dword(), -1).unwrap();
        let again = create_data(&program, &addr, dword(), -1).unwrap();
        assert_eq!(again.address, addr);
        assert_eq!(program.get_num_defined_data(), 1);
        // a different type over the existing data is a conflict, not a replacement
        let conflict = create_data(&program, &addr, uleb128().unwrap(), -1);
        assert!(conflict.is_err());
        assert_eq!(program.defined_data_at(&addr).unwrap().data_type().get_name(), "dword");
    }

    #[test]
    fn data_outside_memory_is_refused() {
        let (program, space) = program_with_bytes(vec![0; 4], 0x1000);
        assert!(create_data(&program, &space.address(0x9000), dword(), -1).is_err());
    }

    #[test]
    fn comments_are_set_through_the_program_database() {
        let (program, space) = program_with_bytes(vec![0; 4], 0x1000);
        let addr = space.address(0x1000);
        set_comment(&program, &addr, CommentType::Plate, "LC_SYMTAB (symbols)").unwrap();
        assert_eq!(program.get_comment(CommentType::Plate, &addr).as_deref(), Some("LC_SYMTAB (symbols)"));
        assert_eq!(program.get_comment(CommentType::Pre, &addr), None);
    }
}
