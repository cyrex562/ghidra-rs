//! Port of `ghidra.app.util.bin.format.pe.PeUtils`: static helpers for marking up PE structures.
//!
//! `PeUtils` has only statics, so (rule R7 in `scripts/shape_rules.py`) it is a plain module.
//!
//! The `createData(Program, Address, DataType, int, MessageLog)` overload that pins an explicit
//! length is [`create_data_with_length`]; it needs the program to be a
//! [`ProgramDB`](crate::program::database::program_db::ProgramDB) (the [`Program`] trait has no
//! fixed-length-override `create_data`), and without one it creates nothing and logs.

use std::sync::Arc;

use crate::app::util::importer::message_log::MessageLog;
use crate::format::seam_stubs::NTHeader;
use crate::program::model::address::Address;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::pointer_data_type::PointerDataType;
use crate::program::model::data::terminated_string_data_type::TerminatedStringDataType;
use crate::program::model::listing::program::Program;
use crate::util::msg::Msg;

/// Port of `PeUtils.getMarkupAddress(Program, boolean, NTHeader, int)`: the address at which to
/// mark up the structure at RVA `offset`.
///
/// For a binary (file-layout) program that is the file offset the RVA resolves to (falling back
/// to the RVA itself for an RVA outside any section); otherwise it is `offset + imageBase`.
/// Returns `None` if the program has no default address space (Java assumes one exists).
pub fn get_markup_address(
    program: &dyn Program,
    is_binary: bool,
    nt_header: &dyn NTHeader,
    offset: i32,
) -> Option<Address> {
    let space = program.get_address_factory()?.get_default_address_space()?;
    if is_binary {
        let ptr = nt_header.rva_to_pointer(offset);
        if ptr < 0 && offset > 0 {
            // The directory does not appear inside a loadable section.
            Msg::error("PeUtils", &format!("Invalid RVA {offset:x}"));
            return Some(Address::new(space, offset as i64));
        }
        return Some(Address::new(space, ptr as i64));
    }
    let image_base = nt_header.get_optional_header().get_image_base();
    Some(Address::new(space, (offset as i64).wrapping_add(image_base)))
}

/// Port of `PeUtils.createData(Program, Address, DataType, MessageLog)`: creates `data_type`
/// data at `addr`, appending to `log` instead of failing when it cannot be created.
///
/// Returns whether data is now defined at `addr` (Java returns the `Data`, or `null` after
/// logging a failure).
///
/// Where defined data already starts at `addr` nothing is created (Java returns the existing
/// data when it is equivalent, and otherwise logs the conflict; the existing data's type is not
/// observable through [`Program`], so a conflict is not reported).
pub fn create_data(program: &dyn Program, addr: &Address, data_type: Arc<dyn DataType>, log: &MessageLog) -> bool {
    if program.has_defined_data_at(addr) {
        return true;
    }
    let display_name = data_type.get_display_name();
    match program.create_data(addr, data_type) {
        Ok(()) => true,
        Err(e) => {
            log.append_msg(format!(
                "[{}]: failed to create {} at {}: {}",
                Program::get_name(program),
                display_name,
                addr,
                e
            ));
            false
        }
    }
}

/// Port of `PeUtils.createData(Program, Address, DataType, int, MessageLog)`: creates `data_type`
/// data at `addr` covering `length` bytes -- what a dynamic-length type (a string) needs.
///
/// Returns whether data is now defined at `addr`, appending to `log` instead of failing when it
/// cannot be created. A program that is not a `ProgramDB` cannot pin a length, so nothing is
/// created there and the failure is logged.
pub fn create_data_with_length(
    program: &dyn Program,
    addr: &Address,
    data_type: Arc<dyn DataType>,
    length: i32,
    log: &MessageLog,
) -> bool {
    if program.has_defined_data_at(addr) {
        return true;
    }
    let display_name = data_type.get_display_name();
    let created = match program.as_program_db() {
        Some(db) => db.create_data_with_length(addr, data_type, length).map(|_| ()).map_err(|e| e.to_string()),
        None => Err("the program cannot create data of an explicit length".to_string()),
    };
    match created {
        Ok(()) => true,
        Err(e) => {
            log.append_msg(format!(
                "[{}]: failed to create {} at {}: {}",
                Program::get_name(program),
                display_name,
                addr,
                e
            ));
            false
        }
    }
}

/// Port of `DataDirectory.createTerminatedString(Program, Address, boolean, MessageLog)`: creates
/// a NUL-terminated string at `addr`, `length` being the string and its terminator as the program's
/// memory holds them. The `label` flag of the Java method is unused there as well.
///
/// Returns whether a string is now defined at `addr`.
pub fn create_terminated_string(program: &dyn Program, addr: &Address, log: &MessageLog) -> bool {
    let Some(memory) = program.get_memory() else { return false };
    let mut length = 0i32;
    let mut cursor = addr.clone();
    loop {
        match memory.get_byte(&cursor) {
            Ok(0) => {
                length += 1;
                break;
            }
            Ok(_) => {
                length += 1;
                match cursor.add(1) {
                    Ok(next) => cursor = next,
                    Err(_) => break,
                }
            }
            Err(_) => break,
        }
    }
    if length == 0 {
        return false;
    }
    let string: Arc<dyn DataType> = TerminatedStringDataType::data_type();
    create_data_with_length(program, addr, string, length, log)
}

/// `new PointerDataType(null, -1, program.getDataTypeManager())`: an untyped pointer whose size
/// is the program's (the unsized `pointer` data type, not a `pointer64`), or `None` for a program
/// with no pointer size.
pub fn default_pointer_data_type(program: &dyn Program) -> Option<Arc<dyn DataType>> {
    if program.get_default_pointer_size() <= 0 {
        return None;
    }
    Some(Arc::new(PointerDataType::new(None)))
}

/// The default address space of `program`, where PE structures live.
pub fn default_space(program: &dyn Program) -> Option<Arc<crate::program::model::address::AddressSpace>> {
    program.get_address_factory()?.get_default_address_space()
}

/// Reads `length` (at most 8) bytes at `addr` as an unsigned little-endian or big-endian value
/// (`Memory.getInt`/`getLong`), or `None` when they are not all in memory.
pub fn read_unsigned(program: &dyn Program, addr: &Address, length: usize) -> Option<u64> {
    let memory = program.get_memory()?;
    let mut buf = [0u8; 8];
    if length == 0 || length > 8 || memory.get_bytes(addr, &mut buf[..length]) != length {
        return None;
    }
    let big_endian = program.get_language().is_some_and(|l| l.is_big_endian());
    let mut value = 0u64;
    for i in 0..length {
        let byte = if big_endian { buf[i] } else { buf[length - 1 - i] };
        value = (value << 8) | u64::from(byte);
    }
    Some(value)
}

/// Port of `PeUtils.alignUp(int, int)` (the release): `value` rounded up to a multiple of
/// `alignment` (`Math.ceilDiv`, so negative values round toward positive infinity); `value`
/// itself for an alignment of zero.
pub fn align_up(value: i32, alignment: i32) -> i32 {
    if alignment == 0 {
        return value;
    }
    let (q, r) = (value.wrapping_div(alignment), value.wrapping_rem(alignment));
    let ceil = if r != 0 && ((r > 0) == (alignment > 0)) { q.wrapping_add(1) } else { q };
    ceil.wrapping_mul(alignment)
}

/// Port of `PeUtils.alignDown(int, int)` (the release): `value` rounded down to a multiple of
/// `alignment` (`Math.floorDiv`); `value` itself for an alignment of zero.
pub fn align_down(value: i32, alignment: i32) -> i32 {
    if alignment == 0 {
        return value;
    }
    let (q, r) = (value.wrapping_div(alignment), value.wrapping_rem(alignment));
    let floor = if r != 0 && ((r < 0) != (alignment < 0)) { q.wrapping_sub(1) } else { q };
    floor.wrapping_mul(alignment)
}


#[cfg(test)]
mod align_tests {
    use super::{align_down, align_up};

    #[test]
    fn align_up_rounds_to_the_next_multiple_and_keeps_multiples() {
        assert_eq!(align_up(0, 0x1000), 0);
        assert_eq!(align_up(1, 0x1000), 0x1000);
        assert_eq!(align_up(0x1000, 0x1000), 0x1000);
        assert_eq!(align_up(0x1234, 0x200), 0x1400);
        assert_eq!(align_up(0x1234, 0), 0x1234);
        // `Math.ceilDiv` rounds toward positive infinity
        assert_eq!(align_up(-1, 0x200), 0);
        assert_eq!(align_up(-0x201, 0x200), -0x200);
    }

    #[test]
    fn align_down_rounds_to_the_previous_multiple() {
        assert_eq!(align_down(0x1fff, 0x1000), 0x1000);
        assert_eq!(align_down(0x1000, 0x1000), 0x1000);
        assert_eq!(align_down(0x1234, 0), 0x1234);
        // `Math.floorDiv` rounds toward negative infinity
        assert_eq!(align_down(-1, 0x200), -0x200);
    }
}
