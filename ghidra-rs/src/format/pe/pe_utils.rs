//! Port of `ghidra.app.util.bin.format.pe.PeUtils`: static helpers for marking up PE structures.
//!
//! `PeUtils` has only statics, so (rule R7 in `scripts/shape_rules.py`) it is a plain module.
//!
//! **Not ported:** the `createData(Program, Address, DataType, int, MessageLog)` overload that
//! pins an explicit length (`Program` exposes no fixed-length-override `create_data`).

use std::sync::Arc;

use crate::app::util::importer::message_log::MessageLog;
use crate::format::seam_stubs::NTHeader;
use crate::program::model::address::Address;
use crate::program::model::data::data_type::DataType;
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
