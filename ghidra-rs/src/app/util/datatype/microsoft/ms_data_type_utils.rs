//! Port of `ghidra.app.util.datatype.microsoft.MSDataTypeUtils`: helpers for building and reading
//! the Microsoft (RTTI and exception handling) data types.
//!
//! Differences from the Java source, all forced by what a program here has:
//!
//! * A program has no data type manager of its own, so `getMatchingDataType` has no program
//!   archive to look an existing type up in and (as in Java when nothing matches) hands back the
//!   comparison type, and the Windows archive lookup (`getWinDTM`) is not done. Callers get the
//!   type they built; `create_data` records it with the program.
//! * `getAbsoluteAddress` and `getReferencedAddress` read the pointer straight from memory
//!   instead of asking a `PointerDataType`/`IBO32DataType` for its value through a `MemBuffer`
//!   (a `MemBuffer` over this port's memory does not know its program, which an image-base
//!   relative pointer needs). The result is the one `getValue` gives: an offset in the default
//!   space for an absolute pointer, the image base plus the offset for an image-base relative
//!   one (a zero offset is no address).

use std::sync::Arc;

use crate::program::model::address::Address;
use crate::program::model::data::composite::Composite;
use crate::program::model::data::data_organization_impl::DataOrganizationImpl;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::ibo32_data_type::IBO32DataType;
use crate::program::model::data::integer_data_type::IntegerDataType;
use crate::program::model::data::invalid_data_type_exception::InvalidDataTypeException;
use crate::program::model::data::pointer_data_type::PointerDataType;
use crate::program::model::data::structure_data_type::StructureDataType;
use crate::program::model::data::typedef_data_type::TypedefDataType;
use crate::program::model::data::category_path::{CategoryPath, ROOT};
use crate::program::model::listing::Program;
use crate::program::model::mem::Memory;
use crate::program::seam_stubs::share_data_type;

/// Port of `MSDataTypeUtils.is64Bit(Program)`.
pub fn is_64_bit(program: &dyn Program) -> bool {
    program.get_default_pointer_size() == 8
}

/// Port of `getAlignedPack8Structure`: an empty structure with packing enabled and a pack value of 8.
pub fn get_aligned_pack8_structure(category_path: CategoryPath, structure_name: &str) -> StructureDataType {
    get_aligned_packed_structure(category_path, structure_name, 8)
}

/// Port of `getAlignedPack4Structure`: an empty structure with packing enabled and a pack value of 4.
pub fn get_aligned_pack4_structure(category_path: CategoryPath, structure_name: &str) -> StructureDataType {
    get_aligned_packed_structure(category_path, structure_name, 4)
}

fn get_aligned_packed_structure(category_path: CategoryPath, structure_name: &str, pack_value: i32) -> StructureDataType {
    let mut structure = StructureDataType::new_in_category(category_path, structure_name, 0);
    structure.set_packing_enabled(true);
    if pack_value > 0 {
        // the pack values used are all valid, so the setter cannot refuse them
        let _ = structure.set_explicit_packing_value(pack_value);
    }
    structure
}

/// Port of `getEHStateDataType`: the `__ehstate_t` typedef of `int`.
pub fn get_eh_state_data_type(program: &dyn Program) -> Arc<dyn DataType> {
    let typedef = TypedefDataType::new(ROOT.clone(), "__ehstate_t", Arc::new(IntegerDataType::new(None)) as Arc<dyn DataType>)
        .expect("a typedef of int is valid");
    get_matching_data_type(program, Arc::new(typedef))
}

/// Port of `getPointerDisplacementDataType`: the `ptrdiff_t` typedef of `int`.
pub fn get_pointer_displacement_data_type(program: &dyn Program) -> Arc<dyn DataType> {
    let typedef = TypedefDataType::new(ROOT.clone(), "ptrdiff_t", Arc::new(IntegerDataType::new(None)) as Arc<dyn DataType>)
        .expect("a typedef of int is valid");
    get_matching_data_type(program, Arc::new(typedef))
}

/// Port of `getPMDDataType`: the pointer-to-member-displacement structure `PMD` (`mdisp`, `pdisp`
/// and `vdisp`, each four bytes; `int` in 64-bit programs, `ptrdiff_t` in 32-bit ones).
pub fn get_pmd_data_type(program: &dyn Program) -> Arc<dyn DataType> {
    let component: Arc<dyn DataType> =
        if is_64_bit(program) { Arc::new(IntegerDataType::new(None)) } else { get_pointer_displacement_data_type(program) };
    let mut structure = get_aligned_pack4_structure(ROOT.clone(), "PMD");
    for name in ["mdisp", "pdisp", "vdisp"] {
        structure
            .add_with_length_and_name(share_data_type(&component), 4, Some(name.to_string()), None)
            .expect("a four byte int component is valid");
    }
    get_matching_data_type(program, Arc::new(structure))
}

/// Port of `getMatchingDataType`: the data type to use for `comparison`. See the module docs: a
/// program here has no data type manager to find an equivalent in, so this is `comparison`.
pub fn get_matching_data_type(_program: &dyn Program, comparison: Arc<dyn DataType>) -> Arc<dyn DataType> {
    comparison
}

/// The unsigned value of the `size` bytes (little endian, or big endian as `memory` is) at `address`.
fn read_unsigned(memory: &dyn Memory, address: &Address, size: usize) -> Option<u64> {
    let mut bytes = [0u8; 8];
    if size == 0 || size > 8 || memory.get_bytes(address, &mut bytes[..size]) != size {
        return None;
    }
    let mut value = 0u64;
    if memory.is_big_endian() {
        for byte in &bytes[..size] {
            value = (value << 8) | u64::from(*byte);
        }
    } else {
        for byte in bytes[..size].iter().rev() {
            value = (value << 8) | u64::from(*byte);
        }
    }
    Some(value)
}

/// Port of `getAbsoluteAddress`: the address held by the default-size pointer at `address`
/// (offset zero included), or `None` when its bytes cannot be read.
pub fn get_absolute_address(program: &dyn Program, address: &Address) -> Option<Address> {
    let memory = program.get_memory()?;
    let size = usize::try_from(program.get_default_pointer_size()).ok()?;
    let value = read_unsigned(memory.as_ref(), address, size)?;
    let image_base = program.get_image_base()?;
    Some(Address::new(image_base.space().clone(), value as i64))
}

/// Port of `getReferencedAddress`: the address referred to by the reference at `address`, an
/// image-base relative 32-bit offset in a 64-bit program and an absolute pointer otherwise. A
/// zero image-base offset (and an unreadable value) is `None`.
pub fn get_referenced_address(program: &dyn Program, address: &Address) -> Option<Address> {
    if is_64_bit(program) {
        let memory = program.get_memory()?;
        let offset = read_unsigned(memory.as_ref(), address, 4)?;
        if offset == 0 {
            return None; // a zero offset is invalid (not an address), as in IBO32DataType
        }
        let image_base = program.get_image_base()?;
        let unit_size = i64::from(image_base.space().unit_size());
        Some(image_base.add_wrap(offset as i64 * unit_size))
    } else {
        get_absolute_address(program, address)
    }
}

/// Port of `getBytes`: exactly `length` bytes at `start_address`.
///
/// # Errors
/// `InvalidDataTypeException` when fewer than `length` bytes can be read.
pub fn get_bytes(memory: &dyn Memory, start_address: &Address, length: usize) -> Result<Vec<u8>, InvalidDataTypeException> {
    let mut bytes = vec![0u8; length];
    let read = memory.get_bytes(start_address, &mut bytes);
    if read != length {
        return Err(InvalidDataTypeException::with_message(format!("Only read {read} bytes when trying to read {length}.")));
    }
    Ok(bytes)
}

/// Port of `getReferenceDataType`: an `ibo32` in a 64-bit program, otherwise a pointer to
/// `referred_to` (a pointer of the program's size; a default pointer when `referred_to` is `None`).
pub fn get_reference_data_type(program: &dyn Program, referred_to: Option<Arc<dyn DataType>>) -> Arc<dyn DataType> {
    if is_64_bit(program) {
        Arc::new(IBO32DataType::new())
    } else {
        Arc::new(
            PointerDataType::get_pointer_sized(referred_to, program.get_default_pointer_size())
                .expect("a pointer to a non bitfield type is valid"),
        )
    }
}

/// `Memory.getInt(Address)`: the signed 32-bit value at `address` in the memory's byte order, or
/// `None` when it cannot be read.
pub fn read_i32(memory: &dyn Memory, address: &Address) -> Option<i32> {
    read_unsigned(memory, address, 4).map(|v| v as u32 as i32)
}

/// A pointer of the program's pointer size to `referred_to` (a default pointer when `None`):
/// `new PointerDataType(referredTo, dtm)`, whose length is the program's pointer size.
pub fn pointer_to(program: &dyn Program, referred_to: Option<Arc<dyn DataType>>) -> Arc<dyn DataType> {
    if referred_to.is_none() {
        // `new PointerDataType(dtm)`: the dynamically sized default pointer, named `pointer`,
        // whose length is the pointer size of the program's data organization
        let mut organization = DataOrganizationImpl::get_default_organization(None);
        organization.set_pointer_size(program.get_default_pointer_size());
        let dtm = OrganizationOnlyDtm(Arc::new(organization));
        return Arc::new(PointerDataType::new(Some(&dtm)));
    }
    Arc::new(
        PointerDataType::get_pointer_sized(referred_to, program.get_default_pointer_size())
            .expect("a pointer to a non bitfield type is valid"),
    )
}

/// `struct.add(dataType, name, comment)`: appends `data_type` as a component named `name`.
pub fn add_component(structure: &mut StructureDataType, data_type: &Arc<dyn DataType>, name: &str, comment: Option<&str>) {
    structure
        .add_with_length_and_name(share_data_type(data_type), data_type.get_length(), Some(name.to_string()), comment.map(str::to_string))
        .expect("a component of a fixed length data type is valid");
}

/// An array of `count` `element`s (`new ArrayDataType(element, count, element.getLength())`).
pub fn array_of(element: Arc<dyn DataType>, count: i32) -> Arc<dyn DataType> {
    let length = element.get_length();
    Arc::new(
        crate::program::model::data::array_data_type::ArrayDataType::with_element_length(element, count, length)
            .expect("an array of a fixed length data type is valid"),
    )
}

/// A data type manager that is only the data organization of a program: what a dynamically sized
/// built-in data type asks of the manager it is created for.
struct OrganizationOnlyDtm(Arc<DataOrganizationImpl>);

impl crate::program::model::data::data_type_manager::DataTypeManager for OrganizationOnlyDtm {
    fn get_data_organization(&self) -> Arc<DataOrganizationImpl> {
        Arc::clone(&self.0)
    }
}
