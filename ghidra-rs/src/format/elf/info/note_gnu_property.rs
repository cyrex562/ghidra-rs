//! Port of `ghidra.app.util.bin.format.elf.info.NoteGnuProperty`.
//!
//! An ELF note (`.note.gnu.property`) that contains a list of program properties.

use std::io;
use std::sync::Arc;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::format::elf::info::elf_info_item::ElfInfoItem;
use crate::format::elf::info::elf_note::{create_note_structure, elf_category_path, ElfNote, ElfNoteBase};
use crate::program::model::address::Address;
use crate::program::model::data::array_data_type::ArrayDataType;
use crate::program::model::data::byte_data_type::ByteDataType;
use crate::program::model::data::composite::Composite;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::dword_data_type::DWordDataType;
use crate::program::model::data::structure_data_type::StructureDataType;
use crate::program::model::listing::{Program, PROGRAM_INFO};
use crate::util::msg::Msg;
use crate::util::seam_stubs::NumericUtilities;

/// `NoteGnuProperty.SECTION_NAME`.
pub const SECTION_NAME: &str = ".note.gnu.property";

// Elf_Prop pr_types
const GNU_PROPERTY_STACK_SIZE: i32 = 1;
const GNU_PROPERTY_NO_COPY_ON_PROTECTED: i32 = 2;

// properties specific to processor options
const GNU_PROPERTY_LOPROC: u32 = 0xc000_0000;
const GNU_PROPERTY_HIPROC: u32 = 0xdfff_ffff;

// properties specific to application / user defined
const GNU_PROPERTY_LOUSER: u32 = 0xe000_0000;
const GNU_PROPERTY_HIUSER: u32 = 0xffff_ffff;

/// One property of a `.note.gnu.property` note (`NoteGnuProperty.NotePropertyElement`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotePropertyElement {
    pub type_: i32,
    pub type_name: String,
    pub value: String,
    pub length: i32,
}

/// A `.note.gnu.property` note.
pub struct NoteGnuProperty {
    base: ElfNoteBase,
    elements: Vec<NotePropertyElement>,
}

impl NoteGnuProperty {
    /// `NoteGnuProperty(int, String, int, List<NotePropertyElement>)`.
    pub fn new(name_len: i32, name: String, vendor_type: i32, elements: Vec<NotePropertyElement>) -> Self {
        NoteGnuProperty { base: ElfNoteBase::without_description(name_len, name, vendor_type), elements }
    }

    /// Deserializes a `NoteGnuProperty` from an already read generic note (`read(ElfNote,
    /// Program)`).
    ///
    /// # Errors
    /// An IO error reading the property elements.
    pub fn read(note: &ElfNoteBase, program: &dyn Program) -> io::Result<NoteGnuProperty> {
        let little_endian = program.get_memory().is_none_or(|m| !m.is_big_endian());
        let mut desc_reader = note.get_description_reader(little_endian);
        let mut elements = Vec::new();
        while desc_reader.has_next() {
            elements.push(read_next_note_property_element(&mut desc_reader, program.get_default_pointer_size())?);
        }
        Ok(NoteGnuProperty::new(note.get_name_len(), note.get_name().to_string(), note.get_vendor_type(), elements))
    }

    /// Reads a `NoteGnuProperty` from a section's reader.
    ///
    /// # Errors
    /// As for [`ElfNoteBase::read`] and [`NoteGnuProperty::read`].
    pub fn read_from(br: &mut BinaryReader, program: &dyn Program) -> io::Result<NoteGnuProperty> {
        let note = ElfNoteBase::read(br)?;
        NoteGnuProperty::read(&note, program)
    }

    /// The note's properties.
    pub fn get_elements(&self) -> &[NotePropertyElement] {
        &self.elements
    }

    /// `decorateProgramInfo(Options)`: one `ELF GNU Program Prop[<type>]` option per property.
    fn decorate_program_info(&self, program: &dyn Program) {
        let mut options = program.get_options(PROGRAM_INFO);
        for element in &self.elements {
            let key = format!("ELF GNU Program Prop[{}]", element.type_name).replace('.', "_");
            options.set_string(&key, &element.value);
        }
    }

    /// `getElementDataType(DataTypeManager, NotePropertyElement)`.
    fn element_data_type(element: &NotePropertyElement) -> StructureDataType {
        let mut result = StructureDataType::new_in_category(
            elf_category_path(),
            format!("NoteGnuPropertyElement_{}", element.length),
            0,
        );
        Composite::add_with_name(&mut result, Box::new(DWordDataType::new(None)), Some("prType".to_string()), None)
            .expect("a dword fits a growing structure");
        Composite::add_with_name(&mut result, Box::new(DWordDataType::new(None)), Some("prDatasz".to_string()), None)
            .expect("a dword fits a growing structure");
        let data = ArrayDataType::with_element_length(Box::new(ByteDataType::new(None)), element.length, -1)
            .expect("byte is a fixed-length, non-factory element type");
        Composite::add_with_name(&mut result, Box::new(data), Some("data".to_string()), None)
            .expect("a byte array fits a growing structure");
        result
    }
}

/// `readNextNotePropertyElement(BinaryReader, int)`.
fn read_next_note_property_element(reader: &mut BinaryReader, int_size: i32) -> io::Result<NotePropertyElement> {
    let pr_type = reader.read_next_int()?;
    let pr_datasz = reader.read_next_unsigned_int_exact().map_err(io::Error::other)?;
    let data_start = reader.get_pointer_index();

    let type_name;
    let mut value = "???".to_string();
    match pr_type {
        GNU_PROPERTY_STACK_SIZE => {
            type_name = "stack_size".to_string();
            let tmp = reader.read_next_unsigned_value(int_size as usize)?;
            value = format!("{tmp} (0x{tmp:08x})");
        }
        GNU_PROPERTY_NO_COPY_ON_PROTECTED => {
            type_name = "no_copy_on_protected".to_string();
            value = "set".to_string();
        }
        _ => {
            let unsigned = pr_type as u32;
            type_name = if (GNU_PROPERTY_LOPROC..=GNU_PROPERTY_HIPROC).contains(&unsigned) {
                format!("processor opt 0x{unsigned:08x}")
            } else if (GNU_PROPERTY_LOUSER..=GNU_PROPERTY_HIUSER).contains(&unsigned) {
                format!("app opt 0x{unsigned:08x}")
            } else {
                format!("unknown opt 0x{unsigned:08x}")
            };
            if pr_datasz > 0 {
                let value_bytes = reader.read_next_byte_array(pr_datasz as usize)?;
                value = NumericUtilities::convert_bytes_to_string(&value_bytes, " ");
            }
        }
    }
    // the logic for getting to the next element is as Java has it: the data size, then aligned
    reader.set_pointer_index(data_start + u64::from(pr_datasz));
    reader.align(int_size as u64);

    Ok(NotePropertyElement { type_: pr_type, type_name, value, length: pr_datasz as i32 })
}

impl ElfNote for NoteGnuProperty {
    fn elf_note_base(&self) -> &ElfNoteBase {
        &self.base
    }

    fn get_note_type_name(&self) -> String {
        SECTION_NAME.to_string()
    }

    /// Java returns `null`: the data types are made in `markupProgram` so it can create more than
    /// one element.
    fn to_structure(&self) -> Option<StructureDataType> {
        None
    }
}

impl ElfInfoItem for NoteGnuProperty {
    fn markup_program(&self, program: &dyn Program, address: &Address) {
        let program: &dyn Program = program;
        self.decorate_program_info(program);

        let mut address = address.clone();
        let header = create_note_structure(
            None,
            &format!("NoteGnuProperty_{}", self.base.get_name_len()),
            false,
            self.base.get_name_len(),
            0,
        );
        let mut next = |data_type: StructureDataType, address: &Address| -> Option<Address> {
            let length = i64::from(data_type.get_length());
            program.create_data_clearing_undefined(address, Arc::new(data_type)).ok()?;
            address.add_no_wrap(length).ok()
        };
        let Some(after_header) = next(header, &address) else {
            Msg::error("NoteGnuProperty", &format!("Failed to markup NoteGnuProperty at {address}"));
            return;
        };
        address = after_header;
        for element in &self.elements {
            let Some(after_element) = next(Self::element_data_type(element), &address) else {
                Msg::error("NoteGnuProperty", &format!("Failed to markup NoteGnuProperty at {address}"));
                return;
            };
            address = after_element;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::elf::info::elf_note::test_support::NoMemoryProgram;

    /// A `.note.gnu.property` note body: one stack-size property (8 bytes of data, `int_size` is
    /// the program's default pointer size), one no-copy-on-protected property, then an app option
    /// with three bytes.
    fn properties() -> Vec<u8> {
        let mut d = Vec::new();
        d.extend(1u32.to_le_bytes());
        d.extend(8u32.to_le_bytes());
        d.extend(0x1000u64.to_le_bytes());
        d.extend(2u32.to_le_bytes());
        d.extend(0u32.to_le_bytes());
        d.extend(0xc000_0002u32.to_le_bytes());
        d.extend(3u32.to_le_bytes());
        d.extend([0x01, 0x02, 0x03]);
        d
    }

    #[test]
    fn reads_the_property_elements_with_their_names_and_values() {
        let note = ElfNoteBase::new(4, "GNU".into(), 5, Some(properties()));
        // `NoMemoryProgram` has no address factory, so its default pointer size is 4
        let parsed = NoteGnuProperty::read(&note, &NoMemoryProgram).unwrap();
        assert_eq!(parsed.get_note_type_name(), ".note.gnu.property");
        let stack = &parsed.get_elements()[0];
        assert_eq!((stack.type_name.as_str(), stack.length), ("stack_size", 8));
        assert_eq!(stack.value, "4096 (0x00001000)");
    }

    #[test]
    fn element_names_follow_the_property_type_ranges() {
        let mut d = Vec::new();
        for (ty, len) in [(2u32, 0u32), (0xc000_0002, 0), (0xe000_0001, 0), (0x40, 0)] {
            d.extend(ty.to_le_bytes());
            d.extend(len.to_le_bytes());
        }
        let note = ElfNoteBase::new(4, "GNU".into(), 5, Some(d));
        let parsed = NoteGnuProperty::read(&note, &NoMemoryProgram).unwrap();
        let names: Vec<&str> = parsed.get_elements().iter().map(|e| e.type_name.as_str()).collect();
        assert_eq!(
            names,
            ["no_copy_on_protected", "processor opt 0xc0000002", "app opt 0xe0000001", "unknown opt 0x00000040"]
        );
        assert_eq!(parsed.get_elements()[1].value, "???");
    }

    #[test]
    fn the_structure_is_deferred_to_markup() {
        let note = ElfNoteBase::new(4, "GNU".into(), 5, Some(Vec::new()));
        assert!(NoteGnuProperty::read(&note, &NoMemoryProgram).unwrap().to_structure().is_none());
    }

    #[test]
    fn an_element_is_typed_as_its_header_and_data() {
        let element = NotePropertyElement { type_: 2, type_name: "x".into(), value: "set".into(), length: 4 };
        let s = NoteGnuProperty::element_data_type(&element);
        assert_eq!(s.get_name(), "NoteGnuPropertyElement_4");
        assert_eq!(s.get_length(), 12);
    }
}
