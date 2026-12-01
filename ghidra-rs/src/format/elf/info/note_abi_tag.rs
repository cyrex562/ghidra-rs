//! Port of `ghidra.app.util.bin.format.elf.info.NoteAbiTag`.
//!
//! An ELF note (`.note.ABI-tag`) that specifies the kernel ABI the program was built for.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::format::elf::info::elf_info_item::ElfInfoItem;
use crate::format::elf::info::elf_note::{create_note_structure, ElfNote, ElfNoteBase};
use crate::program::model::address::Address;
use crate::program::model::data::array_data_type::ArrayDataType;
use crate::program::model::data::composite::Composite;
use crate::program::model::data::dword_data_type::DWordDataType;
use crate::program::model::data::structure_data_type::StructureDataType;
use crate::program::model::listing::Program;

/// `NoteAbiTag.MIN_ABI_TAB_LEN`.
const MIN_ABI_TAB_LEN: usize = 0x10;
/// `NoteAbiTag.SECTION_NAME`.
pub const SECTION_NAME: &str = ".note.ABI-tag";

/// A `.note.ABI-tag` note.
pub struct NoteAbiTag {
    base: ElfNoteBase,
    /// 0 == Linux.
    abi_type: i32,
    /// `{ A, B, C }` == kernel version A.B.C.
    required_kernel_version: Vec<i32>,
}

impl NoteAbiTag {
    /// Deserializes a `NoteAbiTag` from an already read generic note (`read(ElfNote, Program)`).
    ///
    /// # Errors
    /// An IO error if the note is not a GNU note with a long enough description.
    pub fn read(note: &ElfNoteBase, program: &dyn Program) -> io::Result<NoteAbiTag> {
        let description_len = note.get_description().map_or(0, <[u8]>::len);
        if !note.is_gnu() || description_len < MIN_ABI_TAB_LEN {
            return Err(io::Error::other(format!(
                "Invalid .note.ABI-tag values: {}, {description_len}",
                note.get_name()
            )));
        }
        let little_endian = program.get_memory().is_none_or(|m| !m.is_big_endian());
        let mut desc_reader = note.get_description_reader(little_endian);
        let abi_type = desc_reader.read_next_int()?;
        let required_kernel_version = desc_reader.read_next_int_array(3)?;
        Ok(NoteAbiTag {
            base: ElfNoteBase::new(note.get_name_len(), note.get_name().to_string(), note.get_vendor_type(), None),
            abi_type,
            required_kernel_version,
        })
    }

    /// Reads a `NoteAbiTag` from a section's reader (`NoteAbiTag.read(ElfNote.read(br), prg)`).
    ///
    /// # Errors
    /// As for [`ElfNoteBase::read`] and [`NoteAbiTag::read`].
    pub fn read_from(br: &mut BinaryReader, program: &dyn Program) -> io::Result<NoteAbiTag> {
        let note = ElfNoteBase::read(br)?;
        NoteAbiTag::read(&note, program)
    }

    /// `getAbiType()`.
    pub fn get_abi_type(&self) -> i32 {
        self.abi_type
    }

    /// `getAbiTypeString()`.
    pub fn get_abi_type_string(&self) -> String {
        match self.abi_type {
            0 => "Linux".to_string(),
            other => format!("Unknown({other})"),
        }
    }

    /// `getRequiredKernelVersion()`.
    pub fn get_required_kernel_version(&self) -> String {
        format!(
            "{} {}.{}.{}",
            self.get_abi_type_string(),
            self.required_kernel_version[0],
            self.required_kernel_version[1],
            self.required_kernel_version[2]
        )
    }
}

impl ElfNote for NoteAbiTag {
    fn elf_note_base(&self) -> &ElfNoteBase {
        &self.base
    }

    fn get_note_value_string(&self) -> String {
        self.get_required_kernel_version()
    }

    fn get_note_type_name(&self) -> String {
        "required kernel ABI".to_string()
    }

    fn to_structure(&self) -> Option<StructureDataType> {
        let mut result = create_note_structure(None, "NoteAbiTag", false, self.base.get_name_len(), 0);
        Composite::add_with_name(
            &mut result,
            Box::new(DWordDataType::new(None)),
            Some("abiType".to_string()),
            Some("0 == Linux".to_string()),
        )
        .expect("a dword fits a growing structure");
        let versions = ArrayDataType::with_element_length(Box::new(DWordDataType::new(None)), 3, -1)
            .expect("dword is a fixed-length, non-factory element type");
        Composite::add_with_name(
            &mut result,
            Box::new(versions),
            Some("requiredKernelVersion".to_string()),
            Some("Major.minor.patch".to_string()),
        )
        .expect("a dword array fits a growing structure");
        Some(result)
    }
}

impl ElfInfoItem for NoteAbiTag {
    fn markup_program(&self, program: &dyn Program, address: &Address) {
        self.elf_note_markup_program(program, address);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::elf::info::elf_note::test_support::NoMemoryProgram;
    use crate::program::model::data::data_type::DataType;

    /// `GNU\0` note, type 1, with the given abi and kernel version.
    fn abi_note(abi: i32, kernel: [i32; 3]) -> ElfNoteBase {
        let mut desc = Vec::new();
        desc.extend(abi.to_le_bytes());
        for k in kernel {
            desc.extend(k.to_le_bytes());
        }
        ElfNoteBase::new(4, "GNU".into(), 1, Some(desc))
    }

    #[test]
    fn reads_the_abi_and_required_kernel_version() {
        let tag = NoteAbiTag::read(&abi_note(0, [3, 2, 0]), &NoMemoryProgram).unwrap();
        assert_eq!(tag.get_abi_type(), 0);
        assert_eq!(tag.get_required_kernel_version(), "Linux 3.2.0");
        assert_eq!(tag.get_note_value_string(), "Linux 3.2.0");
        assert_eq!(tag.get_note_type_name(), "required kernel ABI");
        let other = NoteAbiTag::read(&abi_note(7, [1, 2, 3]), &NoMemoryProgram).unwrap();
        assert_eq!(other.get_abi_type_string(), "Unknown(7)");
    }

    #[test]
    fn the_structure_is_the_note_header_name_abi_type_and_kernel_version() {
        let tag = NoteAbiTag::read(&abi_note(0, [3, 2, 0]), &NoMemoryProgram).unwrap();
        let s = tag.to_structure().unwrap();
        assert_eq!(s.get_name(), "NoteAbiTag");
        // namesz, descsz, type, "GNU\0", abiType, requiredKernelVersion[3]
        assert_eq!(s.get_length(), 12 + 4 + 4 + 12);
    }

    #[test]
    fn rejects_a_non_gnu_note_and_a_short_description() {
        let not_gnu = ElfNoteBase::new(4, "Foo".into(), 1, Some(vec![0; 16]));
        assert!(NoteAbiTag::read(&not_gnu, &NoMemoryProgram).is_err());
        let short = ElfNoteBase::new(4, "GNU".into(), 1, Some(vec![0; 8]));
        let err = NoteAbiTag::read(&short, &NoMemoryProgram).err().unwrap();
        assert_eq!(err.to_string(), "Invalid .note.ABI-tag values: GNU, 8");
    }
}
