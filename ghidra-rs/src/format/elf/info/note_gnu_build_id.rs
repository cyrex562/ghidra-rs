//! Port of `ghidra.app.util.bin.format.elf.info.NoteGnuBuildId`.
//!
//! An ELF note (`.note.gnu.build-id`) that contains the build id hash.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::format::elf::info::elf_info_item::ElfInfoItem;
use crate::format::elf::info::elf_note::{create_note_structure, ElfNote, ElfNoteBase};
use crate::program::model::address::Address;
use crate::program::model::data::array_data_type::ArrayDataType;
use crate::program::model::data::byte_data_type::ByteDataType;
use crate::program::model::data::composite::Composite;
use crate::program::model::data::structure_data_type::StructureDataType;
use crate::program::model::listing::Program;

/// `NoteGnuBuildId.SECTION_NAME`.
pub const SECTION_NAME: &str = ".note.gnu.build-id";

/// A `.note.gnu.build-id` note.
pub struct NoteGnuBuildId {
    base: ElfNoteBase,
}

impl NoteGnuBuildId {
    /// Deserializes a `NoteGnuBuildId` from an already read generic note (`read(ElfNote,
    /// Program)`; the program is unused).
    ///
    /// # Errors
    /// An IO error if the note is not a GNU note with a description.
    pub fn read(note: &ElfNoteBase, _program: &dyn Program) -> io::Result<NoteGnuBuildId> {
        let description_len = note.get_description().map_or(0, <[u8]>::len);
        if !note.is_gnu() || description_len == 0 {
            return Err(io::Error::other(format!(
                "Invalid .note.gnu.build-id values: {}, {description_len}",
                note.get_name()
            )));
        }
        Ok(NoteGnuBuildId {
            base: ElfNoteBase::new(
                note.get_name_len(),
                note.get_name().to_string(),
                note.get_vendor_type(),
                note.get_description().map(<[u8]>::to_vec),
            ),
        })
    }

    /// Reads a `NoteGnuBuildId` from a section's reader.
    ///
    /// # Errors
    /// As for [`ElfNoteBase::read`] and [`NoteGnuBuildId::read`].
    pub fn read_from(br: &mut BinaryReader, program: &dyn Program) -> io::Result<NoteGnuBuildId> {
        let note = ElfNoteBase::read(br)?;
        NoteGnuBuildId::read(&note, program)
    }
}

impl ElfNote for NoteGnuBuildId {
    fn elf_note_base(&self) -> &ElfNoteBase {
        &self.base
    }

    fn get_note_type_name(&self) -> String {
        "GNU BuildId".to_string()
    }

    fn to_structure(&self) -> Option<StructureDataType> {
        let mut result = create_note_structure(None, "GnuBuildId", false, self.base.get_name_len(), 0);
        let hash =
            ArrayDataType::with_element_length(Box::new(ByteDataType::new(None)), self.base.get_description_len(), -1)
                .expect("byte is a fixed-length, non-factory element type");
        Composite::add_with_name(&mut result, Box::new(hash), Some("hash".to_string()), None)
            .expect("a byte array fits a growing structure");
        Some(result)
    }
}

impl ElfInfoItem for NoteGnuBuildId {
    fn markup_program(&self, program: &dyn Program, address: &Address) {
        self.elf_note_markup_program(program, address);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::elf::info::elf_note::test_support::NoMemoryProgram;
    use crate::program::model::data::data_type::DataType;

    #[test]
    fn the_structure_is_the_note_header_name_and_hash() {
        let note = ElfNoteBase::new(4, "GNU".into(), 3, Some(vec![0xab; 20]));
        let id = NoteGnuBuildId::read(&note, &NoMemoryProgram).unwrap();
        assert_eq!(id.get_note_type_name(), "GNU BuildId");
        assert_eq!(id.get_note_value_string(), "ab".repeat(20));
        let s = id.to_structure().unwrap();
        assert_eq!(s.get_name(), "GnuBuildId");
        assert_eq!(s.get_length(), 12 + 4 + 20);
    }

    #[test]
    fn rejects_a_non_gnu_note_and_an_empty_description() {
        let not_gnu = ElfNoteBase::new(4, "Foo".into(), 3, Some(vec![1]));
        assert!(NoteGnuBuildId::read(&not_gnu, &NoMemoryProgram).is_err());
        let empty = ElfNoteBase::new(4, "GNU".into(), 3, Some(Vec::new()));
        let err = NoteGnuBuildId::read(&empty, &NoMemoryProgram).err().unwrap();
        assert_eq!(err.to_string(), "Invalid .note.gnu.build-id values: GNU, 0");
    }
}
