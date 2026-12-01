//! A DWARF section provider that reads the sections from the program's original file bytes.
//!
//! This class has no Java counterpart. Java's ELF loader makes an overlay block of each section
//! that is not loaded into memory (`.debug_info`, ...), and `BaseSectionProvider` finds the DWARF
//! sections by their names among the program's blocks. Overlay blocks cannot be created in this
//! port (`ProgramDB.createOverlaySpace` is not ported), so the loader leaves those sections out
//! of the program's memory; the program does keep the bytes of the file it was loaded from (the
//! `FileBytes` of its memory), and this provider finds the sections in them by reading the ELF
//! section headers. [`BaseSectionProvider`](super::base_section_provider::BaseSectionProvider)
//! is tried first by the DWARF analyzer, so a program whose sections are blocks (what Java's
//! loader makes) is read as in Java.

use std::collections::HashMap;
use std::io;
use std::rc::Rc;
use std::sync::Arc;

use crate::app::util::bin::byte_array_provider::ByteArrayProvider;
use crate::filesystem::ghidra::g_binary_reader::GByteStore;
use crate::format::dwarf::sectionprovider::dwarf_section_provider::DWARFSectionProvider;
use crate::format::elf::elf_header::ElfHeader;
use crate::program::model::listing::Program;
use crate::util::task::TaskMonitor;

/// `SHT_NOBITS`: a section that occupies no space in the file.
const SHT_NOBITS: i32 = 8;

/// An in-memory byte store for a section.
struct SectionBytes {
    bytes: Arc<[u8]>,
}

impl GByteStore for SectionBytes {
    fn length(&mut self) -> io::Result<u64> {
        Ok(self.bytes.len() as u64)
    }

    fn is_valid_index(&mut self, index: u64) -> bool {
        index < self.bytes.len() as u64
    }

    fn read_byte(&mut self, index: u64) -> io::Result<u8> {
        self.bytes
            .get(index as usize)
            .copied()
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "index out of bounds"))
    }

    fn read_bytes(&mut self, index: u64, length: usize) -> io::Result<Vec<u8>> {
        let start = index as usize;
        let end = start.checked_add(length).filter(|end| *end <= self.bytes.len());
        match end {
            Some(end) => Ok(self.bytes[start..end].to_vec()),
            None => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "range out of bounds")),
        }
    }

    fn write_byte(&mut self, _index: u64, _value: u8) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "section bytes are read only"))
    }

    fn write_bytes(&mut self, _index: u64, _values: &[u8]) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "section bytes are read only"))
    }
}

/// Fetches DWARF sections from the original file bytes of an ELF program. See the module docs.
pub struct FileBytesSectionProvider {
    sections: HashMap<String, Arc<[u8]>>,
    /// Prefixes tried (in order) in front of a section name when an exact-name lookup misses, as
    /// for `BaseSectionProvider`.
    section_prefixes: Vec<String>,
}

impl FileBytesSectionProvider {
    /// A provider over the sections of the ELF file the program's memory was loaded from;
    /// `None` if the program keeps no file bytes, or they are not an ELF file with sections.
    pub fn create_section_provider_for(program: &dyn Program) -> Option<FileBytesSectionProvider> {
        let memory = program.get_memory()?;
        for file_bytes in memory.get_all_file_bytes() {
            let size = usize::try_from(file_bytes.get_size()).ok()?;
            let mut bytes = vec![0u8; size];
            let read = file_bytes.get_original_bytes(0, &mut bytes).ok()?;
            if read != size {
                continue;
            }
            if let Some(provider) = Self::from_elf_bytes(bytes) {
                return Some(provider);
            }
        }
        None
    }

    /// A provider over the sections of an ELF file (those that occupy space in the file); `None`
    /// if `bytes` is not an ELF file with section headers.
    pub fn from_elf_bytes(bytes: Vec<u8>) -> Option<FileBytesSectionProvider> {
        let provider: Rc<dyn crate::app::util::bin::byte_provider::ByteProvider> = Rc::new(ByteArrayProvider::new(bytes.clone()));
        let mut elf = ElfHeader::new(provider, None).ok()?;
        elf.parse().ok()?;
        let mut sections = HashMap::new();
        for section in elf.get_sections() {
            if section.get_type() == SHT_NOBITS || section.get_size() <= 0 {
                continue;
            }
            let (offset, size) = (usize::try_from(section.get_offset()).ok()?, usize::try_from(section.get_size()).ok()?);
            let Some(data) = offset.checked_add(size).and_then(|end| bytes.get(offset..end)) else { continue };
            sections.entry(section.get_name_as_string()).or_insert_with(|| Arc::from(data));
        }
        (!sections.is_empty()).then(|| FileBytesSectionProvider {
            sections,
            section_prefixes: vec![".".to_string(), "_".to_string(), "__".to_string()],
        })
    }

    fn get_section(&self, section_name: &str) -> Option<&Arc<[u8]>> {
        self.sections.get(section_name).or_else(|| {
            self.section_prefixes.iter().find_map(|prefix| self.sections.get(&format!("{prefix}{section_name}")))
        })
    }
}

impl DWARFSectionProvider for FileBytesSectionProvider {
    fn has_section(&self, section_names: &[&str]) -> bool {
        section_names.iter().all(|section_name| self.get_section(section_name).is_some())
    }

    fn get_section_as_byte_provider(&self, section_name: &str, _monitor: &dyn TaskMonitor) -> io::Result<Box<dyn GByteStore>> {
        match self.get_section(section_name) {
            Some(bytes) => Ok(Box::new(SectionBytes { bytes: Arc::clone(bytes) })),
            None => Err(io::Error::new(io::ErrorKind::NotFound, format!("section '{section_name}' not found"))),
        }
    }

    fn close(&mut self) -> io::Result<()> {
        self.sections.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::dwarf::dwarf_test_support::{elf_sections, FUNCS_O0_G};
    use crate::util::task::DummyMonitor;

    #[test]
    fn the_sections_of_an_elf_file_are_found_by_name_with_or_without_the_dot() {
        let provider = FileBytesSectionProvider::from_elf_bytes(FUNCS_O0_G.to_vec()).expect("an ELF file");
        assert!(provider.has_section(&["debug_info", "debug_abbrev"]));
        assert!(provider.has_section(&[".debug_str"]));
        assert!(!provider.has_section(&["debug_info", "debug_nope"]));
        let expected = elf_sections(FUNCS_O0_G).into_iter().find(|s| s.name == ".debug_info").unwrap().data;
        let mut store = provider.get_section_as_byte_provider("debug_info", &DummyMonitor).unwrap();
        assert_eq!(store.length().unwrap(), expected.len() as u64);
        assert_eq!(store.read_bytes(0, expected.len()).unwrap(), expected);
        assert_eq!(store.read_byte(0).unwrap(), expected[0]);
        assert!(!store.is_valid_index(expected.len() as u64));
        assert!(store.read_bytes(expected.len() as u64 - 1, 2).is_err());
        assert!(store.write_byte(0, 1).is_err());
        assert_eq!(
            provider.get_section_as_byte_provider("debug_nope", &DummyMonitor).err().map(|e| e.kind()),
            Some(io::ErrorKind::NotFound)
        );
    }

    #[test]
    fn a_file_that_is_not_elf_has_no_sections() {
        assert!(FileBytesSectionProvider::from_elf_bytes(vec![0u8; 100]).is_none());
        assert!(FileBytesSectionProvider::from_elf_bytes(Vec::new()).is_none());
    }

    #[test]
    fn closing_drops_the_sections() {
        let mut provider = FileBytesSectionProvider::from_elf_bytes(FUNCS_O0_G.to_vec()).unwrap();
        provider.close().unwrap();
        assert!(!provider.has_section(&["debug_info"]));
    }
}
