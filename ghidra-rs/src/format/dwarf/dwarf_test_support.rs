//! Test support: ELF64 fixtures (built with `gcc -g`) as programs whose memory blocks are the
//! file's sections, so the DWARF code runs over real compiler output.
//!
//! The `.debug_*` sections are not loaded by the ELF loader into addressable memory of their own;
//! here they are placed in blocks (named as the sections are) above the image, where
//! [`BaseSectionProvider`](crate::format::dwarf::sectionprovider::base_section_provider::BaseSectionProvider)
//! finds them by name.

use std::collections::BTreeMap;

use crate::app::plugin::core::analysis::test_support::{x86_program, Block};
use crate::app::util::opinion::elf_loader::ELF_NAME;
use crate::program::database::program_db::ProgramDB;

/// `funcs-O0-g`, built `gcc -O0 -g -no-pie` from `tests/fixtures/elf/funcs.c`.
pub(crate) const FUNCS_O0_G: &[u8] = include_bytes!("../../../tests/fixtures/elf/funcs-O0-g");
/// `funcs-O2-g`, built `gcc -O2 -g -no-pie`.
pub(crate) const FUNCS_O2_G: &[u8] = include_bytes!("../../../tests/fixtures/elf/funcs-O2-g");

/// A section of an ELF64 little endian file.
pub(crate) struct ElfSection {
    pub name: String,
    pub addr: u64,
    pub flags: u64,
    pub kind: u32,
    pub data: Vec<u8>,
}

const SHF_ALLOC: u64 = 2;
const SHF_EXECINSTR: u64 = 4;
const SHT_NOBITS: u32 = 8;

fn u16_at(b: &[u8], o: usize) -> usize {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap()) as usize
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// The sections of an ELF64 little endian file, in section header order.
pub(crate) fn elf_sections(elf: &[u8]) -> Vec<ElfSection> {
    assert_eq!(&elf[..4], b"\x7fELF");
    assert_eq!((elf[4], elf[5]), (2, 1), "ELF64 little endian only");
    let shoff = u64_at(elf, 0x28) as usize;
    let shentsize = u16_at(elf, 0x3a);
    let shnum = u16_at(elf, 0x3c);
    let shstrndx = u16_at(elf, 0x3e);
    let header = |i: usize| shoff + i * shentsize;
    let strtab_offset = u64_at(elf, header(shstrndx) + 0x18) as usize;
    (0..shnum)
        .map(|i| {
            let h = header(i);
            let name_offset = strtab_offset + u32_at(elf, h) as usize;
            let name_end = elf[name_offset..].iter().position(|b| *b == 0).unwrap() + name_offset;
            let kind = u32_at(elf, h + 4);
            let offset = u64_at(elf, h + 0x18) as usize;
            let size = u64_at(elf, h + 0x20) as usize;
            ElfSection {
                name: String::from_utf8(elf[name_offset..name_end].to_vec()).unwrap(),
                addr: u64_at(elf, h + 0x10),
                flags: u64_at(elf, h + 8),
                kind,
                data: if kind == SHT_NOBITS { Vec::new() } else { elf[offset..offset + size].to_vec() },
            }
        })
        .collect()
}

/// The DWARF sections of an ELF file, by name (`.debug_info`, ...).
pub(crate) fn debug_sections(elf: &[u8]) -> BTreeMap<String, Vec<u8>> {
    elf_sections(elf)
        .into_iter()
        .filter(|s| s.name.starts_with(".debug_"))
        .map(|s| (s.name, s.data))
        .collect()
}

/// A program for an ELF fixture: its allocated sections at their addresses and its `.debug_*`
/// sections above them, with the ELF executable format, or `None` (after saying why) when there is
/// no Ghidra distribution.
pub(crate) fn fixture_program(test: &str, elf: &[u8]) -> Option<ProgramDB> {
    let sections = elf_sections(elf);
    let mut blocks: Vec<Block<'_>> = Vec::new();
    for s in &sections {
        if s.flags & SHF_ALLOC != 0 && s.kind != SHT_NOBITS && s.addr != 0 && !s.data.is_empty() {
            blocks.push(Block { name: &s.name, start: s.addr as i64, bytes: &s.data, execute: s.flags & SHF_EXECINSTR != 0 });
        }
    }
    let mut next = 0x1000_0000i64;
    for s in sections.iter().filter(|s| s.name.starts_with(".debug_") && !s.data.is_empty()) {
        blocks.push(Block { name: &s.name, start: next, bytes: &s.data, execute: false });
        next += (s.data.len() as i64 + 0xfff) & !0xfff;
    }
    let program = x86_program(test, &blocks)?;
    program.set_executable_format(ELF_NAME);
    Some(program)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fixture_has_the_dwarf_sections_gcc_emits() {
        let sections = debug_sections(FUNCS_O0_G);
        for name in [".debug_info", ".debug_abbrev", ".debug_str", ".debug_line", ".debug_line_str"] {
            assert!(sections.get(name).is_some_and(|s| !s.is_empty()), "{name}: {:?}", sections.keys());
        }
        let text = elf_sections(FUNCS_O0_G).into_iter().find(|s| s.name == ".text").unwrap();
        assert_eq!(text.addr, 0x401070);
        assert!(text.flags & SHF_EXECINSTR != 0);
    }
}
