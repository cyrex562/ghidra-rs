//! Tests of the listing markup (`markup.rs`): synthetic images with one `PT_LOAD` over the whole
//! file, so the ELF header, program headers, section headers and the loaded string and symbol
//! tables all have load addresses.

use super::*;
use crate::app::seam_stubs::new_string;
use crate::app::plugin::core::analysis::parity::{data_from_program, DataRow};
use crate::app::util::memory_block_utils::tests::test_language;
use crate::format::elf::elf_section_header_constants::{SHF_ALLOC, SHT_STRTAB};
use crate::format::elf::elf_test_image::{provider, ElfImage, StrTab};
use crate::program::database::program_db::ProgramDB;
use crate::util::task::DummyMonitor;

const PF_R: u32 = 4;
const BASE: u64 = 0x400000;

/// Loads `img` (one `PT_LOAD` covering the whole file at [`BASE`]) into a fresh program and
/// returns its defined data.
fn load_markup(mut img: ElfImage) -> (Arc<dyn Program>, Vec<DataRow>, String) {
    img.add_segment(1, PF_R, 0, BASE, 0, 0);
    let len = img.build().len() as u64;
    img.segments[0].p_filesz = len;
    img.segments[0].p_memsz = len;
    let bytes = img.build();
    let program: Arc<dyn Program> = Arc::new(ProgramDB::new("elf".into(), test_language(8, false)).unwrap());
    let log = Arc::new(MessageLog::new());
    let elf = ElfHeader::new(provider(bytes), None).unwrap();
    let options = image_base_option("400000");
    load_elf(elf, Arc::clone(&program), &options, &log, &DummyMonitor).unwrap();
    let rows = data_from_program(program.as_program_db().unwrap());
    (program, rows, log.to_string())
}

fn image_base_option(hex: &str) -> Vec<Box<dyn Option>> {
    vec![new_string(options_factory::IMAGE_BASE_OPTION_NAME).value(Box::new(hex.to_string())).build()]
}

fn row(address: u64, length: u32, data_type: &str) -> DataRow {
    DataRow { address: format!("{address:08x}"), length, data_type: data_type.into() }
}

/// An image whose `.shstrtab` and `.strtab` are loaded (`SHF_ALLOC`), with the strings
/// `"", "alpha", "beta"` in `.strtab`.
fn image_with_string_table() -> ElfImage {
    let mut img = ElfImage::new(true, true);
    img.e_machine = 62;
    let mut strtab = StrTab::new();
    strtab.add("alpha");
    strtab.add("beta");
    let bytes = strtab.bytes();
    let off = img.next_offset();
    img.add_section(".strtab", SHT_STRTAB, SHF_ALLOC as u64, BASE + off, &bytes);
    img
}

#[test]
fn the_elf_program_and_section_headers_are_marked_up_as_structures() {
    let (_, rows, log) = load_markup(image_with_string_table());
    let by_type = |t: &str| rows.iter().find(|r| r.data_type == t).cloned();
    assert_eq!(by_type("Elf64_Ehdr"), Some(row(BASE, 64, "Elf64_Ehdr")), "{rows:?}\n{log}");
    // e_phoff is right after the header: one program header of 56 bytes
    assert_eq!(by_type("Elf64_Phdr[1]"), Some(row(BASE + 64, 56, "Elf64_Phdr[1]")));
    // null section, .strtab, .shstrtab
    let shdrs = rows.iter().find(|r| r.data_type.starts_with("Elf64_Shdr[")).expect("section headers");
    assert_eq!(shdrs.data_type, "Elf64_Shdr[3]");
    assert_eq!(shdrs.length, 3 * 64);
}

#[test]
fn a_loaded_string_table_is_marked_up_as_utf8_strings_after_its_leading_nul() {
    let (_, rows, log) = load_markup(image_with_string_table());
    let strings: Vec<(u64, u32)> = rows
        .iter()
        .filter(|r| r.data_type == "string-utf8")
        .map(|r| (u64::from_str_radix(&r.address, 16).unwrap(), r.length))
        .collect();
    // "alpha\0" then "beta\0", from the byte after the table's leading NUL
    assert_eq!(strings.len(), 2, "{rows:?}\n{log}");
    assert_eq!(strings[0].1, 6);
    assert_eq!(strings[1].0, strings[0].0 + 6);
    assert_eq!(strings[1].1, 5);
}

#[test]
fn markup_is_not_repeated_over_existing_data_of_the_same_type() {
    let (program, rows, _) = load_markup(image_with_string_table());
    let db = program.as_program_db().unwrap();
    let header = db.defined_data_at(&program.get_image_base().unwrap().space().address(BASE as i64)).unwrap();
    assert_eq!(header.length(), 64);
    assert_eq!(rows.iter().filter(|r| r.data_type == "Elf64_Ehdr").count(), 1);
}
