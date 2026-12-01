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
        .filter(|r| r.data_type == "string-utf8" && !r.address.contains("::"))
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

#[test]
fn structures_that_no_segment_loads_are_marked_up_in_overlay_blocks() {
    // `.shstrtab` has no SHF_ALLOC: Java lays it in a `.shstrtab` overlay of the OTHER space and
    // marks its strings up there, as it does for the section headers when no segment holds them
    let (program, rows, log) = load_markup(image_with_string_table());
    let overlay_rows: Vec<&DataRow> = rows.iter().filter(|r| r.address.contains("::")).collect();
    // ".strtab\0" and ".shstrtab\0" after the leading NUL
    let shstrtab: Vec<(&str, u32)> = overlay_rows
        .iter()
        .filter(|r| r.address.starts_with(".shstrtab::"))
        .map(|r| (r.address.as_str(), r.length))
        .collect();
    assert_eq!(shstrtab, vec![(".shstrtab::00000001", 8), (".shstrtab::00000009", 10)], "{rows:?}\n{log}");
    assert!(overlay_rows.iter().all(|r| r.data_type == "string-utf8"), "{overlay_rows:?}");
    // the overlay holds the string table's bytes
    let block = program.get_memory().unwrap().get_block_by_name(".shstrtab").unwrap();
    assert!(block.is_overlay());
    let mut first = [0u8; 8];
    assert_eq!(program.get_memory().unwrap().get_bytes(&block.get_start().add(1).unwrap(), &mut first), 8);
    assert_eq!(&first, b".strtab\0");
}

#[test]
fn the_section_headers_not_in_any_segment_become_an_overlay_array() {
    // a PT_LOAD over only the first bytes of the file: the section header table is not loaded
    let mut img = image_with_string_table();
    img.add_segment(1, PF_R, 0, BASE, 0, 0);
    img.segments[0].p_filesz = 0x40;
    img.segments[0].p_memsz = 0x40;
    let bytes = img.build();
    let program: Arc<dyn Program> = Arc::new(ProgramDB::new("elf".into(), test_language(8, false)).unwrap());
    let log = Arc::new(MessageLog::new());
    let elf = ElfHeader::new(provider(bytes), None).unwrap();
    load_elf(elf, Arc::clone(&program), &image_base_option("400000"), &log, &DummyMonitor).unwrap();
    let rows = data_from_program(program.as_program_db().unwrap());
    let shdrs = rows.iter().find(|r| r.data_type.starts_with("Elf64_Shdr[")).expect("section headers");
    assert_eq!(shdrs.address, "_elfsectionheaders::00000000");
    assert_eq!(shdrs.data_type, "Elf64_Shdr[3]");
    assert_eq!(shdrs.length, 3 * 64);
    let block = program.get_memory().unwrap().get_block_by_name("_elfSectionHeaders").unwrap();
    assert_eq!((block.get_size(), block.is_overlay(), block.get_comment()), (192, true, Some("Elf Section Headers")));
}
