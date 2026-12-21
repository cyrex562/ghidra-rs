//! `ElfProgramBuilder` phase-1 tests: synthetic ELF images loaded into a real `ProgramDB`, with
//! the block layout Java's `ElfProgramBuilder` produces for the same image.

use super::*;
use crate::app::seam_stubs::new_string;
use crate::app::util::memory_block_utils::tests::test_language;
use crate::format::elf::elf_section_header_constants::{SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE};
use crate::format::elf::elf_test_image::{provider, ElfImage};
use crate::program::database::program_db::ProgramDB;
use crate::util::task::DummyMonitor;

const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

/// One block as the tests compare it: name, start, size, r/w/x, initialized, comment.
#[derive(Debug, PartialEq)]
struct B {
    name: String,
    start: i64,
    size: u64,
    rwx: &'static str,
    init: bool,
    comment: String,
}

fn rwx(r: bool, w: bool, x: bool) -> &'static str {
    match (r, w, x) {
        (true, false, false) => "r--",
        (true, true, false) => "rw-",
        (true, false, true) => "r-x",
        (true, true, true) => "rwx",
        (false, false, false) => "---",
        (false, true, false) => "-w-",
        (false, false, true) => "--x",
        (false, true, true) => "-wx",
    }
}

/// The program's blocks in ordinary (non-overlay) address spaces.
fn blocks(program: &dyn Program) -> Vec<B> {
    blocks_where(program, false)
}

/// The program's blocks in overlay spaces (the OTHER-space blocks of non-loaded data).
fn overlay_blocks(program: &dyn Program) -> Vec<B> {
    blocks_where(program, true)
}

fn blocks_where(program: &dyn Program, overlay: bool) -> Vec<B> {
    program
        .get_memory()
        .unwrap()
        .get_block_handles()
        .iter()
        .filter(|b| b.read().unwrap().is_overlay() == overlay)
        .map(|b| {
            let b = b.read().unwrap();
            B {
                name: b.get_name().to_string(),
                start: b.get_start().offset(),
                size: b.get_size(),
                rwx: rwx(b.is_read(), b.is_write(), b.is_execute()),
                init: b.is_initialized(),
                comment: b.get_comment().unwrap_or("").to_string(),
            }
        })
        .collect()
}

fn b(name: &str, start: i64, size: u64, rwx: &'static str, init: bool, comment: &str) -> B {
    B { name: name.into(), start, size, rwx, init, comment: comment.into() }
}

fn image_base_option(hex: &str) -> Vec<Box<dyn Option>> {
    vec![new_string(options_factory::IMAGE_BASE_OPTION_NAME)
        .value(Box::new(hex.to_string()))
        .build()]
}

/// Loads `bytes` the way `ElfLoader.load` does, into a fresh `ProgramDB` whose default space is
/// `space_bytes` wide.
fn load(bytes: Vec<u8>, space_bytes: u8, options: &[Box<dyn Option>]) -> (Arc<dyn Program>, Arc<MessageLog>) {
    let program: Arc<dyn Program> =
        Arc::new(ProgramDB::new("elf".into(), test_language(space_bytes, false)).unwrap());
    let log = Arc::new(MessageLog::new());
    let elf = ElfHeader::new(provider(bytes), None).unwrap();
    load_elf(elf, Arc::clone(&program), options, &log, &DummyMonitor).unwrap();
    (program, log)
}

/// A typical small executable: `.text` (RX), `.rodata` (R), `.data` + `.bss` (RW), a
/// non-allocated `.comment`, each allocated section covered by its own PT_LOAD.
fn typical_image(is64: bool, e_machine: u16, base: u64) -> (ElfImage, Vec<u8>) {
    let mut img = ElfImage::new(is64, true);
    img.e_machine = e_machine;
    img.e_entry = base + 0x1000;
    let text: Vec<u8> = (0..0x40u8).collect();
    let rodata: Vec<u8> = (0x80..0xA0u8).collect();
    let data: Vec<u8> = vec![0x11; 0x10];
    let t = img.add_section(".text", 1, (SHF_ALLOC | SHF_EXECINSTR) as u64, base + 0x1000, &text);
    let r = img.add_section(".rodata", 1, SHF_ALLOC as u64, base + 0x2000, &rodata);
    let d = img.add_section(".data", 1, (SHF_ALLOC | SHF_WRITE) as u64, base + 0x3000, &data);
    let bss = img.add_section(".bss", 8, (SHF_ALLOC | SHF_WRITE) as u64, base + 0x3010, &[]);
    img.section_mut(bss).sh_size = 0x100;
    img.add_section(".comment", 1, 0, 0, b"GCC: test\0");
    let (t_off, r_off, d_off) = (
        img.section_mut(t).sh_offset,
        img.section_mut(r).sh_offset,
        img.section_mut(d).sh_offset,
    );
    img.add_segment(1, PF_R | PF_X, t_off, base + 0x1000, 0x40, 0x40);
    img.add_segment(1, PF_R, r_off, base + 0x2000, 0x20, 0x20);
    img.add_segment(1, PF_R | PF_W, d_off, base + 0x3000, 0x10, 0x110);
    let bytes = img.build();
    (img, bytes)
}

#[test]
fn elf64_x86_64_sections_become_blocks() {
    let (_, bytes) = typical_image(true, 62, 0x400000);
    let (program, log) = load(bytes, 8, &image_base_option("401000"));
    assert_eq!(
        blocks(program.as_ref()),
        vec![
            b(".text", 0x401000, 0x40, "r-x", true, "SHT_PROGBITS  [0x401000 - 0x40103f]"),
            b(".rodata", 0x402000, 0x20, "r--", true, "SHT_PROGBITS  [0x402000 - 0x40201f]"),
            b(".data", 0x403000, 0x10, "rw-", true, "SHT_PROGBITS  [0x403000 - 0x40300f]"),
            b(".bss", 0x403010, 0x100, "rw-", false, "SHT_NOBITS  [0x403010 - 0x40310f]"),
        ]
    );
    let memory = program.get_memory().unwrap();
    let ram = program.get_image_base().unwrap().space().clone();
    let mut text = [0u8; 0x40];
    assert_eq!(memory.get_bytes(&ram.address(0x401000), &mut text), 0x40);
    assert_eq!(text.to_vec(), (0..0x40u8).collect::<Vec<_>>());
    assert_eq!(memory.get_byte(&ram.address(0x402005)).unwrap(), 0x85);
    assert!(memory.get_byte(&ram.address(0x403020)).is_err(), ".bss is uninitialized");
    let source = memory.get_block_handle(&ram.address(0x401000)).unwrap();
    assert_eq!(source.read().unwrap().get_source_name(), Some(BLOCK_SOURCE_NAME));
    // the non-allocated sections, the file header and the headers that no segment loads are
    // blocks of their own in OTHER-space overlays: no permissions, one overlay space each
    let overlays: Vec<(String, u64, &str, bool)> =
        overlay_blocks(program.as_ref()).into_iter().map(|b| (b.name, b.size, b.rwx, b.init)).collect();
    let names: Vec<&str> = overlays.iter().map(|o| o.0.as_str()).collect();
    for expected in [".comment", ".shstrtab", "_elfHeader", "_elfProgramHeaders", "_elfSectionHeaders"] {
        assert!(names.contains(&expected), "{expected} in {names:?}\n{log}");
    }
    assert!(overlays.iter().all(|o| o.2 == "---" && o.3), "{overlays:?}");
    let comment = overlay_blocks(program.as_ref()).into_iter().find(|b| b.name == ".comment").unwrap();
    assert_eq!((comment.start, comment.size), (0, 10));
    assert_eq!(comment.comment, "SHT_PROGBITS [not-loaded]");
    let other = ghidra_rs_other_space();
    let comment_block = program.get_memory().unwrap().get_block_by_name(".comment").unwrap();
    let comment_start = comment_block.get_start();
    assert!(comment_start.space().is_overlay_space());
    assert_eq!(comment_start.space().overlayed_space(), Some(&other));
    assert_eq!(comment_start.format(true, 8), ".comment::00000000");
    // the block's bytes are the section's bytes, read through the overlay address
    let mut bytes = [0u8; 10];
    assert_eq!(program.get_memory().unwrap().get_bytes(&comment_start, &mut bytes), 10);
    assert_eq!(&bytes, b"GCC: test\0");
    // the `.comment` strings are marked up there, as `ElfComment` does for a loaded section
    let rows = crate::app::plugin::core::analysis::parity::data_from_program(program.as_program_db().unwrap());
    let comment_row = rows.iter().find(|r| r.address == ".comment::00000000").expect("ElfComment markup");
    assert_eq!((comment_row.length, comment_row.data_type.as_str()), (10, "string-utf8"));
    assert!(program.get_memory().unwrap().has_file_bytes());
}

/// `addProgramProperties`: the file type and whether the image is relocatable come from `e_type`: an
/// executable is not (so the address-table analyzers' relocation guide does not apply to it, though
/// its `.rela.dyn` has entries), a shared object and a relocatable object are.
#[test]
fn the_elf_file_type_decides_the_relocatable_property() {
    for (e_type, file_type, relocatable) in [
        (1u16, "relocatable", "true"),
        (2, "executable", "false"),
        (3, "shared object", "true"),
        (4, "core", "true"),
        (9, "unknown", "false"),
    ] {
        let (mut img, _) = typical_image(true, 62, 0x400000);
        img.e_type = e_type;
        let bytes = img.build();
        let (program, _) = load(bytes, 8, &image_base_option("401000"));
        let db = program.as_program_db().expect("a ProgramDB");
        assert_eq!(db.get_program_info("ELF File Type").as_deref(), Some(file_type), "e_type {e_type}");
        assert_eq!(db.get_program_info("Relocatable").as_deref(), Some(relocatable), "e_type {e_type}");
        assert_eq!(db.get_program_info("ELF Original Image Base").as_deref(), Some("0x401000"));
        assert_eq!(db.get_program_info("ELF Prelinked").as_deref(), Some("false"));
    }
}

/// `AddressSpace.OTHER_SPACE`.
fn ghidra_rs_other_space() -> Arc<AddressSpace> {
    Arc::clone(AddressSpace::other_space())
}

#[test]
fn image_base_option_sets_program_image_base() {
    let (_, bytes) = typical_image(true, 62, 0x400000);
    let (program, _) = load(bytes, 8, &image_base_option("401000"));
    assert_eq!(program.get_image_base().unwrap().offset(), 0x401000);
}

#[test]
fn without_image_base_option_blocks_are_relative_to_existing_base() {
    // Java: "Using existing program image base of 00000000"; addresses are rebased by
    // (programImageBase - elfImageBase) = -0x401000.
    let (_, bytes) = typical_image(true, 62, 0x400000);
    let (program, log) = load(bytes, 8, &[]);
    assert!(log.to_string().contains("Using existing program image base of"));
    let starts: Vec<i64> = blocks(program.as_ref()).iter().map(|b| b.start).collect();
    assert_eq!(starts, vec![0x0, 0x1000, 0x2000, 0x2010]);
}

#[test]
fn elf64_aarch64_rebased_image() {
    // AArch64 (EM_AARCH64 = 183) shared-object-style image loaded at a chosen image base.
    let (_, bytes) = typical_image(true, 183, 0x0);
    let (program, _) = load(bytes, 8, &image_base_option("101000"));
    let got: Vec<(String, i64, &str)> =
        blocks(program.as_ref()).into_iter().map(|b| (b.name, b.start, b.rwx)).collect();
    assert_eq!(
        got,
        vec![
            (".text".into(), 0x101000, "r-x"),
            (".rodata".into(), 0x102000, "r--"),
            (".data".into(), 0x103000, "rw-"),
            (".bss".into(), 0x103010, "rw-"),
        ]
    );
}

#[test]
fn segments_only_image_keeps_execute_and_zero_extends() {
    let mut img = ElfImage::new(true, true);
    img.no_sections = true;
    let code: Vec<u8> = (1..=0x40u8).collect();
    let code_off = img.append(&code);
    let data_off = img.append(&[0x22; 0x10]);
    img.add_segment(1, PF_R | PF_X, code_off, 0x400000, 0x40, 0x40);
    img.add_segment(1, PF_R | PF_W, data_off, 0x401000, 0x10, 0x100);
    let (program, _) = load(img.build(), 8, &image_base_option("400000"));
    assert_eq!(
        blocks(program.as_ref()),
        vec![
            b("segment_0", 0x400000, 0x40, "r-x", true, "Loadable segment  [0x400000 - 0x40003f]"),
            b(
                "segment_1",
                0x401000,
                0x100,
                "rw-",
                true,
                "Loadable segment  [0x401000 - 0x4010ff] (zero-extended)"
            ),
        ]
    );
    let memory = program.get_memory().unwrap();
    let ram = program.get_image_base().unwrap().space().clone();
    assert_eq!(memory.get_byte(&ram.address(0x400000)).unwrap(), 1);
    assert_eq!(memory.get_byte(&ram.address(0x401050)).unwrap(), 0);
}

#[test]
fn segment_with_sections_keeps_its_execute_bit_and_fragments() {
    // A PT_LOAD that covers .text plus bytes no section claims: the segment's leftover bytes
    // become `segment_0.N` blocks. The release keeps the segment's execute bit whether or not
    // sections are present (the development snapshot disabled it when they were).
    let mut img = ElfImage::new(true, true);
    let pre: Vec<u8> = vec![0x90; 0x20];
    let pre_off = img.append(&pre);
    let text: Vec<u8> = vec![0xC3; 0x20];
    let t = img.add_section(".text", 1, (SHF_ALLOC | SHF_EXECINSTR) as u64, 0x400020, &text);
    let t_off = img.section_mut(t).sh_offset;
    assert_eq!(t_off, pre_off + 0x20);
    img.add_segment(1, PF_R | PF_X, pre_off, 0x400000, 0x40, 0x40);
    let (program, _) = load(img.build(), 8, &image_base_option("400000"));
    assert_eq!(
        blocks(program.as_ref()),
        vec![
            b(
                "segment_0.1",
                0x400000,
                0x20,
                "r-x",
                true,
                "Loadable segment  [0x400000 - 0x40003f]"
            ),
            b(".text", 0x400020, 0x20, "r-x", true, "SHT_PROGBITS  [0x400020 - 0x40003f]"),
        ]
    );
}

#[test]
fn a_section_inside_a_load_segment_takes_the_segments_permissions_in_the_release() {
    // .text is SHF_ALLOC|SHF_EXECINSTR but its PT_LOAD is read/write only: the release defers to
    // the segment (the development snapshot used the section's flags)
    let mut img = ElfImage::new(true, true);
    let text: Vec<u8> = vec![0xC3; 0x20];
    let t = img.add_section(".text", 1, (SHF_ALLOC | SHF_EXECINSTR) as u64, 0x400000, &text);
    let t_off = img.section_mut(t).sh_offset;
    img.add_segment(1, PF_R | PF_W, t_off, 0x400000, 0x20, 0x20);
    let (program, _) = load(img.build(), 8, &image_base_option("400000"));
    let blocks = blocks(program.as_ref());
    let text = blocks.iter().find(|b| b.name == ".text").expect(".text block");
    assert_eq!(text.rwx, "rw-");
}

/// A `.cold` part of a function (a local `STT_FUNC` symbol named `<function>.cold`) is code but
/// not a function entry: the release marks it in the `CodeMap` and `ColdEntries` properties
/// instead of creating a function there.
mod cold_function_parts {
    use super::*;
    use crate::format::elf::elf_section_header_constants::{SHT_STRTAB, SHT_SYMTAB};
    use crate::format::elf::elf_symbol::{STB_LOCAL, STT_FUNC};
    use crate::format::elf::elf_test_image::StrTab;
    use crate::program::model::address::Address;

    const BASE: u64 = 0x400000;

    #[test]
    fn a_cold_symbol_is_marked_as_code_and_cold_and_is_not_a_function() {
        let mut img = ElfImage::new(true, true);
        let e = img.enc;
        let t = img.add_section(".text", 1, (SHF_ALLOC | SHF_EXECINSTR) as u64, BASE + 0x1000, &[0x90; 0x40]);
        let mut strtab = StrTab::new();
        let hot = strtab.add("work");
        let cold = strtab.add("work.cold");
        let strtab_idx = img.add_section(".strtab", SHT_STRTAB, 0, 0, &strtab.bytes());
        let mut syms = e.sym(0, 0, 0, 0, 0, 0);
        syms.extend(e.sym(hot, BASE + 0x1000, 8, (STB_LOCAL << 4) | STT_FUNC, 0, t as u16));
        syms.extend(e.sym(cold, BASE + 0x1020, 8, (STB_LOCAL << 4) | STT_FUNC, 0, t as u16));
        let symtab = img.add_section(".symtab", SHT_SYMTAB, 0, 0, &syms);
        img.section_mut(symtab).sh_link = strtab_idx;
        img.section_mut(symtab).sh_info = 1;
        img.section_mut(symtab).sh_entsize = e.sym_size();
        let t_off = img.section_mut(t).sh_offset;
        img.add_segment(1, PF_R | PF_X, t_off, BASE + 0x1000, 0x40, 0x40);
        let (program, _) = load(img.build(), 8, &image_base_option("401000"));

        let db = program.as_program_db().unwrap();
        let ram = program.get_image_base().unwrap().space().clone();
        let hot_addr = Address::new(ram.clone(), (BASE + 0x1000) as i64);
        let cold_addr = Address::new(ram, (BASE + 0x1020) as i64);
        let functions = db.get_function_store();
        let functions = functions.read().unwrap();
        assert!(functions.function_at(&hot_addr).is_some(), "the entry symbol is a function");
        assert!(functions.function_at(&cold_addr).is_none(), "the .cold part is not");
        assert!(db.address_set_property(crate::program::model::listing::COLD_ENTRY_MAP_NAME).contains(&cold_addr));
        assert!(db.address_set_property(crate::program::model::listing::CODE_MAP_NAME).contains(&cold_addr));
        assert!(!db.address_set_property(crate::program::model::listing::COLD_ENTRY_MAP_NAME).contains(&hot_addr));
    }
}

#[test]
fn zero_filler_segment_fragment_is_discarded() {
    // Same as above but the segment-only bytes are zero and smaller than the 0xff discard
    // size: Java drops them ("Discarding ... alignment/filler").
    let mut img = ElfImage::new(true, true);
    let pre_off = img.append(&[0u8; 0x20]);
    let t = img.add_section(".text", 1, (SHF_ALLOC | SHF_EXECINSTR) as u64, 0x400020, &[0xC3; 0x20]);
    assert_eq!(img.section_mut(t).sh_offset, pre_off + 0x20);
    img.add_segment(1, PF_R | PF_X, pre_off, 0x400000, 0x40, 0x40);
    let (program, _) = load(img.build(), 8, &image_base_option("400000"));
    let names: Vec<String> = blocks(program.as_ref()).into_iter().map(|b| b.name).collect();
    assert_eq!(names, vec![".text".to_string()]);
}

#[test]
fn relocatable_object_sections_are_packed_at_image_base() {
    // ET_REL: allocated sections at address 0 are packed from the image base, each aligned.
    let mut img = ElfImage::new(true, true);
    img.e_type = 1;
    let t = img.add_section(".text", 1, (SHF_ALLOC | SHF_EXECINSTR) as u64, 0, &[0xC3; 0x13]);
    img.section_mut(t).sh_addralign = 0x10;
    let d = img.add_section(".data", 1, (SHF_ALLOC | SHF_WRITE) as u64, 0, &[0x5A; 0x8]);
    img.section_mut(d).sh_addralign = 0x10;
    let (program, _) = load(img.build(), 8, &image_base_option("100000"));
    let got: Vec<(String, i64, u64)> =
        blocks(program.as_ref()).into_iter().map(|b| (b.name, b.start, b.size)).collect();
    assert_eq!(got, vec![(".text".into(), 0x100000, 0x13), (".data".into(), 0x100020, 0x8)]);
}

#[test]
fn elf32_little_endian_layout() {
    let (_, bytes) = typical_image(false, 3, 0x8048000);
    let (program, _) = load(bytes, 4, &image_base_option("8049000"));
    let got: Vec<(String, i64)> = blocks(program.as_ref()).into_iter().map(|b| (b.name, b.start)).collect();
    assert_eq!(
        got,
        vec![
            (".text".into(), 0x8049000),
            (".rodata".into(), 0x804a000),
            (".data".into(), 0x804b000),
            (".bss".into(), 0x804b010),
        ]
    );
}

#[test]
fn section_comment_matches_java_format() {
    assert_eq!(get_section_comment(0x1000, 0x10, 1, Some("SHT_PROGBITS"), true), "SHT_PROGBITS  [0x1000 - 0x100f]");
    assert_eq!(get_section_comment(0x1000, 0x10, 2, None, true), "[0x1000 - 0x1007]");
    assert_eq!(get_section_comment(0, 4, 1, Some("SHT_STRTAB"), false), "SHT_STRTAB [not-loaded]");
}

/// Loads the host's `/bin/ls` (when present) with the image base Ghidra's options would pick.
#[test]
fn bin_ls_smoke() {
    let path = std::path::Path::new("/bin/ls");
    let Ok(bytes) = std::fs::read(path) else {
        return;
    };
    if bytes.len() < 0x40 || bytes[..4] != [0x7f, b'E', b'L', b'F'] || bytes[4] != 2 || bytes[5] != 1 {
        return; // not a 64-bit little-endian ELF
    }
    let probe = ElfHeader::new(provider(bytes.clone()), None).unwrap();
    let mut image_base = probe.find_image_base();
    if image_base == 0 && (probe.is_relocatable() || probe.is_shared_object()) {
        image_base = options_factory::IMAGE64_BASE_DEFAULT;
    }
    let entry = probe.e_entry();
    let elf_image_base = {
        let mut h = ElfHeader::new(provider(bytes.clone()), None).unwrap();
        h.parse().unwrap();
        h.get_image_base()
    };
    let (program, _) = load(bytes, 8, &image_base_option(&format!("{image_base:x}")));
    let all = blocks(program.as_ref());
    assert!(!all.is_empty());
    let entry_addr = entry - elf_image_base + image_base;
    let entry_block = all
        .iter()
        .find(|b| b.start <= entry_addr && entry_addr < b.start + b.size as i64)
        .unwrap_or_else(|| panic!("no block contains entry {entry_addr:#x}: {all:?}"));
    assert!(entry_block.rwx.ends_with('x'), "{entry_block:?}");
    assert!(entry_block.init);
    assert!(all.iter().any(|b| b.name == ".text"));
}

/// End to end with a real language: `/bin/ls` into a `ProgramDB` built on the decoded
/// `x86-64.sla` from the local Ghidra distribution (both optional on the host). The bytes at the
/// entry point must be the file's bytes at the entry's file offset.
#[test]
fn bin_ls_with_real_x86_64_language() {
    use crate::pcode::utils::sla_format::{build_decoder, tests::dist_sla};
    use crate::program::model::address::DefaultAddressFactory;
    use crate::program::model::lang::sleigh::SleighLanguage;

    let Some(sla) = dist_sla("x86", "x86-64.sla") else {
        return;
    };
    let Ok(bytes) = std::fs::read("/bin/ls") else {
        return;
    };
    if bytes.len() < 0x40 || bytes[..4] != [0x7f, b'E', b'L', b'F'] || bytes[4] != 2 || bytes[5] != 1 || bytes[18] != 62 {
        return; // not x86-64
    }
    let decoder = build_decoder(&sla, Arc::new(DefaultAddressFactory::new(vec![]))).unwrap();
    let language = Arc::new(SleighLanguage::decode(&decoder, "x86:LE:64:default".to_string()).unwrap());
    let program: Arc<dyn Program> = Arc::new(ProgramDB::new("ls".into(), language).unwrap());

    let parsed = {
        let mut h = ElfHeader::new(provider(bytes.clone()), None).unwrap();
        h.parse().unwrap();
        h
    };
    let mut image_base = parsed.find_image_base();
    if image_base == 0 && parsed.is_shared_object() {
        image_base = options_factory::IMAGE64_BASE_DEFAULT;
    }
    let adjust = image_base - parsed.get_image_base();
    let text = parsed.get_section(".text").unwrap().expect(".text");
    let entry = parsed.e_entry();
    let entry_file_offset = (entry - text.get_address() + text.get_offset()) as usize;

    let log = Arc::new(MessageLog::new());
    let elf = ElfHeader::new(provider(bytes.clone()), None).unwrap();
    load_elf(elf, Arc::clone(&program), &image_base_option(&format!("{image_base:x}")), &log, &DummyMonitor).unwrap();

    let memory = program.get_memory().unwrap();
    let ram = program.get_image_base().unwrap().space().clone();
    let entry_addr = ram.address(entry + adjust);
    let block = memory.get_block_handle(&entry_addr).expect("entry is in memory");
    {
        let b = block.read().unwrap();
        assert_eq!(b.get_name(), ".text");
        assert!(b.is_execute() && b.is_read() && !b.is_write());
    }
    let mut got = [0u8; 16];
    assert_eq!(memory.get_bytes(&entry_addr, &mut got), 16);
    assert_eq!(&got[..], &bytes[entry_file_offset..entry_file_offset + 16]);
    let names: Vec<String> = blocks(program.as_ref()).into_iter().map(|b| b.name).collect();
    for expected in [".text", ".rodata", ".data", ".bss", ".dynamic", ".got"] {
        assert!(names.iter().any(|n| n == expected), "missing {expected}: {names:?}");
    }
}

#[test]
fn original_value_reads_memory_without_relocations() {
    let (_, bytes) = typical_image(true, 62, 0x400000);
    let program: Arc<dyn Program> =
        Arc::new(ProgramDB::new("elf".into(), test_language(8, false)).unwrap());
    let log = Arc::new(MessageLog::new());
    let elf = ElfHeader::new(provider(bytes), None).unwrap();
    let options = image_base_option("401000");
    let mut builder = ElfProgramBuilder::new(elf, Arc::clone(&program), &options, log).unwrap();
    builder.load(&DummyMonitor).unwrap();
    let ram = program.get_image_base().unwrap().space().clone();
    // .rodata holds 0x80, 0x81, ... little-endian
    assert_eq!(builder.get_original_value(ram.address(0x402000), false).unwrap(), 0x8786858483828180u64 as i64);
    assert_eq!(builder.get_original_value(ram.address(0x402000), true).unwrap(), 0x8786858483828180u64 as i64);
    assert!(builder.get_original_value(ram.address(0x403020), false).is_err(), "uninitialized .bss");
    assert_eq!(data_value(&[0xff, 0xfe], true, true), -2);
    assert_eq!(data_value(&[0xff, 0xfe], true, false), 0xfffe);
    assert_eq!(data_value(&[0xfe, 0xff, 0xff, 0xff], false, true), -2);
    assert_eq!(builder.get_default_address(0x10).offset(), 0x10);
    assert_eq!(builder.get_image_base_word_adjustment_offset(), 0);
}

/// Robustness sweep over host ELF files (`/usr/bin`, `/usr/lib/x86_64-linux-gnu`): every
/// 64-bit little-endian image must load without panicking and produce memory. Ignored by default
/// (host-dependent and slow); run with `--ignored`.
#[test]
#[ignore]
fn host_elf_sweep() {
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    for dir in ["/usr/bin", "/usr/lib/x86_64-linux-gnu"] {
        if let Ok(entries) = std::fs::read_dir(dir) {
            let mut v: Vec<_> = entries.flatten().map(|e| e.path()).collect();
            v.sort();
            files.extend(v.into_iter().step_by(7).take(150));
        }
    }
    let mut failures = Vec::new();
    let mut loaded = 0;
    for path in files {
        let Ok(meta) = std::fs::metadata(&path) else { continue };
        if !meta.is_file() || meta.len() > 32 << 20 {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else { continue };
        if bytes.len() < 0x40 || bytes[..4] != [0x7f, b'E', b'L', b'F'] || bytes[4] != 2 || bytes[5] != 1 {
            continue;
        }
        let result = std::panic::catch_unwind(|| {
            let probe = ElfHeader::new(provider(bytes.clone()), None).ok()?;
            let mut image_base = probe.find_image_base();
            if image_base == 0 && (probe.is_relocatable() || probe.is_shared_object()) {
                image_base = options_factory::IMAGE64_BASE_DEFAULT;
            }
            let program: Arc<dyn Program> =
                Arc::new(ProgramDB::new("sweep".into(), test_language(8, false)).unwrap());
            let log = Arc::new(MessageLog::new());
            let elf = ElfHeader::new(provider(bytes.clone()), None).ok()?;
            load_elf(elf, Arc::clone(&program), &image_base_option(&format!("{image_base:x}")), &log, &DummyMonitor)
                .ok()?;
            Some(program.get_memory().unwrap().get_block_handles().len())
        });
        match result {
            Ok(Some(n)) if n > 0 => loaded += 1,
            Ok(other) => failures.push(format!("{}: {other:?}", path.display())),
            Err(_) => failures.push(format!("{}: PANIC", path.display())),
        }
    }
    eprintln!("loaded {loaded}, failures {}: {failures:#?}", failures.len());
    assert!(failures.is_empty(), "{failures:#?}");
}

// ---------------------------------------------------------------------------------------------
// Phase 2: symbols, the EXTERNAL block, entry points (Java's processSymbolTables /
// evaluateElfSymbol / createSymbol / checkPrimary / processEntryPoints).
// ---------------------------------------------------------------------------------------------

mod phase2 {
    use super::*;
    use crate::format::elf::elf_section_header_constants::{SHN_ABS, SHT_DYNSYM, SHT_STRTAB, SHT_SYMTAB};
    use crate::format::elf::elf_symbol::{STB_GLOBAL, STB_LOCAL, STB_WEAK, STT_FILE, STT_FUNC, STT_NOTYPE, STT_OBJECT, STT_SECTION, STT_TLS};
    use crate::format::elf::elf_test_image::StrTab;
    use crate::program::model::mem::memory_block::EXTERNAL_BLOCK_NAME;
    use crate::program::model::symbol::SourceType;

    const BASE: u64 = 0x400000;

    fn info(bind: u8, ty: u8) -> u8 {
        (bind << 4) | ty
    }

    /// One symbol as the tests compare it: name, address offset, primary, pinned.
    #[derive(Debug, PartialEq)]
    struct S {
        name: String,
        addr: i64,
        primary: bool,
        pinned: bool,
    }

    fn s(name: &str, addr: i64, primary: bool, pinned: bool) -> S {
        S { name: name.into(), addr, primary, pinned }
    }

    /// Every symbol in the program's symbol table, in address order.
    ///
    /// An import's linkage function in the EXTERNAL block is a DEFAULT-source function symbol
    /// (`evaluateElfSymbol` reverts it so the thunk reads as its target), which reads as the
    /// external function it thunks; every other symbol is IMPORTED.
    fn symbols(program: &dyn Program) -> Vec<S> {
        let mut raw = Vec::new();
        {
            let table = program.get_symbol_table().unwrap();
            let mut it = table.get_all_symbols(true);
            while let Some(sym) = it.next_symbol() {
                raw.push((
                    sym.get_name().to_string(),
                    sym.get_source(),
                    sym.get_symbol_type(),
                    sym.get_address(),
                    sym.is_primary(),
                    sym.is_pinned(),
                ));
            }
        }
        let mut out = Vec::new();
        for (name, source, symbol_type, addr, primary, pinned) in raw {
            let name = if source == SourceType::Default && symbol_type == crate::program::model::symbol::SymbolType::Function {
                let db = program.as_program_db().expect("ProgramDB");
                let functions = db.get_function_store();
                let functions = functions.read().unwrap();
                let externals = db.get_external_store();
                let externals = externals.read().unwrap();
                let symbols = db.get_symbol_table();
                let symbols = symbols.read().unwrap();
                let function = functions.function_at(&addr).unwrap_or_else(|| panic!("no function at {addr}"));
                assert!(function.is_thunk() && db.is_external_block_address(&addr), "{name} at {addr}");
                functions.function_name(function.id(), &symbols, &externals).unwrap()
            } else {
                assert_eq!(source, SourceType::Imported, "{name}");
                name
            };
            out.push(s(&name, addr.offset(), primary, pinned));
        }
        out
    }

    fn entry_points(program: &dyn Program) -> Vec<i64> {
        program.get_symbol_table().unwrap().get_external_entry_point_iterator().map(|a| a.offset()).collect()
    }

    /// A static executable with `.text` (RX, 0x401000) and `.data` (RW, 0x403000), a `.dynsym`
    /// importing `puts` and a `.symtab` with a file symbol, a section symbol, `$x` + `main` at
    /// the same address, a weak function, a local object, an absolute symbol, a TLS symbol, the
    /// `puts` import again and a versioned `puts@GLIBC_2.2.5`.
    fn symbol_image() -> Vec<u8> {
        let mut img = ElfImage::new(true, true);
        img.e_entry = BASE + 0x1000;
        let e = img.enc;
        let t = img.add_section(".text", 1, (SHF_ALLOC | SHF_EXECINSTR) as u64, BASE + 0x1000, &[0x90; 0x40]);
        let d = img.add_section(".data", 1, (SHF_ALLOC | SHF_WRITE) as u64, BASE + 0x3000, &[0x11; 0x10]);

        let mut dynstr = StrTab::new();
        let dputs = dynstr.add("puts");
        let dynstr_idx = img.add_section(".dynstr", SHT_STRTAB, 0, 0, &dynstr.bytes());
        let mut dsyms = e.sym(0, 0, 0, 0, 0, 0);
        dsyms.extend(e.sym(dputs, 0, 0, info(STB_GLOBAL, STT_FUNC), 0, 0));
        let dynsym = img.add_section(".dynsym", SHT_DYNSYM, 0, 0, &dsyms);
        img.section_mut(dynsym).sh_link = dynstr_idx;
        img.section_mut(dynsym).sh_info = 1;
        img.section_mut(dynsym).sh_entsize = e.sym_size();

        let mut strtab = StrTab::new();
        let file = strtab.add("a.c");
        let dollar_x = strtab.add("$x");
        let main = strtab.add("main");
        let weak_fn = strtab.add("weak_fn");
        let local_obj = strtab.add("local_obj");
        let abs_sym = strtab.add("abs_sym");
        let tls_var = strtab.add("tls_var");
        let puts = strtab.add("puts");
        let puts_v = strtab.add("puts@GLIBC_2.2.5");
        let strtab_idx = img.add_section(".strtab", SHT_STRTAB, 0, 0, &strtab.bytes());
        let mut syms = e.sym(0, 0, 0, 0, 0, 0);
        syms.extend(e.sym(file, 0, 0, info(STB_LOCAL, STT_FILE), 0, SHN_ABS));
        syms.extend(e.sym(0, BASE + 0x1000, 0, info(STB_LOCAL, STT_SECTION), 0, t as u16));
        syms.extend(e.sym(dollar_x, BASE + 0x1010, 0, info(STB_LOCAL, STT_NOTYPE), 0, t as u16));
        syms.extend(e.sym(local_obj, BASE + 0x3000, 8, info(STB_LOCAL, STT_OBJECT), 0, d as u16));
        syms.extend(e.sym(tls_var, 0, 4, info(STB_LOCAL, STT_TLS), 0, d as u16));
        syms.extend(e.sym(main, BASE + 0x1010, 0x10, info(STB_GLOBAL, STT_FUNC), 0, t as u16));
        syms.extend(e.sym(weak_fn, BASE + 0x1020, 0x10, info(STB_WEAK, STT_FUNC), 0, t as u16));
        syms.extend(e.sym(abs_sym, 0x5000, 0, info(STB_GLOBAL, STT_OBJECT), 0, SHN_ABS));
        syms.extend(e.sym(puts, 0, 0, info(STB_GLOBAL, STT_FUNC), 0, 0));
        syms.extend(e.sym(puts_v, 0, 0, info(STB_GLOBAL, STT_FUNC), 0, 0));
        let symtab = img.add_section(".symtab", SHT_SYMTAB, 0, 0, &syms);
        img.section_mut(symtab).sh_link = strtab_idx;
        img.section_mut(symtab).sh_info = 5;
        img.section_mut(symtab).sh_entsize = e.sym_size();

        let (t_off, d_off) = (img.section_mut(t).sh_offset, img.section_mut(d).sh_offset);
        img.add_segment(1, PF_R | PF_X, t_off, BASE + 0x1000, 0x40, 0x40);
        img.add_segment(1, PF_R | PF_W, d_off, BASE + 0x3000, 0x10, 0x10);
        img.build()
    }

    #[test]
    fn symbol_tables_become_program_symbols() {
        let (program, log) = load(symbol_image(), 8, &image_base_option("401000"));
        assert_eq!(
            symbols(program.as_ref()),
            vec![
                s("abs_sym", 0x5000, true, true),
                // the one-byte function the loader creates at the entry point
                s("entry", 0x401000, true, false),
                s("$x", 0x401010, false, false),
                s("main", 0x401010, true, false),
                s("weak_fn", 0x401020, true, false),
                s("local_obj", 0x403000, true, false),
                s("puts", 0x404000, true, false),
            ],
            "{log}"
        );
        let text = log.to_string();
        assert!(text.contains("Unsupported Thread-Local Symbol not loaded: tls_var"), "{text}");
    }

    #[test]
    fn imports_are_allocated_in_an_artificial_external_block() {
        let (program, _) = load(symbol_image(), 8, &image_base_option("401000"));
        let memory = program.get_memory().unwrap();
        let ram = program.get_image_base().unwrap().space().clone();
        let block = memory.get_block_handle(&ram.address(0x404000)).expect("EXTERNAL block");
        let block = block.read().unwrap();
        assert_eq!(block.get_name(), EXTERNAL_BLOCK_NAME);
        assert_eq!(block.get_size(), 8);
        assert!(block.is_artificial());
        assert!(block.is_write());
        assert!(!block.is_initialized());
        assert_eq!(block.get_source_name(), Some(BLOCK_SOURCE_NAME));
        assert_eq!(
            block.get_comment(),
            Some("NOTE: This block is artificial and allows ELF Relocations to work correctly")
        );
    }

    #[test]
    fn global_and_weak_symbols_and_the_entry_are_external_entry_points() {
        let (program, log) = load(symbol_image(), 8, &image_base_option("401000"));
        // e_entry (0x401000, executable) + main + weak_fn + abs_sym; not the fake-external puts
        // nor the local symbols
        assert_eq!(entry_points(program.as_ref()), vec![0x5000, 0x401000, 0x401010, 0x401020]);
        let text = log.to_string();
        assert!(!text.contains("ELF function creation is not supported"), "{text}");
        // a one-byte function at the entry, each function symbol and the import's linkage address
        let db = program.as_program_db().expect("a ProgramDB");
        let functions: Vec<(i64, u64)> = db
            .get_function_store()
            .read()
            .unwrap()
            .functions()
            .map(|f| (f.entry().offset(), crate::program::model::address::AddressSetView::num_addresses(f.body())))
            .collect();
        assert_eq!(functions, vec![(0x401000, 1), (0x401010, 1), (0x401020, 1), (0x404000, 1)]);
    }

    #[test]
    fn entry_outside_executable_memory_is_not_an_entry_point() {
        let bytes = {
            let mut img = ElfImage::new(true, true);
            img.e_entry = BASE + 0x3004;
            let d = img.add_section(".data", 1, (SHF_ALLOC | SHF_WRITE) as u64, BASE + 0x3000, &[0x11; 0x10]);
            let d_off = img.section_mut(d).sh_offset;
            img.add_segment(1, PF_R | PF_W, d_off, BASE + 0x3000, 0x10, 0x10);
            img.build()
        };
        let (program, _) = load(bytes, 8, &image_base_option("403000"));
        assert!(entry_points(program.as_ref()).is_empty());
        assert!(symbols(program.as_ref()).is_empty());
    }

    #[test]
    fn elf_symbol_addresses_are_remembered() {
        let program: Arc<dyn Program> = Arc::new(ProgramDB::new("elf".into(), test_language(8, false)).unwrap());
        let log = Arc::new(MessageLog::new());
        let elf = ElfHeader::new(provider(symbol_image()), None).unwrap();
        let options = image_base_option("401000");
        let mut builder = ElfProgramBuilder::new(elf, Arc::clone(&program), &options, log).unwrap();
        builder.load(&DummyMonitor).unwrap();
        let tables = builder.get_elf_header().get_symbol_tables().to_vec();
        let at = |table: usize, name: &str| {
            let sym = tables[table]
                .get_symbols()
                .iter()
                .find(|s| s.get_name_as_string() == Some(name))
                .unwrap_or_else(|| panic!("{name}"));
            builder.get_elf_symbol_address(sym).map(|a| a.offset())
        };
        let (dynsym, symtab) = if tables[0].is_dynamic() { (0, 1) } else { (1, 0) };
        assert_eq!(at(symtab, "main"), Some(0x401010));
        assert_eq!(at(dynsym, "puts"), Some(0x404000));
        // duplicate and versioned externals reuse the first allocation
        assert_eq!(at(symtab, "puts"), Some(0x404000));
        assert_eq!(at(symtab, "puts@GLIBC_2.2.5"), Some(0x404000));
        assert_eq!(at(symtab, "tls_var"), None);
        assert_eq!(at(symtab, "a.c"), None);
    }

    #[test]
    fn got_value_falls_back_to_the_global_offset_table_symbol() {
        let mut img = ElfImage::new(true, true);
        let e = img.enc;
        let d = img.add_section(".got", 1, (SHF_ALLOC | SHF_WRITE) as u64, BASE + 0x3000, &[0; 0x10]);
        let mut strtab = StrTab::new();
        let got = strtab.add("_GLOBAL_OFFSET_TABLE_");
        let strtab_idx = img.add_section(".strtab", SHT_STRTAB, 0, 0, &strtab.bytes());
        let mut syms = e.sym(0, 0, 0, 0, 0, 0);
        syms.extend(e.sym(got, BASE + 0x3008, 0, info(STB_LOCAL, STT_OBJECT), 0, d as u16));
        let symtab = img.add_section(".symtab", SHT_SYMTAB, 0, 0, &syms);
        img.section_mut(symtab).sh_link = strtab_idx;
        img.section_mut(symtab).sh_info = 2;
        img.section_mut(symtab).sh_entsize = e.sym_size();
        let d_off = img.section_mut(d).sh_offset;
        img.add_segment(1, PF_R | PF_W, d_off, BASE + 0x3000, 0x10, 0x10);

        let program: Arc<dyn Program> = Arc::new(ProgramDB::new("elf".into(), test_language(8, false)).unwrap());
        let elf = ElfHeader::new(provider(img.build()), None).unwrap();
        let options = image_base_option("403000");
        let mut builder = ElfProgramBuilder::new(elf, Arc::clone(&program), &options, Arc::new(MessageLog::new())).unwrap();
        builder.load(&DummyMonitor).unwrap();
        assert_eq!(builder.get_got_value(), Some(0x403008));
    }

    #[test]
    fn linkage_blocks_avoid_memory_and_earlier_allocations() {
        let (_, bytes) = typical_image(true, 62, BASE);
        let program: Arc<dyn Program> = Arc::new(ProgramDB::new("elf".into(), test_language(4, false)).unwrap());
        let elf = ElfHeader::new(provider(bytes), None).unwrap();
        let options = image_base_option("401000");
        let mut builder = ElfProgramBuilder::new(elf, Arc::clone(&program), &options, Arc::new(MessageLog::new())).unwrap();
        builder.load(&DummyMonitor).unwrap();
        // blocks end at .bss 0x40310f: the last free range [0x403110, 0xffffffff] is the biggest
        let first = builder.allocate_linkage_block(0x1000, 0x100, "test").unwrap();
        assert_eq!((first.min_address().offset(), first.max_address().offset()), (0x404000, 0x4040ff));
        let second = builder.allocate_linkage_block(0x1000, 0x100, "test").unwrap();
        assert_eq!(second.min_address().offset(), 0x405000);
        // size <= 0: the whole free range, not recorded as allocated
        let open = builder.allocate_linkage_block(0x1000, -1, "EXTERNAL block").unwrap();
        assert_eq!((open.min_address().offset(), open.max_address().offset()), (0x406000, 0xffffffff));
    }

    /// Acceptance: `x86:LE:64:default` from the language service over the local Ghidra
    /// distribution -> `ProgramDB` -> `/bin/ls` through `ElfLoader`: the imports become symbols
    /// in the EXTERNAL block, `_start` (when the binary still has a `.symtab`) is a symbol, and
    /// the ELF entry is a registered entry point. Skipped when the distribution or an x86-64
    /// `/bin/ls` is absent.
    #[test]
    fn bin_ls_symbols_and_entry_via_language_service() {
        use crate::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
        use crate::app::plugin::processors::sleigh::sleigh_language_provider::SleighLanguageProvider;
        use crate::app::util::opinion::elf_loader::ElfLoader;
        use crate::program::model::lang::LanguageID;
        use crate::program::util::default_language_service::DefaultLanguageService;

        let Some(dist) = require_ghidra_distribution("bin_ls_symbols_and_entry_via_language_service") else {
            return;
        };
        let Ok(bytes) = std::fs::read("/bin/ls") else {
            return;
        };
        if bytes.len() < 0x40 || bytes[..4] != [0x7f, b'E', b'L', b'F'] || bytes[4] != 2 || bytes[5] != 1 || bytes[18] != 62 {
            return; // not x86-64
        }
        let parsed = {
            let mut h = ElfHeader::new(provider(bytes.clone()), None).unwrap();
            h.parse().unwrap();
            h
        };
        let import = parsed
            .get_symbol_tables()
            .iter()
            .filter(|t| t.is_dynamic())
            .flat_map(|t| t.get_symbols().iter())
            .find(|s| {
                s.get_section_header_index() == 0
                    && s.get_type() == STT_FUNC
                    && s.get_name_as_string().is_some_and(|n| !n.is_empty() && !n.contains('@'))
            })
            .and_then(|s| s.get_name_as_string())
            .expect("a dynamic function import")
            .to_string();
        let has_start = parsed
            .get_symbol_tables()
            .iter()
            .flat_map(|t| t.get_symbols().iter())
            .any(|s| s.get_name_as_string() == Some("_start"));
        let entry = parsed.e_entry() + 0x100000 - parsed.get_image_base();

        let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
        let language = service.get_sleigh_language(&LanguageID::new("x86:LE:64:default").unwrap()).unwrap();
        let program: Arc<dyn Program> = Arc::new(ProgramDB::new("ls".into(), language).unwrap());
        let log = Arc::new(MessageLog::new());
        ElfLoader::new()
            .load(provider(bytes), &program, &image_base_option("100000"), &log, &DummyMonitor)
            .unwrap();

        let all = symbols(program.as_ref());
        let external = program
            .get_memory()
            .unwrap()
            .get_block_handles()
            .into_iter()
            .find(|b| b.read().unwrap().get_name() == EXTERNAL_BLOCK_NAME)
            .expect("EXTERNAL block");
        let external = external.read().unwrap();
        let sym = all.iter().find(|s| s.name == import).unwrap_or_else(|| panic!("no {import}: {log}"));
        assert!(external.contains(&program.get_image_base().unwrap().space().address(sym.addr)), "{import} at {:#x}", sym.addr);
        if has_start {
            assert!(all.iter().any(|s| s.name == "_start"));
        }
        let entries = entry_points(program.as_ref());
        assert!(entries.contains(&entry), "entry {entry:#x} not in {entries:x?}");
    }

    /// The checked-in `funcs-O0` fixture (`tests/fixtures/elf`) through the language service: the
    /// compiler's function symbols are labels in the program at the addresses `readelf -s` gives
    /// them, `printf`/`exit`/`__libc_start_main` are external imports, and the ELF entry
    /// (`readelf -h`: 0x401070) is a registered entry point.
    #[test]
    fn funcs_o0_symbols_and_entry_via_language_service() {
        use crate::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
        use crate::app::plugin::processors::sleigh::sleigh_language_provider::SleighLanguageProvider;
        use crate::app::util::opinion::elf_loader::ElfLoader;
        use crate::program::model::lang::LanguageID;
        use crate::program::util::default_language_service::DefaultLanguageService;

        let Some(dist) = require_ghidra_distribution("funcs_o0_symbols_and_entry_via_language_service") else {
            return;
        };
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/elf/funcs-O0");
        let bytes = std::fs::read(&path).unwrap();
        let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
        let language = service.get_sleigh_language(&LanguageID::new("x86:LE:64:default").unwrap()).unwrap();
        let program: Arc<dyn Program> = Arc::new(ProgramDB::new("funcs-O0".into(), language).unwrap());
        let log = Arc::new(MessageLog::new());
        ElfLoader::new().load(provider(bytes), &program, &image_base_option("400000"), &log, &DummyMonitor).unwrap();

        let all = symbols(program.as_ref());
        // readelf -sW funcs-O0: defined FUNC symbols (address, name)
        for (addr, name) in [
            (0x401156, "leaf_add"),
            (0x401171, "fact"),
            (0x4011a0, "triple"),
            (0x4011b6, "apply"),
            (0x4011d6, "classify"),
            (0x401263, "die"),
            (0x401295, "main"),
            (0x401070, "_start"),
        ] {
            assert!(all.iter().any(|s| s.name == name && s.addr == addr), "no {name} at {addr:#x}: {log}");
        }
        let external = program
            .get_memory()
            .unwrap()
            .get_block_handles()
            .into_iter()
            .find(|b| b.read().unwrap().get_name() == EXTERNAL_BLOCK_NAME)
            .expect("EXTERNAL block");
        let external = external.read().unwrap();
        for import in ["printf", "exit", "__libc_start_main"] {
            let sym = all.iter().find(|s| s.name == import).unwrap_or_else(|| panic!("no {import}: {log}"));
            assert!(external.contains(&program.get_image_base().unwrap().space().address(sym.addr)), "{import} at {:#x}", sym.addr);
        }
        let entries = entry_points(program.as_ref());
        assert!(entries.contains(&0x401070), "entry not in {entries:x?}");
    }
}

/// `evaluateElfSymbol`'s fake-external step and `processImports` on the checked-in `funcs-*`
/// fixtures, against stock Ghidra 12.2's export of them (`*.ghidra-functions.tsv`): each undefined
/// `STT_FUNC` import is a one-byte function in the EXTERNAL block that thunks an external function
/// of `<EXTERNAL>` and reads as that function's name, and each `DT_NEEDED` library is recorded.
mod external_thunks {
    use super::*;
    use crate::program::disassemble::disassembler::listing_tests::load_funcs_fixture;
    use crate::program::model::symbol::SourceType;

    /// The golden rows in the EXTERNAL block: `(entry, name, thunk target as printed)`.
    fn golden(fixture: &str) -> Vec<(u64, String, String)> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/elf")
            .join(format!("{fixture}.ghidra-functions.tsv"));
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter(|l| !l.starts_with('#'))
            .map(|l| l.split('\t').collect::<Vec<_>>())
            .filter(|f| u64::from_str_radix(f[0], 16).unwrap() >= 0x405000 && f[3].starts_with("external:"))
            .map(|f| (u64::from_str_radix(f[0], 16).unwrap(), f[1].to_string(), f[3].to_string()))
            .collect()
    }

    /// Block function row: `(entry, name, is_thunk, target's ext addr, symbol source is DEFAULT)`.
    type BlockRow = (u64, String, bool, std::option::Option<u32>, bool);

    /// What the loader leaves for the imports of `fixture`: the block functions, and every external
    /// location as `(ext addr, label, library name)`.
    fn loaded(
        fixture: &str,
        test: &str,
    ) -> std::option::Option<(Vec<BlockRow>, Vec<(u32, String, String)>, Arc<ProgramDB>)> {
        let (program, _, _) = load_funcs_fixture(fixture, test)?;
        let functions = program.get_function_store();
        let functions = functions.read().unwrap();
        let externals = program.get_external_store();
        let externals = externals.read().unwrap();
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap();
        let mut block = Vec::new();
        for f in functions.functions().filter(|f| program.is_external_block_address(f.entry())) {
            let target = f
                .thunk_target()
                .and_then(|t| functions.function(t))
                .and_then(|t| t.external())
                .and_then(|l| externals.location(l))
                .map(|l| l.ext_addr());
            let default_symbol = f
                .symbol_id()
                .and_then(|id| crate::program::model::symbol::SymbolTable::get_symbol(&*symbols, id).ok().flatten())
                .is_some_and(|s| s.get_source() == SourceType::Default);
            block.push((
                f.entry().offset() as u64,
                functions.function_name(f.id(), &symbols, &externals).unwrap(),
                f.is_thunk(),
                target,
                default_symbol,
            ));
        }
        let mut ext: Vec<(u32, String, String)> = externals
            .locations()
            .map(|l| (l.ext_addr(), l.label().unwrap().to_string(), externals.library(l.library()).unwrap().name().to_string()))
            .collect();
        ext.sort();
        drop((functions, externals, symbols));
        Some((block, ext, program))
    }

    #[test]
    fn funcs_o0_imports_are_block_thunks_to_external_functions() {
        let Some((block, ext, program)) = loaded("funcs-O0", "funcs_o0_imports_are_block_thunks_to_external_functions") else {
            return;
        };
        // processSymbols order: __libc_start_main, printf, exit (__gmon_start__ is NOTYPE: a label)
        assert_eq!(
            ext,
            vec![
                (1, "__libc_start_main".to_string(), "<EXTERNAL>".to_string()),
                (2, "printf".to_string(), "<EXTERNAL>".to_string()),
                (3, "exit".to_string(), "<EXTERNAL>".to_string()),
            ]
        );
        assert_eq!(
            block,
            vec![
                (0x405000, "__libc_start_main".to_string(), true, Some(1), true),
                (0x405008, "printf".to_string(), true, Some(2), true),
                (0x405018, "exit".to_string(), true, Some(3), true),
            ]
        );
        for (entry, name, target) in golden("funcs-O0") {
            if let Some(b) = block.iter().find(|b| b.0 == entry) {
                assert_eq!((&b.1, format!("external:{:08x}", b.3.unwrap())), (&name, target), "{entry:x}");
            }
        }
        // the loader records the DT_NEEDED library, without a path
        let externals = program.get_external_store();
        let externals = externals.read().unwrap();
        let libc = externals.library_named("libc.so.6").expect("DT_NEEDED libc.so.6");
        assert_eq!(libc.path(), None);
    }

    #[test]
    fn funcs_o2_import_ids_follow_symbol_order() {
        let Some((block, ext, _)) = loaded("funcs-O2", "funcs_o2_import_ids_follow_symbol_order") else { return };
        let names: Vec<(u32, &str)> = ext.iter().map(|e| (e.0, e.1.as_str())).collect();
        assert_eq!(names, vec![(1, "__libc_start_main"), (2, "__printf_chk"), (3, "exit")]);
        assert!(block.iter().all(|b| b.2 && b.4), "{block:?}");
        for (entry, name, target) in golden("funcs-O2") {
            // __gmon_start__ (a NOTYPE weak import) is created later, during analysis
            if let Some(b) = block.iter().find(|b| b.0 == entry) {
                assert_eq!((&b.1, format!("external:{:08x}", b.3.unwrap())), (&name, target), "{entry:x}");
            }
        }
    }
}

/// `ElfDefaultGotPltMarkup.processPLTSection` -> `processLinkageTable` -> `disassemble` and
/// `processGOT` on the checked-in `funcs-*` fixtures, against stock Ghidra 12.2's calls export:
/// the PLT past its head is disassembled with flows followed (so each entry's jump back to the
/// PLT head is seen), and the `.got` slots are pointer data.
mod plt_got_markup {
    use crate::program::database::code::listing_store::CodeUnitKind;
    use crate::program::database::program_db::ProgramDB;
    use crate::program::disassemble::disassembler::listing_tests::load_funcs_fixture;
    use crate::program::model::address::Address;
    use crate::program::model::lang::Language;
    use crate::program::model::symbol::Reference;

    fn addr(program: &ProgramDB, offset: u64) -> Address {
        Address::new(program.get_language().get_default_space(), offset as i64)
    }

    fn refs_from(program: &ProgramDB, from: u64) -> Vec<(u64, String)> {
        program
            .references_from(&addr(program, from))
            .iter()
            .map(|r| (r.to_address().offset() as u64, r.reference_type().name().to_string()))
            .collect()
    }

    #[test]
    fn funcs_o0_plt_is_disassembled_and_jumps_to_the_plt_head() {
        let Some((program, _, _)) = load_funcs_fixture("funcs-O0", "funcs_o0_plt_is_disassembled_and_jumps_to_the_plt_head") else {
            return;
        };
        // the PLT head (0x401020) lies before the scanned range: it is reached by flow only
        let head = program.instruction_summaries(&addr(&program, 0x401020), &addr(&program, 0x401020));
        assert_eq!(head.len(), 1, "PLT head not disassembled");
        let entries = program.instruction_summaries(&addr(&program, 0x401030), &addr(&program, 0x40106f));
        assert!(entries.iter().any(|u| u.address.offset() == 0x401030), "{entries:?}");
        assert_eq!(refs_from(&program, 0x401039), vec![(0x401020, "UNCONDITIONAL_JUMP".to_string())]);
        assert_eq!(refs_from(&program, 0x401049), vec![(0x401020, "UNCONDITIONAL_JUMP".to_string())]);
    }

    #[test]
    fn funcs_o0_got_slots_are_pointers_with_references_into_the_external_block() {
        let Some((program, _, _)) =
            load_funcs_fixture("funcs-O0", "funcs_o0_got_slots_are_pointers_with_references_into_the_external_block")
        else {
            return;
        };
        // the GOT proper: the next data item, `completed.0` at 0x404020, is a one-byte variable
        let data = program.data_summaries(&addr(&program, 0x404000), &addr(&program, 0x40401f));
        assert!(!data.is_empty());
        assert!(data.iter().all(|d| matches!(d.kind, CodeUnitKind::Data) && d.length == 8), "{data:?}");
        let slot_refs: Vec<u64> = data
            .iter()
            .flat_map(|d| program.references_from(&d.address))
            .map(|r| r.to_address().offset() as u64)
            .filter(|o| (0x405000..0x405020).contains(o))
            .collect();
        assert!(!slot_refs.is_empty(), "no GOT slot refers to the EXTERNAL block");
    }

    /// `processGOTSections`: "Assume the .got section is read_only. This is not true, but it
    /// helps with analysis" -- every initialized `.got*` block loses its write permission, which
    /// is what makes its pointers constant to the decompiler (`setConstant` leaves them alone).
    #[test]
    fn funcs_o0_got_blocks_are_read_only() {
        use crate::program::model::mem::memory::Memory;
        use crate::program::model::mem::memory_block::MemoryBlock;
        let Some((program, _, _)) = load_funcs_fixture("funcs-O0", "funcs_o0_got_blocks_are_read_only") else { return };
        let memory = program.get_memory();
        let memory = memory.read().unwrap();
        let got: Vec<_> = Memory::get_blocks(&*memory).into_iter().filter(|b| b.get_name().starts_with(".got")).collect();
        assert!(!got.is_empty());
        for block in &got {
            assert!(block.is_initialized() && block.is_read() && !block.is_write(), "{}", block.get_name());
        }
        // a block that is not a GOT keeps its permissions
        let data = Memory::get_block_by_name(&*memory, ".data").expect(".data");
        assert!(data.is_write());
    }

    #[test]
    fn plt_entries_in_all_images_jump_to_the_head() {
        for (fixture, head) in [("funcs-O2", 0x401020u64), ("funcs-O0-stripped", 0x401020), ("funcs-O0-pie", 0x101020)] {
            let Some((program, _, _)) = load_funcs_fixture(fixture, "plt_entries_in_all_images_jump_to_the_head") else { return };
            let jumps = (0..4u64)
                .map(|i| head + 0x10 + i * 0x10 + 9)
                .filter(|from| refs_from(&program, *from).iter().any(|r| r.0 == head))
                .count();
            assert!(jumps >= 2, "{fixture}: only {jumps} entries jump to the PLT head");
        }
    }
}

/// `addElfHeaderReferenceMarkup` and the `p_vaddr` / `sh_addr` operand references of
/// `markupProgramHeaders` / `markupSectionHeaders` on the checked-in `funcs-O0` ET_EXEC image
/// (linked at 0x400000, so the header structure is at its first byte): each is an IMPORTED DATA
/// reference from the structure field to the address the field holds.
mod header_reference_markup {
    use crate::program::database::program_db::ProgramDB;
    use crate::program::disassemble::disassembler::listing_tests::load_funcs_fixture;
    use crate::program::model::address::Address;
    use crate::program::model::lang::Language;
    use crate::program::model::symbol::{RefType, Reference, SourceType};

    const BASE: u64 = 0x400000;

    fn le(bytes: &[u8], at: usize, len: usize) -> u64 {
        bytes[at..at + len].iter().rev().fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
    }

    fn addr(program: &ProgramDB, offset: u64) -> Address {
        Address::new(program.get_language().get_default_space(), offset as i64)
    }

    /// The references from `from` as (to-offset, type, source).
    fn refs(program: &ProgramDB, from: u64) -> Vec<(u64, RefType, SourceType)> {
        program
            .references_from(&addr(program, from))
            .iter()
            .map(|r| (r.to_address().offset() as u64, r.reference_type(), r.source()))
            .collect()
    }

    fn fixture() -> Vec<u8> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/elf/funcs-O0");
        std::fs::read(path).unwrap()
    }

    #[test]
    fn e_entry_and_e_phoff_refer_to_the_entry_and_the_program_headers() {
        let Some((program, _, _)) = load_funcs_fixture("funcs-O0", "e_entry_and_e_phoff_refer_to_the_entry_and_the_program_headers")
        else {
            return;
        };
        let bytes = fixture();
        let entry = le(&bytes, 24, 8);
        let phoff = le(&bytes, 32, 8);
        // component offsets in the ELF64 header: e_entry at 24, e_phoff at 32
        assert_eq!(refs(&program, BASE + 24), vec![(entry, RefType::Data, SourceType::Imported)]);
        assert_eq!(refs(&program, BASE + 32), vec![(BASE + phoff, RefType::Data, SourceType::Imported)]);
    }

    #[test]
    fn e_shoff_refers_to_the_section_header_block_outside_the_image() {
        let Some((program, _, _)) = load_funcs_fixture("funcs-O0", "e_shoff_refers_to_the_section_header_block_outside_the_image")
        else {
            return;
        };
        // the section headers are not in a loaded segment: they are an `_elfSectionHeaders`
        // block in the OTHER space, which the e_shoff field (offset 40) refers to
        let found = program.references_from(&addr(&program, BASE + 40));
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].reference_type(), RefType::Data);
        assert_eq!(found[0].source(), SourceType::Imported);
        assert_eq!(found[0].to_address().space().name(), "_elfSectionHeaders");
    }

    #[test]
    fn sh_addr_refers_to_each_loaded_section_but_not_the_null_section() {
        let Some((program, _, _)) =
            load_funcs_fixture("funcs-O0", "sh_addr_refers_to_each_loaded_section_but_not_the_null_section")
        else {
            return;
        };
        let bytes = fixture();
        let shoff = le(&bytes, 40, 8) as usize;
        let shentsize = le(&bytes, 58, 2) as usize;
        let shnum = le(&bytes, 60, 2) as usize;
        let mut referenced = 0;
        for i in 0..shnum {
            let sh = shoff + i * shentsize;
            let (sh_type, sh_addr) = (le(&bytes, sh + 4, 4), le(&bytes, sh + 16, 8));
            if sh_addr == 0 || sh_type == 8 {
                continue; // not loaded (the null section, non-alloc sections) or SHT_NOBITS
            }
            // the section header structure lives in the OTHER space; the sh_addr field refers to the section
            let from_other: Vec<_> = program
                .references_to(&addr(&program, sh_addr))
                .into_iter()
                .filter(|r| r.from_address().space().name() == "_elfSectionHeaders")
                .collect();            assert_eq!(from_other.len(), 1, "section {i} at {sh_addr:x}: {from_other:?}");
            assert_eq!(from_other[0].reference_type(), RefType::Data);
            assert_eq!(from_other[0].source(), SourceType::Imported);
            referenced += 1;
        }
        assert!(referenced >= 10, "only {referenced} section references");
    }

    #[test]
    fn p_vaddr_refers_to_each_loaded_segment_but_not_null_or_stripped_headers() {
        let Some((program, _, _)) =
            load_funcs_fixture("funcs-O0", "p_vaddr_refers_to_each_loaded_segment_but_not_null_or_stripped_headers")
        else {
            return;
        };
        let bytes = fixture();
        let phoff = le(&bytes, 32, 8) as usize;
        let phentsize = le(&bytes, 54, 2) as usize;
        let phnum = le(&bytes, 56, 2) as usize;
        let (mut referenced, mut skipped) = (0, 0);
        for i in 0..phnum {
            let ph = phoff + i * phentsize;
            let (p_type, p_offset, p_vaddr) = (le(&bytes, ph, 4), le(&bytes, ph + 8, 8), le(&bytes, ph + 16, 8));
            let found = refs(&program, BASE + ph as u64 + 16);
            if p_type == 0 || p_offset == 0 {
                // PT_NULL / stripped (e.g. PT_GNU_STACK): no reference
                assert!(found.is_empty(), "header {i}: {found:?}");
                skipped += 1;
            } else if p_type == 1 || p_type == 6 {
                // PT_LOAD / PT_PHDR always have a load address
                assert_eq!(found, vec![(p_vaddr, RefType::Data, SourceType::Imported)], "header {i}");
                referenced += 1;
            }
        }
        assert!(referenced >= 4, "only {referenced} loaded segments referenced");
        assert!(skipped >= 1, "no stripped header (PT_GNU_STACK) in the fixture");
    }
}

/// `createDynamicEntryPoints` on the checked-in `funcs-O0` fixtures: the `DT_INIT_ARRAY` and
/// `DT_FINI_ARRAY` slots become pointer data, and the functions they point at exist with the names
/// stock Ghidra 12.2 gives them (`_INIT_0`/`_FINI_0` when no symbol names them).
mod init_fini_arrays {
    use crate::program::database::program_db::ProgramDB;
    use crate::program::disassemble::disassembler::listing_tests::load_funcs_fixture;
    use crate::program::model::address::Address;
    use crate::program::model::lang::Language;
    use crate::program::model::mem::memory::Memory;
    use crate::program::model::symbol::Reference;

    fn addr(program: &ProgramDB, offset: u64) -> Address {
        Address::new(program.get_language().get_default_space(), offset as i64)
    }

    /// The name of the function at `entry`, if there is one.
    fn function_name(program: &ProgramDB, entry: u64) -> Option<String> {
        let functions = program.get_function_store();
        let functions = functions.read().unwrap();
        let externals = program.get_external_store();
        let externals = externals.read().unwrap();
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap();
        let f = functions.functions().find(|f| f.entry().offset() as u64 == entry)?;
        functions.function_name(f.id(), &symbols, &externals)
    }

    /// The start of the block called `name`.
    fn block_start(program: &ProgramDB, name: &str) -> u64 {
        let memory = program.get_memory();
        let memory = memory.read().unwrap();
        let block = memory
            .get_block_handles()
            .into_iter()
            .find(|b| b.read().unwrap().get_name() == name)
            .unwrap_or_else(|| panic!("no {name} block"));
        let start = block.read().unwrap().get_start().offset() as u64;
        start
    }

    fn check(fixture: &str, init_name: &str, fini_name: &str) {
        let test = format!("init_fini_arrays_{fixture}");
        let Some((program, _, _)) = load_funcs_fixture(fixture, &test) else { return };
        let init_array = block_start(&program, ".init_array");
        let fini_array = block_start(&program, ".fini_array");
        for (slot, target, name) in [(init_array, 0x401150u64, init_name), (fini_array, 0x401120, fini_name)] {
            let data = program.defined_data_at(&addr(&program, slot)).unwrap_or_else(|| panic!("no data at {slot:#x}"));
            assert_eq!(data.length(), 8, "{slot:#x}");
            assert!(data.data_type().get_name().starts_with("pointer"), "{}", data.data_type().get_name());
            let refs: Vec<u64> = program
                .references_from(&addr(&program, slot))
                .iter()
                .map(|r| r.to_address().offset() as u64)
                .collect();
            assert_eq!(refs, vec![target], "references from {slot:#x}");
            assert_eq!(function_name(&program, target).as_deref(), Some(name), "function at {target:#x}");
        }
    }

    #[test]
    fn funcs_o0_arrays_are_pointers_to_functions_named_by_their_symbols() {
        check("funcs-O0", "frame_dummy", "__do_global_dtors_aux");
    }

    #[test]
    fn funcs_o0_stripped_arrays_are_pointers_to_init_and_fini_functions() {
        check("funcs-O0-stripped", "_INIT_0", "_FINI_0");
        let Some((program, _, _)) = load_funcs_fixture("funcs-O0-stripped", "init_fini_arrays_stripped_only") else {
            return;
        };
        // register_tm_clones is only reached by analysis (frame_dummy's jump), not by the loader
        assert_eq!(function_name(&program, 0x4010e0), None);
    }
}

/// `AARCH64_ElfRelocationHandler.relocate` for the dynamic relocations of a linked image
/// (`got_markup`): a synthetic AArch64 executable whose `.rela.plt` entries fill a `.got.plt` the
/// way `ld.so` would, checked against the handler's formulas in `AARCH64_ElfRelocationHandler.java`.
mod aarch64_relocations {
    use super::*;
    use crate::format::elf::elf_section_header_constants::{SHT_DYNSYM, SHT_RELA, SHT_STRTAB};
    use crate::format::elf::elf_symbol::{STB_GLOBAL, STT_FUNC};
    use crate::format::elf::elf_test_image::StrTab;

    const BASE: u64 = 0x400000;
    const R_AARCH64_ABS64: u64 = 257;
    const R_AARCH64_ABS32: u64 = 258;
    const R_AARCH64_PREL32: u64 = 261;
    const R_AARCH64_COPY: u64 = 1024;
    const R_AARCH64_GLOB_DAT: u64 = 1025;
    const R_AARCH64_JUMP_SLOT: u64 = 1026;
    const R_AARCH64_RELATIVE: u64 = 1027;
    const R_AARCH64_LD_PREL_LO19: u64 = 273;
    const GOT: u64 = BASE + 0x3000;

    /// `(slot offset into .got.plt, type, symbol index, addend)` for each RELA entry.
    type Entry = (u64, u64, u64, i64);

    fn rela(entries: &[Entry]) -> Vec<u8> {
        let mut out = Vec::new();
        for &(slot, ty, sym, addend) in entries {
            out.extend((GOT + slot).to_le_bytes());
            out.extend(((sym << 32) | ty).to_le_bytes());
            out.extend(addend.to_le_bytes());
        }
        out
    }

    /// An AArch64 executable importing `puts` (dynsym 1) with a `.got.plt` of 8 words that
    /// holds `initial` and is relocated by `entries`.
    fn image(entries: &[Entry], initial: [u64; 8]) -> Vec<u8> {
        let mut img = ElfImage::new(true, true);
        img.e_machine = 183;
        img.e_entry = BASE + 0x1000;
        let e = img.enc;
        let t = img.add_section(".text", 1, (SHF_ALLOC | SHF_EXECINSTR) as u64, BASE + 0x1000, &[0; 0x40]);
        let got_bytes: Vec<u8> = initial.iter().flat_map(|w| w.to_le_bytes()).collect();
        let got = img.add_section(".got.plt", 1, (SHF_ALLOC | SHF_WRITE) as u64, GOT, &got_bytes);

        let mut dynstr = StrTab::new();
        let puts = dynstr.add("puts");
        let dynstr_idx = img.add_section(".dynstr", SHT_STRTAB, 0, 0, &dynstr.bytes());
        let mut dsyms = e.sym(0, 0, 0, 0, 0, 0);
        dsyms.extend(e.sym(puts, 0, 0, (STB_GLOBAL << 4) | STT_FUNC, 0, 0));
        let dynsym = img.add_section(".dynsym", SHT_DYNSYM, 0, 0, &dsyms);
        img.section_mut(dynsym).sh_link = dynstr_idx;
        img.section_mut(dynsym).sh_info = 1;
        img.section_mut(dynsym).sh_entsize = e.sym_size();

        let relocs = img.add_section(".rela.plt", SHT_RELA, SHF_ALLOC as u64, 0, &rela(entries));
        img.section_mut(relocs).sh_link = dynsym;
        img.section_mut(relocs).sh_info = got;
        img.section_mut(relocs).sh_entsize = 24;

        let (t_off, g_off) = (img.section_mut(t).sh_offset, img.section_mut(got).sh_offset);
        img.add_segment(1, PF_R | PF_X, t_off, BASE + 0x1000, 0x40, 0x40);
        img.add_segment(1, PF_R | PF_W, g_off, GOT, 0x40, 0x40);
        img.build()
    }

    /// The loaded program, the address of `puts` in the EXTERNAL block, and the log.
    fn loaded(test: &str, entries: &[Entry], initial: [u64; 8]) -> std::option::Option<(Arc<dyn Program>, u64, Arc<MessageLog>)> {
        use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
            require_ghidra_distribution, SleighLanguageProvider,
        };
        use crate::program::model::lang::LanguageID;
        use crate::program::util::default_language_service::DefaultLanguageService;
        let dist = require_ghidra_distribution(test)?;
        let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
        let language = service.get_sleigh_language(&LanguageID::new("AARCH64:LE:64:v8A").unwrap()).unwrap();
        let program: Arc<dyn Program> = Arc::new(ProgramDB::new("elf".into(), language).unwrap());
        let log = Arc::new(MessageLog::new());
        let elf = ElfHeader::new(provider(image(entries, initial)), None).unwrap();
        let options = image_base_option("401000");
        let mut builder = ElfProgramBuilder::new(elf, Arc::clone(&program), &options, Arc::clone(&log)).unwrap();
        builder.load(&DummyMonitor).unwrap();
        let tables = builder.get_elf_header().get_symbol_tables().to_vec();
        let sym = tables[0].get_symbols().iter().find(|s| s.get_name_as_string() == Some("puts")).unwrap().clone();
        let external = builder.get_elf_symbol_address(&sym).expect("puts is placed in the EXTERNAL block").offset();
        Some((program, external as u64, log))
    }

    fn bytes_at<const N: usize>(program: &dyn Program, slot: u64) -> [u8; N] {
        let memory = program.get_memory().unwrap();
        let ram = program.get_image_base().unwrap().space().clone();
        let mut bytes = [0u8; N];
        assert_eq!(memory.get_bytes(&ram.address((GOT + slot) as i64), &mut bytes), N);
        bytes
    }

    fn word(program: &dyn Program, slot: u64) -> u64 {
        u64::from_le_bytes(bytes_at::<8>(program, slot))
    }

    fn half(program: &dyn Program, slot: u64) -> u32 {
        u32::from_le_bytes(bytes_at::<4>(program, slot))
    }

    #[test]
    fn jump_slots_and_glob_dats_hold_the_imports_address_and_relatives_the_adjusted_addend() {
        let entries = [
            (0, R_AARCH64_JUMP_SLOT, 1, 0),
            (8, R_AARCH64_GLOB_DAT, 1, 0x10),
            (16, R_AARCH64_RELATIVE, 0, 0x1234),
            (24, R_AARCH64_ABS64, 1, 8),
        ];
        let Some((program, external, log)) = loaded("jump_slots_and_glob_dats", &entries, [0; 8]) else { return };
        // JUMP_SLOT: S (the addend is not added); GLOB_DAT: S+A; RELATIVE: image base adjustment
        // + A (no adjustment: the image is loaded at its preferred base); ABS64: S+A
        assert_eq!(word(program.as_ref(), 0), external, "{log}");
        assert_eq!(word(program.as_ref(), 8), external + 0x10);
        assert_eq!(word(program.as_ref(), 16), 0x1234);
        assert_eq!(word(program.as_ref(), 24), external + 8);
    }

    #[test]
    fn slots_without_relocations_are_untouched() {
        let entries = [(0, R_AARCH64_RELATIVE, 0, 0x40)];
        let Some((program, _, _)) = loaded("slots_without_relocations", &entries, [0x7777_7777_7777_7777; 8]) else { return };
        assert_eq!(word(program.as_ref(), 0), 0x40);
        assert_eq!(word(program.as_ref(), 8), 0x7777_7777_7777_7777);
    }

    #[test]
    fn narrow_and_pc_relative_data_relocations_store_their_width() {
        let entries = [(0, R_AARCH64_ABS32, 1, 4), (8, R_AARCH64_PREL32, 1, 0)];
        let Some((program, external, _)) = loaded("narrow_and_pc_relative", &entries, [0xffff_ffff_ffff_ffff; 8]) else { return };
        assert_eq!(half(program.as_ref(), 0), (external + 4) as u32);
        // S + A - P, with P the relocation address
        assert_eq!(half(program.as_ref(), 8), (external as i64 - (GOT as i64 + 8)) as u32);
        // only the 4 bytes are written
        assert_eq!(half(program.as_ref(), 4), 0xffff_ffff);
    }

    #[test]
    fn copy_and_unported_object_file_relocations_are_not_applied_and_are_reported() {
        let entries = [(0, R_AARCH64_COPY, 1, 0), (8, R_AARCH64_LD_PREL_LO19, 1, 0), (16, R_AARCH64_LD_PREL_LO19, 1, 0)];
        let Some((program, _, log)) = loaded("copy_and_object_file", &entries, [0x5555_5555_5555_5555; 8]) else { return };
        assert_eq!(word(program.as_ref(), 0), 0x5555_5555_5555_5555);
        assert_eq!(word(program.as_ref(), 8), 0x5555_5555_5555_5555);
        let text = log.to_string();
        assert!(text.contains("Runtime copy not supported (0-bytes)"), "{text}");
        assert!(text.contains("AArch64 relocation type 273 is not applied by this loader yet (2 relocations)"), "{text}");
    }

    #[test]
    fn every_relocation_is_recorded_with_its_status_type_symbol_and_original_bytes() {
        use crate::program::model::reloc::RelocationStatus;
        let entries = [
            (0, R_AARCH64_JUMP_SLOT, 1, 0),
            (8, R_AARCH64_RELATIVE, 0, 0x1234),
            (16, R_AARCH64_COPY, 1, 0),
            (24, R_AARCH64_ABS32, 1, 4),
        ];
        let initial = [0x1111_1111_1111_1111, 0x2222_2222_2222_2222, 0x3333_3333_3333_3333, 0x4444_4444_4444_4444, 0, 0, 0, 0];
        let Some((program, _, _)) = loaded("every_relocation_is_recorded", &entries, initial) else { return };
        let ram = program.get_image_base().unwrap().space().clone();
        let table = program.get_relocation_table().unwrap();
        assert_eq!(table.get_size(), 4);
        let at = |slot: u64| table.get_relocations(&ram.address((GOT + slot) as i64));

        // applied: the original (pre-relocation) bytes are kept, `values` is the symbol index
        let jump = &at(0)[0];
        assert_eq!((jump.status(), jump.type_(), jump.values()), (RelocationStatus::Applied, R_AARCH64_JUMP_SLOT as i32, &[1][..]));
        assert_eq!(jump.symbol_name(), Some("puts"));
        assert_eq!(jump.bytes(), Some(&0x1111_1111_1111_1111u64.to_le_bytes()[..]));
        let relative = &at(8)[0];
        assert_eq!((relative.status(), relative.symbol_name()), (RelocationStatus::Applied, Some("")));
        assert_eq!(relative.bytes(), Some(&0x2222_2222_2222_2222u64.to_le_bytes()[..]));
        // the 32-bit ABS32 keeps only the 4 bytes it modified
        let abs32 = &at(24)[0];
        assert_eq!(abs32.status(), RelocationStatus::Applied);
        assert_eq!(abs32.bytes(), Some(&0x4444_4444u32.to_le_bytes()[..]));
        // unsupported: no bytes
        let copy = &at(16)[0];
        assert_eq!((copy.status(), copy.bytes()), (RelocationStatus::Unsupported, None));
    }
}

/// `ARM_ElfExtension` and `ARM_ElfRelocationHandler` for a linked 32-bit ARM image: a synthetic
/// executable whose `.symtab` carries the ABI's mapping symbols and a Thumb function symbol, and
/// whose `.rel.plt` fills a `.got.plt` the way `ld.so` would, checked against the formulas in
/// `ARM_ElfExtension.java` and `ARM_ElfRelocationHandler.java`.
mod arm_loading {
    use super::*;
    use crate::format::elf::elf_section_header_constants::{SHT_DYNSYM, SHT_REL, SHT_STRTAB, SHT_SYMTAB};
    use crate::format::elf::elf_symbol::{STB_GLOBAL, STB_LOCAL, STT_FUNC, STT_NOTYPE};
    use crate::format::elf::elf_test_image::StrTab;
    use crate::program::model::address::AddressSetView;
    use crate::program::model::listing::ProgramContext;

    const BASE: u64 = 0x10000;
    const GOT: u64 = BASE + 0x2000;
    const R_ARM_ABS32: u32 = 2;
    const R_ARM_REL32: u32 = 3;
    const R_ARM_GOT_PREL: u32 = 96;
    const R_ARM_GLOB_DAT: u32 = 21;
    const R_ARM_JUMP_SLOT: u32 = 22;
    const R_ARM_RELATIVE: u32 = 23;

    fn info(bind: u8, ty: u8) -> u8 {
        (bind << 4) | ty
    }

    /// `(slot offset into .got.plt, type, symbol index)` for each REL entry.
    type Entry = (u64, u32, u32);

    fn rel(entries: &[Entry]) -> Vec<u8> {
        let mut out = Vec::new();
        for &(slot, ty, sym) in entries {
            out.extend(((GOT + slot) as u32).to_le_bytes());
            out.extend(((sym << 8) | ty).to_le_bytes());
        }
        out
    }

    /// An ARM executable importing `puts` (dynsym 1), with `$a`/`$t`/`$d` mapping symbols, an ARM
    /// function and a Thumb function (odd value) in `.text`, an odd (Thumb) entry point, and a
    /// `.got.plt` of 8 words holding `initial` that `entries` relocate.
    fn image(entries: &[Entry], initial: [u32; 8]) -> Vec<u8> {
        let mut img = ElfImage::new(false, true);
        img.e_machine = 40;
        img.e_entry = BASE + 0x31;
        let e = img.enc;
        let t = img.add_section(".text", 1, (SHF_ALLOC | SHF_EXECINSTR) as u64, BASE, &[0; 0x40]);
        let got_bytes: Vec<u8> = initial.iter().flat_map(|w| w.to_le_bytes()).collect();
        let got = img.add_section(".got.plt", 1, (SHF_ALLOC | SHF_WRITE) as u64, GOT, &got_bytes);

        let mut dynstr = StrTab::new();
        let puts = dynstr.add("puts");
        let dynstr_idx = img.add_section(".dynstr", SHT_STRTAB, 0, 0, &dynstr.bytes());
        let mut dsyms = e.sym(0, 0, 0, 0, 0, 0);
        dsyms.extend(e.sym(puts, 0, 0, info(STB_GLOBAL, STT_FUNC), 0, 0));
        let dynsym = img.add_section(".dynsym", SHT_DYNSYM, 0, 0, &dsyms);
        img.section_mut(dynsym).sh_link = dynstr_idx;
        img.section_mut(dynsym).sh_info = 1;
        img.section_mut(dynsym).sh_entsize = e.sym_size();

        let relocs = img.add_section(".rel.plt", SHT_REL, SHF_ALLOC as u64, 0, &rel(entries));
        img.section_mut(relocs).sh_link = dynsym;
        img.section_mut(relocs).sh_info = got;
        img.section_mut(relocs).sh_entsize = 8;

        let mut strtab = StrTab::new();
        let dollar_a = strtab.add("$a");
        let dollar_t = strtab.add("$t");
        let dollar_d = strtab.add("$d");
        let dollar_t1 = strtab.add("$t.1");
        let arm_fn = strtab.add("arm_fn");
        let thumb_fn = strtab.add("thumb_fn");
        let strtab_idx = img.add_section(".strtab", SHT_STRTAB, 0, 0, &strtab.bytes());
        let mut syms = e.sym(0, 0, 0, 0, 0, 0);
        let local = info(STB_LOCAL, STT_NOTYPE);
        syms.extend(e.sym(dollar_a, BASE, 0, local, 0, t as u16));
        syms.extend(e.sym(dollar_t, BASE + 0x10, 0, local, 0, t as u16));
        syms.extend(e.sym(dollar_d, BASE + 0x20, 4, local, 0, t as u16));
        syms.extend(e.sym(dollar_t1, BASE + 0x28, 0, local, 0, t as u16));
        syms.extend(e.sym(arm_fn, BASE, 0x10, info(STB_GLOBAL, STT_FUNC), 0, t as u16));
        // a Thumb function: the symbol value carries the Thumb bit
        syms.extend(e.sym(thumb_fn, BASE + 0x11, 8, info(STB_GLOBAL, STT_FUNC), 0, t as u16));
        let symtab = img.add_section(".symtab", SHT_SYMTAB, 0, 0, &syms);
        img.section_mut(symtab).sh_link = strtab_idx;
        img.section_mut(symtab).sh_info = 1;
        img.section_mut(symtab).sh_entsize = e.sym_size();

        let (t_off, g_off) = (img.section_mut(t).sh_offset, img.section_mut(got).sh_offset);
        img.add_segment(1, PF_R | PF_X, t_off, BASE, 0x40, 0x40);
        img.add_segment(1, PF_R | PF_W, g_off, GOT, 0x20, 0x20);
        img.build()
    }

    /// The loaded program, the address of `puts` in the EXTERNAL block, and the log.
    fn loaded(
        test: &str,
        entries: &[Entry],
        initial: [u32; 8],
    ) -> std::option::Option<(Arc<dyn Program>, u64, Arc<MessageLog>)> {
        use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
            require_ghidra_distribution, SleighLanguageProvider,
        };
        use crate::program::model::lang::LanguageID;
        use crate::program::util::default_language_service::DefaultLanguageService;
        let dist = require_ghidra_distribution(test)?;
        let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
        let language = service.get_sleigh_language(&LanguageID::new("ARM:LE:32:v8").unwrap()).unwrap();
        let program: Arc<dyn Program> = Arc::new(ProgramDB::new("elf".into(), language).unwrap());
        let log = Arc::new(MessageLog::new());
        let elf = ElfHeader::new(provider(image(entries, initial)), None).unwrap();
        let options = image_base_option("10000");
        let mut builder = ElfProgramBuilder::new(elf, Arc::clone(&program), &options, Arc::clone(&log)).unwrap();
        builder.load(&DummyMonitor).unwrap();
        let tables = builder.get_elf_header().get_symbol_tables().to_vec();
        let sym = tables
            .iter()
            .flat_map(|t| t.get_symbols().iter())
            .find(|s| s.get_name_as_string() == Some("puts"))
            .unwrap()
            .clone();
        let external = builder.get_elf_symbol_address(&sym).expect("puts is placed in the EXTERNAL block").offset();
        Some((program, external as u64, log))
    }

    /// Every program symbol as `(name, address offset)`.
    fn symbol_names(program: &dyn Program) -> Vec<(String, i64)> {
        let table = program.get_symbol_table().unwrap();
        let mut it = table.get_all_symbols(false);
        let mut out = Vec::new();
        while let Some(sym) = it.next_symbol() {
            out.push((sym.get_name().to_string(), sym.get_address().offset()));
        }
        out
    }

    fn tmode(program: &dyn Program, offset: u64) -> std::option::Option<i128> {
        let context = program.get_program_context().expect("a program context");
        let tmode = context.get_register("TMode").expect("the ARM language has TMode");
        let ram = program.get_image_base().unwrap().space().clone();
        context.get_value(&tmode, &ram.address(offset as i64), false)
    }

    fn word(program: &dyn Program, slot: u64) -> u32 {
        let memory = program.get_memory().unwrap();
        let ram = program.get_image_base().unwrap().space().clone();
        let mut bytes = [0u8; 4];
        assert_eq!(memory.get_bytes(&ram.address((GOT + slot) as i64), &mut bytes), 4);
        u32::from_le_bytes(bytes)
    }

    #[test]
    fn mapping_symbols_set_tmode_mark_code_and_are_not_kept() {
        let Some((program, _, log)) = loaded("arm_mapping_symbols", &[], [0; 8]) else { return };
        // `$a` is ARM mode at its address, `$t` and `$t.suffix` Thumb mode at theirs
        assert_eq!(tmode(program.as_ref(), BASE), Some(0), "$a");
        assert_eq!(tmode(program.as_ref(), BASE + 0x10), Some(1), "$t");
        assert_eq!(tmode(program.as_ref(), BASE + 0x28), Some(1), "$t.1");
        // the mode is set at the symbol's address only; the next address has the language's
        // default, ARM mode
        assert_eq!(tmode(program.as_ref(), BASE + 0x11), Some(0));
        // `$a` and `$t` addresses are marked as code for EntryPointAnalyzer
        let db = program.as_program_db().unwrap();
        let code_map = db.address_set_property("CodeMap");
        let ram = program.get_image_base().unwrap().space().clone();
        for offset in [BASE, BASE + 0x10, BASE + 0x28] {
            assert!(code_map.contains(&ram.address(offset as i64)), "{offset:#x} is code");
        }
        // `$d` is not code, and none of the mapping symbols is a program symbol
        assert!(!code_map.contains(&ram.address((BASE + 0x20) as i64)));
        let names: Vec<String> = symbol_names(program.as_ref()).into_iter().map(|(name, _)| name).collect();
        assert!(!names.iter().any(|n| n.starts_with('$')), "{names:?}");
        // `$d` (4 bytes) protects its bytes as undefined data
        assert!(db.defined_data_at(&ram.address((BASE + 0x20) as i64)).is_some(), "{log}");
    }

    #[test]
    fn a_function_symbol_with_the_thumb_bit_is_aligned_and_thumb() {
        let Some((program, _, _)) = loaded("arm_thumb_function", &[], [0; 8]) else { return };
        let names: Vec<(String, i64)> = symbol_names(program.as_ref());
        // the symbol is at the even address ...
        assert!(names.contains(&("thumb_fn".to_string(), (BASE + 0x10) as i64)), "{names:?}");
        assert!(!names.iter().any(|(_, a)| *a == (BASE + 0x11) as i64), "{names:?}");
        // ... which is Thumb, while an even function symbol sets nothing itself
        assert_eq!(tmode(program.as_ref(), BASE + 0x10), Some(1));
        assert!(names.contains(&("arm_fn".to_string(), BASE as i64)), "{names:?}");
    }

    #[test]
    fn a_thumb_entry_point_is_aligned_and_thumb() {
        let Some((program, _, log)) = loaded("arm_thumb_entry", &[], [0; 8]) else { return };
        // e_entry = BASE + 0x31: the entry function is at the even address, in Thumb mode
        let entries: Vec<i64> =
            program.get_symbol_table().unwrap().get_external_entry_point_iterator().map(|a| a.offset()).collect();
        assert!(entries.contains(&((BASE + 0x30) as i64)), "{entries:?}\n{log}");
        assert!(!entries.contains(&((BASE + 0x31) as i64)), "{entries:?}");
        assert_eq!(tmode(program.as_ref(), BASE + 0x30), Some(1));
    }

    #[test]
    fn rel_relocations_extract_their_addend_from_the_slot() {
        let entries = [
            (0, R_ARM_JUMP_SLOT, 1),
            (4, R_ARM_GLOB_DAT, 1),
            (8, R_ARM_RELATIVE, 0),
            (12, R_ARM_ABS32, 1),
            (16, R_ARM_REL32, 1),
        ];
        let initial = [0, 0x10, 0x1234, 4, 0x20, 0, 0, 0];
        let Some((program, external, log)) = loaded("arm_rel_relocations", &entries, initial) else { return };
        let external = external as u32;
        // JUMP_SLOT: S (the slot is not read); GLOB_DAT: S + A; RELATIVE: image base adjustment
        // + A (the image is at its preferred base); ABS32: S + A; REL32: S + A - P
        assert_eq!(word(program.as_ref(), 0), external, "{log}");
        assert_eq!(word(program.as_ref(), 4), external + 0x10);
        assert_eq!(word(program.as_ref(), 8), 0x1234);
        assert_eq!(word(program.as_ref(), 12), external + 4);
        assert_eq!(word(program.as_ref(), 16), (external + 0x20).wrapping_sub((GOT + 16) as u32));
        // slots without a relocation are untouched
        assert_eq!(word(program.as_ref(), 20), 0);
    }

    #[test]
    fn unported_object_file_relocations_are_not_applied_and_are_reported() {
        let entries = [(0, R_ARM_GOT_PREL, 1), (4, R_ARM_GOT_PREL, 1)];
        let Some((program, _, log)) = loaded("arm_object_relocations", &entries, [0x5555_5555; 8]) else { return };
        assert_eq!(word(program.as_ref(), 0), 0x5555_5555);
        let text = log.to_string();
        assert!(text.contains("ARM relocation type 96 is not applied by this loader yet (2 relocations)"), "{text}");
    }
}

/// `checkPrimary` / `SetLabelPrimaryCmd` when several function symbols share an address: a later
/// symbol that starts with a letter takes over the function symbol (the function is renamed and
/// the old name stays a label), one that does not never does.
mod same_address_function_symbols {
    use super::*;
    use crate::format::elf::elf_section_header_constants::{SHT_STRTAB, SHT_SYMTAB};
    use crate::format::elf::elf_symbol::{STB_LOCAL, STT_FUNC};
    use crate::format::elf::elf_test_image::StrTab;
    use crate::program::model::address::Address;

    const BASE: u64 = 0x400000;

    fn image(names: &[&str]) -> Vec<u8> {
        let mut img = ElfImage::new(true, true);
        let e = img.enc;
        let t = img.add_section(".text", 1, (SHF_ALLOC | SHF_EXECINSTR) as u64, BASE + 0x1000, &[0x90; 0x40]);
        let mut strtab = StrTab::new();
        let offsets: Vec<u32> = names.iter().map(|n| strtab.add(n)).collect();
        let strtab_idx = img.add_section(".strtab", SHT_STRTAB, 0, 0, &strtab.bytes());
        let mut syms = e.sym(0, 0, 0, 0, 0, 0);
        for off in offsets {
            syms.extend(e.sym(off, BASE + 0x1010, 8, (STB_LOCAL << 4) | STT_FUNC, 0, t as u16));
        }
        let symtab = img.add_section(".symtab", SHT_SYMTAB, 0, 0, &syms);
        img.section_mut(symtab).sh_link = strtab_idx;
        img.section_mut(symtab).sh_info = 1;
        img.section_mut(symtab).sh_entsize = e.sym_size();
        let t_off = img.section_mut(t).sh_offset;
        img.add_segment(1, PF_R | PF_X, t_off, BASE + 0x1000, 0x40, 0x40);
        img.build()
    }

    /// The name of the function at `BASE + 0x1010`, and every symbol there as `(name, primary)`.
    fn loaded(names: &[&str]) -> (String, Vec<(String, bool)>) {
        let (program, _) = load(image(names), 8, &image_base_option("401000"));
        let db = program.as_program_db().unwrap();
        let entry = Address::new(program.get_image_base().unwrap().space().clone(), (BASE + 0x1010) as i64);
        let name = {
            let functions = db.get_function_store();
            let functions = functions.read().unwrap();
            let externals = db.get_external_store();
            let externals = externals.read().unwrap();
            let symbols = db.get_symbol_table();
            let symbols = symbols.read().unwrap();
            let f = functions.function_at(&entry).expect("a function at the symbols' address");
            functions.function_name(f.id(), &symbols, &externals).unwrap()
        };
        let table = program.get_symbol_table().unwrap();
        let mut symbols: Vec<(String, bool)> =
            table.get_symbols(&entry).unwrap().iter().map(|s| (s.get_name().to_string(), s.is_primary())).collect();
        symbols.sort();
        (name, symbols)
    }

    #[test]
    fn the_last_symbol_that_starts_with_a_letter_names_the_function() {
        let (name, symbols) = loaded(&["alpha", "beta", "gamma"]);
        assert_eq!(name, "gamma");
        // the function symbol is the only primary one; the earlier names stay labels
        assert_eq!(
            symbols,
            vec![("alpha".to_string(), false), ("beta".to_string(), false), ("gamma".to_string(), true)]
        );
    }

    #[test]
    fn a_symbol_that_starts_with_a_non_letter_does_not_take_the_name_over() {
        let (name, symbols) = loaded(&["alpha", "_beta", ".gamma"]);
        assert_eq!(name, "alpha");
        assert_eq!(
            symbols,
            vec![(".gamma".to_string(), false), ("_beta".to_string(), false), ("alpha".to_string(), true)]
        );
    }

    #[test]
    fn a_non_letter_symbol_named_first_gives_way_to_a_letter_one() {
        let (name, _) = loaded(&["_alpha", "beta"]);
        assert_eq!(name, "beta");
    }
}

/// `X86_64_ElfRelocationHandler`'s `R_X86_64_64` with a symbol and a non-zero addend: the word is
/// `S + A`, and `ElfRelocationHandler.applyComponentOffsetPointer` types it as a pointer-typedef
/// with the component offset `A` (`pointer __((offset(0x10)))`, the C++ vtable pointer of a
/// typeinfo object) unless the word is in an execute block or the symbol is a section symbol.
mod x86_64_component_offset_pointers {
    use super::*;
    use crate::format::elf::elf_section_header_constants::{SHT_DYNSYM, SHT_RELA, SHT_STRTAB};
    use crate::format::elf::elf_symbol::{STB_GLOBAL, STT_FUNC};
    use crate::format::elf::elf_test_image::StrTab;

    const BASE: u64 = 0x400000;
    const R_X86_64_64: u64 = 1;
    const DATA: u64 = BASE + 0x3000;
    const TEXT: u64 = BASE + 0x1000;

    /// `(address, type, symbol index, addend)` for each RELA entry.
    type Entry = (u64, u64, u64, i64);

    fn rela(entries: &[Entry]) -> Vec<u8> {
        let mut out = Vec::new();
        for &(at, ty, sym, addend) in entries {
            out.extend(at.to_le_bytes());
            out.extend(((sym << 32) | ty).to_le_bytes());
            out.extend(addend.to_le_bytes());
        }
        out
    }

    /// An x86-64 executable importing the object `vt` (dynsym 1), with a writable `.data.rel.ro`
    /// of 8 words and an executable `.text`, relocated by `entries`.
    fn image(entries: &[Entry]) -> Vec<u8> {
        let mut img = ElfImage::new(true, true);
        img.e_machine = 62;
        img.e_entry = TEXT;
        let e = img.enc;
        let t = img.add_section(".text", 1, (SHF_ALLOC | SHF_EXECINSTR) as u64, TEXT, &[0; 0x40]);
        let data = img.add_section(".data.rel.ro", 1, (SHF_ALLOC | SHF_WRITE) as u64, DATA, &[0; 0x40]);
        let mut dynstr = StrTab::new();
        let vt = dynstr.add("vt");
        let dynstr_idx = img.add_section(".dynstr", SHT_STRTAB, 0, 0, &dynstr.bytes());
        let mut dsyms = e.sym(0, 0, 0, 0, 0, 0);
        dsyms.extend(e.sym(vt, 0, 0, (STB_GLOBAL << 4) | STT_FUNC, 0, 0));
        let dynsym = img.add_section(".dynsym", SHT_DYNSYM, 0, 0, &dsyms);
        img.section_mut(dynsym).sh_link = dynstr_idx;
        img.section_mut(dynsym).sh_info = 1;
        img.section_mut(dynsym).sh_entsize = e.sym_size();
        let relocs = img.add_section(".rela.dyn", SHT_RELA, SHF_ALLOC as u64, 0, &rela(entries));
        img.section_mut(relocs).sh_link = dynsym;
        img.section_mut(relocs).sh_info = data;
        img.section_mut(relocs).sh_entsize = 24;
        let (t_off, d_off) = (img.section_mut(t).sh_offset, img.section_mut(data).sh_offset);
        img.add_segment(1, PF_R | PF_X, t_off, TEXT, 0x40, 0x40);
        img.add_segment(1, PF_R | PF_W, d_off, DATA, 0x40, 0x40);
        img.build()
    }

    /// The loaded program, or `None` without a Ghidra distribution.
    fn loaded(test: &str, entries: &[Entry]) -> std::option::Option<Arc<ProgramDB>> {
        use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
            require_ghidra_distribution, SleighLanguageProvider,
        };
        use crate::program::model::lang::LanguageID;
        use crate::program::util::default_language_service::DefaultLanguageService;
        let dist = require_ghidra_distribution(test)?;
        let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
        let language = service.get_sleigh_language(&LanguageID::new("x86:LE:64:default").unwrap()).unwrap();
        let program = Arc::new(ProgramDB::new("elf".into(), language).unwrap());
        let dynamic: Arc<dyn Program> = program.clone();
        let log = Arc::new(MessageLog::new());
        let elf = ElfHeader::new(provider(image(entries)), None).unwrap();
        let options = image_base_option("401000");
        let mut builder = ElfProgramBuilder::new(elf, dynamic, &options, Arc::clone(&log)).unwrap();
        builder.load(&DummyMonitor).unwrap();
        Some(program)
    }

    /// `(length, data type name)` of the data defined at `address`.
    fn data_at(program: &ProgramDB, address: u64) -> std::option::Option<(usize, String)> {
        let ram = program.get_image_base().unwrap().space().clone();
        let listing = program.get_listing_store();
        let listing = listing.read().unwrap();
        listing.defined_data_at(&ram.address(address as i64)).map(|d| (d.length(), d.data_type().get_name()))
    }

    #[test]
    fn a_symbol_relocation_with_an_addend_in_a_data_block_is_a_component_offset_pointer() {
        let entries = [(DATA, R_X86_64_64, 1, 0x10), (DATA + 8, R_X86_64_64, 1, -8)];
        let Some(program) = loaded("a_symbol_relocation_with_an_addend", &entries) else { return };
        assert_eq!(data_at(&program, DATA), Some((8, "pointer __((offset(0x10)))".to_string())));
        assert_eq!(data_at(&program, DATA + 8), Some((8, "pointer __((offset(-0x8)))".to_string())));
    }

    #[test]
    fn a_relocation_without_an_addend_or_without_a_symbol_defines_no_data() {
        let entries = [(DATA, R_X86_64_64, 1, 0), (DATA + 8, R_X86_64_64, 0, 0x20)];
        let Some(program) = loaded("a_relocation_without_an_addend", &entries) else { return };
        assert_eq!(data_at(&program, DATA), None);
        assert_eq!(data_at(&program, DATA + 8), None);
    }

    #[test]
    fn a_relocation_in_an_execute_block_defines_no_data() {
        let entries = [(TEXT + 8, R_X86_64_64, 1, 0x10)];
        let Some(program) = loaded("a_relocation_in_an_execute_block", &entries) else { return };
        assert_eq!(data_at(&program, TEXT + 8), None);
    }
}

/// Relocatable objects (`ET_REL`): each relocation table is applied to the section it names, at that
/// section's load address, as `X86_64_ElfRelocationHandler.relocate` does (slice 24 round 8, task O).
mod relocatable_objects {
    use crate::program::disassemble::disassembler::listing_tests::load_funcs_fixture;
    use crate::program::model::listing::Program;

    fn word(program: &dyn Program, at: i64) -> u32 {
        let memory = program.get_memory().unwrap();
        let address = program.get_image_base().unwrap().space().address(at);
        let mut bytes = [0u8; 4];
        assert_eq!(memory.get_bytes(&address, &mut bytes), 4, "{at:x}");
        u32::from_le_bytes(bytes)
    }

    /// `funcs-O0.o`: `.text` is placed at 0x100000, `.rodata` follows at 0x1001d2 and the EXTERNAL block holds
    /// `printf` at 0x101000. The `R_X86_64_PLT32` at .text+0x131 (`call printf`, addend -4) becomes
    /// `S + A - P` = 0x101000 - 4 - 0x100131; the `R_X86_64_PC32` at .text+0x122 against `.rodata` (addend -4)
    /// becomes 0x1001d2 - 4 - 0x100122.
    #[test]
    fn x86_64_pc32_and_plt32_relocations_are_applied_at_import() {
        let Some((_, program, _)) =
            load_funcs_fixture("funcs-O0.o", "x86_64_pc32_and_plt32_relocations_are_applied_at_import")
        else {
            return;
        };
        assert_eq!(word(program.as_ref(), 0x100131), 0x101000 - 4 - 0x100131);
        assert_eq!(word(program.as_ref(), 0x100122), 0x1001d2 - 4 - 0x100122);
        // a call to a function of the same object: fact at .text+0x1b, relocated at .text+0x39
        assert_eq!(word(program.as_ref(), 0x100039), 0x10001bu32.wrapping_sub(4).wrapping_sub(0x100039));
    }
}
