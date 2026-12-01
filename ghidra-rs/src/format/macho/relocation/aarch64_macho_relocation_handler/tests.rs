//! Tests for the AARCH64 Mach-O relocation handler, run on the zig-built `funcs-arm64-O0`
//! fixture (they skip without a Ghidra distribution).

use super::*;
use crate::format::macho::relocation::test_support::*;

const NAME: &str = "funcs-arm64-O0";
const LANG: &str = "AARCH64:LE:64:AppleSilicon";
/// `_fact` in the fixture.
const FACT: i64 = 0x1_0000_15fc;

fn relocate(
    test: &str,
    r_type: i32,
    length: i32,
    pc_relative: bool,
    initial: &[u8],
) -> Option<(Vec<u8>, RelocationResult, i64)> {
    let (db, header) = loaded(test, NAME, LANG, "default")?;
    let at = data_address(&db, &header, 0);
    poke(&db, &at, initial);
    let index = symbol_index(&header, "_fact");
    let relocation = MachoRelocation::new(&*db, &header, at.clone(), external(index, r_type, length, pc_relative));
    let result = Aarch64MachoRelocationHandler.relocate(&relocation).unwrap();
    Some((peek(&db, &at, initial.len()), result, at.offset()))
}

#[test]
fn it_handles_arm64_and_pairs_subtractor_and_addend() {
    let Some((_, header)) = loaded("it_handles_arm64_and_pairs_subtractor_and_addend", NAME, LANG, "default") else { return };
    let handler = Aarch64MachoRelocationHandler;
    assert!(handler.can_relocate(&header));
    assert!(handler.is_paired_relocation(&external(0, ARM64_RELOC_SUBTRACTOR, 3, false)));
    assert!(handler.is_paired_relocation(&external(0, ARM64_RELOC_ADDEND, 2, false)));
    assert!(!handler.is_paired_relocation(&external(0, ARM64_RELOC_BRANCH26, 2, true)));
}

#[test]
fn it_does_not_handle_x86_64() {
    let Some((_, header)) = loaded("it_does_not_handle_x86_64", "funcs-x86_64-O0", "x86:LE:64:default", "gcc") else { return };
    assert!(!Aarch64MachoRelocationHandler.can_relocate(&header));
}

#[test]
fn page_rounds_down_to_4k() {
    assert_eq!(page(0x1_0000_1abc), 0x1_0000_1000);
    assert_eq!(page(-1), !0xfff);
}

#[test]
fn an_unsigned_relocation_stores_the_target_plus_the_stored_addend() {
    let Some((bytes, result, _)) = relocate(
        "an_unsigned_relocation_stores_the_target_plus_the_stored_addend",
        ARM64_RELOC_UNSIGNED,
        3,
        false,
        &8_i64.to_le_bytes(),
    ) else {
        return;
    };
    assert_eq!(result, RelocationResult::new(RelocationStatus::Applied, 8));
    assert_eq!(bytes, (FACT + 8).to_le_bytes());
}

#[test]
fn a_branch26_relocation_fills_the_word_displacement() {
    // BL #0
    let Some((bytes, result, at)) =
        relocate("a_branch26_relocation_fills_the_word_displacement", ARM64_RELOC_BRANCH26, 2, true, &0x9400_0000_u32.to_le_bytes())
    else {
        return;
    };
    assert_eq!(result, RelocationResult::new(RelocationStatus::Applied, 4));
    let word = u32::from_le_bytes(bytes.try_into().unwrap());
    assert_eq!(word, 0x9400_0000 | (((FACT - at) >> 2) as u32 & 0x3ff_ffff));
}

#[test]
fn a_page21_relocation_fills_the_adrp_page_delta() {
    // ADRP x0, #0
    let Some((bytes, result, at)) =
        relocate("a_page21_relocation_fills_the_adrp_page_delta", ARM64_RELOC_PAGE21, 2, true, &0x9000_0000_u32.to_le_bytes())
    else {
        return;
    };
    assert_eq!(result, RelocationResult::new(RelocationStatus::Applied, 4));
    let word = u32::from_le_bytes(bytes.try_into().unwrap());
    let pages = ((FACT & !0xfff) - (at & !0xfff)) >> 12;
    let expected = 0x9000_0000 | (((pages & 0x3) as u32) << 29) | ((((pages >> 2) & 0x7ffff) as u32) << 5);
    assert_eq!(word, expected);
}

#[test]
fn a_pageoff12_add_relocation_fills_the_low_twelve_bits() {
    // ADD x0, x0, #0
    let Some((bytes, result, _)) = relocate(
        "a_pageoff12_add_relocation_fills_the_low_twelve_bits",
        ARM64_RELOC_PAGEOFF12,
        2,
        false,
        &0x9100_0000_u32.to_le_bytes(),
    ) else {
        return;
    };
    assert_eq!(result.status(), RelocationStatus::Applied);
    let word = u32::from_le_bytes(bytes.try_into().unwrap());
    assert_eq!(word, 0x9100_0000 | (((FACT & 0xfff) as u32) << 10));
}

#[test]
fn a_pageoff12_ldr_relocation_scales_the_offset_by_the_access_size() {
    // LDR x0, [x0]  (size 3: the offset is in 8-byte units)
    let word = 0xf940_0000_u32;
    let Some((bytes, _, _)) = relocate(
        "a_pageoff12_ldr_relocation_scales_the_offset_by_the_access_size",
        ARM64_RELOC_PAGEOFF12,
        2,
        false,
        &word.to_le_bytes(),
    ) else {
        return;
    };
    let got = u32::from_le_bytes(bytes.try_into().unwrap());
    assert_eq!(got, word | ((((FACT & 0xfff) >> 3) as u32) << 10));
}

#[test]
fn a_tlvp_relocation_is_unsupported() {
    let Some((_, result, _)) =
        relocate("a_tlvp_relocation_is_unsupported", ARM64_RELOC_TLVP_LOAD_PAGE21, 2, true, &[0; 4])
    else {
        return;
    };
    assert_eq!(result, RelocationResult::UNSUPPORTED);
}

#[test]
fn local_relocations_are_skipped() {
    let Some((db, header)) = loaded("local_relocations_are_skipped", NAME, LANG, "default") else { return };
    let at = data_address(&db, &header, 0);
    let relocation = MachoRelocation::new(&*db, &header, at, info(1, ARM64_RELOC_UNSIGNED, 3, false, false));
    assert_eq!(Aarch64MachoRelocationHandler.relocate(&relocation).unwrap(), RelocationResult::SKIPPED);
}
