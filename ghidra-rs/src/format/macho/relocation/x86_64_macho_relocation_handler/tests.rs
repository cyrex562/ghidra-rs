//! Tests for the x86-64 Mach-O relocation handler, run on the zig-built `funcs-x86_64-O0` fixture
//! (they skip without a Ghidra distribution).

use super::*;
use crate::format::macho::relocation::test_support::*;

const NAME: &str = "funcs-x86_64-O0";
const LANG: &str = "x86:LE:64:default";
/// `_fact` and `_apply` in the fixture.
const FACT: i64 = 0x1_0000_15f0;
const APPLY: i64 = 0x1_0000_1630;

#[test]
fn it_handles_x86_64_and_pairs_subtractors() {
    let Some((_, header)) = loaded("it_handles_x86_64_and_pairs_subtractors", NAME, LANG, "gcc") else { return };
    let handler = X86_64MachoRelocationHandler;
    assert!(handler.can_relocate(&header));
    assert!(handler.is_paired_relocation(&external(0, X86_64_RELOC_SUBTRACTOR, 3, false)));
    assert!(!handler.is_paired_relocation(&external(0, X86_64_RELOC_UNSIGNED, 3, false)));
}

#[test]
fn it_does_not_handle_arm64() {
    let Some((_, header)) = loaded("it_does_not_handle_arm64", "funcs-arm64-O0", "AARCH64:LE:64:AppleSilicon", "default") else {
        return;
    };
    assert!(!X86_64MachoRelocationHandler.can_relocate(&header));
}

#[test]
fn local_relocations_are_skipped() {
    let Some((db, header)) = loaded("local_relocations_are_skipped", NAME, LANG, "gcc") else { return };
    let at = data_address(&db, &header, 0);
    let relocation = MachoRelocation::new(&*db, &header, at, info(1, X86_64_RELOC_UNSIGNED, 3, false, false));
    assert_eq!(X86_64MachoRelocationHandler.relocate(&relocation).unwrap(), RelocationResult::SKIPPED);
}

#[test]
fn an_unsigned_external_relocation_stores_the_target_plus_the_addend() {
    let Some((db, header)) = loaded("an_unsigned_external_relocation_stores_the_target_plus_the_addend", NAME, LANG, "gcc") else {
        return;
    };
    let at = data_address(&db, &header, 0);
    poke(&db, &at, &0x10_i64.to_le_bytes());
    let index = symbol_index(&header, "_fact");
    let relocation = MachoRelocation::new(&*db, &header, at.clone(), external(index, X86_64_RELOC_UNSIGNED, 3, false));
    let result = X86_64MachoRelocationHandler.relocate(&relocation).unwrap();
    assert_eq!(result, RelocationResult::new(RelocationStatus::Applied, 8));
    assert_eq!(peek(&db, &at, 8), (FACT + 0x10).to_le_bytes());
}

#[test]
fn a_branch_relocation_stores_the_pc_relative_displacement_minus_four() {
    let Some((db, header)) = loaded("a_branch_relocation_stores_the_pc_relative_displacement_minus_four", NAME, LANG, "gcc") else {
        return;
    };
    let at = data_address(&db, &header, 0);
    poke(&db, &at, &[0, 0, 0, 0]);
    let index = symbol_index(&header, "_fact");
    let relocation = MachoRelocation::new(&*db, &header, at.clone(), external(index, X86_64_RELOC_BRANCH, 2, true));
    let result = X86_64MachoRelocationHandler.relocate(&relocation).unwrap();
    assert_eq!(result, RelocationResult::new(RelocationStatus::Applied, 4));
    assert_eq!(peek(&db, &at, 4), ((FACT - at.offset() - 4) as i32).to_le_bytes());
}

#[test]
fn a_tlv_relocation_is_unsupported() {
    let Some((db, header)) = loaded("a_tlv_relocation_is_unsupported", NAME, LANG, "gcc") else { return };
    let at = data_address(&db, &header, 0);
    let index = symbol_index(&header, "_fact");
    let relocation = MachoRelocation::new(&*db, &header, at, external(index, X86_64_RELOC_TLV, 2, true));
    assert_eq!(X86_64MachoRelocationHandler.relocate(&relocation).unwrap(), RelocationResult::UNSUPPORTED);
}

#[test]
fn a_subtractor_pair_stores_the_difference_of_its_targets() {
    let Some((db, header)) = loaded("a_subtractor_pair_stores_the_difference_of_its_targets", NAME, LANG, "gcc") else { return };
    let at = data_address(&db, &header, 0);
    poke(&db, &at, &0_i64.to_le_bytes());
    let (a, b) = (symbol_index(&header, "_apply"), symbol_index(&header, "_fact"));
    let relocation = MachoRelocation::new_paired(
        &*db,
        &header,
        at.clone(),
        external(b, X86_64_RELOC_SUBTRACTOR, 3, false),
        external(a, X86_64_RELOC_UNSIGNED, 3, false),
    );
    let result = X86_64MachoRelocationHandler.relocate(&relocation).unwrap();
    assert_eq!(result.status(), RelocationStatus::Applied);
    // an addend that is not positive: the first target (_fact) + addend - the extra one (_apply)
    assert_eq!(peek(&db, &at, 8), (FACT - APPLY).to_le_bytes());
    // a positive addend swaps the targets: extra + addend - first
    poke(&db, &at, &5_i64.to_le_bytes());
    let relocation = MachoRelocation::new_paired(
        &*db,
        &header,
        at.clone(),
        external(b, X86_64_RELOC_SUBTRACTOR, 3, false),
        external(a, X86_64_RELOC_UNSIGNED, 3, false),
    );
    X86_64MachoRelocationHandler.relocate(&relocation).unwrap();
    assert_eq!(peek(&db, &at, 8), (APPLY + 5 - FACT).to_le_bytes());
}
