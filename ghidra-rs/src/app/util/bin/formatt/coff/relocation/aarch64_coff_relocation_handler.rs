//! Port of `ghidra.app.util.bin.formatt.coff.relocation.AARCH64_CoffRelocationHandler` (the
//! package name carries a double `t` in Ghidra): the relocations of AArch64 (ARM64) COFF files.

use crate::format::coff::coff_file_header::CoffFileHeader;
use crate::format::coff::coff_machine_type::IMAGE_FILE_MACHINE_ARM64;
use crate::format::coff::coff_relocation::CoffRelocation;
use crate::format::coff::relocation::coff_relocation_context::CoffRelocationContext;
use crate::format::coff::relocation::coff_relocation_handler::{
    read_int, write_int, write_long, CoffRelocationError, CoffRelocationHandler,
};
use crate::program::model::address::Address;
use crate::program::model::mem::memory_access_exception::MemoryAccessException;
use crate::program::model::reloc::relocation_result::RelocationResult;
use crate::program::model::reloc::RelocationStatus;
use crate::util::classfinder::extension_point::ExtensionPoint;

/// Relocation is ignored.
pub const IMAGE_REL_ARM64_ABSOLUTE: i16 = 0x0000;
/// Target's 32-bit VA.
pub const IMAGE_REL_ARM64_ADDR32: i16 = 0x0001;
/// Target's 32-bit RVA.
pub const IMAGE_REL_ARM64_ADDR32NB: i16 = 0x0002;
/// 26-bit relative displacement to target (for `b` and `bl` instructions).
pub const IMAGE_REL_ARM64_BRANCH26: i16 = 0x0003;
/// Page base of target (for `adrp` instruction).
pub const IMAGE_REL_ARM64_PAGEBASE_REL21: i16 = 0x0004;
/// 12-bit relative displacement to target (for `adr` instruction).
pub const IMAGE_REL_ARM64_REL21: i16 = 0x0005;
/// 12-bit page offset of target (for `add`/`adds` (immed) with shift of 0).
pub const IMAGE_REL_ARM64_PAGEOFFSET_12A: i16 = 0x0006;
/// 12-bit page offset of target for (`ldr` indexed, unsigned immediate).
pub const IMAGE_REL_ARM64_PAGEOFFSET_12L: i16 = 0x0007;
/// 32-bit offset of target from beginning of its section (for debugging and static tls).
pub const IMAGE_REL_ARM64_SECREL: i16 = 0x0008;
/// Bits 0:11 of target's section offset (for `add`/`adds` (immed) with shift of 0).
pub const IMAGE_REL_ARM64_SECREL_LOW12A: i16 = 0x0009;
/// Bits 12:23 of target's section offset (for `add`/`adds` (immed) with shift of 0).
pub const IMAGE_REL_ARM64_SECREL_HIGH12A: i16 = 0x000a;
/// Bits 0:11 of target's section offset (for `ldr`, indexed, unsigned immediate).
pub const IMAGE_REL_ARM64_SECREL_LOW12L: i16 = 0x000b;
/// clr token.
pub const IMAGE_REL_ARM64_TOKEN: i16 = 0x000c;
/// 16-bit section index of target's section (for debugging).
pub const IMAGE_REL_ARM64_SECTION: i16 = 0x000d;
/// 64-bit VA of target.
pub const IMAGE_REL_ARM64_ADDR64: i16 = 0x000e;
/// 19-bit offset to target (for conditional `b` instruction).
pub const IMAGE_REL_ARM64_BRANCH19: i16 = 0x000f;
/// 14-bit offset to target (for `tbz` and `tbnz` instructions).
pub const IMAGE_REL_ARM64_BRANCH14: i16 = 0x0010;
/// 32-bit relative address from byte following relocation.
pub const IMAGE_REL_ARM64_REL32: i16 = 0x0011;

/// `AARCH64_CoffRelocationHandler`: the relocations of AArch64 COFF files. Unlike the x86
/// handlers it reads no addend from the field: the instruction's other bits are kept and the
/// symbol address replaces the immediate.
#[derive(Debug, Default, Clone, Copy)]
pub struct Aarch64CoffRelocationHandler;

impl ExtensionPoint for Aarch64CoffRelocationHandler {}

impl CoffRelocationHandler for Aarch64CoffRelocationHandler {
    fn can_relocate(&self, file_header: &CoffFileHeader) -> bool {
        file_header.machine() as u16 == IMAGE_FILE_MACHINE_ARM64
    }

    fn relocate(
        &self,
        address: &Address,
        relocation: &CoffRelocation,
        relocation_context: &mut CoffRelocationContext,
    ) -> Result<RelocationResult, CoffRelocationError> {
        let program = relocation_context.get_program().clone();
        let mut memory = program
            .get_memory_mut()
            .ok_or_else(|| MemoryAccessException::new("program has no memory"))?;

        let mut byte_length = 4; // most relocations affect 4-bytes (change if different)

        let mut bytes_to_adjust = read_int(&*memory, address)?;
        match relocation.relocation_type() {
            IMAGE_REL_ARM64_ABSOLUTE => return Ok(RelocationResult::SKIPPED),

            IMAGE_REL_ARM64_ADDR32NB => {
                let symbol_addr = relocation_context.get_symbol_address(relocation)?;
                write_int(&mut *memory, address, symbol_addr.offset() as i32)?;
            }

            IMAGE_REL_ARM64_BRANCH26 => {
                let symbol_addr = relocation_context.get_symbol_address(relocation)?;
                let inst_mask = 0xfc00_0000u32 as i32;
                bytes_to_adjust &= inst_mask;
                let mut displacement = symbol_addr.subtract(address) as i32;
                displacement >>= 2;
                displacement &= !inst_mask;
                bytes_to_adjust |= displacement;
                write_int(&mut *memory, address, bytes_to_adjust)?;
            }

            IMAGE_REL_ARM64_PAGEBASE_REL21 => {
                let symbol_addr = relocation_context.get_symbol_address(relocation)?;
                let base = address.offset() & !0xfff;
                let mut offset = symbol_addr.offset().wrapping_sub(base);
                offset >>= 12;
                let immlo = (offset as i32) & 0x3;
                offset >>= 2;
                let immhi = (offset as i32) & 0x7ffff;
                let inst_mask = !((0x3 << 29) | (0x7ffff << 5));
                bytes_to_adjust &= inst_mask;
                bytes_to_adjust |= (immhi << 5) | (immlo << 29);
                write_int(&mut *memory, address, bytes_to_adjust)?;
            }

            IMAGE_REL_ARM64_PAGEOFFSET_12A => {
                let symbol_addr = relocation_context.get_symbol_address(relocation)?;
                let offset = symbol_addr.offset() & 0xfff;
                bytes_to_adjust &= !(0xfff << 10);
                bytes_to_adjust |= (offset << 10) as i32;
                write_int(&mut *memory, address, bytes_to_adjust)?;
            }

            IMAGE_REL_ARM64_PAGEOFFSET_12L => {
                let symbol_addr = relocation_context.get_symbol_address(relocation)?;
                let size = ((bytes_to_adjust as u32) >> 30) as i64;
                let mut offset = symbol_addr.offset() & 0xfff;
                offset >>= size;
                bytes_to_adjust &= !(0xfff << 10);
                bytes_to_adjust |= (offset << 10) as i32;
                write_int(&mut *memory, address, bytes_to_adjust)?;
            }

            IMAGE_REL_ARM64_ADDR64 => {
                let symbol_addr = relocation_context.get_symbol_address(relocation)?;
                write_long(&mut *memory, address, symbol_addr.offset())?;
                byte_length = 8;
            }

            _ => return Ok(RelocationResult::UNSUPPORTED),
        }
        Ok(RelocationResult::new(RelocationStatus::Applied, byte_length))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, label, program_of_language_with_image_base, Block};
    use crate::program::database::program_db::ProgramDB;
    use crate::program::model::listing::Program;
    use crate::program::model::symbol::SymbolTable;
    use std::collections::HashMap;
    use std::sync::Arc;

    /// A program with `.text` at 0x1000 (the bytes under test) and a symbol `target` at `target`.
    fn setup(test: &str, bytes: &[u8], target: i64) -> Option<(Arc<ProgramDB>, CoffRelocationContext)> {
        let program = program_of_language_with_image_base(
            test,
            "AARCH64:LE:64:v8A",
            0,
            &[
                Block { name: ".text", start: 0x1000, bytes, execute: true },
                Block { name: ".data", start: 0x20_000, bytes: &[0; 0x2000], execute: false },
            ],
        )?;
        label(&program, target, "target");
        let symbol = program.get_symbol_table().read().unwrap().get_symbols_by_name("target").unwrap().remove(0);
        let mut symbols = HashMap::new();
        symbols.insert(3, symbol);
        let program = Arc::new(program);
        let context = CoffRelocationContext::new(program.clone(), symbols);
        Some((program, context))
    }

    fn relocate(
        context: &mut CoffRelocationContext,
        program: &ProgramDB,
        at_offset: i64,
        kind: i16,
    ) -> Result<RelocationResult, CoffRelocationError> {
        Aarch64CoffRelocationHandler.relocate(&at(program, at_offset), &CoffRelocation::new(0, 3, kind), context)
    }

    fn word_at(program: &ProgramDB, offset: i64) -> u32 {
        let mut out = [0u8; 4];
        assert_eq!(Program::get_memory(program).unwrap().get_bytes(&at(program, offset), &mut out), 4);
        u32::from_le_bytes(out)
    }

    /// `bl 0` (0x94000000) at 0x1000 relocated against a symbol at 0x1100: imm26 = 0x100 / 4.
    #[test]
    fn branch26_keeps_the_opcode_and_sets_the_word_displacement() {
        let Some((program, mut ctx)) = setup("branch26_keeps_the_opcode", &0x9400_0000u32.to_le_bytes(), 0x1100) else { return };
        let result = relocate(&mut ctx, &program, 0x1000, IMAGE_REL_ARM64_BRANCH26).unwrap();
        assert_eq!((result.status(), result.byte_length()), (RelocationStatus::Applied, 4));
        assert_eq!(word_at(&program, 0x1000), 0x9400_0040);
    }

    /// A backward branch: the displacement is arithmetic-shifted and masked to 26 bits.
    #[test]
    fn branch26_backwards_wraps_into_26_bits() {
        let mut code = vec![0u8; 0x104];
        code[0x100..].copy_from_slice(&0x1400_0000u32.to_le_bytes());
        let Some((program, mut ctx)) = setup("branch26_backwards_wraps_into_26_bits", &code, 0x1000) else { return };
        relocate(&mut ctx, &program, 0x1100, IMAGE_REL_ARM64_BRANCH26).unwrap();
        // (0x1000 - 0x1100) >> 2 = -0x40 -> 0x3ffffc0
        assert_eq!(word_at(&program, 0x1100), 0x1400_0000 | 0x03ff_ffc0);
    }

    /// `adrp x0, 0` at 0x1000 against 0x21234: the page delta is 0x20 pages (immlo 0, immhi 8).
    #[test]
    fn pagebase_rel21_sets_immlo_and_immhi_of_the_page_delta() {
        let Some((program, mut ctx)) = setup("pagebase_rel21", &0x9000_0000u32.to_le_bytes(), 0x21_234) else { return };
        relocate(&mut ctx, &program, 0x1000, IMAGE_REL_ARM64_PAGEBASE_REL21).unwrap();
        assert_eq!(word_at(&program, 0x1000), 0x9000_0000 | (8 << 5));
    }

    /// `add x0, x0, #0` against 0x21234: imm12 is the page offset 0x234.
    #[test]
    fn pageoffset_12a_sets_the_low_twelve_bits() {
        let Some((program, mut ctx)) = setup("pageoffset_12a", &0x9100_0000u32.to_le_bytes(), 0x21_234) else { return };
        relocate(&mut ctx, &program, 0x1000, IMAGE_REL_ARM64_PAGEOFFSET_12A).unwrap();
        assert_eq!(word_at(&program, 0x1000), 0x9100_0000 | (0x234 << 10));
    }

    /// `ldr x0, [x0]` (size 3, 8-byte scaled) against 0x21238: imm12 is 0x238 >> 3.
    #[test]
    fn pageoffset_12l_scales_by_the_access_size() {
        let Some((program, mut ctx)) = setup("pageoffset_12l", &0xf940_0000u32.to_le_bytes(), 0x21_238) else { return };
        relocate(&mut ctx, &program, 0x1000, IMAGE_REL_ARM64_PAGEOFFSET_12L).unwrap();
        assert_eq!(word_at(&program, 0x1000), 0xf940_0000 | ((0x238 >> 3) << 10));
    }

    #[test]
    fn addr64_and_addr32nb_store_the_symbol_address() {
        let Some((program, mut ctx)) = setup("addr64_and_addr32nb", &[0xff; 8], 0x21_000) else { return };
        let result = relocate(&mut ctx, &program, 0x1000, IMAGE_REL_ARM64_ADDR64).unwrap();
        assert_eq!((result.status(), result.byte_length()), (RelocationStatus::Applied, 8));
        assert_eq!(word_at(&program, 0x1000), 0x21_000);
        assert_eq!(word_at(&program, 0x1004), 0);
        relocate(&mut ctx, &program, 0x1000, IMAGE_REL_ARM64_ADDR32NB).unwrap();
        assert_eq!(word_at(&program, 0x1000), 0x21_000);
    }

    #[test]
    fn absolute_is_skipped_and_the_rest_unsupported() {
        let Some((program, mut ctx)) = setup("absolute_is_skipped", &[7, 7, 7, 7], 0x21_000) else { return };
        assert_eq!(relocate(&mut ctx, &program, 0x1000, IMAGE_REL_ARM64_ABSOLUTE).unwrap().status(), RelocationStatus::Skipped);
        for kind in [
            IMAGE_REL_ARM64_ADDR32,
            IMAGE_REL_ARM64_REL21,
            IMAGE_REL_ARM64_SECREL,
            IMAGE_REL_ARM64_SECREL_LOW12A,
            IMAGE_REL_ARM64_SECREL_HIGH12A,
            IMAGE_REL_ARM64_SECREL_LOW12L,
            IMAGE_REL_ARM64_TOKEN,
            IMAGE_REL_ARM64_SECTION,
            IMAGE_REL_ARM64_BRANCH19,
            IMAGE_REL_ARM64_BRANCH14,
            IMAGE_REL_ARM64_REL32,
        ] {
            assert_eq!(relocate(&mut ctx, &program, 0x1000, kind).unwrap().status(), RelocationStatus::Unsupported);
        }
        assert_eq!(word_at(&program, 0x1000), 0x0707_0707);
    }
}
