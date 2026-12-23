//! Port of `ghidra.app.util.bin.format.coff.relocation.ARM_CoffRelocationHandler`: the
//! relocations of ARM and ARM Thumb-2 (ARMNT) COFF files.

use crate::format::coff::coff_file_header::CoffFileHeader;
use crate::format::coff::coff_machine_type::{IMAGE_FILE_MACHINE_ARM, IMAGE_FILE_MACHINE_ARMNT};
use crate::format::coff::coff_relocation::CoffRelocation;
use crate::format::coff::relocation::coff_relocation_context::CoffRelocationContext;
use crate::format::coff::relocation::coff_relocation_handler::{
    read_int, read_long, write_int, write_long, CoffRelocationError, CoffRelocationHandler,
};
use crate::program::model::address::Address;
use crate::program::model::mem::memory_access_exception::MemoryAccessException;
use crate::program::model::reloc::relocation_result::RelocationResult;
use crate::program::model::reloc::RelocationStatus;
use crate::util::classfinder::extension_point::ExtensionPoint;

/// The relocation is ignored.
pub const IMAGE_REL_ARM_ABSOLUTE: i16 = 0x0000;
/// 32-bit VA of target.
pub const IMAGE_REL_ARM_ADDR32: i16 = 0x0001;
/// 32-bit RVA of target.
pub const IMAGE_REL_ARM_ADDR32NB: i16 = 0x0002;
/// 24-bit relative displacement to target.
pub const IMAGE_REL_ARM_BRANCH24: i16 = 0x0003;
/// Reference to subroutine call. Two 16-bit instructions with 11-bit offsets.
pub const IMAGE_REL_ARM_BRANCH11: i16 = 0x0004;
/// 32-bit relative address from byte following relocation.
pub const IMAGE_REL_ARM_REL32: i16 = 0x000a;
/// 16-bit section index of section containing target (for debugging).
pub const IMAGE_REL_ARM_SECTION: i16 = 0x000e;
/// 32-bit offset of target from beginning of sections. For debugging and static TLS.
pub const IMAGE_REL_ARM_SECREL: i16 = 0x000f;
/// 32-bit VA of target (MOVW for low 16 bits; MOVT for high 16 bits).
pub const IMAGE_REL_ARM_MOV32: i16 = 0x0010;
/// 32-bit VA of target (MOVW for low 16 bits; MOVT for high 16 bits).
pub const IMAGE_REL_THUMB_MOV32: i16 = 0x0011;
/// Instruction fixed up with 21-bit relative displace to target (which is 2-byte aligned).
pub const IMAGE_REL_THUMB_BRANCH20: i16 = 0x0012;
/// Instruction fixed up with 25-bit relative displacement to target (which is 2-byte aligned).
pub const IMAGE_REL_THUMB_BRANCH24: i16 = 0x0014;
/// Instruction fixed up with the 25-bit relative displacement to target (which is 4-byte aligned).
pub const IMAGE_REL_THUMB_BLX23: i16 = 0x0015;
/// The second half of a relocation pair.
pub const IMAGE_REL_ARM_PAIR: i16 = 0x0016;

/// `ARM_CoffRelocationHandler`: the relocations of ARM (`0x1c0`) and ARMNT (`0x1c4`) COFF files.
#[derive(Debug, Default, Clone, Copy)]
pub struct ArmCoffRelocationHandler;

impl ExtensionPoint for ArmCoffRelocationHandler {}

impl ArmCoffRelocationHandler {
    /// Port of `getImmed16(int)`: the Thumb-2 `MOVW`/`MOVT` immediate fields of a 16-bit value
    /// (see the `Immed16` constructor in `ARMTHUMBinstructions.sinc`).
    fn get_immed16(value: i32) -> i32 {
        let immed12_imm8 = value & 0xff;
        let immed12_imm3 = (value >> 8) & 0x7;
        let immed12_i = (value >> 11) & 1;
        let sop003 = (value >> 12) & 0xf;
        (immed12_imm3 << 28) | (immed12_imm8 << 16) | (immed12_i << 10) | sop003
    }

    /// Port of `getThAddr24(int)`: the Thumb-2 `BL`/`B.W` displacement fields (see the `ThAddr25`
    /// constructors in `ARMThumbinstructions.sinc`).
    fn get_th_addr24(displacement: i32) -> i32 {
        let mut part2_j1 = (displacement & (1 << 23)) >> 23;
        let mut part2_j2 = (displacement & (1 << 22)) >> 22;
        let part2_off = (displacement & (0x7ff << 1)) >> 1;
        let offset10 = (displacement & (0x3ff << 12)) >> 12;
        let offset10s = i32::from(displacement < 0);
        if displacement >= 0 {
            part2_j1 ^= 1;
            part2_j2 ^= 1;
        }
        (part2_j1 << (16 + 13)) | (part2_j2 << (16 + 11)) | (part2_off << 16) | (offset10s << 10) | offset10
    }
}

impl CoffRelocationHandler for ArmCoffRelocationHandler {
    fn can_relocate(&self, file_header: &CoffFileHeader) -> bool {
        matches!(file_header.machine() as u16, IMAGE_FILE_MACHINE_ARM | IMAGE_FILE_MACHINE_ARMNT)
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

        let bytes_to_adjust = read_int(&*memory, address)?;
        match relocation.relocation_type() {
            IMAGE_REL_ARM_ABSOLUTE => return Ok(RelocationResult::SKIPPED),

            IMAGE_REL_ARM_ADDR32 | IMAGE_REL_ARM_ADDR32NB => {
                let symbol_addr = relocation_context.get_symbol_address(relocation)?;
                write_int(&mut *memory, address, symbol_addr.offset() as i32)?;
            }

            IMAGE_REL_THUMB_MOV32 => {
                let symbol_addr = relocation_context.get_symbol_address(relocation)?;
                let sym_address = symbol_addr.offset() as i32;
                // Java widens the `int` immediates to `long` with sign extension
                let high_immed16 = i64::from(Self::get_immed16(sym_address >> 16));
                let low_immed16 = i64::from(Self::get_immed16(sym_address & 0xffff));
                let mut long_bytes_to_adjust = read_long(&*memory, address)?;
                long_bytes_to_adjust |= (high_immed16 << 32) | low_immed16;
                byte_length = 8;
                write_long(&mut *memory, address, long_bytes_to_adjust)?;
            }

            IMAGE_REL_THUMB_BRANCH24 | IMAGE_REL_THUMB_BLX23 => {
                let symbol_addr = relocation_context.get_symbol_address(relocation)?;
                let displacement = (symbol_addr.subtract(address) as i32).wrapping_sub(4);
                let adjustment = Self::get_th_addr24(displacement);
                let adjusted = (bytes_to_adjust & 0xd000_f800u32 as i32) | adjustment;
                write_int(&mut *memory, address, adjusted)?;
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

    fn setup(test: &str, bytes: &[u8], target: i64) -> Option<(Arc<ProgramDB>, CoffRelocationContext)> {
        let program = program_of_language_with_image_base(
            test,
            "ARM:LE:32:v8T",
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
        ArmCoffRelocationHandler.relocate(&at(program, at_offset), &CoffRelocation::new(0, 3, kind), context)
    }

    fn bytes_at(program: &ProgramDB, offset: i64, n: usize) -> Vec<u8> {
        let mut out = vec![0u8; n];
        assert_eq!(Program::get_memory(program).unwrap().get_bytes(&at(program, offset), &mut out), n);
        out
    }

    /// `ThAddr25` fields of the `bl` encodings: `bl +0` is `f000 f800` (little-endian halfwords
    /// `00 f0 00 f8`); a forward displacement of 0x100 - 4 is `f000 f87e`.
    #[test]
    fn thumb_branch24_encodes_a_forward_bl() {
        let Some((program, mut ctx)) = setup("thumb_branch24_forward", &[0x00, 0xf0, 0x00, 0xd0], 0x1100) else { return };
        let result = relocate(&mut ctx, &program, 0x1000, IMAGE_REL_THUMB_BRANCH24).unwrap();
        assert_eq!((result.status(), result.byte_length()), (RelocationStatus::Applied, 4));
        // displacement 0xfc: imm11 = 0x7e; J1 = J2 = 1 (the I bits are set for a forward branch)
        assert_eq!(bytes_at(&program, 0x1000, 4), [0x00, 0xf0, 0x7e, 0xf8]);
    }

    /// A backward `bl`: the sign bit is set and J1/J2 are the displacement's bits 23 and 22 (not inverted).
    #[test]
    fn thumb_blx23_encodes_a_backward_bl() {
        let mut code = vec![0u8; 0x104];
        code[0x100..].copy_from_slice(&[0x00, 0xf0, 0x00, 0xd0]);
        let Some((program, mut ctx)) = setup("thumb_blx23_backward", &code, 0x1000) else { return };
        relocate(&mut ctx, &program, 0x1100, IMAGE_REL_THUMB_BLX23).unwrap();
        // displacement 0x1000 - 0x1100 - 4 = -0x104: S = 1, J1 = J2 = 1, imm10 = 0x3ff, imm11 = 0x77e
        assert_eq!(bytes_at(&program, 0x1100, 4), [0xff, 0xf7, 0x7e, 0xff]);
    }

    /// `movw`/`movt` immediates of `0x21234`: the fields of each half are or-ed into the pair.
    #[test]
    fn thumb_mov32_ors_the_split_immediates_into_both_instructions() {
        let Some((program, mut ctx)) = setup("thumb_mov32", &[0x40, 0xf2, 0x00, 0x00, 0xc0, 0xf2, 0x00, 0x00], 0x21_234) else { return };
        let result = relocate(&mut ctx, &program, 0x1000, IMAGE_REL_THUMB_MOV32).unwrap();
        assert_eq!((result.status(), result.byte_length()), (RelocationStatus::Applied, 8));
        // movw: imm16 = 0x1234 -> imm4 1, i 0, imm3 2, imm8 0x34; movt: imm16 = 2 -> imm3 0, imm8 2
        let low = u32::from_le_bytes(bytes_at(&program, 0x1000, 4).try_into().unwrap());
        let high = u32::from_le_bytes(bytes_at(&program, 0x1004, 4).try_into().unwrap());
        assert_eq!(low, 0x0000_f240 | (2 << 28) | (0x34 << 16) | 1);
        assert_eq!(high, 0x0000_f2c0 | (0x02 << 16));
    }

    #[test]
    fn addr32_and_addr32nb_store_the_symbol_address() {
        let Some((program, mut ctx)) = setup("addr32", &[0xff; 4], 0x21_000) else { return };
        for kind in [IMAGE_REL_ARM_ADDR32, IMAGE_REL_ARM_ADDR32NB] {
            relocate(&mut ctx, &program, 0x1000, kind).unwrap();
            assert_eq!(bytes_at(&program, 0x1000, 4), 0x21_000u32.to_le_bytes());
        }
    }

    #[test]
    fn absolute_is_skipped_and_the_rest_unsupported() {
        let Some((program, mut ctx)) = setup("absolute_skipped", &[7, 7, 7, 7], 0x21_000) else { return };
        assert_eq!(relocate(&mut ctx, &program, 0x1000, IMAGE_REL_ARM_ABSOLUTE).unwrap().status(), RelocationStatus::Skipped);
        for kind in [
            IMAGE_REL_ARM_BRANCH24,
            IMAGE_REL_ARM_BRANCH11,
            IMAGE_REL_ARM_REL32,
            IMAGE_REL_ARM_SECTION,
            IMAGE_REL_ARM_SECREL,
            IMAGE_REL_ARM_MOV32,
            IMAGE_REL_THUMB_BRANCH20,
            IMAGE_REL_ARM_PAIR,
        ] {
            assert_eq!(relocate(&mut ctx, &program, 0x1000, kind).unwrap().status(), RelocationStatus::Unsupported);
        }
        assert_eq!(bytes_at(&program, 0x1000, 4), [7, 7, 7, 7]);
    }
}
