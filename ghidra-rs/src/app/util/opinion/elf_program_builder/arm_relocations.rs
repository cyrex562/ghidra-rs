//! `ARM_ElfRelocationHandler.relocate` for the instruction-patching relocation types, and the
//! `ARM_ElfRelocationContext` PC-bias option they use.
//!
//! The data types of the handler (`RELATIVE`, `ABS32`, `REL32`, `PREL31`, `ABS16`, `ABS_8`,
//! `GLOB_DAT`, `JUMP_SLOT`, `COPY`) live in `got_markup.rs` (`apply_arm_relocation`), which calls
//! [`ElfProgramBuilder::apply_arm_instruction_relocation`] for the types here: `PC24`, `CALL`,
//! `JUMP24`, `PLT32` (ARM branches), `LDR_PC_G0`, `ABS12`, `MOVW_ABS_NC`/`MOVT_ABS`, and the Thumb
//! forms `THM_CALL`/`THM_JUMP24` (32-bit `BL`/`BLX`/`B.W`), `THM_PC8`, `THM_JUMP11`, `THM_JUMP8`
//! and the `THM_MOVW`/`THM_MOVT` family. Every other type is `markAsUnhandled` and `UNSUPPORTED`,
//! as in Java (`GOT_PREL`, TLS and the group relocations are commented out there).
//!
//! `isThumb(symbol)` of the Java handler tests `symbol.getValue() % 1 == 1`, which is never true,
//! so the Thumb bit is never added to a symbol value; this port keeps that behaviour.

use super::got_markup::RelocFailure;
use super::ElfProgramBuilder;
use crate::format::elf::elf_load_helper::ElfLoadHelper;
use crate::format::elf::elf_relocation::ElfRelocation;
use crate::format::elf::extend::arm_elf_extension::{
    APPLY_PC_BIAS_TO_RELATIVE_RELOCATIONS_DEFAULT, APPLY_PC_BIAS_TO_RELATIVE_RELOCATIONS_OPTION_NAME,
};
use crate::format::elf::relocation::arm_elf_relocation_type::ArmElfRelocationType as ARM;
use crate::program::model::address::Address;
use crate::program::model::reloc::{RelocationResult, RelocationStatus};

macro_rules! arm_ids {
    ($($name:ident),* $(,)?) => {
        $(const $name: i32 = ARM::$name.type_id_value();)*

        /// The name of an instruction-patching type this module applies.
        pub(super) fn arm_instruction_type_name(ty: i32) -> Option<&'static str> {
            match ty {
                $(t if t == $name => Some(ARM::$name.name_str()),)*
                _ => None,
            }
        }
    };
}
arm_ids!(
    R_ARM_PC24,
    R_ARM_LDR_PC_G0,
    R_ARM_ABS12,
    R_ARM_THM_CALL,
    R_ARM_THM_PC8,
    R_ARM_PLT32,
    R_ARM_CALL,
    R_ARM_JUMP24,
    R_ARM_THM_JUMP24,
    R_ARM_MOVW_ABS_NC,
    R_ARM_MOVT_ABS,
    R_ARM_THM_MOVW_ABS_NC,
    R_ARM_THM_MOVT_ABS,
    R_ARM_THM_MOVW_PREL_NC,
    R_ARM_THM_MOVT_PREL,
    R_ARM_THM_JUMP11,
    R_ARM_THM_JUMP8,
    R_ARM_THM_MOVW_BREL_NC,
    R_ARM_THM_MOVW_BREL,
    R_ARM_THM_MOVT_BREL,
);

impl ElfProgramBuilder<'_> {
    /// Whether `apply_arm_instruction_relocation` applies relocation type `ty`.
    pub(super) fn is_arm_instruction_relocation(ty: i32) -> bool {
        arm_instruction_type_name(ty).is_some()
    }

    /// `ARM_ElfRelocationContext.getPcBias`.
    fn arm_pc_bias(&self, is_thumb: bool) -> i32 {
        if self.get_option_bool(APPLY_PC_BIAS_TO_RELATIVE_RELOCATIONS_OPTION_NAME, APPLY_PC_BIAS_TO_RELATIVE_RELOCATIONS_DEFAULT) {
            if is_thumb {
                4
            } else {
                8
            }
        } else {
            0
        }
    }

    /// Read `len` (2 or 4) bytes at `addr` in the image's byte order.
    pub(super) fn reloc_read_unsigned(&self, addr: &Address, len: usize) -> Result<u32, RelocFailure> {
        let memory = self.program.get_memory().ok_or("program has no memory")?;
        let mut bytes = [0u8; 4];
        if memory.get_bytes(addr, &mut bytes[..len]) != len {
            return Err(format!("Unable to read bytes at {addr}").into());
        }
        let big_endian = self.elf.is_big_endian();
        Ok(match (len, big_endian) {
            (2, false) => u32::from(u16::from_le_bytes([bytes[0], bytes[1]])),
            (2, true) => u32::from(u16::from_be_bytes([bytes[0], bytes[1]])),
            (_, false) => u32::from_le_bytes(bytes),
            (_, true) => u32::from_be_bytes(bytes),
        })
    }

    /// Write the low `len` (1, 2 or 4) bytes of `value` at `addr` in the image's byte order.
    pub(super) fn reloc_write_unsigned(&self, addr: &Address, value: u32, len: usize) -> Result<(), RelocFailure> {
        let bytes = if self.elf.is_big_endian() { value.to_be_bytes()[4 - len..].to_vec() } else { value.to_le_bytes()[..len].to_vec() };
        let mut memory = self.program.get_memory_mut().ok_or("program has no memory")?;
        memory.set_bytes(addr, &bytes).map_err(|e| RelocFailure::Memory(e.to_string()))
    }

    /// The instruction-patching cases of `ARM_ElfRelocationHandler.relocate`. `symbol_value` is the
    /// symbol's address (`ElfRelocationContext.getSymbolValue`); a `REL` table's relocation has no
    /// addend, so each type extracts it from the instruction where Java does.
    pub(super) fn apply_arm_instruction_relocation(
        &self,
        reloc: &ElfRelocation,
        ty: i32,
        reloc_addr: &Address,
        symbol_value: i64,
    ) -> Result<RelocationResult, RelocFailure> {
        let extract_addend = !reloc.has_addend();
        let mut addend = reloc.get_addend();
        let offset = i64::from(reloc_addr.offset() as u32);
        let sym_add = |addend: i64| symbol_value.wrapping_add(addend) as i32;
        let mut byte_length = 4usize;
        match ty {
            R_ARM_PC24 | R_ARM_JUMP24 | R_ARM_CALL | R_ARM_PLT32 => {
                let old = self.reloc_read_unsigned(reloc_addr, 4)? as i32;
                if extract_addend {
                    addend = i64::from((old << 8) >> 6); // sign-extend with the *4 factor
                }
                let new = sym_add(addend).wrapping_sub((offset + i64::from(self.arm_pc_bias(false))) as i32);
                // a BLX (PC24: any 0xf-condition word; the others: 0xfb......) carries the half-word in bit 24
                let blx = if ty == R_ARM_PC24 { (old as u32 & 0xf000_0000) == 0xf000_0000 } else { (old as u32 & 0xff00_0000) == 0xfb00_0000 };
                let new = if blx {
                    (old as u32 & 0xfe00_0000) | ((((new >> 1) & 1) as u32) << 24) | (((new >> 2) as u32) & 0x00ff_ffff)
                } else {
                    (old as u32 & 0xff00_0000) | (((new >> 2) as u32) & 0x00ff_ffff)
                };
                self.reloc_write_unsigned(reloc_addr, new, 4)?;
            }
            R_ARM_LDR_PC_G0 => {
                let old = self.reloc_read_unsigned(reloc_addr, 4)? as i32;
                let new = sym_add(addend).wrapping_sub((offset + i64::from(self.arm_pc_bias(false))) as i32);
                let new = (old as u32 & 0xff7f_f000) | (((!(new >> 31) & 1) as u32) << 23) | (((new >> 2) as u32) & 0xfff);
                self.reloc_write_unsigned(reloc_addr, new, 4)?;
            }
            R_ARM_ABS12 => {
                let old = self.reloc_read_unsigned(reloc_addr, 4)?;
                let new = (old & 0xffff_f000) | (sym_add(addend) as u32 & 0x0000_0fff);
                self.reloc_write_unsigned(reloc_addr, new, 4)?;
            }
            R_ARM_THM_JUMP24 | R_ARM_THM_CALL => {
                // since the original addend is added back below, the PC offset of 4 is not applied
                let new = sym_add(addend).wrapping_sub(offset as i32);
                let old_h = self.reloc_read_unsigned(reloc_addr, 2)? as u16 as i16;
                let old_l = self.reloc_read_unsigned(&reloc_addr.add_wrap(2), 2)? as u16 as i16;
                let is_blx = (old_l & 0x1000) == 0;
                let s = i32::from((old_h & (1 << 10)) >> 10);
                let upper = i32::from(old_h & 0x3ff);
                let lower = i32::from(old_l & 0x7ff);
                let j1 = i32::from((old_l & (1 << 13)) >> 13);
                let j2 = i32::from((old_l & (1 << 11)) >> 11);
                let i1 = i32::from(j1 == s);
                let i2 = i32::from(j2 == s);
                let mut orig_addend = (i1 << 23) | (i2 << 22) | (upper << 12) | (lower << 1);
                orig_addend = (orig_addend | ((s ^ 1) << 24)).wrapping_sub(1 << 24);
                let new = new.wrapping_add(orig_addend) >> 1;
                let new_h = ((old_h as u16) & 0xf800) | (((new >> 11) & 0x7ff) as u16);
                let mut new_l = ((old_l as u16) & 0xf800) | ((new & 0x7ff) as u16);
                if is_blx {
                    new_l &= 0xfffe;
                }
                self.reloc_write_unsigned(reloc_addr, u32::from(new_h), 2)?;
                self.reloc_write_unsigned(&reloc_addr.add_wrap(2), u32::from(new_l), 2)?;
            }
            R_ARM_THM_PC8 => {
                let old = self.reloc_read_unsigned(reloc_addr, 2)? as u16;
                let new = sym_add(addend).wrapping_sub((offset + i64::from(self.arm_pc_bias(true))) as i32) >> 1;
                self.reloc_write_unsigned(reloc_addr, u32::from((old & 0xff00) | (new as u16 & 0x00ff)), 2)?;
                byte_length = 2;
            }
            R_ARM_MOVW_ABS_NC | R_ARM_MOVT_ABS => {
                let mut old = self.reloc_read_unsigned(reloc_addr, 4)? as i32;
                let mut new = old;
                old = ((old & 0xf0000) >> 4) | (old & 0xfff);
                old = (old ^ 0x8000).wrapping_sub(0x8000);
                // `oldValue += symbolValue` (a long addition, narrowed back to int)
                old = i64::from(old).wrapping_add(symbol_value) as i32;
                if ty == R_ARM_MOVT_ABS {
                    old >>= 16;
                }
                new &= 0xfff0_f000_u32 as i32;
                new |= ((old & 0xf000) << 4) | (old & 0x0fff);
                self.reloc_write_unsigned(reloc_addr, new as u32, 4)?;
            }
            R_ARM_THM_MOVW_ABS_NC
            | R_ARM_THM_MOVT_ABS
            | R_ARM_THM_MOVW_PREL_NC
            | R_ARM_THM_MOVT_PREL
            | R_ARM_THM_MOVW_BREL_NC
            | R_ARM_THM_MOVW_BREL
            | R_ARM_THM_MOVT_BREL => {
                // `getShort() << 16 | getShort()`: both halves sign-extend as Java shorts do
                let high = self.reloc_read_unsigned(reloc_addr, 2)? as u16 as i16;
                let low = self.reloc_read_unsigned(&reloc_addr.add_wrap(2), 2)? as u16 as i16;
                let old = (i32::from(high) << 16) | i32::from(low);
                if extract_addend {
                    let mut a = (old >> 4) & 0xf000;
                    a |= (old >> 15) & 0x0800;
                    a |= (old >> 4) & 0x0700;
                    a |= old & 0x00ff;
                    addend = i64::from((a ^ 0x8000).wrapping_sub(0x8000));
                }
                let mut value = sym_add(addend);
                if ty == R_ARM_THM_MOVW_PREL_NC || ty == R_ARM_THM_MOVT_PREL {
                    value = value.wrapping_sub((offset + i64::from(self.arm_pc_bias(true))) as i32);
                }
                if ty == R_ARM_THM_MOVT_ABS || ty == R_ARM_THM_MOVT_PREL || ty == R_ARM_THM_MOVT_BREL {
                    value >>= 16;
                }
                let mut new = old & 0xfbf0_8f00_u32 as i32;
                new |= (value & 0xf000) << 4;
                new |= (value & 0x0800) << 15;
                new |= (value & 0x0700) << 4;
                new |= value & 0x00ff;
                self.reloc_write_unsigned(reloc_addr, u32::from((new >> 16) as u16), 2)?;
                self.reloc_write_unsigned(&reloc_addr.add_wrap(2), u32::from(new as u16), 2)?;
            }
            R_ARM_THM_JUMP11 => {
                let old = self.reloc_read_unsigned(reloc_addr, 2)? as u16 as i16 as i32;
                if extract_addend {
                    addend = i64::from((old << 21) >> 20); // sign-extend with the *2 factor
                }
                let new = sym_add(addend).wrapping_sub((offset + i64::from(self.arm_pc_bias(true))) as i32);
                let new = (old & 0x0000_f800) | ((new >> 1) & 0x0000_07ff);
                self.reloc_write_unsigned(reloc_addr, new as u16 as u32, 2)?;
                byte_length = 2;
            }
            R_ARM_THM_JUMP8 => {
                let old = self.reloc_read_unsigned(reloc_addr, 2)? as u16 as i16 as i32;
                if extract_addend {
                    addend = i64::from((old << 24) >> 23);
                }
                let new = sym_add(addend).wrapping_sub((offset + i64::from(self.arm_pc_bias(true))) as i32);
                let new = (old & 0x0000_ff00) | ((new >> 1) & 0x0000_00ff);
                self.reloc_write_unsigned(reloc_addr, new as u16 as u32, 2)?;
                byte_length = 2;
            }
            _ => unreachable!("is_arm_instruction_relocation gates the types"),
        }
        Ok(RelocationResult::new(RelocationStatus::Applied, byte_length as i32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instruction_types_are_recognised_and_named() {
        assert!(ElfProgramBuilder::is_arm_instruction_relocation(R_ARM_THM_CALL));
        assert!(ElfProgramBuilder::is_arm_instruction_relocation(R_ARM_MOVT_ABS));
        // the data types and GOT_PREL are not instruction types applied here
        assert!(!ElfProgramBuilder::is_arm_instruction_relocation(ARM::R_ARM_ABS32.type_id_value()));
        assert!(!ElfProgramBuilder::is_arm_instruction_relocation(ARM::R_ARM_GOT_PREL.type_id_value()));
        assert_eq!(arm_instruction_type_name(R_ARM_CALL), Some("R_ARM_CALL"));
    }
}
