//! Port of `ghidra.app.util.bin.format.macho.relocation.AARCH64_MachoRelocationHandler`
//! (Processors/AARCH64): a [`MachoRelocationHandler`] for AARCH64.
//!
//! See <https://opensource.apple.com/source/xnu/xnu-7195.81.3/EXTERNAL_HEADERS/mach-o/arm64/reloc.h.auto.html>.

use crate::format::macho::cpu_types::CPU_TYPE_ARM_64;
use crate::format::macho::mach_header::MachHeader;
use crate::format::macho::relocation::aarch64_macho_relocation_constants::*;
use crate::format::macho::relocation::macho_relocation::MachoRelocation;
use crate::format::macho::relocation::macho_relocation_handler::{read, write, MachoRelocationError, MachoRelocationHandler};
use crate::format::macho::relocation_info::RelocationInfo;
use crate::format::relocation_exception::RelocationError;
use crate::program::model::reloc::relocation_result::RelocationResult;
use crate::program::model::reloc::RelocationStatus;

/// A [`MachoRelocationHandler`] for AARCH64.
#[derive(Debug, Default, Clone, Copy)]
pub struct Aarch64MachoRelocationHandler;

fn overflow(e: impl std::fmt::Display) -> MachoRelocationError {
    MachoRelocationError::Relocation(RelocationError::new(e.to_string()))
}

/// The page address of the given address (assumes 4KB page). Java: private `PG(long)`.
fn page(addr: i64) -> i64 {
    addr & !0xfff
}

impl MachoRelocationHandler for Aarch64MachoRelocationHandler {
    fn can_relocate(&self, header: &MachHeader) -> bool {
        header.get_cpu_type() == CPU_TYPE_ARM_64
    }

    fn is_paired_relocation(&self, relocation: &RelocationInfo) -> bool {
        relocation.get_type() == ARM64_RELOC_SUBTRACTOR || relocation.get_type() == ARM64_RELOC_ADDEND
    }

    fn relocate(&self, relocation: &MachoRelocation<'_>) -> Result<RelocationResult, MachoRelocationError> {
        if !relocation.requires_relocation() {
            return Ok(RelocationResult::SKIPPED);
        }

        let mut relocation_info = relocation.get_relocation_info();
        let reloc_addr = relocation.get_relocation_address();
        let (target_addr, addend_from_reloc);
        if relocation_info.get_type() == ARM64_RELOC_ADDEND {
            // ARM64_RELOC_ADDEND is a paired relocation, but it's a bit unique because it doesn't
            // define its own relocation target...simply an addend value to be applied to the 2nd
            // part of the relocation. We'll just save off the addend value and proceed as if the
            // "extra" part of the relocation pair is a normal unpaired relocation.
            target_addr = relocation.get_target_address_extra()?;
            addend_from_reloc = i64::from(relocation_info.get_value());
            relocation_info = relocation
                .get_relocation_info_extra()
                .ok_or_else(|| RelocationError::new("ARM64_RELOC_ADDEND without its paired relocation"))?;
        } else {
            target_addr = relocation.get_target_address()?;
            addend_from_reloc = 0;
        }
        let orig = read(relocation)?;

        let byte_length = match relocation_info.get_type() {
            ARM64_RELOC_UNSIGNED | ARM64_RELOC_POINTER_TO_GOT => {
                let value = target_addr.offset().wrapping_add(orig);
                write(relocation, value)?
            }
            ARM64_RELOC_SUBTRACTOR => {
                let target_addr_extra = relocation.get_target_address_extra()?;
                let delta = if orig > 0 {
                    target_addr_extra.add(orig).map_err(overflow)?.subtract(&target_addr)
                } else {
                    target_addr.add(orig).map_err(overflow)?.subtract(&target_addr_extra)
                };
                write(relocation, delta)?
            }
            ARM64_RELOC_BRANCH26 => {
                let addend = orig & 0x3ff_ffff;
                let value = (target_addr.subtract(&reloc_addr) >> 2).wrapping_add(addend);
                let instr = orig | (value & 0x3ff_ffff);
                write(relocation, instr)?
            }
            ARM64_RELOC_PAGE21 | ARM64_RELOC_GOT_LOAD_PAGE21 => {
                // ADRP
                let immlo = (orig >> 29) & 0x3;
                let immhi = (orig >> 5) & 0x7_ffff;
                let mut addend = ((immhi << 2) | immlo) << 12;
                addend = addend.wrapping_add(addend_from_reloc);
                let page_target = page(target_addr.offset().wrapping_add(addend));
                let page_reloc = page(reloc_addr.offset());
                let value = (page_target.wrapping_sub(page_reloc) >> 12) & 0x1f_ffff;
                let instr = (orig & 0x9f00_001f) | ((value << 3) & 0x7ff_ffe0) | ((value & 0x3) << 29);
                write(relocation, instr)?
            }
            ARM64_RELOC_PAGEOFF12 | ARM64_RELOC_GOT_LOAD_PAGEOFF12 => {
                let mut addend = addend_from_reloc;
                let instr;
                if (orig & 0x0800_0000) > 0 {
                    // LDR/STR
                    let size = (orig >> 30) & 0x3;
                    addend = addend.wrapping_add((orig >> 10) & 0xfff);
                    let value = (target_addr.offset().wrapping_add(addend) & 0xfff) >> size;
                    instr = orig | (value << 10);
                } else {
                    // ADD
                    addend = addend.wrapping_add((orig >> 10) & 0xfff);
                    let value = target_addr.offset().wrapping_add(addend) & 0xfff;
                    instr = orig | (value << 10);
                }
                write(relocation, instr)?
            }
            ARM64_RELOC_AUTHENTICATED_POINTER => {
                let addend = orig & 0x0000_0000_ffff_ffff;
                let value = target_addr.offset().wrapping_add(addend);
                write(relocation, value)?
            }
            // ARM64_RELOC_TLVP_LOAD_PAGE21 / ARM64_RELOC_TLVP_LOAD_PAGEOFF12: not seen yet;
            // ARM64_RELOC_ADDEND: should never see on its own here
            _ => return Ok(RelocationResult::UNSUPPORTED),
        };
        Ok(RelocationResult::new(RelocationStatus::Applied, byte_length))
    }
}

#[cfg(test)]
mod tests;
