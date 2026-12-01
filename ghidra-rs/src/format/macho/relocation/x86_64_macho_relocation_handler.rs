//! Port of `ghidra.app.util.bin.format.macho.relocation.X86_64_MachoRelocationHandler`
//! (Processors/x86): a [`MachoRelocationHandler`] for x86 64-bit.
//!
//! See <https://opensource.apple.com/source/xnu/xnu-7195.81.3/EXTERNAL_HEADERS/mach-o/x86_64/reloc.h.auto.html>.

use crate::format::macho::cpu_types::CPU_TYPE_X86_64;
use crate::format::macho::mach_header::MachHeader;
use crate::format::macho::relocation::macho_relocation::MachoRelocation;
use crate::format::macho::relocation::macho_relocation_handler::{read, write, MachoRelocationError, MachoRelocationHandler};
use crate::format::macho::relocation::x86_64_macho_relocation_constants::*;
use crate::format::macho::relocation_info::RelocationInfo;
use crate::format::relocation_exception::RelocationError;
use crate::program::model::reloc::relocation_result::RelocationResult;
use crate::program::model::reloc::RelocationStatus;

/// A [`MachoRelocationHandler`] for x86 64-bit.
#[derive(Debug, Default, Clone, Copy)]
pub struct X86_64MachoRelocationHandler;

fn overflow(e: impl std::fmt::Display) -> MachoRelocationError {
    MachoRelocationError::Relocation(RelocationError::new(e.to_string()))
}

impl MachoRelocationHandler for X86_64MachoRelocationHandler {
    fn can_relocate(&self, header: &MachHeader) -> bool {
        header.get_cpu_type() == CPU_TYPE_X86_64
    }

    fn is_paired_relocation(&self, relocation: &RelocationInfo) -> bool {
        relocation.get_type() == X86_64_RELOC_SUBTRACTOR
    }

    fn relocate(&self, relocation: &MachoRelocation<'_>) -> Result<RelocationResult, MachoRelocationError> {
        if !relocation.requires_relocation() {
            return Ok(RelocationResult::SKIPPED);
        }

        let relocation_info = relocation.get_relocation_info();
        let reloc_addr = relocation.get_relocation_address();
        let target_addr = relocation.get_target_address()?;
        let addend = read(relocation)?;

        let byte_length = match relocation_info.get_type() {
            X86_64_RELOC_UNSIGNED => {
                write(relocation, target_addr.add(addend).map_err(overflow)?.offset())?
            }
            X86_64_RELOC_SIGNED
            | X86_64_RELOC_BRANCH
            | X86_64_RELOC_GOT_LOAD
            | X86_64_RELOC_GOT
            | X86_64_RELOC_SIGNED_1 // addend should already be -1
            | X86_64_RELOC_SIGNED_2 // addend should already be -2
            | X86_64_RELOC_SIGNED_4 => {
                // addend should already be -4
                let delta = target_addr.add(addend).map_err(overflow)?.subtract(&reloc_addr) - 4;
                write(relocation, delta)?
            }
            X86_64_RELOC_SUBTRACTOR => {
                let target_addr_extra = relocation.get_target_address_extra()?;
                let delta = if addend > 0 {
                    target_addr_extra.add(addend).map_err(overflow)?.subtract(&target_addr)
                } else {
                    target_addr.add(addend).map_err(overflow)?.subtract(&target_addr_extra)
                };
                write(relocation, delta)?
            }
            // X86_64_RELOC_TLV: not seen yet
            _ => return Ok(RelocationResult::UNSUPPORTED),
        };
        Ok(RelocationResult::new(RelocationStatus::Applied, byte_length))
    }
}

#[cfg(test)]
mod tests;
