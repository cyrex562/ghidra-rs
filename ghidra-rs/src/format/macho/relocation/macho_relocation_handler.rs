//! Port of `ghidra.app.util.bin.format.macho.relocation.MachoRelocationHandler`.
//!
//! The extension point that performs Mach-O relocations in a machine/processor specific way. Java's
//! `abstract public class ... implements ExtensionPoint` is an open `trait`: the handlers live in
//! the processor modules (`X86_64_MachoRelocationHandler`, `AARCH64_MachoRelocationHandler`, ...)
//! and are found through
//! [`macho_relocation_handler_factory`](crate::format::macho::relocation::macho_relocation_handler_factory),
//! which replaces Java's `ClassSearcher` scan.
//!
//! Java's two protected-by-convention statics, `read(MachoRelocation)` and
//! `write(MachoRelocation, long)`, are the free functions [`read`] and [`write`]. Java's `Memory`
//! accessors (`getLong`/`getInt`/...) become byte transfers through [`Memory::get_bytes`] and
//! [`Memory::set_bytes`] at the program's endianness.

use crate::format::macho::mach_header::MachHeader;
use crate::format::macho::relocation::macho_relocation::MachoRelocation;
use crate::format::macho::relocation_info::RelocationInfo;
use crate::format::relocation_exception::RelocationError;
use crate::program::model::mem::MemoryAccessException;
use crate::program::model::reloc::relocation_result::RelocationResult;

/// What a relocation can throw: Java's `MemoryAccessException` or `RelocationException`.
#[derive(thiserror::Error, Debug)]
pub enum MachoRelocationError {
    /// The memory the relocation touches could not be read or written.
    #[error(transparent)]
    Memory(#[from] MemoryAccessException),
    /// A supported relocation hit an unexpected problem (a target that cannot be found, an address
    /// that leaves its space, ...).
    #[error(transparent)]
    Relocation(#[from] RelocationError),
}

/// A class that performs Mach-O relocations.
///
/// Port of the abstract `MachoRelocationHandler`.
pub trait MachoRelocationHandler: Send + Sync {
    /// Checks to see whether or not an instance of this Mach-O relocation handler can handle
    /// relocating the Mach-O defined by the provided file header.
    ///
    /// Java: `canRelocate(MachHeader)`.
    fn can_relocate(&self, header: &MachHeader) -> bool;

    /// Checks to see if the given relocation is a "paired" relocation. A paired relocation has a
    /// certain expectation from the relocation that follows it.
    ///
    /// Java: `isPairedRelocation(RelocationInfo)`.
    fn is_paired_relocation(&self, relocation: &RelocationInfo) -> bool;

    /// Performs a relocation.
    ///
    /// Java: `relocate(MachoRelocation)`.
    ///
    /// # Errors
    /// [`MachoRelocationError::Memory`] if there is a problem accessing memory during the
    /// relocation; [`MachoRelocationError::Relocation`] if a supported relocation encountered an
    /// error during processing (thrown in place of returning a failure result so the reason is
    /// kept).
    fn relocate(&self, relocation: &MachoRelocation<'_>) -> Result<RelocationResult, MachoRelocationError>;
}

/// Reads bytes at the relocation's address; the size of the read is determined by the length of
/// the relocation info (3: 8 bytes, 2: 4, 1: 2, otherwise 1). The value is sign-extended, as
/// Java's `getLong`/`getInt`/`getShort`/`getByte` widened to `long` are.
///
/// Java: `MachoRelocationHandler.read(MachoRelocation)`.
///
/// # Errors
/// [`MemoryAccessException`] if the bytes cannot be read.
pub fn read(relocation: &MachoRelocation<'_>) -> Result<i64, MemoryAccessException> {
    let program = relocation.get_program();
    let memory = program.get_memory().ok_or_else(|| MemoryAccessException::new("program has no memory"))?;
    let addr = relocation.get_relocation_address();
    let width = width_of(relocation.get_relocation_info().get_length());
    let mut bytes = [0u8; 8];
    if memory.get_bytes(&addr, &mut bytes[..width]) != width {
        return Err(MemoryAccessException::new(format!("Unable to read {width} bytes at {addr}")));
    }
    let big_endian = memory.is_big_endian();
    let raw = if big_endian {
        bytes[..width].iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
    } else {
        bytes[..width].iter().rev().fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
    };
    let shift = 64 - 8 * width as u32;
    Ok(((raw << shift) as i64) >> shift)
}

/// Writes `value` at the relocation's address; the size of the write is determined by the length
/// of the relocation info (3: 8 bytes, 2: 4, 1: 2, otherwise 1). Returns the number of bytes
/// written.
///
/// Java: `MachoRelocationHandler.write(MachoRelocation, long)`.
///
/// # Errors
/// [`MemoryAccessException`] if the bytes cannot be written.
pub fn write(relocation: &MachoRelocation<'_>, value: i64) -> Result<i32, MemoryAccessException> {
    let program = relocation.get_program();
    let mut memory = program.get_memory_mut().ok_or_else(|| MemoryAccessException::new("program has no memory"))?;
    let width = width_of(relocation.get_relocation_info().get_length());
    let bytes = if memory.is_big_endian() {
        value.to_be_bytes()[8 - width..].to_vec()
    } else {
        value.to_le_bytes()[..width].to_vec()
    };
    memory.set_bytes(&relocation.get_relocation_address(), &bytes)?;
    Ok(width as i32)
}

/// The number of bytes a relocation of this `r_length` covers.
fn width_of(length: i32) -> usize {
    match length {
        3 => 8,
        2 => 4,
        1 => 2,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn widths_follow_the_relocation_length() {
        assert_eq!([width_of(0), width_of(1), width_of(2), width_of(3), width_of(9)], [1, 2, 4, 8, 1]);
    }
}
