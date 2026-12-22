use crate::format::coff::coff_file_header::CoffFileHeader;
use crate::format::coff::relocation::coff_relocation_context::CoffRelocationContext;
use crate::format::coff::coff_relocation::CoffRelocation;
use crate::format::relocation_exception::RelocationError;
use crate::program::model::mem::memory_access_exception::MemoryAccessException;
use crate::program::model::address::Address;
use crate::program::model::mem::memory::Memory;
use crate::program::model::reloc::relocation_result::RelocationResult;
use crate::util::classfinder::extension_point::ExtensionPoint;

/// An interface used to perform COFF relocations. Classes should implement this trait to
/// provide relocations in a machine/processor specific way.
pub trait CoffRelocationHandler: ExtensionPoint {
    /// Checks to see whether or not an instance of this COFF relocation handler can handle
    /// relocating the COFF defined by the provided file header.
    ///
    /// # Arguments
    /// * `file_header` - The file header associated with the COFF to relocate.
    ///
    /// # Returns
    /// `true` if this relocation handler can do the relocation; otherwise, `false`.
    fn can_relocate(&self, file_header: &CoffFileHeader) -> bool;

    /// Performs a relocation at the specified address.
    ///
    /// # Arguments
    /// * `address` - The address at which to perform the relocation.
    /// * `relocation` - The relocation information to use to perform the relocation.
    /// * `relocation_context` - Relocation context data
    ///
    /// # Returns
    /// Applied relocation result (conveys status and applied byte-length)
    ///
    /// # Errors
    /// * `MemoryAccessException` if there is a problem accessing memory during the relocation.
    /// * `RelocationError` if supported relocation encountered an error during processing.
    fn relocate(
        &self,
        address: &Address,
        relocation: &CoffRelocation,
        relocation_context: &mut CoffRelocationContext,
    ) -> Result<RelocationResult, CoffRelocationError>;
}

/// What a [`CoffRelocationHandler::relocate`] can fail with: Java's two checked exceptions.
#[derive(Debug)]
pub enum CoffRelocationError {
    /// `MemoryAccessException`: a problem accessing memory during the relocation.
    Memory(MemoryAccessException),
    /// `RelocationException`: a supported relocation encountered an error during processing.
    Relocation(RelocationError),
}

impl std::fmt::Display for CoffRelocationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Memory(e) => write!(f, "{e}"),
            Self::Relocation(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for CoffRelocationError {}

impl From<MemoryAccessException> for CoffRelocationError {
    fn from(e: MemoryAccessException) -> Self {
        Self::Memory(e)
    }
}

impl From<RelocationError> for CoffRelocationError {
    fn from(e: RelocationError) -> Self {
        Self::Relocation(e)
    }
}


/// `Memory.getInt(Address)`: the 4 bytes at `address`, in the memory's byte order.
pub(crate) fn read_int(memory: &dyn Memory, address: &Address) -> Result<i32, MemoryAccessException> {
    let mut bytes = [0u8; 4];
    read_exact(memory, address, &mut bytes)?;
    Ok(if memory.is_big_endian() { i32::from_be_bytes(bytes) } else { i32::from_le_bytes(bytes) })
}

/// `Memory.getLong(Address)`.
pub(crate) fn read_long(memory: &dyn Memory, address: &Address) -> Result<i64, MemoryAccessException> {
    let mut bytes = [0u8; 8];
    read_exact(memory, address, &mut bytes)?;
    Ok(if memory.is_big_endian() { i64::from_be_bytes(bytes) } else { i64::from_le_bytes(bytes) })
}

/// `Memory.setInt(Address, int)`.
pub(crate) fn write_int(memory: &mut dyn Memory, address: &Address, value: i32) -> Result<(), MemoryAccessException> {
    let bytes = if memory.is_big_endian() { value.to_be_bytes() } else { value.to_le_bytes() };
    memory.set_bytes(address, &bytes)
}

/// `Memory.setLong(Address, long)`.
pub(crate) fn write_long(memory: &mut dyn Memory, address: &Address, value: i64) -> Result<(), MemoryAccessException> {
    let bytes = if memory.is_big_endian() { value.to_be_bytes() } else { value.to_le_bytes() };
    memory.set_bytes(address, &bytes)
}

fn read_exact(memory: &dyn Memory, address: &Address, dest: &mut [u8]) -> Result<(), MemoryAccessException> {
    if memory.get_bytes(address, dest) == dest.len() {
        Ok(())
    } else {
        Err(MemoryAccessException::new(format!("Unable to read {} bytes at {address}", dest.len())))
    }
}
