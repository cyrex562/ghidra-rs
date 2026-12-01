//! Ported from `ghidra.app.plugin.exceptionhandlers.gcc.sections.CieSource`.
//!
//! Provides GCC exception handling model classes the means to obtain a Common Information Entry
//! (CIE) object for a given address.

use std::error::Error;
use std::fmt;
use std::sync::Arc;

use crate::app::plugin::exceptionhandlers::gcc::structures::eh_frame::Cie;
use crate::app::plugin::exceptionhandlers::gcc::ExceptionHandlerFrameException;
use crate::program::model::address::Address;
use crate::program::model::mem::MemoryAccessException;
use crate::util::exception::CancelledException;

/// What can go wrong building the exception handling structures of a frame section: the checked
/// exceptions Java's `throws` clauses list (`MemoryAccessException`,
/// `ExceptionHandlerFrameException`, `AddressOutOfBoundsException`, `CancelledException`) as one
/// error type.
#[derive(Debug)]
pub enum CieSourceError {
    /// Memory access failed.
    MemoryAccess(MemoryAccessException),
    /// Exception handling frame error occurred.
    ExceptionHandlerFrame(ExceptionHandlerFrameException),
    /// An address the structure refers to is not in the program.
    AddressOutOfBounds(String),
    /// The user cancelled the analysis.
    Cancelled(CancelledException),
}

impl fmt::Display for CieSourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CieSourceError::MemoryAccess(e) => write!(f, "Memory access error: {}", e),
            CieSourceError::ExceptionHandlerFrame(e) => {
                write!(f, "Exception handler frame error: {}", e)
            }
            CieSourceError::AddressOutOfBounds(message) => write!(f, "Address out of bounds: {message}"),
            CieSourceError::Cancelled(e) => write!(f, "Cancelled: {}", e),
        }
    }
}

impl Error for CieSourceError {}

impl From<MemoryAccessException> for CieSourceError {
    fn from(e: MemoryAccessException) -> Self {
        CieSourceError::MemoryAccess(e)
    }
}

impl From<CancelledException> for CieSourceError {
    fn from(e: CancelledException) -> Self {
        CieSourceError::Cancelled(e)
    }
}

impl From<ExceptionHandlerFrameException> for CieSourceError {
    fn from(e: ExceptionHandlerFrameException) -> Self {
        CieSourceError::ExceptionHandlerFrame(e)
    }
}

/// The result of building a piece of exception handling structure.
pub type EhResult<T> = Result<T, CieSourceError>;

/// `addr.add(displacement)`, failing with [`CieSourceError::AddressOutOfBounds`] where Java
/// throws `AddressOutOfBoundsException`.
pub fn address_add(addr: &Address, displacement: i64) -> EhResult<Address> {
    addr.add(displacement).map_err(|e| CieSourceError::AddressOutOfBounds(format!("{addr} + {displacement}: {e}")))
}

/// Provides GCC exception handling model classes the means to obtain a Common Information Entry
/// (CIE) object for a given address.
///
/// Java `interface CieSource`, implemented by the frame sections
/// ([`EhFrameSection`](super::EhFrameSection) and [`DebugFrameSection`](super::DebugFrameSection)),
/// which keep the CIEs they have created.
pub trait CieSource {
    /// For the provided address, return a Common Information Entry (CIE).
    ///
    /// # Errors
    /// * [`CieSourceError::MemoryAccess`] if memory for the CIE couldn't be read
    /// * [`CieSourceError::ExceptionHandlerFrame`] if a problem was encountered
    fn get_cie(&mut self, curr_address: &Address) -> EhResult<Arc<Cie>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_errors_convert_from_the_exceptions_they_wrap() {
        let memory: CieSourceError = MemoryAccessException::new("no bytes").into();
        assert!(matches!(memory, CieSourceError::MemoryAccess(_)));
        assert_eq!(memory.to_string(), "Memory access error: no bytes");

        let frame: CieSourceError = ExceptionHandlerFrameException::with_message("bad cie").into();
        assert!(matches!(frame, CieSourceError::ExceptionHandlerFrame(_)));
        assert_eq!(frame.to_string(), "Exception handler frame error: bad cie");

        let bounds = CieSourceError::AddressOutOfBounds("ram:0x10 + 4".to_string());
        assert_eq!(bounds.to_string(), "Address out of bounds: ram:0x10 + 4");
    }
}
