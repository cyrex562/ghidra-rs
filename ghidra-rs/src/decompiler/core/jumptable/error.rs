//! The two failures jump-table recovery tells apart.

use std::fmt;

use crate::decompiler::core::emulate::EmulateError;
use crate::decompiler::core::error::CoreError;
use crate::decompiler::core::load_image::DataUnavailError;
use crate::decompiler::core::op_behavior::EvaluationError;

/// A failure of jump-table recovery.
///
/// `JumptableThunkError` is a subclass of `LowlevelError` in C++ and is the only subclass
/// recovery distinguishes: `Funcdata::stageJumpTable` answers `fail_thunk` for it and warns for
/// every other `LowlevelError`.
#[derive(Debug)]
pub enum JumpError {
    /// A thunk mechanism that looks like a jump table (`JumptableThunkError`).
    Thunk(String),
    /// Any other `LowlevelError`.
    Low(CoreError),
}

/// Result alias of jump-table recovery.
pub type JumpResult<T> = Result<T, JumpError>;

impl JumpError {
    /// A [`JumpError::Low`] from a message.
    pub fn low(msg: impl Into<String>) -> JumpError {
        JumpError::Low(CoreError::low(msg))
    }

    /// Is this the thunk failure?
    pub fn is_thunk(&self) -> bool {
        matches!(self, JumpError::Thunk(_))
    }
}

impl fmt::Display for JumpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JumpError::Thunk(s) => f.write_str(s),
            JumpError::Low(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for JumpError {}

impl From<CoreError> for JumpError {
    fn from(e: CoreError) -> Self {
        JumpError::Low(e)
    }
}

impl From<EmulateError> for JumpError {
    fn from(e: EmulateError) -> Self {
        JumpError::Low(CoreError::low(e.to_string()))
    }
}

impl From<EvaluationError> for JumpError {
    fn from(e: EvaluationError) -> Self {
        JumpError::Low(CoreError::low(e.0))
    }
}

impl From<DataUnavailError> for JumpError {
    fn from(e: DataUnavailError) -> Self {
        JumpError::Low(CoreError::low(e.0))
    }
}

impl From<std::io::Error> for JumpError {
    fn from(e: std::io::Error) -> Self {
        JumpError::Low(CoreError::Encoder(e))
    }
}

impl From<crate::program::model::pcode::decoder::DecoderError> for JumpError {
    fn from(e: crate::program::model::pcode::decoder::DecoderError) -> Self {
        JumpError::Low(CoreError::Decoder(e))
    }
}

impl From<JumpError> for CoreError {
    fn from(e: JumpError) -> Self {
        match e {
            JumpError::Thunk(s) => CoreError::low(s),
            JumpError::Low(c) => c,
        }
    }
}
