//! Error type shared by the decompiler core (`LowlevelError` / `DecoderError` in `error.hh`).

use std::io;

use thiserror::Error;

use crate::program::model::pcode::decoder::DecoderError;

/// Failure raised by the decompiler address/space layer.
///
/// C++ throws `LowlevelError` (a string) from nearly every precondition check; those become
/// [`CoreError::LowLevel`]. Marshalling failures keep the underlying cause.
#[derive(Debug, Error)]
pub enum CoreError {
    /// A `LowlevelError`: a violated precondition or malformed configuration.
    #[error("{0}")]
    LowLevel(String),
    /// A `ParamUnassignedError`: a prototype cannot be modelled by a prototype model's storage
    /// rules (`fspec.hh`). Callers that tolerate this (`ProtoModel::assignParameterStorage` with
    /// `ignoreOutputError`) match on this variant alone.
    #[error("{0}")]
    ParamUnassigned(String),
    /// A failure reported by a [`Decoder`](crate::program::model::pcode::decoder::Decoder).
    #[error(transparent)]
    Decoder(#[from] DecoderError),
    /// A failure reported by an [`Encoder`](crate::program::model::pcode::encoder::Encoder).
    #[error("encoder error: {0}")]
    Encoder(#[from] io::Error),
}

impl CoreError {
    /// Build a [`CoreError::LowLevel`] from any message.
    pub fn low(msg: impl Into<String>) -> Self {
        CoreError::LowLevel(msg.into())
    }
}

/// Result alias used throughout the decompiler core.
pub type CoreResult<T> = Result<T, CoreError>;
