//! Error type raised while parsing a mangled Microsoft symbol.
//!
//! Mirrors `mdemangler.MDException`: a checked exception carrying a message and an optional
//! "invalid mangled name" flag. Per the shape rules (R5) it is a plain error type implementing
//! [`std::fmt::Display`] and [`std::error::Error`].

use std::fmt;

/// Mirrors `mdemangler.MDException`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MdException {
    message: String,
    invalid_mangled_name: bool,
}

/// Result alias used throughout the Microsoft demangler.
pub type MdResult<T> = Result<T, MdException>;

impl MdException {
    /// Mirrors `MDException(String message)`.
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into(), invalid_mangled_name: false }
    }

    /// Mirrors `MDException(boolean invalidMangledName)`.
    pub fn invalid_mangled_name(invalid: bool) -> Self {
        Self { message: String::new(), invalid_mangled_name: invalid }
    }

    /// Mirrors `isInvalidMangledName()`.
    pub fn is_invalid_mangled_name(&self) -> bool {
        self.invalid_mangled_name
    }

    /// Mirrors `getMessage()`.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for MdException {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for MdException {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_and_flag() {
        let e = MdException::new("boom");
        assert_eq!(e.message(), "boom");
        assert_eq!(e.to_string(), "boom");
        assert!(!e.is_invalid_mangled_name());
        assert!(MdException::invalid_mangled_name(true).is_invalid_mangled_name());
    }
}
