//! Output options for the Microsoft demangler.
//!
//! Mirrors `mdemangler.MDOutputOptions`.

/// Mirrors `mdemangler.MDOutputOptions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MdOutputOptions {
    use_encoded_anonymous_namespace_number: bool,
    apply_udt_argument_type_tag: bool,
}

impl MdOutputOptions {
    /// Mirrors `MDOutputOptions.DEFAULT_USE_ANON_NS`.
    pub const DEFAULT_USE_ANON_NS: bool = false;
    /// Mirrors `MDOutputOptions.DEFAULT_APPLY_UDT_TAG`.
    pub const DEFAULT_APPLY_UDT_TAG: bool = true;

    /// Mirrors `MDOutputOptions()`.
    pub fn new() -> Self {
        Self {
            use_encoded_anonymous_namespace_number: Self::DEFAULT_USE_ANON_NS,
            apply_udt_argument_type_tag: Self::DEFAULT_APPLY_UDT_TAG,
        }
    }

    /// Mirrors `setUseEncodedAnonymousNamespace`.
    pub fn set_use_encoded_anonymous_namespace(&mut self, use_encoded_number: bool) {
        self.use_encoded_anonymous_namespace_number = use_encoded_number;
    }

    /// Mirrors `useEncodedAnonymousNamespace`.
    pub fn use_encoded_anonymous_namespace(&self) -> bool {
        self.use_encoded_anonymous_namespace_number
    }

    /// Mirrors `setApplyUdtArgumentTypeTag`.
    pub fn set_apply_udt_argument_type_tag(&mut self, apply: bool) {
        self.apply_udt_argument_type_tag = apply;
    }

    /// Mirrors `applyUdtArgumentTypeTag`.
    pub fn apply_udt_argument_type_tag(&self) -> bool {
        self.apply_udt_argument_type_tag
    }
}

impl Default for MdOutputOptions {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_setters() {
        let mut o = MdOutputOptions::new();
        assert!(!o.use_encoded_anonymous_namespace());
        assert!(o.apply_udt_argument_type_tag());
        o.set_use_encoded_anonymous_namespace(true);
        o.set_apply_udt_argument_type_tag(false);
        assert!(o.use_encoded_anonymous_namespace());
        assert!(!o.apply_udt_argument_type_tag());
    }
}
