//! Port of `ghidra.app.util.demangler.microsoft.MicrosoftDemanglerOptions`.

use crate::demangler::demangler_options::DemanglerOptions;
use crate::demangler::microsoft::ms_c_interpretation::MsCInterpretation;

/// `MDOutputOptions.DEFAULT_USE_ANON_NS`.
pub const DEFAULT_USE_ANON_NS: bool = false;
/// `MDOutputOptions.DEFAULT_APPLY_UDT_TAG`.
pub const DEFAULT_APPLY_UDT_TAG: bool = true;
/// `MicrosoftDemanglerOptions.DEFAULT_MSD_USE_ANON_NS`.
pub const DEFAULT_MSD_USE_ANON_NS: bool = true;
/// `MicrosoftDemanglerOptions.DEFAULT_MSD_APPLY_UDT_TAG`.
pub const DEFAULT_MSD_APPLY_UDT_TAG: bool = false;

/// The options of the Microsoft demangler: the base [`DemanglerOptions`] plus the
/// Microsoft-specific fields.
///
/// Java `extends DemanglerOptions`; Rust has no struct inheritance, so the base is a field
/// (`base()`), the same treatment `MicrosoftMangledContext` gives `MangledContext`.
///
/// Mirrors `MicrosoftDemanglerOptions`. The class' `toString` (`Json.toString(this)`) is
/// [`Debug`].
#[derive(Debug, Clone)]
pub struct MicrosoftDemanglerOptions {
    base: DemanglerOptions,
    error_on_remaining_chars: bool,
    interpretation: MsCInterpretation,
    use_encoded_anonymous_namespace: bool,
    apply_udt_argument_type_tag: bool,
}

impl Default for MicrosoftDemanglerOptions {
    /// Mirrors the no-arg constructor's `defaultInits()`.
    fn default() -> Self {
        Self {
            base: DemanglerOptions::new(),
            error_on_remaining_chars: true,
            interpretation:
                MsCInterpretation::FunctionIfExists,
            use_encoded_anonymous_namespace: DEFAULT_MSD_USE_ANON_NS,
            apply_udt_argument_type_tag: DEFAULT_MSD_APPLY_UDT_TAG,
        }
    }
}

impl MicrosoftDemanglerOptions {
    /// Mirrors the default constructor `MicrosoftDemanglerOptions()`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Mirrors the static `DEFAULT_UNDERLYING_OUTPUT`: options that match the default underlying
    /// output options, which can be different than the default `MicrosoftDemanglerOptions`.
    pub fn default_underlying_output() -> Self {
        let mut options = Self::new();
        options.set_use_encoded_anonymous_namespace(DEFAULT_USE_ANON_NS);
        options.set_apply_udt_argument_type_tag(DEFAULT_APPLY_UDT_TAG);
        options
    }

    /// Mirrors `MicrosoftDemanglerOptions(boolean errorOnRemainingCharsArg)`.
    pub fn with_error_on_remaining_chars(error_on_remaining_chars: bool) -> Self {
        Self { error_on_remaining_chars, ..Self::default() }
    }

    /// Mirrors the `MicrosoftDemanglerOptions(DemanglerOptions copy)` copy constructor's `else`
    /// branch: since a plain [`crate::demangler::demangler_options::DemanglerOptions`] is never
    /// also a `MicrosoftDemanglerOptions` in Rust (no downcasting), only the base fields are ever
    /// preserved and the Microsoft-specific ones always fall back to defaults -- the `if (copy
    /// instanceof MicrosoftDemanglerOptions mCopy)` branch is unreachable from this constructor.
    pub fn from_base(base: &DemanglerOptions) -> Self {
        Self { base: base.clone(), ..Self::default() }
    }

    /// Mirrors `setErrorOnRemainingChars(boolean)`.
    pub fn set_error_on_remaining_chars(&mut self, error_on_remaining_chars_arg: bool) {
        self.error_on_remaining_chars = error_on_remaining_chars_arg;
    }

    /// Mirrors `errorOnRemainingChars()`.
    pub fn error_on_remaining_chars(&self) -> bool {
        self.error_on_remaining_chars
    }

    /// Mirrors `setInterpretation(MsCInterpretation)`.
    pub fn set_interpretation(
        &mut self,
        interpretation_arg: MsCInterpretation,
    ) {
        self.interpretation = interpretation_arg;
    }

    /// Mirrors `getInterpretation()`.
    pub fn interpretation(&self) -> MsCInterpretation {
        self.interpretation
    }

    /// Mirrors `setUseEncodedAnonymousNamespace(boolean)`.
    pub fn set_use_encoded_anonymous_namespace(&mut self, use_encoded_anonymous_namespace_arg: bool) {
        self.use_encoded_anonymous_namespace = use_encoded_anonymous_namespace_arg;
    }

    /// Mirrors `getUseEncodedAnonymousNamespace()`.
    pub fn use_encoded_anonymous_namespace(&self) -> bool {
        self.use_encoded_anonymous_namespace
    }

    /// Mirrors `setApplyUdtArgumentTypeTag(boolean)`.
    pub fn set_apply_udt_argument_type_tag(&mut self, apply_udt_argument_type_tag_arg: bool) {
        self.apply_udt_argument_type_tag = apply_udt_argument_type_tag_arg;
    }

    /// Mirrors `getApplyUdtArgumentTypeTag()`.
    pub fn apply_udt_argument_type_tag(&self) -> bool {
        self.apply_udt_argument_type_tag
    }

    /// Mirrors `demangleOnlyKnownPatterns()`, inherited unchanged from the base
    /// `DemanglerOptions`.
    pub fn demangle_only_known_patterns(&self) -> bool {
        self.base.demangle_only_known_patterns()
    }

    /// Returns the wrapped base options.
    ///
    /// Stands in for an upcast to `DemanglerOptions`, which Rust's lack of struct inheritance
    /// doesn't otherwise offer.
    pub fn base(&self) -> &DemanglerOptions {
        &self.base
    }

    /// Mutable counterpart of [`base`](Self::base): the inherited setters
    /// (`setApplySignature`, `setApplyCallingConvention`, `setDemangleOnlyKnownPatterns`, ...).
    pub fn base_mut(&mut self) -> &mut DemanglerOptions {
        &mut self.base
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_default_inits() {
        let o = MicrosoftDemanglerOptions::new();
        assert!(o.error_on_remaining_chars());
        assert_eq!(o.interpretation(), MsCInterpretation::FunctionIfExists);
        assert!(o.use_encoded_anonymous_namespace());
        assert!(!o.apply_udt_argument_type_tag());
    }

    #[test]
    fn the_boolean_constructor_overrides_only_error_on_remaining_chars() {
        let o = MicrosoftDemanglerOptions::with_error_on_remaining_chars(false);
        assert!(!o.error_on_remaining_chars());
        assert!(o.use_encoded_anonymous_namespace());
    }

    #[test]
    fn setters_update_the_fields() {
        let mut o = MicrosoftDemanglerOptions::new();
        o.set_error_on_remaining_chars(false);
        o.set_interpretation(MsCInterpretation::NonFunction);
        o.set_use_encoded_anonymous_namespace(false);
        o.set_apply_udt_argument_type_tag(true);
        assert!(!o.error_on_remaining_chars());
        assert_eq!(o.interpretation(), MsCInterpretation::NonFunction);
        assert!(!o.use_encoded_anonymous_namespace());
        assert!(o.apply_udt_argument_type_tag());
    }

    #[test]
    fn copying_base_options_keeps_the_base_and_defaults_the_rest() {
        let mut base = DemanglerOptions::new();
        base.set_demangle_only_known_patterns(false);
        let o = MicrosoftDemanglerOptions::from_base(&base);
        assert!(!o.demangle_only_known_patterns());
        assert!(o.error_on_remaining_chars());
        assert_eq!(o.interpretation(), MsCInterpretation::FunctionIfExists);
    }

    #[test]
    fn the_underlying_output_defaults_are_the_md_output_options_defaults() {
        assert!(!DEFAULT_USE_ANON_NS);
        assert!(DEFAULT_APPLY_UDT_TAG);
    }
}
