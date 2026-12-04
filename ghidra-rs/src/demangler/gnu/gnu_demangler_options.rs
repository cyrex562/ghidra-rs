//! Port of `ghidra.app.util.demangler.gnu.GnuDemanglerOptions` (Ghidra 12.2 release).

use crate::demangler::demangler_options::DemanglerOptions;
use crate::demangler::gnu::gnu_demangler_format::GnuDemanglerFormat;

/// GNU demangler options.
///
/// Java extends [`DemanglerOptions`]; Rust has no struct inheritance, so this wraps one by
/// composition, the same treatment `MicrosoftDemanglerOptions` gives its base.
///
/// Mirrors `GnuDemanglerOptions`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GnuDemanglerOptions {
    base: DemanglerOptions,
    format: GnuDemanglerFormat,
    is_deprecated: bool,
    use_standard_replacements: bool,
    timeout: i64,
}

impl GnuDemanglerOptions {
    /// Version 2.24 of the GNU demangler. This version supports older formats and older bugs.
    pub const GNU_DEMANGLER_V2_24: &'static str = "demangler_gnu_v2_24";
    /// Version 2.41 of the GNU demangler. This version supports less formats than
    /// [`GNU_DEMANGLER_V2_24`](Self::GNU_DEMANGLER_V2_24).
    pub const GNU_DEMANGLER_V2_41: &'static str = "demangler_gnu_v2_41";
    /// The default version to use of the GNU demangler.
    pub const GNU_DEMANGLER_DEFAULT: &'static str = Self::GNU_DEMANGLER_V2_41;
    /// The default GNU demangler timeout (in seconds).
    pub const DEFAULT_TIMEOUT_SECONDS: i64 = 3;

    /// Default constructor: the modern demangler with auto-detect for the format. This limits
    /// demangling to only known symbols.
    ///
    /// Mirrors `GnuDemanglerOptions()`.
    pub fn new() -> Self {
        Self::with_format(GnuDemanglerFormat::Auto).expect("AUTO is available in both demanglers")
    }

    /// Mirrors `GnuDemanglerOptions(GnuDemanglerFormat)`: the deprecated demangler is used when
    /// the modern one does not know the format.
    ///
    /// # Errors
    /// The `IllegalArgumentException` of Java: the format is not available in the demangler.
    pub fn with_format(format: GnuDemanglerFormat) -> Result<Self, String> {
        Self::with_format_deprecated(format, !format.is_modern_format())
    }

    /// Mirrors `GnuDemanglerOptions(GnuDemanglerFormat, boolean)`.
    pub fn with_format_deprecated(format: GnuDemanglerFormat, is_deprecated: bool) -> Result<Self, String> {
        Self::with_format_deprecated_timeout(format, is_deprecated, Self::DEFAULT_TIMEOUT_SECONDS)
    }

    /// Mirrors `GnuDemanglerOptions(GnuDemanglerFormat, boolean, long)`.
    pub fn with_format_deprecated_timeout(
        format: GnuDemanglerFormat,
        is_deprecated: bool,
        timeout_seconds: i64,
    ) -> Result<Self, String> {
        let options = GnuDemanglerOptions {
            base: DemanglerOptions::new(),
            format,
            is_deprecated,
            use_standard_replacements: true,
            timeout: timeout_seconds,
        };
        if !format.is_available(is_deprecated) {
            return Err(format!("{} is not available in the {}", format.name(), options.demangler_name()));
        }
        Ok(options)
    }

    /// Mirrors the copy constructor `GnuDemanglerOptions(DemanglerOptions)`: Java keeps the format,
    /// deprecated flag and timeout when the argument is itself a `GnuDemanglerOptions`; a plain
    /// [`DemanglerOptions`] is never one in Rust (no downcasting), so those fall back to their
    /// defaults.
    pub fn from_base(base: &DemanglerOptions) -> Self {
        GnuDemanglerOptions {
            base: DemanglerOptions::copy_of(base),
            format: GnuDemanglerFormat::Auto,
            is_deprecated: false,
            use_standard_replacements: true,
            timeout: Self::DEFAULT_TIMEOUT_SECONDS,
        }
    }

    /// The wrapped base options.
    pub fn base(&self) -> &DemanglerOptions {
        &self.base
    }

    /// Mutable access to the wrapped base options (`setApplySignature`, `setDoDisassembly`, ...).
    pub fn base_mut(&mut self) -> &mut DemanglerOptions {
        &mut self.base
    }

    /// Changes this options' value of
    /// [`should_use_standard_replacements`](Self::should_use_standard_replacements).
    ///
    /// Mirrors `setUseStandardReplacements(boolean)`.
    pub fn set_use_standard_replacements(&mut self, replace: bool) {
        self.use_standard_replacements = replace;
    }

    /// The external demangler executable name used for demangling.
    ///
    /// Mirrors `getDemanglerName()`.
    pub fn demangler_name(&self) -> &'static str {
        if self.is_deprecated {
            Self::GNU_DEMANGLER_V2_24
        } else {
            Self::GNU_DEMANGLER_V2_41
        }
    }

    /// A copy of this state with another demangler format and executable.
    ///
    /// # Errors
    /// The `IllegalArgumentException` of Java: the format is not available in the selected
    /// demangler.
    ///
    /// Mirrors `withDemanglerFormat(GnuDemanglerFormat, boolean)`.
    pub fn with_demangler_format(
        &self,
        demangler_format: GnuDemanglerFormat,
        use_deprecated: bool,
    ) -> Result<Self, String> {
        if self.format == demangler_format && self.is_deprecated == use_deprecated {
            return Ok(self.clone());
        }
        if demangler_format.is_available(use_deprecated) {
            return Ok(GnuDemanglerOptions {
                base: DemanglerOptions::copy_of(&self.base),
                format: demangler_format,
                is_deprecated: use_deprecated,
                use_standard_replacements: true,
                timeout: self.timeout,
            });
        }
        Err(format!("{} is not available in the {}", demangler_format.name(), self.demangler_name()))
    }

    /// The arguments to be passed to the external demangler executable.
    ///
    /// Mirrors `getDemanglerApplicationArguments()`.
    pub fn demangler_application_arguments(&self) -> String {
        if self.format == GnuDemanglerFormat::Auto {
            return String::new();
        }
        format!("-s {}", self.format.format())
    }

    /// The current demangler format.
    ///
    /// Mirrors `getDemanglerFormat()`.
    pub fn demangler_format(&self) -> GnuDemanglerFormat {
        self.format
    }

    /// Whether the gnu demangler parser should replace demangler output with the standard text
    /// replacements of `GnuDemangler/data/default.gnu.demangler.replacements.txt`.
    ///
    /// Mirrors `shouldUseStandardReplacements()`.
    pub fn should_use_standard_replacements(&self) -> bool {
        self.use_standard_replacements
    }

    /// The demangler timeout in seconds.
    ///
    /// Mirrors `getTimeoutSeconds()`.
    pub fn timeout_seconds(&self) -> i64 {
        self.timeout
    }

    /// Inherited `demangleOnlyKnownPatterns()`.
    pub fn demangle_only_known_patterns(&self) -> bool {
        self.base.demangle_only_known_patterns()
    }
}

impl Default for GnuDemanglerOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for GnuDemanglerOptions {
    /// Mirrors `toString()`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{{\n\tdoDisassembly: {},\n\tapplySignature: {},\n\tuseStandardReplacements: {},\n\tdemangleOnlyKnownPatterns: {},\n\ttimeout (sec): {},\n\tdemanglerName: {},\n\tdemanglerApplicationArguments: {},\n}}",
            self.base.do_disassembly(),
            self.base.apply_signature(),
            self.use_standard_replacements,
            self.base.demangle_only_known_patterns(),
            self.timeout,
            self.demangler_name(),
            self.demangler_application_arguments(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_use_the_modern_demangler_with_auto_format() {
        let options = GnuDemanglerOptions::new();
        assert_eq!(options.demangler_name(), "demangler_gnu_v2_41");
        assert_eq!(options.demangler_application_arguments(), "");
        assert_eq!(options.demangler_format(), GnuDemanglerFormat::Auto);
        assert_eq!(options.timeout_seconds(), 3);
        assert!(options.should_use_standard_replacements());
    }

    #[test]
    fn deprecated_only_formats_select_the_old_demangler() {
        let options = GnuDemanglerOptions::with_format(GnuDemanglerFormat::Gnu).unwrap();
        assert_eq!(options.demangler_name(), "demangler_gnu_v2_24");
        assert_eq!(options.demangler_application_arguments(), "-s gnu");
    }

    #[test]
    fn a_format_the_demangler_lacks_is_rejected() {
        let error = GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Rust, true).unwrap_err();
        assert_eq!(error, "RUST is not available in the demangler_gnu_v2_24");
        let options = GnuDemanglerOptions::new();
        assert!(options.with_demangler_format(GnuDemanglerFormat::Gnu, false).is_err());
        let changed = options.with_demangler_format(GnuDemanglerFormat::Rust, false).unwrap();
        assert_eq!(changed.demangler_application_arguments(), "-s rust");
    }

    #[test]
    fn the_copy_constructor_keeps_the_base_settings_and_resets_the_rest() {
        let mut base = DemanglerOptions::new();
        base.set_apply_signature(false);
        let options = GnuDemanglerOptions::from_base(&base);
        assert!(!options.base().apply_signature());
        assert_eq!(options.timeout_seconds(), 3);
        assert_eq!(options.demangler_format(), GnuDemanglerFormat::Auto);
    }
}
