//! Port of `ghidra.app.util.demangler.gnu.GnuDemanglerFormat` (Ghidra 12.2 release).

/// Which versions of the native demangler know a format (`GnuDemanglerFormat.Version`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Version {
    Deprecated,
    Modern,
    All,
}

/// Enum representation of the available GNU demangler formats.
///
/// Mirrors `GnuDemanglerFormat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GnuDemanglerFormat {
    /// Automatic mangling format detection.
    Auto,
    /// GNUv2 mangling format.
    Gnu,
    /// lucid mangling format.
    Lucid,
    /// arm mangling format.
    Arm,
    /// hp mangling format.
    Hp,
    /// Mangling format used by the Edison Design Group (EDG) compiler.
    Edg,
    /// GNUv3 mangling format.
    GnuV3,
    /// Java mangling format.
    Java,
    /// GNAT Ada compiler mangling format.
    Gnat,
    /// D mangling format.
    Dlang,
    /// Rust mangling format.
    Rust,
}

impl GnuDemanglerFormat {
    /// Every format, in declaration order (`values()`).
    pub const ALL: [GnuDemanglerFormat; 11] = [
        GnuDemanglerFormat::Auto,
        GnuDemanglerFormat::Gnu,
        GnuDemanglerFormat::Lucid,
        GnuDemanglerFormat::Arm,
        GnuDemanglerFormat::Hp,
        GnuDemanglerFormat::Edg,
        GnuDemanglerFormat::GnuV3,
        GnuDemanglerFormat::Java,
        GnuDemanglerFormat::Gnat,
        GnuDemanglerFormat::Dlang,
        GnuDemanglerFormat::Rust,
    ];

    fn version(self) -> Version {
        match self {
            GnuDemanglerFormat::Auto
            | GnuDemanglerFormat::GnuV3
            | GnuDemanglerFormat::Java
            | GnuDemanglerFormat::Gnat => Version::All,
            GnuDemanglerFormat::Gnu
            | GnuDemanglerFormat::Lucid
            | GnuDemanglerFormat::Arm
            | GnuDemanglerFormat::Hp
            | GnuDemanglerFormat::Edg => Version::Deprecated,
            GnuDemanglerFormat::Dlang | GnuDemanglerFormat::Rust => Version::Modern,
        }
    }

    /// The enum constant's name (`name()`).
    pub fn name(self) -> &'static str {
        match self {
            GnuDemanglerFormat::Auto => "AUTO",
            GnuDemanglerFormat::Gnu => "GNU",
            GnuDemanglerFormat::Lucid => "LUCID",
            GnuDemanglerFormat::Arm => "ARM",
            GnuDemanglerFormat::Hp => "HP",
            GnuDemanglerFormat::Edg => "EDG",
            GnuDemanglerFormat::GnuV3 => "GNUV3",
            GnuDemanglerFormat::Java => "JAVA",
            GnuDemanglerFormat::Gnat => "GNAT",
            GnuDemanglerFormat::Dlang => "DLANG",
            GnuDemanglerFormat::Rust => "RUST",
        }
    }

    /// Checks if this format is available in the deprecated gnu demangler.
    ///
    /// Mirrors `isDeprecatedFormat()`.
    pub fn is_deprecated_format(self) -> bool {
        matches!(self.version(), Version::Deprecated | Version::All)
    }

    /// Checks if this format is available in a modern version of the gnu demangler.
    ///
    /// Mirrors `isModernFormat()`.
    pub fn is_modern_format(self) -> bool {
        matches!(self.version(), Version::Modern | Version::All)
    }

    /// Checks if this format is available for the specified demangler: `true` for the deprecated
    /// demangler, `false` for the modern one.
    ///
    /// Mirrors `isAvailable(boolean)`.
    pub fn is_available(self, is_deprecated: bool) -> bool {
        if is_deprecated {
            self.is_deprecated_format()
        } else {
            self.is_modern_format()
        }
    }

    /// The format option to be passed to the demangler via the `-s` option.
    ///
    /// Mirrors `getFormat()`.
    pub fn format(self) -> &'static str {
        match self {
            GnuDemanglerFormat::Auto => "",
            GnuDemanglerFormat::Gnu => "gnu",
            GnuDemanglerFormat::Lucid => "lucid",
            GnuDemanglerFormat::Arm => "arm",
            GnuDemanglerFormat::Hp => "hp",
            GnuDemanglerFormat::Edg => "edg",
            GnuDemanglerFormat::GnuV3 => "gnu-v3",
            GnuDemanglerFormat::Java => "java",
            GnuDemanglerFormat::Gnat => "gnat",
            GnuDemanglerFormat::Dlang => "dlang",
            GnuDemanglerFormat::Rust => "rust",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn availability_follows_the_release_version_table() {
        assert!(GnuDemanglerFormat::Auto.is_available(true));
        assert!(GnuDemanglerFormat::Auto.is_available(false));
        assert!(GnuDemanglerFormat::Gnu.is_available(true));
        assert!(!GnuDemanglerFormat::Gnu.is_available(false));
        assert!(!GnuDemanglerFormat::Rust.is_available(true));
        assert!(GnuDemanglerFormat::Rust.is_available(false));
        assert!(GnuDemanglerFormat::GnuV3.is_deprecated_format());
        assert!(GnuDemanglerFormat::GnuV3.is_modern_format());
        assert!(GnuDemanglerFormat::Dlang.is_modern_format());
        assert!(!GnuDemanglerFormat::Dlang.is_deprecated_format());
    }

    #[test]
    fn formats_carry_the_native_option_strings() {
        assert_eq!(GnuDemanglerFormat::Auto.format(), "");
        assert_eq!(GnuDemanglerFormat::GnuV3.format(), "gnu-v3");
        assert_eq!(GnuDemanglerFormat::Edg.format(), "edg");
        assert_eq!(GnuDemanglerFormat::GnuV3.name(), "GNUV3");
        assert_eq!(GnuDemanglerFormat::ALL.len(), 11);
    }
}
