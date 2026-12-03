//! Port of `ghidra.app.plugin.core.string.variadic.FormatArgument`.

/// A single argument of a variadic function, consisting of a length modifier and a conversion
/// specifier from a format string (e.g. `printf`).
///
/// The length modifier is `None` where Java holds `null`: a conversion with no length modifier
/// (`%d`), and the `*` placeholders for a field width or precision taken from an argument.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FormatArgument {
    /// The length modifier (`h`, `hh`, `l`, `ll`, `q`, `j`, `z`, `t`, `L`), if any.
    pub length_modifier: Option<String>,
    /// The conversion specifier (`d`, `s`, ...), or `*`.
    pub conversion_specifier: String,
}

impl FormatArgument {
    /// `FormatArgument(String lengthModifier, String conversionSpec)`.
    pub fn new(length_modifier: Option<String>, conversion_specifier: String) -> Self {
        Self { length_modifier, conversion_specifier }
    }

    /// `getLengthModifier`.
    pub fn get_length_modifier(&self) -> Option<&str> {
        self.length_modifier.as_deref()
    }

    /// `getConversionSpecifier`.
    pub fn get_conversion_specifier(&self) -> &str {
        &self.conversion_specifier
    }
}

impl std::fmt::Display for FormatArgument {
    /// `toString`: `[<length modifier>, <conversion specifier>]`, with `null` for no modifier.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}, {}]", self.length_modifier.as_deref().unwrap_or("null"), self.conversion_specifier)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arg(modifier: Option<&str>, specifier: &str) -> FormatArgument {
        FormatArgument::new(modifier.map(str::to_string), specifier.to_string())
    }

    #[test]
    fn test_new_stores_fields() {
        let arg = arg(Some("l"), "d");
        assert_eq!(arg.get_length_modifier(), Some("l"));
        assert_eq!(arg.get_conversion_specifier(), "d");
    }

    #[test]
    fn test_display() {
        assert_eq!(arg(Some("ll"), "u").to_string(), "[ll, u]");
    }

    #[test]
    fn test_display_no_modifier_is_java_null() {
        assert_eq!(arg(None, "s").to_string(), "[null, s]");
        assert_eq!(arg(None, "*").get_length_modifier(), None);
    }

    #[test]
    fn test_equality() {
        assert_eq!(arg(Some("h"), "i"), arg(Some("h"), "i"));
        assert_ne!(arg(Some("h"), "i"), arg(Some("l"), "i"));
        assert_ne!(arg(None, "i"), arg(Some("h"), "i"));
    }

    #[test]
    fn test_clone_and_debug() {
        let original = arg(Some("L"), "f");
        assert_eq!(original.clone(), original);
        let s = format!("{:?}", arg(Some("z"), "x"));
        assert!(s.contains("FormatArgument") && s.contains('z') && s.contains('x'));
    }
}
