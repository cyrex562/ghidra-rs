//! Port of `ghidra.app.util.demangler.microsoft.options.MsdOutputOption`.

use std::fmt;

use crate::framework::options::custom_option::CustomOption;
use crate::framework::options::g_properties::GProperties;

const USE_ENCODED_ANONYMOUS_NAMESPACE: &str = "useEncodedAnonymousNamespace";
const APPLY_TEMPLATE_ARG_TAGS: &str = "applyTagsTemplateArgumentTags";

/// The "Output" option of the Microsoft demangler analyzer, paired in Java with a custom options
/// editor panel (the editor is a Swing component and not ported; see `MsdOutputOptionsEditor`).
/// Together with the separate [`MsdApplyOption`](super::MsdApplyOption), its values are pushed
/// into `MicrosoftDemanglerOptions` to control the analyzer and the underlying demangler.
///
/// Port of `ghidra.app.util.demangler.microsoft.options.MsdOutputOption`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MsdOutputOption {
    use_encoded_anonymous_namespace: bool,
    apply_udt_argument_type_tag: bool,
}

impl Default for MsdOutputOption {
    /// Mirrors the no-arg constructor required for persistence: both flags `false`, values that
    /// `read_state` is expected to overwrite.
    fn default() -> Self {
        Self::new(false, false)
    }
}

impl MsdOutputOption {
    /// Mirrors `MsdOutputOption(boolean, boolean)`.
    pub fn new(use_encoded_anonymous_namespace: bool, apply_udt_argument_type_tag: bool) -> Self {
        Self { use_encoded_anonymous_namespace, apply_udt_argument_type_tag }
    }

    /// Sets the output flag to use an anonymous namespace's encoded number to craft a namespace
    /// containing this number instead of using the generic "`anonymous namespace'" name.
    pub fn set_use_encoded_anonymous_namespace(&mut self, use_encoded_anonymous_namespace: bool) {
        self.use_encoded_anonymous_namespace = use_encoded_anonymous_namespace;
    }

    /// Returns `true` if the output flag is set to use an anonymous namespace's encoded number
    /// to craft a namespace containing the number.
    pub fn use_encoded_anonymous_namespace(&self) -> bool {
        self.use_encoded_anonymous_namespace
    }

    /// Sets the output flag for applying user-defined tags (e.g., class, struct, union, enum)
    /// within template and function arguments.
    pub fn set_apply_udt_argument_type_tag(&mut self, apply_udt_argument_type_tag: bool) {
        self.apply_udt_argument_type_tag = apply_udt_argument_type_tag;
    }

    /// Returns `true` if the output is set to apply user-defined type tags within template and
    /// function arguments.
    pub fn apply_udt_argument_type_tag(&self) -> bool {
        self.apply_udt_argument_type_tag
    }
}

impl fmt::Display for MsdOutputOption {
    /// Java's class has no `toString`; the default object rendering is not stable, so this
    /// renders the two flags.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MsdOutputOption[useEncodedAnonymousNamespace={}, applyUdtArgumentTypeTag={}]",
            self.use_encoded_anonymous_namespace, self.apply_udt_argument_type_tag
        )
    }
}

impl CustomOption for MsdOutputOption {
    /// Mirrors `readState(GProperties)`: each value falls back to its current setting when the
    /// properties do not hold it.
    fn read_state(&mut self, properties: &GProperties) {
        self.use_encoded_anonymous_namespace =
            properties.get_boolean(USE_ENCODED_ANONYMOUS_NAMESPACE, self.use_encoded_anonymous_namespace);
        self.apply_udt_argument_type_tag =
            properties.get_boolean(APPLY_TEMPLATE_ARG_TAGS, self.apply_udt_argument_type_tag);
    }

    /// Mirrors `writeState(GProperties)`.
    fn write_state(&self, properties: &mut GProperties) {
        properties.put_boolean(USE_ENCODED_ANONYMOUS_NAMESPACE, self.use_encoded_anonymous_namespace);
        properties.put_boolean(APPLY_TEMPLATE_ARG_TAGS, self.apply_udt_argument_type_tag);
    }

    fn java_class_name(&self) -> &'static str {
        "ghidra.app.util.demangler.microsoft.options.MsdOutputOption"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_constructor_values() {
        let o = MsdOutputOption::default();
        assert!(!o.use_encoded_anonymous_namespace());
        assert!(!o.apply_udt_argument_type_tag());
    }

    #[test]
    fn constructor_maps_arguments_in_java_order() {
        let o = MsdOutputOption::new(true, false);
        assert!(o.use_encoded_anonymous_namespace());
        assert!(!o.apply_udt_argument_type_tag());
    }

    #[test]
    fn setters_change_each_flag() {
        let mut o = MsdOutputOption::default();
        o.set_use_encoded_anonymous_namespace(true);
        o.set_apply_udt_argument_type_tag(true);
        assert_eq!(o, MsdOutputOption::new(true, true));
    }

    #[test]
    fn write_state_uses_java_keys() {
        let o = MsdOutputOption::new(true, false);
        let mut props = GProperties::new("p");
        o.write_state(&mut props);
        assert!(props.get_boolean("useEncodedAnonymousNamespace", false));
        assert!(!props.get_boolean("applyTagsTemplateArgumentTags", true));
    }

    #[test]
    fn read_state_round_trips_write_state_through_xml() {
        let original = MsdOutputOption::new(false, true);
        let mut props = GProperties::new("p");
        original.write_state(&mut props);
        let props = GProperties::from_xml(&props.save_to_xml());
        let mut restored = MsdOutputOption::default();
        restored.read_state(&props);
        assert_eq!(restored, original);
    }

    #[test]
    fn read_state_keeps_current_values_when_absent() {
        let mut o = MsdOutputOption::new(true, true);
        let mut props = GProperties::new("p");
        props.put_boolean("applyTagsTemplateArgumentTags", false);
        o.read_state(&props);
        assert!(o.use_encoded_anonymous_namespace());
        assert!(!o.apply_udt_argument_type_tag());
    }

    #[test]
    fn equality_compares_both_flags() {
        assert_eq!(MsdOutputOption::new(true, false), MsdOutputOption::new(true, false));
        assert_ne!(MsdOutputOption::new(true, false), MsdOutputOption::new(true, true));
        assert_ne!(MsdOutputOption::new(true, false), MsdOutputOption::new(false, false));
    }
}
