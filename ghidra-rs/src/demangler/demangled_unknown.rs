//! Port of `ghidra.app.util.demangler.DemangledUnknown`.

use crate::demangler::demangled_object::{impl_demangled_via_base, DemangledObject, DemangledObjectBase};
use crate::program::model::symbol::symbol_utilities::{DefaultSymbolUtilities, SymbolUtilities};

/// An unknown entity that we are demangling. We want to represent it in some sort of demangled
/// form in a plate comment, but we do not know what to lay down yet, or we have not yet
/// engineered the item that can be laid down. If the entity has a variable name, then we would
/// probably make it a `DemangledVariable` instead of a `DemangledUnknown`.
///
/// Java `extends DemangledObject`; this port embeds a [`DemangledObjectBase`]. This class was
/// previously stood in for by a placeholder in [`crate::demangler::seam_stubs`], which now
/// re-exports this one.
///
/// Mirrors `DemangledUnknown`.
pub struct DemangledUnknown {
    pub(crate) base: DemangledObjectBase,
}

impl DemangledUnknown {
    /// Mirrors `DemangledUnknown(String mangled, String originalDemangled, String name)`; a `None`
    /// name is Java's `null`.
    pub fn new(mangled: impl Into<String>, original_demangled: Option<String>, name: Option<&str>) -> Self {
        let mut base = DemangledObjectBase::new(mangled, original_demangled);
        base.set_name(name);
        DemangledUnknown { base }
    }

    /// Mirrors the `getName()` override: these items likely do not have names or data types, so
    /// the signature is the name.
    fn name_or_signature(&self) -> String {
        if let Some(name) = self.base.get_name() {
            if !name.is_empty() {
                return name.to_string();
            }
        }
        let signature = DemangledObject::get_signature_formatted(self, true);
        if !signature.is_empty() {
            return DefaultSymbolUtilities.replace_invalid_chars(Some(&signature), true).unwrap_or_default();
        }
        "NO_NAME".to_string()
    }
}

impl DemangledObject for DemangledUnknown {
    fn base(&self) -> &DemangledObjectBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut DemangledObjectBase {
        &mut self.base
    }

    /// Mirrors the `getSignature(boolean)` override, which ignores `format` and answers the
    /// original demangled string.
    fn get_signature_formatted(&self, _format: bool) -> String {
        self.base.original_demangled.clone().unwrap_or_default()
    }
}

impl_demangled_via_base!(
    DemangledUnknown,
    |this: &DemangledUnknown| this.name_or_signature(),
    |this: &DemangledUnknown| this.name_or_signature()
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demangler::demangled::Demangled;

    #[test]
    fn signature_is_the_original_demangled_text() {
        let u = DemangledUnknown::new("?x", Some("the original".to_string()), Some("nm"));
        assert_eq!(DemangledObject::get_signature_formatted(&u, true), "the original");
        assert_eq!(Demangled::get_signature(&u), "the original");
        assert_eq!(u.get_original_demangled(), "the original");
        assert_eq!(u.get_mangled_string(), "?x");
    }

    #[test]
    fn a_named_item_answers_its_name() {
        let u = DemangledUnknown::new("?x", Some("orig".to_string()), Some("a b"));
        assert_eq!(Demangled::get_name(&u), "a_b");
    }

    #[test]
    fn a_nameless_item_answers_its_signature_made_symbol_safe() {
        let u = DemangledUnknown::new("?x", Some("`vtable' for x".to_string()), None);
        let name = Demangled::get_name(&u);
        assert!(!name.is_empty());
        assert!(!name.contains(' '), "{name}");
    }

    #[test]
    fn an_item_with_neither_name_nor_text_is_no_name() {
        let u = DemangledUnknown::new("?x", None, None);
        assert_eq!(Demangled::get_name(&u), "NO_NAME");
        let blank = DemangledUnknown::new("?x", Some(String::new()), Some(""));
        assert_eq!(Demangled::get_name(&blank), "NO_NAME");
    }

    #[test]
    fn namespace_round_trips() {
        let mut u = DemangledUnknown::new("?x", None, Some("n"));
        u.set_namespace(Some(Box::new(crate::demangler::demangled_namespace_node::DemangledNamespaceNode::new(
            "m", "o", "ns",
        ))));
        assert_eq!(u.get_namespace().map(|n| n.get_name()), Some("ns".to_string()));
    }
}
