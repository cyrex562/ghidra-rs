//! Port of `ghidra.app.util.demangler.DemangledNamespaceNode`: a plain namespace node that is not
//! a type or a method.

use crate::demangler::demangled::Demangled;
use crate::demangler::seam_stubs::strip_superfluous_signature_spaces;
use crate::program::model::symbol::namespace::DELIMITER;

/// A plain namespace node that is not a type or method.
///
/// Mirrors `DemangledNamespaceNode`.
pub struct DemangledNamespaceNode {
    // The intention is for `mangled` to be as refined a part of a larger mangled string as
    // possible, but it is up to the user to know if they can pass that more refined string or if
    // they just have to pass a bigger piece.
    mangled: String,
    original_demangled: String,
    demangled_name: String,
    /// The 'safe' name.
    name: String,
    namespace: Option<Box<dyn Demangled>>,
}

impl DemangledNamespaceNode {
    /// `mangled` is as refined a piece of the (larger) original mangled stream as the user can
    /// provide, though many times the larger piece is all that the user can provide;
    /// `original_demangled` is the original demangled string to match the mangled string with
    /// the same caveats; `name` is the name of the namespace node.
    ///
    /// Mirrors `DemangledNamespaceNode(String, String, String)`.
    ///
    /// # Panics
    /// If `name` is blank (the `IllegalArgumentException` of `setName`).
    pub fn new(mangled: impl Into<String>, original_demangled: impl Into<String>, name: &str) -> Self {
        let mut node = DemangledNamespaceNode {
            mangled: mangled.into(),
            original_demangled: original_demangled.into(),
            demangled_name: String::new(),
            name: String::new(),
            namespace: None,
        };
        Demangled::set_name(&mut node, name);
        node
    }

    /// Mirrors the private `getName(boolean includeNamespace)`.
    fn name_with(&self, include_namespace: bool) -> String {
        let mut builder = String::new();
        if include_namespace {
            if let Some(namespace) = &self.namespace {
                builder.push_str(&namespace.get_namespace_string());
                builder.push_str(DELIMITER);
            }
        }
        builder.push_str(&self.demangled_name);
        builder
    }
}

impl Demangled for DemangledNamespaceNode {
    /// Mirrors `setName(String)`.
    ///
    /// # Panics
    /// If `name` is blank (`IllegalArgumentException` in Java).
    fn set_name(&mut self, name: &str) {
        if name.trim().is_empty() {
            panic!("Name cannot be blank");
        }
        self.demangled_name = name.to_string();
        self.name = strip_superfluous_signature_spaces(name).replace(' ', "_");
    }

    fn get_name(&self) -> String {
        self.name.clone()
    }

    fn get_mangled_string(&self) -> String {
        self.mangled.clone()
    }

    fn get_original_demangled(&self) -> String {
        self.original_demangled.clone()
    }

    fn get_demangled_name(&self) -> String {
        self.demangled_name.clone()
    }

    fn set_namespace(&mut self, namespace: Option<Box<dyn Demangled>>) {
        self.namespace = namespace;
    }

    fn get_namespace(&self) -> Option<&dyn Demangled> {
        self.namespace.as_deref()
    }

    fn get_namespace_mut(&mut self) -> Option<&mut (dyn Demangled + 'static)> {
        self.namespace.as_deref_mut()
    }

    fn get_namespace_string(&self) -> String {
        self.name_with(true)
    }

    fn get_namespace_name(&self) -> String {
        self.name.clone()
    }

    fn get_signature(&self) -> String {
        self.get_namespace_name()
    }
}

impl std::fmt::Display for DemangledNamespaceNode {
    /// Mirrors `toString()`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.get_namespace_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_is_made_safe_but_the_demangled_name_is_kept() {
        let node = DemangledNamespaceNode::new("?x@@", "orig", "`anonymous namespace'");
        assert_eq!(node.get_demangled_name(), "`anonymous namespace'");
        assert_eq!(node.get_name(), "`anonymous_namespace'");
        assert_eq!(node.get_namespace_name(), "`anonymous_namespace'");
        assert_eq!(node.get_signature(), "`anonymous_namespace'");
        assert_eq!(node.get_mangled_string(), "?x@@");
        assert_eq!(node.get_original_demangled(), "orig");
    }

    #[test]
    fn superfluous_signature_spaces_are_stripped_from_the_safe_name() {
        let node = DemangledNamespaceNode::new("m", "o", "f(int , char *)");
        assert_eq!(node.get_name(), "f(int_,char*)");
        assert_eq!(node.get_demangled_name(), "f(int , char *)");
    }

    #[test]
    fn namespace_string_walks_the_parent_chain_with_the_delimiter() {
        let mut inner = DemangledNamespaceNode::new("m", "o", "inner");
        let mut mid = DemangledNamespaceNode::new("m", "o", "mid");
        mid.set_namespace(Some(Box::new(DemangledNamespaceNode::new("m", "o", "outer"))));
        inner.set_namespace(Some(Box::new(mid)));
        assert_eq!(inner.get_namespace_string(), "outer::mid::inner");
        assert_eq!(inner.to_string(), "outer::mid::inner");
        assert_eq!(inner.get_namespace().map(|n| n.get_name()), Some("mid".to_string()));
    }

    #[test]
    fn set_name_replaces_both_names() {
        let mut node = DemangledNamespaceNode::new("m", "o", "a b");
        node.set_name("c d");
        assert_eq!(node.get_name(), "c_d");
        assert_eq!(node.get_demangled_name(), "c d");
    }

    #[test]
    #[should_panic(expected = "Name cannot be blank")]
    fn a_blank_name_is_rejected() {
        let _ = DemangledNamespaceNode::new("m", "o", "  ");
    }

    #[test]
    fn mutable_namespace_access_reaches_the_parent() {
        let mut node = DemangledNamespaceNode::new("m", "o", "n");
        node.set_namespace(Some(Box::new(DemangledNamespaceNode::new("m", "o", "p"))));
        node.get_namespace_mut().expect("namespace").set_name("q");
        assert_eq!(node.get_namespace_string(), "q::n");
    }
}
