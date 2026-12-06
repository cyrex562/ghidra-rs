//! Port of `ghidra.app.util.demangler.DemangledString` (Ghidra 12.2 release): a demangled string
//! (the name a `typeinfo name for` symbol or a string-literal template object stands for).

use crate::demangler::demangle_exception::DemangledException;
use crate::demangler::demangled::Demangled;
use crate::demangler::demangled_object::{impl_demangled_via_base, DemangledObject, DemangledObjectBase};
use crate::demangler::demangler_options::DemanglerOptions;
use crate::program::model::address::Address;
use crate::app::cmd::data::CreateStringCmd;
use crate::program::model::listing::Program;
use crate::program::model::symbol::{Symbol, SymbolTable, SymbolType};
use crate::util::task::TaskMonitor;
use crate::util::Msg;

/// A demangled string.
///
/// Mirrors `DemangledString`.
pub struct DemangledString {
    pub(crate) base: DemangledObjectBase,
    string: String,
    length: i32,
    unicode: bool,
}

impl DemangledString {
    /// Constructs a demangled string.
    ///
    /// `string` is the text associated with this object, used to establish the label and plate
    /// comment (`None`: the name is the symbol name); `length` is the length of the string or -1
    /// (the data type applied assumes a null terminated string); `unicode` is true for a Unicode
    /// string.
    ///
    /// Mirrors `DemangledString(String, String, String, String, int, boolean)`.
    pub fn new(
        mangled: impl Into<String>,
        original_demangled: impl Into<String>,
        name: &str,
        string: Option<&str>,
        length: i32,
        unicode: bool,
    ) -> Self {
        let mut base = DemangledObjectBase::new(mangled, Some(original_demangled.into()));
        base.set_name(Some(name));
        DemangledString { base, string: string.unwrap_or_default().to_string(), length, unicode }
    }

    /// The demangled string. Mirrors `getString()`.
    pub fn get_string(&self) -> &str {
        &self.string
    }

    /// The length in bytes of the demangled string. Mirrors `getLength()`.
    pub fn get_length(&self) -> i32 {
        self.length
    }

    /// Whether the demangled string is unicode. Mirrors `isUnicode()`.
    pub fn is_unicode(&self) -> bool {
        self.unicode
    }

    /// Mirrors `buildStringLabel()`.
    fn build_string_label(&self) -> String {
        if self.base.special_prefix.is_some() {
            // a 'special prefix' implies that the author wishes to apply the string exactly as-is
            return self.get_name();
        }
        // build string label consistent with dynamic label formatting
        let mut label = String::with_capacity(self.string.len());
        for c in self.string.chars() {
            if is_displayable(c) && c != ' ' {
                label.push(c);
            } else {
                label.push('_');
            }
        }
        let prefix = if self.unicode { "u_" } else { "s_" };
        format!("{prefix}{label}")
    }
}

/// `StringUtilities.isDisplayable(char)`: a character the listing can show (not a control or
/// unassigned character).
fn is_displayable(c: char) -> bool {
    !c.is_control() && c != '\u{fffd}' && (c as u32) >= 0x20
}

impl DemangledObject for DemangledString {
    fn base(&self) -> &DemangledObjectBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut DemangledObjectBase {
        &mut self.base
    }

    fn get_signature_formatted(&self, _format: bool) -> String {
        let mut buffer = String::new();
        if let Some(prefix) = &self.base.special_prefix {
            buffer.push_str(prefix);
        }
        buffer.push_str(&self.string);
        buffer
    }

    fn apply_to(
        &self,
        program: &mut dyn Program,
        address: &Address,
        _options: &DemanglerOptions,
        _monitor: &dyn TaskMonitor,
    ) -> Result<bool, DemangledException> {
        let program: &dyn Program = program;
        let label = self.build_string_label();
        let has_label = program
            .get_symbol_table()
            .and_then(|symbols| symbols.get_symbols(address).ok())
            .is_some_and(|symbols| symbols.iter().any(|s| s.get_name() == label));
        if has_label {
            return Ok(true); // This string has already been applied
        }

        if !self.apply_base_to(program, address)? {
            return Ok(false);
        }

        let primary = program.get_symbol_table().and_then(|symbols| symbols.get_primary_symbol(address).ok().flatten());
        if primary.is_some_and(|s| s.get_symbol_type() == SymbolType::Function) {
            let message = format!("Failed to demangled string at {address} due to existing function");
            Msg::error("DemangledString", &message);
            return Err(DemangledException::from_message(message));
        }

        // CreateStringCmd(address, -1, isUnicode()): a null terminated string; a failure is not
        // reported, as Java ignores the command's result
        let _ = CreateStringCmd::with_unicode(address.clone(), -1, self.is_unicode()).apply_to_program(program);
        let demangled_symbol = self
            .base
            .apply_demangled_name(Some(&label), address, self.base.is_primary, false, program)
            .map_err(DemangledException::from_cause)?;
        Ok(demangled_symbol.is_some())
    }
}

impl_demangled_via_base!(DemangledString);

impl std::fmt::Display for DemangledString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.get_signature_formatted(false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_signature_is_the_prefix_and_the_string() {
        let mut s = DemangledString::new("_ZTS4Rect", "typeinfo name for Rect", "typeinfo-name", Some("Rect"), -1, false);
        assert_eq!(s.get_signature_formatted(false), "Rect");
        s.base.special_prefix = Some("typeinfo name for ".to_string());
        assert_eq!(s.get_signature_formatted(false), "typeinfo name for Rect");
        assert_eq!(s.get_string(), "Rect");
        assert_eq!(s.get_length(), -1);
        assert!(!s.is_unicode());
    }

    #[test]
    fn a_string_without_a_prefix_is_labelled_like_a_dynamic_string_label() {
        let s = DemangledString::new("m", "o", "name", Some("Hello World\t!"), -1, false);
        assert_eq!(s.build_string_label(), "s_Hello_World_!");
        let u = DemangledString::new("m", "o", "name", Some("hi"), -1, true);
        assert_eq!(u.build_string_label(), "u_hi");
    }

    #[test]
    fn a_special_prefix_applies_the_name_as_is() {
        let mut s = DemangledString::new("m", "o", "typeinfo-name", Some("Rect"), -1, false);
        s.base.special_prefix = Some("typeinfo name for ".to_string());
        assert_eq!(s.build_string_label(), "typeinfo-name");
    }
}
