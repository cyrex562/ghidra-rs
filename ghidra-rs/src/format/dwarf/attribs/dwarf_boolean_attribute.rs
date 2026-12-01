//! Port of `ghidra.app.util.bin.format.dwarf.attribs.DWARFBooleanAttribute`.

use std::fmt;

use crate::format::dwarf::attribs::dwarf_attribute_def::DWARFAttributeDef;
use crate::format::dwarf::attribs::dwarf_attribute_value::DWARFAttributeValue;
use crate::format::seam_stubs::DWARFCompilationUnit;

/// DWARF boolean attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DWARFBooleanAttribute {
    value: bool,
}

impl DWARFBooleanAttribute {
    /// `DWARFBooleanAttribute(boolean)`.
    pub fn new(value: bool) -> Self {
        DWARFBooleanAttribute { value }
    }

    /// `getValue()`.
    pub fn get_value(&self) -> bool {
        self.value
    }
}

impl DWARFAttributeValue for DWARFBooleanAttribute {
    fn get_value_string(&self, _cu: &dyn DWARFCompilationUnit, _def: &dyn DWARFAttributeDef) -> String {
        self.value.to_string()
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl fmt::Display for DWARFBooleanAttribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_boolean_prints_as_true_or_false() {
        assert_eq!(DWARFBooleanAttribute::new(true).to_string(), "true");
        assert!(!DWARFBooleanAttribute::new(false).get_value());
    }
}
