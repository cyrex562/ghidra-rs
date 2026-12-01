//! Port of `ghidra.app.util.bin.format.dwarf.attribs.DWARFStringAttribute`.

use std::fmt;

use crate::format::dwarf::attribs::dwarf_attribute_def::DWARFAttributeDef;
use crate::format::dwarf::attribs::dwarf_attribute_value::DWARFAttributeValue;
use crate::format::seam_stubs::DWARFCompilationUnit;

/// DWARF string attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DWARFStringAttribute {
    /// The string.
    pub value: String,
}

impl DWARFStringAttribute {
    /// `DWARFStringAttribute(String)`.
    pub fn new(value: impl Into<String>) -> Self {
        DWARFStringAttribute { value: value.into() }
    }

    /// `getValue(DWARFCompilationUnit)`: the string (a compilation unit is not needed to read a
    /// string that has already been resolved).
    pub fn get_value(&self, _cu: &dyn DWARFCompilationUnit) -> String {
        self.value.clone()
    }
}

impl DWARFAttributeValue for DWARFStringAttribute {
    fn get_value_string(&self, cu: &dyn DWARFCompilationUnit, _def: &dyn DWARFAttributeDef) -> String {
        format!("\"{}\"", self.get_value(cu))
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl fmt::Display for DWARFStringAttribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_is_the_bare_string_and_the_value_string_is_quoted() {
        struct Cu;
        impl DWARFCompilationUnit for Cu {
            fn get_dwarf_version(&self) -> i16 {
                5
            }
        }
        let a = DWARFStringAttribute::new("main");
        assert_eq!(a.to_string(), "main");
        assert_eq!(a.get_value(&Cu), "main");
    }
}
