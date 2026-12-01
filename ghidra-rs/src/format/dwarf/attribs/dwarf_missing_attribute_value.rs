//! Port of `ghidra.app.util.bin.format.dwarf.attribs.DWARFMissingAttributeValue`: the value a DIE
//! substitutes when deserializing one of its attributes fails.

use std::fmt;

use crate::format::dwarf::attribs::dwarf_attribute_def::DWARFAttributeDef;
use crate::format::dwarf::attribs::dwarf_attribute_value::DWARFAttributeValue;
use crate::format::seam_stubs::DWARFCompilationUnit;

/// Placeholder value for an attribute that could not be read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DWARFMissingAttributeValue;

impl DWARFAttributeValue for DWARFMissingAttributeValue {
    fn get_value_string(&self, _cu: &dyn DWARFCompilationUnit, _def: &dyn DWARFAttributeDef) -> String {
        "<missing>".to_string()
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl fmt::Display for DWARFMissingAttributeValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<missing>")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_missing_value_prints_as_missing() {
        assert_eq!(DWARFMissingAttributeValue.to_string(), "<missing>");
    }
}
