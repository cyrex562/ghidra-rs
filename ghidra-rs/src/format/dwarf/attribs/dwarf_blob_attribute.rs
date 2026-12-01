//! Port of `ghidra.app.util.bin.format.dwarf.attribs.DWARFBlobAttribute`.

use std::fmt;

use crate::format::dwarf::attribs::dwarf_attribute_def::DWARFAttributeDef;
use crate::format::dwarf::attribs::dwarf_attribute_value::DWARFAttributeValue;
use crate::format::seam_stubs::DWARFCompilationUnit;

/// DWARF byte array attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DWARFBlobAttribute {
    bytes: Vec<u8>,
}

impl DWARFBlobAttribute {
    /// `DWARFBlobAttribute(byte[])`.
    pub fn new(bytes: Vec<u8>) -> Self {
        DWARFBlobAttribute { bytes }
    }

    /// `getBytes()`.
    pub fn get_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// `getLength()`.
    pub fn get_length(&self) -> i32 {
        self.bytes.len() as i32
    }

    /// The bytes as the two-digit hex text `NumericUtilities.convertBytesToString(bytes, " ")`
    /// writes.
    fn hex(&self) -> String {
        self.bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
    }
}

impl DWARFAttributeValue for DWARFBlobAttribute {
    fn get_value_string(&self, _cu: &dyn DWARFCompilationUnit, _def: &dyn DWARFAttributeDef) -> String {
        format!("[{}]{}", self.bytes.len(), self.hex())
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl fmt::Display for DWARFBlobAttribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}]{}", self.bytes.len(), self.hex())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_blob_prints_its_length_and_bytes() {
        let blob = DWARFBlobAttribute::new(vec![0x91, 0x6c]);
        assert_eq!(blob.get_length(), 2);
        assert_eq!(blob.get_bytes(), &[0x91, 0x6c]);
        assert_eq!(blob.to_string(), "[2]91 6c");
    }
}
