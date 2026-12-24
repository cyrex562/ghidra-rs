//! The attributes of a field of a class: access and property.
//!
//! Port of `ghidra.app.util.pdb.classtype.ClassFieldAttributes`.
//!
//! # Rust shape
//!
//! Java keeps one shared instance for each pair of access and property; the pair is a `Copy` value here, equal when
//! its two parts are. The PDB's `ClassFieldMsAttributes` (a field list entry's `u16`) is read by
//! [`ClassFieldAttributes::convert`] as that class parses it.

use std::fmt;

use super::access::Access;
use super::property::Property;

/// The access and property of a field of a class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClassFieldAttributes {
    access: Access,
    property: Property,
}

impl ClassFieldAttributes {
    /// Attributes that are not known (`UNKNOWN`).
    pub const UNKNOWN: ClassFieldAttributes = ClassFieldAttributes { access: Access::Unknown, property: Property::Unknown };

    /// Attributes with neither (`BLANK`).
    pub const BLANK: ClassFieldAttributes = ClassFieldAttributes { access: Access::Blank, property: Property::Blank };

    /// The attributes of an access and a property (`get`).
    pub fn get(access: Access, property: Property) -> Self {
        ClassFieldAttributes { access, property }
    }

    /// The attributes a PDB field list entry's attribute bits (`ClassFieldMsAttributes`) give; a blank access
    /// is `default_access` (`convert`). The properties `INTRO` and `INTRO_PURE` are `Virtual` for now.
    pub fn convert(ms_attributes: u16, default_access: Access) -> Self {
        let access = match ms_attributes & 0x0003 {
            3 => Access::Public,
            2 => Access::Protected,
            1 => Access::Private,
            0 => default_access,
            _ => Access::Unknown,
        };
        let property = match (ms_attributes >> 2) & 0x0007 {
            1 | 4 | 6 => Property::Virtual,
            2 => Property::Static,
            3 => Property::Friend,
            0 => Property::Blank,
            _ => Property::Unknown,
        };
        Self::get(access, property)
    }

    /// The access (`getAccess`).
    pub fn access(&self) -> Access {
        self.access
    }

    /// The property (`getProperty`).
    pub fn property(&self) -> Property {
        self.property
    }

    /// Appends the attributes as text (`emit`): each of access and property that is more than blank, then a space.
    pub fn emit(&self, builder: &mut String) {
        if self.access.value() > Access::Blank.value() {
            builder.push_str(self.access.label());
            builder.push(' ');
        }
        if self.property.value() > Property::Blank.value() {
            builder.push_str(self.property.label());
            builder.push(' ');
        }
    }
}

impl fmt::Display for ClassFieldAttributes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut text = String::new();
        self.emit(&mut text);
        f.write_str(&text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_unknown_and_blank_attributes_print_as_nothing_and_a_known_pair_prints_both() {
        assert_eq!(ClassFieldAttributes::UNKNOWN.to_string(), "");
        assert_eq!(ClassFieldAttributes::BLANK.to_string(), "");
        assert_eq!(ClassFieldAttributes::get(Access::Public, Property::Static).to_string(), "public static ");
        assert_eq!(ClassFieldAttributes::get(Access::Private, Property::Blank).to_string(), "private ");
    }

    #[test]
    fn the_ms_attribute_bits_give_access_and_property() {
        // access in bits 0-1 (1 private, 2 protected, 3 public), property in bits 2-4 (1 virtual, 2 static, ...)
        assert_eq!(ClassFieldAttributes::convert(0b00_011, Access::Private), ClassFieldAttributes::get(Access::Public, Property::Blank));
        assert_eq!(ClassFieldAttributes::convert(0b010_01, Access::Public), ClassFieldAttributes::get(Access::Private, Property::Static));
        // a blank access is the default; INTRO is virtual
        assert_eq!(ClassFieldAttributes::convert(0b100_00, Access::Protected), ClassFieldAttributes::get(Access::Protected, Property::Virtual));
        assert_eq!(ClassFieldAttributes::convert(0b111_00, Access::Public).property(), Property::Unknown);
        assert_eq!(ClassFieldAttributes::convert(0b110_10, Access::Public).property(), Property::Virtual);
    }
}
