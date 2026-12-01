//! Port of `ghidra.app.util.bin.format.dwarf.attribs.DWARFNumericAttribute` and of its subclass
//! `DWARFIndirectAttribute`.
//!
//! # Rust shape
//!
//! `DWARFIndirectAttribute` extends `DWARFNumericAttribute` (its value is an index into a lookup
//! table rather than the final value), and Java call sites test for it with
//! `instanceof DWARFNumericAttribute`, so an indirect value has to be found by a lookup of the
//! numeric type. Rust has no inheritance; the subclass is the same struct with its `indirect`
//! flag set, built by [`DWARFIndirectAttribute::new`]. Only
//! [`get_value_string`](DWARFAttributeValue::get_value_string) and `Display` (Java's `toString`)
//! differ between the two.

use std::fmt;

use crate::format::dwarf::attribs::dwarf_attribute_class::DWARFAttributeClass;
use crate::format::dwarf::attribs::dwarf_attribute_def::DWARFAttributeDef;
use crate::format::dwarf::attribs::dwarf_attribute_value::DWARFAttributeValue;
use crate::format::dwarf::sectionprovider::dwarf_section_id::DWARFSectionId;
use crate::format::seam_stubs::DWARFCompilationUnit;
use crate::program::model::scalar::scalar::Scalar;

/// DWARF numeric attribute.
#[derive(Debug, Clone, Copy)]
pub struct DWARFNumericAttribute {
    value: Scalar,
    ambiguous: bool,
    indirect: bool,
}

impl DWARFNumericAttribute {
    /// Creates a new numeric value, using 64 bits and marked as signed.
    pub fn new(value: i64) -> Self {
        Self::with_ambiguous_signedness(64, value, true, false)
    }

    /// Creates a new numeric value, using the specific bit length and value. `bit_length` is
    /// 1..=64, or 0 if the value is also 0; any bits set above it are ignored.
    pub fn with_bit_length(bit_length: i32, value: i64, signed: bool) -> Self {
        Self::with_ambiguous_signedness(bit_length, value, signed, false)
    }

    /// As [`Self::with_bit_length`], with `ambiguous` marking a value whose signedness is up to
    /// the user of the value (the `signed` argument is not to be trusted).
    pub fn with_ambiguous_signedness(bit_length: i32, value: i64, signed: bool, ambiguous: bool) -> Self {
        DWARFNumericAttribute {
            value: Scalar::new_with_signedness(bit_length as u8, value, signed),
            ambiguous,
            indirect: false,
        }
    }

    /// Whether this value's signedness is up to the user of the value (`true`) or was determined
    /// when the value was constructed (`false`).
    pub fn is_ambiguous_signedness(&self) -> bool {
        self.ambiguous
    }

    /// The value, forcing the signedness of ambiguous values using `signedness_hint` (`true` to
    /// default to a signed value).
    pub fn get_value_with_signedness_hint(&self, signedness_hint: bool) -> i64 {
        self.value.get_value_with(if self.ambiguous { signedness_hint } else { self.value.is_signed() })
    }

    /// Whether the highest bit of the value is set.
    pub fn is_highbit_set(&self) -> bool {
        self.value.bit_length() > 0 && self.value.test_bit(self.value.bit_length() as u32 - 1)
    }

    /// `getValue()`: the value in its constructed signedness.
    pub fn get_value(&self) -> i64 {
        self.value.get_value()
    }

    /// `getUnsignedValue()`: the value zero-extended; a 64 bit value with its top bit set comes
    /// back as the negative `long` that has the same bits, as in Java.
    pub fn get_unsigned_value(&self) -> i64 {
        self.value.get_unsigned_value() as i64
    }

    /// `getUnsignedIntExact()`.
    ///
    /// # Errors
    /// `InvalidData` when the unsigned value is not in `0..=i32::MAX`.
    pub fn get_unsigned_int_exact(&self) -> std::io::Result<i32> {
        let x = self.get_unsigned_value();
        if x < 0 || x > i32::MAX as i64 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Value out of range for positive java 32 bit unsigned int: {x} [0x{x:x}]"),
            ));
        }
        Ok(x as i32)
    }

    /// Whether this value is an index into a lookup table (`DWARFIndirectAttribute`).
    pub fn is_indirect(&self) -> bool {
        self.indirect
    }

    /// `DWARFIndirectAttribute.getIndex()`: the value as a table index.
    ///
    /// # Errors
    /// As [`Self::get_unsigned_int_exact`].
    pub fn get_index(&self) -> std::io::Result<i32> {
        self.get_unsigned_int_exact()
    }

    /// `toElementLocationString`.
    pub fn to_element_location_string(
        element_type: &str,
        section_name: &str,
        index: i32,
        offset: i64,
        ver: i16,
    ) -> String {
        let index_str = if index >= 0 { format!(" (idx {index})") } else { String::new() };
        format!("{element_type} v{ver} {section_name}:{offset:x}{index_str}")
    }

    fn plain_string(&self) -> String {
        let or_str = if self.ambiguous && self.is_highbit_set() {
            format!(" or {}", self.value.get_value_with(!self.value.is_signed()))
        } else {
            String::new()
        };
        format!(
            "{}{} [{}]",
            self.get_value(),
            or_str,
            self.value.to_string_formatted(16, true, false, "", "")
        )
    }

    fn plain_value_string(&self, cu: &dyn DWARFCompilationUnit, def: &dyn DWARFAttributeDef) -> String {
        let ver = cu.get_dwarf_version();
        let form = def.get_attribute_form();
        let unsigned = self.get_unsigned_value();
        if form.is_class(DWARFAttributeClass::Address) {
            return format!("addr v{ver} 0x{unsigned:x}");
        }
        if form.is_class(DWARFAttributeClass::RngList) {
            let section = if ver < 5 { DWARFSectionId::DebugRanges } else { DWARFSectionId::DebugRnglists };
            return format!(
                "{} offset: {unsigned}",
                Self::to_element_location_string("rnglist", section.section_name(), -1, unsigned, ver)
            );
        }
        if form.is_class(DWARFAttributeClass::LocList) {
            let section = if ver < 5 { DWARFSectionId::DebugLoc } else { DWARFSectionId::DebugLoclists };
            return Self::to_element_location_string("loclist", section.section_name(), -1, unsigned, ver);
        }
        self.plain_string()
    }
}

impl DWARFAttributeValue for DWARFNumericAttribute {
    fn get_value_string(&self, cu: &dyn DWARFCompilationUnit, def: &dyn DWARFAttributeDef) -> String {
        if !self.indirect {
            return self.plain_value_string(cu, def);
        }
        let form = def.get_attribute_form();
        if let Ok(index) = self.get_index() {
            if let Some(container) = cu.get_die_container() {
                if let Ok(offset) = container.get_offset_of_indexed_element(form, index, cu) {
                    let ver = cu.get_dwarf_version();
                    if form.is_class(DWARFAttributeClass::Address) {
                        return format!("addr v{ver} 0x{offset:x} (idx {index})");
                    } else if form.is_class(DWARFAttributeClass::RngList) {
                        return Self::to_element_location_string(
                            "rnglist",
                            DWARFSectionId::DebugRnglists.section_name(),
                            index,
                            offset,
                            ver,
                        );
                    } else if form.is_class(DWARFAttributeClass::LocList) {
                        return Self::to_element_location_string(
                            "loclist",
                            DWARFSectionId::DebugLoclists.section_name(),
                            index,
                            offset,
                            ver,
                        );
                    } else if form.is_class(DWARFAttributeClass::String) {
                        return Self::to_element_location_string("string", "string_list_???", index, offset, ver);
                    }
                }
            }
        }
        self.plain_value_string(cu, def)
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl fmt::Display for DWARFNumericAttribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.indirect {
            write!(f, "indirect {}", self.plain_string())
        } else {
            f.write_str(&self.plain_string())
        }
    }
}

/// `DWARFIndirectAttribute`: a numeric attribute value that is an index into a lookup table. See
/// the module docs for why this is a constructor of [`DWARFNumericAttribute`].
pub struct DWARFIndirectAttribute;

impl DWARFIndirectAttribute {
    /// `DWARFIndirectAttribute(long index)`.
    pub fn new(index: i64) -> DWARFNumericAttribute {
        DWARFNumericAttribute { indirect: true, ..DWARFNumericAttribute::new(index) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_masked_to_their_bit_length_and_keep_their_signedness() {
        let unsigned = DWARFNumericAttribute::with_bit_length(8, 0xff, false);
        assert_eq!(unsigned.get_value(), 255);
        assert_eq!(unsigned.get_unsigned_value(), 255);
        let signed = DWARFNumericAttribute::with_bit_length(8, 0xff, true);
        assert_eq!(signed.get_value(), -1);
        assert_eq!(signed.get_unsigned_value(), 255);
        let wide = DWARFNumericAttribute::with_bit_length(64, -1, false);
        assert_eq!(wide.get_unsigned_value(), -1);
        assert_eq!(wide.get_value(), -1);
    }

    #[test]
    fn ambiguous_values_take_the_callers_signedness_hint() {
        let v = DWARFNumericAttribute::with_ambiguous_signedness(16, 0xffff, true, true);
        assert!(v.is_ambiguous_signedness());
        assert!(v.is_highbit_set());
        assert_eq!(v.get_value_with_signedness_hint(true), -1);
        assert_eq!(v.get_value_with_signedness_hint(false), 0xffff);
        let fixed = DWARFNumericAttribute::with_bit_length(16, 0xffff, true);
        assert_eq!(fixed.get_value_with_signedness_hint(false), -1);
    }

    #[test]
    fn unsigned_int_exact_rejects_values_outside_the_positive_int_range() {
        assert_eq!(DWARFNumericAttribute::new(7).get_unsigned_int_exact().unwrap(), 7);
        assert!(DWARFNumericAttribute::new(-1).get_unsigned_int_exact().is_err());
        assert!(DWARFNumericAttribute::with_bit_length(64, 1 << 31, false).get_unsigned_int_exact().is_err());
        assert_eq!(DWARFNumericAttribute::with_bit_length(64, i32::MAX as i64, false).get_index().unwrap(), i32::MAX);
    }

    #[test]
    fn indirect_values_are_numeric_values_flagged_as_indirect() {
        let v = DWARFIndirectAttribute::new(3);
        assert!(v.is_indirect());
        assert_eq!(v.get_index().unwrap(), 3);
        assert!(!DWARFNumericAttribute::new(3).is_indirect());
        assert_eq!(v.to_string(), format!("indirect {}", DWARFNumericAttribute::new(3)));
    }

    #[test]
    fn display_shows_the_value_and_its_hex_form() {
        assert_eq!(DWARFNumericAttribute::with_bit_length(32, 255, false).to_string(), "255 [000000ff]");
        let ambiguous = DWARFNumericAttribute::with_ambiguous_signedness(8, 0xf0, true, true);
        assert!(ambiguous.to_string().starts_with("-16 or 240"), "{ambiguous}");
    }

    #[test]
    fn element_location_strings_carry_the_index_only_when_there_is_one() {
        assert_eq!(
            DWARFNumericAttribute::to_element_location_string("rnglist", "debug_rnglists", -1, 0x20, 5),
            "rnglist v5 debug_rnglists:20"
        );
        assert_eq!(
            DWARFNumericAttribute::to_element_location_string("string", "s", 4, 0x20, 5),
            "string v5 s:20 (idx 4)"
        );
    }
}
