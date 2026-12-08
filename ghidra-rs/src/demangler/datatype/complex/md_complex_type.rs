//! Complex (user-defined) types: `MDComplexType` and its subclasses `MDClassType`,
//! `MDStructType`, `MDUnionType`, `MDCoclassType`, `MDCointerfaceType` and `MDEnumType`.
//!
//! The subclasses differ only by the tag keyword they print (and `MDEnumType`'s parsed
//! underlying-type code), so they are one [`Complex`] payload with a [`ComplexTag`].

use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang::{insert_string, MdMang};
use crate::demangler::md_parsable_item::*;

impl MdMang {
    /// `new MDComplexType(dmang, startIndexOffset)` and subclasses.
    pub(crate) fn new_complex_type(
        &mut self,
        tag: ComplexTag,
        class_name: &'static str,
        start_index_offset: usize,
    ) -> ItemId {
        let qualified_name = self.new_qualified_name();
        self.new_data_type_node(
            class_name,
            start_index_offset,
            DataKind::Complex(Complex {
                tag,
                qualified_name,
                enum_type_name: String::new(),
                underlying_type_name: String::new(),
                underlying_full_type_name: String::new(),
            }),
            None,
        )
    }

    /// `MDComplexType.getNamespace()`.
    pub(crate) fn complex_type_namespace(&self, id: ItemId) -> Option<ItemId> {
        match &self.data(id).kind {
            DataKind::Complex(c) => Some(c.qualified_name),
            _ => None,
        }
    }

    /// `MDEnumType.getUnderlyingTypeName()` / `getUnderlyingFullTypeName()`.
    pub(crate) fn enum_underlying_type_names(&self, id: ItemId) -> Option<(String, String)> {
        match &self.data(id).kind {
            DataKind::Complex(c) if c.tag == ComplexTag::Enum => {
                Some((c.underlying_type_name.clone(), c.underlying_full_type_name.clone()))
            }
            _ => None,
        }
    }

    /// `MDComplexType.parseInternal` (and `MDEnumType.parseInternal`).
    pub(crate) fn parse_complex_type(&mut self, id: ItemId) -> MdResult<()> {
        let (tag, qn) = match &self.data(id).kind {
            DataKind::Complex(c) => (c.tag, c.qualified_name),
            _ => return Ok(()),
        };
        if tag == ComplexTag::Enum {
            let code = self.get_and_increment();
            let (enum_name, underlying, full) = match code {
                '0' => ("enum char", "char", "char"),
                '1' => ("enum unsigned char", "char", "unsigned char"),
                '2' => ("enum short", "short", "short"),
                '3' => ("enum unsigned short", "short", "unsigned short"),
                '4' => ("enum", "int", "int"),
                '5' => ("enum unsigned int", "int", "unsigned int"),
                '6' => ("enum long", "long", "long"),
                '7' => ("enum unsigned long", "long", "unsigned long"),
                _ => return Err(MdException::new(format!("Enum code not expected: {code}"))),
            };
            if let DataKind::Complex(c) = &mut self.data_mut(id).kind {
                c.enum_type_name = enum_name.to_string();
                c.underlying_type_name = underlying.to_string();
                c.underlying_full_type_name = full.to_string();
            }
            self.parse_info_push_pop(1, enum_name);
        }
        self.parse(qn)
    }

    /// `MDComplexType.insert` / `insertAsArg`.
    pub(crate) fn insert_complex_type(&mut self, id: ItemId, c: &Complex, sb: &mut String, as_arg: bool) {
        if !sb.is_empty() && sb.chars().next() != Some(' ') {
            insert_string(sb, " ");
        }
        self.insert(c.qualified_name, sb);
        if !as_arg || self.get_output_options().apply_udt_argument_type_tag() {
            self.data_type_base_insert(id, sb);
        }
    }
}
