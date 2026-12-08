//! Data types (`MDDataType` and its simple subclasses).
//!
//! `MDDataType` is the base of a large family. The simple built-in subclasses
//! (`MDCharDataType`, `MDShortDataType`, `MDIntDataType`, `MDLongDataType`, `MDFloatDataType`,
//! `MDDoubleDataType`, `MDLongDoubleDataType`, `MDVarArgsType`, `MDVoidDataType` and the
//! `datatype.extended` types `MDBoolDataType`, `MDChar8DataType`, `MDChar16DataType`,
//! `MDChar32DataType`, `MDWcharDataType`, `MDInt8DataType` .. `MDInt128DataType`,
//! `MDAutoDataType`, `MDDecltypeAutoDataType`, `MDAngleUnknownDataType`,
//! `MDUnknownVExtendedDataType`, `MDStdNullPtrType`, `MDExtendedType`) override nothing but
//! `getTypeName()`, so they are [`DataType`] nodes whose `type_name` is that literal (see
//! [`crate::demangler::md_parsable_item`] for the shape decision). The subclasses with their own
//! state or behaviour (`MDW64Type`, `MDCustomType`, `MDNamedUnspecifiedType`,
//! `MDEmptyParameterType`, `MDEndParameterType`, `MDArrayReferencedType`, `MDComplexType` family,
//! `MDModifierType` family) are [`DataKind`] variants.

use crate::demangler::md_exception::MdResult;
use crate::demangler::md_mang::{
    append_string, insert_spaced_string, insert_string, is_effectively_empty, MdMang,
};
use crate::demangler::md_parsable_item::*;

const UNSIGNED: &str = "unsigned ";
const SIGNED: &str = "signed ";

impl MdMang {
    /// Allocates a data-type node.
    pub(crate) fn new_data_type_node(
        &mut self,
        class_name: &'static str,
        start_index_offset: usize,
        kind: DataKind,
        type_name: Option<&str>,
    ) -> ItemId {
        self.alloc(
            class_name,
            start_index_offset,
            Item::Data(DataType {
                sign: Sign::Signed,
                type_name: type_name.map(|s| s.to_string()),
                name: String::new(),
                kind,
            }),
        )
    }

    /// A simple data type whose only distinguishing feature is its type name
    /// (`new MDIntDataType(dmang)` etc.); `start_index_offset` is 1 for `MDDataType` subclasses
    /// and 2 for `MDExtendedType` subclasses.
    pub(crate) fn new_simple_type(
        &mut self,
        class_name: &'static str,
        start_index_offset: usize,
        type_name: &str,
    ) -> ItemId {
        let kind = if start_index_offset == 1 { DataKind::Plain } else { DataKind::Extended };
        self.new_data_type_node(class_name, start_index_offset, kind, Some(type_name))
    }

    /// `new MDDataType(dmang)` (empty type name until set).
    pub(crate) fn new_plain_data_type(&mut self) -> ItemId {
        self.new_data_type_node("MDDataType", 1, DataKind::Plain, None)
    }

    /// `new MDVoidDataType(dmang)`.
    pub(crate) fn new_void_type(&mut self) -> ItemId {
        self.new_data_type_node("MDVoidDataType", 1, DataKind::Void { printable: true }, None)
    }

    pub(crate) fn data(&self, id: ItemId) -> &DataType {
        match self.item_of(id) {
            Item::Data(d) => d,
            _ => panic!("MdMang: item {id:?} is not an MDDataType"),
        }
    }

    pub(crate) fn data_mut(&mut self, id: ItemId) -> &mut DataType {
        match self.item_mut(id) {
            Item::Data(d) => d,
            _ => panic!("MdMang: item {id:?} is not an MDDataType"),
        }
    }

    /// `MDDataType.setSigned()`.
    pub(crate) fn data_type_set_signed(&mut self, id: ItemId) {
        self.data_mut(id).sign = Sign::SpecifiedSigned;
    }

    /// `MDDataType.setUnsigned()`.
    pub(crate) fn data_type_set_unsigned(&mut self, id: ItemId) {
        self.data_mut(id).sign = Sign::Unsigned;
    }

    /// `MDDataType.setTypeName`.
    pub(crate) fn data_type_set_type_name(&mut self, id: ItemId, name: &str) {
        self.data_mut(id).type_name = Some(name.to_string());
    }

    /// `instanceof MDModifierType`.
    pub(crate) fn is_modifier_type(&self, id: ItemId) -> bool {
        matches!(self.item_of(id), Item::Data(DataType { kind: DataKind::Modifier(_), .. }))
    }

    /// `instanceof MDComplexType`.
    pub(crate) fn is_complex_type(&self, id: ItemId) -> bool {
        matches!(self.item_of(id), Item::Data(DataType { kind: DataKind::Complex(_), .. }))
    }

    /// `instanceof MDExtendedType`.
    pub(crate) fn is_extended_type(&self, id: ItemId) -> bool {
        matches!(
            self.item_of(id),
            Item::Data(DataType {
                kind: DataKind::Extended
                    | DataKind::W64 { .. }
                    | DataKind::Custom { .. }
                    | DataKind::NamedUnspecified { .. }
                    | DataKind::EmptyParameter
                    | DataKind::EndParameter,
                ..
            })
        )
    }

    /// `instanceof MDVoidDataType`.
    pub(crate) fn is_void_type(&self, id: ItemId) -> bool {
        matches!(self.item_of(id), Item::Data(DataType { kind: DataKind::Void { .. }, .. }))
    }

    /// `instanceof MDFunctionType`.
    pub(crate) fn is_function_type(&self, id: ItemId) -> bool {
        matches!(self.item_of(id), Item::Function(_))
    }

    /// `MDDataType.getTypeName()` (virtual).
    pub(crate) fn data_type_name(&mut self, id: ItemId) -> String {
        let d = self.data(id).clone();
        match d.kind {
            DataKind::Plain | DataKind::Extended => d.type_name.unwrap_or_default(),
            DataKind::Void { printable } => {
                if printable {
                    "void".to_string()
                } else {
                    String::new()
                }
            }
            DataKind::W64 { .. } => "__w64".to_string(),
            DataKind::Custom { qualified_name } | DataKind::NamedUnspecified { qualified_name } => {
                match qualified_name {
                    Some(q) => self.to_string_of(q),
                    None => String::new(),
                }
            }
            DataKind::EmptyParameter => "_EMPTY_PARAMETER_TYPE_".to_string(),
            DataKind::EndParameter => "_END_PARAMETER_TYPE_".to_string(),
            DataKind::ArrayReferenced { .. } => String::new(),
            DataKind::Complex(c) => match c.tag {
                ComplexTag::Plain => String::new(),
                ComplexTag::Class => "class".to_string(),
                ComplexTag::Coclass => "coclass".to_string(),
                ComplexTag::Cointerface => "cointerface".to_string(),
                ComplexTag::Struct => "struct".to_string(),
                ComplexTag::Union => "union".to_string(),
                ComplexTag::Enum => c.enum_type_name,
            },
            DataKind::Modifier(_) => d.type_name.unwrap_or_default(),
        }
    }

    /// `MDDataType.insert` as written in the base class (type name and signedness).
    pub(crate) fn data_type_base_insert(&mut self, id: ItemId, sb: &mut String) {
        let name = self.data_type_name(id);
        if !name.is_empty() {
            if !sb.is_empty() {
                insert_string(sb, " ");
            }
            insert_string(sb, &name);
        }
        match self.data(id).sign {
            Sign::SpecifiedSigned => insert_spaced_string(sb, SIGNED),
            Sign::Unsigned => insert_spaced_string(sb, UNSIGNED),
            Sign::Signed => {}
        }
    }

    /// `MDDataType.insert` (virtual dispatch over the subclasses).
    pub(crate) fn insert_data_type(&mut self, id: ItemId, sb: &mut String) {
        let kind = self.data(id).kind.clone();
        match kind {
            DataKind::Complex(c) => self.insert_complex_type(id, &c, sb, false),
            DataKind::Modifier(_) => self.insert_modifier_type(id, sb, false),
            DataKind::ArrayReferenced { array_string, ref_type } => {
                if !is_effectively_empty(sb) {
                    insert_string(sb, "(");
                    append_string(sb, ")");
                }
                append_string(sb, &array_string);
                if let Some(r) = ref_type {
                    self.insert(r, sb);
                }
            }
            DataKind::W64 { inner } => {
                if let Some(i) = inner {
                    self.insert_data_type(i, sb);
                }
                self.data_type_base_insert(id, sb);
            }
            _ => self.data_type_base_insert(id, sb),
        }
    }

    /// `MDDataType.insertAsArg`.
    pub(crate) fn insert_data_type_as_arg(&mut self, id: ItemId, sb: &mut String) {
        let kind = self.data(id).kind.clone();
        match kind {
            DataKind::Complex(c) => self.insert_complex_type(id, &c, sb, true),
            DataKind::Modifier(_) => self.insert_modifier_type(id, sb, true),
            _ => self.insert_data_type(id, sb),
        }
    }

    /// Insert an arbitrary item that is known to be a data type *as an argument*; items that are
    /// not data types (cannot occur for argument lists) fall back to plain insertion.
    pub(crate) fn insert_as_arg(&mut self, id: ItemId, sb: &mut String) {
        if matches!(self.item_of(id), Item::Data(_)) {
            self.insert_data_type_as_arg(id, sb);
        } else {
            self.insert(id, sb);
        }
    }

    /// `MDDataType`'s `parseInternal` (virtual dispatch over the subclasses).
    pub(crate) fn parse_data_type_internal(&mut self, id: ItemId) -> MdResult<()> {
        let kind = self.data(id).kind.clone();
        match kind {
            DataKind::W64 { .. } => {
                let inner = self.parse_basic_data_type(false)?;
                self.parse(inner)?;
                if let DataKind::W64 { inner: slot } = &mut self.data_mut(id).kind {
                    *slot = Some(inner);
                }
                Ok(())
            }
            DataKind::Custom { .. } | DataKind::NamedUnspecified { .. } => {
                let qn = self.new_qualified_name();
                self.parse(qn)?;
                match &mut self.data_mut(id).kind {
                    DataKind::Custom { qualified_name } | DataKind::NamedUnspecified { qualified_name } => {
                        *qualified_name = Some(qn)
                    }
                    _ => {}
                }
                Ok(())
            }
            DataKind::ArrayReferenced { .. } => self.parse_array_referenced_type(id),
            DataKind::Complex(_) => self.parse_complex_type(id),
            DataKind::Modifier(_) => self.parse_modifier_type(id),
            _ => Ok(()),
        }
    }

    fn parse_array_referenced_type(&mut self, id: ItemId) -> MdResult<()> {
        if self.peek() == 'Y' {
            self.parse_info_push(0, "Array Property");
            self.increment();
            let n1 = self.new_encoded_number(false);
            self.parse(n1)?;
            let mut num = crate::demangler::md_encoded_number::big_int_value(&self.encoded_number_value(n1));
            let mut array_string = String::new();
            while num > 0 {
                num -= 1;
                let n2 = self.new_encoded_number(false);
                self.parse(n2)?;
                let text = self.to_string_of(n2);
                array_string.push('[');
                array_string.push_str(&text);
                array_string.push(']');
            }
            self.parse_info_pop();
            let r = self.parse_primary_data_type(false)?;
            self.parse(r)?;
            if let DataKind::ArrayReferenced { array_string: a, ref_type } = &mut self.data_mut(id).kind {
                *a = array_string;
                *ref_type = Some(r);
            }
        }
        Ok(())
    }

    /// `MDArrayReferencedType.getArrayString`.
    pub(crate) fn array_referenced_string(&self, id: ItemId) -> String {
        match &self.data(id).kind {
            DataKind::ArrayReferenced { array_string, .. } => array_string.clone(),
            _ => String::new(),
        }
    }

    /// `MDArrayReferencedType.getReferencedType`.
    pub(crate) fn array_referenced_type(&self, id: ItemId) -> Option<ItemId> {
        match &self.data(id).kind {
            DataKind::ArrayReferenced { ref_type, .. } => *ref_type,
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data_to_string(m: &mut MdMang, id: ItemId) -> String {
        m.to_string_of(id)
    }

    #[test]
    fn signedness_prefixes() {
        let mut m = MdMang::new();
        let c = m.new_simple_type("MDCharDataType", 1, "char");
        assert_eq!(data_to_string(&mut m, c), "char");
        m.data_type_set_unsigned(c);
        assert_eq!(data_to_string(&mut m, c), "unsigned char");
        let c2 = m.new_simple_type("MDCharDataType", 1, "char");
        m.data_type_set_signed(c2);
        assert_eq!(data_to_string(&mut m, c2), "signed char");
    }

    #[test]
    fn void_and_non_printing_void() {
        let mut m = MdMang::new();
        let v = m.new_void_type();
        assert_eq!(data_to_string(&mut m, v), "void");
        if let DataKind::Void { printable } = &mut m.data_mut(v).kind {
            *printable = false;
        }
        assert_eq!(data_to_string(&mut m, v), "");
    }
}
