//! A program's data-types as the decompiler is told of them: `PcodeDataTypeManager.encodeType`,
//! `encodeTypeRef` and the per-kind encoders (`encodePointer`, `encodeArray`, `encodeStructure`,
//! `encodeUnion`, `encodeEnum`, `encodeTypeDef`, `encodeFunctionDefinition`, the integer, float,
//! boolean, character and opaque encoders), as a [`TypeDesc`] value instead of a `<type>` element.
//!
//! Only the shapes the decompiler can use are described: a bit-field component of a structure is
//! left out (the decompiler does not take them from this description), and a structure that is
//! already being described when a component refers back to it is an
//! [`Incomplete`](TypeDesc::Incomplete) placeholder (`encodeCompositePlaceholder`), so a linked
//! list node describes itself once.

use super::ProgramDbDecompilerProgram;
use crate::decompiler::core::types::{
    BuiltinKind, BuiltinType, FieldDesc, Metatype, ProgramDataOrganization, TypeDesc,
};
use crate::program::database::data::pointer_typedef_inspector as inspector;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::pointer_type::{DefaultPointerType, PointerType};
use crate::program::model::data::function_definition_value::NamedTypeDefinition;
use crate::program::model::data::named_type_store::NamedTypeStore;
use crate::program::model::data::typedef::TypeDef;

/// `PcodeDataTypeManager.hasUnsupportedTypedefSettings`: the pointer-typedef has a pointer type
/// other than the default, or a bit shift or mask.
fn has_unsupported_typedef_settings(td: &dyn TypeDef) -> bool {
    inspector::get_pointer_type(td).is_some_and(|t| t.value() != DefaultPointerType.value())
        || inspector::has_pointer_bit_shift(td)
        || inspector::has_pointer_bit_mask(td)
}

/// The state of one description: the composites being described, and the data organization.
struct Describer<'a> {
    org: &'a ProgramDataOrganization,
    visiting: Vec<String>,
    /// The program's named types: a structure or union whose name the store holds in several categories is told to
    /// the decompiler by its category path (database data types have ids of their own).
    store: Option<&'a NamedTypeStore>,
}

impl Describer<'_> {
    /// The category that identifies a structure or union of the program, when its name is held in more than one.
    fn composite_category(&self, dt: &dyn DataType) -> Option<String> {
        let store = self.store?;
        let composites = store
            .find_data_types(&dt.get_name())
            .iter()
            .filter(|(_, d)| matches!(d, NamedTypeDefinition::Structure(_) | NamedTypeDefinition::Union(_)))
            .count();
        (composites > 1).then(|| dt.get_category_path().get_path())
    }
}

/// How the decompiler is told of `dt`, a data-type of `length` bytes, by the program's data
/// organization alone (`encodeType`): the description of a type that a signature only names,
/// read from the program's data type store.
pub(crate) fn describe_with_organization(
    org: &ProgramDataOrganization,
    store: Option<&NamedTypeStore>,
    dt: &dyn DataType,
    length: i32,
) -> TypeDesc {
    Describer { org, visiting: Vec::new(), store }.describe(dt, length)
}

impl ProgramDbDecompilerProgram<'_> {
    /// How the decompiler is told of `dt`, a data-type of `length` bytes at the place it is used
    /// (`encodeType(encoder, dt, length)`); `None` for the data-type that is not described at all.
    pub fn describe_data_type(&self, dt: &dyn DataType, length: i32) -> Option<TypeDesc> {
        let org = self.data_organization().ok()?;
        let store = self.program().named_type_definitions();
        let mut d = Describer { org: &org, visiting: Vec::new(), store: Some(&store) };
        Some(d.describe(dt, length))
    }
}

impl ProgramDbDecompilerProgram<'_> {
    /// How the decompiler is told of `DataType.DEFAULT`, the type of undefined data: not a core
    /// type but a one-byte unknown named `undefined` of its own (`encodeNameIdAttributes` of a
    /// `DefaultDataType`), so it prints `undefined` where the core type prints `undefined1`.
    pub fn describe_default_data_type(&self) -> Option<TypeDesc> {
        let org = self.data_organization().ok()?;
        Some(TypeDesc::Base(org.default_type()))
    }
}

impl Describer<'_> {
    fn opaque(&self, name: &str, size: i32) -> TypeDesc {
        if size >= 16 {
            // an "opaque" structure with no fields
            TypeDesc::Struct { name: name.to_string(), category: None, size, align: 1, fields: Vec::new() }
        } else {
            TypeDesc::Base(BuiltinType {
                name: name.to_string(),
                size: size.max(1),
                meta: Metatype::Unknown,
                kind: BuiltinKind::Base,
            })
        }
    }

    fn char_of_size(&self, size: i32) -> TypeDesc {
        // `encodeCharTypeRef`
        let o = self.org;
        let (name, kind, meta) = if size == o.char_size {
            ("char", if size == 1 { BuiltinKind::Char } else { BuiltinKind::Utf }, if o.char_signed { Metatype::Int } else { Metatype::Uint })
        } else if size == o.wide_char_size {
            ("wchar_t", BuiltinKind::Utf, Metatype::Int)
        } else if size == 2 {
            ("wchar16", BuiltinKind::Utf, Metatype::Int)
        } else if size == 4 {
            ("wchar32", BuiltinKind::Utf, Metatype::Int)
        } else {
            ("byte", BuiltinKind::Base, Metatype::Uint)
        };
        let size = if name == "byte" { 1 } else { size };
        TypeDesc::Base(BuiltinType { name: name.to_string(), size, meta, kind })
    }

    fn fields(&mut self, comps: Vec<Box<dyn crate::program::model::data::data_type_component::DataTypeComponent>>) -> Vec<FieldDesc> {
        let mut out = Vec::new();
        for comp in comps {
            if comp.get_length() == 0 || comp.is_bit_field_component() {
                continue;
            }
            let name = comp
                .get_field_name()
                .filter(|n| !n.is_empty())
                .or_else(|| comp.get_default_field_name())
                .unwrap_or_default();
            let ty = self.describe(&*comp.get_data_type(), comp.get_length());
            out.push(FieldDesc { name, offset: comp.get_offset(), ty });
        }
        out
    }

    fn describe(&mut self, dt: &dyn DataType, size: i32) -> TypeDesc {
        let length = dt.get_length();
        if dt.is_void_type() {
            return TypeDesc::Void;
        }
        if let Some(td) = dt.as_typedef() {
            let sz = if length > 0 { length } else { size };
            if TypeDef::is_pointer(td) && has_unsupported_typedef_settings(td) {
                // `encodeTypeDef`: a pointer-typedef whose settings the decompiler does not
                // support (an image-base-relative offset, a bit shift or mask) is sent as a
                // typedef of the undefined type of its size
                let undefined = format!("undefined{sz}");
                let target = match self.org.builtin(&undefined) {
                    Some(b) => TypeDesc::Base(b),
                    None => self.opaque(&undefined, sz),
                };
                return TypeDesc::Typedef { name: dt.get_name(), category: dt.get_category_path().get_path(), target: Box::new(target) };
            }
            let target = self.describe(&*td.get_data_type(), sz);
            return TypeDesc::Typedef { name: dt.get_name(), category: dt.get_category_path().get_path(), target: Box::new(target) };
        }
        if let Some(p) = dt.as_pointer() {
            // `encodeType` first clones the type into the program's manager, where a pointer
            // whose length depends on the language (`PointerDataType` made without a size) takes
            // the program's pointer size
            let ptr = if dt.has_language_dependant_length() {
                self.org.pointer_size
            } else if length > 0 {
                length
            } else if size > 0 {
                size
            } else {
                self.org.pointer_size
            };
            let target = match p.get_data_type() {
                // a pointer to nothing points to `DefaultDataType`
                None => TypeDesc::Base(self.org.default_type()),
                Some(t) if t.is_function_definition_type() => TypeDesc::Code { name: Some(t.get_name()) },
                Some(t) if t.is_string_type() => self.char_of_size(self.org.char_size),
                // a type of no size cannot be pointed to
                Some(t) if t.get_length() < 0 => self.opaque("undefined1", 1),
                Some(t) => self.describe(&*t, t.get_length()),
            };
            return TypeDesc::Pointer { size: ptr, target: Box::new(target) };
        }
        if let Some(a) = dt.as_array() {
            let count = a.get_num_elements();
            if count <= 0 {
                return self.opaque(&dt.get_name(), size);
            }
            let element = self.describe(&*a.get_data_type(), a.get_element_length());
            return TypeDesc::Array { count, element: Box::new(element) };
        }
        if dt.is_structure() || dt.is_union() {
            let name = dt.get_name();
            if self.visiting.contains(&name) {
                return TypeDesc::Incomplete { name, category: self.composite_category(dt), is_union: dt.is_union() };
            }
            let Some(c) = dt.as_composite() else { return self.opaque(&name, size) };
            let category = self.composite_category(dt);
            self.visiting.push(name.clone());
            let fields = self.fields(c.get_defined_components());
            self.visiting.pop();
            let total = if length == 0 { 1 } else { length };
            let align = dt.get_alignment().max(1);
            return if dt.is_union() {
                TypeDesc::Union { name, category, size: total, align, fields }
            } else {
                TypeDesc::Struct { name, category, size: total, align, fields }
            };
        }
        if let Some(e) = dt.as_enum() {
            let mut values = Vec::new();
            for n in e.get_names() {
                if let Some(v) = e.get_value_for_name(&n) {
                    values.push((n, v as u64));
                }
            }
            return TypeDesc::Enum { name: dt.get_name(), size: length.max(1), signed: e.is_signed(), values };
        }
        if dt.is_function_definition_type() {
            return TypeDesc::Code { name: Some(dt.get_name()) };
        }
        if dt.is_string_type() {
            // `encodeStringDataType` and its siblings: an array of characters over the data
            let ch = match dt.get_name().as_str() {
                n if n.contains("32") => 4,
                n if n.to_ascii_lowercase().contains("unicode") => 2,
                n if n.contains("utf8") => 1,
                _ => self.org.char_size,
            };
            let count = (size.max(length) / ch.max(1)).max(0);
            if count > 0 {
                return TypeDesc::Array { count, element: Box::new(self.char_of_size(ch)) };
            }
            return self.opaque(&dt.get_name(), size);
        }
        // a built-in by its name and the data organization: integers, floats, characters,
        // booleans and the `undefined` types
        if dt.is_default_data_type() {
            return TypeDesc::Base(self.org.default_type());
        }
        if let Some(b) = self.org.builtin(&dt.get_name()) {
            if b.kind != BuiltinKind::Void {
                return TypeDesc::Base(b);
            }
        }
        let sz = if length > 0 { length } else { size };
        let name = dt.get_name();
        if dt.is_boolean_type() {
            return TypeDesc::Base(BuiltinType { name, size: sz.max(1), meta: Metatype::Bool, kind: BuiltinKind::Base });
        }
        if dt.is_floating_point() {
            return TypeDesc::Base(BuiltinType { name, size: sz.max(1), meta: Metatype::Float, kind: BuiltinKind::Base });
        }
        if dt.is_integer_type() {
            let meta = if dt.is_signed_integer_type() { Metatype::Int } else { Metatype::Uint };
            return TypeDesc::Base(BuiltinType { name, size: sz.max(1), meta, kind: BuiltinKind::Base });
        }
        self.opaque(&name, sz.max(1))
    }
}
