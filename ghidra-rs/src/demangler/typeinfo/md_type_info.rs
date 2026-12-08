//! Type information trailing a name (`MDTypeInfo` and its subclasses).
//!
//! The Java subclasses (`AbstractMDMetaClass`, `MDRTTI0`..`MDRTTI4`, `MDVariableInfo`, `MDGuard`,
//! `MDVxTable`/`MDVFTable`/`MDVBTable`, `MDFunctionInfo`, `MDMemberFunctionInfo`, `MDVFAdjustor`,
//! `MDVtordisp`, `MDVtordispex` and `MDVCall`) are the variants of
//! [`TypeInfoKind`]; the methods here run the Java `parseInternal`/`insert`/`getModifier` chain of
//! the variant in the same order as the Java `super` calls.

use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang::{append_string, insert_spaced_string, insert_string, MdMang};
use crate::demangler::md_parsable_item::*;

const PRIVATE: &str = "private: ";
const PROTECTED: &str = "protected: ";
const PUBLIC: &str = "public: ";
const STATIC: &str = "static ";
const VIRTUAL: &str = "virtual ";
const THUNK: &str = "[thunk]:";
const EXTERNC: &str = "extern \"C\" ";
const NEAR_STRING: &str = "__near ";
const FAR_STRING: &str = "__far ";

impl MdMang {
    /// Allocates a `MDTypeInfo` family node (`MDTypeInfo(dmang)` runs `super(dmang, 1)`).
    pub(crate) fn new_type_info(
        &mut self,
        class_name: &'static str,
        kind: TypeInfoKind,
        md_type: Option<ItemId>,
    ) -> ItemId {
        self.alloc(
            class_name,
            1,
            Item::TypeInfo(TypeInfo {
                storage: Storage::NotSpecified,
                access: Access::NotSpecified,
                pointer_format: PointerFormat::NotSpecified,
                is_thunk: false,
                is_member: true,
                is_extern_c: false,
                special_handling_code: '\0',
                md_type,
                is_type_cast: false,
                kind,
            }),
        )
    }

    /// `new MDTypeInfo(dmang)`.
    pub(crate) fn new_plain_type_info(&mut self) -> ItemId {
        self.new_type_info("MDTypeInfo", TypeInfoKind::Plain, None)
    }

    /// `new MDRTTI0..3(dmang)`.
    pub(crate) fn new_rtti_type_info(&mut self, n: u8) -> ItemId {
        let name = match n {
            0 => "MDRTTI0",
            1 => "MDRTTI1",
            2 => "MDRTTI2",
            _ => "MDRTTI3",
        };
        self.new_type_info(name, TypeInfoKind::Rtti(n), None)
    }

    /// `new MDVariableInfo(dmang)`.
    pub(crate) fn new_variable_info(&mut self) -> ItemId {
        let cv_mod = self.new_cv_mod();
        self.new_type_info("MDVariableInfo", TypeInfoKind::Variable { cv_mod }, None)
    }

    /// `new MDGuard(dmang)`.
    pub(crate) fn new_guard(&mut self) -> ItemId {
        let guard_number = self.new_encoded_number(false);
        let md_type = self.alloc("MDType", 0, Item::MdType);
        self.new_type_info("MDGuard", TypeInfoKind::Guard { guard_number }, Some(md_type))
    }

    /// `new MDVFTable(dmang)`, `new MDVBTable(dmang)` and `new MDRTTI4(dmang)`.
    pub(crate) fn new_vx_table(&mut self, which: VxKind) -> ItemId {
        let md_type = self.alloc("MDType", 0, Item::MdType);
        let cv_mod = self.new_cv_mod();
        let class_name = match which {
            VxKind::VfTable => "MDVFTable",
            VxKind::VbTable => "MDVBTable",
            VxKind::Rtti4 => "MDRTTI4",
        };
        self.new_type_info(
            class_name,
            TypeInfoKind::VxTable { which, cv_mod, nested: Vec::new(), good_nested_termination: false },
            Some(md_type),
        )
    }

    /// `new MDFunctionInfo(dmang)`.
    pub(crate) fn new_function_info(&mut self) -> ItemId {
        let f = self.new_function_type(true, true);
        self.new_type_info("MDFunctionInfo", TypeInfoKind::Function, Some(f))
    }

    /// `new MDMemberFunctionInfo(dmang)`.
    pub(crate) fn new_member_function_info(&mut self) -> ItemId {
        let f = self.new_function_type(true, true);
        self.new_type_info("MDMemberFunctionInfo", TypeInfoKind::MemberFunction, Some(f))
    }

    /// `new MDVFAdjustor(dmang)`.
    pub(crate) fn new_vf_adjustor(&mut self) -> ItemId {
        let f = self.new_function_type(true, true);
        let adjustment = self.new_encoded_number(false);
        let id = self.new_type_info("MDVFAdjustor", TypeInfoKind::VfAdjustor { adjustment }, Some(f));
        self.type_info_set_virtual(id);
        self.type_info_set_thunk(id);
        id
    }

    /// `new MDVtordisp(dmang)`.
    pub(crate) fn new_vtordisp(&mut self) -> ItemId {
        let f = self.new_function_type(true, true);
        let vtor_displacement = self.new_encoded_number(false);
        let adjustment = self.new_encoded_number(false);
        let id = self.new_type_info(
            "MDVtordisp",
            TypeInfoKind::Vtordisp { vtor_displacement, adjustment },
            Some(f),
        );
        self.type_info_set_virtual(id);
        self.type_info_set_thunk(id);
        id
    }

    /// `new MDVtordispex(dmang)`.
    pub(crate) fn new_vtordispex(&mut self) -> ItemId {
        let a = self.new_encoded_number(false);
        let b = self.new_encoded_number(false);
        let c = self.new_encoded_number(false);
        let d = self.new_encoded_number(false);
        let f = self.new_function_type(true, true);
        let id = self.new_type_info("MDVtordispex", TypeInfoKind::Vtordispex { a, b, c, d }, Some(f));
        self.type_info_set_virtual(id);
        self.type_info_set_thunk(id);
        id
    }

    /// `new MDVCall(dmang)`.
    pub(crate) fn new_vcall(&mut self) -> ItemId {
        let f = self.new_function_type(false, false);
        let call_index = self.new_encoded_number(false);
        let id = self.new_type_info(
            "MDVCall",
            TypeInfoKind::VCall {
                call_index,
                this_model: NearFar::Near,
                call_model: NearFar::Near,
                vfptr_model: VfptrModel::Near,
                based_type: None,
            },
            Some(f),
        );
        self.type_info_set_thunk(id);
        id
    }

    pub(crate) fn type_info(&self, id: ItemId) -> &TypeInfo {
        match self.item_of(id) {
            Item::TypeInfo(t) => t,
            _ => panic!("MdMang: item {id:?} is not an MDTypeInfo"),
        }
    }

    /// Mirrors `MDObjectCPP.getTypeInfo()`: the type-info item of an `MDObjectCPP`, if any.
    pub fn get_type_info(&self, object: ItemId) -> Option<ItemId> {
        match self.item_of(object) {
            Item::ObjectCpp(o) => o.type_info,
            _ => None,
        }
    }

    /// Mirrors `MDVxTable.getNestedQualifications()`: the `{for ...}` qualifications of a
    /// vftable/vbtable (empty for every other type-info).
    pub fn get_nested_qualifications(&self, type_info: ItemId) -> Vec<ItemId> {
        match self.item_of(type_info) {
            Item::TypeInfo(TypeInfo { kind: TypeInfoKind::VxTable { nested, .. }, .. }) => nested.clone(),
            _ => Vec::new(),
        }
    }

    pub(crate) fn type_info_mut(&mut self, id: ItemId) -> &mut TypeInfo {
        match self.item_mut(id) {
            Item::TypeInfo(t) => t,
            _ => panic!("MdMang: item {id:?} is not an MDTypeInfo"),
        }
    }

    pub(crate) fn type_info_set_private(&mut self, id: ItemId) {
        self.type_info_mut(id).access = Access::Private;
    }

    pub(crate) fn type_info_set_protected(&mut self, id: ItemId) {
        self.type_info_mut(id).access = Access::Protected;
    }

    pub(crate) fn type_info_set_public(&mut self, id: ItemId) {
        self.type_info_mut(id).access = Access::Public;
    }

    pub(crate) fn type_info_set_static(&mut self, id: ItemId) {
        self.type_info_mut(id).storage = Storage::Static;
    }

    pub(crate) fn type_info_set_virtual(&mut self, id: ItemId) {
        self.type_info_mut(id).storage = Storage::Virtual;
    }

    pub(crate) fn type_info_set_pointer_format(&mut self, id: ItemId, format: PointerFormat) {
        self.type_info_mut(id).pointer_format = format;
    }

    pub(crate) fn type_info_set_thunk(&mut self, id: ItemId) {
        self.type_info_mut(id).is_thunk = true;
    }

    pub(crate) fn type_info_set_extern_c(&mut self, id: ItemId) {
        self.type_info_mut(id).is_extern_c = true;
    }

    pub(crate) fn type_info_set_special_handling_code(&mut self, id: ItemId, code: char) {
        self.type_info_mut(id).special_handling_code = code;
    }

    pub(crate) fn type_info_set_non_member(&mut self, id: ItemId) {
        self.type_info_mut(id).is_member = false;
    }

    /// `MDTypeInfo.setTypeCast`.
    pub(crate) fn type_info_set_type_cast(&mut self, id: ItemId) {
        self.type_info_mut(id).is_type_cast = true;
    }

    /// `MDTypeInfo.getMDType`.
    pub(crate) fn type_info_md_type(&self, id: ItemId) -> Option<ItemId> {
        self.type_info(id).md_type
    }

    /// `instanceof MDFunctionInfo` (the function, member function, adjustor, vtordisp, vtordispex
    /// and vcall kinds).
    pub(crate) fn type_info_is_function_info(&self, id: ItemId) -> bool {
        matches!(
            self.type_info(id).kind,
            TypeInfoKind::Function
                | TypeInfoKind::MemberFunction
                | TypeInfoKind::VfAdjustor { .. }
                | TypeInfoKind::Vtordisp { .. }
                | TypeInfoKind::Vtordispex { .. }
                | TypeInfoKind::VCall { .. }
        )
    }

    /// `MDFunctionInfo.setBased`.
    pub(crate) fn type_info_set_based(&mut self, id: ItemId, based: ItemId) {
        if let Some(f) = self.type_info(id).md_type {
            if let Item::Function(func) = self.item_mut(f) {
                func.based = Some(based);
            }
        }
    }

    /// `MDTypeInfo.parseInternal`.
    fn type_info_parse_base(&mut self, id: ItemId) -> MdResult<()> {
        if let Some(t) = self.type_info(id).md_type {
            self.parse(t)?;
        }
        Ok(())
    }

    /// `MDFunctionInfo.parseInternal`.
    fn type_info_parse_function_info(&mut self, id: ItemId) -> MdResult<()> {
        let ti = self.type_info(id);
        if ti.is_type_cast {
            if let Some(f) = ti.md_type {
                if let Item::Function(func) = self.item_mut(f) {
                    func.is_type_cast = true;
                }
            }
        }
        self.type_info_parse_base(id)
    }

    /// `MDMemberFunctionInfo.parseInternal`.
    fn type_info_parse_member_function_info(&mut self, id: ItemId) -> MdResult<()> {
        let ti = self.type_info(id);
        let is_static = ti.storage == Storage::Static;
        if let Some(f) = ti.md_type {
            if let Item::Function(func) = self.item_mut(f) {
                if func.has_args && !is_static {
                    func.has_cv_modifier = true;
                }
            }
        }
        self.type_info_parse_function_info(id)
    }

    /// `MDTypeInfo.parseInternal` and every subclass override.
    pub(crate) fn parse_type_info(&mut self, id: ItemId) -> MdResult<()> {
        let kind = self.type_info(id).kind.clone();
        match kind {
            TypeInfoKind::Plain | TypeInfoKind::Rtti(_) => self.type_info_parse_base(id),
            TypeInfoKind::Variable { cv_mod } => {
                let dt = self.parse_data_type(false)?;
                self.type_info_mut(id).md_type = Some(dt);
                self.type_info_parse_base(id)?;
                self.parse(cv_mod)
            }
            TypeInfoKind::Guard { guard_number } => {
                self.parse(guard_number)?;
                self.type_info_parse_base(id)
            }
            TypeInfoKind::VxTable { cv_mod, .. } => {
                self.parse(cv_mod)?;
                while self.peek() != '@' && self.peek() != MdMang::DONE {
                    let qualification = self.new_qualification();
                    self.parse(qualification)?;
                    if let TypeInfoKind::VxTable { nested, .. } = &mut self.type_info_mut(id).kind {
                        nested.push(qualification);
                    }
                }
                if self.peek() == '@' {
                    self.increment();
                    if let TypeInfoKind::VxTable { good_nested_termination, .. } = &mut self.type_info_mut(id).kind
                    {
                        *good_nested_termination = true;
                    }
                }
                Ok(())
            }
            TypeInfoKind::Function => self.type_info_parse_function_info(id),
            TypeInfoKind::MemberFunction => self.type_info_parse_member_function_info(id),
            TypeInfoKind::VfAdjustor { adjustment } => {
                self.parse(adjustment)?;
                self.type_info_parse_member_function_info(id)
            }
            TypeInfoKind::Vtordisp { vtor_displacement, adjustment } => {
                self.parse(vtor_displacement)?;
                self.parse(adjustment)?;
                self.type_info_parse_member_function_info(id)
            }
            TypeInfoKind::Vtordispex { a, b, c, d } => {
                self.parse(a)?;
                self.parse(b)?;
                self.parse(c)?;
                self.parse(d)?;
                self.type_info_parse_member_function_info(id)
            }
            TypeInfoKind::VCall { call_index, .. } => {
                self.parse(call_index)?;
                let thunk_type = self.get_and_increment();
                let (this_model, call_model, vfptr_model) = match thunk_type {
                    'A' => (NearFar::Near, NearFar::Near, VfptrModel::Near),
                    'B' => (NearFar::Near, NearFar::Far, VfptrModel::Near),
                    'C' => (NearFar::Far, NearFar::Near, VfptrModel::Near),
                    'D' => (NearFar::Far, NearFar::Far, VfptrModel::Near),
                    'E' => (NearFar::Near, NearFar::Near, VfptrModel::Far),
                    'F' => (NearFar::Near, NearFar::Far, VfptrModel::Far),
                    'G' => (NearFar::Far, NearFar::Near, VfptrModel::Far),
                    'H' => (NearFar::Far, NearFar::Far, VfptrModel::Far),
                    'I' => (NearFar::Near, NearFar::Near, VfptrModel::Based),
                    'J' => (NearFar::Near, NearFar::Far, VfptrModel::Based),
                    'K' => (NearFar::Far, NearFar::Near, VfptrModel::Based),
                    'L' => (NearFar::Far, NearFar::Far, VfptrModel::Based),
                    _ => {
                        return Err(MdException::new(format!(
                            "VCall ($B), unexpected thunkType: {thunk_type}"
                        )))
                    }
                };
                let mut based = None;
                if vfptr_model == VfptrModel::Based {
                    let b = self.new_based_attribute();
                    self.parse(b)?;
                    based = Some(b);
                }
                if let TypeInfoKind::VCall { this_model: tm, call_model: cm, vfptr_model: vm, based_type, .. } =
                    &mut self.type_info_mut(id).kind
                {
                    *tm = this_model;
                    *cm = call_model;
                    *vm = vfptr_model;
                    *based_type = based;
                }
                self.type_info_parse_member_function_info(id)
            }
        }
    }

    /// `MDTypeInfo.getModifier` and the subclass overrides.
    pub(crate) fn type_info_get_modifier(&mut self, id: ItemId) -> String {
        let kind = self.type_info(id).kind.clone();
        match kind {
            TypeInfoKind::Guard { guard_number } => {
                format!("{{{}}}'", self.to_string_of(guard_number))
            }
            TypeInfoKind::VfAdjustor { adjustment } => {
                format!("`adjustor{{{}}}' ", self.to_string_of(adjustment))
            }
            TypeInfoKind::Vtordisp { vtor_displacement, adjustment } => {
                format!(
                    "`vtordisp{{{},{}}}' ",
                    self.to_string_of(vtor_displacement),
                    self.to_string_of(adjustment)
                )
            }
            TypeInfoKind::Vtordispex { a, b, c, d } => {
                format!(
                    "`vtordispex{{{},{},{},{}}}' ",
                    self.to_string_of(a),
                    self.to_string_of(b),
                    self.to_string_of(c),
                    self.to_string_of(d)
                )
            }
            TypeInfoKind::VCall { call_index, this_model, call_model, vfptr_model, based_type } => {
                let call_index = self.to_string_of(call_index);
                if self.get_architecture_size() == 16 {
                    let mut modifier = format!("{{{call_index},{{");
                    modifier.push_str(if this_model == NearFar::Near { NEAR_STRING } else { FAR_STRING });
                    modifier.push_str("this, ");
                    modifier.push_str(if call_model == NearFar::Near { NEAR_STRING } else { FAR_STRING });
                    modifier.push_str("call, ");
                    match vfptr_model {
                        VfptrModel::Near => modifier.push_str(NEAR_STRING),
                        VfptrModel::Far => modifier.push_str(FAR_STRING),
                        VfptrModel::Based => {
                            if let Some(b) = based_type {
                                let base_str = self.to_string_of(b);
                                if !base_str.is_empty() {
                                    modifier.push_str(&base_str);
                                    modifier.push(' ');
                                }
                            }
                        }
                    }
                    modifier.push_str("vfptr}}' }'");
                    modifier
                } else if this_model == NearFar::Near
                    && call_model == NearFar::Near
                    && vfptr_model == VfptrModel::Near
                {
                    format!("{{{call_index},{{flat}}}}' }}'")
                } else {
                    String::new()
                }
            }
            TypeInfoKind::VxTable { nested, good_nested_termination, .. } => {
                if !good_nested_termination {
                    return "{for ??}".to_string();
                }
                if nested.is_empty() {
                    return String::new();
                }
                let mut first = true;
                let mut mod_name_builder = String::new();
                append_string(&mut mod_name_builder, "{for `");
                for qualification in nested {
                    let mut qname_builder = String::new();
                    self.insert(qualification, &mut qname_builder);
                    if first {
                        first = false;
                    } else {
                        append_string(&mut mod_name_builder, "'s `");
                    }
                    append_string(&mut mod_name_builder, &qname_builder);
                }
                append_string(&mut mod_name_builder, "'}");
                mod_name_builder
            }
            _ => String::new(),
        }
    }

    /// `MDTypeInfo.insertAccessModifiers`.
    fn type_info_insert_access_modifiers(&mut self, id: ItemId, sb: &mut String) {
        let ti = self.type_info(id).clone();
        let mut modifiers = String::new();
        match ti.storage {
            Storage::NotSpecified => {}
            Storage::Static => insert_string(&mut modifiers, STATIC),
            Storage::Virtual => insert_string(&mut modifiers, VIRTUAL),
        }
        match ti.access {
            Access::NotSpecified => {}
            Access::Private => insert_string(&mut modifiers, PRIVATE),
            Access::Protected => insert_string(&mut modifiers, PROTECTED),
            Access::Public => insert_string(&mut modifiers, PUBLIC),
        }
        if ti.is_thunk {
            insert_string(&mut modifiers, THUNK);
        }
        if ti.is_extern_c {
            insert_string(&mut modifiers, EXTERNC);
        }
        insert_spaced_string(sb, &modifiers);
    }

    /// `MDTypeInfo.insert` and the subclass overrides.
    pub(crate) fn insert_type_info(&mut self, id: ItemId, sb: &mut String) {
        let ti = self.type_info(id).clone();
        match ti.kind {
            TypeInfoKind::VxTable { cv_mod, .. } => self.insert(cv_mod, sb),
            TypeInfoKind::Variable { cv_mod } => {
                insert_spaced_string(sb, " ");
                self.insert(cv_mod, sb);
                self.type_info_insert_base(id, sb);
            }
            _ => self.type_info_insert_base(id, sb),
        }
    }

    /// `MDTypeInfo.insert`.
    fn type_info_insert_base(&mut self, id: ItemId, sb: &mut String) {
        if let Some(t) = self.type_info(id).md_type {
            self.insert(t, sb);
        }
        self.type_info_insert_access_modifiers(id, sb);
    }
}
