//! Modifier types: `MDModifierType` and its subclasses `MDPointerType`, `MDReferenceType`,
//! `MDDataRightReferenceType`, `MDDataReferenceType`, `MDFunctionIndirectType`,
//! `MDPointerRefDataType`, `MDQuestionModifierType` and `MDArrayBasicType`.
//!
//! One payload ([`Modifier`]) with a [`ModifierTag`]; each subclass' overrides are `match`es on
//! the tag.

use crate::demangler::md_exception::MdResult;
use crate::demangler::md_mang::{append_string, clean_output, insert_spaced_string, insert_string, MdMang};
use crate::demangler::md_parsable_item::*;

const CONST: &str = "const";
const VOLATILE: &str = "volatile";

impl MdMang {
    fn new_modifier_node(&mut self, tag: ModifierTag, class_name: &'static str, start_index_offset: usize) -> ItemId {
        let cv_mod = self.new_cv_mod();
        self.cv_mut(cv_mod).mod_type = CvModType::Question;
        self.new_data_type_node(
            class_name,
            start_index_offset,
            DataKind::Modifier(Modifier {
                tag,
                is_const: false,
                is_volatile: false,
                cv_mod,
                ref_type: None,
                suffix: None,
            }),
            Some(""),
        )
    }

    fn set_modifier_const_volatile(&mut self, id: ItemId, is_highest: bool, is_const: bool, is_volatile: bool) {
        if let DataKind::Modifier(m) = &mut self.data_mut(id).kind {
            m.is_const = is_highest && is_const;
            m.is_volatile = is_highest && is_volatile;
        }
    }

    /// `new MDPointerType(dmang, isHighest, isConst, isVolatile)`.
    pub(crate) fn new_pointer_type(&mut self, is_highest: bool, is_const: bool, is_volatile: bool) -> ItemId {
        let id = self.new_modifier_node(ModifierTag::Pointer, "MDPointerType", 1);
        self.set_modifier_const_volatile(id, is_highest, is_const, is_volatile);
        let cv = self.modifier(id).cv_mod;
        self.cv_mut(cv).mod_type = CvModType::Pointer;
        id
    }

    /// `new MDReferenceType(dmang, isHighest, isConst, isVolatile)`.
    pub(crate) fn new_reference_type(&mut self, is_highest: bool, is_const: bool, is_volatile: bool) -> ItemId {
        let id = self.new_modifier_node(ModifierTag::Reference, "MDReferenceType", 1);
        self.set_modifier_const_volatile(id, is_highest, is_const, is_volatile);
        let cv = self.modifier(id).cv_mod;
        self.cv_mut(cv).mod_type = CvModType::Reference;
        id
    }

    /// `new MDDataRightReferenceType(dmang, isHighest, isConst, isVolatile)`.
    pub(crate) fn new_data_right_reference_type(
        &mut self,
        is_highest: bool,
        is_const: bool,
        is_volatile: bool,
    ) -> ItemId {
        let id = self.new_modifier_node(ModifierTag::DataRightReference, "MDDataRightReferenceType", 3);
        self.set_modifier_const_volatile(id, is_highest, is_const, is_volatile);
        let cv = self.modifier(id).cv_mod;
        self.cv_mut(cv).mod_type = CvModType::RightReference;
        id
    }

    /// `new MDQuestionModifierType(dmang)`.
    pub(crate) fn new_question_modifier_type(&mut self) -> ItemId {
        self.new_modifier_node(ModifierTag::Question, "MDQuestionModifierType", 1)
    }

    /// `new MDDataReferenceType(dmang)`.
    pub(crate) fn new_data_reference_type(&mut self) -> ItemId {
        self.new_modifier_node(ModifierTag::DataReference, "MDDataReferenceType", 3)
    }

    /// `new MDFunctionIndirectType(dmang)`.
    pub(crate) fn new_function_indirect_type(&mut self) -> ItemId {
        self.new_modifier_node(ModifierTag::FunctionIndirect, "MDFunctionIndirectType", 3)
    }

    /// `new MDPointerRefDataType(dmang)`.
    pub(crate) fn new_pointer_ref_data_type(&mut self) -> ItemId {
        let id = self.new_modifier_node(ModifierTag::PointerRef, "MDPointerRefDataType", 3);
        let cv = self.modifier(id).cv_mod;
        let c = self.cv_mut(cv);
        c.mod_type = CvModType::Other;
        c.no_properties = true;
        c.no_cv = true;
        id
    }

    /// `new MDArrayBasicType(dmang)`.
    pub(crate) fn new_array_basic_type(&mut self) -> ItemId {
        self.new_modifier_node(ModifierTag::Array, "MDArrayBasicType", 2)
    }

    pub(crate) fn modifier(&self, id: ItemId) -> &Modifier {
        match &self.data(id).kind {
            DataKind::Modifier(m) => m,
            _ => panic!("MdMang: item {id:?} is not an MDModifierType"),
        }
    }

    fn modifier_mut(&mut self, id: ItemId) -> &mut Modifier {
        match &mut self.data_mut(id).kind {
            DataKind::Modifier(m) => m,
            _ => panic!("MdMang: item {id:?} is not an MDModifierType"),
        }
    }

    /// `MDModifierType.getReferencedType`.
    pub(crate) fn modifier_referenced_type(&self, id: ItemId) -> Option<ItemId> {
        match &self.data(id).kind {
            DataKind::Modifier(m) => m.ref_type,
            _ => None,
        }
    }

    /// `instanceof MDPointerType`.
    pub(crate) fn is_pointer_type(&self, id: ItemId) -> bool {
        matches!(self.item_of(id), Item::Data(DataType { kind: DataKind::Modifier(m), .. }) if m.tag == ModifierTag::Pointer)
    }

    /// `MDModifierType.parseInternal` including the per-subclass preludes and postludes.
    pub(crate) fn parse_modifier_type(&mut self, id: ItemId) -> MdResult<()> {
        let (tag, cv) = {
            let m = self.modifier(id);
            (m.tag, m.cv_mod)
        };
        match tag {
            ModifierTag::Array => self.cv_mut(cv).mod_type = CvModType::Array,
            ModifierTag::DataReference => self.cv_mut(cv).mod_type = CvModType::Other,
            ModifierTag::FunctionIndirect => {
                let c = self.cv_mut(cv);
                c.mod_type = CvModType::Other;
                c.no_properties = true;
                c.is_function = true;
            }
            _ => {}
        }
        self.parse(cv)?;
        if self.cv(cv).is_function {
            let ft = self.new_function_type(true, true);
            let this_mod = self.cv(cv).this_pointer_cv_mod;
            if let Item::Function(f) = self.item_mut(ft) {
                f.this_pointer_cv_mod = this_mod;
            }
            self.modifier_mut(id).ref_type = Some(ft);
            self.parse(ft)?;
        } else {
            let r = if self.peek() == 'Y' {
                self.new_data_type_node(
                    "MDArrayReferencedType",
                    0,
                    DataKind::ArrayReferenced { array_string: String::new(), ref_type: None },
                    None,
                )
            } else if tag == ModifierTag::Question {
                self.parse_primary_data_type(false)?
            } else {
                self.parse_basic_data_type(false)?
            };
            self.modifier_mut(id).ref_type = Some(r);
            self.parse(r)?;
        }
        if tag == ModifierTag::Question {
            self.parse_question_suffix(id);
        }
        Ok(())
    }

    /// `MDQuestionModifierType.parseSuffix`.
    fn parse_question_suffix(&mut self, id: ItemId) {
        if self.peek() != '`' {
            return;
        }
        let base_loc = self.get_index();
        let mut builder = String::new();
        builder.push(self.get_and_increment());
        for _ in 0..8 {
            if self.done() {
                self.set_index(base_loc);
                return;
            }
            let c = self.get_and_increment();
            if !c.is_ascii_hexdigit() {
                self.set_index(base_loc);
                return;
            }
            builder.push(c);
        }
        self.modifier_mut(id).suffix = Some(builder);
    }

    /// `MDModifierType.insertCVMod` and its overrides.
    fn insert_modifier_cv_mod(&mut self, id: ItemId, sb: &mut String) {
        let (tag, cv) = {
            let m = self.modifier(id);
            (m.tag, m.cv_mod)
        };
        match tag {
            ModifierTag::Array => {}
            ModifierTag::Pointer | ModifierTag::Reference | ModifierTag::DataRightReference => {
                if self.cv(cv).is_function {
                    let mut cv_builder = String::new();
                    self.insert_cv_mod(cv, &mut cv_builder);
                    insert_string(sb, &cv_builder);
                } else {
                    self.insert_cv_mod(cv, sb);
                }
                clean_output(sb);
            }
            _ => {
                self.insert_cv_mod(cv, sb);
                clean_output(sb);
            }
        }
    }

    /// `MDModifierType.insertReferredType` and the `MDArrayBasicType` override.
    fn insert_modifier_referred_type(&mut self, id: ItemId, sb: &mut String, as_arg: bool) {
        let (tag, ref_type) = {
            let m = self.modifier(id);
            (m.tag, m.ref_type)
        };
        let ref_type = match ref_type {
            Some(r) => r,
            None => return,
        };
        if tag == ModifierTag::Array {
            let mut array_builder = String::from("[]");
            let mut dt = ref_type;
            loop {
                if let Item::Data(DataType { kind: DataKind::ArrayReferenced { array_string, ref_type: inner }, .. }) =
                    self.item_of(dt)
                {
                    array_builder.push_str(array_string);
                    match inner {
                        Some(i) => dt = *i,
                        None => break,
                    }
                } else if self.is_pointer_type(dt) {
                    let pcv = self.modifier(dt).cv_mod;
                    if self.cv_is_function_pointer_type(pcv) {
                        break;
                    }
                    match self.modifier(dt).ref_type {
                        Some(i) => dt = i,
                        None => break,
                    }
                } else {
                    break;
                }
            }
            if self.is_function_type(ref_type) && !sb.is_empty() {
                self.function_type_set_from_modifier(ref_type);
            }
            self.insert(dt, sb);
            clean_output(sb);
            append_string(sb, &array_builder);
        } else if as_arg && matches!(self.item_of(ref_type), Item::Data(_)) {
            self.insert_data_type_as_arg(ref_type, sb);
        } else {
            self.insert(ref_type, sb);
        }
    }

    /// `MDModifierType.insert` / `insertAsArg` (private `insertInternal`).
    pub(crate) fn insert_modifier_type(&mut self, id: ItemId, sb: &mut String, as_arg: bool) {
        let m = self.modifier(id).clone();
        let cv = m.cv_mod;
        let ref_type = match m.ref_type {
            Some(r) => r,
            None => return,
        };
        if !self.cv(cv).is_cli_array {
            if m.is_volatile {
                insert_spaced_string(sb, VOLATILE);
            }
            if m.is_const {
                insert_spaced_string(sb, CONST);
            }
        }
        if self.is_function_type(ref_type) {
            let c = self.cv(cv);
            let pointer_or_ref = c.mod_type == CvModType::Pointer
                || self.cv_is_function_pointer_type(cv)
                || c.mod_type == CvModType::Reference
                || self.cv_is_function_reference_type(cv)
                || c.mod_type == CvModType::Array
                || !sb.is_empty();
            if pointer_or_ref {
                self.function_type_set_from_modifier(ref_type);
            }
        }
        self.insert_modifier_cv_mod(id, sb);
        let ref_is_array_ref =
            matches!(self.item_of(ref_type), Item::Data(DataType { kind: DataKind::ArrayReferenced { .. }, .. }));
        let (is_pin, is_cli_array, is_question, is_pointer) = {
            let c = self.cv(cv);
            (
                c.is_pin_pointer,
                c.is_cli_array,
                c.mod_type == CvModType::Question,
                c.mod_type == CvModType::Pointer,
            )
        };
        if ref_is_array_ref {
            self.insert_modifier_referred_type(id, sb, as_arg);
        } else if is_pin {
            let mut ref_builder = String::new();
            self.insert_modifier_referred_type(id, &mut ref_builder, as_arg);
            append_string(&mut ref_builder, " ");
            if !(is_question || (is_pointer && self.is_void_type(ref_type))) {
                self.cv_mod_insert_managed_properties_prefix(cv, &mut ref_builder);
                self.insert_managed_properties_suffix_hook(&mut ref_builder, cv);
            }
            insert_string(sb, &ref_builder);
        } else if is_cli_array {
            let mut ref_builder = String::new();
            self.insert_modifier_referred_type(id, &mut ref_builder, as_arg);
            if !self.is_void_type(ref_type) {
                self.cv_mod_insert_managed_properties_prefix(cv, &mut ref_builder);
            }
            self.cv_mod_insert_managed_properties_suffix(cv, &mut ref_builder);
            self.insert_cli_array_ref_suffix(sb, &ref_builder);
        } else {
            self.insert_modifier_referred_type(id, sb, as_arg);
        }
    }
}
