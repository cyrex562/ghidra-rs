//! Basic names (`MDBasicName`): a special name, a template name or a reusable name, optionally
//! carrying an embedded object and a name modifier.

use crate::demangler::md_exception::MdResult;
use crate::demangler::md_mang::MdMang;
use crate::demangler::md_parsable_item::*;

impl MdMang {
    /// `new MDBasicName(dmang)`.
    pub(crate) fn new_basic_name(&mut self) -> ItemId {
        self.alloc("MDBasicName", 0, Item::BasicName(BasicName::default()))
    }

    pub(crate) fn basic_name(&self, id: ItemId) -> &BasicName {
        match self.item_of(id) {
            Item::BasicName(b) => b,
            _ => panic!("MdMang: item {id:?} is not an MDBasicName"),
        }
    }

    fn basic_name_mut(&mut self, id: ItemId) -> &mut BasicName {
        match self.item_mut(id) {
            Item::BasicName(b) => b,
            _ => panic!("MdMang: item {id:?} is not an MDBasicName"),
        }
    }

    /// `MDBasicName.setNameModifier` (the modifier is always an `MDTypeInfo`).
    pub(crate) fn basic_name_set_name_modifier(&mut self, id: ItemId, modifier: ItemId) {
        self.basic_name_mut(id).name_modifier = Some(modifier);
    }

    /// `MDBasicName.isConstructor`.
    pub(crate) fn basic_name_is_constructor(&self, id: ItemId) -> bool {
        let b = self.basic_name(id);
        if let Some(s) = b.special_name {
            return self.special_name(s).is_constructor;
        }
        if let Some(t) = b.template_name_and_arguments {
            return self.template_name_and_arguments_is_constructor(t);
        }
        false
    }

    /// `MDBasicName.isDestructor`.
    pub(crate) fn basic_name_is_destructor(&self, id: ItemId) -> bool {
        let b = self.basic_name(id);
        if let Some(s) = b.special_name {
            return self.special_name(s).is_destructor;
        }
        if let Some(t) = b.template_name_and_arguments {
            return self.template_name_and_arguments_is_destructor(t);
        }
        false
    }

    /// `MDBasicName.isTypeCast`.
    pub(crate) fn basic_name_is_type_cast(&self, id: ItemId) -> bool {
        let b = self.basic_name(id);
        if let Some(s) = b.special_name {
            return self.special_name(s).is_type_cast;
        }
        if let Some(t) = b.template_name_and_arguments {
            return self.template_name_and_arguments_is_type_cast(t);
        }
        false
    }

    /// `MDBasicName.getRTTINumber`.
    pub(crate) fn basic_name_rtti_number(&self, id: ItemId) -> i32 {
        match self.basic_name(id).special_name {
            Some(s) => self.special_name(s).rtti_number,
            None => -1,
        }
    }

    /// `MDBasicName.isString`.
    pub(crate) fn basic_name_is_string(&self, id: ItemId) -> bool {
        match self.basic_name(id).special_name {
            Some(s) => self.special_name(s).mstring.is_some(),
            None => false,
        }
    }

    /// `MDBasicName.getMDString`.
    pub(crate) fn basic_name_md_string(&self, id: ItemId) -> Option<ItemId> {
        let s = self.basic_name(id).special_name?;
        self.special_name(s).mstring
    }

    /// `MDBasicName.getName`.
    pub(crate) fn basic_name_get_name(&mut self, id: ItemId) -> String {
        let b = self.basic_name(id).clone();
        if let Some(s) = b.special_name {
            return self.special_name(s).name.clone().unwrap_or_default();
        }
        if let Some(t) = b.template_name_and_arguments {
            return self.template_name_and_arguments_get_name(t);
        }
        if let Some(r) = b.reusable_name {
            return self.reusable_name_get(r);
        }
        String::new()
    }

    /// `MDBasicName.getEmbeddedObject`.
    pub(crate) fn basic_name_embedded_object(&self, id: ItemId) -> Option<ItemId> {
        self.basic_name(id).embedded_object
    }

    /// `MDBasicName.setName` (a no-op when neither a special nor a template name is present; the
    /// Java code only logs a warning).
    pub(crate) fn basic_name_set_name(&mut self, id: ItemId, name: String) {
        let b = self.basic_name(id).clone();
        if let Some(s) = b.special_name {
            self.special_name_mut(s).name = Some(name);
        } else if let Some(t) = b.template_name_and_arguments {
            self.template_name_and_arguments_set_name(t, name);
        }
    }

    /// `MDBasicName.setXtorQual`.
    pub(crate) fn basic_name_set_xtor_qual(&mut self, id: ItemId, qual: Option<ItemId>) {
        let b = self.basic_name(id).clone();
        if let Some(s) = b.special_name {
            self.special_name_mut(s).xtor_qual = qual;
        } else if let Some(t) = b.template_name_and_arguments {
            self.template_name_and_arguments_set_xtor_qual(t, qual);
        }
    }

    /// `MDBasicName.setCastTypeString`.
    pub(crate) fn basic_name_set_cast_type_string(&mut self, id: ItemId, cast_type_string: String) {
        let b = self.basic_name(id).clone();
        if let Some(s) = b.special_name {
            self.special_name_mut(s).cast_type_string = Some(cast_type_string);
        } else if let Some(t) = b.template_name_and_arguments {
            self.template_name_and_arguments_set_cast_type_string(t, cast_type_string);
        }
    }

    /// `MDBasicName.setCastType`.
    pub(crate) fn basic_name_set_cast_type(&mut self, id: ItemId, cast_type: ItemId) {
        let b = self.basic_name(id).clone();
        if let Some(s) = b.special_name {
            self.special_name_mut(s).cast_type = Some(cast_type);
        } else if let Some(t) = b.template_name_and_arguments {
            self.template_name_and_arguments_set_cast_type(t, cast_type);
        }
    }

    /// `MDBasicName.parseInternal`.
    pub(crate) fn parse_basic_name(&mut self, id: ItemId) -> MdResult<()> {
        if self.peek() == '?' {
            if self.peek_at(1) == '$' {
                let t = self.new_template_name_and_arguments();
                self.basic_name_mut(id).template_name_and_arguments = Some(t);
                self.parse(t)?;
            } else if self.peek_at(1) == '?' {
                let obj = self.new_object_cpp(false);
                self.basic_name_mut(id).embedded_object = Some(obj);
                self.parse(obj)?;
                let q = self.new_qualification();
                self.basic_name_mut(id).embedded_object_qualification = Some(q);
                self.parse(q)?; // value not used, but must be parsed
            } else {
                self.increment();
                let s = self.new_special_name(1);
                self.basic_name_mut(id).special_name = Some(s);
                self.parse(s)?;
            }
        } else {
            let r = self.new_reusable_name();
            self.basic_name_mut(id).reusable_name = Some(r);
            self.parse(r)?;
        }
        Ok(())
    }

    /// `MDBasicName.insert`.
    pub(crate) fn insert_basic_name(&mut self, id: ItemId, sb: &mut String) {
        let b = self.basic_name(id).clone();
        if let Some(r) = b.reusable_name {
            self.insert(r, sb);
        } else if let Some(s) = b.special_name {
            self.insert(s, sb);
        } else if let Some(o) = b.embedded_object {
            self.insert(o, sb);
        } else if let Some(t) = b.template_name_and_arguments {
            self.insert(t, sb);
        }
        if let Some(m) = b.name_modifier {
            let text = self.type_info_get_modifier(m);
            // Java: `builder.append(nameModifier.getModifier())`, a plain append.
            sb.push_str(&text);
        }
    }
}
