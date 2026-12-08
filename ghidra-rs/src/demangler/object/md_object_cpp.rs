//! C++ objects (`MDObjectCPP`, `MDObjectCodeView` and the nested `MDHashedObject`).

use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang::{insert_spaced_string, MdMang};
use crate::demangler::md_parsable_item::*;

impl MdMang {
    /// `new MDObjectCPP(dmang)` (`code_view == false`) or `new MDObjectCodeView(dmang)`.
    pub(crate) fn new_object_cpp(&mut self, code_view: bool) -> ItemId {
        let class_name = if code_view { "MDObjectCodeView" } else { "MDObjectCPP" };
        self.alloc(class_name, 0, Item::ObjectCpp(ObjectCpp { code_view, ..ObjectCpp::default() }))
    }

    pub(crate) fn object_cpp(&self, id: ItemId) -> &ObjectCpp {
        match self.item_of(id) {
            Item::ObjectCpp(o) => o,
            _ => panic!("MdMang: item {id:?} is not an MDObjectCPP"),
        }
    }

    fn object_cpp_mut(&mut self, id: ItemId) -> &mut ObjectCpp {
        match self.item_mut(id) {
            Item::ObjectCpp(o) => o,
            _ => panic!("MdMang: item {id:?} is not an MDObjectCPP"),
        }
    }

    /// `MDObjectCPP.getEmbeddedObject`.
    pub(crate) fn object_cpp_embedded_object(&self, id: ItemId) -> ItemId {
        let o = self.object_cpp(id);
        if o.embedded_object_flag {
            if let Some(q) = o.qualified_name {
                let (basic, _) = self.qualified_basic_name_parts(q);
                if let Some(e) = self.basic_name_embedded_object(basic) {
                    return e;
                }
            }
        }
        id
    }

    /// `MDObjectCPP.isHashObject`.
    pub(crate) fn object_cpp_is_hash_object(&self, id: ItemId) -> bool {
        self.object_cpp(id).hashed_object_flag
    }

    /// `MDObjectCPP.getName`.
    pub(crate) fn object_cpp_name(&mut self, id: ItemId) -> String {
        let o = self.object_cpp(id).clone();
        if o.hashed_object_flag {
            if let Some(h) = o.hashed_object {
                return self.hashed_object_name(h);
            }
        }
        match o.qualified_name {
            Some(q) => {
                let (basic, _) = self.qualified_basic_name_parts(q);
                self.to_string_of(basic)
            }
            None => String::new(),
        }
    }

    /// `MDObjectCPP.getQualification`.
    pub(crate) fn object_cpp_qualification(&self, id: ItemId) -> Option<ItemId> {
        let o = self.object_cpp(id);
        if o.hashed_object_flag {
            if let Some(h) = o.hashed_object {
                if let Item::HashedObject(ho) = self.item_of(h) {
                    return Some(ho.qualification);
                }
            }
            return None;
        }
        o.qualified_name.map(|q| self.qualified_basic_name_parts(q).1)
    }

    /// `MDObjectCPP.isString`.
    pub(crate) fn object_cpp_is_string(&self, id: ItemId) -> bool {
        match self.object_cpp(id).qualified_name {
            Some(q) => {
                let (basic, _) = self.qualified_basic_name_parts(q);
                self.basic_name_is_string(basic)
            }
            None => false,
        }
    }

    /// `MDObjectCPP.getMDString`.
    pub(crate) fn object_cpp_md_string(&self, id: ItemId) -> Option<ItemId> {
        if !self.object_cpp_is_string(id) {
            return None;
        }
        let q = self.object_cpp(id).qualified_name?;
        let (basic, _) = self.qualified_basic_name_parts(q);
        self.basic_name_md_string(basic)
    }

    /// `MDObjectCPP.parseInternal` (preceded by the `MDObjectCodeView` prefix handling).
    pub(crate) fn parse_object_cpp(&mut self, id: ItemId) -> MdResult<()> {
        if self.object_cpp(id).code_view {
            if self.peek() != '?' || self.peek_at(1) != '@' {
                return Err(MdException::new("Missing prefix in MDObjectCodeView parsing"));
            }
            self.increment(); // skip the '?'
            self.increment(); // skip the '@'
            if self.peek() == '?' && self.peek_at(1) == '@' {
                return Err(MdException::new("Cannot nest a MDObjectCodeView"));
            }
        }
        if self.peek() != '?' {
            return Err(MdException::new("Invalid ObjectCPP"));
        }
        self.increment();
        if self.peek_at(0) == '?' && self.peek_at(1) == '?' {
            self.object_cpp_mut(id).embedded_object_flag = true; // "???" prefix
        }
        if self.peek_at(0) == '?' && self.peek_at(1) == '@' {
            self.process_hashed_object(id)?; // "??@" prefix
        } else {
            let qn = self.new_qualified_basic_name();
            self.object_cpp_mut(id).qualified_name = Some(qn);
            self.parse(qn)?;
            let (basic, _) = self.qualified_basic_name_parts(qn);
            if self.basic_name_is_string(basic) {
                return Ok(());
            }
            if self.peek() != MdMang::DONE {
                let rtti_num = self.basic_name_rtti_number(basic);
                let type_info = self.type_info_parser_parse(rtti_num)?;
                self.object_cpp_mut(id).type_info = Some(type_info);
                let is_type_cast = self.basic_name_is_type_cast(basic);
                if is_type_cast {
                    self.type_info_set_type_cast(type_info);
                }
                self.parse(type_info)?;
                self.basic_name_set_name_modifier(basic, type_info);
                if is_type_cast {
                    self.apply_function_return_type_to_type_cast_operator_name(id);
                }
            }
        }
        Ok(())
    }

    /// `MDObjectCPP.applyFunctionReturnTypeToTypeCastOperatorName` (the Java warnings become
    /// silent early returns).
    fn apply_function_return_type_to_type_cast_operator_name(&mut self, id: ItemId) {
        let o = self.object_cpp(id).clone();
        let type_info = match o.type_info {
            Some(t) => t,
            None => return,
        };
        let md_type = match self.type_info_md_type(type_info) {
            Some(t) => t,
            None => return,
        };
        let ret_type = match self.item_of(md_type) {
            Item::Function(f) if f.has_return => match f.ret_type {
                Some(r) => r,
                None => return,
            },
            _ => return,
        };
        let text = self.to_string_of(ret_type);
        if let Some(q) = o.qualified_name {
            let (basic, _) = self.qualified_basic_name_parts(q);
            self.basic_name_set_cast_type_string(basic, text);
        }
    }

    /// `MDObjectCPP.processHashedObject`.
    pub(crate) fn object_cpp_process_hashed_object(&mut self, id: ItemId) -> MdResult<()> {
        let qualification = self.new_qualification();
        let h = self.alloc(
            "MDHashedObject",
            0,
            Item::HashedObject(HashedObject { hash_string: String::new(), qualification }),
        );
        self.object_cpp_mut(id).hashed_object = Some(h);
        self.parse(h)?;
        self.object_cpp_mut(id).hashed_object_flag = true;
        Ok(())
    }

    /// `MDObjectCPP.insert` and `MDObjectCodeView.insert`.
    pub(crate) fn insert_object_cpp(&mut self, id: ItemId, sb: &mut String) {
        let o = self.object_cpp(id).clone();
        if o.hashed_object_flag {
            if let Some(h) = o.hashed_object {
                self.insert(h, sb);
            }
        } else {
            if let Some(q) = o.qualified_name {
                self.insert(q, sb);
            }
            if let Some(t) = o.type_info {
                self.insert(t, sb);
            }
        }
        if o.code_view {
            insert_spaced_string(sb, "CV:");
        }
    }

    /// `MDHashedObject.getName`.
    pub(crate) fn hashed_object_name(&self, id: ItemId) -> String {
        match self.item_of(id) {
            Item::HashedObject(h) => format!("`{}'", h.hash_string),
            _ => String::new(),
        }
    }

    /// `MDHashedObject.parseInternal`.
    pub(crate) fn parse_hashed_object(&mut self, id: ItemId) -> MdResult<()> {
        if self.peek() != '?' || self.peek_at(1) != '@' {
            return Err(MdException::new("Invalid HashedObject"));
        }
        self.increment_by(2);
        let mut builder = String::new();
        let start = self.get_index();
        let mut ch;
        loop {
            ch = self.peek();
            if ch == MdMang::DONE || ch == '@' {
                break;
            }
            if !(ch.is_alphabetic() || ch.is_numeric()) {
                break;
            }
            builder.push(ch);
            self.increment();
        }
        let end = self.get_index();
        if (end - start) != 32 || ch != '@' {
            return Err(MdException::new("Invalid HashedObject"));
        }
        self.increment();
        if let Item::HashedObject(h) = self.item_mut(id) {
            h.hash_string = builder;
        }
        Ok(())
    }

    /// `MDHashedObject.insert` (a plain append).
    pub(crate) fn insert_hashed_object(&mut self, id: ItemId, sb: &mut String) {
        let name = self.hashed_object_name(id);
        sb.push_str(&name);
    }
}
