//! Function types (`MDFunctionType`).

use crate::demangler::md_exception::MdResult;
use crate::demangler::md_mang::{append_string, clean_output, insert_string, MdMang};
use crate::demangler::md_parsable_item::*;

impl MdMang {
    /// `new MDFunctionType(dmang, hasArgs, hasReturn)`.
    pub(crate) fn new_function_type(&mut self, has_args: bool, has_return: bool) -> ItemId {
        self.alloc(
            "MDFunctionType",
            0,
            Item::Function(FunctionType {
                convention: None,
                ret_type: None,
                args_list: None,
                this_pointer_cv_mod: None,
                throw_attribute: None,
                has_cv_modifier: false,
                has_return,
                has_args,
                is_type_cast: false,
                from_modifier: false,
                based: None,
            }),
        )
    }

    pub(crate) fn function(&self, id: ItemId) -> &FunctionType {
        match self.item_of(id) {
            Item::Function(f) => f,
            _ => panic!("MdMang: item {id:?} is not an MDFunctionType"),
        }
    }

    pub(crate) fn function_mut(&mut self, id: ItemId) -> &mut FunctionType {
        match self.item_mut(id) {
            Item::Function(f) => f,
            _ => panic!("MdMang: item {id:?} is not an MDFunctionType"),
        }
    }

    /// `MDFunctionType.setFromModifier`.
    pub(crate) fn function_type_set_from_modifier(&mut self, id: ItemId) {
        self.function_mut(id).from_modifier = true;
    }

    /// `MDFunctionType.parseInternal`.
    pub(crate) fn parse_function_type(&mut self, id: ItemId) -> MdResult<()> {
        self.push_function_context();
        if self.function(id).has_cv_modifier {
            let cv = self.new_cv_mod();
            self.cv_mut(cv).is_this_pointer_mod = true;
            self.parse(cv)?;
            self.function_mut(id).this_pointer_cv_mod = Some(cv);
        }
        let convention = self.new_calling_convention();
        self.parse(convention)?;
        self.function_mut(id).convention = Some(convention);
        if self.function(id).has_return {
            let is_type_cast = self.function(id).is_type_cast;
            let ret = self.parse_data_type(is_type_cast)?;
            self.function_mut(id).ret_type = Some(ret);
            self.parse(ret)?;
        }
        if self.function(id).has_args {
            let args = self.new_arguments_list();
            self.parse(args)?;
            self.function_mut(id).args_list = Some(args);
            let throw = self.new_throw_attribute();
            self.parse(throw)?;
            self.function_mut(id).throw_attribute = Some(throw);
        }
        self.pop_context();
        Ok(())
    }

    /// `MDFunctionType.insert`.
    pub(crate) fn insert_function_type(&mut self, id: ItemId, sb: &mut String) {
        let f = self.function(id).clone();
        // MDType.insert is empty.
        let bad_chars = "*&( ";
        if let Some(first) = sb.chars().next() {
            if !bad_chars.contains(first) {
                insert_string(sb, " ");
            }
        }
        let mut convention_builder = String::new();
        if let Some(c) = f.convention {
            self.insert(c, &mut convention_builder);
        }
        if let Some(b) = f.based {
            self.append_based_attribute(b, &mut convention_builder);
        }
        clean_output(&mut convention_builder);
        insert_string(sb, &convention_builder);
        if f.from_modifier {
            insert_string(sb, "(");
            append_string(sb, ")");
        }
        if f.has_args {
            if let Some(args) = f.args_list {
                append_string(sb, "(");
                self.insert(args, sb);
                append_string(sb, ")");
            }
        }
        if let Some(this_cv) = f.this_pointer_cv_mod {
            let mut cv_builder = String::new();
            self.insert(this_cv, &mut cv_builder);
            append_string(sb, &cv_builder);
        }
        if f.has_return && !f.is_type_cast {
            if let Some(ret) = f.ret_type {
                self.insert(ret, sb);
            }
        }
        if let Some(throw) = f.throw_attribute {
            let ta = self.to_string_of(throw);
            if !ta.is_empty() {
                append_string(sb, &format!(" {ta}"));
            }
        }
    }
}
