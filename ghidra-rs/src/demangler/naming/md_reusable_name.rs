//! Names that participate in back-referencing (`MDReusableName`).

use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang::{insert_string, MdMang};
use crate::demangler::md_parsable_item::*;

impl MdMang {
    /// `new MDReusableName(dmang)`.
    pub(crate) fn new_reusable_name(&mut self) -> ItemId {
        self.alloc("MDReusableName", 0, Item::ReusableName(ReusableName::default()))
    }

    pub(crate) fn reusable(&self, id: ItemId) -> &ReusableName {
        match self.item_of(id) {
            Item::ReusableName(r) => r,
            _ => panic!("MdMang: item {id:?} is not an MDReusableName"),
        }
    }

    /// `MDReusableName.getName`.
    pub(crate) fn reusable_name_get(&mut self, id: ItemId) -> String {
        let r = self.reusable(id).clone();
        if let Some(s) = r.special_name {
            return s;
        }
        if let Some(f) = r.fragment {
            return self.fragment_name_get(f);
        }
        if let Some(t) = r.template_name {
            return self.template_name_and_arguments_get_name(t);
        }
        String::new()
    }

    /// `MDReusableName.setName`.
    pub(crate) fn reusable_name_set(&mut self, id: ItemId, name: String) {
        if let Some(f) = self.reusable(id).fragment {
            self.fragment_name_set(f, name);
        }
    }

    /// `MDReusableName.parseInternal`.
    pub(crate) fn parse_reusable_name(&mut self, id: ItemId) -> MdResult<()> {
        let code = self.peek();
        match code {
            '?' => {
                let t = self.new_template_name_and_arguments();
                self.parse(t)?;
                if let Item::ReusableName(r) = self.item_mut(id) {
                    r.template_name = Some(t);
                }
                let text = self.to_string_of(t);
                self.add_backref_name(text);
            }
            '0'..='9' => {
                self.increment();
                let index = (code as u32 - '0' as u32) as usize;
                let f = self.new_fragment_name();
                let name = self.get_backreference_name(index)?;
                self.fragment_name_set(f, name);
                if let Item::ReusableName(r) = self.item_mut(id) {
                    r.fragment = Some(f);
                }
            }
            _ => {
                let f = self.new_fragment_name();
                if let Item::ReusableName(r) = self.item_mut(id) {
                    r.fragment = Some(f);
                }
                let loc = self.get_index();
                self.parse(f)?;
                if loc == 1 {
                    let name = self.fragment_name_get(f);
                    self.process_special_name(id, &name)?;
                }
                let name = self.fragment_name_get(f);
                self.add_backref_name(name);
            }
        }
        Ok(())
    }

    /// `MDReusableName.processSpecialName`.
    fn process_special_name(&mut self, id: ItemId, input_name: &str) -> MdResult<()> {
        let special = if let Some(guard) = input_name.strip_prefix("$TSS") {
            validate_number_string(guard)?;
            Some(format!("`thread safe static guard{{{guard}}}'"))
        } else if input_name == "$S1" {
            Some("`nonvisible static guard{1}'".to_string())
        } else if let Some(n) = input_name.strip_prefix("$RT") {
            validate_number_string(n)?;
            Some(format!("`reference temporary{{{n}}}'"))
        } else {
            None
        };
        if let Some(s) = special {
            if let Item::ReusableName(r) = self.item_mut(id) {
                r.special_name = Some(s);
            }
        }
        Ok(())
    }

    /// `MDReusableName.insert`.
    pub(crate) fn insert_reusable_name(&mut self, id: ItemId, sb: &mut String) {
        let r = self.reusable(id).clone();
        if let Some(s) = r.special_name {
            insert_string(sb, &s);
        } else if let Some(f) = r.fragment {
            self.insert(f, sb);
        } else if let Some(t) = r.template_name {
            self.insert(t, sb);
        }
    }
}

fn validate_number_string(number: &str) -> MdResult<()> {
    for b in number.bytes() {
        if !(b as char).is_ascii_digit() {
            return Err(MdException::new(format!("Illegal character in Number: {}", b as i32)));
        }
    }
    Ok(())
}
