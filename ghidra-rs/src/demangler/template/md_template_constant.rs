//! Template constants (`MDTemplateConstant`).

use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang::{append_string, insert_string, MdMang};
use crate::demangler::md_parsable_item::*;

impl MdMang {
    /// `new MDTemplateConstant(dmang)`.
    pub(crate) fn new_template_constant(&mut self) -> ItemId {
        self.alloc("MDTemplateConstant", 0, Item::TemplateConstant(TemplateConstant::default()))
    }

    /// `MDTemplateConstant.getAddressMaybe`.
    pub(crate) fn template_constant_address_maybe(&self, id: ItemId) -> String {
        match self.item_of(id) {
            Item::TemplateConstant(t) => t.address_maybe.clone(),
            _ => String::new(),
        }
    }

    /// Parses a signed encoded number and returns its text.
    fn signed_number_text(&mut self) -> MdResult<String> {
        let n = self.new_encoded_number(true);
        self.parse(n)?;
        Ok(self.to_string_of(n))
    }

    /// Parses an `MDObjectCPP` and returns its text (inserted into a fresh builder).
    fn object_cpp_builder(&mut self) -> MdResult<String> {
        let object = self.new_object_cpp(false);
        self.parse(object)?;
        let mut builder = String::new();
        self.insert(object, &mut builder);
        Ok(builder)
    }

    /// `MDTemplateConstant.parseInternal`.
    pub(crate) fn parse_template_constant(&mut self, id: ItemId) -> MdResult<()> {
        let mut code = self.get_and_increment();
        let mut address_maybe = String::new();
        let name: String;
        match code {
            '$' => {
                code = self.get_and_increment();
                match code {
                    '0' => name = self.signed_number_text()?,
                    '1' => {
                        self.push_modifier_context();
                        let object = self.new_object_cpp(false);
                        self.parse(object)?;
                        self.pop_context();
                        let mut builder = String::new();
                        self.insert(object, &mut builder);
                        insert_string(&mut builder, "&");
                        name = builder;
                    }
                    '2' => {
                        let current_index = self.get_index();
                        name = match self.parse_floating_point_constant() {
                            Ok(n) => n,
                            Err(_) => {
                                self.set_index(current_index);
                                self.parse_initialized_template_constant()?
                            }
                        };
                    }
                    'D' => {
                        let a = self.signed_number_text()?;
                        name = format!("`template-parameter{a}'");
                    }
                    'E' => name = self.object_cpp_builder()?,
                    'F' => {
                        let a = self.signed_number_text()?;
                        let b = self.signed_number_text()?;
                        name = format!("{{{a},{b}}}");
                    }
                    'G' => {
                        let a = self.signed_number_text()?;
                        let b = self.signed_number_text()?;
                        let c = self.signed_number_text()?;
                        name = format!("{{{a},{b},{c}}}");
                    }
                    'H' => {
                        let mut builder = self.object_cpp_builder()?;
                        let a = self.signed_number_text()?;
                        insert_string(&mut builder, "{");
                        append_string(&mut builder, ",");
                        append_string(&mut builder, &a);
                        append_string(&mut builder, "}");
                        name = builder;
                    }
                    'I' => {
                        let mut builder = self.object_cpp_builder()?;
                        let a = self.signed_number_text()?;
                        let b = self.signed_number_text()?;
                        insert_string(&mut builder, "{");
                        append_string(&mut builder, ",");
                        append_string(&mut builder, &a);
                        append_string(&mut builder, ",");
                        append_string(&mut builder, &b);
                        append_string(&mut builder, "}");
                        name = builder;
                    }
                    'J' => {
                        let mut builder = self.object_cpp_builder()?;
                        let a = self.signed_number_text()?;
                        let b = self.signed_number_text()?;
                        let c = self.signed_number_text()?;
                        insert_string(&mut builder, "{");
                        append_string(&mut builder, ",");
                        append_string(&mut builder, &a);
                        append_string(&mut builder, ",");
                        append_string(&mut builder, &b);
                        append_string(&mut builder, ",");
                        append_string(&mut builder, &c);
                        append_string(&mut builder, "}");
                        name = builder;
                    }
                    'Q' => {
                        let a = self.signed_number_text()?;
                        name = format!("`non-type-template-parameter{a}'");
                    }
                    'R' => {
                        let fragment = self.new_fragment_name();
                        self.parse(fragment)?;
                        address_maybe = self.signed_number_text()?;
                        let mut builder = String::new();
                        self.insert(fragment, &mut builder);
                        name = builder;
                    }
                    'S' => name = String::new(), // empty parameter (generally an empty list?)
                    _ => return Err(MdException::new(format!("Unknown Template Constant: ${code} code"))),
                }
            }
            _ => return Err(MdException::new(format!("Template Parameter needs work: {code} code"))),
        }
        if let Item::TemplateConstant(t) = self.item_mut(id) {
            t.name = name;
            t.address_maybe = address_maybe;
        }
        Ok(())
    }

    /// `MDTemplateConstant.parseFloatingPointConstant`.
    fn parse_floating_point_constant(&mut self) -> MdResult<String> {
        let mut a_str = self.signed_number_text()?;
        let b = self.signed_number_text()?;
        let mut s = String::new();
        if a_str.starts_with('-') {
            s.push('-');
            a_str.remove(0);
        }
        let mut chars = a_str.chars();
        let first = chars.next().unwrap_or('\0');
        s.push(first);
        s.push('.');
        let rest: String = chars.collect();
        s.push_str(&rest);
        s.push('e');
        s.push_str(&b);
        Ok(s)
    }

    /// `MDTemplateConstant.parseInitializedTemplateConstant`.
    fn parse_initialized_template_constant(&mut self) -> MdResult<String> {
        let mut s = String::new();
        let t = self.parse_data_type(true)?;
        self.parse(t)?;
        s.push_str(&self.to_string_of(t));
        s.push('{');
        // Java reads `code` once, before the loop, and never refreshes it: the loop only ends when
        // a nested parse throws. A parse that consumes nothing would spin forever (Java exhausts
        // memory), so a no-progress iteration is reported as an error instead.
        let code = self.peek();
        while code != '@' {
            let before = self.get_index();
            let type_info = self.type_info_parser_parse(-1)?;
            self.parse(type_info)?;
            s.push_str(&self.to_string_of(type_info));
            if self.get_index() == before {
                return Err(MdException::new("Initialized template constant made no progress"));
            }
        }
        self.next(); // skip the '@' character
        s.push('}');
        Ok(s)
    }

    /// `MDTemplateConstant.insert`.
    pub(crate) fn insert_template_constant(&mut self, id: ItemId, sb: &mut String) {
        let name = match self.item_of(id) {
            Item::TemplateConstant(t) => t.name.clone(),
            _ => return,
        };
        insert_string(sb, &name);
    }
}
