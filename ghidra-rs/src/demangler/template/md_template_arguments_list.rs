//! Template argument lists (`MDTemplateArgumentsList`).

use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang::{append_string, MdMang};
use crate::demangler::md_parsable_item::*;

impl MdMang {
    /// `new MDTemplateArgumentsList(dmang)`.
    pub(crate) fn new_template_arguments_list(&mut self) -> ItemId {
        self.alloc(
            "MDTemplateArgumentsList",
            0,
            Item::TemplateArgumentsList(TemplateArgumentsList::default()),
        )
    }

    /// `MDTemplateArgumentsList.getNumArgs`.
    pub(crate) fn template_arguments_list_num_args(&self, id: ItemId) -> usize {
        match self.item_of(id) {
            Item::TemplateArgumentsList(t) => t.args.len(),
            _ => 0,
        }
    }

    /// `MDTemplateArgumentsList.getArg`.
    pub(crate) fn template_arguments_list_arg(&self, id: ItemId, index: usize) -> Option<ItemId> {
        match self.item_of(id) {
            Item::TemplateArgumentsList(t) => t.args.get(index).copied(),
            _ => None,
        }
    }

    fn template_args_add(&mut self, id: ItemId, dt: ItemId, comma: bool) {
        if let Item::TemplateArgumentsList(t) = self.item_mut(id) {
            t.comma_delimiter.push(comma);
            t.args.push(dt);
        }
    }

    fn template_args_is_empty(&self, id: ItemId) -> bool {
        self.template_arguments_list_num_args(id) == 0
    }

    /// `MDTemplateArgumentsList.parseInternal`.
    pub(crate) fn parse_template_arguments_list(&mut self, id: ItemId) -> MdResult<()> {
        let mut args_done = false;
        let mut needs_comma = false; // for the "delimiters" MSFT bug
        while !args_done {
            let code = self.peek();
            match code {
                '@' => {
                    self.increment();
                    args_done = true;
                }
                MdMang::DONE => args_done = true,
                'X' => {
                    self.increment();
                    let dt = self.new_void_type();
                    self.parse(dt)?;
                    self.template_args_add(id, dt, needs_comma);
                    needs_comma = true;
                }
                'Z' => return Err(MdException::new("Varargs not allowed as template parameter")),
                '?' => {
                    self.increment();
                    let x = self.new_encoded_number(false);
                    self.parse(x)?;
                    let x_text = self.to_string_of(x);
                    let dt = self.new_plain_data_type();
                    self.data_type_set_type_name(dt, &format!("`template-parameter-{x_text}'"));
                    self.template_args_add(id, dt, needs_comma);
                    needs_comma = true;
                    self.add_backref_template_parameter(dt);
                }
                '$' => {
                    if self.peek_at(1) == '$' && self.peek_at(2) == '$' && self.peek_at(3) == 'V' {
                        self.increment_by(4);
                        if self.template_args_is_empty(id) {
                            needs_comma = self.empty_first_arg_comma();
                        }
                        continue;
                    }
                    if self.peek_at(1) == '$' && self.peek_at(2) == 'V' {
                        self.increment_by(3);
                        if self.template_args_is_empty(id) {
                            needs_comma = self.empty_first_arg_comma();
                        }
                        continue;
                    }
                    if self.peek_at(1) == '$' {
                        // The same as the "default" case below, except that empty and end
                        // parameter types are dropped.
                        let dt = self.parse_primary_data_type(true)?;
                        self.parse(dt)?;
                        if self.is_empty_or_end_parameter_type(dt) {
                            continue;
                        }
                        self.template_args_add(id, dt, needs_comma);
                        needs_comma = true;
                        if self.is_modifier_type(dt) || self.is_extended_type(dt) || self.is_complex_type(dt) {
                            self.add_backref_template_parameter(dt);
                        }
                    } else {
                        let tp = self.new_template_constant();
                        self.parse(tp)?;
                        let mut tmp_builder = String::new();
                        self.insert(tp, &mut tmp_builder);
                        if !tmp_builder.is_empty() {
                            let dt = self.new_plain_data_type();
                            self.data_type_set_type_name(dt, &tmp_builder);
                            self.template_args_add(id, dt, needs_comma);
                            needs_comma = true;
                            self.add_backref_template_parameter(dt);
                        } else if self.template_args_is_empty(id) {
                            needs_comma = self.empty_first_arg_comma();
                        }
                    }
                }
                '0'..='9' => {
                    self.increment();
                    let index = (code as u32 - '0' as u32) as usize;
                    let dt = self.get_backreference_template_parameter(index)?;
                    let comma = self.template_backref_comma();
                    self.template_args_add(id, dt, comma);
                    needs_comma = true;
                }
                _ => {
                    let dt = self.parse_primary_data_type(true)?;
                    self.parse(dt)?;
                    self.template_args_add(id, dt, needs_comma);
                    needs_comma = true;
                    if self.is_modifier_type(dt) || self.is_extended_type(dt) || self.is_complex_type(dt) {
                        self.add_backref_template_parameter(dt);
                    }
                }
            }
        }
        Ok(())
    }

    fn is_empty_or_end_parameter_type(&self, id: ItemId) -> bool {
        matches!(
            self.item_of(id),
            Item::Data(DataType { kind: DataKind::EmptyParameter | DataKind::EndParameter, .. })
        )
    }

    /// `MDTemplateArgumentsList.insert`.
    pub(crate) fn insert_template_arguments_list(&mut self, id: ItemId, sb: &mut String) {
        let (args, commas) = match self.item_of(id) {
            Item::TemplateArgumentsList(t) => (t.args.clone(), t.comma_delimiter.clone()),
            _ => return,
        };
        for (arg, comma) in args.iter().zip(commas.iter()) {
            if *comma {
                append_string(sb, ",");
            }
            let mut arg_builder = String::new();
            self.insert_data_type_as_arg(*arg, &mut arg_builder);
            append_string(sb, &arg_builder);
        }
    }
}
