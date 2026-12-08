//! Function argument lists (`MDArgumentsList`).

use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang::{append_string, MdMang};
use crate::demangler::md_parsable_item::*;

impl MdMang {
    /// `new MDArgumentsList(dmang)`.
    pub(crate) fn new_arguments_list(&mut self) -> ItemId {
        self.alloc("MDArgumentsList", 0, Item::ArgumentsList(ArgumentsList::default()))
    }

    /// `MDArgumentsList.parseInternal`.
    pub(crate) fn parse_arguments_list(&mut self, id: ItemId) -> MdResult<()> {
        let mut args_done = false;
        while !args_done {
            let code = self.peek();
            match code {
                '@' => {
                    self.increment();
                    args_done = true;
                }
                'X' => {
                    self.increment();
                    let dt = self.new_void_type();
                    self.parse(dt)?;
                    if self.arguments_len(id) == 0 {
                        args_done = true;
                    }
                    self.arguments_push(id, dt);
                    if self.peek() == '@' {
                        return Err(MdException::new("Void list has '@' terminator"));
                    }
                }
                'Z' => {
                    self.increment();
                    let dt = self.new_simple_type("MDVarArgsType", 1, "...");
                    self.parse(dt)?;
                    self.arguments_push(id, dt);
                    args_done = true;
                }
                '0'..='9' => {
                    self.increment();
                    let index = (code as u32 - '0' as u32) as usize;
                    let dt = self.get_backreference_function_parameter(index)?;
                    self.arguments_push(id, dt);
                }
                MdMang::DONE => return Err(MdException::new("String Terminated")),
                _ => {
                    let dt = self.parse_primary_data_type(true)?;
                    self.parse(dt)?;
                    self.arguments_push(id, dt);
                    if self.is_modifier_type(dt) || self.is_extended_type(dt) || self.is_complex_type(dt) {
                        self.add_backref_function_parameter(dt);
                    }
                }
            }
        }
        Ok(())
    }

    fn arguments_len(&self, id: ItemId) -> usize {
        match self.item_of(id) {
            Item::ArgumentsList(a) => a.args.len(),
            _ => 0,
        }
    }

    fn arguments_push(&mut self, id: ItemId, dt: ItemId) {
        if let Item::ArgumentsList(a) = self.item_mut(id) {
            a.args.push(dt);
        }
    }

    /// `MDArgumentsList.getNumArgs`.
    pub(crate) fn arguments_list_num_args(&self, id: ItemId) -> usize {
        self.arguments_len(id)
    }

    /// `MDArgumentsList.getArg`.
    pub(crate) fn arguments_list_arg(&self, id: ItemId, index: usize) -> Option<ItemId> {
        match self.item_of(id) {
            Item::ArgumentsList(a) => a.args.get(index).copied(),
            _ => None,
        }
    }

    /// `MDArgumentsList.insert`.
    pub(crate) fn insert_arguments_list(&mut self, id: ItemId, sb: &mut String) {
        let args = match self.item_of(id) {
            Item::ArgumentsList(a) => a.args.clone(),
            _ => return,
        };
        let mut first_arg_done = false;
        for arg in args {
            if first_arg_done {
                append_string(sb, ",");
            }
            first_arg_done = true;
            let mut arg_builder = String::new();
            self.insert_as_arg(arg, &mut arg_builder);
            append_string(sb, arg_builder.trim_matches(|c: char| c <= ' '));
        }
    }
}
