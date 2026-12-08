//! A template name with its argument list (`MDTemplateNameAndArguments`).

use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang::{insert_string, MdMang};
use crate::demangler::md_parsable_item::*;

impl MdMang {
    /// `new MDTemplateNameAndArguments(dmang)`.
    pub(crate) fn new_template_name_and_arguments(&mut self) -> ItemId {
        self.alloc(
            "MDTemplateNameAndArguments",
            0,
            Item::TemplateNameAndArguments(TemplateNameAndArguments::default()),
        )
    }

    fn template_parts(&self, id: ItemId) -> TemplateNameAndArguments {
        match self.item_of(id) {
            Item::TemplateNameAndArguments(t) => t.clone(),
            _ => panic!("MdMang: item {id:?} is not an MDTemplateNameAndArguments"),
        }
    }

    /// `MDTemplateNameAndArguments.isConstructor`.
    pub(crate) fn template_name_and_arguments_is_constructor(&self, id: ItemId) -> bool {
        match self.template_parts(id).template_name {
            Some(n) => self.basic_name_is_constructor(n),
            None => false,
        }
    }

    /// `MDTemplateNameAndArguments.isDestructor`.
    pub(crate) fn template_name_and_arguments_is_destructor(&self, id: ItemId) -> bool {
        match self.template_parts(id).template_name {
            Some(n) => self.basic_name_is_destructor(n),
            None => false,
        }
    }

    /// `MDTemplateNameAndArguments.isTypeCast`.
    pub(crate) fn template_name_and_arguments_is_type_cast(&self, id: ItemId) -> bool {
        match self.template_parts(id).template_name {
            Some(n) => self.basic_name_is_type_cast(n),
            None => false,
        }
    }

    /// `MDTemplateNameAndArguments.setName`.
    pub(crate) fn template_name_and_arguments_set_name(&mut self, id: ItemId, name: String) {
        if let Some(n) = self.template_parts(id).template_name {
            self.basic_name_set_name(n, name);
        }
    }

    /// `MDTemplateNameAndArguments.setXtorQual`.
    pub(crate) fn template_name_and_arguments_set_xtor_qual(&mut self, id: ItemId, qual: Option<ItemId>) {
        if let Some(n) = self.template_parts(id).template_name {
            self.basic_name_set_xtor_qual(n, qual);
        }
    }

    /// `MDTemplateNameAndArguments.getName`.
    pub(crate) fn template_name_and_arguments_get_name(&mut self, id: ItemId) -> String {
        match self.template_parts(id).template_name {
            Some(n) => self.basic_name_get_name(n),
            None => String::new(),
        }
    }

    /// `MDTemplateNameAndArguments.setCastTypeString`.
    pub(crate) fn template_name_and_arguments_set_cast_type_string(&mut self, id: ItemId, s: String) {
        if let Some(n) = self.template_parts(id).template_name {
            self.basic_name_set_cast_type_string(n, s);
        }
    }

    /// `MDTemplateNameAndArguments.setCastType`.
    pub(crate) fn template_name_and_arguments_set_cast_type(&mut self, id: ItemId, cast_type: ItemId) {
        if let Some(n) = self.template_parts(id).template_name {
            self.basic_name_set_cast_type(n, cast_type);
        }
    }

    /// `MDTemplateNameAndArguments.getArgumentsList`.
    pub(crate) fn template_name_and_arguments_args(&self, id: ItemId) -> Option<ItemId> {
        self.template_parts(id).args
    }

    /// `MDTemplateNameAndArguments.parseInternal`.
    pub(crate) fn parse_template_name_and_arguments(&mut self, id: ItemId) -> MdResult<()> {
        if self.peek() != '?' || self.peek_at(1) != '$' {
            return Err(MdException::new("Invalid TemplateNameandArguments"));
        }
        self.increment(); // skip the '?'
        self.increment(); // skip the '$'
        self.push_template_context();
        let name = self.new_basic_name();
        if let Item::TemplateNameAndArguments(t) = self.item_mut(id) {
            t.template_name = Some(name);
        }
        self.parse(name)?;
        let args = self.new_template_arguments_list();
        if let Item::TemplateNameAndArguments(t) = self.item_mut(id) {
            t.args = Some(args);
        }
        self.parse(args)?;
        self.pop_context();
        Ok(())
    }

    /// `MDTemplateNameAndArguments.insert`.
    pub(crate) fn insert_template_name_and_arguments(&mut self, id: ItemId, sb: &mut String) {
        let parts = self.template_parts(id);
        let (name, args) = match (parts.template_name, parts.args) {
            (Some(n), Some(a)) => (n, a),
            _ => return,
        };
        let mut args_builder = String::new();
        self.insert(args, &mut args_builder);
        insert_string(sb, ">");
        if args_builder.ends_with('>') {
            insert_string(sb, " ");
        }
        insert_string(sb, &args_builder);
        insert_string(sb, "<");
        self.insert(name, sb);
    }
}
