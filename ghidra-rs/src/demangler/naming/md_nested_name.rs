//! Nested objects used as names (`MDNestedName`).

use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang::{insert_string, MdMang};
use crate::demangler::md_parsable_item::*;

impl MdMang {
    /// `new MDNestedName(dmang)`.
    pub(crate) fn new_nested_name(&mut self) -> ItemId {
        self.alloc("MDNestedName", 0, Item::NestedName(NestedName::default()))
    }

    /// `MDNestedName.getMangled`.
    pub(crate) fn nested_name_mangled(&self, id: ItemId) -> String {
        match self.item_of(id) {
            Item::NestedName(n) => n.mangled.clone(),
            _ => String::new(),
        }
    }

    /// `MDNestedName.getNestedObject`.
    pub(crate) fn nested_name_object(&self, id: ItemId) -> Option<ItemId> {
        match self.item_of(id) {
            Item::NestedName(n) => n.object_cpp,
            _ => None,
        }
    }

    /// `MDNestedName.parseInternal`.
    pub(crate) fn parse_nested_name(&mut self, id: ItemId) -> MdResult<()> {
        if self.peek() != '?' {
            return Err(MdException::new("Missing '?' in MDNestedName parsing"));
        }
        if self.peek_at(1) == '?' && !self.is_llvm_processing_mode() {
            self.increment(); // skip the first '?'
        }
        let begin = self.get_index();
        let obj = self.new_object_cpp(false);
        self.parse(obj)?; // there is another '?' processed here
        let obj = self.get_embedded_object(obj);
        let end = self.get_index();
        let mangled = self.mangled_substring(begin, end);
        if let Item::NestedName(n) = self.item_mut(id) {
            n.object_cpp = Some(obj);
            n.mangled = mangled;
        }
        Ok(())
    }

    /// `MDNestedName.insert`.
    pub(crate) fn insert_nested_name(&mut self, id: ItemId, sb: &mut String) {
        let obj = match self.nested_name_object(id) {
            Some(o) => o,
            None => return,
        };
        insert_string(sb, "'");
        let text = self.to_string_of(obj);
        insert_string(sb, &text);
        insert_string(sb, "`");
    }
}
