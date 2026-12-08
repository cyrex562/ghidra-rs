//! Numbered (local) namespaces (`MDNumberedNamespace`).

use crate::demangler::md_exception::MdResult;
use crate::demangler::md_mang::{insert_string, MdMang};
use crate::demangler::md_parsable_item::*;

impl MdMang {
    /// `new MDNumberedNamespace(dmang)`.
    pub(crate) fn new_numbered_namespace(&mut self) -> ItemId {
        let num = self.new_encoded_number(false);
        self.alloc("MDNumberedNamespace", 0, Item::NumberedNamespace(NumberedNamespace { num }))
    }

    /// `MDNumberedNamespace.getName`.
    pub(crate) fn numbered_namespace_name(&mut self, id: ItemId) -> String {
        let num = match self.item_of(id) {
            Item::NumberedNamespace(n) => n.num,
            _ => panic!("MdMang: item {id:?} is not an MDNumberedNamespace"),
        };
        format!("`{}'", self.to_string_of(num))
    }

    /// `MDNumberedNamespace.parseInternal`.
    pub(crate) fn parse_numbered_namespace(&mut self, id: ItemId) -> MdResult<()> {
        let num = match self.item_of(id) {
            Item::NumberedNamespace(n) => n.num,
            _ => return Ok(()),
        };
        self.parse(num)
    }

    /// `MDNumberedNamespace.insert`.
    pub(crate) fn insert_numbered_namespace(&mut self, id: ItemId, sb: &mut String) {
        let name = self.numbered_namespace_name(id);
        insert_string(sb, &name);
    }
}
