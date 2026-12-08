//! A reusable name plus its qualification (`MDQualifiedName`).

use crate::demangler::md_exception::MdResult;
use crate::demangler::md_mang::{insert_string, MdMang};
use crate::demangler::md_parsable_item::*;

impl MdMang {
    /// `new MDQualifiedName(dmang)`.
    pub(crate) fn new_qualified_name(&mut self) -> ItemId {
        let name = self.new_reusable_name();
        let qualification = self.new_qualification();
        self.alloc("MDQualifiedName", 0, Item::QualifiedName(QualifiedName { name, qualification }))
    }

    pub(crate) fn qualified_name_parts(&self, id: ItemId) -> (ItemId, ItemId) {
        match self.item_of(id) {
            Item::QualifiedName(q) => (q.name, q.qualification),
            _ => panic!("MdMang: item {id:?} is not an MDQualifiedName"),
        }
    }

    /// `MDQualifiedName.getName` (the text of the reusable name).
    pub(crate) fn qualified_name_get_name(&mut self, id: ItemId) -> String {
        let (name, _) = self.qualified_name_parts(id);
        self.to_string_of(name)
    }

    /// `MDQualifiedName.parseInternal`.
    pub(crate) fn parse_qualified_name(&mut self, id: ItemId) -> MdResult<()> {
        let (name, qualification) = self.qualified_name_parts(id);
        self.parse(name)?;
        self.parse(qualification)
    }

    /// `MDQualifiedName.insert`.
    pub(crate) fn insert_qualified_name(&mut self, id: ItemId, sb: &mut String) {
        let (name, qualification) = self.qualified_name_parts(id);
        self.insert(name, sb);
        if self.qualification_has_content(qualification) {
            insert_string(sb, "::");
            self.insert(qualification, sb);
        }
    }
}
