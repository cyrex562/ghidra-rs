//! A basic name plus its qualification (`MDQualifiedBasicName`).

use crate::demangler::md_exception::MdResult;
use crate::demangler::md_mang::{insert_string, MdMang};
use crate::demangler::md_parsable_item::*;

impl MdMang {
    /// `new MDQualifiedBasicName(dmang)`.
    pub(crate) fn new_qualified_basic_name(&mut self) -> ItemId {
        let basic_name = self.new_basic_name();
        let qualification = self.new_qualification();
        self.alloc(
            "MDQualifiedBasicName",
            0,
            Item::QualifiedBasicName(QualifiedBasicName { basic_name, qualification }),
        )
    }

    /// `MDQualifiedBasicName.getBasicName` and `getQualification`.
    pub(crate) fn qualified_basic_name_parts(&self, id: ItemId) -> (ItemId, ItemId) {
        match self.item_of(id) {
            Item::QualifiedBasicName(q) => (q.basic_name, q.qualification),
            _ => panic!("MdMang: item {id:?} is not an MDQualifiedBasicName"),
        }
    }

    /// `MDQualifiedBasicName.parseInternal`.
    pub(crate) fn parse_qualified_basic_name(&mut self, id: ItemId) -> MdResult<()> {
        let (basic_name, qualification) = self.qualified_basic_name_parts(id);
        self.parse(basic_name)?;
        self.parse(qualification)?;
        if self.basic_name_is_constructor(basic_name) {
            let mut builder = String::new();
            self.qualification_insert_head_qualifier(qualification, &mut builder);
            self.basic_name_set_name(basic_name, builder);
            let head = self.qualification_head(qualification);
            self.basic_name_set_xtor_qual(basic_name, head);
        } else if self.basic_name_is_destructor(basic_name) {
            let mut builder = String::new();
            self.qualification_insert_head_qualifier(qualification, &mut builder);
            insert_string(&mut builder, "~");
            self.basic_name_set_name(basic_name, builder);
            let head = self.qualification_head(qualification);
            self.basic_name_set_xtor_qual(basic_name, head);
        }
        Ok(())
    }

    /// `MDQualifiedBasicName.insert`.
    pub(crate) fn insert_qualified_basic_name(&mut self, id: ItemId, sb: &mut String) {
        let (basic_name, qualification) = self.qualified_basic_name_parts(id);
        self.insert(basic_name, sb);
        if self.qualification_has_content(qualification) {
            insert_string(sb, "::");
            self.insert(qualification, sb);
        }
    }
}
