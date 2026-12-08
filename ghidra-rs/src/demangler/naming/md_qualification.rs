//! Qualification lists (`MDQualification`).

use crate::demangler::md_exception::MdResult;
use crate::demangler::md_mang::{insert_string, MdMang};
use crate::demangler::md_parsable_item::*;

impl MdMang {
    /// `new MDQualification(dmang)`.
    pub(crate) fn new_qualification(&mut self) -> ItemId {
        self.alloc("MDQualification", 0, Item::Qualification(Qualification::default()))
    }

    pub(crate) fn qualification_quals(&self, id: ItemId) -> Vec<ItemId> {
        match self.item_of(id) {
            Item::Qualification(q) => q.quals.clone(),
            _ => panic!("MdMang: item {id:?} is not an MDQualification"),
        }
    }

    /// `MDQualification.hasContent`.
    pub(crate) fn qualification_has_content(&self, id: ItemId) -> bool {
        !self.qualification_quals(id).is_empty()
    }

    /// `MDQualification.getHead`.
    pub(crate) fn qualification_head(&self, id: ItemId) -> Option<ItemId> {
        self.qualification_quals(id).first().copied()
    }

    /// `MDQualification.insertHeadQualifier`.
    pub(crate) fn qualification_insert_head_qualifier(&mut self, id: ItemId, sb: &mut String) {
        if let Some(head) = self.qualification_head(id) {
            self.insert(head, sb);
        }
    }

    /// `MDQualifier.isInterface`.
    pub(crate) fn qualifier_is_interface(&self, id: ItemId) -> bool {
        self.qualifier(id).name_interface.is_some()
    }

    /// `MDQualification.parseInternal`.
    pub(crate) fn parse_qualification(&mut self, id: ItemId) -> MdResult<()> {
        while self.peek() != MdMang::DONE && self.peek() != '@' {
            let loc = self.get_index();
            let qual = self.new_qualifier();
            self.parse(qual)?;
            if self.get_index() == loc {
                break;
            }
            if let Item::Qualification(q) = self.item_mut(id) {
                q.quals.push(qual);
            }
        }
        if self.peek() == '@' {
            self.increment(); // skip past '@'
        }
        Ok(())
    }

    /// `MDQualification.insert`: `MDMang.insert(StringBuilder, MDQualification)`, which the Java
    /// VS variants override with `insert_VSAll`.
    pub(crate) fn insert_qualification(&mut self, id: ItemId, sb: &mut String) {
        let vs_all = self.variant.is_vs();
        self.insert_qualification_impl(id, sb, vs_all);
    }

    /// `MDQualification.insert_MdVersion` (`vs_all == false`) and `insert_VSAll` (`true`). The
    /// two differ only in the closing `[` appended when the last qualifier is an interface.
    fn insert_qualification_impl(&mut self, id: ItemId, sb: &mut String, vs_all: bool) {
        let quals = self.qualification_quals(id);
        let last = quals.len().wrapping_sub(1);
        let mut is_interface = false;
        for (i, qual) in quals.iter().enumerate() {
            if is_interface {
                insert_string(sb, "[");
            }
            is_interface = self.qualifier_is_interface(*qual);
            if is_interface {
                insert_string(sb, "]");
            }
            self.insert(*qual, sb);
            if i != last {
                insert_string(sb, "::");
            }
        }
        if !vs_all && is_interface {
            insert_string(sb, "[");
        }
    }
}
