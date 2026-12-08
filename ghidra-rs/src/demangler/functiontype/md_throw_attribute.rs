//! Exception specifications (`MDThrowAttribute`).

use crate::demangler::md_exception::MdResult;
use crate::demangler::md_mang::{append_string, MdMang};
use crate::demangler::md_parsable_item::*;

impl MdMang {
    /// `new MDThrowAttribute(dmang)`.
    pub(crate) fn new_throw_attribute(&mut self) -> ItemId {
        let args_list = self.new_arguments_list();
        self.alloc(
            "MDThrowAttribute",
            0,
            Item::ThrowAttribute(ThrowAttribute { args_list, is_no_except: false, has_throw: true }),
        )
    }

    /// `MDThrowAttribute.parseInternal`.
    pub(crate) fn parse_throw_attribute(&mut self, id: ItemId) -> MdResult<()> {
        let args_list = match self.item_of(id) {
            Item::ThrowAttribute(t) => t.args_list,
            _ => return Ok(()),
        };
        if self.peek() == '_' && self.peek_at(1) == 'E' {
            self.increment_by(2);
            if let Item::ThrowAttribute(t) = self.item_mut(id) {
                t.is_no_except = true;
                t.has_throw = false;
            }
        } else if self.peek() == 'Z' {
            self.increment();
            if let Item::ThrowAttribute(t) = self.item_mut(id) {
                t.has_throw = false;
            }
        } else {
            self.parse(args_list)?;
        }
        Ok(())
    }

    /// `MDThrowAttribute.insert`.
    pub(crate) fn insert_throw_attribute(&mut self, id: ItemId, sb: &mut String) {
        let (args_list, no_except, has_throw) = match self.item_of(id) {
            Item::ThrowAttribute(t) => (t.args_list, t.is_no_except, t.has_throw),
            _ => return,
        };
        if no_except {
            append_string(sb, "noexcept");
        } else if has_throw {
            append_string(sb, "throw(");
            self.insert(args_list, sb);
            append_string(sb, ")");
        }
    }
}
