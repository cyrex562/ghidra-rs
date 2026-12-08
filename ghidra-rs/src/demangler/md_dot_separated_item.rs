//! A symbol made of dot-separated mangled pieces (`MDDotSeparatedItem`).
//!
//! The Java class demangles each piece with a new instance of the same `MDMang` subclass (created
//! through reflection) and keeps the resulting items in a private list that has no accessor and no
//! `insert`. Nothing in `orig_src` or the 12.2 sources constructs it. The port keeps the demangled
//! text of each piece.

use crate::demangler::md_exception::MdResult;
use crate::demangler::md_mang::MdMang;
use crate::demangler::md_parsable_item::*;

impl MdMang {
    /// `new MDDotSeparatedItem(dmang)`.
    pub(crate) fn new_dot_separated_item(&mut self) -> ItemId {
        self.alloc("MDDotSeparatedItem", 0, Item::DotSeparated(DotSeparatedItem::default()))
    }

    /// `MDDotSeparatedItem.parseInternal`.
    pub(crate) fn parse_dot_separated(&mut self, id: ItemId) -> MdResult<()> {
        let whole = self.get_mangled_symbol().to_string();
        if self.get_index() != 0 {
            return Ok(());
        }
        let first_is_dot = self.peek() == '.';
        // Java String.split drops trailing empty strings.
        let mut pieces: Vec<&str> = whole.split('.').collect();
        while pieces.last().map_or(false, |p| p.is_empty()) {
            pieces.pop();
        }
        let mut sub_items = Vec::new();
        for sub in pieces {
            let mut sub_mang = MdMang::with_variant(self.variant.clone());
            sub_mang.set_architecture_size(self.get_architecture_size());
            sub_mang.set_is_function(self.is_function());
            sub_mang.set_mangled_symbol(sub);
            let item = sub_mang.demangle()?;
            sub_items.push(item.map(|i| sub_mang.to_string_of(i)));
        }
        if let Item::DotSeparated(d) = self.item_mut(id) {
            d.first_is_dot = first_is_dot;
            d.sub_items = sub_items;
        }
        Ok(())
    }
}
