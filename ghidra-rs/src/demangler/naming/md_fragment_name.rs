//! Name fragments (`MDFragmentName`).

use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang::{insert_string, MdMang, Variant};
use crate::demangler::md_mang_utils::create_standard_anonymous_namespace_node;
use crate::demangler::md_parsable_item::*;

fn is_fragment_char(ch: char, allow_dot: bool) -> bool {
    ch.is_alphabetic()
        || ch.is_numeric()
        || ch == '_'
        || ch == '$'
        || ch == '<'
        || ch == '>'
        || ch == '-'
        || (allow_dot && ch == '.')
}

impl MdMang {
    /// `new MDFragmentName(dmang)`.
    pub(crate) fn new_fragment_name(&mut self) -> ItemId {
        self.alloc(
            "MDFragmentName",
            0,
            Item::FragmentName(FragmentName { name: None, strip_terminator: true }),
        )
    }

    pub(crate) fn fragment(&self, id: ItemId) -> &FragmentName {
        match self.item_of(id) {
            Item::FragmentName(f) => f,
            _ => panic!("MdMang: item {id:?} is not an MDFragmentName"),
        }
    }

    /// `MDFragmentName.getName` (empty where Java would return `null`).
    pub(crate) fn fragment_name_get(&self, id: ItemId) -> String {
        self.fragment(id).name.clone().unwrap_or_default()
    }

    /// `MDFragmentName.setName`.
    pub(crate) fn fragment_name_set(&mut self, id: ItemId, name: String) {
        if let Item::FragmentName(f) = self.item_mut(id) {
            f.name = Some(name);
        }
    }

    /// `MDFragmentName.keepTerminator`.
    pub(crate) fn fragment_name_keep_terminator(&mut self, id: ItemId) {
        if let Item::FragmentName(f) = self.item_mut(id) {
            f.strip_terminator = false;
        }
    }

    /// `MDMang.parseFragmentName(MDFragmentName)` (with the VS and genericizing overrides).
    fn parse_fragment_name_hook(&mut self) -> MdResult<String> {
        let name = if self.variant.is_vs() {
            self.parse_fragment_name_vs2_all()?
        } else {
            self.parse_fragment_name_md()
        };
        if let Variant::Genericize(g) = &mut self.variant {
            g.create_and_append_generic_fragment(&name);
        }
        Ok(name)
    }

    /// `MDFragmentName.parseFragmentName_Md`.
    fn parse_fragment_name_md(&mut self) -> String {
        let mut frag = String::new();
        loop {
            let ch = self.peek();
            if ch == MdMang::DONE || !is_fragment_char(ch, true) {
                break;
            }
            frag.push(ch);
            self.next();
        }
        frag
    }

    /// `MDFragmentName.parseFragmentName_VS2All`.
    fn parse_fragment_name_vs2_all(&mut self) -> MdResult<String> {
        let mut frag = String::new();
        loop {
            let ch = self.peek();
            if ch == MdMang::DONE {
                break;
            }
            if ch == '.' {
                return Err(MdException::new("Illegal '.' character in MDFragmentName"));
            }
            if !is_fragment_char(ch, false) {
                break;
            }
            frag.push(ch);
            self.next();
        }
        Ok(frag)
    }

    /// `MDFragmentName.parseInternal`.
    pub(crate) fn parse_fragment_name(&mut self, id: ItemId) -> MdResult<()> {
        let name = self.parse_fragment_name_hook()?;
        self.fragment_name_set(id, name);
        if self.peek() == '@' && self.fragment(id).strip_terminator {
            self.increment();
        }
        Ok(())
    }

    /// `MDFragmentName.insert`.
    pub(crate) fn insert_fragment_name(&mut self, id: ItemId, sb: &mut String) {
        let name = self.fragment_name_get(id);
        if self.get_output_options().use_encoded_anonymous_namespace() {
            insert_string(sb, &create_standard_anonymous_namespace_node(&name));
        } else {
            insert_string(sb, &name);
        }
    }
}
