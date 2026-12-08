//! `__based(...)` attributes (`MDBasedAttribute`).

use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang::{append_string, insert_spaced_string, insert_string, MdMang};
use crate::demangler::md_parsable_item::*;

const PREFIX_EMIT_CLAUSE_BASED: &str = "__based(";
const SUFFIX_EMIT_CLAUSE_BASED: &str = ")";

impl MdMang {
    /// `new MDBasedAttribute(dmang)`.
    pub(crate) fn new_based_attribute(&mut self) -> ItemId {
        self.alloc("MDBasedAttribute", 0, Item::Based(BasedAttribute::default()))
    }

    fn based(&self, id: ItemId) -> &BasedAttribute {
        match self.item_of(id) {
            Item::Based(b) => b,
            _ => panic!("MdMang: item {id:?} is not an MDBasedAttribute"),
        }
    }

    /// `MDBasedAttribute.isBasedPtrBased`.
    pub(crate) fn based_is_based_ptr_based(&self, id: ItemId) -> bool {
        self.based(id).based_ptr_based
    }

    /// `MDBasedAttribute.parseInternal`.
    pub(crate) fn parse_based_attribute(&mut self, id: ItemId) -> MdResult<()> {
        if let Item::Based(b) = self.item_mut(id) {
            b.parsed = true;
        }
        let boolean_32_bit_symbols = self.get_architecture_size() != 16;
        let mut based_name: Option<String> = None;
        let mut based_ptr_based = false;
        if boolean_32_bit_symbols {
            match self.get_and_increment() {
                '0' => based_name = Some("void".to_string()),
                '2' => {
                    let qn = self.new_qualified_name();
                    self.parse(qn)?;
                    based_name = Some(self.to_string_of_raw(qn));
                }
                '5' => based_ptr_based = true,
                MdMang::DONE => return Err(MdException::new("Missing based value.")),
                _ => based_name = Some(String::new()),
            }
        } else {
            match self.get_and_increment() {
                '0' => based_name = Some("void".to_string()),
                '1' => based_name = Some("__self".to_string()),
                '2' => based_name = Some("NYI:__near*".to_string()),
                '3' => based_name = Some("NYI:__far*".to_string()),
                '4' => based_name = Some("NYI:__huge*".to_string()),
                '5' => based_ptr_based = true,
                '6' => based_name = Some("NYI:__segment".to_string()),
                '7' => {
                    let bn = self.new_basic_name();
                    self.parse(bn)?;
                    let mut sb = String::new();
                    self.insert(bn, &mut sb);
                    append_string(&mut sb, "\")");
                    insert_string(&mut sb, "__segmname(\"");
                    based_name = Some(sb);
                }
                '8' => based_name = Some("NYI:<segment-address-of-variable>".to_string()),
                MdMang::DONE => return Err(MdException::new("Missing based value.")),
                _ => based_name = Some(String::new()),
            }
        }
        if let Item::Based(b) = self.item_mut(id) {
            b.based_name = based_name;
            b.based_ptr_based = based_ptr_based;
        }
        Ok(())
    }

    /// `MDBasedAttribute.insert`.
    pub(crate) fn insert_based_attribute(&mut self, id: ItemId, sb: &mut String) {
        let b = self.based(id).clone();
        if !b.parsed {
            return;
        }
        if b.based_ptr_based {
            sb.clear();
            sb.push('\0');
            return;
        }
        insert_spaced_string(sb, SUFFIX_EMIT_CLAUSE_BASED);
        insert_string(sb, b.based_name.as_deref().unwrap_or(""));
        insert_string(sb, PREFIX_EMIT_CLAUSE_BASED);
    }

    /// `MDBasedAttribute.append`.
    pub(crate) fn append_based_attribute(&mut self, id: ItemId, sb: &mut String) {
        let b = self.based(id).clone();
        if !b.parsed {
            return;
        }
        if b.based_ptr_based {
            sb.clear();
            sb.push('\0');
            return;
        }
        append_string(sb, " ");
        append_string(sb, PREFIX_EMIT_CLAUSE_BASED);
        append_string(sb, b.based_name.as_deref().unwrap_or(""));
        append_string(sb, SUFFIX_EMIT_CLAUSE_BASED);
    }

    /// Insert into a fresh builder *without* the NUL clean-up of `toString()` (the Java code
    /// builds `qnBuilder` by hand with `insert`).
    pub(crate) fn to_string_of_raw(&mut self, id: ItemId) -> String {
        let mut sb = String::new();
        self.insert(id, &mut sb);
        sb
    }
}
