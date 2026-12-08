//! One component of a qualification (`MDQualifier`).

use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang::{append_string, insert_string, MdMang};
use crate::demangler::md_mang_utils::create_standard_anonymous_namespace_node;
use crate::demangler::md_parsable_item::*;

const ANONYMOUS_NAMESPACE: &str = "`anonymous namespace'";
const UNKNOWN_NAMESPACE: &str = "MDMANG_UNK_QUALIFICATION";

impl MdMang {
    /// `new MDQualifier(dmang)`.
    pub(crate) fn new_qualifier(&mut self) -> ItemId {
        self.alloc("MDQualifier", 0, Item::Qualifier(Qualifier::default()))
    }

    pub(crate) fn qualifier(&self, id: ItemId) -> &Qualifier {
        match self.item_of(id) {
            Item::Qualifier(q) => q,
            _ => panic!("MdMang: item {id:?} is not an MDQualifier"),
        }
    }

    fn qualifier_mut(&mut self, id: ItemId) -> &mut Qualifier {
        match self.item_mut(id) {
            Item::Qualifier(q) => q,
            _ => panic!("MdMang: item {id:?} is not an MDQualifier"),
        }
    }

    /// `MDQualifier.getAnonymousName`.
    pub(crate) fn qualifier_anonymous_name(&mut self, id: ItemId) -> String {
        match self.qualifier(id).name_anonymous {
            Some(n) => self.reusable_name_get(n),
            None => String::new(),
        }
    }

    /// `MDQualifier.getLocalNamespace`.
    pub(crate) fn qualifier_local_namespace(&mut self, id: ItemId) -> String {
        match self.qualifier(id).name_numbered {
            Some(n) => self.numbered_namespace_name(n),
            None => String::new(),
        }
    }

    /// `MDQualifier.getLocalNamespaceNumber`.
    pub(crate) fn qualifier_local_namespace_number(&mut self, id: ItemId) -> String {
        match self.qualifier(id).name_numbered {
            Some(n) => {
                let num = match self.item_of(n) {
                    Item::NumberedNamespace(nn) => nn.num,
                    _ => return String::new(),
                };
                self.to_string_of(num)
            }
            None => String::new(),
        }
    }

    /// `MDQualifier.parseInternal`.
    pub(crate) fn parse_qualifier(&mut self, id: ItemId) -> MdResult<()> {
        if self.peek() != '?' {
            let n = self.new_reusable_name();
            self.parse(n)?;
            self.qualifier_mut(id).name = Some(n);
            return Ok(());
        }
        match self.peek_at(1) {
            '?' => {
                let n = self.new_nested_name();
                self.parse(n)?;
                self.qualifier_mut(id).name_nested = Some(n);
            }
            '$' => {
                let n = self.new_reusable_name();
                self.parse(n)?;
                self.qualifier_mut(id).template_name = Some(n);
            }
            'A' => {
                self.parse_info_push(0, "FragmentName from Anonymous Namespace");
                self.increment();
                let n = self.new_reusable_name();
                self.parse(n)?;
                self.qualifier_mut(id).name_anonymous = Some(n);
                self.parse_info_pop();
            }
            'I' => {
                self.parse_info_push(0, "InterfaceName from NameFragment");
                self.increment();
                self.increment();
                let n = self.new_reusable_name();
                self.parse(n)?;
                self.qualifier_mut(id).name_interface = Some(n);
                self.parse_info_pop();
            }
            'C' if self.process_qual_c_as_special_fragment() => {
                self.parse_info_push(0, "NameC");
                self.increment();
                self.increment();
                let frag = self.new_fragment_name();
                self.fragment_name_keep_terminator(frag);
                self.parse(frag)?;
                self.qualifier_mut(id).name_c = Some(frag);
                self.parse_info_pop();
            }
            '0'..='9' | 'C' | 'B' | 'D' | 'E' | 'F' | 'G' | 'H' | 'J' | 'K' | 'L' | 'M' | 'N' | 'O' | 'P' => {
                self.increment();
                let n = self.new_numbered_namespace();
                self.parse(n)?;
                self.qualifier_mut(id).name_numbered = Some(n);
            }
            'Q' => {
                self.parse_info_push(0, "InterfaceName from QualifiedName");
                self.increment();
                self.increment();
                let q = self.new_qualification();
                self.parse(q)?;
                self.qualifier_mut(id).name_q = Some(q);
                self.parse_info_pop();
            }
            _ => {
                if !self.is_llvm_processing_mode() {
                    return Err(MdException::new("SpecialName not expected in qualification list"));
                }
                let n = self.new_nested_name();
                self.parse(n)?;
                self.qualifier_mut(id).name_nested = Some(n);
            }
        }
        Ok(())
    }

    /// `MDQualifier.insert`.
    pub(crate) fn insert_qualifier(&mut self, id: ItemId, sb: &mut String) {
        let q = self.qualifier(id).clone();
        if let Some(n) = q.name {
            self.insert(n, sb);
        } else if let Some(n) = q.template_name {
            self.insert(n, sb);
        } else if let Some(n) = q.name_anonymous {
            if self.get_output_options().use_encoded_anonymous_namespace() {
                let name = self.reusable_name_get(n);
                insert_string(sb, &create_standard_anonymous_namespace_node(&name));
            } else {
                insert_string(sb, ANONYMOUS_NAMESPACE);
            }
        } else if let Some(n) = q.name_interface {
            self.insert(n, sb);
        } else if let Some(n) = q.name_nested {
            self.insert(n, sb);
        } else if let Some(n) = q.name_numbered {
            self.insert(n, sb);
        } else if let Some(n) = q.name_q {
            let mut name_q_builder = String::new();
            self.insert(n, &mut name_q_builder);
            insert_string(&mut name_q_builder, "[");
            append_string(&mut name_q_builder, "]");
            insert_string(sb, &name_q_builder);
        } else if let Some(n) = q.name_c {
            self.insert(n, sb);
        } else {
            insert_string(sb, UNKNOWN_NAMESPACE);
        }
    }
}
