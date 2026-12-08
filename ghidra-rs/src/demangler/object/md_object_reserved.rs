//! Reserved objects: `MDObjectReserved` and its subclasses (`MDObjectBracket`, `MDObjectCatch`,
//! `MDObjectCatchSym`, `MDObjectCatchableType`, `MDObjectCatchableTypeArray`,
//! `MDObjectEHHandler`, `MDObjectThrowInfo`, `MDObjectTryBlockTable`, `MDObjectUnknownReserved`,
//! `MDObjectUnwindFunclet` and `MDObjectUnwindTable`), tagged by [`ReservedKind`].

use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang::{append_string, insert_spaced_string, insert_string, MdMang};
use crate::demangler::md_parsable_item::*;

fn reserved_class_name(kind: ReservedKind) -> &'static str {
    match kind {
        ReservedKind::Bracket => "MDObjectBracket",
        ReservedKind::Catch => "MDObjectCatch",
        ReservedKind::CatchSym => "MDObjectCatchSym",
        ReservedKind::CatchableType => "MDObjectCatchableType",
        ReservedKind::CatchableTypeArray => "MDObjectCatchableTypeArray",
        ReservedKind::EhHandler => "MDObjectEHHandler",
        ReservedKind::ThrowInfo => "MDObjectThrowInfo",
        ReservedKind::TryBlockTable => "MDObjectTryBlockTable",
        ReservedKind::UnknownReserved => "MDObjectUnknownReserved",
        ReservedKind::UnwindFunclet => "MDObjectUnwindFunclet",
        ReservedKind::UnwindTable => "MDObjectUnwindTable",
    }
}

impl MdMang {
    /// `new MDObjectXxx(dmang)` for the given reserved object kind.
    pub(crate) fn new_object_reserved(&mut self, kind: ReservedKind) -> ItemId {
        self.alloc(
            reserved_class_name(kind),
            0,
            Item::Reserved(ObjectReserved {
                kind,
                digits: String::new(),
                object_cpp: None,
                object_cpp_list: Vec::new(),
                data_type: None,
                remainder: String::new(),
                fragment_name: None,
                dollar_option: None,
            }),
        )
    }

    pub(crate) fn reserved(&self, id: ItemId) -> &ObjectReserved {
        match self.item_of(id) {
            Item::Reserved(r) => r,
            _ => panic!("MdMang: item {id:?} is not an MDObjectReserved"),
        }
    }

    fn reserved_mut(&mut self, id: ItemId) -> &mut ObjectReserved {
        match self.item_mut(id) {
            Item::Reserved(r) => r,
            _ => panic!("MdMang: item {id:?} is not an MDObjectReserved"),
        }
    }

    /// `MDObjectReserved.parseDigits`.
    fn reserved_parse_digits(&mut self) -> String {
        let mut ret = String::new();
        while self.peek() >= '0' && self.peek() <= '9' {
            ret.push(self.get_and_increment());
        }
        ret
    }

    /// Parses a fresh `MDObjectCPP`, optionally resolving it to its embedded object.
    fn reserved_parse_object_cpp(&mut self, embedded: bool) -> MdResult<ItemId> {
        let obj = self.new_object_cpp(false);
        self.parse(obj)?;
        Ok(if embedded { self.get_embedded_object(obj) } else { obj })
    }

    /// `MDObjectBracket.getPrefix`.
    pub(crate) fn bracket_prefix(&mut self, id: ItemId) -> String {
        let r = self.reserved(id).clone();
        let mut builder = String::new();
        if let Some(d) = r.dollar_option {
            insert_string(&mut builder, "]");
            self.insert(d, &mut builder);
            insert_string(&mut builder, "[");
        }
        insert_string(&mut builder, "]");
        if let Some(f) = r.fragment_name {
            self.insert(f, &mut builder);
        }
        insert_string(&mut builder, "[");
        builder
    }

    /// The `parseInternal` of every `MDObjectReserved` subclass.
    pub(crate) fn parse_object_reserved(&mut self, id: ItemId) -> MdResult<()> {
        match self.reserved(id).kind {
            ReservedKind::Bracket => {
                if self.peek() != '_' || self.peek_at(1) != '_' {
                    return Err(MdException::new("Missing prefix in MDObjectBracket parsing"));
                }
                self.increment_by(2); // skip the two underscores
                let fragment = self.new_fragment_name();
                self.reserved_mut(id).fragment_name = Some(fragment);
                self.parse(fragment)?;
                let mut frag_builder = String::new();
                self.insert(fragment, &mut frag_builder);
                self.fragment_name_set(fragment, frag_builder.to_uppercase());
                let obj = self.reserved_parse_object_cpp(true)?;
                self.reserved_mut(id).object_cpp = Some(obj);
            }
            ReservedKind::Catch | ReservedKind::UnwindFunclet => {
                let obj = self.reserved_parse_object_cpp(false)?;
                self.reserved_mut(id).object_cpp = Some(obj);
                self.increment(); // '$'
                let digits = self.reserved_parse_digits();
                self.reserved_mut(id).digits = digits;
            }
            ReservedKind::CatchSym => {
                let obj = self.reserved_parse_object_cpp(true)?;
                self.reserved_mut(id).object_cpp = Some(obj);
                self.increment(); // '$'
                let digits = self.reserved_parse_digits();
                self.reserved_mut(id).digits = digits;
            }
            ReservedKind::CatchableType => loop {
                let obj = self.reserved_parse_object_cpp(true)?;
                self.reserved_mut(id).object_cpp_list.push(obj);
                let digits = self.reserved_parse_digits();
                let empty = digits.is_empty();
                self.reserved_mut(id).digits = digits;
                if !(self.peek() != MdMang::DONE && empty) {
                    break;
                }
            },
            ReservedKind::CatchableTypeArray => {
                let digits = self.reserved_parse_digits();
                self.reserved_mut(id).digits = digits;
                let dt = self.parse_data_type(false)?;
                self.reserved_mut(id).data_type = Some(dt);
                self.parse(dt)?;
            }
            ReservedKind::ThrowInfo => {
                let digits = self.reserved_parse_digits();
                self.reserved_mut(id).digits = digits;
                let dt = self.parse_data_type(false)?;
                self.reserved_mut(id).data_type = Some(dt);
                self.parse(dt)?;
            }
            ReservedKind::EhHandler | ReservedKind::TryBlockTable | ReservedKind::UnwindTable => {
                let obj = self.reserved_parse_object_cpp(true)?;
                self.reserved_mut(id).object_cpp = Some(obj);
            }
            ReservedKind::UnknownReserved => {
                let index = self.get_index();
                let remainder = self.mangled_tail(index);
                self.reserved_mut(id).remainder = remainder;
                let skip = self.mangled_len().saturating_sub(self.get_index());
                self.increment_by(skip);
            }
        }
        Ok(())
    }

    /// The `insert` of every `MDObjectReserved` subclass.
    pub(crate) fn insert_object_reserved(&mut self, id: ItemId, sb: &mut String) {
        let r = self.reserved(id).clone();
        match r.kind {
            ReservedKind::Bracket => {
                if let Some(o) = r.object_cpp {
                    self.insert(o, sb);
                }
                let prefix = self.bracket_prefix(id);
                insert_spaced_string(sb, &prefix);
            }
            ReservedKind::Catch => {
                let obj = self.reserved_text(r.object_cpp);
                append_string(sb, &format!("[Catch,{}]{{{}}}", r.digits, obj));
            }
            ReservedKind::CatchSym => {
                let obj = self.reserved_text(r.object_cpp);
                append_string(sb, &format!("[CatchSym,{}]{{{}}}", r.digits, obj));
            }
            ReservedKind::UnwindFunclet => {
                let obj = self.reserved_text(r.object_cpp);
                append_string(sb, &format!("[UnwindFunclet,{}]{{{}}}", r.digits, obj));
            }
            ReservedKind::CatchableType => {
                append_string(sb, &format!("[CatchableType,{}]", r.digits));
                for o in &r.object_cpp_list {
                    let text = self.to_string_of(*o);
                    append_string(sb, &format!("{{{text}}}"));
                }
            }
            ReservedKind::CatchableTypeArray => {
                let dt = self.reserved_text(r.data_type);
                append_string(sb, &format!("[CatchableTypeArray,{}]{{{}}}", r.digits, dt));
            }
            ReservedKind::ThrowInfo => {
                let dt = self.reserved_text(r.data_type);
                append_string(sb, &format!("[ThrowInfo,{}]{{{}}}", r.digits, dt));
            }
            ReservedKind::EhHandler => {
                let obj = self.reserved_text(r.object_cpp);
                append_string(sb, &format!("[EHHandler]{{{obj}}}"));
            }
            ReservedKind::TryBlockTable => {
                let obj = self.reserved_text(r.object_cpp);
                append_string(sb, &format!("[TryblockTable]{{{obj}}}"));
            }
            ReservedKind::UnwindTable => {
                let obj = self.reserved_text(r.object_cpp);
                append_string(sb, &format!("[UnwindTable]{{{obj}}}"));
            }
            ReservedKind::UnknownReserved => sb.push_str(&r.remainder),
        }
    }

    /// Java string concatenation of an item: its `toString()` (or `null`).
    fn reserved_text(&mut self, item: Option<ItemId>) -> String {
        match item {
            Some(i) => self.to_string_of(i),
            None => "null".to_string(),
        }
    }
}
