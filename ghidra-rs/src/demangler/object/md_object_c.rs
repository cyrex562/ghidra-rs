//! C objects (`MDObjectC`): plain C symbols, optionally decorated with a calling convention.

use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang::MdMang;
use crate::demangler::md_parsable_item::*;

const CALLING_CONVENTION: [&str; 4] = ["__cdecl", "__stdcall", "__fastcall", "__vectorcall"];

impl MdMang {
    /// `new MDObjectC(dmang)`.
    pub(crate) fn new_object_c(&mut self) -> ItemId {
        let name = self.new_fragment_name();
        self.alloc(
            "MDObjectC",
            0,
            Item::ObjectC(ObjectC { name, convention_index: -1, num_parameter_bytes: 0 }),
        )
    }

    fn object_c(&self, id: ItemId) -> &ObjectC {
        match self.item_of(id) {
            Item::ObjectC(o) => o,
            _ => panic!("MdMang: item {id:?} is not an MDObjectC"),
        }
    }

    fn object_c_mut(&mut self, id: ItemId) -> &mut ObjectC {
        match self.item_mut(id) {
            Item::ObjectC(o) => o,
            _ => panic!("MdMang: item {id:?} is not an MDObjectC"),
        }
    }

    /// `MDObjectC.getName`.
    pub(crate) fn object_c_name(&self, id: ItemId) -> String {
        self.fragment_name_get(self.object_c(id).name)
    }

    /// `MDObjectC.getCallingConvention` (`None` where Java returns `null`).
    pub(crate) fn object_c_calling_convention(&self, id: ItemId) -> Option<&'static str> {
        let index = self.object_c(id).convention_index;
        if index == -1 {
            None
        } else {
            Some(CALLING_CONVENTION[index as usize])
        }
    }

    /// `MDObjectC.getNumParameterBytes`.
    pub(crate) fn object_c_num_parameter_bytes(&self, id: ItemId) -> i32 {
        self.object_c(id).num_parameter_bytes
    }

    /// `MDObjectC.parseInternal`.
    pub(crate) fn parse_object_c(&mut self, id: ItemId) -> MdResult<()> {
        let name = self.object_c(id).name;
        if !self.is_function() {
            return self.parse(name);
        }
        let index = self.get_index();
        let mut c = self.peek();
        let mut convention_index;
        if c == '@' {
            convention_index = 2;
            self.next();
        } else if c == '_' {
            convention_index = 0; // will be 0 or 1
            self.next();
        } else {
            convention_index = 3;
        }
        self.object_c_mut(id).convention_index = convention_index;
        self.parse(name)?; // this strips a trailing '@' if it exists
        c = self.peek();
        if c == '@' {
            if convention_index != 3 {
                return Err(MdException::new("Error parsing C Object calling convention"));
            }
            self.next(); // skip the '@'
        } else if convention_index == 0 && self.mangled_char_at(self.get_index() - 1) == '@' {
            convention_index = 1;
        }
        self.object_c_mut(id).convention_index = convention_index;
        if self.get_architecture_size() != 32 && convention_index != 3 {
            self.object_c_mut(id).convention_index = -1;
            self.set_index(index); // reset the iterator back to the original location
            return self.parse(name);
        }
        if convention_index != 0 {
            let bytes = self.parse_num_parameter_bytes()?;
            self.object_c_mut(id).num_parameter_bytes = bytes;
        }
        Ok(())
    }

    /// `MDObjectC.parseNumParameterBytes`: the rest of the symbol must be an integer.
    fn parse_num_parameter_bytes(&mut self) -> MdResult<i32> {
        let loc = self.get_index();
        let rest = self.mangled_tail(loc);
        let remaining = self.get_num_chars_remaining().max(0) as usize;
        self.set_index(loc + remaining);
        rest.parse::<i32>()
            .map_err(|_| MdException::new("Error parsing C Object calling convention"))
    }

    /// `MDObjectC.insert` (plain appends, as in Java).
    pub(crate) fn insert_object_c(&mut self, id: ItemId, sb: &mut String) {
        let o = self.object_c(id).clone();
        let has_convention = (1..=3).contains(&o.convention_index);
        if has_convention {
            sb.push_str(CALLING_CONVENTION[o.convention_index as usize]);
            sb.push(' ');
        }
        let name = self.to_string_of(o.name);
        sb.push_str(&name);
        if has_convention {
            sb.push(',');
            sb.push_str(&o.num_parameter_bytes.to_string());
        }
    }
}
