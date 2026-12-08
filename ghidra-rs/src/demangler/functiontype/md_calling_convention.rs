//! Calling conventions (`MDCallingConvention`).

use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang::{insert_string, MdMang};
use crate::demangler::md_parsable_item::*;

impl MdMang {
    /// `new MDCallingConvention(dmang)`.
    pub(crate) fn new_calling_convention(&mut self) -> ItemId {
        self.alloc("MDCallingConvention", 0, Item::CallingConvention(CallingConvention::default()))
    }

    /// `MDCallingConvention.parseInternal`.
    pub(crate) fn parse_calling_convention(&mut self, id: ItemId) -> MdResult<()> {
        let ch = self.get_and_increment();
        let exported = ((ch as i64 - 'A' as i64) % 2) == 1;
        let convention = match ch {
            'A' | 'B' => "__cdecl",
            'C' | 'D' => "__pascal",
            'E' | 'F' => "__thiscall",
            'G' | 'H' => "__stdcall",
            'I' | 'J' => "__fastcall",
            'K' | 'L' => "",
            'M' | 'N' => "__clrcall",
            'O' | 'P' => "__eabi",
            'Q' | 'R' => "__vectorcall",
            'S' | 'T' => "__swift_1",
            'U' | 'V' => "__swift_2",
            'W' | 'X' => "__swiftasynccall",
            'Y' | 'Z' => "",
            _ => return Err(MdException::new(format!("Unknown calling convention {ch}\n"))),
        };
        let info_name = match ch {
            'K' | 'L' => "(KL blank convention)",
            'Y' | 'Z' => "(YZ blank convention)",
            _ => convention,
        };
        self.parse_info_push(1, info_name);
        self.parse_info_pop();
        if let Item::CallingConvention(c) = self.item_mut(id) {
            c.convention = convention.to_string();
            c.exported = exported;
        }
        Ok(())
    }

    /// `MDCallingConvention.insert`.
    pub(crate) fn insert_calling_convention(&mut self, id: ItemId, sb: &mut String) {
        let conv = match self.item_of(id) {
            Item::CallingConvention(c) => c.convention.clone(),
            _ => return,
        };
        insert_string(sb, &conv);
    }

    /// `MDCallingConvention.isExported`.
    pub(crate) fn calling_convention_is_exported(&self, id: ItemId) -> bool {
        matches!(self.item_of(id), Item::CallingConvention(c) if c.exported)
    }
}
