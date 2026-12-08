//! Chooses the `MDTypeInfo` subclass from the code following a name (`MDTypeInfoParser`).

use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang::MdMang;
use crate::demangler::md_parsable_item::*;

fn near_or_far(code: char, base: char) -> PointerFormat {
    if (code as i64 - base as i64) % 2 == 0 {
        PointerFormat::Near
    } else {
        PointerFormat::Far
    }
}

impl MdMang {
    /// `MDTypeInfoParser.parse`.
    pub(crate) fn type_info_parser_parse(&mut self, rtti_num: i32) -> MdResult<ItemId> {
        let mut is_based = false;
        if self.peek() == '_' {
            is_based = true;
            self.increment();
        }
        let code = self.peek();
        let type_info = match code {
            '$' => {
                self.increment();
                self.type_info_parse_special_handling_function(rtti_num)?
            }
            '0' | '1' | '2' => {
                self.increment();
                let t = self.new_variable_info();
                match code {
                    '0' => self.type_info_set_private(t),
                    '1' => self.type_info_set_protected(t),
                    _ => self.type_info_set_public(t),
                }
                self.type_info_set_static(t);
                t
            }
            '3' | '4' => {
                // '3' is believed to be "global" data, '4' "static local" data.
                self.increment();
                self.new_variable_info()
            }
            '5' => {
                // Believed to be "guard" data.
                self.increment();
                self.new_guard()
            }
            '6' => {
                self.increment();
                if rtti_num == 4 {
                    self.new_vx_table(VxKind::Rtti4)
                } else {
                    // should be -1
                    self.new_vx_table(VxKind::VfTable)
                }
            }
            '7' => {
                self.increment();
                self.new_vx_table(VxKind::VbTable)
            }
            '8' => {
                self.increment();
                match rtti_num {
                    0..=3 => self.new_rtti_type_info(rtti_num as u8),
                    _ => self.new_plain_type_info(), // 4 (shouldn't happen) and -1
                }
            }
            '9' => {
                // Believed to be vcall.
                self.increment();
                self.new_plain_type_info()
            }
            'A' | 'B' | 'I' | 'J' | 'Q' | 'R' => {
                // A, B, I, J, Q, R: these might be "this adjustment" with no adjustment.
                self.increment();
                let t = self.new_member_function_info();
                match code {
                    'A' | 'B' => self.type_info_set_private(t),
                    'I' | 'J' => self.type_info_set_protected(t),
                    _ => self.type_info_set_public(t),
                }
                self.type_info_set_pointer_format(t, near_or_far(code, 'A'));
                t
            }
            'C' | 'D' | 'K' | 'L' | 'S' | 'T' => {
                self.increment();
                let t = self.new_member_function_info();
                match code {
                    'C' | 'D' => self.type_info_set_private(t),
                    'K' | 'L' => self.type_info_set_protected(t),
                    _ => self.type_info_set_public(t),
                }
                self.type_info_set_static(t);
                t
            }
            'E' | 'F' | 'M' | 'N' | 'U' | 'V' => {
                self.increment();
                let t = self.new_member_function_info();
                match code {
                    'E' | 'F' => self.type_info_set_private(t),
                    'M' | 'N' => self.type_info_set_protected(t),
                    _ => self.type_info_set_public(t),
                }
                self.type_info_set_virtual(t);
                t
            }
            'G' | 'H' | 'O' | 'P' | 'W' | 'X' => {
                self.increment();
                let t = self.new_vf_adjustor();
                match code {
                    'G' | 'H' => self.type_info_set_private(t),
                    'O' | 'P' => self.type_info_set_protected(t),
                    _ => self.type_info_set_public(t),
                }
                self.type_info_set_pointer_format(t, near_or_far(code, 'A'));
                t
            }
            'Y' | 'Z' => {
                self.increment();
                let t = self.new_function_info();
                self.type_info_set_non_member(t);
                t
            }
            _ => {
                if self.allow_type_info_parser_default() {
                    self.new_plain_type_info()
                } else {
                    return Err(MdException::new(format!("Invalid MDTypeInfo, unknown case: {code}")));
                }
            }
        };
        if is_based && self.type_info_is_function_info(type_info) {
            let based = self.new_based_attribute();
            self.parse(based)?;
            self.type_info_set_based(type_info, based);
        }
        Ok(type_info)
    }

    /// `MDTypeInfoParser.parseSpecialHandlingFunction`.
    fn type_info_parse_special_handling_function(&mut self, rtti_num: i32) -> MdResult<ItemId> {
        let ch = self.get_and_increment();
        match ch {
            '0'..='5' => {
                let t = self.new_vtordisp();
                match ch {
                    '0' | '1' => self.type_info_set_private(t),
                    '2' | '3' => self.type_info_set_protected(t),
                    _ => self.type_info_set_public(t),
                }
                self.type_info_set_pointer_format(t, near_or_far(ch, '0'));
                Ok(t)
            }
            '$' => {
                let ch2 = self.get_and_increment();
                let t = match ch2 {
                    'J' | 'N' | 'O' => {
                        let mut c = self.get_and_increment();
                        if !c.is_ascii_digit() {
                            return Err(MdException::new(format!(
                                "Access Level 'extern \"C\"' count is wrong: {c}"
                            )));
                        }
                        let mut cnt = c as i64 - '0' as i64;
                        while cnt > 0 {
                            cnt -= 1;
                            c = self.get_and_increment();
                        }
                        let _ = c;
                        let t = self.type_info_parser_parse(rtti_num)?;
                        self.type_info_set_extern_c(t);
                        t
                    }
                    'F' | 'H' | 'L' | 'M' | 'Q' => self.type_info_parser_parse(rtti_num)?,
                    _ => return Err(MdException::new(format!("Access Level $$, unknown case: {ch2}"))),
                };
                self.type_info_set_special_handling_code(t, ch2);
                Ok(t)
            }
            'B' => Ok(self.new_vcall()),
            'R' => {
                let t = self.new_vtordispex();
                let ch3 = self.get_and_increment();
                match ch3 {
                    '0' | '1' => self.type_info_set_private(t),
                    '2' | '3' => self.type_info_set_protected(t),
                    '4' | '5' => self.type_info_set_public(t),
                    _ => return Err(MdException::new(format!("Access Level $R, unknown case: {ch3}"))),
                }
                Ok(t)
            }
            _ => Err(MdException::new(format!("Access Level $, unknown case: {ch}"))),
        }
    }
}
