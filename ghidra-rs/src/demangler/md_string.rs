//! Encoded string literals (`MDString`, the `??_C@_...` special name).

use crate::demangler::md_encoded_number::{big_int_value, big_long_value};
use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang::{insert_string, MdMang};
use crate::demangler::md_parsable_item::*;

/// Decodes bytes as Java's `Charset.forName("UTF-16")` does: an optional byte-order mark picks
/// the endianness, big-endian otherwise; malformed input becomes U+FFFD.
fn decode_utf16_java(bytes: &[u8]) -> String {
    let (body, little) = if bytes.starts_with(&[0xFE, 0xFF]) {
        (&bytes[2..], false)
    } else if bytes.starts_with(&[0xFF, 0xFE]) {
        (&bytes[2..], true)
    } else {
        (bytes, false)
    };
    let mut units: Vec<u16> = body
        .chunks_exact(2)
        .map(|c| if little { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) })
        .collect();
    if body.len() % 2 == 1 {
        units.push(0xFFFD);
    }
    String::from_utf16_lossy(&units)
}

impl MdMang {
    /// Mirrors `new MDString(dmang)`.
    pub(crate) fn new_md_string(&mut self) -> ItemId {
        self.alloc("MDString", 0, Item::MdString(MdString::default()))
    }

    /// Mirrors `MDString.getString(Charset, Charset)` with UTF-8 / UTF-16, truncated at the first
    /// NUL.
    pub(crate) fn md_string_decoded(&self, id: ItemId) -> String {
        let s = match self.item_of(id) {
            Item::MdString(s) => s,
            _ => return String::new(),
        };
        let mut text = if s.type_size == 2 {
            decode_utf16_java(&s.byte_array)
        } else {
            String::from_utf8_lossy(&s.byte_array).into_owned()
        };
        if let Some(pos) = text.find('\0') {
            text.truncate(pos);
        }
        text
    }

    /// Mirrors `MDString.insert` (dispatches through `MDMang.insert(StringBuilder, MDString)`).
    pub(crate) fn insert_md_string(&mut self, id: ItemId, sb: &mut String) {
        if self.variant.is_vs() {
            let name = match self.item_of(id) {
                Item::MdString(s) => s.name.clone(),
                _ => return,
            };
            insert_string(sb, &name);
        } else {
            let text = self.md_string_decoded(id);
            insert_string(sb, &text);
        }
    }

    /// Mirrors `MDString.parseInternal`.
    pub(crate) fn parse_md_string(&mut self, id: ItemId) -> MdResult<()> {
        if self.get_and_increment() != '@' {
            return Err(MdException::new("MDString parse error: missing @"));
        }
        if self.get_and_increment() != '_' {
            return Err(MdException::new("MDString parse error: missing _"));
        }
        let char_type = self.get_and_increment();
        let len = self.new_encoded_number(false);
        self.parse(len)?;
        let len_val = big_int_value(&self.encoded_number_value(len));
        let crc_number = self.new_encoded_number(false);
        self.parse(crc_number)?;
        let crc_val = big_long_value(&self.encoded_number_value(crc_number));
        let type_size = if char_type == '1' { 2 } else { 1 };
        let byte_array = self.parse_byte_array(len_val)?;
        let mut has_addr = false;
        let mut addr_val = 0i64;
        if self.peek() != MdMang::DONE {
            let addr = self.new_encoded_number(false);
            self.parse(addr)?;
            addr_val = big_long_value(&self.encoded_number_value(addr));
            has_addr = true;
        }
        let crc_pass = if (len_val as i64) <= 32 * type_size as i64 {
            crc_check(&byte_array, crc_val, type_size)
        } else {
            true
        };
        if let Item::MdString(s) = self.item_mut(id) {
            s.name = "`string'".to_string();
            s.char_type = char_type;
            s.type_size = type_size;
            s.len_val = len_val;
            s.crc_val = crc_val;
            s.byte_array = byte_array;
            s.has_addr = has_addr;
            s.addr_val = addr_val;
            s.crc_pass = crc_pass;
        }
        Ok(())
    }

    fn parse_string_byte(&mut self) -> MdResult<u8> {
        let mut c = self.get_and_increment();
        if c.is_alphabetic() || c.is_numeric() || c == '_' || c == '$' {
            return Ok(c as u32 as u8);
        }
        if c != '?' {
            return Err(MdException::new(format!("MDString parse error: invalid code1:{c}")));
        }
        if self.peek() == MdMang::DONE {
            return Err(MdException::new("MDString parse error: not enough data"));
        }
        c = self.get_and_increment();
        if c >= 'a' && c <= 'z' {
            return Ok((c as u32 - 'a' as u32 + 0xe1) as u8);
        }
        if c >= 'A' && c <= 'Z' {
            return Ok((c as u32 - 'A' as u32 + 0xc1) as u8);
        }
        let b = match c {
            '0' => b',',
            '1' => b'/',
            '2' => b'\\',
            '3' => b':',
            '4' => b'.',
            '5' => b' ',
            '6' => b'\n',
            '7' => b'\t',
            '8' => b'\'',
            '9' => b'-',
            '$' => {
                if self.peek() == MdMang::DONE {
                    return Err(MdException::new("MDString parse error: not enough data"));
                }
                c = self.get_and_increment();
                if c < 'A' || c > (('A' as u8 + 15) as char) {
                    return Err(MdException::new(format!("MDString parse error: invalid hex code:{c}")));
                }
                let mut b = ((c as u32 - 'A' as u32) << 4) as u8;
                if self.peek() == MdMang::DONE {
                    return Err(MdException::new("MDString parse error: not enough data"));
                }
                c = self.get_and_increment();
                if c < 'A' || c > (('A' as u8 + 15) as char) {
                    return Err(MdException::new(format!("MDString parse error: invalid hex code:{c}")));
                }
                b |= (c as u32 - 'A' as u32) as u8;
                b
            }
            _ => return Err(MdException::new(format!("MDString parse error: invalid code2: {c}"))),
        };
        Ok(b)
    }

    fn parse_byte_array(&mut self, len_val: i32) -> MdResult<Vec<u8>> {
        let len = len_val.max(0) as usize;
        let mut bytes = vec![0u8; len];
        let mut index = 0usize;
        while self.peek() != '@' && index < len {
            bytes[index] = self.parse_string_byte()?;
            index += 1;
        }
        self.increment(); // skip terminating '@'
        Ok(bytes)
    }
}

/// Mirrors the private `MDString.CrcChecker.crcCheck`.
fn crc_check(bytes: &[u8], crc_test: i64, size: usize) -> bool {
    let mut crc: i64 = 0xffff_ffff;
    let mut index = 0usize;
    while index < bytes.len() {
        let mut internal = size as i64 - 1;
        while internal >= 0 {
            let val = bytes[index + internal as usize] as i8;
            let mut long_byte = val as i64;
            for _ in 0..8 {
                crc = crc.wrapping_shl(1);
                if (((crc >> 32) ^ long_byte) & 0x01) != 0 {
                    crc ^= 0x04c1_1db7;
                }
                long_byte >>= 1;
            }
            internal -= 1;
        }
        index += size;
    }
    crc &= 0xffff_ffff;
    crc = reflect_bits(crc);
    crc == crc_test
}

fn reflect_bits(mut val: i64) -> i64 {
    let mut new_val: i64 = 0;
    for _ in 0..32 {
        new_val >>= 1;
        new_val |= val & 0x8000_0000;
        val = val.wrapping_shl(1);
    }
    new_val
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_utf16_with_and_without_bom() {
        assert_eq!(decode_utf16_java(&[0x00, 0x41, 0x00, 0x42]), "AB");
        assert_eq!(decode_utf16_java(&[0xFF, 0xFE, 0x41, 0x00]), "A");
    }

    #[test]
    fn crc_of_simple_string_matches_the_mangled_value() {
        // ??_C@_1BA@KFOBIOMM@?$AAT?$AAY?$AAP?$AAE?$AAL?$AAI?$AAB?$AA?$AA@ (`MDMangBaseTest`
        // `testWCharString_c`): "TYPELIB" and its NUL as 16 bytes of UTF-16.
        let mut m = MdMang::new();
        m.set_mangled_symbol("@_1BA@KFOBIOMM@?$AAT?$AAY?$AAP?$AAE?$AAL?$AAI?$AAB?$AA?$AA@");
        m.init_state().unwrap();
        m.push_context();
        let id = m.new_md_string();
        m.parse(id).unwrap();
        match m.item_of(id) {
            Item::MdString(s) => {
                assert!(s.crc_pass, "crc must verify for a well-formed literal");
                assert_eq!(s.len_val, 16);
            }
            _ => unreachable!(),
        }
        assert_eq!(m.to_string_of(id), "TYPELIB");
    }
}
