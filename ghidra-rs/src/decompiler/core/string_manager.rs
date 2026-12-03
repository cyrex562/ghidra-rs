//! Detecting, decoding and caching strings found in the executable image (`stringmanage.hh/.cc`).
//!
//! One [`StringManager`] covers `StringManager` and `StringManagerUnicode`: it reads terminated
//! UTF-8, UTF-16 or UTF-32 strings straight out of the [`LoadImage`] and keeps them as UTF-8.
//! The Java-client variant (`GhidraStringManager`) is not ported; see `docs/decompiler-shapes.md`,
//! section C1, for the decision.

use std::collections::BTreeMap;

use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{
    AttributeId, ATTRIB_CONTENT, ELEM_BYTES, ELEM_STRING, ELEM_STRINGMANAGE,
};

use super::address::Address;
use super::crc32::crc_update;
use super::error::{CoreError, CoreResult};
use super::load_image::LoadImage;
use super::space_manager::{AddrSpaceManager, RegisterLookup};
use super::types::Datatype;

/// Marshaling attribute `trunc` (C++ `ATTRIB_TRUNC`), declared here like the other ids the shared
/// table lacks.
pub const ATTRIB_TRUNC: AttributeId = AttributeId::new("trunc", 2010);

/// The decoded string stored at an address: UTF-8 bytes (terminated by a zero byte when they were
/// translated) and whether the string was cut at the character limit (`StringManager::StringData`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StringData {
    /// `true` if the string is truncated.
    pub is_truncated: bool,
    /// The UTF-8 encoded string data; empty if the address holds no legal string.
    pub byte_data: Vec<u8>,
}

/// What the string manager needs to know of a character data-type: the size of one character
/// (1, 2 or 4 bytes selects UTF-8, UTF-16, UTF-32) and whether it is an opaque string encoding
/// that cannot be tested (`getSize`, `isOpaqueString`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CharType {
    /// Size of one character in bytes.
    pub size: i32,
    /// Is the data-type an opaque string?
    pub opaque: bool,
}

impl CharType {
    /// A plain character type of the given size.
    pub fn new(size: i32) -> Self {
        CharType { size, opaque: false }
    }

    /// The character type described by a data-type.
    pub fn of(dt: &Datatype) -> Self {
        CharType {
            size: dt.size(),
            opaque: dt.is_opaque_string(),
        }
    }
}

/// Looks at data in the load image to decide whether it is a string, decodes it for presentation
/// and caches the result by address (`StringManager` + `StringManagerUnicode`). A string that is
/// not in the image can be registered under a constant (see
/// [`register_internal_string_data`](StringManager::register_internal_string_data)).
#[derive(Clone, Debug)]
pub struct StringManager {
    string_map: BTreeMap<Address, StringData>,
    maximum_chars: i32,
}

/// Read a UTF-16 unit from the first two bytes (`readUtf16`).
fn read_utf16(buf: &[u8], bigend: bool) -> Option<i32> {
    let (a, b) = (*buf.first()? as i32, *buf.get(1)? as i32);
    Some(if bigend { (a << 8) + b } else { (b << 8) + a })
}

impl StringManager {
    /// A manager that truncates strings at `max` characters.
    pub fn new(max: i32) -> Self {
        StringManager {
            string_map: BTreeMap::new(),
            maximum_chars: max,
        }
    }

    /// The character limit.
    pub fn maximum_chars(&self) -> i32 {
        self.maximum_chars
    }

    /// Forget every cached string (`clear`).
    pub fn clear(&mut self) {
        self.string_map.clear();
    }

    /// The cached entry for `addr`, if the address was already looked at.
    pub fn cached(&self, addr: &Address) -> Option<&StringData> {
        self.string_map.get(addr)
    }

    /// Translate the null-terminated unicode in `buffer` to UTF-8, stopping at the terminator or at
    /// `maximumChars` characters (`writeUnicode`). `None` if the bytes are not valid unicode.
    fn write_unicode(&self, buffer: &[u8], size: usize, charsize: i32, bigend: bool) -> CoreResult<Option<Vec<u8>>> {
        let mut out = Vec::new();
        let mut i = 0usize;
        let mut count = 0;
        while i < size {
            let Some((codepoint, skip)) = Self::get_codepoint(&buffer[i..size.min(buffer.len())], charsize, bigend) else {
                return Ok(None);
            };
            if codepoint < 0 {
                return Ok(None);
            }
            if codepoint == 0 {
                break; // terminator
            }
            Self::write_utf8(&mut out, codepoint)?;
            i += skip as usize;
            count += 1;
            if count >= self.maximum_chars {
                break;
            }
        }
        Ok(Some(out))
    }

    /// Translate raw string bytes to UTF-8 and truncate to the character limit
    /// (`assignStringData`). The encoding must be legal unicode as `check_characters` found:
    /// `num_chars` is its count.
    fn assign_string_data(
        &self,
        data: &mut StringData,
        buf: &[u8],
        size: usize,
        charsize: i32,
        num_chars: i32,
        bigend: bool,
    ) -> CoreResult<()> {
        if charsize == 1 && num_chars < self.maximum_chars {
            data.byte_data = buf[..size].to_vec();
        } else {
            // translate to UTF-8 and/or truncate
            let Some(mut translated) = self.write_unicode(buf, size, charsize, bigend)? else {
                return Ok(());
            };
            translated.push(0); // make sure there is a null terminator
            data.byte_data = translated;
        }
        data.is_truncated = num_chars >= self.maximum_chars;
        Ok(())
    }

    /// A 32-bit CRC of the bytes, xor-ed into the upper part of the address offset
    /// (`calcInternalHash`).
    fn calc_internal_hash(addr: &Address, buf: &[u8]) -> u64 {
        let mut reg: u32 = 0x7b7c_66a9;
        for b in buf {
            reg = crc_update(reg, *b as u32);
        }
        addr.offset ^ ((reg as u64) << 32)
    }

    /// Get the string at `addr` as UTF-8, reading the image if it has not been looked at yet
    /// (`StringManagerUnicode::getStringData`).
    ///
    /// The result is empty if the address does not hold a legal terminated string of the given
    /// character type: nothing could be read, no terminator was found within the character
    /// limit, the encoding is invalid, or the type is an opaque string. An empty result is cached
    /// too. [`StringData::is_truncated`] says the string was cut at the limit.
    ///
    /// # Errors
    /// Only a codepoint that cannot be written as UTF-8 (which a validated string never has).
    pub fn get_string_data(
        &mut self,
        addr: &Address,
        char_type: CharType,
        image: &dyn LoadImage,
        mgr: &AddrSpaceManager,
    ) -> CoreResult<&StringData> {
        if !self.string_map.contains_key(addr) {
            let data = self.read_string(addr, char_type, image, mgr)?;
            self.string_map.insert(*addr, data);
        }
        Ok(&self.string_map[addr])
    }

    fn read_string(
        &self,
        addr: &Address,
        char_type: CharType,
        image: &dyn LoadImage,
        mgr: &AddrSpaceManager,
    ) -> CoreResult<StringData> {
        let mut string_data = StringData::default();
        if char_type.opaque {
            return Ok(string_data); // cannot currently test for an opaque encoding
        }
        let charsize = char_type.size;
        let max = self.maximum_chars.max(0) as usize;
        let mut buffer: Vec<u8> = Vec::new();
        let mut cur = 0usize;
        loop {
            let mut amount = 32usize; // grab 32 bytes of image at a time
            let mut new_size = cur + amount;
            if new_size > max {
                new_size = max;
                amount = new_size - cur;
                if amount == 0 {
                    return Ok(string_data); // could not find a terminator
                }
            }
            buffer.resize(new_size, 0);
            let at = addr.add(mgr, cur as i64);
            if image.load_fill(&mut buffer[cur..new_size], &at).is_err() {
                return Ok(string_data); // data unavailable
            }
            let found = Self::has_char_terminator(&buffer[cur..new_size], amount, charsize);
            cur = new_size;
            if found {
                break;
            }
        }
        let bigend = addr.is_big_endian(mgr);
        let num_chars = Self::check_characters(&buffer, cur, charsize, bigend);
        if num_chars < 0 {
            return Ok(string_data); // invalid encoding
        }
        self.assign_string_data(&mut string_data, &buffer, cur, charsize, num_chars, bigend)?;
        Ok(string_data)
    }

    /// Does the data at `addr` hold a string of the given character type (`isString`)?
    ///
    /// # Errors
    /// As [`get_string_data`](Self::get_string_data).
    pub fn is_string(
        &mut self,
        addr: &Address,
        char_type: CharType,
        image: &dyn LoadImage,
        mgr: &AddrSpaceManager,
    ) -> CoreResult<bool> {
        Ok(!self.get_string_data(addr, char_type, image, mgr)?.byte_data.is_empty())
    }

    /// Associate string data at a code address or other place that does not hold string data
    /// normally (`registerInternalStringData`). If the bytes are a legal string a non-zero hash,
    /// built from the address and the string, is returned, and the string can be fetched with
    /// [`get_string_data`](Self::get_string_data) at the constant address of that offset
    /// (`mgr.get_constant(hash)`). Otherwise 0.
    ///
    /// # Errors
    /// Only a codepoint that cannot be written as UTF-8.
    pub fn register_internal_string_data(
        &mut self,
        addr: &Address,
        buf: &[u8],
        char_type: CharType,
        mgr: &AddrSpaceManager,
    ) -> CoreResult<u64> {
        let charsize = char_type.size;
        let bigend = addr.is_big_endian(mgr);
        let num_chars = Self::check_characters(buf, buf.len(), charsize, bigend);
        if num_chars < 0 {
            return Ok(0); // not a legal encoding
        }
        let hash = Self::calc_internal_hash(addr, buf);
        let const_addr = mgr.get_constant(hash);
        let mut data = StringData::default();
        self.assign_string_data(&mut data, buf, buf.len(), charsize, num_chars, bigend)?;
        self.string_map.insert(const_addr, data);
        Ok(hash)
    }

    /// Encode the cached strings as a `<stringmanage>` element with `<string>` children
    /// (`encode`).
    ///
    /// # Errors
    /// A failure of the encoder.
    pub fn encode(&self, encoder: &mut dyn Encoder, mgr: &AddrSpaceManager) -> CoreResult<()> {
        encoder.open_element(ELEM_STRINGMANAGE)?;
        for (addr, data) in &self.string_map {
            encoder.open_element(ELEM_STRING)?;
            addr.encode(encoder, mgr)?;
            encoder.open_element(ELEM_BYTES)?;
            encoder.write_bool(ATTRIB_TRUNC, data.is_truncated)?;
            let mut s = String::from("\n");
            for (i, b) in data.byte_data.iter().enumerate() {
                s.push_str(&format!("{b:02x}"));
                if i % 20 == 19 {
                    s.push_str("\n  ");
                }
            }
            s.push('\n');
            encoder.write_string(ATTRIB_CONTENT, &s)?;
            encoder.close_element(ELEM_BYTES)?;
            encoder.close_element(ELEM_STRING)?;
        }
        encoder.close_element(ELEM_STRINGMANAGE)?;
        Ok(())
    }

    /// Restore the string cache from a `<stringmanage>` element (`decode`).
    ///
    /// # Errors
    /// A malformed element.
    pub fn decode(&mut self, decoder: &dyn Decoder, mgr: &mut AddrSpaceManager, regs: &dyn RegisterLookup) -> CoreResult<()> {
        let elem_id = decoder.open_element_with_id(ELEM_STRINGMANAGE)?;
        while decoder.peek_element()? == ELEM_STRING.id {
            let sub_id = decoder.open_element()?;
            let addr = Address::decode(decoder, mgr, regs)?;
            let sub_id2 = decoder.open_element_with_id(ELEM_BYTES)?;
            let is_truncated = decoder.read_bool_with_id(ATTRIB_TRUNC)?;
            let text = decoder.read_string_with_id(ATTRIB_CONTENT)?;
            decoder.close_element(sub_id2)?;
            decoder.close_element(sub_id)?;
            self.string_map.insert(
                addr,
                StringData {
                    is_truncated,
                    byte_data: Self::parse_hex_bytes(&text),
                },
            );
        }
        decoder.close_element(elem_id)?;
        Ok(())
    }

    /// Parse the hex digit pairs of an encoded byte array, skipping white space between pairs and
    /// stopping at the first missing digit (the loop of `decode`).
    fn parse_hex_bytes(text: &str) -> Vec<u8> {
        fn digit(c: char) -> i32 {
            let c = c as i32;
            if c <= '9' as i32 {
                c - '0' as i32
            } else if c <= 'F' as i32 {
                c + 10 - 'A' as i32
            } else {
                c + 10 - 'a' as i32
            }
        }
        let mut out = Vec::new();
        let mut chars = text.chars().skip_while(|c| c.is_whitespace()).peekable();
        loop {
            let (Some(c1), Some(c2)) = (chars.next(), chars.next()) else { break };
            out.push((digit(c1) * 16 + digit(c2)) as u8);
            while chars.next_if(|c| c.is_whitespace()).is_some() {}
        }
        out
    }

    /// Is there a character whose bytes are all zero in the buffer (`hasCharTerminator`)? A
    /// character cut off by the end of the buffer is not a terminator.
    pub fn has_char_terminator(buffer: &[u8], size: usize, charsize: i32) -> bool {
        let charsize = charsize.max(1) as usize;
        let end = size.min(buffer.len());
        let mut i = 0;
        while i + charsize <= end {
            if buffer[i..i + charsize].iter().all(|b| *b == 0) {
                return true;
            }
            i += charsize;
        }
        false
    }

    /// Make sure the buffer holds valid, bounded unicode (`checkCharacters`): the number of
    /// characters before the terminator, or -1 for an invalid encoding. `size` is the number of
    /// bytes to look at; `charsize` selects UTF-8 (1), UTF-16 (2) or UTF-32 (4).
    pub fn check_characters(buf: &[u8], size: usize, charsize: i32, bigend: bool) -> i32 {
        let mut i = 0usize;
        let mut count = 0;
        while i < size {
            let Some((codepoint, skip)) = Self::get_codepoint(&buf[i..size.min(buf.len())], charsize, bigend) else {
                return -1;
            };
            if codepoint < 0 {
                return -1;
            }
            if codepoint == 0 {
                break;
            }
            count += 1;
            i += skip as usize;
        }
        count
    }

    /// Extract the next unicode codepoint from the bytes (`getCodepoint`): the codepoint and the
    /// number of bytes it took, or `None` for an invalid encoding (C++ returns -1). `buf` is the
    /// whole of the readable bytes (12.2 `len`): a character cut off by its end is invalid. UTF-32 values with the top bit set come back
    /// negative, as in C++, and callers reject them.
    pub fn get_codepoint(buf: &[u8], charsize: i32, bigend: bool) -> Option<(i32, i32)> {
        let mut codepoint: i32;
        let sk: i32;
        match charsize {
            2 => {
                // UTF-16
                codepoint = read_utf16(buf, bigend)?;
                let mut s = 2;
                if (0xD800..=0xDBFF).contains(&codepoint) {
                    // high surrogate
                    let trail = read_utf16(buf.get(2..)?, bigend)?;
                    s += 2;
                    if !(0xDC00..=0xDFFF).contains(&trail) {
                        return None; // bad trail
                    }
                    codepoint = (codepoint << 10) + trail + (0x10000 - (0xD800 << 10) - 0xDC00);
                } else if (0xDC00..=0xDFFF).contains(&codepoint) {
                    return None; // trail before high
                }
                sk = s;
            }
            1 => {
                // UTF-8
                let val = *buf.first()? as i32;
                let cont = |i: usize| -> Option<i32> {
                    let b = *buf.get(i)? as i32;
                    ((b & 0xc0) == 0x80).then_some(b & 0x3f)
                };
                if val & 0x80 == 0 {
                    codepoint = val;
                    sk = 1;
                } else if val & 0xe0 == 0xc0 {
                    codepoint = ((val & 0x1f) << 6) | cont(1)?;
                    sk = 2;
                } else if val & 0xf0 == 0xe0 {
                    codepoint = ((val & 0xf) << 12) | (cont(1)? << 6) | cont(2)?;
                    sk = 3;
                } else if val & 0xf8 == 0xf0 {
                    codepoint = ((val & 7) << 18) | (cont(1)? << 12) | (cont(2)? << 6) | cont(3)?;
                    sk = 4;
                } else {
                    return None;
                }
            }
            4 => {
                // UTF-32
                let b = buf.get(..4)?;
                let (b0, b1, b2, b3) = (b[0] as i32, b[1] as i32, b[2] as i32, b[3] as i32);
                codepoint = if bigend {
                    (b0 << 24).wrapping_add(b1 << 16).wrapping_add(b2 << 8).wrapping_add(b3)
                } else {
                    (b3 << 24).wrapping_add(b2 << 16).wrapping_add(b1 << 8).wrapping_add(b0)
                };
                sk = 4;
            }
            _ => return None,
        }
        if codepoint >= 0xd800 {
            if codepoint > 0x10ffff {
                return None; // bigger than the maximum codepoint
            }
            if codepoint <= 0xdfff {
                return None; // reserved for surrogates, invalid codepoints
            }
        }
        Some((codepoint, sk))
    }

    /// Write a unicode codepoint as UTF-8 (1 to 4 bytes) (`writeUtf8`).
    ///
    /// # Errors
    /// A negative codepoint or one that needs more than 21 bits.
    pub fn write_utf8(out: &mut Vec<u8>, codepoint: i32) -> CoreResult<()> {
        if codepoint < 0 {
            return Err(CoreError::low("Negative unicode codepoint"));
        }
        if codepoint < 128 {
            out.push(codepoint as u8);
            return Ok(());
        }
        let bits = 32 - codepoint.leading_zeros();
        if bits > 21 {
            return Err(CoreError::low("Bad unicode codepoint"));
        }
        if bits < 12 {
            // two bytes
            out.push((0xc0 ^ ((codepoint >> 6) & 0x1f)) as u8);
            out.push((0x80 ^ (codepoint & 0x3f)) as u8);
        } else if bits < 17 {
            out.push((0xe0 ^ ((codepoint >> 12) & 0xf)) as u8);
            out.push((0x80 ^ ((codepoint >> 6) & 0x3f)) as u8);
            out.push((0x80 ^ (codepoint & 0x3f)) as u8);
        } else {
            out.push((0xf0 ^ ((codepoint >> 18) & 7)) as u8);
            out.push((0x80 ^ ((codepoint >> 12) & 0x3f)) as u8);
            out.push((0x80 ^ ((codepoint >> 6) & 0x3f)) as u8);
            out.push((0x80 ^ (codepoint & 0x3f)) as u8);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "string_manager_tests.rs"]
mod tests;
