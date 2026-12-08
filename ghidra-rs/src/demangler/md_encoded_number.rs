//! Encoded numbers (`MDEncodedNumber` and `MDSignedEncodedNumber`).

use num_bigint::BigInt;
use num_traits::{ToPrimitive, Zero};

use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang::{insert_spaced_string, insert_string, MdMang};
use crate::demangler::md_parsable_item::*;

/// Java `BigInteger.intValue()`: the low 32 bits, two's complement.
pub(crate) fn big_int_value(v: &BigInt) -> i32 {
    let m: BigInt = v & BigInt::from(0xFFFF_FFFFu32);
    m.to_u32().unwrap_or(0) as i32
}

/// Java `BigInteger.longValue()`: the low 64 bits, two's complement.
pub(crate) fn big_long_value(v: &BigInt) -> i64 {
    let m: BigInt = v & BigInt::from(u64::MAX);
    m.to_u64().unwrap_or(0) as i64
}

impl MdMang {
    /// Mirrors `new MDEncodedNumber(dmang)` / `new MDSignedEncodedNumber(dmang)`.
    pub(crate) fn new_encoded_number(&mut self, signed_kind: bool) -> ItemId {
        let class_name = if signed_kind { "MDSignedEncodedNumber" } else { "MDEncodedNumber" };
        self.alloc(
            class_name,
            0,
            Item::EncodedNumber(EncodedNumber { value: BigInt::zero(), signed_kind, negative: false }),
        )
    }

    /// Mirrors `MDEncodedNumber.getValue()` / `MDSignedEncodedNumber.getValue()`.
    pub(crate) fn encoded_number_value(&self, id: ItemId) -> BigInt {
        match self.item_of(id) {
            Item::EncodedNumber(n) if n.negative => -n.value.clone(),
            Item::EncodedNumber(n) => n.value.clone(),
            _ => BigInt::zero(),
        }
    }

    /// Mirrors `MDEncodedNumber.parseInternal()` (and the signed override).
    pub(crate) fn parse_encoded_number(&mut self, id: ItemId) -> MdResult<()> {
        let signed_kind = matches!(self.item_of(id), Item::EncodedNumber(n) if n.signed_kind);
        if signed_kind && self.peek() == '?' {
            if let Item::EncodedNumber(n) = self.item_mut(id) {
                n.negative = true;
            }
            self.increment();
        }
        let c = self.peek();
        let value;
        if c >= '0' && c <= '9' {
            let ch = self.get_and_increment();
            value = BigInt::from(ch as i64 - '0' as i64 + 1);
        } else if (c >= 'A' && c <= 'P') || c == '@' {
            let mut v = BigInt::zero();
            while self.peek() >= 'A' && self.peek() <= 'P' {
                v <<= 4;
                let ch = self.get_and_increment();
                v += BigInt::from(ch as i64 - 'A' as i64);
            }
            if self.peek() == '@' {
                self.increment();
            }
            value = v;
        } else {
            return Err(MdException::new(format!(
                "Illegal character at index {} in MDEncodedNumber: {}",
                self.get_index(),
                c
            )));
        }
        if let Item::EncodedNumber(n) = self.item_mut(id) {
            n.value = value;
        }
        Ok(())
    }

    /// Mirrors `MDEncodedNumber.insert` / `MDSignedEncodedNumber.insert`.
    pub(crate) fn insert_encoded_number(&mut self, id: ItemId, sb: &mut String) {
        let (text, neg) = match self.item_of(id) {
            Item::EncodedNumber(n) => (n.value.to_string(), n.negative),
            _ => return,
        };
        insert_spaced_string(sb, &text);
        if neg {
            insert_string(sb, "-");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_number(s: &str, signed: bool) -> (String, BigInt) {
        let mut m = MdMang::new();
        m.set_mangled_symbol(s);
        m.init_state().unwrap();
        let id = m.new_encoded_number(signed);
        m.parse(id).unwrap();
        (m.to_string_of(id), m.encoded_number_value(id))
    }

    #[test]
    fn digits_are_one_based() {
        assert_eq!(parse_number("0", false).0, "1");
        assert_eq!(parse_number("9", false).0, "10");
    }

    #[test]
    fn hex_letters_terminate_with_at() {
        // 'BA@' = 0x10 = 16
        assert_eq!(parse_number("BA@", false).0, "16");
        // '@' alone is zero
        assert_eq!(parse_number("@", false).0, "0");
    }

    #[test]
    fn signed_prefix_negates() {
        let (s, v) = parse_number("?1", true);
        assert_eq!(s, "-2");
        assert_eq!(v, BigInt::from(-2));
    }

    #[test]
    fn illegal_character_is_rejected() {
        let mut m = MdMang::new();
        m.set_mangled_symbol("x");
        m.init_state().unwrap();
        let id = m.new_encoded_number(false);
        assert!(m.parse(id).is_err());
    }
}
