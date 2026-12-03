//! Tests of the string manager: codepoint decoding, string detection in a load image, caching,
//! internal strings and marshalling.

use super::*;
use crate::decompiler::core::load_image::DataUnavailError;
use crate::decompiler::core::space::{space_flags, AddrSpace, SpaceId};
use crate::decompiler::core::space_manager::NoRegisters;
use crate::program::model::pcode::packed::{PackedDecode, PackedEncode};

const RAM: SpaceId = SpaceId(2);
const BE_RAM: SpaceId = SpaceId(3);

fn manager() -> AddrSpaceManager {
    let mut m = AddrSpaceManager::new();
    m.insert_space(AddrSpace::constant()).unwrap();
    m.insert_space(AddrSpace::other()).unwrap();
    m.insert_space(AddrSpace::processor("ram", false, 4, 1, RAM, space_flags::HAS_PHYSICAL, 1, 1)).unwrap();
    m.insert_space(AddrSpace::processor("beram", true, 4, 1, BE_RAM, space_flags::HAS_PHYSICAL, 1, 1)).unwrap();
    m.set_default_code_space(RAM).unwrap();
    m
}

/// A load image of a single run of bytes starting at offset 0x1000 in both spaces.
struct Image {
    bytes: Vec<u8>,
}

impl LoadImage for Image {
    fn file_name(&self) -> &str {
        "test"
    }
    fn load_fill(&self, buf: &mut [u8], addr: &Address) -> Result<(), DataUnavailError> {
        let base = 0x1000u64;
        if addr.offset < base || (addr.offset - base) as usize + buf.len() > self.bytes.len() {
            return Err(DataUnavailError(format!("no bytes at {:x}", addr.offset)));
        }
        let at = (addr.offset - base) as usize;
        buf.copy_from_slice(&self.bytes[at..at + buf.len()]);
        Ok(())
    }
    fn arch_type(&self) -> String {
        "test".into()
    }
    fn adjust_vma(&mut self, _adjust: i64) {}
}

fn image_with(prefix: &[u8]) -> Image {
    let mut bytes = prefix.to_vec();
    bytes.resize(bytes.len().max(0x400), 0);
    Image { bytes }
}

fn at(off: u64) -> Address {
    Address::new(RAM, off)
}

fn utf16(s: &str, bigend: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for u in s.encode_utf16() {
        out.extend(if bigend { u.to_be_bytes() } else { u.to_le_bytes() });
    }
    out.extend([0, 0]);
    out
}

fn utf32(s: &str, bigend: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for c in s.chars() {
        out.extend(if bigend { (c as u32).to_be_bytes() } else { (c as u32).to_le_bytes() });
    }
    out.extend([0, 0, 0, 0]);
    out
}

fn get(sm: &mut StringManager, img: &Image, addr: Address, size: i32) -> StringData {
    sm.get_string_data(&addr, CharType::new(size), img, &manager()).unwrap().clone()
}

#[test]
fn utf8_codepoints_of_every_length_decode_and_report_their_size() {
    assert_eq!(StringManager::get_codepoint(b"A", 1, false), Some((0x41, 1)));
    assert_eq!(StringManager::get_codepoint("\u{e9}".as_bytes(), 1, false), Some((0xe9, 2)));
    assert_eq!(StringManager::get_codepoint("\u{20ac}".as_bytes(), 1, false), Some((0x20ac, 3)));
    assert_eq!(StringManager::get_codepoint("\u{1f600}".as_bytes(), 1, false), Some((0x1f600, 4)));
    assert_eq!(StringManager::get_codepoint(&[0], 1, false), Some((0, 1)));
}

#[test]
fn a_character_is_not_read_past_the_size_of_the_window() {
    // 12.2 passes the number of bytes left to `getCodepoint`: a character that starts inside the
    // window but ends outside it is invalid, even when the buffer holds the rest of it
    let buf = "\u{e9}a".as_bytes(); // c3 a9 61
    assert_eq!(StringManager::check_characters(buf, 3, 1, false), 2);
    assert_eq!(StringManager::check_characters(buf, 2, 1, false), 1);
    assert_eq!(StringManager::check_characters(buf, 1, 1, false), -1);
    let wide = [0x00u8, 0xd8, 0x00, 0xdc]; // a UTF-16 surrogate pair
    assert_eq!(StringManager::check_characters(&wide, 4, 2, false), 1);
    assert_eq!(StringManager::check_characters(&wide, 2, 2, false), -1);
}

#[test]
fn invalid_utf8_is_rejected() {
    assert_eq!(StringManager::get_codepoint(&[0x80], 1, false), None); // stray continuation
    assert_eq!(StringManager::get_codepoint(&[0xc3, 0x41], 1, false), None); // bad continuation
    assert_eq!(StringManager::get_codepoint(&[0xe2, 0x82], 1, false), None); // cut off
    assert_eq!(StringManager::get_codepoint(&[0xf8, 0x80, 0x80, 0x80], 1, false), None); // 5-byte lead
    assert_eq!(StringManager::get_codepoint(&[0xf4, 0x90, 0x80, 0x80], 1, false), None); // > 0x10ffff
    assert_eq!(StringManager::get_codepoint(&[0xed, 0xa0, 0x80], 1, false), None); // a surrogate
    assert_eq!(StringManager::get_codepoint(&[], 1, false), None);
    assert_eq!(StringManager::get_codepoint(b"ab", 3, false), None); // no such unit size
}

#[test]
fn utf16_handles_surrogate_pairs_in_both_byte_orders() {
    for be in [false, true] {
        let enc = utf16("A\u{1f600}", be);
        assert_eq!(StringManager::get_codepoint(&enc, 2, be), Some((0x41, 2)));
        assert_eq!(StringManager::get_codepoint(&enc[2..], 2, be), Some((0x1f600, 4)));
    }
    // a lone trail, a high surrogate with a bad trail, and one cut off
    assert_eq!(StringManager::get_codepoint(&[0x00, 0xdc], 2, false), None);
    assert_eq!(StringManager::get_codepoint(&[0x00, 0xd8, 0x41, 0x00], 2, false), None);
    assert_eq!(StringManager::get_codepoint(&[0x00, 0xd8], 2, false), None);
    assert_eq!(StringManager::get_codepoint(&[0x41], 2, false), None);
}

#[test]
fn utf32_checks_the_range_and_the_sign() {
    assert_eq!(StringManager::get_codepoint(&[0x41, 0, 0, 0], 4, false), Some((0x41, 4)));
    assert_eq!(StringManager::get_codepoint(&[0, 0, 0, 0x41], 4, true), Some((0x41, 4)));
    assert_eq!(StringManager::get_codepoint(&[0, 0, 0x01, 0], 4, true), Some((0x100, 4)));
    assert_eq!(StringManager::get_codepoint(&[0, 0x11, 0, 0], 4, true), None); // > 0x10ffff
    assert_eq!(StringManager::get_codepoint(&[0, 0, 0xd8, 0], 4, true), None); // surrogate range
    // the top bit makes C++'s int negative, which callers reject
    let (cp, _) = StringManager::get_codepoint(&[0x80, 0, 0, 0], 4, true).unwrap();
    assert!(cp < 0);
    assert_eq!(StringManager::check_characters(&[0x80, 0, 0, 0], 4, 4, true), -1);
    assert_eq!(StringManager::get_codepoint(&[1, 2, 3], 4, false), None);
}

#[test]
fn utf8_writing_matches_the_standard_encoding() {
    for cp in [0x41, 0x7f, 0x80, 0x7ff, 0x800, 0xffff, 0x10000, 0x10ffff] {
        let mut out = Vec::new();
        StringManager::write_utf8(&mut out, cp).unwrap();
        let expect = char::from_u32(cp as u32).unwrap().to_string().into_bytes();
        assert_eq!(out, expect, "{cp:#x}");
    }
    let mut out = Vec::new();
    assert!(StringManager::write_utf8(&mut out, -1).unwrap_err().to_string().contains("Negative"));
    assert!(StringManager::write_utf8(&mut out, 0x200000).unwrap_err().to_string().contains("Bad unicode"));
}

#[test]
fn terminators_and_character_counts() {
    assert!(StringManager::has_char_terminator(b"ab\0cd", 5, 1));
    assert!(!StringManager::has_char_terminator(b"abcd", 4, 1));
    assert!(StringManager::has_char_terminator(&[1, 0, 0, 0], 4, 2)); // second 16-bit unit is zero
    assert!(!StringManager::has_char_terminator(&[1, 0, 0, 1], 4, 2)); // no unit is all zero
    assert!(!StringManager::has_char_terminator(&[1, 2, 0], 3, 2)); // a cut-off unit is no terminator
    assert!(!StringManager::has_char_terminator(&[1, 0, 0, 0], 4, 4));
    assert_eq!(StringManager::check_characters(b"hello\0zzz", 9, 1, false), 5);
    assert_eq!(StringManager::check_characters(b"\0", 1, 1, false), 0);
    assert_eq!(StringManager::check_characters(b"ab\xffcd\0", 6, 1, false), -1);
    assert_eq!(StringManager::check_characters(&utf16("h\u{e9}llo", false), 12, 2, false), 5);
}

#[test]
fn a_terminated_ascii_string_is_found_and_kept_as_read() {
    let img = image_with(b"\0\0\0\0Hello, world\0");
    let mut sm = StringManager::new(256);
    let data = get(&mut sm, &img, at(0x1004), 1);
    // the whole 32-byte chunk read is copied, terminator and the zeros after it included
    assert_eq!(&data.byte_data[..13], b"Hello, world\0");
    assert_eq!(data.byte_data.len(), 32);
    assert!(!data.is_truncated);
    assert!(sm.is_string(&at(0x1004), CharType::new(1), &img, &manager()).unwrap());
    // quirk kept from C++: an empty string still yields the chunk read (all zeros)
    let zero = get(&mut sm, &img, at(0x1000), 1);
    assert_eq!(&zero.byte_data[..1], &[0]);
}

#[test]
fn a_long_string_spanning_several_chunks_is_read_in_full() {
    let mut text = "x".repeat(100).into_bytes();
    text.push(0);
    let img = image_with(&text);
    let mut sm = StringManager::new(256);
    let data = get(&mut sm, &img, at(0x1000), 1);
    assert_eq!(data.byte_data.len(), 128); // four chunks of 32
    assert_eq!(&data.byte_data[..101], &text[..]);
    assert!(!data.is_truncated);
}

#[test]
fn a_string_without_a_terminator_within_the_limit_is_not_a_string() {
    let img = image_with(&vec![b'a'; 0x400]);
    let mut sm = StringManager::new(64);
    let data = get(&mut sm, &img, at(0x1000), 1);
    assert!(data.byte_data.is_empty());
    assert!(!data.is_truncated);
    assert!(!sm.is_string(&at(0x1000), CharType::new(1), &img, &manager()).unwrap());
}

#[test]
fn the_image_reader_never_looks_past_the_limit_for_a_terminator() {
    // 40 characters then a terminator, with a 32 byte limit: the terminator is out of reach
    let mut text = "b".repeat(40).into_bytes();
    text.push(0);
    let img = image_with(&text);
    let mut sm = StringManager::new(32);
    let data = get(&mut sm, &img, at(0x1000), 1);
    assert!(data.byte_data.is_empty(), "{data:?}");
    assert!(!data.is_truncated);
    // with the terminator inside the limit the string is complete, not truncated
    let mut sm = StringManager::new(41);
    let data = get(&mut sm, &img, at(0x1000), 1);
    assert!(!data.is_truncated);
    assert_eq!(&data.byte_data[..41], &text[..]);
}

#[test]
fn an_internal_string_longer_than_the_limit_is_truncated_and_terminated() {
    let m = manager();
    let mut text = "c".repeat(40).into_bytes();
    text.push(0);
    let mut sm = StringManager::new(32);
    let hash = sm.register_internal_string_data(&at(0x1000), &text, CharType::new(1), &m).unwrap();
    let data = sm.cached(&m.get_constant(hash)).unwrap();
    assert!(data.is_truncated);
    let mut expect = "c".repeat(32).into_bytes();
    expect.push(0);
    assert_eq!(data.byte_data, expect);
}

#[test]
fn invalid_encodings_and_unreadable_memory_give_empty_results() {
    let img = image_with(b"ok\xff\xfe bad\0");
    let mut sm = StringManager::new(256);
    assert!(get(&mut sm, &img, at(0x1000), 1).byte_data.is_empty()); // invalid UTF-8
    assert!(get(&mut sm, &img, at(0x9000), 1).byte_data.is_empty()); // nothing mapped there
    assert!(get(&mut sm, &img, at(0x500), 1).byte_data.is_empty());
}

#[test]
fn utf16_strings_are_translated_to_utf8() {
    for be in [false, true] {
        let space = if be { BE_RAM } else { RAM };
        let img = image_with(&utf16("h\u{e9}llo \u{20ac}\u{1f600}", be));
        let mut sm = StringManager::new(256);
        let data = sm
            .get_string_data(&Address::new(space, 0x1000), CharType::new(2), &img, &manager())
            .unwrap()
            .clone();
        let mut expect = "h\u{e9}llo \u{20ac}\u{1f600}".as_bytes().to_vec();
        expect.push(0);
        assert_eq!(data.byte_data, expect, "big endian = {be}");
        assert!(!data.is_truncated);
    }
}

#[test]
fn utf32_strings_are_translated_to_utf8() {
    for be in [false, true] {
        let space = if be { BE_RAM } else { RAM };
        let img = image_with(&utf32("a\u{1f600}z", be));
        let mut sm = StringManager::new(256);
        let data = sm
            .get_string_data(&Address::new(space, 0x1000), CharType::new(4), &img, &manager())
            .unwrap()
            .clone();
        let mut expect = "a\u{1f600}z".as_bytes().to_vec();
        expect.push(0);
        assert_eq!(data.byte_data, expect);
    }
}

#[test]
fn a_wide_string_read_with_the_wrong_byte_order_is_usually_rejected() {
    // 0x4100 is a legal unit but "A" followed by zero is read as a terminator pair differently:
    // the big-endian bytes of "AB" read little endian are 0x4100 0x4200, legal; add a lone trail
    let mut bytes = vec![0x00, 0xdc]; // trail surrogate in little endian
    bytes.extend([0, 0]);
    let img = image_with(&bytes);
    let mut sm = StringManager::new(256);
    assert!(get(&mut sm, &img, at(0x1000), 2).byte_data.is_empty());
}

#[test]
fn opaque_string_types_are_not_decoded() {
    let img = image_with(b"hello\0");
    let mut sm = StringManager::new(256);
    let data = sm
        .get_string_data(&at(0x1000), CharType { size: 1, opaque: true }, &img, &manager())
        .unwrap()
        .clone();
    assert!(data.byte_data.is_empty());
    // the empty answer was cached, even for a transparent type asked afterwards
    assert!(get(&mut sm, &img, at(0x1000), 1).byte_data.is_empty());
}

#[test]
fn results_are_cached_by_address_until_cleared() {
    let mut img = image_with(b"first\0");
    let mut sm = StringManager::new(256);
    let first = get(&mut sm, &img, at(0x1000), 1);
    assert_eq!(&first.byte_data[..6], b"first\0");
    img.bytes[..6].copy_from_slice(b"other\0");
    assert_eq!(get(&mut sm, &img, at(0x1000), 1), first); // still the old bytes
    assert!(sm.cached(&at(0x1000)).is_some());
    sm.clear();
    assert!(sm.cached(&at(0x1000)).is_none());
    assert_eq!(&get(&mut sm, &img, at(0x1000), 1).byte_data[..6], b"other\0");
}

#[test]
fn an_internal_string_is_registered_under_a_constant() {
    let m = manager();
    let mut sm = StringManager::new(256);
    let img = image_with(b"");
    let hash = sm
        .register_internal_string_data(&at(0x1234), b"hi there\0", CharType::new(1), &m)
        .unwrap();
    assert_ne!(hash, 0);
    // the upper half carries the CRC, the lower half is the address offset
    assert_eq!(hash & 0xffff_ffff, 0x1234);
    assert_ne!(hash >> 32, 0);
    let constant = m.get_constant(hash);
    let data = sm.get_string_data(&constant, CharType::new(1), &img, &m).unwrap().clone();
    assert_eq!(data.byte_data, b"hi there\0");
    assert!(!data.is_truncated);
    // an illegal encoding gives no hash
    assert_eq!(
        sm.register_internal_string_data(&at(0x1234), b"\xff\xfe\0", CharType::new(1), &m).unwrap(),
        0
    );
    // the hash depends on the contents
    let other = sm
        .register_internal_string_data(&at(0x1234), b"hi there!\0", CharType::new(1), &m)
        .unwrap();
    assert_ne!(other, hash);
}

#[test]
fn an_internal_wide_string_is_stored_as_utf8() {
    let m = manager();
    let mut sm = StringManager::new(256);
    let hash = sm
        .register_internal_string_data(&at(0x20), &utf16("w\u{e9}", false), CharType::new(2), &m)
        .unwrap();
    let img = image_with(b"");
    let data = sm.get_string_data(&m.get_constant(hash), CharType::new(2), &img, &m).unwrap().clone();
    let mut expect = "w\u{e9}".as_bytes().to_vec();
    expect.push(0);
    assert_eq!(data.byte_data, expect);
}

#[test]
fn the_string_cache_round_trips_through_the_packed_encoding() {
    let mut m = manager();
    let img = image_with(b"\0\0\0\0Hello\0");
    let mut sm = StringManager::new(256);
    sm.get_string_data(&at(0x1004), CharType::new(1), &img, &m).unwrap();
    sm.register_internal_string_data(&Address::new(BE_RAM, 0x30), &utf16("\u{e9}tude", true), CharType::new(2), &m)
        .unwrap();
    // a truncated string whose hex dump is longer than one 20 byte row
    let mut long = "z".repeat(40).into_bytes();
    long.push(0);
    let mut small = StringManager::new(25);
    let hash = small.register_internal_string_data(&at(0x1000), &long, CharType::new(1), &m).unwrap();
    assert!(small.cached(&m.get_constant(hash)).unwrap().is_truncated);

    for source in [&sm, &small] {
        let mut enc = PackedEncode::new(Vec::new());
        source.encode(&mut enc, &m).unwrap();
        let dec = PackedDecode::new(m.marshal_factory(), enc.into_inner());
        let mut back = StringManager::new(256);
        back.decode(&dec, &mut m, &NoRegisters).unwrap();
        assert_eq!(back.string_map, source.string_map);
    }
}

#[test]
fn hex_text_is_parsed_like_the_c_stream_loop() {
    assert_eq!(StringManager::parse_hex_bytes("\n0a1B ff\n  00\n"), [0x0a, 0x1b, 0xff, 0x00]);
    assert_eq!(StringManager::parse_hex_bytes(""), Vec::<u8>::new());
    assert_eq!(StringManager::parse_hex_bytes("\n\n"), Vec::<u8>::new());
    // an odd trailing digit is dropped
    assert_eq!(StringManager::parse_hex_bytes("0a1"), [0x0a]);
}
