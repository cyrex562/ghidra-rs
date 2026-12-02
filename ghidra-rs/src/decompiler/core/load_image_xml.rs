//! An image given as XML: the `<binaryimage>` of the decompiler's data tests
//! (`loadimage_xml.hh` / `loadimage_xml.cc`).
//!
//! ```xml
//! <binaryimage arch="x86:LE:64:default:gcc">
//!   <bytechunk space="ram" offset="0x100020" readonly="true">4883ec18bf64...</bytechunk>
//!   <symbol space="ram" offset="0x100020" name="main"/>
//! </binaryimage>
//! ```
//!
//! Chunks are runs of bytes at an address; symbols name functions. After
//! [`LoadImageXml::open`] every chunk is followed by up to 512 zero bytes (never overlapping
//! the next chunk), so an instruction decoded at the very end of a chunk can read past it.
//!
//! # Shape
//!
//! See `docs/decompiler-shapes.md`, section DX. The C++ class keeps a pointer to the
//! `AddrSpaceManager` it was opened with; here the few facts it needs from each space are copied
//! at [`open`](LoadImageXml::open), so the image has no borrow of the manager.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::address::{Address, RangeList};
use super::error::{CoreError, CoreResult};
use super::load_image::{DataUnavailError, LoadImage, LoadImageFunc};
use super::space::{AddrSpace, SpaceId};
use super::space_manager::AddrSpaceManager;
use crate::util::xml::element::Element;

/// The most zero bytes appended after a chunk by `pad` (the `maxsize` of C++).
const MAX_PAD: u64 = 512;

/// What the image remembers about a space once opened.
#[derive(Clone, Debug)]
struct SpaceLimits {
    name: String,
    word_size: u32,
    highest: u64,
}

impl SpaceLimits {
    /// `AddrSpace::wrapOffset`.
    fn wrap(&self, off: u64) -> u64 {
        if off <= self.highest {
            return off;
        }
        let modulus = self.highest.wrapping_add(1) as i64;
        let mut res = (off as i64).wrapping_rem(modulus);
        if res < 0 {
            res = res.wrapping_add(modulus);
        }
        res as u64
    }
}

/// A binary image described by an XML file (`LoadImageXml`).
#[derive(Debug)]
pub struct LoadImageXml {
    filename: String,
    arch_type: String,
    root: Element,
    chunks: BTreeMap<Address, Vec<u8>>,
    readonly: BTreeSet<Address>,
    symbols: BTreeMap<Address, String>,
    spaces: HashMap<SpaceId, SpaceLimits>,
}

/// Parse an unsigned integer the way `istream >> uintb` does with no base flag set: a `0x`
/// prefix is hexadecimal, another leading `0` octal.
fn parse_uint(text: &str) -> Option<u64> {
    let t = text.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else if t.len() > 1 && t.starts_with('0') {
        u64::from_str_radix(&t[1..], 8).ok()
    } else {
        t.parse().ok()
    }
}

/// `XmlDecode::readBool`: `true`, `yes` and `1` are true.
fn parse_bool(text: &str) -> bool {
    matches!(text.chars().next(), Some('t' | 'T' | 'y' | 'Y' | '1'))
}

impl LoadImageXml {
    /// Parse the XML text of a `<binaryimage>` document (`LoadImageXml(f, el)`). The image
    /// is not usable until [`open`](Self::open)ed.
    ///
    /// # Errors
    /// Fails if the text is not well-formed XML or its root element is not `binaryimage`.
    pub fn new(file_name: impl Into<String>, xml: &str) -> CoreResult<Self> {
        let file_name = file_name.into();
        let root = Element::parse_str(xml)
            .map_err(|e| CoreError::low(format!("XML error in {file_name}: {}", e.message())))?;
        Self::from_element(file_name, root)
    }

    /// An image over an already parsed `<binaryimage>` element.
    ///
    /// # Errors
    /// Fails if the element is not named `binaryimage` ("Missing binaryimage tag in ...") or has
    /// no `arch` attribute.
    pub fn from_element(file_name: impl Into<String>, root: Element) -> CoreResult<Self> {
        let filename = file_name.into();
        if root.get_name() != "binaryimage" {
            return Err(CoreError::low(format!("Missing binaryimage tag in {filename}")));
        }
        let arch_type = root
            .get_attribute_value("arch")
            .ok_or_else(|| CoreError::low("Unknown attribute arch in <binaryimage>"))?
            .to_string();
        Ok(LoadImageXml {
            filename,
            arch_type,
            root,
            chunks: BTreeMap::new(),
            readonly: BTreeSet::new(),
            symbols: BTreeMap::new(),
            spaces: HashMap::new(),
        })
    }

    /// Resolve the spaces named in the XML against `manager`, read the chunks and symbols, and
    /// pad the chunks (`open`).
    ///
    /// # Errors
    /// Fails on an unknown space, a missing or malformed `offset`, `name` or `space` attribute,
    /// malformed hexadecimal content, or an element other than `symbol` and `bytechunk`
    /// ("Unknown LoadImageXml tag").
    pub fn open(&mut self, manager: &AddrSpaceManager) -> CoreResult<()> {
        self.chunks.clear();
        self.readonly.clear();
        self.symbols.clear();
        self.spaces.clear();
        let root = self.root.clone();
        for el in root.get_children() {
            match el.get_name() {
                "symbol" => {
                    let addr = self.decode_address(manager, el)?;
                    let name = el
                        .get_attribute_value("name")
                        .ok_or_else(|| CoreError::low("Missing name attribute in <symbol>"))?;
                    self.symbols.insert(addr, name.to_string());
                }
                "bytechunk" => {
                    let addr = self.decode_address(manager, el)?;
                    let mut bytes = Vec::new();
                    if el.get_attribute_value("readonly").is_some_and(parse_bool) {
                        self.readonly.insert(addr);
                    }
                    let content = el.get_text();
                    let digits: Vec<u8> = content.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
                    if digits.len() % 2 != 0 {
                        return Err(CoreError::low(format!(
                            "Odd number of hexadecimal digits in <bytechunk> at offset 0x{:x}",
                            addr.offset
                        )));
                    }
                    for pair in digits.chunks_exact(2) {
                        let text = std::str::from_utf8(pair).unwrap_or("");
                        let byte = u8::from_str_radix(text, 16)
                            .map_err(|_| CoreError::low(format!("Bad hexadecimal digits \"{text}\" in <bytechunk>")))?;
                        bytes.push(byte);
                    }
                    self.chunks.insert(addr, bytes);
                }
                _ => return Err(CoreError::low("Unknown LoadImageXml tag")),
            }
        }
        self.pad();
        Ok(())
    }

    /// The space and offset of a `<symbol>` or `<bytechunk>`; remembers the space's limits.
    fn decode_address(&mut self, manager: &AddrSpaceManager, el: &Element) -> CoreResult<Address> {
        let name = el
            .get_attribute_value("space")
            .ok_or_else(|| CoreError::low(format!("Missing space attribute in <{}>", el.get_name())))?;
        let id = manager
            .space_by_name(name)
            .ok_or_else(|| CoreError::low(format!("Unknown address space: {name}")))?;
        let text = el
            .get_attribute_value("offset")
            .ok_or_else(|| CoreError::low(format!("Missing offset attribute in <{}>", el.get_name())))?;
        let offset = parse_uint(text).ok_or_else(|| CoreError::low(format!("Bad offset \"{text}\"")))?;
        let space = manager.space(id);
        self.spaces.entry(id).or_insert_with(|| SpaceLimits {
            name: space.name().to_string(),
            word_size: space.word_size(),
            highest: space.highest(),
        });
        Ok(Address::new(id, offset))
    }

    /// Drop chunks wholly inside the previous one, then follow each chunk with zero bytes
    /// (`pad`).
    fn pad(&mut self) {
        let mut items: Vec<(Address, Vec<u8>)> = std::mem::take(&mut self.chunks).into_iter().collect();
        if items.is_empty() {
            return;
        }
        let end_of = |a: &Address, v: &Vec<u8>| a.offset.wrapping_add(v.len() as u64).wrapping_sub(1);
        let mut kept: Vec<(Address, Vec<u8>)> = Vec::with_capacity(items.len());
        for item in items.drain(..) {
            if let Some(last) = kept.last() {
                if last.0.space == item.0.space && end_of(&last.0, &last.1) >= end_of(&item.0, &item.1) {
                    continue; // completely redundant
                }
            }
            kept.push(item);
        }
        let mut padding: Vec<(Address, Vec<u8>)> = Vec::new();
        for (i, (addr, vec)) in kept.iter().enumerate() {
            let limits = &self.spaces[&addr.space];
            let end = Address::new(addr.space, limits.wrap(addr.offset.wrapping_add(vec.len() as u64)));
            if end < *addr {
                continue; // all the way to the end of the space
            }
            let mut max = MAX_PAD.min(limits.highest.wrapping_sub(end.offset).wrapping_add(1));
            if let Some((next, _)) = kept.get(i + 1) {
                if next.space == end.space {
                    if end.offset >= next.offset {
                        continue;
                    }
                    max = max.min(next.offset - end.offset);
                }
            }
            padding.push((end, vec![0u8; max as usize]));
        }
        self.chunks = kept.into_iter().collect();
        for (end, zeros) in padding {
            self.chunks.entry(end).or_default().extend(zeros);
        }
    }

    /// Forget everything read from the XML, as `clear` does (the image must be re-`open`ed).
    pub fn clear(&mut self) {
        self.arch_type.clear();
        self.chunks.clear();
        self.readonly.clear();
        self.symbols.clear();
        self.spaces.clear();
    }

    /// The chunks as `(start, bytes)` in address order, padding included.
    pub fn chunks(&self) -> impl Iterator<Item = (&Address, &[u8])> {
        self.chunks.iter().map(|(a, v)| (a, v.as_slice()))
    }

    fn print_raw(&self, addr: &Address) -> String {
        let name = self.spaces.get(&addr.space).map_or("?", |s| s.name.as_str());
        format!("{name}:0x{:x}", addr.offset)
    }
}

impl LoadImage for LoadImageXml {
    fn file_name(&self) -> &str {
        &self.filename
    }

    fn load_fill(&self, buf: &mut [u8], addr: &Address) -> Result<(), DataUnavailError> {
        let mut cur = *addr;
        let mut size = buf.len();
        let mut written = 0usize;
        let mut empty_hit = false;
        // The last chunk starting at or before the address (else the first), then onwards
        let begin = self
            .chunks
            .range(..=cur)
            .next_back()
            .map(|(a, _)| *a)
            .or_else(|| self.chunks.keys().next().copied());
        let mut iter = begin.into_iter().flat_map(|k| self.chunks.range(k..));
        let mut next = iter.next();
        while size > 0 {
            let Some((start, chunk)) = next else { break };
            let over = if start.space == cur.space {
                let dist = match self.spaces.get(&cur.space) {
                    Some(l) => l.wrap(cur.offset.wrapping_sub(start.offset)),
                    None => cur.offset.wrapping_sub(start.offset),
                };
                (dist < chunk.len() as u64).then_some(dist as usize)
            } else {
                None
            };
            let Some(over) = over else {
                empty_hit = true;
                break;
            };
            let mut end = chunk.len();
            if end - over > size {
                end = over + size;
            }
            let n = end - over;
            buf[written..written + n].copy_from_slice(&chunk[over..end]);
            written += n;
            size -= n;
            cur = Address::new(
                cur.space,
                match self.spaces.get(&cur.space) {
                    Some(l) => l.wrap(cur.offset.wrapping_add(n as u64)),
                    None => cur.offset.wrapping_add(n as u64),
                },
            );
            next = iter.next();
        }
        if size > 0 || empty_hit {
            return Err(DataUnavailError(format!("Bytes at {} are not mapped", self.print_raw(&cur))));
        }
        Ok(())
    }

    fn arch_type(&self) -> String {
        self.arch_type.clone()
    }

    fn adjust_vma(&mut self, adjust: i64) {
        let moved = |spaces: &HashMap<SpaceId, SpaceLimits>, a: &Address| -> Address {
            let limits = &spaces[&a.space];
            let off = AddrSpace::address_to_byte_int(adjust, limits.word_size);
            Address::new(a.space, limits.wrap(a.offset.wrapping_add(off as u64)))
        };
        let chunks = std::mem::take(&mut self.chunks);
        self.chunks = chunks.into_iter().map(|(a, v)| (moved(&self.spaces, &a), v)).collect();
        let symbols = std::mem::take(&mut self.symbols);
        self.symbols = symbols.into_iter().map(|(a, n)| (moved(&self.spaces, &a), n)).collect();
        // C++ leaves `readonlyset` at the old addresses, losing every read-only range
        let readonly = std::mem::take(&mut self.readonly);
        self.readonly = readonly.iter().map(|a| moved(&self.spaces, a)).collect();
    }

    fn symbols(&self) -> Box<dyn Iterator<Item = LoadImageFunc> + '_> {
        Box::new(
            self.symbols
                .iter()
                .map(|(address, name)| LoadImageFunc { address: *address, name: name.clone() }),
        )
    }

    fn get_readonly(&self, list: &mut RangeList) {
        for (addr, chunk) in &self.chunks {
            if self.readonly.contains(addr) {
                let start = addr.offset;
                let stop = start.wrapping_add(chunk.len() as u64).wrapping_sub(1);
                list.insert_range(addr.space, start, stop);
            }
        }
    }
}
