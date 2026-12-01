//! Memory storage for p-code emulation (`memstate.hh` / `memstate.cc`).
//!
//! # Shape
//!
//! `MemoryBank` has exactly three derived classes (`MemoryImage`, `MemoryPageOverlay`,
//! `MemoryHashOverlay`), all in the one header, and the overlays refer to an underlying bank. That
//! is a closed set, so [`MemoryBank`] is one struct (the shared word/page/space state and the
//! algorithms that sit on `find`/`insert`/`getPage`/`setPage`) with a private kind enum; `dyn` is
//! not needed. The overlay *owns* its underlying bank (`Option<Box<MemoryBank>>`): C++ holds a
//! non-owning pointer, but no caller in the decompiler shares one bank between overlays, and
//! sharing the bytes themselves is already what [`LoadImage`] is for (a [`MemoryBank::image`] is
//! a cheap view of one).
//!
//! The space is captured at construction as its [`SpaceId`] and endianness, so a bank needs no
//! [`AddrSpaceManager`] after that. [`MemoryState`] holds the manager for space names and types.
//!
//! # Deviations
//!
//! * The default word-wise `getPage`/`setPage` (used by [`MemoryBank::hash_overlay`]) of C++ copy
//!   whole words for an unaligned request and byte-swap the partial word before overwriting it;
//!   here the head and tail partial words are handled, so any `(offset, size)` works.
//! * `setValue`/`getValue` reject a `size` of zero or beyond the word size (C++ silently
//!   returns garbage for sizes above the word size), and are written over the bytes of the
//!   covering words rather than the C++ shift-and-mask arithmetic, whose masks assume a word of
//!   eight bytes (a spanning write to a four byte word keeps stale bits of the old value).
//!   For eight byte words the results are identical.
//! * Word and page sizes must be powers of two, the word size at most 8 (a `uintb`) and at most
//!   the page size; the constructors check what C++ only documents.

use std::collections::BTreeMap;

use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::load_image::LoadImage;
use crate::decompiler::core::space::{AddrSpace, SpaceId, SpaceType};
use crate::decompiler::core::space_manager::{AddrSpaceManager, RegisterLookup};

/// Hash-table marker for an unused slot (`0xBADBEEF`).
const UNUSED_SLOT: u64 = 0x0BAD_BEEF;

enum BankKind<'a> {
    /// `MemoryImage`: reads come from a [`LoadImage`], unmapped bytes read as zero.
    Image(&'a dyn LoadImage),
    /// `MemoryPageOverlay`: copy-on-write pages over an optional underlying bank.
    PageOverlay { underlie: Option<Box<MemoryBank<'a>>>, pages: BTreeMap<u64, Vec<u8>> },
    /// `MemoryHashOverlay`: words in a fixed-size open-addressing hash table over an optional
    /// underlying bank.
    HashOverlay {
        underlie: Option<Box<MemoryBank<'a>>>,
        alignshift: u32,
        collideskip: u64,
        address: Vec<u64>,
        value: Vec<u64>,
    },
}

/// Memory storage/state for a single address space (`MemoryBank` and its three derived classes).
///
/// The basic API is to get/set arrays of bytes by offset within the space
/// ([`get_chunk`](Self::get_chunk), [`set_chunk`](Self::set_chunk)); [`get_value`] and
/// [`set_value`] retrieve/store integers using the endianness of the space. Accesses are broken
/// into *word* accesses (`find`/`insert`) and *page* accesses (`getPage`/`setPage`).
///
/// [`get_value`]: Self::get_value
/// [`set_value`]: Self::set_value
pub struct MemoryBank<'a> {
    space: SpaceId,
    big_endian: bool,
    wordsize: u32,
    pagesize: u32,
    kind: BankKind<'a>,
}

impl std::fmt::Debug for MemoryBank<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match &self.kind {
            BankKind::Image(_) => "image",
            BankKind::PageOverlay { .. } => "page overlay",
            BankKind::HashOverlay { .. } => "hash overlay",
        };
        f.debug_struct("MemoryBank")
            .field("space", &self.space)
            .field("wordsize", &self.wordsize)
            .field("pagesize", &self.pagesize)
            .field("kind", &kind)
            .finish()
    }
}

/// Decode `bytes` as a value (`MemoryBank::constructValue`).
fn construct_value(bytes: &[u8], big_endian: bool) -> u64 {
    let mut res = 0u64;
    if big_endian {
        for &b in bytes {
            res = (res << 8) | b as u64;
        }
    } else {
        for &b in bytes.iter().rev() {
            res = (res << 8) | b as u64;
        }
    }
    res
}

/// Encode the low `out.len()` bytes of `val` into `out` (`MemoryBank::deconstructValue`).
fn deconstruct_value(out: &mut [u8], mut val: u64, big_endian: bool) {
    if big_endian {
        for b in out.iter_mut().rev() {
            *b = val as u8;
            val >>= 8;
        }
    } else {
        for b in out.iter_mut() {
            *b = val as u8;
            val >>= 8;
        }
    }
}

impl<'a> MemoryBank<'a> {
    fn new(
        spc: &AddrSpace,
        ws: u32,
        ps: u32,
        kind: BankKind<'a>,
    ) -> CoreResult<MemoryBank<'a>> {
        if ws == 0 || ws > 8 || !ws.is_power_of_two() {
            return Err(CoreError::low("Memory bank word size must be a power of 2 up to 8"));
        }
        if !ps.is_power_of_two() || ps < ws {
            return Err(CoreError::low(
                "Memory bank page size must be a power of 2, no smaller than the word size",
            ));
        }
        Ok(MemoryBank {
            space: spc.index(),
            big_endian: spc.is_big_endian(),
            wordsize: ws,
            pagesize: ps,
            kind,
        })
    }

    /// A bank whose bytes come from a [`LoadImage`] and that cannot be written
    /// (`MemoryImage`). Bytes outside the image read as zero.
    ///
    /// # Errors
    /// `ws` or `ps` is not an acceptable power of two.
    pub fn image(
        spc: &AddrSpace,
        ws: u32,
        ps: u32,
        loader: &'a dyn LoadImage,
    ) -> CoreResult<MemoryBank<'a>> {
        MemoryBank::new(spc, ws, ps, BankKind::Image(loader))
    }

    /// A copy-on-write bank over `underlie` (`MemoryPageOverlay`); with no underlying bank it
    /// behaves as if initially filled with zeros.
    ///
    /// # Errors
    /// `ws` or `ps` is not an acceptable power of two.
    pub fn page_overlay(
        spc: &AddrSpace,
        ws: u32,
        ps: u32,
        underlie: Option<MemoryBank<'a>>,
    ) -> CoreResult<MemoryBank<'a>> {
        MemoryBank::new(
            spc,
            ws,
            ps,
            BankKind::PageOverlay { underlie: underlie.map(Box::new), pages: BTreeMap::new() },
        )
    }

    /// A bank of at most `hashsize` written words over `underlie` (`MemoryHashOverlay`); with no
    /// underlying bank it behaves as if initially filled with zeros. Not efficient for whole
    /// pages.
    ///
    /// # Errors
    /// `ws` or `ps` is not an acceptable power of two, or `hashsize` is zero.
    pub fn hash_overlay(
        spc: &AddrSpace,
        ws: u32,
        ps: u32,
        hashsize: usize,
        underlie: Option<MemoryBank<'a>>,
    ) -> CoreResult<MemoryBank<'a>> {
        if hashsize == 0 {
            return Err(CoreError::low("Memory hash table needs at least one slot"));
        }
        let alignshift = 32 - (ws.max(1) - 1).leading_zeros();
        MemoryBank::new(
            spc,
            ws,
            ps,
            BankKind::HashOverlay {
                underlie: underlie.map(Box::new),
                alignshift,
                collideskip: 1023,
                address: vec![UNUSED_SLOT; hashsize],
                value: vec![0; hashsize],
            },
        )
    }

    /// The number of bytes in a word for this bank (`getWordSize`).
    pub fn word_size(&self) -> u32 {
        self.wordsize
    }

    /// The number of bytes in a page for this bank (`getPageSize`).
    pub fn page_size(&self) -> u32 {
        self.pagesize
    }

    /// The address space this bank stores (`getSpace`).
    pub fn space(&self) -> SpaceId {
        self.space
    }

    /// Decode a value from a sequence of bytes (`constructValue`).
    pub fn construct_value(bytes: &[u8], big_endian: bool) -> u64 {
        construct_value(bytes, big_endian)
    }

    /// Encode the low `out.len()` bytes of `val` into `out` (`deconstructValue`).
    pub fn deconstruct_value(out: &mut [u8], val: u64, big_endian: bool) {
        deconstruct_value(out, val, big_endian);
    }

    // ---- the word and page primitives (the protected virtuals) ----------------------------------

    /// Write an aligned word (`insert`).
    fn insert(&mut self, addr: u64, val: u64) -> CoreResult<()> {
        let (ps, ws, big) = (self.pagesize as u64, self.wordsize as usize, self.big_endian);
        match &mut self.kind {
            BankKind::Image(_) => Err(CoreError::low("Writing to read-only MemoryBank")),
            BankKind::PageOverlay { underlie, pages } => {
                let pageaddr = addr & !(ps - 1);
                if !pages.contains_key(&pageaddr) {
                    let mut page = vec![0u8; ps as usize];
                    if let Some(ul) = underlie {
                        ul.get_page(pageaddr, 0, &mut page);
                    }
                    pages.insert(pageaddr, page);
                }
                let off = (addr & (ps - 1)) as usize;
                let page = pages.get_mut(&pageaddr).expect("page inserted above");
                deconstruct_value(&mut page[off..off + ws], val, big);
                Ok(())
            }
            BankKind::HashOverlay { alignshift, collideskip, address, value, .. } => {
                let size = address.len() as u64;
                let mut offset = (addr >> *alignshift) % size;
                for _ in 0..size {
                    let slot = offset as usize;
                    if address[slot] == addr {
                        value[slot] = val; // Address has been seen before
                        return Ok(());
                    } else if address[slot] == UNUSED_SLOT {
                        address[slot] = addr; // Claim this hash slot
                        value[slot] = val;
                        return Ok(());
                    }
                    offset = (offset + *collideskip) % size;
                }
                Err(CoreError::low("Memory state hash_table is full"))
            }
        }
    }

    /// Read an aligned word (`find`).
    fn find(&self, addr: u64) -> u64 {
        let (ps, ws, big) = (self.pagesize as u64, self.wordsize as usize, self.big_endian);
        match &self.kind {
            BankKind::Image(loader) => {
                let mut buf = [0u8; 8];
                // Pages not mapped in the load image are assumed to be zero
                if loader.load_fill(&mut buf[..ws], &Address::new(self.space, addr)).is_err() {
                    return 0;
                }
                construct_value(&buf[..ws], big)
            }
            BankKind::PageOverlay { underlie, pages } => match pages.get(&(addr & !(ps - 1))) {
                None => underlie.as_ref().map_or(0, |ul| ul.find(addr)),
                Some(page) => {
                    let off = (addr & (ps - 1)) as usize;
                    construct_value(&page[off..off + ws], big)
                }
            },
            BankKind::HashOverlay { underlie, alignshift, collideskip, address, value } => {
                let size = address.len() as u64;
                let mut offset = (addr >> *alignshift) % size;
                for _ in 0..size {
                    let slot = offset as usize;
                    if address[slot] == addr {
                        return value[slot];
                    } else if address[slot] == UNUSED_SLOT {
                        break;
                    }
                    offset = (offset + *collideskip) % size;
                }
                underlie.as_ref().map_or(0, |ul| ul.find(addr))
            }
        }
    }

    /// Read `res.len()` bytes from the page at the aligned address `addr`, starting `skip`
    /// bytes into it (`getPage`).
    fn get_page(&self, addr: u64, skip: u64, res: &mut [u8]) {
        match &self.kind {
            BankKind::Image(loader) => {
                // Pages not mapped in the load image are assumed to be zero
                if loader.load_fill(res, &Address::new(self.space, addr.wrapping_add(skip))).is_err()
                {
                    res.fill(0);
                }
            }
            BankKind::PageOverlay { underlie, pages } => match pages.get(&addr) {
                None => match underlie {
                    None => res.fill(0),
                    Some(ul) => ul.get_page(addr, skip, res),
                },
                Some(page) => {
                    let skip = skip as usize;
                    res.copy_from_slice(&page[skip..skip + res.len()]);
                }
            },
            BankKind::HashOverlay { .. } => self.get_page_by_words(addr.wrapping_add(skip), res),
        }
    }

    /// Write `val` into the page at the aligned address `addr`, starting `skip` bytes into it
    /// (`setPage`).
    fn set_page(&mut self, addr: u64, skip: u64, val: &[u8]) -> CoreResult<()> {
        let ps = self.pagesize as usize;
        match &mut self.kind {
            BankKind::Image(_) => Err(CoreError::low("Writing to read-only MemoryBank")),
            BankKind::PageOverlay { underlie, pages } => {
                if !pages.contains_key(&addr) {
                    let mut page = vec![0u8; ps];
                    if val.len() != ps {
                        if let Some(ul) = underlie {
                            ul.get_page(addr, 0, &mut page);
                        }
                    }
                    pages.insert(addr, page);
                }
                let skip = skip as usize;
                let page = pages.get_mut(&addr).expect("page inserted above");
                page[skip..skip + val.len()].copy_from_slice(val);
                Ok(())
            }
            BankKind::HashOverlay { .. } => self.set_page_by_words(addr.wrapping_add(skip), val),
        }
    }

    /// The default `getPage`: gather the bytes from aligned words.
    fn get_page_by_words(&self, start: u64, res: &mut [u8]) {
        let ws = self.wordsize as u64;
        let end = start.wrapping_add(res.len() as u64);
        let mut cur = start & !(ws - 1);
        let mut out = 0usize;
        while out < res.len() {
            let mut word = [0u8; 8];
            deconstruct_value(&mut word[..ws as usize], self.find(cur), self.big_endian);
            let lo = start.max(cur) - cur;
            let hi = end.min(cur + ws) - cur;
            let n = (hi - lo) as usize;
            res[out..out + n].copy_from_slice(&word[lo as usize..hi as usize]);
            out += n;
            cur += ws;
        }
    }

    /// The default `setPage`: scatter the bytes into aligned words, merging partial words with
    /// the existing contents.
    fn set_page_by_words(&mut self, start: u64, val: &[u8]) -> CoreResult<()> {
        let ws = self.wordsize as u64;
        let end = start.wrapping_add(val.len() as u64);
        let mut cur = start & !(ws - 1);
        let mut inp = 0usize;
        while inp < val.len() {
            let lo = start.max(cur) - cur;
            let hi = end.min(cur + ws) - cur;
            let n = (hi - lo) as usize;
            let mut word = [0u8; 8];
            if n as u64 != ws {
                deconstruct_value(&mut word[..ws as usize], self.find(cur), self.big_endian);
            }
            word[lo as usize..hi as usize].copy_from_slice(&val[inp..inp + n]);
            let v = construct_value(&word[..ws as usize], self.big_endian);
            self.insert(cur, v)?;
            inp += n;
            cur += ws;
        }
        Ok(())
    }

    // ---- the public access API --------------------------------------------------------------------

    fn check_value_size(&self, size: u32) -> CoreResult<()> {
        if size == 0 || size > self.wordsize {
            return Err(CoreError::low(format!(
                "Value size {size} is not within the memory bank word size {}",
                self.wordsize
            )));
        }
        Ok(())
    }

    /// Set the value of a (small) range of bytes, encoded in the endianness of the space
    /// (`setValue`). The value is split into aligned words; partly written words keep the rest of
    /// their contents.
    ///
    /// # Errors
    /// `size` is zero or larger than the word size, or the bank cannot be written.
    pub fn set_value(&mut self, offset: u64, size: u32, val: u64) -> CoreResult<()> {
        self.check_value_size(size)?;
        let ws = self.wordsize as u64;
        let ind = offset & !(ws - 1);
        let skip = (offset - ind) as usize;
        let nwords = if skip as u64 + size as u64 > ws { 2 } else { 1 };
        // The covering words as bytes in space order, patched with the encoded value
        let mut buf = [0u8; 16];
        let wsu = ws as usize;
        for w in 0..nwords {
            let cur = self.find(ind.wrapping_add(w as u64 * ws));
            deconstruct_value(&mut buf[w * wsu..(w + 1) * wsu], cur, self.big_endian);
        }
        deconstruct_value(&mut buf[skip..skip + size as usize], val, self.big_endian);
        for w in 0..nwords {
            let word = construct_value(&buf[w * wsu..(w + 1) * wsu], self.big_endian);
            self.insert(ind.wrapping_add(w as u64 * ws), word)?;
        }
        Ok(())
    }

    /// Retrieve the value encoded in a (small) range of bytes, in the endianness of the space
    /// (`getValue`). The range may span two words.
    ///
    /// # Errors
    /// `size` is zero or larger than the word size.
    pub fn get_value(&self, offset: u64, size: u32) -> CoreResult<u64> {
        self.check_value_size(size)?;
        let ws = self.wordsize as u64;
        let ind = offset & !(ws - 1);
        let skip = (offset - ind) as usize;
        let nwords = if skip as u64 + size as u64 > ws { 2 } else { 1 };
        let mut buf = [0u8; 16];
        let wsu = ws as usize;
        for w in 0..nwords {
            let cur = self.find(ind.wrapping_add(w as u64 * ws));
            deconstruct_value(&mut buf[w * wsu..(w + 1) * wsu], cur, self.big_endian);
        }
        Ok(construct_value(&buf[skip..skip + size as usize], self.big_endian))
    }

    /// Write an arbitrary sequence of bytes at `offset` (`setChunk`).
    ///
    /// # Errors
    /// The bank cannot be written (an image) or a hash overlay is full.
    pub fn set_chunk(&mut self, mut offset: u64, val: &[u8]) -> CoreResult<()> {
        let pagemask = (self.pagesize - 1) as u64;
        let mut count = 0usize;
        while count < val.len() {
            let offalign = offset & !pagemask;
            let skip = offset - offalign;
            let mut cursize = (self.pagesize as u64 - skip) as usize;
            cursize = cursize.min(val.len() - count);
            self.set_page(offalign, skip, &val[count..count + cursize])?;
            count += cursize;
            offset = offset.wrapping_add(cursize as u64);
        }
        Ok(())
    }

    /// Read an arbitrary sequence of bytes at `offset` into `res` (`getChunk`).
    pub fn get_chunk(&self, mut offset: u64, res: &mut [u8]) {
        let pagemask = (self.pagesize - 1) as u64;
        let mut count = 0usize;
        while count < res.len() {
            let offalign = offset & !pagemask;
            let skip = offset - offalign;
            let mut cursize = (self.pagesize as u64 - skip) as usize;
            cursize = cursize.min(res.len() - count);
            self.get_page(offalign, skip, &mut res[count..count + cursize]);
            count += cursize;
            offset = offset.wrapping_add(cursize as u64);
        }
    }
}

/// All storage/state for a p-code machine (`MemoryState`): every piece of state is a
/// `(space, offset, size)` triple, and this routes each to the bank of its space.
///
/// The state *owns* its banks (C++ does not); fetch one back with
/// [`memory_bank`](Self::memory_bank) / [`memory_bank_mut`](Self::memory_bank_mut).
pub struct MemoryState<'a> {
    mgr: &'a AddrSpaceManager,
    memspace: Vec<Option<MemoryBank<'a>>>,
}

impl<'a> MemoryState<'a> {
    /// A state with no banks. `mgr` supplies space names and types (C++ holds the `Translate`).
    pub fn new(mgr: &'a AddrSpaceManager) -> MemoryState<'a> {
        MemoryState { mgr, memspace: Vec::new() }
    }

    /// The space manager (`getTranslate`, the space-manager half).
    pub fn manager(&self) -> &'a AddrSpaceManager {
        self.mgr
    }

    /// Map a bank into the state, replacing any bank of the same space (`setMemoryBank`). Each
    /// address space used during emulation must be registered separately.
    pub fn set_memory_bank(&mut self, bank: MemoryBank<'a>) {
        let index = bank.space().0 as usize;
        while index >= self.memspace.len() {
            self.memspace.push(None);
        }
        self.memspace[index] = Some(bank);
    }

    /// The bank of a space, or `None` if none is registered (`getMemoryBank`).
    pub fn memory_bank(&self, spc: SpaceId) -> Option<&MemoryBank<'a>> {
        self.memspace.get(spc.0 as usize).and_then(|b| b.as_ref())
    }

    /// The bank of a space for writing, or `None` if none is registered.
    pub fn memory_bank_mut(&mut self, spc: SpaceId) -> Option<&mut MemoryBank<'a>> {
        self.memspace.get_mut(spc.0 as usize).and_then(|b| b.as_mut())
    }

    fn space_name(&self, spc: SpaceId) -> String {
        self.mgr.get_space(spc).map_or_else(|| format!("#{}", spc.0), |s| s.name().to_string())
    }

    /// Write a value to `(spc, off, size)` (`setValue`).
    ///
    /// # Errors
    /// No bank is registered for the space, or the bank rejects the write.
    pub fn set_value(&mut self, spc: SpaceId, off: u64, size: u32, cval: u64) -> CoreResult<()> {
        let name = self.space_name(spc);
        match self.memory_bank_mut(spc) {
            None => Err(CoreError::low(format!("Setting value for unmapped memory space: {name}"))),
            Some(bank) => bank.set_value(off, size, cval),
        }
    }

    /// Read a value from `(spc, off, size)` (`getValue`). A constant-space read returns `off`.
    ///
    /// # Errors
    /// No bank is registered for the space.
    pub fn get_value(&self, spc: SpaceId, off: u64, size: u32) -> CoreResult<u64> {
        if self.mgr.get_space(spc).is_some_and(|s| s.space_type() == SpaceType::Constant) {
            return Ok(off);
        }
        match self.memory_bank(spc) {
            None => Err(CoreError::low(format!(
                "Getting value from unmapped memory space: {}",
                self.space_name(spc)
            ))),
            Some(bank) => bank.get_value(off, size),
        }
    }

    /// Write a value to a varnode (`setValue(const VarnodeData *,uintb)`).
    pub fn set_value_vn(&mut self, vn: &VarnodeData, cval: u64) -> CoreResult<()> {
        self.set_value(vn.space, vn.offset, vn.size, cval)
    }

    /// Read a value from a varnode (`getValue(const VarnodeData *)`).
    pub fn get_value_vn(&self, vn: &VarnodeData) -> CoreResult<u64> {
        self.get_value(vn.space, vn.offset, vn.size)
    }

    /// Write a value to a named register (`setValue(const string &,uintb)`).
    ///
    /// # Errors
    /// Unknown register, or as [`set_value`](Self::set_value).
    pub fn set_value_named(
        &mut self,
        regs: &dyn RegisterLookup,
        name: &str,
        cval: u64,
    ) -> CoreResult<()> {
        let vdata = regs
            .get_register(name)
            .ok_or_else(|| CoreError::low(format!("Unknown register name: {name}")))?;
        self.set_value_vn(&vdata, cval)
    }

    /// Read a value from a named register (`getValue(const string &)`).
    ///
    /// # Errors
    /// Unknown register, or as [`get_value`](Self::get_value).
    pub fn get_value_named(&self, regs: &dyn RegisterLookup, name: &str) -> CoreResult<u64> {
        let vdata = regs
            .get_register(name)
            .ok_or_else(|| CoreError::low(format!("Unknown register name: {name}")))?;
        self.get_value_vn(&vdata)
    }

    /// Read `res.len()` bytes at `(spc, off)` (`getChunk`).
    ///
    /// # Errors
    /// No bank is registered for the space.
    pub fn get_chunk(&self, res: &mut [u8], spc: SpaceId, off: u64) -> CoreResult<()> {
        match self.memory_bank(spc) {
            None => Err(CoreError::low(format!(
                "Getting chunk from unmapped memory space: {}",
                self.space_name(spc)
            ))),
            Some(bank) => {
                bank.get_chunk(off, res);
                Ok(())
            }
        }
    }

    /// Write the bytes `val` at `(spc, off)` (`setChunk`).
    ///
    /// # Errors
    /// No bank is registered for the space, or the bank rejects the write.
    pub fn set_chunk(&mut self, val: &[u8], spc: SpaceId, off: u64) -> CoreResult<()> {
        let name = self.space_name(spc);
        match self.memory_bank_mut(spc) {
            None => Err(CoreError::low(format!("Setting chunk of unmapped memory space: {name}"))),
            Some(bank) => bank.set_chunk(off, val),
        }
    }
}
