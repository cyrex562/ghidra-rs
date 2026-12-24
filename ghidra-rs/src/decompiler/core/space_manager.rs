//! The registry of address spaces and the join-space bookkeeping (`AddrSpaceManager`,
//! `JoinRecord` and `TruncationTag` from `translate.hh` / `translate.cc`).
//!
//! The `Translate` class of C++ derives from `AddrSpaceManager`; only the space-manager half is
//! ported here. The instruction-translation half is replaced by the sleigh seam of task D4, and
//! the few register-name queries that the manager needs are expressed as the small
//! [`RegisterLookup`] trait.
//!
//! # Ownership
//!
//! The manager owns every [`AddrSpace`] and addresses them by [`SpaceId`]. Where C++ returns a
//! `JoinRecord *` this API returns a `&JoinRecord` borrowed from the manager, or (when the caller
//! needs the manager again) the plain-data pieces copied out of it.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Arc;

use crate::program::model::address::{
    Address as ModelAddress, AddressFactory, AddressSet, AddressSpace as MarshalSpace,
    AddressSpaceType as MarshalSpaceType, DefaultAddressFactory,
};
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{
    AttributeId, ATTRIB_DEFAULTSPACE, ATTRIB_LOGICALSIZE, ATTRIB_OFFSET, ATTRIB_PIECE,
    ATTRIB_SIZE, ATTRIB_SPACE, ELEM_SPACES, ELEM_TRUNCATE_SPACE,
};

use super::address::{Address, Range, RangeList, VarnodeData};
use super::error::{CoreError, CoreResult};
use super::space::{
    space_flags, AddrSpace, SpaceId, SpaceKind, SpaceType, CONSTANT_SPACE_INDEX,
    CONSTANT_SPACE_NAME, FSPEC_SPACE_NAME, IOP_SPACE_NAME, JOIN_SPACE_NAME, MAX_JOIN_PIECES,
    OTHER_SPACE_INDEX, STACK_SPACE_NAME, UNIQUE_SPACE_NAME,
};

/// Register queries the address layer needs from the language (the register-name half of C++
/// `Translate`): used to parse register names in marshalled data and to decide whether merged
/// pieces form a *named* register.
pub trait RegisterLookup {
    /// The location of the register called `name`, or `None` if there is no such register
    /// (`getRegister`).
    fn get_register(&self, name: &str) -> Option<VarnodeData>;

    /// Name of the smallest register containing `size` bytes at `offset` in `space`, or `None`
    /// if no register contains the range (`getRegisterName`).
    fn get_register_name(&self, space: SpaceId, offset: u64, size: i32) -> Option<String>;

    /// Name of the register that is *exactly* the given range, or `None` (`getExactRegisterName`).
    fn get_exact_register_name(&self, space: SpaceId, offset: u64, size: i32) -> Option<String>;
}

/// A [`RegisterLookup`] for a language with no named registers.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoRegisters;

impl RegisterLookup for NoRegisters {
    fn get_register(&self, _name: &str) -> Option<VarnodeData> {
        None
    }
    fn get_register_name(&self, _space: SpaceId, _offset: u64, _size: i32) -> Option<String> {
        None
    }
    fn get_exact_register_name(&self, _space: SpaceId, _offset: u64, _size: i32) -> Option<String> {
        None
    }
}

/// An address together with the full encoding it was recovered from, returned by
/// [`AddrSpaceManager::resolve_constant`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedAddress {
    /// The formal address; invalid if the constant cannot be resolved.
    pub address: Address,
    /// The full encoding of the pointer, which for a *near* pointer includes the recovered
    /// segment/base information.
    pub full_encoding: u64,
}

/// Resolves a native constant into an [`Address`] for one particular space (`AddressResolver`).
///
/// This is a seam for a caller-supplied behaviour: segmented architectures register a resolver
/// that recovers the segment of a near pointer from context. The implementation lives with the
/// architecture (a later task) and is why this is a trait object.
pub trait AddressResolver: Send + Sync {
    /// Resolve `val`, of `sz` bytes (`-1` if known to be a full encoding), at context address
    /// `point`.
    fn resolve(&self, val: u64, sz: i32, point: &Address) -> ResolvedAddress;
}

/// Parsed form of a `<truncate_space>` tag: mark a space as having a smaller logical size
/// (`TruncationTag`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TruncationTag {
    space_name: String,
    size: u32,
}

impl TruncationTag {
    /// Create a tag for space `space_name` with new pointer size `size` (bytes).
    pub fn new(space_name: impl Into<String>, size: u32) -> Self {
        TruncationTag {
            space_name: space_name.into(),
            size,
        }
    }

    /// Parse a `<truncate_space>` element.
    pub fn decode(decoder: &dyn Decoder) -> CoreResult<TruncationTag> {
        let elem = decoder.open_element_with_id(ELEM_TRUNCATE_SPACE)?;
        let space_name = decoder.read_string_with_id(ATTRIB_SPACE)?;
        let size = decoder.read_unsigned_integer_with_id(ATTRIB_SIZE)? as u32;
        decoder.close_element(elem)?;
        Ok(TruncationTag { space_name, size })
    }

    /// Name of the space being truncated.
    pub fn name(&self) -> &str {
        &self.space_name
    }

    /// Size in bytes of truncated addresses into the space.
    pub fn size(&self) -> u32 {
        self.size
    }
}

/// How a logical variable in the join space is split into physical pieces (`JoinRecord`).
///
/// Pieces are ordered from most to least significant. The `unified` varnode is the record's
/// range in the join space itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinRecord {
    pieces: Vec<VarnodeData>,
    unified: VarnodeData,
}

impl JoinRecord {
    /// Number of pieces (`numPieces`).
    pub fn num_pieces(&self) -> usize {
        self.pieces.len()
    }

    /// `true` if this record extends a single floating-point register (`isFloatExtension`).
    pub fn is_float_extension(&self) -> bool {
        self.pieces.len() == 1
    }

    /// The `i`-th piece, most significant first (`getPiece`).
    pub fn piece(&self, i: usize) -> &VarnodeData {
        &self.pieces[i]
    }

    /// All pieces, most significant first.
    pub fn pieces(&self) -> &[VarnodeData] {
        &self.pieces
    }

    /// The record's range in the join space (`getUnified`).
    pub fn unified(&self) -> &VarnodeData {
        &self.unified
    }

    /// Map an offset inside the record's join-space range to the address of the physical piece
    /// that holds it, plus that piece's index (`getEquivalentAddress`).
    ///
    /// Returns `None` if the offset falls outside the pieces.
    pub fn equivalent_address(&self, mgr: &AddrSpaceManager, offset: u64) -> Option<(Address, usize)> {
        if offset < self.unified.offset {
            return None;
        }
        let mut small_off = (offset - self.unified.offset) as i32;
        let n = self.pieces.len();
        let pos;
        if mgr.space(self.pieces[0].space).is_big_endian() {
            let mut p = 0;
            while p < n {
                let piece_size = self.pieces[p].size as i32;
                if small_off < piece_size {
                    break;
                }
                small_off -= piece_size;
                p += 1;
            }
            if p == n {
                return None;
            }
            pos = p;
        } else {
            let mut p = n;
            loop {
                if p == 0 {
                    return None;
                }
                p -= 1;
                let piece_size = self.pieces[p].size as i32;
                if small_off < piece_size {
                    break;
                }
                small_off -= piece_size;
            }
            pos = p;
        }
        Some((
            Address::new(
                self.pieces[pos].space,
                self.pieces[pos].offset.wrapping_add(small_off as i64 as u64),
            ),
            pos,
        ))
    }

    /// Merge contiguous elements of a most-to-least-significant sequence of pieces
    /// (`mergeSequence`). Pieces outside spacebase spaces are only merged if the merged range has
    /// a formal register name; if a merge would produce an unnamed register the sequence is left
    /// untouched.
    pub fn merge_sequence(
        seq: &mut Vec<VarnodeData>,
        mgr: &AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) {
        Self::merge_sequence_where(seq, mgr, |space, offset, size| regs.get_exact_register_name(space, offset, size).is_some());
    }

    /// [`merge_sequence`](Self::merge_sequence) as the Java client does it
    /// (`ParameterPieces.mergeSequence`): a merged range outside the stack counts as a formal register
    /// when `Language.getRegister(address, size)` finds one, which it does for any size up to that of a
    /// register that starts at the address (the language's size map holds every size of every
    /// register), where the decompiler's own `getExactRegisterName` wants a register of exactly the
    /// size. So `s0:4`, `s1:4` and `s2:2` merge to `q0:10` here and stay three pieces there.
    pub fn merge_sequence_as_client(seq: &mut Vec<VarnodeData>, mgr: &AddrSpaceManager, regs: &dyn RegisterLookup) {
        Self::merge_sequence_where(seq, mgr, |space, offset, size| regs.get_register_name(space, offset, size).is_some());
    }

    /// The merge of `merge_sequence`, `is_formal` saying whether a merged range outside the stack is a
    /// formal register.
    fn merge_sequence_where(seq: &mut Vec<VarnodeData>, mgr: &AddrSpaceManager, is_formal: impl Fn(SpaceId, u64, i32) -> bool) {
        let mut i = 1;
        while i < seq.len() {
            if seq[i - 1].is_contiguous(mgr, &seq[i]) {
                break;
            }
            i += 1;
        }
        if i >= seq.len() {
            return;
        }
        let mut res: Vec<VarnodeData> = vec![seq[0]];
        let mut last_is_informal = false;
        i = 1;
        while i < seq.len() {
            let lo = seq[i];
            let hi = res.last_mut().expect("res is never empty");
            if hi.is_contiguous(mgr, &lo) {
                if !mgr.space(hi.space).is_big_endian() {
                    hi.offset = lo.offset;
                }
                hi.size += lo.size;
                if mgr.space(hi.space).space_type() != SpaceType::SpaceBase {
                    last_is_informal = !is_formal(hi.space, hi.offset, hi.size as i32);
                }
            } else {
                if last_is_informal {
                    break;
                }
                res.push(lo);
            }
            i += 1;
        }
        if last_is_informal {
            return;
        }
        *seq = res;
    }
}

/// Ordering key of a join record: unified size first, then lexicographic on the pieces
/// (`JoinRecord::operator<`). `Vec`'s `Ord` is lexicographic with a shorter prefix sorting first,
/// exactly as the C++ loop.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct JoinKey {
    size: u32,
    pieces: Vec<VarnodeData>,
}

/// The float extension joins of an [`AddrSpaceManager`] (the single-piece records of `splitlist`, with
/// `joinallocate`), as one decompiler session leaves them. The decompiler process of a client keeps them from
/// one function to the next, and the offsets they were handed out at decide the order in which the variables
/// of a join space are named (the `float` and `double` variables of a function that uses `ST0` at both sizes
/// are numbered in the order the two joins `{ST0:4}` and `{ST0:8}` were first made in the session);
/// [`AddrSpaceManager::restore_join_state`] gives them to the architecture of the next function.
///
/// The joins of several registers (a `long long` in `r1:r0`) are left out: stock Ghidra names the variables of a
/// function the same whichever functions were decompiled before it (checked on the Thumb `funcs` build, where
/// keeping them numbers the `i64` result of a call before the `f16` parameter that stock numbers first).
#[derive(Clone, Debug, Default)]
pub struct JoinState {
    join_allocate: u64,
    join_records: Vec<JoinRecord>,
}

/// The registry of all address spaces of one architecture, plus the join records
/// (`AddrSpaceManager`).
///
/// Space *indices* may have gaps (C++ allows null entries in `baselist`); the table is therefore
/// `Vec<Option<AddrSpace>>`. Registration enforces the same conventions as `insertSpace`: the
/// constant space is index 0, `OTHER` is index 1, and `unique`/`fspec`/`iop`/`join`/`stack`
/// occur at most once.
#[derive(Default)]
pub struct AddrSpaceManager {
    spaces: Vec<Option<AddrSpace>>,
    resolvers: Vec<Option<Box<dyn AddressResolver>>>,
    name_to_space: HashMap<String, SpaceId>,
    shortcut_to_space: HashMap<u8, SpaceId>,
    default_code: Option<SpaceId>,
    default_data: Option<SpaceId>,
    iop: Option<SpaceId>,
    fspec: Option<SpaceId>,
    join: Option<SpaceId>,
    stack: Option<SpaceId>,
    unique: Option<SpaceId>,
    join_allocate: u64,
    join_index: BTreeMap<JoinKey, usize>,
    /// Join records indexed by allocation order, which is also ascending join offset.
    join_records: Vec<JoinRecord>,
    /// Ranges for which high-level pointers are not possible (`nohighptr`).
    no_high_ptr: RangeList,
}

impl fmt::Debug for AddrSpaceManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddrSpaceManager")
            .field("spaces", &self.spaces)
            .field("default_code", &self.default_code)
            .field("default_data", &self.default_data)
            .field("join_records", &self.join_records.len())
            .finish_non_exhaustive()
    }
}

impl AddrSpaceManager {
    /// An empty manager with no spaces.
    pub fn new() -> Self {
        Self::default()
    }

    /// The float extension joins handed out so far, to carry to the next function of a decompiler session.
    pub fn join_state(&self) -> JoinState {
        JoinState {
            join_allocate: self.join_allocate,
            join_records: self.join_records.iter().filter(|r| r.pieces.len() == 1).cloned().collect(),
        }
    }

    /// Continue a decompiler session's float extension joins (see [`JoinState`]) in the architecture of the next
    /// function: they keep their offsets, and the joins made from here on are placed after them. The architecture of
    /// a session is built the same way every time, so a record the two have at the same offset is the same record; if
    /// not (another program, say), the saved state is ignored.
    pub fn restore_join_state(&mut self, state: &JoinState) {
        let present = |offset: u64| self.join_records.iter().find(|r| r.unified.offset == offset);
        let clash = state.join_records.iter().any(|saved| present(saved.unified.offset).is_some_and(|own| own != saved));
        if clash {
            return;
        }
        let first_new = self.join_allocate;
        for saved in state.join_records.iter().filter(|r| r.unified.offset >= first_new) {
            let key = JoinKey { size: saved.unified.size, pieces: saved.pieces.clone() };
            self.join_index.insert(key, self.join_records.len());
            self.join_records.push(saved.clone());
        }
        self.join_allocate = self.join_allocate.max(state.join_allocate);
    }

    // ------------------------------------------------------------------------------------
    // Registration
    // ------------------------------------------------------------------------------------

    /// Add a space to the model (`insertSpace`), returning its [`SpaceId`].
    ///
    /// Checks the indexing and naming conventions, and fails if they are violated: wrong
    /// reserved name or index, a special space (`unique`, `fspec`, `iop`, `join`, `stack`)
    /// registered twice, duplicate index or name, or an overlay whose base space is unknown.
    pub fn insert_space(&mut self, mut spc: AddrSpace) -> CoreResult<SpaceId> {
        let id = spc.index();
        if !id.is_real() {
            return Err(CoreError::low(format!(
                "Space {} has an index beyond the supported maximum of {}",
                spc.name(),
                SpaceId::MAX_INDEX
            )));
        }
        let name = spc.name().to_string();
        let wrong_type = || CoreError::low(format!("Space {name} was initialized with wrong type"));
        let twice = || CoreError::low(format!("Space {name} was initialized more than once"));
        let mut overlay_base = None;
        match spc.space_type() {
            SpaceType::Constant => {
                if name != CONSTANT_SPACE_NAME {
                    return Err(wrong_type());
                }
                if id.0 != CONSTANT_SPACE_INDEX {
                    return Err(CoreError::low("const space must be assigned index 0"));
                }
            }
            SpaceType::Internal => {
                if name != UNIQUE_SPACE_NAME {
                    return Err(wrong_type());
                }
                if self.unique.is_some() {
                    return Err(twice());
                }
            }
            SpaceType::Fspec => {
                if name != FSPEC_SPACE_NAME {
                    return Err(wrong_type());
                }
                if self.fspec.is_some() {
                    return Err(twice());
                }
            }
            SpaceType::Join => {
                if name != JOIN_SPACE_NAME {
                    return Err(wrong_type());
                }
                if self.join.is_some() {
                    return Err(twice());
                }
            }
            SpaceType::Iop => {
                if name != IOP_SPACE_NAME {
                    return Err(wrong_type());
                }
                if self.iop.is_some() {
                    return Err(twice());
                }
            }
            SpaceType::SpaceBase | SpaceType::Processor => {
                if spc.space_type() == SpaceType::SpaceBase
                    && name == STACK_SPACE_NAME
                    && self.stack.is_some()
                {
                    return Err(twice());
                }
                if spc.is_overlay() {
                    let base = spc.contain().expect("overlay spaces have a base");
                    if self.get_space(base).is_none() {
                        return Err(CoreError::low(format!(
                            "Overlay space {name} has no registered base space"
                        )));
                    }
                    overlay_base = Some(base);
                } else if spc.is_other_space() && id.0 != OTHER_SPACE_INDEX {
                    return Err(CoreError::low("OTHER space must be assigned index 1"));
                }
            }
        }
        if let Some(Some(existing)) = self.spaces.get(id.index()) {
            return Err(CoreError::low(format!(
                "Space {name} was assigned id duplicating: {}",
                existing.name()
            )));
        }
        if self.name_to_space.contains_key(&name) {
            return Err(twice());
        }

        match spc.space_type() {
            SpaceType::Internal => self.unique = Some(id),
            SpaceType::Fspec => self.fspec = Some(id),
            SpaceType::Join => self.join = Some(id),
            SpaceType::Iop => self.iop = Some(id),
            SpaceType::SpaceBase if name == STACK_SPACE_NAME => self.stack = Some(id),
            _ => {}
        }
        if let Some(base) = overlay_base {
            if let Some(Some(b)) = self.spaces.get_mut(base.index()) {
                b.set_flags(space_flags::OVERLAY_BASE);
            }
        }
        if self.spaces.len() <= id.index() {
            self.spaces.resize_with(id.index() + 1, || None);
        }
        // Keep the invariant that is_overlay/is_other flags agree with the kind.
        match spc.kind() {
            SpaceKind::Overlay { .. } => spc.set_flags(space_flags::OVERLAY),
            SpaceKind::Other => spc.set_flags(space_flags::IS_OTHERSPACE),
            _ => {}
        }
        self.name_to_space.insert(name, id);
        self.spaces[id.index()] = Some(spc);
        self.assign_shortcut(id);
        Ok(id)
    }

    /// Choose a unique shortcut character for a new space (`assignShortcut`) and record it.
    fn assign_shortcut(&mut self, id: SpaceId) {
        let spc = self.spaces[id.index()].as_mut().expect("space was just inserted");
        if spc.shortcut() != ' ' {
            self.shortcut_to_space.entry(spc.shortcut() as u8).or_insert(id);
            return;
        }
        let mut shortcut: u8 = match spc.space_type() {
            SpaceType::Constant => b'#',
            SpaceType::Processor => {
                if spc.name() == "register" {
                    b'%'
                } else {
                    spc.name().bytes().next().unwrap_or(b'x')
                }
            }
            SpaceType::SpaceBase => b's',
            SpaceType::Internal => b'u',
            SpaceType::Fspec => b'f',
            SpaceType::Join => b'j',
            SpaceType::Iop => b'i',
        };
        if shortcut.is_ascii_uppercase() {
            shortcut += 0x20;
        }
        let mut collisions = 0;
        loop {
            if let std::collections::hash_map::Entry::Vacant(e) =
                self.shortcut_to_space.entry(shortcut)
            {
                e.insert(id);
                break;
            }
            collisions += 1;
            if collisions > 26 {
                // No unique shortcut: reuse 'z'; the long form of the address always works.
                spc.set_shortcut(b'z');
                return;
            }
            shortcut = shortcut.wrapping_add(1);
            if !(b'a'..=b'z').contains(&shortcut) {
                shortcut = b'a';
            }
        }
        spc.set_shortcut(shortcut);
    }

    /// Set the default code space (`setDefaultCodeSpace`). The default data space follows it
    /// until [`AddrSpaceManager::set_default_data_space`] says otherwise.
    ///
    /// # Errors
    /// Fails if a default was already set or the space does not exist.
    pub fn set_default_code_space(&mut self, id: SpaceId) -> CoreResult<()> {
        if self.default_code.is_some() {
            return Err(CoreError::low("Default space set multiple times"));
        }
        if self.get_space(id).is_none() {
            return Err(CoreError::low("Bad index for default space"));
        }
        self.default_code = Some(id);
        self.default_data = Some(id);
        Ok(())
    }

    /// Set the default data space, after the code space (`setDefaultDataSpace`).
    pub fn set_default_data_space(&mut self, id: SpaceId) -> CoreResult<()> {
        if self.default_code.is_none() {
            return Err(CoreError::low("Default data space must be set after the code space"));
        }
        if self.get_space(id).is_none() {
            return Err(CoreError::low("Bad index for default data space"));
        }
        self.default_data = Some(id);
        Ok(())
    }

    /// Mark a space as reverse justified (`setReverseJustified`).
    pub fn set_reverse_justified(&mut self, id: SpaceId) {
        if let Some(Some(s)) = self.spaces.get_mut(id.index()) {
            s.set_flags(space_flags::REVERSE_JUSTIFICATION);
        }
    }

    /// Mark that a space can be accessed with near pointers of `size` bytes
    /// (`markNearPointers`).
    pub fn mark_near_pointers(&mut self, id: SpaceId, size: i32) {
        if let Some(Some(s)) = self.spaces.get_mut(id.index()) {
            s.set_flags(space_flags::HAS_NEARPOINTERS);
            s.set_minimum_pointer_size_if_unset(size);
        }
    }

    /// Set the number of passes before dead-code removal is allowed in a space
    /// (`setDeadcodeDelay`).
    pub fn set_deadcode_delay(&mut self, id: SpaceId, delay: i32) {
        if let Some(Some(s)) = self.spaces.get_mut(id.index()) {
            s.set_deadcode_delay(delay);
        }
    }

    /// Set the range of offsets that may be inferred to be pointers in the space of `range`
    /// (`setInferPtrBounds`).
    pub fn set_infer_ptr_bounds(&mut self, range: &Range) {
        if let Some(Some(s)) = self.spaces.get_mut(range.space.index()) {
            s.set_pointer_bounds(range.first, range.last);
        }
    }

    /// Mark the named space as truncated from its original size (`truncateSpace`).
    pub fn truncate_space(&mut self, tag: &TruncationTag) -> CoreResult<()> {
        let id = self.space_by_name(tag.name()).ok_or_else(|| {
            CoreError::low(format!(
                "Unknown space in <truncate_space> command: {}",
                tag.name()
            ))
        })?;
        self.spaces[id.index()]
            .as_mut()
            .expect("named space exists")
            .truncate(tag.size());
        Ok(())
    }

    /// Associate a base register with a virtual space (`addSpacebasePointer`).
    ///
    /// `trunc_size` is the number of bytes of the register that the space covers; the stored
    /// register location is cut down to that size (taking the high end of a big endian register).
    ///
    /// # Errors
    /// Fails if `space` is not a spacebase space, or already has a *different* base register.
    pub fn add_spacebase_pointer(
        &mut self,
        space: SpaceId,
        ptrdata: VarnodeData,
        trunc_size: u32,
        stack_growth: bool,
    ) -> CoreResult<()> {
        let reg_big_endian = self.space(ptrdata.space).is_big_endian();
        let spc = self
            .spaces
            .get_mut(space.index())
            .and_then(Option::as_mut)
            .ok_or_else(|| CoreError::low("Unknown space for base register"))?;
        spc.set_base_register(ptrdata, trunc_size, stack_growth, reg_big_endian)
    }

    /// Install a specialised constant resolver for a space (`insertResolver`), replacing any
    /// previous one.
    pub fn insert_resolver(&mut self, space: SpaceId, resolver: Box<dyn AddressResolver>) {
        while self.resolvers.len() <= space.index() {
            self.resolvers.push(None);
        }
        self.resolvers[space.index()] = Some(resolver);
    }

    /// Pull a copy of every space of `op2` into `self` (`copySpaces`), including the default
    /// code and data spaces.
    ///
    /// C++ shares the space objects between managers by reference count; here each manager owns
    /// a copy, so later property changes (shortcut, deadcode delay, ...) are independent.
    pub fn copy_spaces(&mut self, op2: &AddrSpaceManager) -> CoreResult<()> {
        for spc in op2.spaces.iter().flatten() {
            self.insert_space(spc.clone())?;
        }
        let code = op2
            .default_code
            .ok_or_else(|| CoreError::low("Source manager has no default code space"))?;
        self.set_default_code_space(code)?;
        if let Some(data) = op2.default_data {
            self.set_default_data_space(data)?;
        }
        Ok(())
    }

    // ------------------------------------------------------------------------------------
    // Lookup
    // ------------------------------------------------------------------------------------

    /// Number of slots in the space table, which is one more than the largest space index
    /// (`numSpaces`). Slots may be empty; see [`AddrSpaceManager::spaces`].
    pub fn num_spaces(&self) -> usize {
        self.spaces.len()
    }

    /// The space with index `id`.
    ///
    /// # Panics
    /// Panics if there is no such space; use [`AddrSpaceManager::get_space`] for untrusted ids.
    #[inline]
    pub fn space(&self, id: SpaceId) -> &AddrSpace {
        match self.spaces.get(id.index()) {
            Some(Some(s)) => s,
            _ => panic!("no address space with index {id:?}"),
        }
    }

    /// The space with index `id`, or `None` (`getSpace`).
    #[inline]
    pub fn get_space(&self, id: SpaceId) -> Option<&AddrSpace> {
        self.spaces.get(id.index()).and_then(Option::as_ref)
    }

    /// Iterate over the registered spaces in index order.
    pub fn spaces(&self) -> impl Iterator<Item = &AddrSpace> {
        self.spaces.iter().flatten()
    }

    /// Look up a space by its unique name (`getSpaceByName`).
    pub fn space_by_name(&self, name: &str) -> Option<SpaceId> {
        self.name_to_space.get(name).copied()
    }

    /// Look up a space by its shortcut character (`getSpaceByShortcut`).
    pub fn space_by_shortcut(&self, shortcut: char) -> Option<SpaceId> {
        if shortcut.is_ascii() {
            self.shortcut_to_space.get(&(shortcut as u8)).copied()
        } else {
            None
        }
    }

    /// The constant space; by convention it always has index 0 (`getConstantSpace`).
    #[inline]
    pub const fn constant_space(&self) -> SpaceId {
        SpaceId::CONSTANT
    }

    /// The internal p-code-op space, if registered (`getIopSpace`).
    pub fn iop_space(&self) -> Option<SpaceId> {
        self.iop
    }

    /// The internal call-spec space, if registered (`getFspecSpace`).
    pub fn fspec_space(&self) -> Option<SpaceId> {
        self.fspec
    }

    /// The join space, if registered (`getJoinSpace`).
    pub fn join_space(&self) -> Option<SpaceId> {
        self.join
    }

    /// The stack space of the processor, if any (`getStackSpace`).
    pub fn stack_space(&self) -> Option<SpaceId> {
        self.stack
    }

    /// The temporary-register space (`getUniqueSpace`).
    pub fn unique_space(&self) -> Option<SpaceId> {
        self.unique
    }

    /// The default space where code lives, generally main RAM (`getDefaultCodeSpace`).
    pub fn default_code_space(&self) -> Option<SpaceId> {
        self.default_code
    }

    /// The default space where data lives (`getDefaultDataSpace`).
    pub fn default_data_space(&self) -> Option<SpaceId> {
        self.default_data
    }

    /// Size in bytes of addresses in the default code space (`getDefaultSize`).
    pub fn default_size(&self) -> CoreResult<u32> {
        self.default_code
            .map(|id| self.space(id).addr_size())
            .ok_or_else(|| CoreError::low("No default code space"))
    }

    /// A constant encoded as an address in the constant space (`getConstant`).
    #[inline]
    pub const fn get_constant(&self, val: u64) -> Address {
        Address::new(SpaceId::CONSTANT, val)
    }

    /// A constant address that stands for the space `spc` itself (`createConstFromSpace`). The
    /// offset is the space's index; [`VarnodeData::space_from_const`] reverses it.
    #[inline]
    pub const fn create_const_from_space(&self, spc: SpaceId) -> Address {
        Address::new(SpaceId::CONSTANT, spc.0 as u64)
    }

    /// Resolve a native constant into an address of `spc` (`resolveConstant`).
    ///
    /// If a resolver is registered for the space it decides; otherwise the value is converted
    /// from addressable words to bytes and wrapped into the space.
    pub fn resolve_constant(
        &self,
        spc: SpaceId,
        val: u64,
        sz: i32,
        point: &Address,
    ) -> ResolvedAddress {
        if let Some(Some(resolver)) = self.resolvers.get(spc.index()) {
            return resolver.resolve(val, sz, point);
        }
        let s = self.space(spc);
        let bytes = AddrSpace::address_to_byte(val, s.word_size());
        ResolvedAddress {
            address: Address::new(spc, s.wrap_offset(bytes)),
            full_encoding: val,
        }
    }

    /// The next space in the absolute order of addresses (`getNextSpaceInOrder`).
    ///
    /// Follows the sentinel conventions of C++: [`SpaceId::INVALID`] (null) yields the first
    /// space, a real space yields the next registered one or [`SpaceId::MAXIMAL`] when none is
    /// left, and [`SpaceId::MAXIMAL`] yields [`SpaceId::INVALID`].
    pub fn next_space_in_order(&self, spc: SpaceId) -> SpaceId {
        if spc == SpaceId::INVALID {
            return self
                .spaces
                .iter()
                .flatten()
                .next()
                .map_or(SpaceId::INVALID, AddrSpace::index);
        }
        if spc == SpaceId::MAXIMAL {
            return SpaceId::INVALID;
        }
        for idx in (spc.index() + 1)..self.spaces.len() {
            if let Some(s) = &self.spaces[idx] {
                return s.index();
            }
        }
        SpaceId::MAXIMAL
    }

    // ------------------------------------------------------------------------------------
    // Join records
    // ------------------------------------------------------------------------------------

    /// Find the existing join record for `pieces` (most to least significant) or create one
    /// (`findAddJoin`).
    ///
    /// `logical_size` must be 0 for a multi-piece join (the logical size is then the sum of the
    /// piece sizes) and non-zero for a single-piece join, which extends a floating-point register
    /// to a different precision.
    pub fn find_add_join(
        &mut self,
        pieces: &[VarnodeData],
        logical_size: u32,
    ) -> CoreResult<&JoinRecord> {
        if pieces.is_empty() {
            return Err(CoreError::low("Cannot create a join without pieces"));
        }
        if pieces.len() == 1 && logical_size == 0 {
            return Err(CoreError::low(
                "Cannot create a single piece join without a logical size",
            ));
        }
        let total_size = if logical_size != 0 {
            if pieces.len() != 1 {
                return Err(CoreError::low(
                    "Cannot specify logical size for multiple piece join",
                ));
            }
            logical_size
        } else {
            let total = pieces.iter().fold(0u32, |acc, p| acc.wrapping_add(p.size));
            if total == 0 {
                return Err(CoreError::low("Cannot create a zero size join"));
            }
            total
        };
        let key = JoinKey {
            size: total_size,
            pieces: pieces.to_vec(),
        };
        if let Some(&idx) = self.join_index.get(&key) {
            return Ok(&self.join_records[idx]);
        }
        let join_space = self
            .join
            .ok_or_else(|| CoreError::low("No join space is registered"))?;
        let round_size = total_size.wrapping_add(15) & !0xf; // next multiple of 16
        let record = JoinRecord {
            pieces: pieces.to_vec(),
            unified: VarnodeData::new(join_space, self.join_allocate, total_size),
        };
        self.join_allocate = self.join_allocate.wrapping_add(round_size as u64);
        let idx = self.join_records.len();
        self.join_index.insert(key, idx);
        self.join_records.push(record);
        Ok(&self.join_records[idx])
    }

    /// The record whose join-space *range* contains `offset`, if any (`findJoinInternal`).
    pub fn find_join_internal(&self, offset: u64) -> Option<&JoinRecord> {
        let mut min: i64 = 0;
        let mut max: i64 = self.join_records.len() as i64 - 1;
        while min <= max {
            let mid = (min + max) / 2;
            let rec = &self.join_records[mid as usize];
            let val = rec.unified.offset;
            if val.wrapping_add(rec.unified.size as u64) <= offset {
                min = mid + 1;
            } else if val > offset {
                max = mid - 1;
            } else {
                return Some(rec);
            }
        }
        None
    }

    /// The join record at `offset` if `space` is the join space, or `None` for any other space
    /// (`AddrSpace::findJoin`).
    pub fn find_join_in(&self, space: SpaceId, offset: u64) -> Option<&JoinRecord> {
        if self.get_space(space)?.space_type() != SpaceType::Join {
            return None;
        }
        self.find_join(offset).ok()
    }

    /// The record that *starts* at join offset `offset` (`findJoin`). The offset must have come
    /// from a record returned by [`AddrSpaceManager::find_add_join`].
    ///
    /// # Errors
    /// `Unlinked join address` if no record starts at `offset`.
    pub fn find_join(&self, offset: u64) -> CoreResult<&JoinRecord> {
        let mut min: i64 = 0;
        let mut max: i64 = self.join_records.len() as i64 - 1;
        while min <= max {
            let mid = (min + max) / 2;
            let rec = &self.join_records[mid as usize];
            let val = rec.unified.offset;
            if val == offset {
                return Ok(rec);
            }
            if val < offset {
                min = mid + 1;
            } else {
                max = mid - 1;
            }
        }
        Err(CoreError::low("Unlinked join address"))
    }

    /// The ranges no pointer into which is possible (`nohighptr`).
    pub fn no_high_ptr(&self) -> &RangeList {
        &self.no_high_ptr
    }

    /// Add a region where pointers do not exist (`addNoHighPtr`). Meant for initialization: when the
    /// whole of the space ends up covered, the space itself is flagged as having no pointers into it.
    pub fn add_no_high_ptr(&mut self, rng: &Range) {
        let Some(spc) = self.spaces.get_mut(rng.space.index()).and_then(Option::as_mut) else { return };
        if spc.no_high_ptr_possible() {
            return; // Whole space already unaddressable
        }
        spc.clear_flags(space_flags::ADDRESSABLE_ALL);
        let whole = Range::new(rng.space, 0, spc.highest());
        self.no_high_ptr.insert_range_of(rng);
        if self.no_high_ptr.in_range_of(&whole) {
            if let Some(spc) = self.spaces.get_mut(rng.space.index()).and_then(Option::as_mut) {
                spc.set_flags(space_flags::ADDRESSABLE_NONE);
            }
        }
    }

    /// Are pointers possible to the `size` bytes at `loc` (`highPtrPossible`)? A space flagged as
    /// fully addressable says yes and one flagged as unaddressable says no; any other space is
    /// asked of the `<nohighptr>` ranges.
    pub fn high_ptr_possible(&self, loc: &Address, size: i32) -> bool {
        let fl = self.get_space(loc.space).map_or(0, AddrSpace::flags)
            & (space_flags::ADDRESSABLE_ALL | space_flags::ADDRESSABLE_NONE);
        if fl != 0 {
            return fl == space_flags::ADDRESSABLE_ALL;
        }
        !self.no_high_ptr.in_range(loc, size)
    }

    /// Number of join records created so far.
    pub fn num_join_records(&self) -> usize {
        self.join_records.len()
    }

    /// Find a logical address to hold a lower-precision floating-point value stored in a bigger
    /// register (`constructFloatExtensionAddress`). If the sizes match, `realaddr` itself.
    pub fn construct_float_extension_address(
        &mut self,
        realaddr: &Address,
        realsize: i32,
        logicalsize: i32,
    ) -> CoreResult<Address> {
        if logicalsize == realsize {
            return Ok(*realaddr);
        }
        let pieces = [VarnodeData::new(realaddr.space, realaddr.offset, realsize as u32)];
        Ok(self.find_add_join(&pieces, logicalsize as u32)?.unified.addr())
    }

    /// Find an address for the join of a high and a low location (`constructJoinAddress`).
    ///
    /// The result is not necessarily in the join space: when the pieces are contiguous in a
    /// mappable space, or in a register space with a named parent register, the start of the
    /// containing range is returned instead.
    ///
    /// # Errors
    /// Fails if either location is not in a processor or spacebase space.
    pub fn construct_join_address(
        &mut self,
        regs: &dyn RegisterLookup,
        hiaddr: &Address,
        hisz: i32,
        loaddr: &Address,
        losz: i32,
    ) -> CoreResult<Address> {
        let hitp = self.space(hiaddr.space).space_type();
        let lotp = self.space(loaddr.space).space_type();
        let ok = |t: SpaceType| matches!(t, SpaceType::SpaceBase | SpaceType::Processor);
        if !ok(hitp) || !ok(lotp) {
            return Err(CoreError::low("Trying to join in appropriate locations"));
        }
        let mut use_join_space = true;
        if hitp == SpaceType::SpaceBase
            || lotp == SpaceType::SpaceBase
            || Some(hiaddr.space) == self.default_code
            || Some(loaddr.space) == self.default_code
        {
            use_join_space = false;
        }
        if hiaddr.is_contiguous(self, hisz, loaddr, losz) {
            let big = hiaddr.is_big_endian(self);
            if !use_join_space {
                return Ok(if big { *hiaddr } else { *loaddr });
            }
            let total = hisz + losz;
            if big {
                if regs.get_register_name(hiaddr.space, hiaddr.offset, total).is_some() {
                    return Ok(*hiaddr);
                }
            } else if regs.get_register_name(loaddr.space, loaddr.offset, total).is_some() {
                return Ok(*loaddr);
            }
        }
        let pieces = [
            VarnodeData::new(hiaddr.space, hiaddr.offset, hisz as u32),
            VarnodeData::new(loaddr.space, loaddr.offset, losz as u32),
        ];
        Ok(self.find_add_join(&pieces, 0)?.unified.addr())
    }

    /// If a range of `size` bytes at `addr` runs off the end of its space, and the space allows
    /// wrapped ranges, build a join address of the high piece and the low piece
    /// (`constructWrappingAddress`). Otherwise `addr` itself.
    ///
    /// # Errors
    /// Fails if the range runs past the end of a heritaged space that does not allow wrapping.
    pub fn construct_wrapping_address(&mut self, addr: &Address, size: i32) -> CoreResult<Address> {
        let spc = self.space(addr.space);
        if !spc.is_heritaged() {
            return Ok(*addr); // size is ignored
        }
        let dist = spc.highest().wrapping_sub(addr.offset).wrapping_add(1);
        if size as i64 as u64 <= dist {
            return Ok(*addr);
        }
        if !spc.allows_wrapped_range() {
            return Err(CoreError::low(format!(
                "Trying to construct memory range beyond end of address space: {}",
                spc.name()
            )));
        }
        let size_hi = dist as i32;
        let size_lo = size - size_hi;
        let high_index = if spc.is_big_endian() { 0 } else { 1 };
        let mut pieces = [VarnodeData::new(addr.space, 0, 0); 2];
        pieces[high_index] = VarnodeData::new(addr.space, addr.offset, size_hi as u32);
        pieces[1 - high_index] = VarnodeData::new(addr.space, 0, size_lo as u32);
        Ok(self.find_add_join(&pieces, 0)?.unified.addr())
    }

    /// Re-evaluate a join-space address after its offset or size changed
    /// (`renormalizeJoinAddress`).
    ///
    /// If a record matches the new extent exactly nothing changes; if the extent lies within a
    /// single piece, `addr` becomes the address inside that piece; otherwise a new join record
    /// is made for the trimmed pieces.
    pub fn renormalize_join_address(&mut self, addr: &mut Address, size: i32) -> CoreResult<()> {
        let rec = self
            .find_join_internal(addr.offset)
            .ok_or_else(|| CoreError::low("Join address not covered by a JoinRecord"))?
            .clone();
        if addr.offset == rec.unified.offset && size as i64 as u64 == rec.unified.size as u64 {
            return Ok(()); // JoinRecord matches perfectly, no change necessary
        }
        let not_covered = || CoreError::low("Join address range not covered");
        let (addr1, pos1) = rec.equivalent_address(self, addr.offset).ok_or_else(not_covered)?;
        let (addr2, pos2) = rec
            .equivalent_address(self, add_size(addr.offset, size - 1))
            .ok_or_else(not_covered)?;
        if pos1 == pos2 {
            *addr = addr1;
            return Ok(());
        }
        let size_trunc1 = addr1.offset.wrapping_sub(rec.pieces[pos1].offset) as i32;
        let size_trunc2 = rec.pieces[pos2].size as i32
            - addr2.offset.wrapping_sub(rec.pieces[pos2].offset) as i32
            - 1;
        let mut new_pieces: Vec<VarnodeData> = Vec::new();
        if pos2 < pos1 {
            // little endian: pieces run most significant first, the low byte lives at pos1
            new_pieces.extend_from_slice(&rec.pieces[pos2..=pos1]);
            let last = new_pieces.last_mut().expect("at least two pieces");
            last.offset = addr1.offset;
            last.size = (last.size as i32 - size_trunc1) as u32;
            let first = &mut new_pieces[0];
            first.size = (first.size as i32 - size_trunc2) as u32;
        } else {
            new_pieces.extend_from_slice(&rec.pieces[pos1..=pos2]);
            let first = &mut new_pieces[0];
            first.offset = addr1.offset;
            first.size = (first.size as i32 - size_trunc1) as u32;
            let last = new_pieces.last_mut().expect("at least two pieces");
            last.size = (last.size as i32 - size_trunc2) as u32;
        }
        let unified = self.find_add_join(&new_pieces, 0)?.unified;
        *addr = unified.addr();
        Ok(())
    }

    /// Remove the first or last piece of the join record that starts at `join_offset`
    /// (`stripJoinPiece`). With one piece left, that piece is returned; otherwise a new join
    /// record is made and its unified varnode returned.
    ///
    /// # Errors
    /// Fails for a middle piece, or if `join_offset` is not a record start.
    pub fn strip_join_piece(&mut self, join_offset: u64, index: usize) -> CoreResult<VarnodeData> {
        let rec = self.find_join(join_offset)?.clone();
        let n = rec.num_pieces();
        let (start, end) = if index == 0 {
            (1usize, n as i64 - 1)
        } else if index == n - 1 {
            (0usize, n as i64 - 2)
        } else {
            return Err(CoreError::low("Stripping middle piece from JoinRecord"));
        };
        if start as i64 == end {
            return Ok(*rec.piece(start));
        }
        let new_pieces: Vec<VarnodeData> = rec.pieces[start..=(end as usize)].to_vec();
        Ok(self.find_add_join(&new_pieces, 0)?.unified)
    }

    /// Parse `[space:][0x]hex` into an address; without a space name the default data space is
    /// used (`parseAddressSimple`). The offset is in addressable words of the space.
    pub fn parse_address_simple(&self, val: &str) -> CoreResult<Address> {
        let (spc, rest) = match val.find(':') {
            None => (
                self.default_data
                    .ok_or_else(|| CoreError::low("No default data space"))?,
                val,
            ),
            Some(col) => {
                let name = &val[..col];
                let spc = self
                    .space_by_name(name)
                    .ok_or_else(|| CoreError::low(format!("Unknown address space: {name}")))?;
                (spc, &val[col + 1..])
            }
        };
        let digits = rest
            .strip_prefix("0x")
            .or_else(|| rest.strip_prefix("0X"))
            .unwrap_or(rest);
        let end = digits
            .find(|c: char| !c.is_ascii_hexdigit())
            .unwrap_or(digits.len());
        if end == 0 {
            return Err(CoreError::low(format!("Bad address: {val}")));
        }
        let off = u64::from_str_radix(&digits[..end], 16)
            .map_err(|_| CoreError::low(format!("Bad address: {val}")))?;
        Ok(Address::new(
            spc,
            AddrSpace::address_to_byte(off, self.space(spc).word_size()),
        ))
    }

    // ------------------------------------------------------------------------------------
    // Join-aware space behaviour (the virtual methods of AddrSpace)
    // ------------------------------------------------------------------------------------

    /// Determine where a point falls within an address range (`AddrSpace::overlapJoin`): the
    /// range is `size` bytes at `offset` in `space`, the point is `point_off + point_skip` in
    /// `point_space`. Returns the 0-based position of the point in the range, or `None`.
    ///
    /// For the join space the point may lie in one of the range's pieces (or itself be a join
    /// address), and positions are counted in data order. The constant space never overlaps.
    ///
    /// # Errors
    /// Fails if a join address involved has no record.
    pub fn overlap_join(
        &self,
        space: SpaceId,
        offset: u64,
        size: i32,
        point_space: SpaceId,
        point_off: u64,
        point_skip: i32,
    ) -> CoreResult<Option<i32>> {
        let spc = self.space(space);
        match spc.kind() {
            SpaceKind::Constant => Ok(None),
            SpaceKind::Join => {
                let (point_space, point_off) = if space == point_space {
                    // Translate a join-space point into the physical piece's space.
                    let rec = self.find_join(point_off)?;
                    match rec.equivalent_address(self, add_size(point_off, point_skip)) {
                        Some((a, _)) => (a.space, a.offset),
                        None => return Ok(None),
                    }
                } else {
                    let ps = self.space(point_space);
                    if ps.space_type() == SpaceType::Constant {
                        return Ok(None);
                    }
                    (point_space, ps.wrap_offset(add_size(point_off, point_skip)))
                };
                let rec = self.find_join(offset)?;
                let n = rec.num_pieces() as i32;
                let (start, end, dir) = if spc.is_big_endian() {
                    (0, n, 1)
                } else {
                    (n - 1, -1, -1)
                };
                let mut bytes_accum = 0i32;
                let mut i = start;
                while i != end {
                    let v = rec.piece(i as usize);
                    if v.space == point_space
                        && point_off >= v.offset
                        && point_off <= v.offset.wrapping_add((v.size as u64).wrapping_sub(1))
                    {
                        let res = point_off.wrapping_sub(v.offset) as i32 + bytes_accum;
                        return Ok(if res >= size { None } else { Some(res) });
                    }
                    bytes_accum += v.size as i32;
                    i += dir;
                }
                Ok(None)
            }
            _ => {
                if space != point_space {
                    return Ok(None);
                }
                let dist = spc.wrap_offset(add_size(point_off, point_skip).wrapping_sub(offset));
                if dist >= size as i64 as u64 {
                    return Ok(None);
                }
                Ok(Some(dist as i32))
            }
        }
    }

    /// Write the offset of an address in `space` in the debug/short-hand form (`printRaw`).
    ///
    /// Processor-like spaces print zero padded hex scaled by the word size; the constant, other,
    /// fspec and iop spaces print plain hex. (C++ prints fspec and iop addresses by looking
    /// through the stored pointer at the call spec / op. This manager cannot see those arenas:
    /// the owner of the call specs prints an fspec address with
    /// [`fspec_print_raw`](super::fspec::fspec_print_raw); iop addresses print as plain hex.) A join address prints as `{piece,piece,...}`; a
    /// join offset with no record prints as `{unlinked_join:0x..}` rather than failing.
    pub fn print_raw(&self, w: &mut dyn fmt::Write, space: SpaceId, offset: u64) -> fmt::Result {
        let spc = self.space(space);
        if !matches!(spc.kind(), SpaceKind::Join) {
            return spc.print_raw_local(w, offset);
        }
        let Ok(rec) = self.find_join(offset) else {
            return write!(w, "{{unlinked_join:0x{offset:x}}}");
        };
        w.write_char('{')?;
        for (i, v) in rec.pieces().iter().enumerate() {
            if i != 0 {
                w.write_char(',')?;
            }
            self.print_raw(w, v.space, v.offset)?;
        }
        if rec.num_pieces() == 1 {
            write!(w, ":{}", rec.unified.size)?;
        }
        w.write_char('}')
    }

    /// Parse an address string in the notation of `space` (`AddrSpace::read` /
    /// `JoinSpace::read`), returning the byte offset and the size encoded in the string.
    ///
    /// The ordinary form is a register name or a number (`0x1000`, `1000`, `010`), optionally
    /// followed by `:size` and/or `+offset`, e.g. `eax+2`, `0x1000:4`. The size defaults to the
    /// size of the default code space's addresses. The join form is a comma separated list of
    /// pieces, each a register name or a shortcut character followed by an address.
    ///
    /// # Errors
    /// Fails on an unparseable join string or when no default space exists.
    pub fn read_offset(
        &mut self,
        regs: &dyn RegisterLookup,
        space: SpaceId,
        s: &str,
    ) -> CoreResult<(u64, i32)> {
        if self.space(space).space_type() == SpaceType::Join {
            return self.read_join(regs, s);
        }
        let word_size = self.space(space).word_size();
        let default_size = self.default_size()? as i32;
        let append = s.find([':', '+']);
        let front = append.map_or(s, |a| &s[..a]);
        let mut offset;
        let mut size;
        if let Some(point) = regs.get_register(front) {
            offset = point.offset;
            size = point.size as i32;
        } else {
            let (value, consumed) = strtoul0(s);
            offset = AddrSpace::address_to_byte(value, word_size);
            size = default_size;
            if consumed == s.len() {
                return Ok((offset, size));
            }
        }
        if let Some(a) = append {
            let (exp_size, add) = get_offset_size(&s[a..]);
            offset = offset.wrapping_add(add);
            if let Some(sz) = exp_size {
                size = sz;
            }
        }
        Ok((offset, size))
    }

    fn read_join(&mut self, regs: &dyn RegisterLookup, s: &str) -> CoreResult<(u64, i32)> {
        let mut pieces: Vec<VarnodeData> = Vec::new();
        let mut size_sum = 0i32;
        let mut rest = s;
        while !rest.is_empty() {
            let (token, tail) = match rest.find(',') {
                Some(c) => (&rest[..c], &rest[c + 1..]),
                None => (rest, ""),
            };
            rest = tail;
            let piece = if let Some(p) = regs.get_register(token) {
                p
            } else {
                let first = token
                    .chars()
                    .next()
                    .ok_or_else(|| CoreError::low("Could not parse join string"))?;
                let spc = self
                    .space_by_shortcut(first)
                    .ok_or_else(|| CoreError::low("Could not parse join string"))?;
                let (off, subsize) = self.read_offset(regs, spc, &token[first.len_utf8()..])?;
                VarnodeData::new(spc, off, subsize as u32)
            };
            size_sum += piece.size as i32;
            pieces.push(piece);
        }
        let rec = self.find_add_join(&pieces, 0)?;
        Ok((rec.unified.offset, size_sum))
    }

    // ------------------------------------------------------------------------------------
    // Marshalling
    // ------------------------------------------------------------------------------------

    /// Write the main attributes for an address in `space` (`encodeAttributes`): the space and
    /// the offset, plus a `size` if given.
    ///
    /// * the join space writes the pieces (`name:0xoffset:size`) as indexed `piece` attributes
    ///   instead of the offset, with a `logicalsize` for a one-piece join; any size is ignored
    /// * the iop space writes only the string `iop`
    ///
    /// Spaces are written as their index, which a decoder maps back through
    /// [`AddrSpaceManager::decode_space_ref`].
    ///
    /// # Errors
    /// Encoding a fspec address fails: its offset identifies a `FuncCallSpecs` in the owning
    /// function's arena, so the call-spec owner encodes it with
    /// [`fspec_encode_attributes`](super::fspec::fspec_encode_attributes).
    pub fn encode_attributes(
        &self,
        encoder: &mut dyn Encoder,
        space: SpaceId,
        offset: u64,
        size: Option<i32>,
    ) -> CoreResult<()> {
        let spc = self.space(space);
        match spc.kind() {
            SpaceKind::Join => {
                let rec = self.find_join(offset)?;
                encoder.write_space_indexed(ATTRIB_SPACE, spc.index().0 as i32, spc.name())?;
                let num = rec.num_pieces();
                if num > MAX_JOIN_PIECES {
                    return Err(CoreError::low("Exceeded maximum pieces in one join address"));
                }
                for (i, v) in rec.pieces().iter().enumerate() {
                    let text = format!("{}:0x{:x}:{}", self.space(v.space).name(), v.offset, v.size);
                    encoder.write_string_indexed(ATTRIB_PIECE, i as i32, &text)?;
                }
                if num == 1 {
                    encoder.write_unsigned_integer(ATTRIB_LOGICALSIZE, rec.unified.size as u64)?;
                }
            }
            SpaceKind::Iop => encoder.write_string(ATTRIB_SPACE, IOP_SPACE_NAME)?,
            SpaceKind::Fspec => {
                return Err(CoreError::low(
                    "fspec addresses are encoded by the owner of the call specs",
                ))
            }
            _ => {
                encoder.write_space_indexed(ATTRIB_SPACE, spc.index().0 as i32, spc.name())?;
                encoder.write_unsigned_integer(ATTRIB_OFFSET, offset)?;
                if let Some(sz) = size {
                    encoder.write_signed_integer(ATTRIB_SIZE, sz as i64)?;
                }
            }
        }
        Ok(())
    }

    /// Read a space-valued attribute from the current element and map it to the matching space
    /// of this manager by name (`Decoder::readSpace`).
    ///
    /// The decoder resolves the attribute against the space table it was constructed with, which
    /// must describe the same spaces: [`AddrSpaceManager::marshal_factory`] builds one.
    pub fn decode_space_ref(&self, decoder: &dyn Decoder) -> CoreResult<SpaceId> {
        let spc = decoder.read_space()?;
        self.resolve_marshal_space(&spc)
    }

    /// The space of this manager a marshalled space refers to: by name, except that the model's
    /// `VARIABLE_SPACE` (what the packed decoder returns for the special `join` code) stands
    /// for the manager's join space.
    fn resolve_marshal_space(&self, spc: &MarshalSpace) -> CoreResult<SpaceId> {
        if spc.space_type() == MarshalSpaceType::Variable {
            return self.join_space().ok_or_else(|| CoreError::low("Unknown address space: join"));
        }
        self.space_by_name(spc.name())
            .ok_or_else(|| CoreError::low(format!("Unknown address space: {}", spc.name())))
    }

    /// Like [`AddrSpaceManager::decode_space_ref`], for a specific attribute.
    pub fn decode_space_ref_with_id(
        &self,
        decoder: &dyn Decoder,
        attrib: AttributeId,
    ) -> CoreResult<SpaceId> {
        let spc = decoder.read_space_with_id(attrib)?;
        self.resolve_marshal_space(&spc)
    }

    /// Recover the offset and size from the attributes of the open element that describes an
    /// address in `space` (`decodeAttributes`). The size is `0` if the element has none.
    ///
    /// For the join space the offset is that of the (found or created) join record built from
    /// the `piece` attributes, and the size is the record's size.
    ///
    /// # Errors
    /// Fails if an ordinary address has no `offset`, or a join piece is malformed.
    pub fn decode_attributes(
        &mut self,
        decoder: &dyn Decoder,
        space: SpaceId,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<(u64, u32)> {
        if self.space(space).space_type() == SpaceType::Join {
            return self.decode_join_attributes(decoder, regs);
        }
        let mut offset = None;
        let mut size = 0u32;
        loop {
            let id = decoder.get_next_attribute_id()?;
            if id == 0 {
                break;
            }
            if id == ATTRIB_OFFSET.id {
                offset = Some(decoder.read_unsigned_integer()?);
            } else if id == ATTRIB_SIZE.id {
                size = decoder.read_signed_integer()? as u32;
            }
        }
        offset
            .map(|o| (o, size))
            .ok_or_else(|| CoreError::low("Address is missing offset"))
    }

    fn decode_join_attributes(
        &mut self,
        decoder: &dyn Decoder,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<(u64, u32)> {
        let mut pieces: Vec<VarnodeData> = Vec::new();
        let mut logical_size = 0u32;
        loop {
            let id = decoder.get_next_attribute_id()?;
            if id == 0 {
                break;
            }
            if id == ATTRIB_LOGICALSIZE.id {
                logical_size = decoder.read_unsigned_integer()? as u32;
                continue;
            }
            if id < ATTRIB_PIECE.id {
                continue;
            }
            let pos = (id - ATTRIB_PIECE.id) as usize;
            if pos > MAX_JOIN_PIECES {
                continue;
            }
            while pieces.len() <= pos {
                pieces.push(VarnodeData::new(SpaceId::INVALID, 0, 0));
            }
            let text = decoder.read_string()?;
            pieces[pos] = self.parse_join_piece(regs, &text)?;
        }
        let rec = self.find_add_join(&pieces, logical_size)?;
        Ok((rec.unified.offset, rec.unified.size))
    }

    /// Parse one join piece in the marshalled form `space:0xoffset:size`, or a register name.
    pub fn parse_join_piece(&self, regs: &dyn RegisterLookup, text: &str) -> CoreResult<VarnodeData> {
        let Some(offpos) = text.find(':') else {
            return regs
                .get_register(text)
                .ok_or_else(|| CoreError::low(format!("Unknown register name: {text}")));
        };
        let Some(szrel) = text[offpos + 1..].find(':') else {
            return Err(CoreError::low("join address piece attribute is malformed"));
        };
        let szpos = offpos + 1 + szrel;
        let spcname = &text[..offpos];
        let space = self
            .space_by_name(spcname)
            .ok_or_else(|| CoreError::low(format!("Unknown address space: {spcname}")))?;
        let (offset, _) = strtoul0(&text[offpos + 1..szpos]);
        let (size, _) = strtoul0(&text[szpos + 1..]);
        Ok(VarnodeData::new(space, offset, size as u32))
    }

    /// Decode one space definition element (`decodeSpace`).
    ///
    /// Accepts `<space>`, `<space_unique>`, `<space_other>`, `<space_base>` and
    /// `<space_overlay>`. The `contain` / `base` attributes of the last two are read as space
    /// *names* of spaces already registered here. The result is not yet registered.
    pub fn decode_space(&self, decoder: &dyn Decoder) -> CoreResult<AddrSpace> {
        AddrSpace::decode_definition(decoder, &|name| {
            self.space_by_name(name).map(|id| self.space(id).clone())
        })
    }

    /// Decode a `<spaces>` element and register every space in it (`decodeSpaces`).
    ///
    /// The constant space is registered first, then each child, and finally the space named by
    /// the `defaultspace` attribute becomes the default code space. The `iop`, `fspec` and `join`
    /// spaces are not part of the element and must be added by the caller.
    pub fn decode_spaces(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        self.insert_space(AddrSpace::constant())?;
        let elem = decoder.open_element_with_id(ELEM_SPACES)?;
        let default_name = decoder.read_string_with_id(ATTRIB_DEFAULTSPACE)?;
        while decoder.peek_element()? != 0 {
            let spc = self.decode_space(decoder)?;
            self.insert_space(spc)?;
        }
        decoder.close_element(elem)?;
        let id = self.space_by_name(&default_name).ok_or_else(|| {
            CoreError::low(format!("Bad 'defaultspace' attribute: {default_name}"))
        })?;
        self.set_default_code_space(id)
    }

    /// Build the space table that the shared marshal layer (`PackedDecode`) resolves space
    /// attributes against, with one entry per space of this manager at the same index.
    ///
    /// The marshal layer only knows the program-model address-space kinds, so every space is
    /// presented as a plain constant/register/unique/other/RAM space of the right name and index;
    /// only name and index matter for decoding. A reference to the
    /// formal stack space is written by the packed encoder as the special `stack` code, which the
    /// decoder resolves through `get_stack_space`; [`AddrSpaceManager::marshal_factory_with_stack`]
    /// answers it.
    pub fn marshal_factory(&self) -> Arc<DefaultAddressFactory> {
        let spaces: Vec<Arc<MarshalSpace>> = self
            .spaces()
            .map(|s| {
                let ty = match s.kind() {
                    SpaceKind::Constant => MarshalSpaceType::Constant,
                    SpaceKind::Unique => MarshalSpaceType::Unique,
                    SpaceKind::Other => MarshalSpaceType::Other,
                    _ if s.name() == "register" => MarshalSpaceType::Register,
                    _ => MarshalSpaceType::Ram,
                };
                let bits = (s.addr_size() * 8).clamp(8, 64) as i32;
                MarshalSpace::new(s.name(), bits, 1, ty, s.index().0 as i32)
            })
            .collect();
        let default = self
            .default_code
            .and_then(|id| spaces.iter().find(|m| m.name() == self.space(id).name()))
            .cloned();
        Arc::new(DefaultAddressFactory::with_default_space(spaces, default))
    }

    /// As [`AddrSpaceManager::marshal_factory`], with the formal stack space (if the manager has
    /// one) as the factory's stack space. A decoder using this factory resolves a reference
    /// to the stack space, which the packed encoding writes as a special code rather than an
    /// index; the references name it as `stack`, the name it has here.
    pub fn marshal_factory_with_stack(&self) -> Arc<dyn AddressFactory> {
        let stack = self.stack_space().map(|id| {
            let s = self.space(id);
            MarshalSpace::new(s.name(), (s.addr_size() * 8).clamp(8, 64) as i32, 1, MarshalSpaceType::Stack, s.index().0 as i32)
        });
        let inner = (*self.marshal_factory()).clone();
        Arc::new(StackAwareFactory { inner, stack })
    }
}

/// A marshal-layer address factory over the spaces of an [`AddrSpaceManager`] that, unlike
/// [`DefaultAddressFactory`] (which rejects a stack space), also has a stack space: the packed
/// decoder resolves the special `stack` code with [`AddressFactory::get_stack_space`].
struct StackAwareFactory {
    inner: DefaultAddressFactory,
    stack: Option<Arc<MarshalSpace>>,
}

impl AddressFactory for StackAwareFactory {
    fn get_address(&self, addr_string: &str) -> Option<ModelAddress> {
        self.inner.get_address(addr_string)
    }
    fn get_all_addresses_case(&self, addr_string: &str, case_sensitive: bool) -> Vec<ModelAddress> {
        self.inner.get_all_addresses_case(addr_string, case_sensitive)
    }
    fn get_default_address_space(&self) -> Option<Arc<MarshalSpace>> {
        self.inner.get_default_address_space()
    }
    fn get_address_spaces(&self) -> Vec<Arc<MarshalSpace>> {
        self.inner.get_address_spaces()
    }
    fn get_address_space_by_name(&self, name: &str) -> Option<Arc<MarshalSpace>> {
        self.inner.get_address_space_by_name(name)
    }
    fn get_address_space_by_id(&self, id: i32) -> Option<Arc<MarshalSpace>> {
        self.inner.get_address_space_by_id(id)
    }
    fn get_all_address_spaces(&self) -> Vec<Arc<MarshalSpace>> {
        self.inner.get_all_address_spaces()
    }
    fn get_num_address_spaces(&self) -> usize {
        self.inner.get_num_address_spaces()
    }
    fn is_valid_address(&self, address: &ModelAddress) -> bool {
        self.inner.is_valid_address(address)
    }
    fn get_index(&self, address: &ModelAddress) -> i64 {
        self.inner.get_index(address)
    }
    fn get_physical_space(&self, space: &Arc<MarshalSpace>) -> Arc<MarshalSpace> {
        self.inner.get_physical_space(space)
    }
    fn get_physical_spaces(&self) -> Vec<Arc<MarshalSpace>> {
        self.inner.get_physical_spaces()
    }
    fn address(&self, space_id: i32, offset: i64) -> Option<ModelAddress> {
        self.inner.address(space_id, offset)
    }
    fn get_stack_space(&self) -> Option<Arc<MarshalSpace>> {
        self.stack.clone()
    }
    fn get_constant_space(&self) -> Option<Arc<MarshalSpace>> {
        self.inner.get_constant_space()
    }
    fn get_unique_space(&self) -> Option<Arc<MarshalSpace>> {
        self.inner.get_unique_space()
    }
    fn get_register_space(&self) -> Option<Arc<MarshalSpace>> {
        self.inner.get_register_space()
    }
    fn get_constant_address(&self, offset: i64) -> Option<ModelAddress> {
        self.inner.get_constant_address(offset)
    }
    fn get_address_set_range(&self, min: &ModelAddress, max: &ModelAddress) -> AddressSet {
        self.inner.get_address_set_range(min, max)
    }
    fn get_address_set(&self) -> AddressSet {
        self.inner.get_address_set()
    }
    fn old_get_address_from_long(&self, value: i64) -> Option<ModelAddress> {
        self.inner.old_get_address_from_long(value)
    }
    fn has_multiple_memory_spaces(&self) -> bool {
        self.inner.has_multiple_memory_spaces()
    }
}

/// `offset + delta` where `delta` is a signed `int4` converted to unsigned like C++.
#[inline]
fn add_size(offset: u64, delta: i32) -> u64 {
    offset.wrapping_add(delta as i64 as u64)
}

/// `strtoul(s, &end, 0)`: parse an unsigned integer with C base detection (`0x` hex, leading `0`
/// octal, else decimal), skipping leading white space. Returns the value and the number of bytes
/// consumed (0 if no number was found).
fn strtoul0(s: &str) -> (u64, usize) {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut negative = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        negative = b[i] == b'-';
        i += 1;
    }
    let mut base = 10u32;
    if i < b.len() && b[i] == b'0' {
        if i + 2 < b.len() + 0
            && (b[i + 1] == b'x' || b[i + 1] == b'X')
            && (b[i + 2] as char).is_ascii_hexdigit()
        {
            base = 16;
            i += 2;
        } else {
            base = 8;
        }
    }
    let start = i;
    let mut val = 0u64;
    while i < b.len() {
        let Some(d) = (b[i] as char).to_digit(base) else {
            break;
        };
        val = val.saturating_mul(base as u64).saturating_add(d as u64);
        i += 1;
    }
    if i == start {
        return (0, 0);
    }
    (if negative { val.wrapping_neg() } else { val }, i)
}

/// Parse the optional `:size` and `+offset` suffix of an address string (`get_offset_size`).
/// `s` starts at the `:` or `+`. Returns the explicit size, if any, and the offset adjustment.
fn get_offset_size(s: &str) -> (Option<i32>, u64) {
    let mut size = None;
    let mut val = 0u64;
    if let Some(rest) = s.strip_prefix(':') {
        let (sz, used) = strtoul0(rest);
        size = Some(sz as i32);
        if let Some(after) = rest[used..].strip_prefix('+') {
            val = strtoul0(after).0;
        }
    }
    if let Some(rest) = s.strip_prefix('+') {
        val = strtoul0(rest).0;
    }
    (size, val)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompiler::core::space::space_flags as fl;
    use crate::program::model::pcode::ids::{
        ATTRIB_BIGENDIAN, ATTRIB_CONTAIN, ATTRIB_INDEX, ATTRIB_NAME, ATTRIB_PHYSICAL,
        ATTRIB_WORDSIZE, ELEM_SPACE, ELEM_SPACE_BASE, ELEM_SPACE_OTHER, ELEM_SPACE_OVERLAY,
        ELEM_SPACE_UNIQUE,
    };
    use crate::program::model::pcode::packed::{PackedDecode, PackedEncode};
    use crate::decompiler::core::address::{RangeList, SeqNum};

    const RAM: SpaceId = SpaceId(2);
    const REG: SpaceId = SpaceId(3);
    const UNIQ: SpaceId = SpaceId(4);
    const STACK: SpaceId = SpaceId(5);
    const FSPEC: SpaceId = SpaceId(6);
    const IOP: SpaceId = SpaceId(7);
    const JOIN: SpaceId = SpaceId(8);

    /// A little endian manager shaped like an Architecture's: const, OTHER, ram, register,
    /// unique, stack, fspec, iop, join.
    fn arch_manager() -> AddrSpaceManager {
        let mut m = AddrSpaceManager::new();
        m.insert_space(AddrSpace::constant()).unwrap();
        m.insert_space(AddrSpace::other()).unwrap();
        m.insert_space(AddrSpace::processor("ram", false, 4, 1, RAM, fl::HAS_PHYSICAL, 1, 1))
            .unwrap();
        m.insert_space(AddrSpace::processor("register", false, 4, 1, REG, fl::HAS_PHYSICAL, 0, 0))
            .unwrap();
        m.insert_space(AddrSpace::unique(UNIQ, false, 0)).unwrap();
        let ram = m.space(RAM).clone();
        m.insert_space(AddrSpace::space_base("stack", STACK, 4, &ram, 0, true, false))
            .unwrap();
        m.insert_space(AddrSpace::fspec(FSPEC)).unwrap();
        m.insert_space(AddrSpace::iop(IOP)).unwrap();
        m.insert_space(AddrSpace::join(JOIN, false)).unwrap();
        m.set_default_code_space(RAM).unwrap();
        m
    }

    struct TestRegisters;
    impl RegisterLookup for TestRegisters {
        fn get_register(&self, name: &str) -> Option<VarnodeData> {
            match name {
                "r0" => Some(VarnodeData::new(REG, 0, 4)),
                "r1" => Some(VarnodeData::new(REG, 4, 4)),
                "r01" => Some(VarnodeData::new(REG, 0, 8)),
                _ => None,
            }
        }
        fn get_register_name(&self, space: SpaceId, offset: u64, size: i32) -> Option<String> {
            // Names exist for the registers above and anything lying within r01.
            if space == REG && offset + size as u64 <= 8 {
                Some("reg".into())
            } else {
                None
            }
        }
        fn get_exact_register_name(&self, space: SpaceId, offset: u64, size: i32) -> Option<String> {
            match (space, offset, size) {
                (REG, 0, 4) => Some("r0".into()),
                (REG, 4, 4) => Some("r1".into()),
                (REG, 0, 8) => Some("r01".into()),
                _ => None,
            }
        }
    }

    // ---- registration and lookup ----

    #[test]
    fn registration_and_lookup() {
        let m = arch_manager();
        assert_eq!(m.num_spaces(), 9);
        assert_eq!(m.space_by_name("ram"), Some(RAM));
        assert_eq!(m.space_by_name("register"), Some(REG));
        assert_eq!(m.space_by_name("nope"), None);
        assert!(m.get_space(SpaceId(30)).is_none());
        assert_eq!(m.space(RAM).name(), "ram");
        assert_eq!(m.constant_space(), SpaceId::CONSTANT);
        assert_eq!(m.unique_space(), Some(UNIQ));
        assert_eq!(m.stack_space(), Some(STACK));
        assert_eq!(m.fspec_space(), Some(FSPEC));
        assert_eq!(m.iop_space(), Some(IOP));
        assert_eq!(m.join_space(), Some(JOIN));
        assert_eq!(m.default_code_space(), Some(RAM));
        assert_eq!(m.default_data_space(), Some(RAM));
        assert_eq!(m.default_size().unwrap(), 4);
        assert_eq!(m.spaces().count(), 9);
        assert_eq!(m.get_constant(0x20), Address::new(SpaceId::CONSTANT, 0x20));
        assert_eq!(m.create_const_from_space(REG), Address::new(SpaceId::CONSTANT, 3));
        let v = VarnodeData::new(SpaceId::CONSTANT, 3, 8);
        assert_eq!(v.space_from_const(), REG);
    }

    #[test]
    fn shortcuts() {
        let m = arch_manager();
        assert_eq!(m.space(SpaceId::CONSTANT).shortcut(), '#');
        assert_eq!(m.space(SpaceId::OTHER).shortcut(), 'o');
        assert_eq!(m.space(RAM).shortcut(), 'r');
        assert_eq!(m.space(REG).shortcut(), '%');
        assert_eq!(m.space(UNIQ).shortcut(), 'u');
        assert_eq!(m.space(STACK).shortcut(), 's');
        assert_eq!(m.space(FSPEC).shortcut(), 'f');
        assert_eq!(m.space(IOP).shortcut(), 'i');
        assert_eq!(m.space(JOIN).shortcut(), 'j');
        assert_eq!(m.space_by_shortcut('r'), Some(RAM));
        assert_eq!(m.space_by_shortcut('%'), Some(REG));
        assert_eq!(m.space_by_shortcut('q'), None);
        assert_eq!(m.space_by_shortcut('é'), None);
    }

    #[test]
    fn shortcut_collisions_walk_the_alphabet() {
        let mut m = AddrSpaceManager::new();
        m.insert_space(AddrSpace::constant()).unwrap();
        m.insert_space(AddrSpace::other()).unwrap();
        // three spaces whose names all start with 'a'
        for (i, name) in ["apple", "avocado", "apricot"].iter().enumerate() {
            m.insert_space(AddrSpace::processor(name, false, 4, 1, SpaceId(2 + i as u8), 0, 0, 0))
                .unwrap();
        }
        assert_eq!(m.space(SpaceId(2)).shortcut(), 'a');
        assert_eq!(m.space(SpaceId(3)).shortcut(), 'b');
        assert_eq!(m.space(SpaceId(4)).shortcut(), 'c');
        // a name starting with 'z' wraps to 'a'... which is taken, then continues to 'd'
        m.insert_space(AddrSpace::processor("zeta", false, 4, 1, SpaceId(5), 0, 0, 0)).unwrap();
        assert_eq!(m.space(SpaceId(5)).shortcut(), 'z');
        m.insert_space(AddrSpace::processor("zulu", false, 4, 1, SpaceId(6), 0, 0, 0)).unwrap();
        assert_eq!(m.space(SpaceId(6)).shortcut(), 'd'); // z taken -> wraps to a,b,c taken -> d
    }

    #[test]
    fn registration_conventions_are_enforced() {
        let mut m = arch_manager();
        // duplicate index
        let err = m
            .insert_space(AddrSpace::processor("other_ram", false, 4, 1, RAM, 0, 0, 0))
            .unwrap_err();
        assert!(err.to_string().contains("duplicating"), "{err}");
        // duplicate name
        let err = m
            .insert_space(AddrSpace::processor("ram", false, 4, 1, SpaceId(20), 0, 0, 0))
            .unwrap_err();
        assert!(err.to_string().contains("more than once"), "{err}");
        // second unique / join / fspec / iop / stack
        assert!(m.insert_space(AddrSpace::unique(SpaceId(21), false, 0)).is_err());
        assert!(m.insert_space(AddrSpace::join(SpaceId(22), false)).is_err());
        assert!(m.insert_space(AddrSpace::fspec(SpaceId(23))).is_err());
        assert!(m.insert_space(AddrSpace::iop(SpaceId(24))).is_err());
        let ram = m.space(RAM).clone();
        assert!(m
            .insert_space(AddrSpace::space_base("stack", SpaceId(25), 4, &ram, 0, false, false))
            .is_err());
        // a second non-"stack" spacebase space is fine
        m.insert_space(AddrSpace::space_base("other_stack", SpaceId(26), 4, &ram, 0, false, false))
            .unwrap();
        assert_eq!(m.stack_space(), Some(STACK));
        // overlay and OTHER registration rules
        let mut empty = AddrSpaceManager::new();
        empty.insert_space(AddrSpace::constant()).unwrap();
        // overlay without base
        let ram2 = AddrSpace::processor("ram", false, 4, 1, SpaceId(9), 0, 0, 0);
        let ov = AddrSpace::overlay("ov", SpaceId(10), &ram2);
        assert!(empty.insert_space(ov).is_err());
        // index too large
        assert!(empty
            .insert_space(AddrSpace::processor("big", false, 4, 1, SpaceId::MAXIMAL, 0, 0, 0))
            .is_err());
    }

    #[test]
    fn default_space_rules() {
        let mut m = AddrSpaceManager::new();
        m.insert_space(AddrSpace::constant()).unwrap();
        m.insert_space(AddrSpace::processor("ram", false, 4, 1, SpaceId(2), 0, 0, 0)).unwrap();
        m.insert_space(AddrSpace::processor("rom", false, 4, 1, SpaceId(3), 0, 0, 0)).unwrap();
        assert!(m.set_default_data_space(SpaceId(3)).is_err()); // code first
        assert!(m.set_default_code_space(SpaceId(9)).is_err()); // no such space
        m.set_default_code_space(SpaceId(2)).unwrap();
        assert!(m.set_default_code_space(SpaceId(3)).is_err()); // once only
        m.set_default_data_space(SpaceId(3)).unwrap();
        assert_eq!(m.default_code_space(), Some(SpaceId(2)));
        assert_eq!(m.default_data_space(), Some(SpaceId(3)));
        assert!(m.set_default_data_space(SpaceId(9)).is_err());
    }

    #[test]
    fn overlay_registration_marks_base() {
        let mut m = arch_manager();
        let ram = m.space(RAM).clone();
        let ov = AddrSpace::overlay("ov", SpaceId(12), &ram);
        let id = m.insert_space(ov).unwrap();
        assert!(m.space(RAM).is_overlay_base());
        assert!(m.space(id).is_overlay());
        assert_eq!(m.space(id).contain(), Some(RAM));
        assert_eq!(m.space(id).space_type(), SpaceType::Processor);
    }

    #[test]
    fn index_gaps_and_next_space_in_order() {
        let mut m = AddrSpaceManager::new();
        m.insert_space(AddrSpace::constant()).unwrap();
        m.insert_space(AddrSpace::processor("ram", false, 4, 1, SpaceId(3), 0, 0, 0)).unwrap();
        m.insert_space(AddrSpace::processor("rom", false, 4, 1, SpaceId(6), 0, 0, 0)).unwrap();
        assert_eq!(m.num_spaces(), 7);
        assert!(m.get_space(SpaceId(2)).is_none());
        assert_eq!(m.next_space_in_order(SpaceId::INVALID), SpaceId(0));
        assert_eq!(m.next_space_in_order(SpaceId(0)), SpaceId(3));
        assert_eq!(m.next_space_in_order(SpaceId(3)), SpaceId(6));
        assert_eq!(m.next_space_in_order(SpaceId(6)), SpaceId::MAXIMAL);
        assert_eq!(m.next_space_in_order(SpaceId::MAXIMAL), SpaceId::INVALID);
        assert_eq!(m.spaces().count(), 3);
    }

    #[test]
    fn copy_spaces_clones_everything() {
        let src = arch_manager();
        let mut dst = AddrSpaceManager::new();
        dst.copy_spaces(&src).unwrap();
        assert_eq!(dst.num_spaces(), src.num_spaces());
        assert_eq!(dst.space_by_name("ram"), Some(RAM));
        assert_eq!(dst.default_code_space(), Some(RAM));
        assert_eq!(dst.stack_space(), Some(STACK));
        assert_eq!(dst.space(REG).shortcut(), '%');
        assert_eq!(dst.space_by_shortcut('%'), Some(REG));
        // independent after the copy
        dst.set_deadcode_delay(RAM, 9);
        assert_eq!(dst.space(RAM).deadcode_delay(), 9);
        assert_eq!(src.space(RAM).deadcode_delay(), 1);
        assert!(AddrSpaceManager::new().copy_spaces(&AddrSpaceManager::new()).is_err());
    }

    #[test]
    fn property_setters() {
        let mut m = arch_manager();
        m.set_reverse_justified(RAM);
        assert!(m.space(RAM).is_reverse_justified());
        m.mark_near_pointers(RAM, 2);
        assert!(m.space(RAM).has_near_pointers());
        assert_eq!(m.space(RAM).minimum_pointer_size(), 2);
        m.mark_near_pointers(RAM, 3); // already set: unchanged
        assert_eq!(m.space(RAM).minimum_pointer_size(), 2);
        m.set_infer_ptr_bounds(&Range::new(RAM, 0x4000, 0x7fff_0000));
        assert_eq!(m.space(RAM).pointer_lower_bound(), 0x4000);
        assert_eq!(m.space(RAM).pointer_upper_bound(), 0x7fff_0000);
        m.truncate_space(&TruncationTag::new("ram", 2)).unwrap();
        let ram = m.space(RAM);
        assert!(ram.is_truncated());
        assert_eq!(ram.addr_size(), 2);
        assert_eq!(ram.highest(), 0xffff);
        assert_eq!(ram.minimum_pointer_size(), 2);
        assert!(m.truncate_space(&TruncationTag::new("zzz", 2)).is_err());
    }

    #[test]
    fn spacebase_register_attachment() {
        let mut m = arch_manager();
        let sp = VarnodeData::new(REG, 0x20, 4);
        m.add_spacebase_pointer(STACK, sp, 4, true).unwrap();
        let stack = m.space(STACK);
        assert_eq!(stack.num_spacebase(), 1);
        assert_eq!(stack.spacebase(0).unwrap(), &sp);
        assert_eq!(stack.spacebase_full(0).unwrap(), &sp);
        assert!(stack.spacebase(1).is_err());
        // attaching the identical register again is allowed, a different one is not
        m.add_spacebase_pointer(STACK, sp, 4, true).unwrap();
        assert!(m.add_spacebase_pointer(STACK, VarnodeData::new(REG, 0x24, 4), 4, true).is_err());
        assert!(m.add_spacebase_pointer(STACK, sp, 4, false).is_err()); // growth direction differs
        assert!(m.add_spacebase_pointer(RAM, sp, 4, true).is_err()); // not a spacebase space
    }

    #[test]
    fn spacebase_truncation_little_and_big_endian() {
        let mut m = arch_manager();
        // little endian register space: truncating keeps the low-address bytes
        let sp = VarnodeData::new(REG, 0x20, 8);
        m.add_spacebase_pointer(STACK, sp, 4, false).unwrap();
        assert_eq!(m.space(STACK).spacebase(0).unwrap(), &VarnodeData::new(REG, 0x20, 4));
        assert_eq!(m.space(STACK).spacebase_full(0).unwrap(), &sp);
        assert!(!m.space(STACK).stack_grows_negative());

        // big endian register space: truncating keeps the high-address bytes
        let mut b = AddrSpaceManager::new();
        b.insert_space(AddrSpace::constant()).unwrap();
        b.insert_space(AddrSpace::processor("ram", true, 4, 1, SpaceId(2), 0, 0, 0)).unwrap();
        b.insert_space(AddrSpace::processor("register", true, 4, 1, SpaceId(3), 0, 0, 0)).unwrap();
        let ram = b.space(SpaceId(2)).clone();
        b.insert_space(AddrSpace::space_base("stack", SpaceId(4), 4, &ram, 0, true, true)).unwrap();
        b.add_spacebase_pointer(SpaceId(4), VarnodeData::new(SpaceId(3), 0x20, 8), 4, true).unwrap();
        assert_eq!(
            b.space(SpaceId(4)).spacebase(0).unwrap(),
            &VarnodeData::new(SpaceId(3), 0x24, 4)
        );
    }

    // ---- resolve_constant ----

    struct FixedResolver;
    impl AddressResolver for FixedResolver {
        fn resolve(&self, val: u64, sz: i32, point: &Address) -> ResolvedAddress {
            ResolvedAddress {
                address: Address::new(point.space, val + sz as u64),
                full_encoding: 0xabc,
            }
        }
    }

    #[test]
    fn resolve_constant_default_and_custom() {
        let mut m = arch_manager();
        let r = m.resolve_constant(RAM, 0x1_0000_0010, 4, &Address::invalid());
        assert_eq!(r.address, Address::new(RAM, 0x10)); // wrapped into 32 bits
        assert_eq!(r.full_encoding, 0x1_0000_0010);
        m.insert_space(AddrSpace::processor("code", false, 2, 2, SpaceId(9), 0, 0, 0)).unwrap();
        let r = m.resolve_constant(SpaceId(9), 0x10, -1, &Address::invalid());
        assert_eq!(r.address, Address::new(SpaceId(9), 0x20)); // word size 2
        m.insert_resolver(RAM, Box::new(FixedResolver));
        let r = m.resolve_constant(RAM, 0x10, 4, &Address::new(REG, 0));
        assert_eq!(r.address, Address::new(REG, 0x14));
        assert_eq!(r.full_encoding, 0xabc);
        // other spaces unaffected
        assert_eq!(m.resolve_constant(REG, 0x10, 4, &Address::invalid()).address, Address::new(REG, 0x10));
    }

    // ---- join records ----

    fn pieces2() -> [VarnodeData; 2] {
        [VarnodeData::new(REG, 4, 4), VarnodeData::new(REG, 0, 4)]
    }

    #[test]
    fn join_records_are_interned() {
        let mut m = arch_manager();
        let a = *m.find_add_join(&pieces2(), 0).unwrap().unified();
        assert_eq!(a, VarnodeData::new(JOIN, 0, 8));
        let again = *m.find_add_join(&pieces2(), 0).unwrap().unified();
        assert_eq!(a, again);
        assert_eq!(m.num_join_records(), 1);
        // a different set of pieces gets the next 16-byte aligned slot
        let other = [VarnodeData::new(REG, 0x10, 2), VarnodeData::new(RAM, 0x40, 1)];
        let b = *m.find_add_join(&other, 0).unwrap().unified();
        assert_eq!(b, VarnodeData::new(JOIN, 16, 3));
        let third = [VarnodeData::new(REG, 0x10, 8), VarnodeData::new(RAM, 0x40, 12)];
        let c = *m.find_add_join(&third, 0).unwrap().unified();
        assert_eq!(c.offset, 32);
        assert_eq!(c.size, 20);
        let after = [VarnodeData::new(REG, 0x50, 1), VarnodeData::new(REG, 0x40, 1)];
        assert_eq!(m.find_add_join(&after, 0).unwrap().unified().offset, 64); // 20 rounds to 32
        assert_eq!(m.num_join_records(), 4);
        // order of pieces matters
        let swapped = [pieces2()[1], pieces2()[0]];
        assert_eq!(m.find_add_join(&swapped, 0).unwrap().unified().offset, 80);
        // lookups
        assert_eq!(m.find_join(16).unwrap().unified(), &b);
        assert!(m.find_join(8).is_err()); // inside a record, but not its start
        assert!(m.find_join(1000).is_err());
        assert_eq!(m.find_join_internal(7).unwrap().unified(), &a);
        assert!(m.find_join_internal(8).is_none()); // one past the end of the 8 byte record
        assert_eq!(m.find_join_internal(17).unwrap().unified(), &b);
        assert!(m.find_join_internal(19).is_none()); // past the 3 byte record, in its padding
        assert!(m.find_join_internal(9999).is_none());
    }

    #[test]
    fn join_state_carries_the_float_extension_joins_of_one_session_to_the_next_function() {
        // a first function's manager makes a join of two registers and two float extensions of one register
        let mut first = arch_manager();
        let pair = *first.find_add_join(&pieces2(), 0).unwrap().unified();
        let single = [VarnodeData::new(REG, 0x10, 8)];
        let small = *first.find_add_join(&single, 4).unwrap().unified();
        let large = *first.find_add_join(&single, 8).unwrap().unified();
        assert_eq!((pair.offset, small.offset, large.offset), (0, 16, 32));
        let state = first.join_state();

        // the next function's manager has the two float extensions at their offsets; the pair is not carried over
        let mut second = arch_manager();
        second.restore_join_state(&state);
        assert_eq!(second.num_join_records(), 2);
        assert_eq!(*second.find_add_join(&single, 8).unwrap().unified(), large);
        assert_eq!(*second.find_add_join(&single, 4).unwrap().unified(), small);
        // so a join made now goes after all of them, and one of the same pieces as before is made anew
        assert_eq!(second.find_add_join(&pieces2(), 0).unwrap().unified().offset, 48);
        assert_eq!(second.num_join_records(), 3);

        // a manager that made a different join at one of the offsets is not given the saved state
        let mut unrelated = arch_manager();
        unrelated.find_add_join(&[VarnodeData::new(REG, 0x20, 8)], 4).unwrap();
        unrelated.find_add_join(&[VarnodeData::new(REG, 0x20, 8)], 8).unwrap();
        unrelated.restore_join_state(&state);
        assert_eq!(unrelated.num_join_records(), 2);
        assert_eq!(unrelated.find_add_join(&single, 4).unwrap().unified().offset, 32);
    }

    #[test]
    fn join_record_creation_errors() {
        let mut m = arch_manager();
        assert!(m.find_add_join(&[], 0).is_err());
        assert!(m.find_add_join(&[VarnodeData::new(REG, 0, 4)], 0).is_err()); // single piece, no size
        assert!(m.find_add_join(&pieces2(), 8).is_err()); // logical size with several pieces
        assert!(m
            .find_add_join(&[VarnodeData::new(REG, 0, 0), VarnodeData::new(REG, 8, 0)], 0)
            .is_err());
        let mut no_join = AddrSpaceManager::new();
        no_join.insert_space(AddrSpace::constant()).unwrap();
        no_join.insert_space(AddrSpace::processor("register", false, 4, 1, SpaceId(2), 0, 0, 0)).unwrap();
        assert!(no_join.find_add_join(&[VarnodeData::new(SpaceId(2), 0, 4), VarnodeData::new(SpaceId(2), 4, 4)], 0).is_err());
    }

    #[test]
    fn single_piece_join_is_a_float_extension() {
        let mut m = arch_manager();
        let rec = m.find_add_join(&[VarnodeData::new(REG, 0x40, 10)], 4).unwrap();
        assert!(rec.is_float_extension());
        assert_eq!(rec.unified().size, 4);
        assert_eq!(rec.num_pieces(), 1);
        // Same piece, different logical size: a distinct record.
        let off4 = rec.unified().offset;
        let off8 = m.find_add_join(&[VarnodeData::new(REG, 0x40, 10)], 8).unwrap().unified().offset;
        assert_ne!(off4, off8);
        let ext = m
            .construct_float_extension_address(&Address::new(REG, 0x40), 10, 4)
            .unwrap();
        assert_eq!(ext, Address::new(JOIN, off4));
        assert_eq!(
            m.construct_float_extension_address(&Address::new(REG, 0x40), 10, 10).unwrap(),
            Address::new(REG, 0x40)
        );
    }

    #[test]
    fn join_record_equivalent_address() {
        let mut m = arch_manager();
        // little endian: pieces are [hi, lo]; the low bytes of the join are in pieces[1]
        let rec = m.find_add_join(&[VarnodeData::new(REG, 0x10, 4), VarnodeData::new(REG, 0x20, 2)], 0).unwrap().clone();
        let base = rec.unified().offset;
        assert_eq!(rec.equivalent_address(&m, base), Some((Address::new(REG, 0x20), 1)));
        assert_eq!(rec.equivalent_address(&m, base + 1), Some((Address::new(REG, 0x21), 1)));
        assert_eq!(rec.equivalent_address(&m, base + 2), Some((Address::new(REG, 0x10), 0)));
        assert_eq!(rec.equivalent_address(&m, base + 5), Some((Address::new(REG, 0x13), 0)));
        assert_eq!(rec.equivalent_address(&m, base + 6), None);

        // big endian: the first piece holds the lowest join offsets
        let mut b = AddrSpaceManager::new();
        b.insert_space(AddrSpace::constant()).unwrap();
        b.insert_space(AddrSpace::processor("register", true, 4, 1, SpaceId(2), 0, 0, 0)).unwrap();
        b.insert_space(AddrSpace::join(SpaceId(3), true)).unwrap();
        let rec = b.find_add_join(&[VarnodeData::new(SpaceId(2), 0x10, 4), VarnodeData::new(SpaceId(2), 0x20, 2)], 0).unwrap().clone();
        let base = rec.unified().offset;
        assert_eq!(rec.equivalent_address(&b, base), Some((Address::new(SpaceId(2), 0x10), 0)));
        assert_eq!(rec.equivalent_address(&b, base + 4), Some((Address::new(SpaceId(2), 0x20), 1)));
        assert_eq!(rec.equivalent_address(&b, base + 6), None);
    }

    #[test]
    fn construct_join_address_cases() {
        let mut m = arch_manager();
        let regs = TestRegisters;
        // non-contiguous registers -> a real join record
        let a = m
            .construct_join_address(&regs, &Address::new(REG, 0x10), 4, &Address::new(REG, 0x30), 4)
            .unwrap();
        assert_eq!(a.space, JOIN);
        // contiguous registers (little endian: hi above lo) with a named parent register
        let a = m
            .construct_join_address(&regs, &Address::new(REG, 4), 4, &Address::new(REG, 0), 4)
            .unwrap();
        assert_eq!(a, Address::new(REG, 0)); // little endian returns the low address
        // contiguous registers but no parent register name -> join record
        let a = m
            .construct_join_address(&regs, &Address::new(REG, 0x14), 4, &Address::new(REG, 0x10), 4)
            .unwrap();
        assert_eq!(a.space, JOIN);
        // contiguous in the default code space (mappable): just the containing address
        let a = m
            .construct_join_address(&regs, &Address::new(RAM, 0x104), 4, &Address::new(RAM, 0x100), 4)
            .unwrap();
        assert_eq!(a, Address::new(RAM, 0x100));
        // stack space is mappable too
        let a = m
            .construct_join_address(&regs, &Address::new(STACK, 0x14), 4, &Address::new(STACK, 0x10), 4)
            .unwrap();
        assert_eq!(a, Address::new(STACK, 0x10));
        // inappropriate spaces
        assert!(m
            .construct_join_address(&regs, &Address::new(UNIQ, 0), 4, &Address::new(REG, 0), 4)
            .is_err());
        assert!(m
            .construct_join_address(&regs, &Address::new(REG, 0), 4, &Address::new(SpaceId::CONSTANT, 0), 4)
            .is_err());
    }

    #[test]
    fn construct_wrapping_address_cases() {
        let mut m = arch_manager();
        // fits: unchanged
        assert_eq!(
            m.construct_wrapping_address(&Address::new(RAM, 0xffff_fff0), 0x10).unwrap(),
            Address::new(RAM, 0xffff_fff0)
        );
        // not heritaged space: size ignored
        assert_eq!(
            m.construct_wrapping_address(&Address::new(SpaceId::CONSTANT, 5), 100).unwrap(),
            Address::new(SpaceId::CONSTANT, 5)
        );
        // runs off the end of a space that does not allow wrapping
        assert!(m.construct_wrapping_address(&Address::new(RAM, 0xffff_fff0), 0x20).is_err());
        // the stack space allows wrapped ranges
        let a = m.construct_wrapping_address(&Address::new(STACK, 0xffff_fff0), 0x20).unwrap();
        assert_eq!(a.space, JOIN);
        let rec = m.find_join(a.offset).unwrap();
        assert_eq!(rec.num_pieces(), 2);
        // little endian: most significant piece (index 0) is the one at the low addresses
        assert_eq!(rec.piece(0), &VarnodeData::new(STACK, 0, 0x10));
        assert_eq!(rec.piece(1), &VarnodeData::new(STACK, 0xffff_fff0, 0x10));
    }

    #[test]
    fn pointers_into_a_space_follow_its_addressable_flags_and_the_nohighptr_ranges() {
        let mut m = arch_manager();
        // a space built with no delay (registers, temporaries) is flagged as not pointed into
        assert!(!m.space(RAM).no_high_ptr_possible());
        assert!(m.space(REG).no_high_ptr_possible());
        assert!(m.space(UNIQ).no_high_ptr_possible());
        assert!(m.high_ptr_possible(&Address::new(RAM, 0x100), 4));
        assert!(!m.high_ptr_possible(&Address::new(REG, 0x100), 4));
        assert!(!m.high_ptr_possible(&Address::new(UNIQ, 0x100), 4));
        // a `<nohighptr>` range in ram: the space is no longer "all addressable"
        m.add_no_high_ptr(&Range::new(RAM, 0x1000, 0x1fff));
        assert!(!m.space(RAM).no_high_ptr_possible());
        assert_eq!(m.space(RAM).flags() & fl::ADDRESSABLE_ALL, 0);
        assert!(!m.high_ptr_possible(&Address::new(RAM, 0x1100), 4));
        assert!(m.high_ptr_possible(&Address::new(RAM, 0x2000), 4));
        assert!(m.high_ptr_possible(&Address::new(RAM, 0x1ffe), 4)); // sticks out of the range
        assert_eq!(m.no_high_ptr().num_ranges(), 1);
        // a range in an already unaddressable space is not recorded
        m.add_no_high_ptr(&Range::new(REG, 0, 0xff));
        assert_eq!(m.no_high_ptr().num_ranges(), 1);
        // ranges that cover the whole space flag the space itself
        m.add_no_high_ptr(&Range::new(RAM, 0, 0xffff_ffff));
        assert!(m.space(RAM).no_high_ptr_possible());
        assert!(!m.high_ptr_possible(&Address::new(RAM, 0x5000_0000), 1));
    }

    #[test]
    fn a_join_record_is_found_only_through_the_join_space() {
        let mut m = arch_manager();
        let a = m.construct_wrapping_address(&Address::new(STACK, 0xffff_fff0), 0x20).unwrap();
        assert_eq!(m.find_join_in(JOIN, a.offset).map(|r| r.num_pieces()), Some(2));
        assert!(m.find_join_in(RAM, a.offset).is_none());
        assert!(m.find_join_in(JOIN, a.offset + 0x1000).is_none());
        m.insert_space(AddrSpace::processor("more", false, 4, 1, SpaceId(9), 0, 1, 1)).unwrap();
        assert!(m.find_join_in(SpaceId(9), a.offset).is_none());
    }

    #[test]
    fn renormalize_join_addresses() {
        let mut m = arch_manager();
        // little endian join of hi=reg:0x10(4) and lo=reg:0x20(4)
        let pieces = [VarnodeData::new(REG, 0x10, 4), VarnodeData::new(REG, 0x20, 4)];
        let base = m.find_add_join(&pieces, 0).unwrap().unified().offset;
        // unchanged: exact match
        let mut a = Address::new(JOIN, base);
        a.renormalize(&mut m, 8).unwrap();
        assert_eq!(a, Address::new(JOIN, base));
        // wholly within the low piece (join bytes 0..4 live in pieces[1])
        let mut a = Address::new(JOIN, base + 1);
        a.renormalize(&mut m, 2).unwrap();
        assert_eq!(a, Address::new(REG, 0x21));
        // wholly within the high piece
        let mut a = Address::new(JOIN, base + 4);
        a.renormalize(&mut m, 4).unwrap();
        assert_eq!(a, Address::new(REG, 0x10));
        // straddling: join bytes 2..6 = lo[2..4] and hi[0..2]
        let mut a = Address::new(JOIN, base + 2);
        a.renormalize(&mut m, 4).unwrap();
        assert_eq!(a.space, JOIN);
        let rec = m.find_join(a.offset).unwrap();
        assert_eq!(rec.pieces(), &[VarnodeData::new(REG, 0x10, 2), VarnodeData::new(REG, 0x22, 2)]);
        // a non-join address is untouched
        let mut r = Address::new(REG, 0x10);
        r.renormalize(&mut m, 2).unwrap();
        assert_eq!(r, Address::new(REG, 0x10));
        // beyond the record
        let mut bad = Address::new(JOIN, base + 6);
        assert!(bad.renormalize(&mut m, 8).is_err());
        let mut unlinked = Address::new(JOIN, 0x10000);
        assert!(unlinked.renormalize(&mut m, 4).is_err());
    }

    #[test]
    fn renormalize_big_endian_join() {
        let mut m = AddrSpaceManager::new();
        m.insert_space(AddrSpace::constant()).unwrap();
        m.insert_space(AddrSpace::processor("register", true, 4, 1, SpaceId(2), 0, 0, 0)).unwrap();
        m.insert_space(AddrSpace::join(SpaceId(3), true)).unwrap();
        let reg = SpaceId(2);
        let pieces = [VarnodeData::new(reg, 0x10, 4), VarnodeData::new(reg, 0x20, 4)];
        let base = m.find_add_join(&pieces, 0).unwrap().unified().offset;
        // bytes 2..6: hi[2..4] and lo[0..2]
        let mut a = Address::new(SpaceId(3), base + 2);
        a.renormalize(&mut m, 4).unwrap();
        let rec = m.find_join(a.offset).unwrap();
        assert_eq!(rec.pieces(), &[VarnodeData::new(reg, 0x12, 2), VarnodeData::new(reg, 0x20, 2)]);
    }

    #[test]
    fn strip_join_pieces() {
        let mut m = arch_manager();
        let three = [VarnodeData::new(REG, 0x10, 2), VarnodeData::new(REG, 0x20, 2), VarnodeData::new(REG, 0x30, 2)];
        let base = m.find_add_join(&three, 0).unwrap().unified().offset;
        // strip the first: two pieces remain -> a new record
        let rest = m.strip_join_piece(base, 0).unwrap();
        assert_eq!(rest.space, JOIN);
        assert_eq!(rest.size, 4);
        assert_eq!(m.find_join(rest.offset).unwrap().pieces(), &three[1..]);
        // strip the last
        let rest = m.strip_join_piece(base, 2).unwrap();
        assert_eq!(m.find_join(rest.offset).unwrap().pieces(), &three[..2]);
        assert!(m.strip_join_piece(base, 1).is_err()); // middle
        // two-piece record: stripping leaves a single plain piece
        let two = pieces2();
        let b2 = m.find_add_join(&two, 0).unwrap().unified().offset;
        assert_eq!(m.strip_join_piece(b2, 0).unwrap(), two[1]);
        assert_eq!(m.strip_join_piece(b2, 1).unwrap(), two[0]);
        assert!(m.strip_join_piece(0x9990, 0).is_err());
    }

    #[test]
    fn merge_sequences() {
        let m = arch_manager();
        let regs = TestRegisters;
        // r1:r0 contiguous (hi above lo, little endian) and the merge is a named register
        let mut seq = vec![VarnodeData::new(REG, 4, 4), VarnodeData::new(REG, 0, 4)];
        JoinRecord::merge_sequence(&mut seq, &m, &regs);
        assert_eq!(seq, vec![VarnodeData::new(REG, 0, 8)]);
        // nothing contiguous: unchanged
        let mut seq = vec![VarnodeData::new(REG, 0x10, 4), VarnodeData::new(REG, 0, 4)];
        let orig = seq.clone();
        JoinRecord::merge_sequence(&mut seq, &m, &regs);
        assert_eq!(seq, orig);
        // contiguous, but the merged range is not a named register: unchanged
        let mut seq = vec![VarnodeData::new(REG, 0x14, 4), VarnodeData::new(REG, 0x10, 4)];
        let orig = seq.clone();
        JoinRecord::merge_sequence(&mut seq, &m, &regs);
        assert_eq!(seq, orig);
        // spacebase pieces merge without needing a register name
        let mut seq = vec![VarnodeData::new(STACK, 0x14, 4), VarnodeData::new(STACK, 0x10, 4)];
        JoinRecord::merge_sequence(&mut seq, &m, &regs);
        assert_eq!(seq, vec![VarnodeData::new(STACK, 0x10, 8)]);
        // partial merge: first two merge into r01, the third stays separate
        let mut seq = vec![VarnodeData::new(REG, 4, 4), VarnodeData::new(REG, 0, 4), VarnodeData::new(REG, 0x40, 4)];
        JoinRecord::merge_sequence(&mut seq, &m, &regs);
        assert_eq!(seq, vec![VarnodeData::new(REG, 0, 8), VarnodeData::new(REG, 0x40, 4)]);
    }

    #[test]
    fn the_client_merges_pieces_into_a_register_that_is_larger_than_the_merge() {
        // `ParameterPieces.mergeSequence` asks `Language.getRegister(address, size)`, which finds a register
        // for any size up to the register's: a 4-byte and a 2-byte piece are 6 bytes of `r01` there, while
        // the decompiler's own merge wants a register of exactly 6 bytes and keeps both pieces
        let m = arch_manager();
        let regs = TestRegisters;
        let whole = vec![VarnodeData::new(REG, 4, 2), VarnodeData::new(REG, 0, 4)];
        let mut seq = whole.clone();
        JoinRecord::merge_sequence(&mut seq, &m, &regs);
        assert_eq!(seq, whole);
        JoinRecord::merge_sequence_as_client(&mut seq, &m, &regs);
        assert_eq!(seq, vec![VarnodeData::new(REG, 0, 6)]);
        // a merged range no register starts in stays apart for the client too
        let mut seq = vec![VarnodeData::new(REG, 0x14, 4), VarnodeData::new(REG, 0x10, 4)];
        let orig = seq.clone();
        JoinRecord::merge_sequence_as_client(&mut seq, &m, &regs);
        assert_eq!(seq, orig);
    }

    #[test]
    fn overlap_join_in_join_space() {
        let mut m = arch_manager();
        // little endian join: low bytes in pieces[1]. join bytes 0..4 = reg:0x20.., 4..8 = reg:0x10..
        let pieces = [VarnodeData::new(REG, 0x10, 4), VarnodeData::new(REG, 0x20, 4)];
        let base = m.find_add_join(&pieces, 0).unwrap().unified().offset;
        let join_addr = Address::new(JOIN, base);
        // `op` is the join range, `self` the point
        let overlap = |m: &AddrSpaceManager, pt: Address, skip: i32| pt.overlap_join(m, skip, &join_addr, 8).unwrap();
        assert_eq!(overlap(&m, Address::new(REG, 0x20), 0), Some(0));
        assert_eq!(overlap(&m, Address::new(REG, 0x20), 3), Some(3));
        assert_eq!(overlap(&m, Address::new(REG, 0x10), 0), Some(4));
        assert_eq!(overlap(&m, Address::new(REG, 0x10), 3), Some(7));
        assert_eq!(overlap(&m, Address::new(REG, 0x10), 4), None); // beyond piece
        assert_eq!(overlap(&m, Address::new(REG, 0x0), 0), None);
        assert_eq!(overlap(&m, Address::new(RAM, 0x20), 0), None);
        assert_eq!(overlap(&m, Address::new(SpaceId::CONSTANT, 0x20), 0), None);
        // the point is itself a join address: translated to its first piece
        let pj = Address::new(JOIN, m.find_add_join(&[VarnodeData::new(REG, 0x12, 2), VarnodeData::new(REG, 0x22, 2)], 0).unwrap().unified().offset);
        assert_eq!(overlap(&m, pj, 0), Some(2)); // pj byte 0 is reg:0x22 -> join byte 2
        assert_eq!(overlap(&m, pj, 2), Some(6)); // pj byte 2 is reg:0x12 -> join byte 6
        // size clip: only 3 bytes of the range count
        assert_eq!(Address::new(REG, 0x20).overlap_join(&m, 3, &join_addr, 3).unwrap(), None);
        assert_eq!(Address::new(REG, 0x20).overlap_join(&m, 2, &join_addr, 3).unwrap(), Some(2));
        // join with no record is an error
        assert!(Address::new(REG, 0).overlap_join(&m, 0, &Address::new(JOIN, 0x9990), 4).is_err());
    }

    // ---- printing / parsing ----

    #[test]
    fn print_raw_forms() {
        let mut m = arch_manager();
        let s = |m: &AddrSpaceManager, a: Address| a.display(m).to_string();
        assert_eq!(s(&m, Address::new(RAM, 0x1234)), "0x00001234");
        assert_eq!(s(&m, Address::new(SpaceId::CONSTANT, 0x1234)), "0x1234");
        assert_eq!(s(&m, Address::new(FSPEC, 0x1234)), "0x1234");
        assert_eq!(s(&m, Address::new(IOP, 0x1234)), "0x1234");
        let off = m.find_add_join(&pieces2(), 0).unwrap().unified().offset;
        assert_eq!(s(&m, Address::new(JOIN, off)), "{0x00000004,0x00000000}");
        let f = m.find_add_join(&[VarnodeData::new(RAM, 0x10, 10)], 4).unwrap().unified().offset;
        assert_eq!(s(&m, Address::new(JOIN, f)), "{0x00000010:4}");
        assert_eq!(s(&m, Address::new(JOIN, 0x5550)), "{unlinked_join:0x5550}");
    }

    #[test]
    fn parse_address_simple_forms() {
        let mut m = arch_manager();
        assert_eq!(m.parse_address_simple("0x1000").unwrap(), Address::new(RAM, 0x1000));
        assert_eq!(m.parse_address_simple("1000").unwrap(), Address::new(RAM, 0x1000));
        assert_eq!(m.parse_address_simple("register:0x8").unwrap(), Address::new(REG, 8));
        assert_eq!(m.parse_address_simple("ram:ff").unwrap(), Address::new(RAM, 0xff));
        assert_eq!(m.parse_address_simple("ram:0XfF").unwrap(), Address::new(RAM, 0xff));
        assert!(m.parse_address_simple("nospace:0x10").is_err());
        assert!(m.parse_address_simple("ram:zz").is_err());
        m.insert_space(AddrSpace::processor("code", false, 2, 2, SpaceId(12), 0, 0, 0)).unwrap();
        assert_eq!(m.parse_address_simple("code:0x10").unwrap(), Address::new(SpaceId(12), 0x20));
    }

    #[test]
    fn strtoul_semantics() {
        assert_eq!(strtoul0("123"), (123, 3));
        assert_eq!(strtoul0("0x1f"), (0x1f, 4));
        assert_eq!(strtoul0("0X1F:4"), (0x1f, 4));
        assert_eq!(strtoul0("010"), (8, 3));
        assert_eq!(strtoul0("0"), (0, 1));
        assert_eq!(strtoul0("0x"), (0, 1)); // just the leading zero
        assert_eq!(strtoul0("abc"), (0, 0));
        assert_eq!(strtoul0(""), (0, 0));
        assert_eq!(strtoul0("  42x"), (42, 4));
        assert_eq!(strtoul0("12+3"), (12, 2));
        assert_eq!(get_offset_size(":4"), (Some(4), 0));
        assert_eq!(get_offset_size(":4+2"), (Some(4), 2));
        assert_eq!(get_offset_size("+0x10"), (None, 0x10));
    }

    #[test]
    fn read_offset_forms() {
        let mut m = arch_manager();
        let regs = TestRegisters;
        assert_eq!(m.read_offset(&regs, RAM, "0x1000").unwrap(), (0x1000, 4));
        assert_eq!(m.read_offset(&regs, RAM, "0x1000:2").unwrap(), (0x1000, 2));
        assert_eq!(m.read_offset(&regs, RAM, "0x1000:2+8").unwrap(), (0x1008, 2));
        assert_eq!(m.read_offset(&regs, RAM, "0x1000+8").unwrap(), (0x1008, 4));
        assert_eq!(m.read_offset(&regs, REG, "r1").unwrap(), (4, 4));
        assert_eq!(m.read_offset(&regs, REG, "r1+2").unwrap(), (6, 4));
        assert_eq!(m.read_offset(&regs, REG, "r01:2").unwrap(), (0, 2));
        assert_eq!(m.read_offset(&regs, REG, "r01:2+1").unwrap(), (1, 2));
        // word-sized space scales the number to bytes
        m.insert_space(AddrSpace::processor("code", false, 2, 2, SpaceId(12), 0, 0, 0)).unwrap();
        assert_eq!(m.read_offset(&regs, SpaceId(12), "0x10").unwrap(), (0x20, 4));
        // address read through Address::read
        let mut a = Address::new(RAM, 0);
        assert_eq!(a.read(&mut m, &regs, "0x40:2").unwrap(), 2);
        assert_eq!(a, Address::new(RAM, 0x40));
    }

    #[test]
    fn read_join_strings() {
        let mut m = arch_manager();
        let regs = TestRegisters;
        let (off, size) = m.read_offset(&regs, JOIN, "r1,r0").unwrap();
        assert_eq!(size, 8);
        assert_eq!(m.find_join(off).unwrap().pieces(), &[VarnodeData::new(REG, 4, 4), VarnodeData::new(REG, 0, 4)]);
        // shortcut form: 'r' is ram
        let (off2, size2) = m.read_offset(&regs, JOIN, "r0x100:2,r0x200:2").unwrap();
        assert_eq!(size2, 4);
        assert_eq!(
            m.find_join(off2).unwrap().pieces(),
            &[VarnodeData::new(RAM, 0x100, 2), VarnodeData::new(RAM, 0x200, 2)]
        );
        assert!(m.read_offset(&regs, JOIN, "q0x100").is_err()); // unknown shortcut
        assert!(m.read_offset(&regs, JOIN, "").is_err()); // no pieces
    }

    // ---- marshalling ----

    fn encode_with<F: FnOnce(&mut PackedEncode<Vec<u8>>)>(f: F) -> Vec<u8> {
        let mut enc = PackedEncode::new(Vec::<u8>::new());
        f(&mut enc);
        enc.into_inner()
    }

    fn decoder_for(m: &AddrSpaceManager, bytes: Vec<u8>) -> PackedDecode {
        PackedDecode::new(m.marshal_factory(), bytes)
    }

    #[test]
    fn address_encode_decode_round_trip() {
        let mut m = arch_manager();
        let regs = TestRegisters;
        for addr in [
            Address::new(RAM, 0xdead_beef),
            Address::new(REG, 0x20),
            Address::new(UNIQ, 0x1234),
            Address::new(STACK, 0xffff_fff0),
            Address::new(SpaceId::CONSTANT, 0x77),
        ] {
            let bytes = encode_with(|e| addr.encode(e, &m).unwrap());
            let dec = decoder_for(&m, bytes);
            assert_eq!(Address::decode(&dec, &mut m, &regs).unwrap(), addr);
        }
    }

    #[test]
    fn address_with_size_round_trip() {
        let mut m = arch_manager();
        let regs = TestRegisters;
        let addr = Address::new(RAM, 0x4000);
        let bytes = encode_with(|e| addr.encode_with_size(e, &m, 6).unwrap());
        let dec = decoder_for(&m, bytes);
        assert_eq!(Address::decode_with_size(&dec, &mut m, &regs).unwrap(), (addr, 6));
        // plain encode has no size
        let bytes = encode_with(|e| addr.encode(e, &m).unwrap());
        let dec = decoder_for(&m, bytes);
        assert_eq!(Address::decode_with_size(&dec, &mut m, &regs).unwrap(), (addr, 0));
    }

    #[test]
    fn invalid_address_encodes_as_empty_element() {
        let mut m = arch_manager();
        let regs = TestRegisters;
        let bytes = encode_with(|e| Address::invalid().encode(e, &m).unwrap());
        let dec = decoder_for(&m, bytes);
        assert!(Address::decode(&dec, &mut m, &regs).unwrap().is_invalid());
    }

    #[test]
    fn address_decode_by_register_name() {
        let mut m = arch_manager();
        let regs = TestRegisters;
        let bytes = encode_with(|e| {
            use crate::program::model::pcode::ids::ELEM_ADDR;
            e.open_element(ELEM_ADDR).unwrap();
            e.write_string(ATTRIB_NAME, "r1").unwrap();
            e.close_element(ELEM_ADDR).unwrap();
        });
        let dec = decoder_for(&m, bytes.clone());
        assert_eq!(Address::decode_with_size(&dec, &mut m, &regs).unwrap(), (Address::new(REG, 4), 4));
        let dec = decoder_for(&m, bytes);
        assert!(Address::decode(&dec, &mut m, &NoRegisters).is_err()); // unknown register
    }

    #[test]
    fn missing_offset_is_an_error() {
        let mut m = arch_manager();
        let bytes = encode_with(|e| {
            use crate::program::model::pcode::ids::ELEM_ADDR;
            e.open_element(ELEM_ADDR).unwrap();
            e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
            e.close_element(ELEM_ADDR).unwrap();
        });
        let dec = decoder_for(&m, bytes);
        let err = Address::decode(&dec, &mut m, &NoRegisters).unwrap_err();
        assert!(err.to_string().contains("missing offset"), "{err}");
    }

    #[test]
    fn join_address_round_trip_through_marshal_layer() {
        let mut m = arch_manager();
        let regs = TestRegisters;
        let off = m.find_add_join(&pieces2(), 0).unwrap().unified().offset;
        let addr = Address::new(JOIN, off);
        let bytes = encode_with(|e| addr.encode_with_size(e, &m, 99).unwrap()); // size ignored
        let dec = decoder_for(&m, bytes);
        let (back, size) = Address::decode_with_size(&dec, &mut m, &regs).unwrap();
        assert_eq!(back, addr);
        assert_eq!(size, 8);

        // decoding into a *fresh* manager creates an equivalent record
        let mut other = arch_manager();
        let bytes = encode_with(|e| addr.encode(e, &m).unwrap());
        let dec = decoder_for(&other, bytes);
        let back = Address::decode(&dec, &mut other, &regs).unwrap();
        assert_eq!(back.space, JOIN);
        assert_eq!(other.find_join(back.offset).unwrap().pieces(), &pieces2());

        // single-piece (float extension) joins keep their logical size
        let f = m.find_add_join(&[VarnodeData::new(REG, 0x40, 10)], 4).unwrap().unified().offset;
        let fa = Address::new(JOIN, f);
        let bytes = encode_with(|e| fa.encode(e, &m).unwrap());
        let dec = decoder_for(&m, bytes);
        let (back, size) = Address::decode_with_size(&dec, &mut m, &regs).unwrap();
        assert_eq!((back, size), (fa, 4));
    }

    #[test]
    fn join_piece_parsing() {
        let m = arch_manager();
        let regs = TestRegisters;
        assert_eq!(m.parse_join_piece(&regs, "register:0x20:4").unwrap(), VarnodeData::new(REG, 0x20, 4));
        assert_eq!(m.parse_join_piece(&regs, "ram:16:2").unwrap(), VarnodeData::new(RAM, 16, 2));
        assert_eq!(m.parse_join_piece(&regs, "r1").unwrap(), VarnodeData::new(REG, 4, 4));
        assert!(m.parse_join_piece(&regs, "r9").is_err());
        assert!(m.parse_join_piece(&regs, "register:0x20").is_err()); // malformed
        assert!(m.parse_join_piece(&regs, "nowhere:0x20:4").is_err());
    }

    #[test]
    fn fspec_encode_is_the_call_spec_owners_job() {
        let m = arch_manager();
        let mut enc = PackedEncode::new(Vec::<u8>::new());
        assert!(Address::new(FSPEC, 5).encode(&mut enc, &m).is_err());
    }

    #[test]
    fn iop_space_encodes_as_a_name() {
        let m = arch_manager();
        let mut enc = PackedEncode::new(Vec::<u8>::new());
        Address::new(IOP, 5).encode(&mut enc, &m).unwrap();
        assert!(!enc.into_inner().is_empty());
    }

    #[test]
    fn seqnum_round_trip() {
        let mut m = arch_manager();
        let regs = TestRegisters;
        let sq = SeqNum::new(Address::new(RAM, 0x1000), 42);
        let bytes = encode_with(|e| sq.encode(e, &m).unwrap());
        let dec = decoder_for(&m, bytes);
        let back = SeqNum::decode(&dec, &mut m, &regs).unwrap();
        assert_eq!(back, sq);
        assert_eq!(back.time(), 42);
        assert!(SeqNum::invalid().encode(&mut PackedEncode::new(Vec::<u8>::new()), &m).is_err());
    }

    #[test]
    fn range_round_trip_and_validation() {
        let mut m = arch_manager();
        let regs = TestRegisters;
        let r = Range::new(RAM, 0x1000, 0x1fff);
        let bytes = encode_with(|e| r.encode(e, &m).unwrap());
        let dec = decoder_for(&m, bytes);
        assert_eq!(Range::decode(&dec, &m, &regs).unwrap(), r);

        // `last` omitted: extends to the end of the space
        let bytes = encode_with(|e| {
            use crate::program::model::pcode::ids::{ATTRIB_FIRST, ELEM_RANGE};
            e.open_element(ELEM_RANGE).unwrap();
            e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
            e.write_unsigned_integer(ATTRIB_FIRST, 0x8000_0000).unwrap();
            e.close_element(ELEM_RANGE).unwrap();
        });
        let dec = decoder_for(&m, bytes);
        assert_eq!(Range::decode(&dec, &m, &regs).unwrap(), Range::new(RAM, 0x8000_0000, 0xffff_ffff));

        // last < first
        let bytes = encode_with(|e| Range::new(RAM, 0x2000, 0x1000).encode(e, &m).unwrap());
        let dec = decoder_for(&m, bytes);
        assert!(Range::decode(&dec, &m, &regs).is_err());
        // beyond the space
        let bytes = encode_with(|e| Range::new(RAM, 0x2000, 0x1_0000_0000).encode(e, &m).unwrap());
        let dec = decoder_for(&m, bytes);
        assert!(Range::decode(&dec, &m, &regs).is_err());
        // wrong element
        let bytes = encode_with(|e| Address::new(RAM, 1).encode(e, &m).unwrap());
        let dec = decoder_for(&m, bytes);
        assert!(Range::decode(&dec, &m, &regs).is_err());
        let _ = &mut m;
    }

    #[test]
    fn range_decode_register_element() {
        let m = arch_manager();
        let regs = TestRegisters;
        let bytes = encode_with(|e| {
            use crate::program::model::pcode::ids::ELEM_REGISTER;
            e.open_element(ELEM_REGISTER).unwrap();
            e.write_string(ATTRIB_NAME, "r01").unwrap();
            e.close_element(ELEM_REGISTER).unwrap();
        });
        let dec = decoder_for(&m, bytes);
        assert_eq!(Range::decode(&dec, &m, &regs).unwrap(), Range::new(REG, 0, 7));
    }

    #[test]
    fn range_properties_defer_space_lookup() {
        let m = arch_manager();
        let regs = TestRegisters;
        let make = |name: &str, with_last: bool, register: bool| {
            encode_with(|e| {
                use crate::program::model::pcode::ids::{ATTRIB_FIRST, ATTRIB_LAST, ELEM_RANGE, ELEM_REGISTER};
                e.open_element(if register { ELEM_REGISTER } else { ELEM_RANGE }).unwrap();
                if register {
                    e.write_string(ATTRIB_NAME, name).unwrap();
                } else {
                    e.write_string(ATTRIB_SPACE, name).unwrap();
                    e.write_unsigned_integer(ATTRIB_FIRST, 0x10).unwrap();
                    if with_last {
                        e.write_unsigned_integer(ATTRIB_LAST, 0x1f).unwrap();
                    }
                }
                e.close_element(if register { ELEM_REGISTER } else { ELEM_RANGE }).unwrap();
            })
        };
        let props = RangePropertiesExt::decode(&decoder_for(&m, make("ram", true, false)));
        assert_eq!(Range::from_properties(&props, &m, &regs).unwrap(), Range::new(RAM, 0x10, 0x1f));
        let props = RangePropertiesExt::decode(&decoder_for(&m, make("ram", false, false)));
        assert_eq!(Range::from_properties(&props, &m, &regs).unwrap(), Range::new(RAM, 0x10, 0xffff_ffff));
        let props = RangePropertiesExt::decode(&decoder_for(&m, make("r1", false, true)));
        assert!(props.is_register());
        assert_eq!(Range::from_properties(&props, &m, &regs).unwrap(), Range::new(REG, 4, 7));
        let props = RangePropertiesExt::decode(&decoder_for(&m, make("nope", true, false)));
        assert_eq!(props.space_name(), "nope");
        assert!(Range::from_properties(&props, &m, &regs).is_err());
    }

    /// Small shim so the test body reads linearly.
    struct RangePropertiesExt;
    impl RangePropertiesExt {
        fn decode(d: &PackedDecode) -> crate::decompiler::core::address::RangeProperties {
            crate::decompiler::core::address::RangeProperties::decode(d).unwrap()
        }
    }

    #[test]
    fn range_list_round_trip() {
        let mut m = arch_manager();
        let regs = TestRegisters;
        let mut l = RangeList::new();
        l.insert_range(RAM, 0x1000, 0x1fff);
        l.insert_range(RAM, 0x3000, 0x3fff);
        l.insert_range(REG, 0, 0x7f);
        let bytes = encode_with(|e| l.encode(e, &m).unwrap());
        let dec = decoder_for(&m, bytes);
        let mut back = RangeList::new();
        back.decode(&dec, &m, &regs).unwrap();
        assert_eq!(back, l);
        let _ = &mut m;
        // empty list
        let bytes = encode_with(|e| RangeList::new().encode(e, &m).unwrap());
        let dec = decoder_for(&m, bytes);
        let mut back = RangeList::new();
        back.decode(&dec, &m, &regs).unwrap();
        assert!(back.is_empty());
    }

    #[test]
    fn decode_space_references_by_index_including_gaps() {
        // The marshal test environment of testmarshal.cc: one "ram" space at index 3.
        let mut m = AddrSpaceManager::new();
        m.insert_space(AddrSpace::constant()).unwrap();
        m.insert_space(AddrSpace::processor("ram", false, 8, 1, SpaceId(3), fl::HAS_PHYSICAL, 1, 1)).unwrap();
        let bytes = encode_with(|e| {
            use crate::program::model::pcode::ids::ELEM_DATA;
            e.open_element(ELEM_DATA).unwrap();
            e.write_space_indexed(ATTRIB_SPACE, 3, "ram").unwrap();
            e.close_element(ELEM_DATA).unwrap();
        });
        let dec = decoder_for(&m, bytes);
        let id = dec.open_element().unwrap();
        assert_eq!(m.decode_space_ref_with_id(&dec, ATTRIB_SPACE).unwrap(), SpaceId(3));
        dec.close_element(id).unwrap();
        assert_eq!(m.space(SpaceId(3)).name(), "ram");
        assert!(m.get_space(SpaceId(2)).is_none());
    }

    #[test]
    fn decode_spaces_element() {
        let bytes = encode_with(|e| {
            e.open_element(ELEM_SPACES).unwrap();
            e.write_string(ATTRIB_DEFAULTSPACE, "ram").unwrap();

            e.open_element(ELEM_SPACE_UNIQUE).unwrap();
            e.write_string(ATTRIB_NAME, "unique").unwrap();
            e.write_signed_integer(ATTRIB_INDEX, 2).unwrap();
            e.write_signed_integer(ATTRIB_SIZE, 4).unwrap();
            e.close_element(ELEM_SPACE_UNIQUE).unwrap();

            e.open_element(ELEM_SPACE_OTHER).unwrap();
            e.write_string(ATTRIB_NAME, "OTHER").unwrap();
            e.write_signed_integer(ATTRIB_INDEX, 1).unwrap();
            e.write_signed_integer(ATTRIB_SIZE, 8).unwrap();
            e.close_element(ELEM_SPACE_OTHER).unwrap();

            e.open_element(ELEM_SPACE).unwrap();
            e.write_string(ATTRIB_NAME, "ram").unwrap();
            e.write_signed_integer(ATTRIB_INDEX, 3).unwrap();
            e.write_signed_integer(ATTRIB_SIZE, 4).unwrap();
            e.write_unsigned_integer(ATTRIB_WORDSIZE, 2).unwrap();
            e.write_bool(ATTRIB_BIGENDIAN, true).unwrap();
            e.write_signed_integer(crate::program::model::pcode::ids::ATTRIB_DELAY, 1).unwrap();
            e.write_bool(ATTRIB_PHYSICAL, true).unwrap();
            e.close_element(ELEM_SPACE).unwrap();

            e.open_element(ELEM_SPACE_BASE).unwrap();
            e.write_string(ATTRIB_NAME, "stack").unwrap();
            e.write_signed_integer(ATTRIB_INDEX, 4).unwrap();
            e.write_signed_integer(ATTRIB_SIZE, 4).unwrap();
            e.write_string(ATTRIB_CONTAIN, "ram").unwrap();
            e.close_element(ELEM_SPACE_BASE).unwrap();

            e.open_element(ELEM_SPACE_OVERLAY).unwrap();
            e.write_string(ATTRIB_NAME, "ram_ov").unwrap();
            e.write_signed_integer(ATTRIB_INDEX, 5).unwrap();
            e.write_string(crate::program::model::pcode::ids::ATTRIB_BASE, "ram").unwrap();
            e.close_element(ELEM_SPACE_OVERLAY).unwrap();

            e.close_element(ELEM_SPACES).unwrap();
        });
        // Decoding needs no space factory; an empty table is fine.
        let empty = AddrSpaceManager::new();
        let dec = PackedDecode::new(empty.marshal_factory(), bytes);
        let mut m = AddrSpaceManager::new();
        m.decode_spaces(&dec).unwrap();

        assert_eq!(m.default_code_space(), Some(SpaceId(3)));
        assert_eq!(m.unique_space(), Some(SpaceId(2)));
        assert_eq!(m.stack_space(), Some(SpaceId(4)));
        let ram = m.space(SpaceId(3));
        assert_eq!(ram.name(), "ram");
        assert_eq!(ram.addr_size(), 4);
        assert_eq!(ram.word_size(), 2);
        assert!(ram.is_big_endian() && ram.has_physical() && ram.is_overlay_base());
        assert_eq!(ram.delay(), 1);
        assert_eq!(ram.deadcode_delay(), 1); // defaults to the delay
        assert_eq!(ram.highest(), 0xffff_ffff * 2 + 1);
        let other = m.space(SpaceId::OTHER);
        assert!(other.is_other_space() && !other.is_heritaged());
        let uniq = m.space(SpaceId(2));
        assert_eq!(uniq.space_type(), SpaceType::Internal);
        assert!(uniq.has_physical());
        let stack = m.space(SpaceId(4));
        assert_eq!(stack.space_type(), SpaceType::SpaceBase);
        assert_eq!(stack.contain(), Some(SpaceId(3)));
        assert_eq!(stack.word_size(), 1); // not inherited when decoded; attribute default
        assert!(stack.allows_wrapped_range());
        assert_ne!(stack.flags() & fl::PROGRAM_SPECIFIC, 0);
        let ov = m.space(SpaceId(5));
        assert!(ov.is_overlay());
        assert_eq!(ov.contain(), Some(SpaceId(3)));
        assert_eq!(ov.word_size(), 2);
        assert!(ov.is_big_endian() && ov.has_physical());
        assert_eq!(m.space_by_name("ram_ov"), Some(SpaceId(5)));
    }

    #[test]
    fn decode_spaces_rejects_bad_default_and_unknown_base() {
        let bad_default = encode_with(|e| {
            e.open_element(ELEM_SPACES).unwrap();
            e.write_string(ATTRIB_DEFAULTSPACE, "nowhere").unwrap();
            e.close_element(ELEM_SPACES).unwrap();
        });
        let empty = AddrSpaceManager::new();
        let dec = PackedDecode::new(empty.marshal_factory(), bad_default);
        let mut m = AddrSpaceManager::new();
        assert!(m.decode_spaces(&dec).is_err());

        let bad_base = encode_with(|e| {
            e.open_element(ELEM_SPACES).unwrap();
            e.write_string(ATTRIB_DEFAULTSPACE, "ram").unwrap();
            e.open_element(ELEM_SPACE_BASE).unwrap();
            e.write_string(ATTRIB_NAME, "stack").unwrap();
            e.write_signed_integer(ATTRIB_INDEX, 4).unwrap();
            e.write_signed_integer(ATTRIB_SIZE, 4).unwrap();
            e.write_string(ATTRIB_CONTAIN, "ram").unwrap();
            e.close_element(ELEM_SPACE_BASE).unwrap();
            e.close_element(ELEM_SPACES).unwrap();
        });
        let dec = PackedDecode::new(empty.marshal_factory(), bad_base);
        let mut m = AddrSpaceManager::new();
        assert!(m.decode_spaces(&dec).is_err());
    }

    #[test]
    fn truncation_tag_decode() {
        let bytes = encode_with(|e| {
            e.open_element(ELEM_TRUNCATE_SPACE).unwrap();
            e.write_string(ATTRIB_SPACE, "ram").unwrap();
            e.write_unsigned_integer(ATTRIB_SIZE, 3).unwrap();
            e.close_element(ELEM_TRUNCATE_SPACE).unwrap();
        });
        let m = arch_manager();
        let dec = decoder_for(&m, bytes);
        let tag = TruncationTag::decode(&dec).unwrap();
        assert_eq!(tag, TruncationTag::new("ram", 3));
        assert_eq!(tag.name(), "ram");
        assert_eq!(tag.size(), 3);
    }

    #[test]
    fn marshal_factory_mirrors_indices() {
        let m = arch_manager();
        let f = m.marshal_factory();
        use crate::program::model::address::AddressFactory;
        assert_eq!(f.get_all_address_spaces().len(), 9);
        assert!(f.get_address_space_by_name("ram").is_some());
        assert!(f.get_address_space_by_name("join").is_some());
    }

    #[test]
    fn address_ordering_follows_space_index_in_a_sorted_container() {
        let m = arch_manager();
        let mut set = std::collections::BTreeSet::new();
        for a in [
            Address::new(JOIN, 1),
            Address::new(RAM, 0x20),
            Address::new(RAM, 0x10),
            Address::new(REG, 0),
            Address::maximal(),
            Address::minimal(),
        ] {
            set.insert(a);
        }
        let v: Vec<_> = set.into_iter().collect();
        assert_eq!(v[0], Address::minimal());
        assert_eq!(v[1], Address::new(RAM, 0x10));
        assert_eq!(v[2], Address::new(RAM, 0x20));
        assert_eq!(v[3], Address::new(REG, 0));
        assert_eq!(v[4], Address::new(JOIN, 1));
        assert_eq!(v[5], Address::maximal());
        let _ = &m;
    }
}
