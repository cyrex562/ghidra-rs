//! The [`Varnode`] value (`varnode.hh` / `varnode.cc`, class `Varnode`).
//!
//! A varnode is a node of the SSA graph: a storage location (`Address` + size) plus the op that
//! defines it and the ops that read it. Varnodes live in a [`VarnodeBank`](super::varnode_bank::VarnodeBank)
//! and refer to ops by [`OpId`].
//!
//! # What is not here yet
//!
//! * `high` / `mergegroup` (the `HighVariable` back-pointer), `mapentry` (the `SymbolEntry`
//!   cache) and the `ValueSet` half of the `temp` union belong to D11b/D11a/D22. The dirty-flag
//!   notification in `Varnode::setFlags` / `clearFlags` (`high->flagsDirty()`) is the hook D11b
//!   adds; in this port the flag mutators only change the flags.
//! * Everything that needs a `Funcdata`, the symbol table or data-type resolution
//!   (`getTypeDefFacing`, `getTypeReadFacing`, `getHighType*`, `getLocalType`, `getStructuredType`,
//!   `getUsePoint`, `printRawHeritage`, `printInfo`, `encode`, `copySymbol*`, `setSymbolProperties`,
//!   `replaceInHigh`, `clearSymbolLinks`) is left to the task that owns the missing piece.

use std::fmt;

use crate::decompiler::core::address::{sign_extend_sized, signbit_negative, Address};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::space::{SpaceId, SpaceType};
use crate::decompiler::core::space_manager::{AddrSpaceManager, RegisterLookup};
use crate::decompiler::core::types::{Metatype, TypeFactory, TypeId};
use crate::decompiler::core::SeqNum;
use crate::decompiler::opcodes::op_code::OpCode;

use super::cover::Cover;
use crate::decompiler::core::database::EntryId;

use super::ids::{HighId, OpId, VarnodeId};
use super::op_view::OpView;
use super::varnode_bank::{DefClass, DefKey, LocKey, VarnodeBank};

/// Boolean attributes of a [`Varnode`] (`Varnode::varnode_flags`).
pub mod varnode_flags {
    /// Prevents infinite loops (`mark`).
    pub const MARK: u32 = 0x01;
    /// The varnode is constant (`constant`).
    pub const CONSTANT: u32 = 0x02;
    /// The varnode is an annotation and has no dataflow (`annotation`).
    pub const ANNOTATION: u32 = 0x04;
    /// The varnode has no ancestor (`input`).
    pub const INPUT: u32 = 0x08;
    /// The varnode has a defining op (`written`).
    pub const WRITTEN: u32 = 0x10;
    /// The varnode has been inserted in the tree: it is an op output, a constant or an input
    /// (`insert`).
    pub const INSERT: u32 = 0x20;
    /// The varnode is a temporary variable (`implied`).
    pub const IMPLIED: u32 = 0x40;
    /// The varnode CANNOT be a temporary variable (`explict`).
    pub const EXPLICIT: u32 = 0x80;
    /// The data-type of the varnode is locked (`typelock`).
    pub const TYPELOCK: u32 = 0x100;
    /// The name of the varnode is locked (`namelock`).
    pub const NAMELOCK: u32 = 0x200;
    /// There are no aliases pointing to this varnode (`nolocalalias`).
    pub const NOLOCALALIAS: u32 = 0x400;
    /// The varnode's value is volatile (`volatil`).
    pub const VOLATIL: u32 = 0x800;
    /// Address is specially mapped by the loader (`externref`).
    pub const EXTERNREF: u32 = 0x1000;
    /// Stored at a read-only location (`readonly`).
    pub const READONLY: u32 = 0x2000;
    /// Persists after (and before) the function (`persist`).
    pub const PERSIST: u32 = 0x4000;
    /// The high-level variable is tied to the address (`addrtied`).
    pub const ADDRTIED: u32 = 0x8000;
    /// An input which is unaffected by the function (`unaffected`).
    pub const UNAFFECTED: u32 = 0x10000;
    /// A base register for an address space (`spacebase`).
    pub const SPACEBASE: u32 = 0x20000;
    /// All uses of an illegal input are inputs to INDIRECT (`indirectonly`).
    pub const INDIRECTONLY: u32 = 0x40000;
    /// (Could be) directly affected by a valid input (`directwrite`).
    pub const DIRECTWRITE: u32 = 0x80000;
    /// Used to force a variable into an address (`addrforce`).
    pub const ADDRFORCE: u32 = 0x100000;
    /// Has a database entry associated with it (`mapped`).
    pub const MAPPED: u32 = 0x200000;
    /// The value is created indirectly (`indirect_creation`).
    pub const INDIRECT_CREATION: u32 = 0x400000;
    /// Storage for a return address (`return_address`).
    pub const RETURN_ADDRESS: u32 = 0x800000;
    /// The cover is not up to date (`coverdirty`).
    pub const COVERDIRTY: u32 = 0x1000000;
    /// Low part of a double precision value (`precislo`).
    pub const PRECISLO: u32 = 0x2000000;
    /// High part of a double precision value (`precishi`).
    pub const PRECISHI: u32 = 0x4000000;
    /// Stores a pointer to the actual symbol (`indirectstorage`).
    pub const INDIRECTSTORAGE: u32 = 0x8000000;
    /// Points to the return value storage location (`hiddenretparm`).
    pub const HIDDENRETPARM: u32 = 0x10000000;
    /// Copies of this varnode happen as a side-effect (`incidental_copy`).
    pub const INCIDENTAL_COPY: u32 = 0x20000000;
    /// Temporarily blocks dead-code removal (`autolive_hold`).
    pub const AUTOLIVE_HOLD: u32 = 0x40000000;
    /// Getting PIECEd together into an (unmapped) structure (`proto_partial`).
    pub const PROTO_PARTIAL: u32 = 0x80000000;
}

/// Additional boolean attributes of a [`Varnode`] (`Varnode::addl_flags`).
pub mod addl_flags {
    /// The varnode is actively being heritaged (`activeheritage`).
    pub const ACTIVEHERITAGE: u16 = 0x01;
    /// Should not be considered a write in heritage calculation (`writemask`).
    pub const WRITEMASK: u16 = 0x02;
    /// Vacuous consume (`vacconsume`).
    pub const VACCONSUME: u16 = 0x04;
    /// In consume worklist (`lisconsume`).
    pub const LISCONSUME: u16 = 0x08;
    /// Checked for a symbol reference, but may require an additional check (`symcheck_incomplete`).
    pub const SYMCHECK_INCOMPLETE: u16 = 0x20;
    /// Checked for a symbol reference (`symcheck_complete`); the two bits of the symbol-check state.
    pub const SYMCHECK_COMPLETE: u16 = 0x30;
    /// Flows to or from a pointer (`ptrflow`).
    pub const PTRFLOW: u16 = 0x40;
    /// Constant that must be printed as an unsigned token (`unsignedprint`).
    pub const UNSIGNEDPRINT: u16 = 0x80;
    /// Constant that must be printed as a long token (`longprint`).
    pub const LONGPRINT: u16 = 0x100;
    /// Created by an explicit STORE (`stack_store`).
    pub const STACK_STORE: u16 = 0x200;
    /// Input that exists even if unused (`locked_input`).
    pub const LOCKED_INPUT: u16 = 0x400;
    /// Inserted artificially to track a register value at a specific point (`spacebase_placeholder`).
    pub const SPACEBASE_PLACEHOLDER: u16 = 0x800;
    /// Data-types do not propagate from an output into this (`stop_uppropagation`).
    pub const STOP_UPPROPAGATION: u16 = 0x1000;
    /// Implied, but also has a data-type that needs resolution (`has_implied_field`).
    pub const HAS_IMPLIED_FIELD: u16 = 0x2000;
}

use addl_flags as af;
use varnode_flags as vf;

/// A low-level variable: a storage location and its place in the SSA graph (`Varnode`).
///
/// The identity-bearing fields (`loc`, `size`, the written/input state and the defining op's
/// `SeqNum`) are private; they change only through
/// [`VarnodeBank`](super::varnode_bank::VarnodeBank), which keeps its sorted indexes consistent.
/// Pure attribute setters (the `set_*`/`clear_*` flag methods) are public.
#[derive(Clone, Debug)]
pub struct Varnode {
    flags: u32,
    addl: u16,
    size: i32,
    create_index: u32,
    loc: Address,
    def: Option<OpId>,
    /// `SeqNum` of `def` as of the last (re)keying; part of the bank's sort keys.
    def_seq: SeqNum,
    ty: TypeId,
    descend: Vec<OpId>,
    pub(crate) cover: Option<Cover>,
    /// The high-level variable this is a member of (`high`); set and cleared only by the
    /// [`HighBank`](super::high_variable::HighBank), which keeps the member lists consistent.
    pub(crate) high: Option<HighId>,
    /// The speculative-merge class within the high-level variable (`mergegroup`).
    pub(crate) mergegroup: i16,
    /// The symbol storage entry that maps this varnode (`mapentry`); set by the function's
    /// symbol-mapping code (D12/D13).
    pub(crate) mapentry: Option<EntryId>,
    /// The cover went dirty while the varnode was in a high-level variable, which has not been
    /// told yet. C++ `Varnode::setFlags(coverdirty)` calls `high->coverDirty()` on the spot; the
    /// bank cannot reach the `HighBank`, so the note stays here until
    /// [`HighBank::sync_cover_dirty`](super::high_variable::HighBank::sync_cover_dirty) collects it.
    high_cover_stale: bool,
    temp_type: Option<TypeId>,
    consumed: u64,
    nzm: u64,
}

impl Varnode {
    /// Construct a *free* varnode (`Varnode(s, m, dt)`).
    ///
    /// The constant and annotation attributes follow from the address space: constant space gives
    /// `CONSTANT` and a known non-zero mask equal to the value; the `fspec` and `iop` spaces give
    /// `ANNOTATION | COVERDIRTY`; everything else `COVERDIRTY`. An address in no space (the
    /// sentinel addresses) gets no flags.
    pub fn new(size: i32, loc: Address, ty: TypeId, mgr: &AddrSpaceManager) -> Varnode {
        let mut v = Varnode {
            flags: 0,
            addl: 0,
            size,
            create_index: 0,
            loc,
            def: None,
            def_seq: SeqNum::minimal(),
            ty,
            descend: Vec::new(),
            cover: None,
            high: None,
            mergegroup: 0,
            mapentry: None,
            high_cover_stale: false,
            temp_type: None,
            consumed: !0,
            nzm: !0,
        };
        if let Some(spc) = mgr.get_space(loc.space) {
            match spc.space_type() {
                SpaceType::Constant => {
                    v.flags = vf::CONSTANT;
                    v.nzm = loc.offset;
                }
                SpaceType::Fspec | SpaceType::Iop => v.flags = vf::ANNOTATION | vf::COVERDIRTY,
                _ => v.flags = vf::COVERDIRTY,
            }
        }
        v
    }

    // ---- identity ------------------------------------------------------------------------

    /// The high-level variable this is a member of (`getHigh`), if one has been built.
    pub const fn high(&self) -> Option<HighId> {
        self.high
    }
    /// The speculative-merge class within the high-level variable (`getMergeGroup`).
    pub const fn merge_group(&self) -> i16 {
        self.mergegroup
    }
    /// The symbol storage entry mapped to this varnode (`getSymbolEntry`).
    pub const fn symbol_entry(&self) -> Option<EntryId> {
        self.mapentry
    }
    /// Map the varnode to a symbol storage entry (`setSymbolEntry`, without the flag updates the
    /// symbol code applies); the owning high-level variable must be told the symbol changed
    /// ([`HighBank::symbol_dirty`](super::high_variable::HighBank::symbol_dirty)).
    pub fn set_symbol_entry(&mut self, entry: Option<EntryId>) {
        self.mapentry = entry;
    }

    /// The storage address (`getAddr`).
    pub const fn addr(&self) -> Address {
        self.loc
    }
    /// The space of the storage address (`getSpace`).
    pub const fn space(&self) -> SpaceId {
        self.loc.space
    }
    /// The offset within the space (`getOffset`).
    pub const fn offset(&self) -> u64 {
        self.loc.offset
    }
    /// Number of bytes stored (`getSize`).
    pub const fn size(&self) -> i32 {
        self.size
    }
    /// The unique one-up index assigned at creation (`getCreateIndex`).
    pub const fn create_index(&self) -> u32 {
        self.create_index
    }
    /// The defining op (`getDef`).
    pub const fn def(&self) -> Option<OpId> {
        self.def
    }
    /// The `SeqNum` of the defining op as recorded when this varnode was last keyed in the bank.
    /// Only meaningful while [`is_written`](Self::is_written).
    pub const fn def_seq(&self) -> SeqNum {
        self.def_seq
    }
    /// The data-type (`getType`).
    pub const fn ty(&self) -> TypeId {
        self.ty
    }
    /// Every op that reads this varnode, in insertion order (`beginDescend`..`endDescend`). An op
    /// reading it in two slots appears twice.
    pub fn descend(&self) -> &[OpId] {
        &self.descend
    }
    /// All the boolean attributes (`getFlags`).
    pub const fn flags(&self) -> u32 {
        self.flags
    }
    /// The additional boolean attributes (the `addlflags` field).
    pub const fn addl_flags(&self) -> u16 {
        self.addl
    }

    /// Which sorted-index class this varnode is in (input, written or free).
    pub fn def_class(&self) -> DefClass {
        DefClass::from_flags(self.flags)
    }

    /// The key of this varnode in the bank's location index (`VarnodeCompareLocDef`).
    pub fn loc_key(&self) -> LocKey {
        LocKey::of(self)
    }

    /// The key of this varnode in the bank's definition index (`VarnodeCompareDefLoc`).
    pub fn def_key(&self) -> DefKey {
        DefKey::of(self)
    }

    pub(crate) fn set_create_index(&mut self, i: u32) {
        self.create_index = i;
    }

    /// Record `op` as the defining op, whose `SeqNum` is `seq` (`Varnode::setDef`). A `None` op
    /// clears `WRITTEN`.
    pub(crate) fn set_def_raw(&mut self, op: Option<OpId>, seq: SeqNum) {
        self.def = op;
        match op {
            None => {
                self.dirty_cover();
                self.flags &= !vf::WRITTEN;
                self.def_seq = SeqNum::minimal();
            }
            Some(_) => {
                self.dirty_cover();
                self.flags |= vf::WRITTEN;
                self.def_seq = seq;
            }
        }
    }

    /// Mark as a function input (`Varnode::setInput`).
    pub(crate) fn set_input_raw(&mut self) {
        self.dirty_cover();
        self.flags |= vf::INPUT;
    }

    /// Mark the cover dirty, remembering to tell the high-level variable (`setFlags(coverdirty)`).
    pub(crate) fn dirty_cover(&mut self) {
        self.flags |= vf::COVERDIRTY;
        if self.high.is_some() {
            self.high_cover_stale = true;
        }
    }

    /// Collect the pending "the cover of my variable is stale" note.
    pub(crate) fn take_high_cover_stale(&mut self) -> bool {
        std::mem::take(&mut self.high_cover_stale)
    }

    /// Replace the data-type without any lock check or notification (the plain assignment of
    /// `Varnode::copySymbol`); the owner of the high-level variable must mark its type dirty.
    pub(crate) fn set_type_raw(&mut self, ty: TypeId) {
        self.ty = ty;
    }

    /// Raw flag access for the bank, bypassing the key-integrity guard of [`set_flags`](Self::set_flags).
    pub(crate) fn flags_mut(&mut self) -> &mut u32 {
        &mut self.flags
    }

    // ---- flags ---------------------------------------------------------------------------

    /// Set attribute bits (`setFlags`). Must not change `INPUT` or `WRITTEN`: those are index
    /// keys, owned by the bank.
    pub fn set_flags(&mut self, fl: u32) {
        debug_assert!(fl & (vf::INPUT | vf::WRITTEN) == 0, "INPUT/WRITTEN are bank-managed");
        self.flags |= fl;
        if fl & vf::COVERDIRTY != 0 {
            self.dirty_cover();
        }
    }
    /// Clear attribute bits (`clearFlags`). Must not change `INPUT` or `WRITTEN`.
    pub fn clear_flags(&mut self, fl: u32) {
        debug_assert!(fl & (vf::INPUT | vf::WRITTEN) == 0, "INPUT/WRITTEN are bank-managed");
        self.flags &= !fl;
    }

    /// Is `fl` entirely set in the flags?
    const fn all(&self, fl: u32) -> bool {
        self.flags & fl == fl
    }
    /// Is any of `fl` set in the flags?
    const fn any(&self, fl: u32) -> bool {
        self.flags & fl != 0
    }

    /// Is this an annotation (`isAnnotation`)?
    pub const fn is_annotation(&self) -> bool {
        self.any(vf::ANNOTATION)
    }
    /// Is this an implied variable (`isImplied`)?
    pub const fn is_implied(&self) -> bool {
        self.any(vf::IMPLIED)
    }
    /// Is this an explicitly printed variable (`isExplicit`)?
    pub const fn is_explicit(&self) -> bool {
        self.any(vf::EXPLICIT)
    }
    /// Is this a constant (`isConstant`)?
    pub const fn is_constant(&self) -> bool {
        self.any(vf::CONSTANT)
    }
    /// Is this free, not in SSA form (`isFree`)?
    pub const fn is_free(&self) -> bool {
        self.flags & (vf::WRITTEN | vf::INPUT) == 0
    }
    /// Is this an SSA input (`isInput`)?
    pub const fn is_input(&self) -> bool {
        self.any(vf::INPUT)
    }
    /// Is this an abnormal input to the function (`isIllegalInput`)?
    pub const fn is_illegal_input(&self) -> bool {
        self.flags & (vf::INPUT | vf::DIRECTWRITE) == vf::INPUT
    }
    /// Is this read only by INDIRECT ops (`isIndirectOnly`)?
    pub const fn is_indirect_only(&self) -> bool {
        self.any(vf::INDIRECTONLY)
    }
    /// Is the storage mapped by the loader to an external location (`isExternalRef`)?
    pub const fn is_external_ref(&self) -> bool {
        self.any(vf::EXTERNREF)
    }
    /// Will this be replaced dynamically (`hasActionProperty`)?
    pub const fn has_action_property(&self) -> bool {
        self.any(vf::READONLY | vf::VOLATIL)
    }
    /// Is this a read-only location (`isReadOnly`)?
    pub const fn is_read_only(&self) -> bool {
        self.any(vf::READONLY)
    }
    /// Is this a volatile location (`isVolatile`)?
    pub const fn is_volatile(&self) -> bool {
        self.any(vf::VOLATIL)
    }
    /// Does the location persist beyond the function (`isPersist`)?
    pub const fn is_persist(&self) -> bool {
        self.any(vf::PERSIST)
    }
    /// Is this affected by a legitimate function input (`isDirectWrite`)?
    pub const fn is_direct_write(&self) -> bool {
        self.any(vf::DIRECTWRITE)
    }
    /// Are all varnodes at this location components of the same high variable (`isAddrTied`)?
    pub const fn is_addr_tied(&self) -> bool {
        self.all(vf::ADDRTIED | vf::INSERT)
    }
    /// Is this forced into a particular storage location (`isAddrForce`)?
    pub const fn is_addr_force(&self) -> bool {
        self.any(vf::ADDRFORCE)
    }
    /// Is this exempt from dead-code removal (`isAutoLive`)?
    pub const fn is_auto_live(&self) -> bool {
        self.any(vf::ADDRFORCE | vf::AUTOLIVE_HOLD)
    }
    /// Is there a temporary hold on dead-code removal (`isAutoLiveHold`)?
    pub const fn is_auto_live_hold(&self) -> bool {
        self.any(vf::AUTOLIVE_HOLD)
    }
    /// Is there (or should there be) symbol information for this (`isMapped`)?
    pub const fn is_mapped(&self) -> bool {
        self.any(vf::MAPPED)
    }
    /// Is this value supposed to be preserved across the function (`isUnaffected`)?
    pub const fn is_unaffected(&self) -> bool {
        self.any(vf::UNAFFECTED)
    }
    /// Is this location the base point of a virtual space (`isSpacebase`)?
    pub const fn is_spacebase(&self) -> bool {
        self.any(vf::SPACEBASE)
    }
    /// Is this storage for a call's return address (`isReturnAddress`)?
    pub const fn is_return_address(&self) -> bool {
        self.any(vf::RETURN_ADDRESS)
    }
    /// Is this getting pieced together into a larger whole (`isProtoPartial`)?
    pub const fn is_proto_partial(&self) -> bool {
        self.any(vf::PROTO_PARTIAL)
    }
    /// The state of the checks of this as a constant symbol reference (`getSymbolCheck`): `0`,
    /// [`addl_flags::SYMCHECK_INCOMPLETE`] or [`addl_flags::SYMCHECK_COMPLETE`].
    pub const fn get_symbol_check(&self) -> u16 {
        self.addl & af::SYMCHECK_COMPLETE
    }
    /// Does this flow to or from a known pointer (`isPtrFlow`)?
    pub const fn is_ptr_flow(&self) -> bool {
        self.addl & af::PTRFLOW != 0
    }
    /// Is this used specifically to track stack pointer values (`isSpacebasePlaceholder`)?
    pub const fn is_spacebase_placeholder(&self) -> bool {
        self.addl & af::SPACEBASE_PLACEHOLDER != 0
    }
    /// Are there (not) any local pointers that might affect this (`hasNoLocalAlias`)?
    pub const fn has_no_local_alias(&self) -> bool {
        self.any(vf::NOLOCALALIAS)
    }
    /// Has this been visited by the current algorithm (`isMark`)?
    pub const fn is_mark(&self) -> bool {
        self.any(vf::MARK)
    }
    /// Is this being traced by the heritage algorithm (`isActiveHeritage`)?
    pub const fn is_active_heritage(&self) -> bool {
        self.addl & af::ACTIVEHERITAGE != 0
    }
    /// Was this produced by an explicit STORE (`isStackStore`)?
    pub const fn is_stack_store(&self) -> bool {
        self.addl & af::STACK_STORE != 0
    }
    /// Is this always an input, even if unused (`isLockedInput`)?
    pub const fn is_locked_input(&self) -> bool {
        self.addl & af::LOCKED_INPUT != 0
    }
    /// Is data-type propagation into this stopped (`stopsUpPropagation`)?
    pub const fn stops_up_propagation(&self) -> bool {
        self.addl & af::STOP_UPPROPAGATION != 0
    }
    /// Does this have an implied field (`hasImpliedField`)?
    pub const fn has_implied_field(&self) -> bool {
        self.addl & af::HAS_IMPLIED_FIELD != 0
    }
    /// Is this just a placeholder representing INDIRECT creation (`isIndirectZero`)?
    pub const fn is_indirect_zero(&self) -> bool {
        self.all(vf::INDIRECT_CREATION | vf::CONSTANT)
    }
    /// Is this created indirectly by a CALL (`isExtraOut`)?
    pub const fn is_extra_out(&self) -> bool {
        self.flags & (vf::INDIRECT_CREATION | vf::ADDRTIED) == vf::INDIRECT_CREATION
    }
    /// Is this the low part of a double precision value (`isPrecisLo`)?
    pub const fn is_precis_lo(&self) -> bool {
        self.any(vf::PRECISLO)
    }
    /// Is this the high part of a double precision value (`isPrecisHi`)?
    pub const fn is_precis_hi(&self) -> bool {
        self.any(vf::PRECISHI)
    }
    /// Does this get copied as a side-effect (`isIncidentalCopy`)?
    pub const fn is_incidental_copy(&self) -> bool {
        self.any(vf::INCIDENTAL_COPY)
    }
    /// Is this (not) a true write location when calculating SSA form (`isWriteMask`)?
    pub const fn is_write_mask(&self) -> bool {
        self.addl & af::WRITEMASK != 0
    }
    /// Must this be printed as unsigned (`isUnsignedPrint`)?
    pub const fn is_unsigned_print(&self) -> bool {
        self.addl & af::UNSIGNEDPRINT != 0
    }
    /// Must this be printed as a long token (`isLongPrint`)?
    pub const fn is_long_print(&self) -> bool {
        self.addl & af::LONGPRINT != 0
    }
    /// Does this have a defining write operation (`isWritten`)?
    pub const fn is_written(&self) -> bool {
        self.any(vf::WRITTEN)
    }
    /// Does this have cover information (`hasCover`)?
    pub const fn has_cover(&self) -> bool {
        self.flags & (vf::CONSTANT | vf::ANNOTATION | vf::INSERT) == vf::INSERT
    }
    /// Does nothing read this (`hasNoDescend`)?
    pub fn has_no_descend(&self) -> bool {
        self.descend.is_empty()
    }
    /// Is this a constant with value `val` (`constantMatch`)?
    pub const fn constant_match(&self, val: u64) -> bool {
        self.is_constant() && self.loc.offset == val
    }
    /// Is this linked into the SSA tree (`isHeritageKnown`)?
    pub const fn is_heritage_known(&self) -> bool {
        self.any(vf::INSERT | vf::CONSTANT | vf::ANNOTATION)
    }
    /// Does this have a locked data-type (`isTypeLock`)?
    pub const fn is_type_lock(&self) -> bool {
        self.any(vf::TYPELOCK)
    }
    /// Does this have a locked name (`isNameLock`)?
    pub const fn is_name_lock(&self) -> bool {
        self.any(vf::NAMELOCK)
    }

    /// Mark as being linked into the SSA tree (`setActiveHeritage`).
    pub fn set_active_heritage(&mut self) {
        self.addl |= af::ACTIVEHERITAGE;
    }
    /// Clear the active heritage mark (`clearActiveHeritage`).
    pub fn clear_active_heritage(&mut self) {
        self.addl &= !af::ACTIVEHERITAGE;
    }
    /// Mark for breadcrumb algorithms (`setMark`).
    pub fn set_mark(&mut self) {
        self.flags |= vf::MARK;
    }
    /// Clear the mark (`clearMark`).
    pub fn clear_mark(&mut self) {
        self.flags &= !vf::MARK;
    }
    /// Mark as directly affected by a legal input (`setDirectWrite`).
    pub fn set_direct_write(&mut self) {
        self.flags |= vf::DIRECTWRITE;
    }
    /// Clear the direct-write mark (`clearDirectWrite`).
    pub fn clear_direct_write(&mut self) {
        self.flags &= !vf::DIRECTWRITE;
    }
    /// Mark as forcing a value into this storage location (`setAddrForce`).
    pub fn set_addr_force(&mut self) {
        self.flags |= vf::ADDRFORCE;
    }
    /// Clear the forcing attribute (`clearAddrForce`).
    pub fn clear_addr_force(&mut self) {
        self.flags &= !vf::ADDRFORCE;
    }
    /// Mark as an implied variable (`setImplied`).
    pub fn set_implied(&mut self) {
        self.flags |= vf::IMPLIED;
    }
    /// Clear the implied mark (`clearImplied`).
    pub fn clear_implied(&mut self) {
        self.flags &= !vf::IMPLIED;
    }
    /// Mark as an explicit variable (`setExplicit`).
    pub fn set_explicit(&mut self) {
        self.flags |= vf::EXPLICIT;
    }
    /// Clear the explicit mark (`clearExplicit`).
    pub fn clear_explicit(&mut self) {
        self.flags &= !vf::EXPLICIT;
    }
    /// Mark as a return address location (`setReturnAddress`).
    pub fn set_return_address(&mut self) {
        self.flags |= vf::RETURN_ADDRESS;
    }
    /// Clear the return address attribute (`clearReturnAddress`).
    pub fn clear_return_address(&mut self) {
        self.flags &= !vf::RETURN_ADDRESS;
    }
    /// Set the state of the checks for a constant symbol reference (`setSymbolCheck`); only the
    /// two symbol-check bits of `val` are used.
    pub fn set_symbol_check(&mut self, val: u16) {
        self.addl = (self.addl & !af::SYMCHECK_COMPLETE) | (val & af::SYMCHECK_COMPLETE);
    }
    /// Mark as flowing to or from a pointer (`setPtrFlow`).
    pub fn set_ptr_flow(&mut self) {
        self.addl |= af::PTRFLOW;
    }
    /// Clear the pointer flow mark (`clearPtrFlow`).
    pub fn clear_ptr_flow(&mut self) {
        self.addl &= !af::PTRFLOW;
    }
    /// Mark as a stack pointer tracking placeholder (`setSpacebasePlaceholder`).
    pub fn set_spacebase_placeholder(&mut self) {
        self.addl |= af::SPACEBASE_PLACEHOLDER;
    }
    /// Clear the stack pointer tracking mark (`clearSpacebasePlaceholder`).
    pub fn clear_spacebase_placeholder(&mut self) {
        self.addl &= !af::SPACEBASE_PLACEHOLDER;
    }
    /// Mark as the low portion of a double precision value (`setPrecisLo`).
    pub fn set_precis_lo(&mut self) {
        self.flags |= vf::PRECISLO;
    }
    /// Clear the double precision low mark (`clearPrecisLo`).
    pub fn clear_precis_lo(&mut self) {
        self.flags &= !vf::PRECISLO;
    }
    /// Mark as the high portion of a double precision value (`setPrecisHi`).
    pub fn set_precis_hi(&mut self) {
        self.flags |= vf::PRECISHI;
    }
    /// Clear the double precision high mark (`clearPrecisHi`).
    pub fn clear_precis_hi(&mut self) {
        self.flags &= !vf::PRECISHI;
    }
    /// Mark as not a true write when computing SSA form (`setWriteMask`).
    pub fn set_write_mask(&mut self) {
        self.addl |= af::WRITEMASK;
    }
    /// Clear the write-mask mark (`clearWriteMask`).
    pub fn clear_write_mask(&mut self) {
        self.addl &= !af::WRITEMASK;
    }
    /// Place a temporary hold on dead-code removal (`setAutoLiveHold`).
    pub fn set_auto_live_hold(&mut self) {
        self.flags |= vf::AUTOLIVE_HOLD;
    }
    /// Clear the dead-code removal hold (`clearAutoLiveHold`).
    pub fn clear_auto_live_hold(&mut self) {
        self.flags &= !vf::AUTOLIVE_HOLD;
    }
    /// Mark as getting pieced into a larger structure (`setProtoPartial`).
    pub fn set_proto_partial(&mut self) {
        self.flags |= vf::PROTO_PARTIAL;
    }
    /// Clear the proto-partial mark (`clearProtoPartial`).
    pub fn clear_proto_partial(&mut self) {
        self.flags &= !vf::PROTO_PARTIAL;
    }
    /// Force printing as unsigned (`setUnsignedPrint`).
    pub fn set_unsigned_print(&mut self) {
        self.addl |= af::UNSIGNEDPRINT;
    }
    /// Force printing as a long token (`setLongPrint`).
    pub fn set_long_print(&mut self) {
        self.addl |= af::LONGPRINT;
    }
    /// Stop up-propagation through this (`setStopUpPropagation`).
    pub fn set_stop_up_propagation(&mut self) {
        self.addl |= af::STOP_UPPROPAGATION;
    }
    /// Allow up-propagation through this again (`clearStopUpPropagation`).
    pub fn clear_stop_up_propagation(&mut self) {
        self.addl &= !af::STOP_UPPROPAGATION;
    }
    /// Mark as having an implied field (`setImpliedField`).
    pub fn set_implied_field(&mut self) {
        self.addl |= af::HAS_IMPLIED_FIELD;
    }
    /// Mark as produced by an explicit STORE (`setStackStore`).
    pub fn set_stack_store(&mut self) {
        self.addl |= af::STACK_STORE;
    }
    /// Mark as an existing input even if unused (`setLockedInput`).
    pub fn set_locked_input(&mut self) {
        self.addl |= af::LOCKED_INPUT;
    }
    /// Mark as unaffected (`setUnaffected`).
    pub fn set_unaffected(&mut self) {
        self.flags |= vf::UNAFFECTED;
    }

    // ---- dataflow bookkeeping ------------------------------------------------------------

    /// Mask of consumed bits (`getConsume`).
    pub const fn consume(&self) -> u64 {
        self.consumed
    }
    /// Set the mask of consumed bits (`setConsume`).
    pub fn set_consume(&mut self, val: u64) {
        self.consumed = val;
    }
    /// Mask of bits that may be non-zero (`getNZMask`).
    pub const fn nz_mask(&self) -> u64 {
        self.nzm
    }
    /// Set the non-zero mask (written directly by the `nzm` analysis).
    pub fn set_nz_mask(&mut self, val: u64) {
        self.nzm = val;
    }
    /// Is this in the consume worklist (`isConsumeList`)?
    pub const fn is_consume_list(&self) -> bool {
        self.addl & af::LISCONSUME != 0
    }
    /// Is the consume marker vacuous (`isConsumeVacuous`)?
    pub const fn is_consume_vacuous(&self) -> bool {
        self.addl & af::VACCONSUME != 0
    }
    /// Mark as in the consume worklist (`setConsumeList`).
    pub fn set_consume_list(&mut self) {
        self.addl |= af::LISCONSUME;
    }
    /// Mark the consume as vacuous (`setConsumeVacuous`).
    pub fn set_consume_vacuous(&mut self) {
        self.addl |= af::VACCONSUME;
    }
    /// Clear the worklist marker (`clearConsumeList`).
    pub fn clear_consume_list(&mut self) {
        self.addl &= !af::LISCONSUME;
    }
    /// Clear the vacuous marker (`clearConsumeVacuous`).
    pub fn clear_consume_vacuous(&mut self) {
        self.addl &= !af::VACCONSUME;
    }
    /// The temporary data-type of the type propagation algorithm (`getTempType`).
    pub const fn temp_type(&self) -> Option<TypeId> {
        self.temp_type
    }
    /// Set the temporary data-type (`setTempType`).
    pub fn set_temp_type(&mut self, t: Option<TypeId>) {
        self.temp_type = t;
    }

    /// Set the data-type unless it is locked (`updateType(ct)`); returns whether it changed.
    ///
    /// The `HighVariable::typeDirty` notification of the C++ method is D11b's hook.
    pub fn update_type(&mut self, ct: TypeId) -> bool {
        if self.ty == ct || self.is_type_lock() {
            return false;
        }
        self.ty = ct;
        true
    }

    /// Change the data-type and lock state subject to restrictions (`updateType(ct, lock,
    /// override)`): an `unknown` type is never locked, a lock is kept unless `override`, and an
    /// identical type and lock state is no change. Returns whether anything changed.
    pub fn update_type_locked(
        &mut self,
        ct: TypeId,
        mut lock: bool,
        override_lock: bool,
        types: &TypeFactory,
    ) -> bool {
        if types.get(ct).metatype() == Metatype::Unknown {
            lock = false;
        }
        if self.is_type_lock() && !override_lock {
            return false;
        }
        if self.ty == ct && self.is_type_lock() == lock {
            return false;
        }
        self.flags &= !vf::TYPELOCK;
        if lock {
            self.flags |= vf::TYPELOCK;
        }
        self.ty = ct;
        true
    }

    // ---- descendants & cover -------------------------------------------------------------

    /// The unique op reading this varnode, or `None` if there are zero or more than one
    /// (`loneDescend`).
    pub fn lone_descend(&self) -> Option<OpId> {
        match self.descend.as_slice() {
            [op] => Some(*op),
            _ => None,
        }
    }

    /// Add a reading op and set the cover dirty (`addDescend`).
    ///
    /// # Errors
    /// A free varnode (other than a spacebase) may have at most one descendant.
    pub fn add_descend(&mut self, op: OpId) -> CoreResult<()> {
        if self.is_free() && !self.is_spacebase() && !self.descend.is_empty() {
            return Err(CoreError::low("Free varnode has multiple descendants"));
        }
        self.descend.push(op);
        self.dirty_cover();
        Ok(())
    }

    /// Remove one occurrence of a reading op and set the cover dirty (`eraseDescend`). Returns
    /// whether the op was present (C++ would run off the end of the list).
    pub fn erase_descend(&mut self, op: OpId) -> bool {
        match self.descend.iter().position(|&o| o == op) {
            Some(i) => {
                self.descend.remove(i);
                self.dirty_cover();
                true
            }
            None => false,
        }
    }

    /// Drop all reading ops (`destroyDescend`).
    pub fn destroy_descend(&mut self) {
        self.descend.clear();
    }

    /// Turn on a fresh, dirty cover if this varnode can have one (`calcCover`).
    pub fn calc_cover(&mut self) {
        if self.has_cover() {
            self.cover = Some(Cover::new());
            self.dirty_cover();
        }
    }

    /// Turn off the cover (`clearCover`).
    pub fn clear_cover(&mut self) {
        self.cover = None;
    }

    /// The cover as last computed, without refreshing it. Use
    /// [`VarnodeBank::cover`] to rebuild a dirty one first.
    pub fn cover_raw(&self) -> Option<&Cover> {
        self.cover.as_ref()
    }

    // ---- ordering ------------------------------------------------------------------------

    /// `Varnode::operator<`: by location, size, then input before written before free, then the
    /// defining op's `SeqNum`. Two frees compare equal.
    pub fn compare(&self, op2: &Varnode) -> std::cmp::Ordering {
        let mut a = self.loc_key();
        let mut b = op2.loc_key();
        a.create_index = 0;
        b.create_index = 0;
        a.cmp(&b)
    }

    /// `Varnode::operator==`: same location, size and defining op `SeqNum` (or both input, or both
    /// free).
    pub fn same_value(&self, op2: &Varnode) -> bool {
        self.compare(op2) == std::cmp::Ordering::Equal
    }

    /// Print the name of the register at the varnode's location, or a shortcut character and the
    /// offset (`printRawNoMarkup`). Returns the *expected* size of the identifier it printed, so
    /// callers can mark a size that differs.
    ///
    /// # Errors
    /// The register lookup names a register it cannot locate, or writing fails.
    pub fn print_raw_no_markup(
        &self,
        mgr: &AddrSpaceManager,
        regs: &dyn RegisterLookup,
        w: &mut dyn fmt::Write,
    ) -> CoreResult<i32> {
        let werr = |_| CoreError::low("Failed to write a varnode");
        match regs.get_register_name(self.loc.space, self.loc.offset, self.size) {
            Some(name) if !name.is_empty() => {
                let point = regs
                    .get_register(&name)
                    .ok_or_else(|| CoreError::low(format!("Unknown register {name}")))?;
                let off = self.loc.offset.wrapping_sub(point.offset);
                w.write_str(&name).map_err(werr)?;
                if off != 0 {
                    write!(w, "+{off}").map_err(werr)?;
                }
                Ok(point.size as i32)
            }
            _ => {
                w.write_char(self.loc.shortcut(mgr)).map_err(werr)?;
                let expect = mgr.default_size()? as i32;
                self.loc.print_raw(mgr, w).map_err(werr)?;
                Ok(expect)
            }
        }
    }

    /// Print textual information about the varnode with enough size and attribute information to
    /// identify it within a text SSA listing: `(i)` for an input, the defining op's `SeqNum` in
    /// parentheses for a written varnode, `(free)` for one not in the tree (`printRaw`).
    ///
    /// # Errors
    /// As [`Varnode::print_raw_no_markup`].
    pub fn print_raw(
        &self,
        mgr: &AddrSpaceManager,
        regs: &dyn RegisterLookup,
        w: &mut dyn fmt::Write,
    ) -> CoreResult<()> {
        let werr = |_| CoreError::low("Failed to write a varnode");
        let expect = self.print_raw_no_markup(mgr, regs, w)?;
        if expect != self.size {
            write!(w, ":{}", self.size).map_err(werr)?;
        }
        if self.is_input() {
            w.write_str("(i)").map_err(werr)?;
        }
        if self.is_written() {
            w.write_char('(').map_err(werr)?;
            self.def_seq.print(mgr, w).map_err(werr)?;
            w.write_char(')').map_err(werr)?;
        }
        if self.flags & (varnode_flags::INSERT | varnode_flags::CONSTANT) == 0 {
            w.write_str("(free)").map_err(werr)?;
        }
        Ok(())
    }

    /// Compare term order of two varnodes, used to order operands of commutative ops
    /// (`termOrder`): -1 if this comes before `op`, 1 if after, else 0.
    pub fn term_order(this: VarnodeId, op: VarnodeId, bank: &VarnodeBank, ops: &impl OpView) -> i32 {
        let (mut vn, mut other) = (this, op);
        if bank[vn].is_constant() {
            if !bank[other].is_constant() {
                return 1;
            }
        } else {
            if bank[other].is_constant() {
                return -1;
            }
            let strip = |v: VarnodeId| -> VarnodeId {
                if let Some(def) = bank[v].def().filter(|_| bank[v].is_written()) {
                    if ops.code(def) == OpCode::CpuiIntMult {
                        if let (Some(in1), Some(in0)) = (ops.input(def, 1), ops.input(def, 0)) {
                            if bank[in1].is_constant() {
                                return in0;
                            }
                        }
                    }
                }
                v
            };
            vn = strip(vn);
            other = strip(other);
            if bank[vn].addr() < bank[other].addr() {
                return -1;
            }
            if bank[other].addr() < bank[vn].addr() {
                return 1;
            }
        }
        0
    }

    // ---- storage geometry ----------------------------------------------------------------

    /// Characterize where `op`'s start falls relative to this varnode (`contains`): -1 if `op`
    /// starts before this, 0 if `op` is entirely inside, 1 if it starts inside but extends past,
    /// 2 if it starts after this ends, 3 if they are in non-comparable spaces.
    pub fn contains(&self, op: &Varnode, mgr: &AddrSpaceManager) -> i32 {
        if self.loc.space != op.loc.space {
            return 3;
        }
        if mgr.space(self.loc.space).space_type() == SpaceType::Constant {
            return 3;
        }
        let a = self.loc.offset;
        let b = op.loc.offset;
        if b < a {
            return -1;
        }
        if b >= a.wrapping_add(self.size as u64) {
            return 2;
        }
        if b.wrapping_add(op.size as u64) > a.wrapping_add(self.size as u64) {
            return 1;
        }
        0
    }

    /// Do the storage locations of the two varnodes intersect (`intersects(Varnode)`)?
    pub fn intersects(&self, op: &Varnode, mgr: &AddrSpaceManager) -> bool {
        self.intersects_range(&op.loc, op.size, mgr)
    }

    /// Does this intersect the address range (`intersects(Address, int4)`)?
    pub fn intersects_range(&self, op2loc: &Address, op2size: i32, mgr: &AddrSpaceManager) -> bool {
        if self.loc.space != op2loc.space {
            return false;
        }
        if mgr.space(self.loc.space).space_type() == SpaceType::Constant {
            return false;
        }
        let a = self.loc.offset;
        let b = op2loc.offset;
        if b < a {
            return a < b.wrapping_add(op2size as u64);
        }
        b < a.wrapping_add(self.size as u64)
    }

    /// 0 for no overlap, 1 for partial overlap, 2 for identical storage (`characterizeOverlap`).
    pub fn characterize_overlap(&self, op: &Varnode) -> i32 {
        if self.loc.space != op.loc.space {
            return 0;
        }
        if self.loc.offset == op.loc.offset {
            return if self.size == op.size { 2 } else { 1 };
        }
        if self.loc.offset < op.loc.offset {
            let thisright = self.loc.offset.wrapping_add((self.size - 1) as u64);
            return if thisright < op.loc.offset { 0 } else { 1 };
        }
        let opright = op.loc.offset.wrapping_add((op.size - 1) as u64);
        if opright < self.loc.offset {
            0
        } else {
            1
        }
    }

    /// Where the least significant byte of this occurs in `op` (`overlap(Varnode)`): `Some(0)` if
    /// it overlaps op's least significant byte, `Some(1)` the second, and so on.
    pub fn overlap(&self, op: &Varnode, mgr: &AddrSpaceManager) -> Option<i32> {
        self.overlap_range(&op.loc, op.size, mgr)
    }

    /// As [`overlap`](Self::overlap) against an address range (`overlap(Address, int4)`).
    pub fn overlap_range(&self, op2loc: &Address, op2size: i32, mgr: &AddrSpaceManager) -> Option<i32> {
        if !self.loc.is_big_endian(mgr) {
            self.loc.overlap(mgr, 0, op2loc, op2size)
        } else {
            self.loc
                .overlap(mgr, self.size - 1, op2loc, op2size)
                .map(|over| op2size - 1 - over)
        }
    }

    /// As [`overlap`](Self::overlap) where `op` may be in the `join` space (`overlapJoin`): the
    /// result accounts for the position of the piece within the whole join.
    ///
    /// # Errors
    /// Fails for a join address with no record.
    pub fn overlap_join(&self, op: &Varnode, mgr: &AddrSpaceManager) -> CoreResult<Option<i32>> {
        if !self.loc.is_big_endian(mgr) {
            self.loc.overlap_join(mgr, 0, &op.loc, op.size)
        } else {
            Ok(self
                .loc
                .overlap_join(mgr, self.size - 1, &op.loc, op.size)?
                .map(|over| op.size - 1 - over))
        }
    }

    /// The address space encoded in this constant varnode of a LOAD/STORE (`getSpaceFromConst`).
    pub fn space_from_const(&self) -> SpaceId {
        SpaceId(self.loc.offset as u8)
    }

    // ---- value helpers needing ops -------------------------------------------------------

    /// If this is a constant, or is extended (`INT_ZEXT`, `INT_SEXT`, `PIECE`) from constants, the
    /// 128-bit value as `[low, high]` (`isConstantExtended`).
    pub fn constant_extended(this: VarnodeId, bank: &VarnodeBank, ops: &impl OpView) -> Option<[u64; 2]> {
        let v = &bank[this];
        if v.is_constant() {
            return Some([v.offset(), 0]);
        }
        if !v.is_written() || v.size <= 8 || v.size > 16 {
            return None;
        }
        let def = v.def()?;
        match ops.code(def) {
            OpCode::CpuiIntZext => {
                let vn0 = &bank[ops.input(def, 0)?];
                vn0.is_constant().then(|| [vn0.offset(), 0])
            }
            OpCode::CpuiIntSext => {
                let vn0 = &bank[ops.input(def, 0)?];
                if !vn0.is_constant() {
                    return None;
                }
                let mut lo = vn0.offset();
                if vn0.size < 8 {
                    lo = sign_extend_sized(lo, vn0.size, v.size);
                }
                let hi = if signbit_negative(lo, 8) { u64::MAX } else { 0 };
                Some([lo, hi])
            }
            OpCode::CpuiPiece => {
                let vnlo = &bank[ops.input(def, 1)?];
                if !vnlo.is_constant() {
                    return None;
                }
                let mut lo = vnlo.offset();
                let vnhi = &bank[ops.input(def, 0)?];
                if !vnhi.is_constant() {
                    return None;
                }
                let mut hi = vnhi.offset();
                if vnlo.size == 8 {
                    return Some([lo, hi]);
                }
                lo |= hi.wrapping_shl(8 * vnlo.size as u32);
                hi = hi.wrapping_shr(8 * (8 - vnlo.size) as u32);
                Some([lo, hi])
            }
            _ => None,
        }
    }

    /// Will this varnode ultimately collapse to a constant (`isEventualConstant`)? It must be a
    /// constant, a copy/extension of one, arithmetic or logic on such (to `max_binary` levels), or
    /// a chain of at most `max_load` LOADs from one.
    pub fn is_eventual_constant(
        this: VarnodeId,
        mut max_binary: i32,
        mut max_load: i32,
        bank: &VarnodeBank,
        ops: &impl OpView,
    ) -> bool {
        let mut cur = this;
        while !bank[cur].is_constant() {
            if !bank[cur].is_written() {
                return false;
            }
            let Some(op) = bank[cur].def() else { return false };
            let (Some(in0), in1) = (ops.input(op, 0), ops.input(op, 1)) else {
                return false;
            };
            match ops.code(op) {
                OpCode::CpuiLoad => {
                    if max_load == 0 {
                        return false;
                    }
                    max_load -= 1;
                    let Some(next) = in1 else { return false };
                    cur = next;
                }
                OpCode::CpuiIntAdd
                | OpCode::CpuiIntSub
                | OpCode::CpuiIntXor
                | OpCode::CpuiIntOr
                | OpCode::CpuiIntAnd => {
                    if max_binary == 0 {
                        return false;
                    }
                    let Some(in1) = in1 else { return false };
                    if !Self::is_eventual_constant(in0, max_binary - 1, max_load, bank, ops) {
                        return false;
                    }
                    return Self::is_eventual_constant(in1, max_binary - 1, max_load, bank, ops);
                }
                OpCode::CpuiIntZext | OpCode::CpuiIntSext | OpCode::CpuiCopy => cur = in0,
                OpCode::CpuiIntLeft | OpCode::CpuiIntRight | OpCode::CpuiIntSright | OpCode::CpuiIntMult => {
                    match in1 {
                        Some(i1) if bank[i1].is_constant() => cur = in0,
                        _ => return false,
                    }
                }
                _ => return false,
            }
        }
        true
    }

    /// Does this hold a formal boolean value (`isBooleanValue`)? True if produced by an op with a
    /// boolean output, or (when `use_annotation`) an input locked to a 1-byte boolean data-type.
    pub fn is_boolean_value(this: VarnodeId, use_annotation: bool, bank: &VarnodeBank, ops: &impl OpView, types: &TypeFactory) -> bool {
        let v = &bank[this];
        if let (true, Some(def)) = (v.is_written(), v.def()) {
            return ops.is_calculated_bool(def);
        }
        if !use_annotation {
            return false;
        }
        v.flags & (vf::INPUT | vf::TYPELOCK) == (vf::INPUT | vf::TYPELOCK)
            && v.size == 1
            && types.get(v.ty).metatype() == Metatype::Bool
    }

    /// Can the upper bytes be proven zero, with at most `base_size` low bytes non-zero
    /// (`isZeroExtended`)?
    pub fn is_zero_extended(this: VarnodeId, base_size: i32, bank: &VarnodeBank, ops: &impl OpView) -> bool {
        let v = &bank[this];
        if base_size >= v.size {
            return false;
        }
        if v.size > 8 {
            let Some(def) = v.def().filter(|_| v.is_written()) else {
                return false;
            };
            if ops.code(def) != OpCode::CpuiIntZext {
                return false;
            }
            return ops
                .input(def, 0)
                .map_or(false, |i0| bank[i0].size <= base_size);
        }
        v.nzm.checked_shr(8 * base_size as u32).unwrap_or(0) == 0
    }
}
