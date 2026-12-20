//! The per-function state of the decompiler (`funcdata.hh`, `funcdata.cc`, `funcdata_varnode.cc`).
//!
//! A [`Funcdata`] owns everything the analysis of one function works on: the varnodes and ops
//! ([`FuncGraph`]), the basic blocks, the high-level variables ([`HighBank`]), the prototype, the
//! call specifications, the local scope id and the union-resolution cache. Transforms take
//! `(&mut Funcdata, ids)` and collect the ids they need before mutating (see
//! `docs/decompiler-shapes.md`, D5/D13).
//!
//! # The environment parameter
//!
//! `Funcdata` holds no pointer to the architecture, the symbol table or the data-types (C++
//! `glb`). A method that needs them takes **one** `env` parameter: [`FuncEnv`] (read only) or
//! [`FuncEnvMut`] (anything that can create a data-type, symbol or join record). Both are the D10
//! bundles of `&Architecture`, `&Database` and `&TypeFactory`.
//!
//! # Layout
//!
//! | module | C++ | contents |
//! |---|---|---|
//! | `mod.rs` | `funcdata.hh/.cc` | [`Funcdata`], flags, call specs, warnings, processing state |
//! | `varnodes` | `funcdata_varnode.cc` | varnode creation, search, destruction, input varnodes |
//! | `symbols` | `funcdata_varnode.cc` | `HighVariable` assignment, symbol linking and syncing, dynamic mapping, globals |
//! | `analysis` | `funcdata_varnode.cc`, `funcdata.hh` | nz-mask, indirect-only, read-only, [`AncestorRealistic`], [`TraverseNode`] |
//! | `spacebase` | `funcdata.cc` | spacebase registers and constants |
//! | `proto_glue` | `funcdata.cc`, `varmap.cc`, `override.cc` | extrapop, the input trial loop, recommendations, overrides |
//! | `union_map` | `funcdata.cc` | `applyUnionFacet` (the cache itself is DY's `UnionResolutionCache`) |
//! | `ops` | `funcdata_op.cc` | the op primitives D13's files call |
//! | `op_edit` | `funcdata_op.cc` | the rest of the op primitives, stack references, `INDIRECT` creation, flow overrides, op-bank views |
//! | `op_rewrite` | `funcdata_op.cc` | `replaceLessequal`, in-place flips, `buildCopyTemp`, CSE, `moveRespectingCover` |
//! | `blocks` | `funcdata_block.cc` | block and branch removal, node split/join, splice, `structureReset`, `forceGoto` |
//! | `clone_ops` | `funcdata_block.cc` | `CloneBlockOps` |
//! | `heritage` | `funcdata.hh`, `override.cc`, `fspec.cc` | the heritage forwarders, `abortSpacebaseRelative`, the guard views |
//! | `jumptables` | `funcdata.hh`, `funcdata.cc`, `funcdata_block.cc` | the jump tables: the list, `recoverJumpTable`, `stageJumpTable`, `earlyJumpTableFail`, `encode/decodeJumpTable` |
//! | `inject` | `funcdata.cc`, `funcdata_varnode.cc`, `userop.cc` | `doLiveInject`, `replaceVolatile`, `SegmentOp::unify` |
//! | `print` | `funcdata.cc` | `printRaw`, `printVarnodeTree`, `printLocalRange` |
//! | `codec` | `funcdata.cc` | `encode`/`decode` of the function |
//! | `type_context` | `typeop.cc` | [`FuncOpContext`], the [`TypeOpContext`](crate::decompiler::core::typeop::TypeOpContext) of a function |

mod analysis;
mod call_params;
mod blocks;
mod clone_ops;
mod codec;
mod heritage;
mod indirect_collapse;
mod inject;
mod merge;
mod jumptables;
mod op_edit;
mod op_rewrite;
mod ops;
mod print;
mod proto_glue;
mod spacebase;
mod structure_edits;
mod symbols;
mod type_context;
mod union_map;
mod varnodes;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use slotmap::SlotMap;

use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::arch::UniqueLayout;
use crate::decompiler::core::database::{FuncId, Override, Scope, ScopeId, SymbolId};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::heritage::Heritage;
use crate::decompiler::core::merge::Merge;
use crate::decompiler::core::jumptable::JumpTable;
use crate::decompiler::core::fspec::{
    call_spec_from_fspec_offset, CallSpecId, FuncCallSpecs, FuncProto, ParamActive, ProtoEnv, ProtoEnvMut,
};
use crate::decompiler::core::ir::high_variable::HighBank;
use crate::decompiler::core::ir::{BlockId, BlockKind, FuncGraph, OpId, UnionResolutionCache, VarnodeId};
use crate::decompiler::core::space::{SpaceId, SpaceType};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::transform::LanedRegister;

pub use analysis::AncestorRealistic;
pub use call_params::NewInputs;
pub use clone_ops::CloneBlockOps;
pub use jumptables::JumpRecovery;
pub use structure_edits::FuncEdits;
pub use type_context::FuncOpContext;

/// What a [`Funcdata`] method reads of the architecture, symbol table and data-types.
pub type FuncEnv<'e, 'a> = ProtoEnv<'e, 'a>;

/// What a [`Funcdata`] method changes in the architecture, symbol table and data-types.
pub type FuncEnvMut<'e, 'a> = ProtoEnvMut<'e, 'a>;

/// The `Funcdata::flags` bits (the anonymous enum of `funcdata.hh`).
pub mod func_flags {
    /// Varnodes have `HighVariable`s assigned.
    pub const HIGHLEVEL_ON: u32 = 1;
    /// Basic blocks have been generated.
    pub const BLOCKS_GENERATED: u32 = 2;
    /// At least one basic block is currently unreachable.
    pub const BLOCKS_UNREACHABLE: u32 = 4;
    /// Processing has started.
    pub const PROCESSING_STARTED: u32 = 8;
    /// Processing completed.
    pub const PROCESSING_COMPLETE: u32 = 0x10;
    /// Data-type analysis will be performed.
    pub const TYPERECOVERY_ON: u32 = 0x20;
    /// Data-type recovery has started.
    pub const TYPERECOVERY_START: u32 = 0x40;
    /// There is no code available for this function.
    pub const NO_CODE: u32 = 0x80;
    /// This object is dedicated to jump-table recovery.
    pub const JUMPTABLERECOVERY_ON: u32 = 0x100;
    /// Do not try to recover jump-tables, always truncate.
    pub const JUMPTABLERECOVERY_DONT: u32 = 0x200;
    /// Analysis must be restarted (because of new override information).
    pub const RESTART_PENDING: u32 = 0x400;
    /// The function contains unimplemented instructions.
    pub const UNIMPLEMENTED_PRESENT: u32 = 0x800;
    /// The function flowed into bad data.
    pub const BADDATA_PRESENT: u32 = 0x1000;
    /// Double precision recovery is being performed.
    pub const DOUBLE_PRECIS_ON: u32 = 0x2000;
    /// Data-type propagation reached its maximum number of passes.
    pub const TYPERECOVERY_EXCEEDED: u32 = 0x4000;
    /// Normalization will be performed.
    pub const NORMALIZATION_ON: u32 = 0x8000;
}

use func_flags as ff;

/// A warning attached to a function (`Funcdata::warning` and `warningHeader`): a comment of the
/// body at `addr`, or of the function header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuncWarning {
    /// Is this a header warning (`Comment::warningheader`) rather than a body warning?
    pub header: bool,
    /// The address the comment is attached to (the function entry for a header warning).
    pub addr: Address,
    /// The full text, including the `WARNING: ` prefix.
    pub text: String,
}

/// Container for the data structures associated with a single function (`Funcdata`).
///
/// See the module documentation for the ownership model and `docs/decompiler-shapes.md` (D13).
#[derive(Debug)]
pub struct Funcdata {
    id: FuncId,
    flags: u32,
    clean_up_index: u32,
    high_level_index: u32,
    cast_phase_index: u32,
    min_laned_size: i32,
    size: i32,
    function_symbol: Option<SymbolId>,
    name: String,
    display_name: String,
    baseaddr: Address,
    funcp: FuncProto,
    localmap: Option<ScopeId>,
    uniq_space: SpaceId,
    uniq_base: u64,
    /// The varnodes, ops and basic blocks (`vbank`, `obank`, `bblocks`).
    pub graph: FuncGraph,
    sblocks: BlockId,
    /// The high-level variables, pieces and groups.
    pub highs: HighBank,
    calls: SlotMap<CallSpecId, FuncCallSpecs>,
    qlst: Vec<CallSpecId>,
    activeoutput: Option<ParamActive>,
    localoverride: Override,
    laned_registers: Vec<LanedRegister>,
    laned_map: BTreeMap<VarnodeData, LanedRegister>,
    union_cache: UnionResolutionCache,
    warnings: Vec<FuncWarning>,
    restructure_request: bool,
    heritage: Heritage,
    covermerge: Merge,
    /// The roots of the unmapped `CONCAT` trees the rules registered for `Merge::groupPartials`
    /// (`Merge::protoPartial`; the rules that register them run with the function in hand).
    pub(crate) proto_partial_roots: Vec<OpId>,
    jumpvec: Vec<Option<JumpTable>>,
}

impl Funcdata {
    /// Make the data of the function `nm` (displayed as `disp`) at `addr`, of `sz` bytes, as
    /// function `id` (the `Funcdata` constructor).
    ///
    /// Unless `nm` is empty a local scope is created below `scope`, named `nm`, with the
    /// function symbol's id (or an id made from the address if there is no symbol), and the
    /// prototype is backed by it. With an empty name the scope is created later by [`decode`](Self::decode).
    ///
    /// # Errors
    /// The architecture has no stack or unique space, or the scope cannot be attached.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: FuncId,
        nm: &str,
        disp: &str,
        scope: ScopeId,
        addr: Address,
        sym: Option<SymbolId>,
        sz: i32,
        env: &mut FuncEnvMut<'_, '_>,
    ) -> CoreResult<Funcdata> {
        Funcdata::new_with_scope_id(id, nm, disp, scope, addr, sym, sz, None, env)
    }

    /// [`new`](Self::new) with the high half of the unique id of a symbol-less function's local
    /// scope given: the low half is the low 32 bits of the entry address. Used for the partial
    /// functions of jump-table recovery, whose scope must not clash with the function's own.
    ///
    /// # Errors
    /// As [`new`](Self::new).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_scope_id(
        id: FuncId,
        nm: &str,
        disp: &str,
        scope: ScopeId,
        addr: Address,
        sym: Option<SymbolId>,
        sz: i32,
        scope_id_high: Option<u64>,
        env: &mut FuncEnvMut<'_, '_>,
    ) -> CoreResult<Funcdata> {
        let uniq_space = env
            .arch
            .spaces()
            .unique_space()
            .ok_or_else(|| CoreError::low("Architecture has no unique space"))?;
        let uniq_base = env.arch.unique_start(UniqueLayout::Analysis);
        let mut graph = FuncGraph::new(uniq_space, uniq_base);
        let sblocks = graph.blocks.alloc(BlockKind::Graph(Vec::new()));
        let mut fd = Funcdata {
            id,
            flags: 0,
            clean_up_index: 0,
            high_level_index: 0,
            cast_phase_index: 0,
            min_laned_size: NO_LANED_REGISTERS,
            size: sz,
            function_symbol: sym,
            name: nm.to_string(),
            display_name: disp.to_string(),
            baseaddr: addr,
            funcp: FuncProto::new(),
            localmap: None,
            uniq_space,
            uniq_base,
            graph,
            sblocks,
            highs: HighBank::new(),
            calls: SlotMap::with_key(),
            qlst: Vec::new(),
            activeoutput: None,
            localoverride: Override::new(),
            laned_registers: Vec::new(),
            laned_map: BTreeMap::new(),
            union_cache: UnionResolutionCache::new(),
            warnings: Vec::new(),
            restructure_request: false,
            heritage: Heritage::new(),
            covermerge: Merge::new(),
            proto_partial_roots: Vec::new(),
            jumpvec: Vec::new(),
        };
        if !nm.is_empty() {
            let stackid = env.arch.stack_space().ok_or_else(|| CoreError::low("Architecture has no stack space"))?;
            let sid = match sym {
                Some(s) => env.db.symbol(s).id(),
                None => (scope_id_high.unwrap_or(0x57AB_12CD) << 32) | (addr.offset & 0xffff_ffff),
            };
            let new_map = env.db.attach_scope(Scope::new_local(sid, nm, stackid, id), Some(scope))?;
            fd.localmap = Some(new_map);
            let start = addr.sub(env.arch.spaces(), 1);
            fd.funcp.set_scope(new_map, start, env)?;
            fd.reset_local_window(env)?;
        }
        fd.set_laned_registers(env.arch.laned_registers().to_vec());
        Ok(fd)
    }

    // ---- identity -----------------------------------------------------------------------

    /// The identity of this function in the arena that owns it.
    pub fn id(&self) -> FuncId {
        self.id
    }

    /// The function's local symbol name (`getName`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The name to display in output (`getDisplayName`).
    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// The entry point address (`getAddress`).
    pub fn address(&self) -> Address {
        self.baseaddr
    }

    /// The size of the function body in bytes (`getSize`).
    pub fn size(&self) -> i32 {
        self.size
    }

    /// Set the size of the function body in bytes (flow generation records what it covered).
    pub(crate) fn set_size(&mut self, sz: i32) {
        self.size = sz;
    }

    /// The symbol representing the function (`getSymbol`).
    pub fn symbol(&self) -> Option<SymbolId> {
        self.function_symbol
    }

    /// The function's prototype (`getFuncProto`).
    pub fn func_proto(&self) -> &FuncProto {
        &self.funcp
    }

    /// The function's prototype, mutable.
    pub fn func_proto_mut(&mut self) -> &mut FuncProto {
        &mut self.funcp
    }

    /// The local function scope (`getScopeLocal`).
    pub fn scope_local(&self) -> Option<ScopeId> {
        self.localmap
    }

    /// The overrides local to this function (`getOverride`).
    pub fn override_(&self) -> &Override {
        &self.localoverride
    }

    /// The overrides local to this function, mutable.
    pub fn override_mut(&mut self) -> &mut Override {
        &mut self.localoverride
    }

    /// The structured block hierarchy (`getStructure`): the id of its root graph block.
    pub fn structure(&self) -> BlockId {
        self.sblocks
    }

    /// The basic blocks container (`getBasicBlocks`): the id of its root graph block.
    pub fn basic_blocks(&self) -> BlockId {
        self.graph.bblocks()
    }

    /// Was no block structuring performed (`hasNoStructBlocks`)?
    pub fn has_no_struct_blocks(&self) -> bool {
        self.graph.blocks.components(self.sblocks).is_empty()
    }

    /// The number of varnodes (`numVarnodes`).
    pub fn num_varnodes(&self) -> usize {
        self.graph.ir.vbank.num_varnodes()
    }

    // ---- flags ----------------------------------------------------------------------------

    fn has_flag(&self, f: u32) -> bool {
        self.flags & f != 0
    }

    fn set_flag(&mut self, f: u32, val: bool) {
        if val {
            self.flags |= f;
        } else {
            self.flags &= !f;
        }
    }

    /// All the boolean properties ([`func_flags`]).
    pub fn flags(&self) -> u32 {
        self.flags
    }

    /// Are `HighVariable`s assigned to varnodes (`isHighOn`)?
    pub fn is_high_on(&self) -> bool {
        self.has_flag(ff::HIGHLEVEL_ON)
    }

    /// Has processing of the function started (`isProcStarted`)?
    pub fn is_proc_started(&self) -> bool {
        self.has_flag(ff::PROCESSING_STARTED)
    }

    /// Is processing of the function complete (`isProcComplete`)?
    pub fn is_proc_complete(&self) -> bool {
        self.has_flag(ff::PROCESSING_COMPLETE)
    }

    /// Did the function have unreachable code (`hasUnreachableBlocks`)?
    pub fn has_unreachable_blocks(&self) -> bool {
        self.has_flag(ff::BLOCKS_UNREACHABLE)
    }

    /// Will data-type analysis be performed (`isTypeRecoveryOn`)?
    pub fn is_type_recovery_on(&self) -> bool {
        self.has_flag(ff::TYPERECOVERY_ON)
    }

    /// Has data-type recovery started (`hasTypeRecoveryStarted`)?
    pub fn has_type_recovery_started(&self) -> bool {
        self.has_flag(ff::TYPERECOVERY_START)
    }

    /// Has the maximum number of propagation passes been reached (`isTypeRecoveryExceeded`)?
    pub fn is_type_recovery_exceeded(&self) -> bool {
        self.has_flag(ff::TYPERECOVERY_EXCEEDED)
    }

    /// Will normalization be performed (`isNormalizationOn`)?
    pub fn is_normalization_on(&self) -> bool {
        self.has_flag(ff::NORMALIZATION_ON)
    }

    /// Has this function no code body (`hasNoCode`)?
    pub fn has_no_code(&self) -> bool {
        self.has_flag(ff::NO_CODE)
    }

    /// Toggle whether this function has no body (`setNoCode`): `true` marks it as having no code.
    pub fn set_no_code(&mut self, val: bool) {
        self.set_flag(ff::NO_CODE, val);
    }

    /// Toggle whether jump-table recovery is allowed (`setJumptableRecovery`).
    pub fn set_jumptable_recovery(&mut self, val: bool) {
        self.set_flag(ff::JUMPTABLERECOVERY_DONT, !val);
    }

    /// Is this function used for jump-table recovery (`isJumptableRecoveryOn`)?
    pub fn is_jumptable_recovery_on(&self) -> bool {
        self.has_flag(ff::JUMPTABLERECOVERY_ON)
    }

    /// Toggle whether double precision analysis is used (`setDoublePrecisRecovery`).
    pub fn set_double_precis_recovery(&mut self, val: bool) {
        self.set_flag(ff::DOUBLE_PRECIS_ON, val);
    }

    /// Is double precision analysis enabled (`isDoublePrecisOn`)?
    pub fn is_double_precis_on(&self) -> bool {
        self.has_flag(ff::DOUBLE_PRECIS_ON)
    }

    /// Toggle whether data-type recovery will be performed (`setTypeRecovery`).
    pub fn set_type_recovery(&mut self, val: bool) {
        self.set_flag(ff::TYPERECOVERY_ON, val);
    }

    /// Mark that propagation passes reached their maximum (`setTypeRecoveryExceeded`).
    pub fn set_type_recovery_exceeded(&mut self) {
        self.flags |= ff::TYPERECOVERY_EXCEEDED;
    }

    /// Toggle whether normalization transforms will be performed (`setNormalization`).
    pub fn set_normalization(&mut self, val: bool) {
        self.set_flag(ff::NORMALIZATION_ON, val);
    }

    /// Toggle whether analysis needs to be restarted (`setRestartPending`).
    pub fn set_restart_pending(&mut self, val: bool) {
        self.set_flag(ff::RESTART_PENDING, val);
    }

    /// Does analysis need to restart (`hasRestartPending`)?
    pub fn has_restart_pending(&self) -> bool {
        self.has_flag(ff::RESTART_PENDING)
    }

    /// Does the body hold instructions marked unimplemented (`hasUnimplemented`)?
    pub fn has_unimplemented(&self) -> bool {
        self.has_flag(ff::UNIMPLEMENTED_PRESENT)
    }

    /// Did the function flow into bad data (`hasBadData`)?
    pub fn has_bad_data(&self) -> bool {
        self.has_flag(ff::BADDATA_PRESENT)
    }

    /// Mark that the flow generator found an unimplemented instruction / bad data. (The flow
    /// generator, D14, sets these; C++ `FlowInfo` pokes the flag bits through a friend.)
    pub fn set_flow_flags(&mut self, unimplemented: bool, baddata: bool) {
        self.set_flag(ff::UNIMPLEMENTED_PRESENT, unimplemented);
        self.set_flag(ff::BADDATA_PRESENT, baddata);
    }

    /// Mark that the basic blocks have been generated (and whether some are unreachable).
    pub fn set_blocks_generated(&mut self, unreachable: bool) {
        self.flags |= ff::BLOCKS_GENERATED;
        self.set_flag(ff::BLOCKS_UNREACHABLE, unreachable);
    }

    /// Mark that laned registers have been collected (`setLanedRegGenerated`).
    pub fn set_laned_reg_generated(&mut self) {
        self.min_laned_size = NO_LANED_REGISTERS;
    }

    // ---- phase markers ----------------------------------------------------------------------

    /// Start the cast insertion phase (`startCastPhase`).
    pub fn start_cast_phase(&mut self) {
        self.cast_phase_index = self.graph.ir.vbank.create_index();
    }

    /// The creation index at the start of cast insertion (`getCastPhaseIndex`).
    pub fn cast_phase_index(&self) -> u32 {
        self.cast_phase_index
    }

    /// The creation index at the start of `HighVariable` creation (`getHighLevelIndex`).
    pub fn high_level_index(&self) -> u32 {
        self.high_level_index
    }

    /// Start the clean-up phase (`startCleanUp`).
    pub fn start_clean_up(&mut self) {
        self.clean_up_index = self.graph.ir.vbank.create_index();
    }

    /// The creation index at the start of the clean-up phase (`getCleanUpIndex`).
    pub fn clean_up_index(&self) -> u32 {
        self.clean_up_index
    }

    /// Record that processing has started (the flag half of `startProcessing`, whose flow half
    /// is [`Funcdata::start_processing`] in `core/flow`).
    pub(crate) fn mark_processing_started(&mut self) -> CoreResult<()> {
        if self.has_flag(ff::PROCESSING_STARTED) {
            return Err(CoreError::low("Function processing already started"));
        }
        self.flags |= ff::PROCESSING_STARTED;
        Ok(())
    }

    /// Mark that processing has completed (`stopProcessing`) and free the dead ops.
    pub fn stop_processing(&mut self) {
        self.flags |= ff::PROCESSING_COMPLETE;
        self.graph.ir.obank.destroy_dead(); // Free up anything in the dead list
    }

    /// Mark that data-type analysis has started (`startTypeRecovery`). Returns `false` if it
    /// had already started.
    pub fn start_type_recovery(&mut self) -> bool {
        if self.has_flag(ff::TYPERECOVERY_START) {
            return false;
        }
        self.flags |= ff::TYPERECOVERY_START;
        true
    }

    // ---- clearing ---------------------------------------------------------------------------

    /// Clear out the old disassembly and analysis (`clear`): the unlocked symbols, the blocks,
    /// ops, varnodes, high variables and call specifications. The prototype's locked parts and
    /// the local scope's locked symbols survive.
    ///
    /// # Errors
    /// The local scope or prototype cannot be reset.
    pub fn clear(&mut self, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        self.flags &= !(ff::HIGHLEVEL_ON
            | ff::BLOCKS_GENERATED
            | ff::PROCESSING_STARTED
            | ff::TYPERECOVERY_START
            | ff::TYPERECOVERY_ON
            | ff::DOUBLE_PRECIS_ON
            | ff::RESTART_PENDING
            | ff::NORMALIZATION_ON);
        self.clean_up_index = 0;
        self.high_level_index = 0;
        self.cast_phase_index = 0;
        self.min_laned_size = self.compute_min_laned_size();
        if let Some(scope) = self.localmap {
            env.db.clear_unlocked(scope, env.types)?; // Clear non-permanent stuff
        }
        self.reset_local_window(env)?;
        self.clear_active_output();
        self.funcp.clear_unlocked_output(env)?; // Inputs are cleared by localmap
        self.union_cache.clear();
        self.restructure_request = false;
        self.heritage.clear();
        self.covermerge.clear();
        self.proto_partial_roots.clear();
        self.laned_map.clear();
        self.clear_call_specs();
        self.clear_jump_tables();
        // clearBlocks, obank.clear, vbank.clear and the destruction of the high variables
        self.graph = FuncGraph::new(self.uniq_space, self.uniq_base);
        self.sblocks = self.graph.blocks.alloc(BlockKind::Graph(Vec::new()));
        self.highs = HighBank::new();
        Ok(())
    }

    // ---- warnings ---------------------------------------------------------------------------

    fn add_warning(&mut self, header: bool, addr: Address, txt: &str) {
        let prefix = if self.has_flag(ff::JUMPTABLERECOVERY_ON) { "WARNING (jumptable): " } else { "WARNING: " };
        let w = FuncWarning { header, addr, text: format!("{prefix}{txt}") };
        if !self.warnings.contains(&w) {
            self.warnings.push(w); // addCommentNoDuplicate
        }
    }

    /// Forget the warnings of an earlier analysis (`Architecture::clearAnalysis` clears the
    /// `warning` and `warningheader` comments of the function's address).
    pub fn clear_warnings(&mut self) {
        self.warnings.clear();
    }

    /// Add a warning comment in the function body at `ad` (`warning`).
    pub fn warning(&mut self, txt: &str, ad: Address) {
        self.add_warning(false, ad, txt);
    }

    /// Add a warning comment to the function header (`warningHeader`).
    pub fn warning_header(&mut self, txt: &str) {
        let base = self.baseaddr;
        self.add_warning(true, base, txt);
    }

    /// The warnings collected so far, in order.
    pub fn warnings(&self) -> &[FuncWarning] {
        &self.warnings
    }

    /// Take the collected warnings, leaving the list empty.
    pub fn take_warnings(&mut self) -> Vec<FuncWarning> {
        std::mem::take(&mut self.warnings)
    }

    // ---- local scope window ------------------------------------------------------------------

    /// Reset the discovery window of the local scope from the prototype (`resetLocalWindow` of the
    /// scope, whose inputs are the prototype's local and parameter ranges). Call it whenever the
    /// prototype's model changes.
    ///
    /// # Errors
    /// The local scope is not a local scope.
    pub fn reset_local_window(&self, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let Some(scope) = self.localmap else { return Ok(()) };
        let empty = crate::decompiler::core::address::RangeList::new();
        let model = self.funcp.model().map(|m| env.arch.model(m));
        let layout = crate::decompiler::core::database::LocalLayout {
            has_model: model.is_some(),
            stack_grows_negative: model.is_none_or(|m| m.is_stack_grows_negative()),
            local_range: model.map_or(&empty, |m| m.local_range()),
            param_range: model.map_or(&empty, |m| m.param_range()),
        };
        env.db.reset_local_window(scope, &layout)
    }

    // ---- laned registers -----------------------------------------------------------------------

    fn compute_min_laned_size(&self) -> i32 {
        self.laned_registers.first().map_or(NO_LANED_REGISTERS, |r| r.whole_size())
    }

    /// Provide the architecture's laned-register records (`Architecture::lanerecords`), which
    /// `Architecture` does not parse yet. They are sorted by whole size, the order
    /// `getLanedRegister` binary-searches.
    pub fn set_laned_registers(&mut self, mut regs: Vec<LanedRegister>) {
        regs.sort_by_key(LanedRegister::whole_size);
        self.laned_registers = regs;
        self.min_laned_size = self.compute_min_laned_size();
    }

    /// Check for a potential laned register at `addr` of `sz` bytes (`checkForLanedRegister`)
    /// and record it in the laned-access map.
    pub fn check_for_laned_register(&mut self, sz: i32, addr: &Address) {
        let found = self
            .laned_registers
            .binary_search_by(|r| r.whole_size().cmp(&sz))
            .ok()
            .map(|i| self.laned_registers[i]);
        if let Some(reg) = found {
            self.laned_map.insert(VarnodeData::new(addr.space, addr.offset, sz as u32), reg);
        }
    }

    /// The storage locations accessed as potential laned registers (`beginLaneAccess`..`endLaneAccess`).
    pub fn lane_accesses(&self) -> impl Iterator<Item = (&VarnodeData, &LanedRegister)> + '_ {
        self.laned_map.iter()
    }

    /// Clear the laned access records (`clearLanedAccessMap`).
    pub fn clear_laned_access_map(&mut self) {
        self.laned_map.clear();
    }

    // ---- active output ----------------------------------------------------------------------------

    /// Initialize *return* prototype recovery analysis (`initActiveOutput`).
    pub fn init_active_output(&mut self, env: &FuncEnv<'_, '_>) {
        let mut act = ParamActive::new(false);
        let mut maxdelay = self.funcp.max_output_delay(env);
        if maxdelay > 0 {
            maxdelay = 3;
        }
        act.set_max_pass(maxdelay);
        self.activeoutput = Some(act);
    }

    /// Discard the *return* prototype recovery object (`clearActiveOutput`).
    pub fn clear_active_output(&mut self) {
        self.activeoutput = None;
    }

    /// The *return* prototype recovery object (`getActiveOutput`).
    pub fn active_output(&self) -> Option<&ParamActive> {
        self.activeoutput.as_ref()
    }

    /// The *return* prototype recovery object, mutable.
    pub fn active_output_mut(&mut self) -> Option<&mut ParamActive> {
        self.activeoutput.as_mut()
    }

    // ---- call specifications ------------------------------------------------------------------------

    /// The number of calls made by this function (`numCalls`).
    pub fn num_calls(&self) -> usize {
        self.qlst.len()
    }

    /// The call specifications in list order (`qlst`).
    pub fn call_spec_ids(&self) -> &[CallSpecId] {
        &self.qlst
    }

    /// The `i`-th call specification of the list (`getCallSpecs(i)`).
    pub fn call_specs_at(&self, i: usize) -> CallSpecId {
        self.qlst[i]
    }

    /// A call specification by id.
    pub fn call_spec(&self, id: CallSpecId) -> Option<&FuncCallSpecs> {
        self.calls.get(id)
    }

    /// A call specification by id, mutable.
    pub fn call_spec_mut(&mut self, id: CallSpecId) -> Option<&mut FuncCallSpecs> {
        self.calls.get_mut(id)
    }

    /// Install the specification of a call (what flow generation does with a new `FuncCallSpecs`
    /// when it pushes it on `qlst`). The id is what an `fspec` varnode refers to.
    pub fn add_call_specs(&mut self, fc: FuncCallSpecs) -> CallSpecId {
        let id = self.calls.insert(fc);
        self.qlst.push(id);
        id
    }

    /// The call specification associated with a `CALL`/`CALLIND` op (`getCallSpecs(op)`): the one
    /// its first input names if that is an `fspec` varnode, else the list entry for the op.
    pub fn get_call_specs(&self, op: OpId, spaces: &AddrSpaceManager) -> Option<CallSpecId> {
        let vn = self.graph.ir.obank[op].input(0)?;
        let v = &self.graph.ir.vbank[vn];
        if spaces.get_space(v.space()).is_some_and(|s| s.space_type() == SpaceType::Fspec) {
            let id = call_spec_from_fspec_offset(v.offset());
            return self.calls.contains_key(id).then_some(id);
        }
        self.qlst.iter().copied().find(|&id| self.calls[id].op() == op)
    }

    /// Sort the calls using a dominance based order (`sortCallSpecs`): by block index, then by
    /// the order within the block. Must come after the blocks were structured.
    pub fn sort_call_specs(&mut self) {
        let key = |fd: &Funcdata, id: CallSpecId| -> (i32, u32) {
            let op = fd.calls[id].op();
            let o = &fd.graph.ir.obank[op];
            let ind = o.parent().map_or(-1, |b| fd.graph.blocks[b].index());
            (ind, o.order())
        };
        let mut ids = std::mem::take(&mut self.qlst);
        // `std::sort`: the key ties for calls whose ops share an order value, and libstdc++'s unstable order decides them.
        crate::decompiler::core::stl_sort::stl_sort_by(&mut ids, |&a, &b| key(self, a) < key(self, b));
        self.qlst = ids;
    }

    /// Remove the specification of a particular call (`deleteCallSpecs`).
    pub fn delete_call_specs(&mut self, op: OpId) {
        if let Some(pos) = self.qlst.iter().position(|&id| self.calls[id].op() == op) {
            let id = self.qlst.remove(pos);
            self.calls.remove(id);
        }
    }

    /// Remove all call specifications (`clearCallSpecs`).
    pub fn clear_call_specs(&mut self) {
        self.qlst.clear();
        self.calls.clear();
    }

    // ---- data-type warnings --------------------------------------------------------------------------

    /// Add any warning header for the given data-type (`issueDatatypeWarning`).
    pub(crate) fn issue_datatype_warning(&mut self, env: &FuncEnv<'_, '_>, dt: crate::decompiler::core::types::TypeId) {
        let warn = env.types.find_warning(dt);
        if !warn.is_empty() {
            let w = warn.to_string();
            self.warning_header(&w);
        }
    }

    // ---- bookkeeping shared by the submodules -----------------------------------------------------------

    pub(crate) fn vn_ids_in_loc_order(&self) -> Vec<VarnodeId> {
        self.graph.ir.vbank.iter_loc().collect()
    }
}

/// The value of `minLanedSize` when the architecture has no laned registers
/// (`setLanedRegGenerated`, and what `getMinimumLanedRegisterSize` effectively gives).
pub const NO_LANED_REGISTERS: i32 = 1_000_000;
