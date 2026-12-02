//! Scoring the fields of a union against the data-flow around an access (`ScoreUnionFields`).
//!
//! A varnode with a union data-type, a pointer to a union, or part of a union can be accessed in
//! several ways. This scores every possible field of the data-type for one access (an op and a
//! slot: `slot >= 0` for a read of an input, `-1` for a write of the output) by fitting the
//! field's data-type to the ops reading or writing the varnode, several levels deep, and picks
//! the best. The answer is a [`ResolvedUnion`]. See `docs/decompiler-shapes.md` (DY).

use std::collections::HashSet;

use crate::decompiler::core::address::{bit_transitions, sign_extend};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::float_format::FloatClass;
use crate::decompiler::core::types::{Metatype, TypeId};
use crate::decompiler::core::typeop::TypeOp;
use crate::decompiler::opcodes::op_code::OpCode;

use super::ids::{OpId, VarnodeId};
use super::union_resolve::{ProtoFacts, ResolvedUnion, UnionContext};

/// Maximum number of levels to score through (`maxPasses`).
const MAX_PASSES: usize = 6;
/// Threshold of trials over which to cancel additional passes (`threshold`).
const THRESHOLD: i32 = 256;
/// Maximum number of trials to evaluate (`maxTrials`).
const MAX_TRIALS: i32 = 1024;

/// How an individual trial follows the data-flow (`Trial::dir_type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Direction {
    /// Only push the fit down *with* the data-flow.
    FitDown,
    /// Only push the fit up *against* the data-flow.
    FitUp,
}

/// A trial data-type fitted to a specific place in the data-flow (`Trial`).
#[derive(Clone, Copy, Debug)]
struct Trial {
    /// The varnode we are testing for data-type fit.
    vn: VarnodeId,
    /// The op reading the varnode (or `None`).
    op: Option<OpId>,
    /// The slot reading the varnode (or -1).
    inslot: i32,
    direction: Direction,
    /// Maximum byte offset that can be added to `fit_type` as a pointer (0: no restriction).
    max_length: i32,
    /// The putative data-type of the varnode.
    fit_type: TypeId,
    /// The original field being scored by this trial.
    score_index: usize,
}

/// Is the metatype one of the composite or code data-types that integer-like operations dislike
/// (`ARRAY`, `STRUCT`, `UNION`, `CODE`)?
fn is_composite(meta: Metatype) -> bool {
    matches!(meta, Metatype::Array | Metatype::Struct | Metatype::Union | Metatype::Code)
}

/// `is_composite` or `FLOAT`.
fn is_composite_or_float(meta: Metatype) -> bool {
    is_composite(meta) || meta == Metatype::Float
}

/// Score a trial data-type against a locked data-type (`scoreLockedType`).
///
/// A trial that encounters a locked data-type does not propagate through it but scores the trial
/// data-type against the locked data-type.
fn score_locked_type(types: &crate::decompiler::core::types::TypeFactory, ct: TypeId, lock_type: TypeId) -> i32 {
    let mut score = 0;
    let (mut ct, mut lock_type) = (ct, lock_type);
    if lock_type == ct {
        score += 5; // Perfect match
    }
    while types.get(ct).metatype() == Metatype::Ptr {
        if types.get(lock_type).metatype() != Metatype::Ptr {
            break;
        }
        score += 5;
        let (Some(c), Some(l)) = (types.get(ct).as_pointer(), types.get(lock_type).as_pointer()) else {
            break;
        };
        ct = c.ptrto;
        lock_type = l.ptrto;
    }
    let ct_meta = types.get(ct).metatype();
    let vn_meta = types.get(lock_type).metatype();
    if ct_meta == vn_meta {
        if matches!(
            ct_meta,
            Metatype::Struct | Metatype::Union | Metatype::Array | Metatype::Code
        ) {
            score += 10;
        } else {
            score += 3;
        }
    } else {
        if (ct_meta == Metatype::Int && vn_meta == Metatype::Uint)
            || (ct_meta == Metatype::Uint && vn_meta == Metatype::Int)
        {
            score -= 1;
        } else {
            score -= 5;
        }
        if types.get(ct).size() != types.get(lock_type).size() {
            score -= 2;
        }
    }
    score
}

/// The result of scoring the fields of a union against an access (`ScoreUnionFields`).
#[derive(Clone, Debug)]
pub struct ScoreUnionFields {
    result: ResolvedUnion,
}

impl ScoreUnionFields {
    /// The resulting best field resolution (`getResult`).
    pub fn result(&self) -> &ResolvedUnion {
        &self.result
    }

    /// Score a given data-type involving a union against data-flow
    /// (`ScoreUnionFields(Funcdata &,Datatype *,PcodeOp *,int4)`).
    ///
    /// The data-type must either be a union or a pointer to a union (or one of the union-like
    /// structures and arrays). The initial trials are set up from the data-flow edge (`op`, `slot`).
    ///
    /// # Errors
    /// An op without the expected inputs, or a failure creating data-types.
    pub fn for_edge<C: UnionContext + ?Sized>(
        cx: &mut C,
        parent_type: TypeId,
        op: OpId,
        slot: i32,
    ) -> CoreResult<ScoreUnionFields> {
        let result = ResolvedUnion::new(cx.types(), parent_type);
        let mut sc = Scorer::new(cx, result);
        sc.init_edge(parent_type, op, slot)?;
        Ok(ScoreUnionFields { result: sc.result })
    }

    /// Score a union data-type against data-flow where there is a `SUBPIECE`
    /// (`ScoreUnionFields(Funcdata &,TypeUnion *,int4,PcodeOp *)`).
    ///
    /// A truncation is fit to each union field before doing the fit against data-flow. Only fields
    /// that match the offset and the truncation size (of the `SUBPIECE`) are scored further. This
    /// is only used where there is a `SUBPIECE` and the base scoring indicates the whole union is
    /// the best match for the input.
    ///
    /// # Errors
    /// An op without the expected inputs, or a failure creating data-types.
    pub fn for_subpiece<C: UnionContext + ?Sized>(
        cx: &mut C,
        union_type: TypeId,
        offset: i32,
        op: OpId,
    ) -> CoreResult<ScoreUnionFields> {
        let result = ResolvedUnion::new(cx.types(), union_type);
        let mut sc = Scorer::new(cx, result);
        sc.init_subpiece(union_type, offset, op)?;
        Ok(ScoreUnionFields { result: sc.result })
    }

    /// Score a union data-type against data-flow where there is an implied truncation
    /// (`ScoreUnionFields(Funcdata &,TypeUnion *,int4,PcodeOp *,int4)`), starting with the given
    /// op and input slot (`slot` is -1 if the op is writing).
    ///
    /// # Errors
    /// An op without the expected inputs, or a failure creating data-types.
    pub fn for_truncation<C: UnionContext + ?Sized>(
        cx: &mut C,
        union_type: TypeId,
        offset: i32,
        op: OpId,
        slot: i32,
    ) -> CoreResult<ScoreUnionFields> {
        let result = ResolvedUnion::new(cx.types(), union_type);
        let mut sc = Scorer::new(cx, result);
        sc.init_truncation(union_type, offset, op, slot)?;
        Ok(ScoreUnionFields { result: sc.result })
    }
}

/// The scoring state, borrowing the function for the duration of one scoring.
struct Scorer<'a, C: UnionContext + ?Sized> {
    cx: &'a mut C,
    /// Score for each field, indexed by `fieldNum + 1` (whole union is index 0).
    scores: Vec<i32>,
    /// Field corresponding to each score.
    fields: Vec<Option<TypeId>>,
    /// Places that have already been visited (`VisitMark`: varnode and field index).
    visited: HashSet<(VarnodeId, i32)>,
    /// Current trials being pushed.
    trial_current: Vec<Trial>,
    /// Next set of trials.
    trial_next: Vec<Trial>,
    result: ResolvedUnion,
    /// Number of trials evaluated so far.
    trial_count: i32,
}

fn err(msg: &str) -> CoreError {
    CoreError::low(msg.to_string())
}

impl<'a, C: UnionContext + ?Sized> Scorer<'a, C> {
    fn new(cx: &'a mut C, result: ResolvedUnion) -> Scorer<'a, C> {
        Scorer {
            cx,
            scores: Vec::new(),
            fields: Vec::new(),
            visited: HashSet::new(),
            trial_current: Vec::new(),
            trial_next: Vec::new(),
            result,
            trial_count: 0,
        }
    }

    // ---- small accessors -------------------------------------------------------------------

    fn size_of(&self, t: TypeId) -> i32 {
        self.cx.types().get(t).size()
    }

    fn meta_of(&self, t: TypeId) -> Metatype {
        self.cx.types().get(t).metatype()
    }

    fn ptr_to(&self, t: TypeId) -> Option<TypeId> {
        self.cx.types().get(t).as_pointer().map(|p| p.ptrto)
    }

    fn vn_size(&self, vn: VarnodeId) -> i32 {
        self.cx.vbank()[vn].size()
    }

    fn input(&self, op: OpId, slot: usize) -> CoreResult<VarnodeId> {
        self.cx.obank()[op].input(slot).ok_or_else(|| err("Op has a cleared input slot"))
    }

    fn output(&self, op: OpId) -> CoreResult<VarnodeId> {
        self.cx.obank()[op].output().ok_or_else(|| err("Op has no output"))
    }

    fn down_trial(op: OpId, slot: i32, vn: VarnodeId, ct: TypeId, index: usize, max: i32) -> Trial {
        Trial {
            vn,
            op: Some(op),
            inslot: slot,
            direction: Direction::FitDown,
            fit_type: ct,
            score_index: index,
            max_length: max,
        }
    }

    fn up_trial(vn: VarnodeId, ct: TypeId, index: usize, max: i32) -> Trial {
        Trial {
            vn,
            op: None,
            inslot: -1,
            direction: Direction::FitUp,
            fit_type: ct,
            score_index: index,
            max_length: max,
        }
    }

    // ---- simple cases ----------------------------------------------------------------------

    /// Check if the op is operating on an array with union elements (`testArrayArithmetic`): the op
    /// is adding a constant size or a multiple of a constant size to the given input slot, where
    /// the size is at least as large as the union.
    fn test_array_arithmetic(&self, op: OpId, inslot: i32) -> CoreResult<bool> {
        let base_size = self.size_of(self.result.base_type) as u64;
        let vbank = self.cx.vbank();
        let o = &self.cx.obank()[op];
        if o.code() == OpCode::CpuiIntAdd {
            let other = 1 - inslot;
            if other < 0 {
                return Ok(false);
            }
            let vn = self.input(op, other as usize)?;
            if vbank[vn].is_constant() {
                if vbank[vn].offset() >= base_size {
                    return Ok(true); // Array with union elements
                }
            } else if vbank[vn].is_written() {
                if let Some(mult_op) = vbank[vn].def() {
                    if self.cx.obank()[mult_op].code() == OpCode::CpuiIntMult {
                        let vn2 = self.input(mult_op, 1)?;
                        if vbank[vn2].is_constant() && vbank[vn2].offset() >= base_size {
                            return Ok(true); // Array with union elements
                        }
                    }
                }
            }
        } else if o.code() == OpCode::CpuiPtradd {
            let vn = self.input(op, 2)?;
            if vbank[vn].offset() >= base_size {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Identify cases where we know the union shouldn't be resolved to a field
    /// (`testSimpleCases`). `inslot` is -1 if the union is the output.
    fn test_simple_cases(&self, op: OpId, inslot: i32, parent: TypeId) -> CoreResult<bool> {
        if self.cx.obank()[op].is_marker() && inslot < 0 {
            return Ok(true); // Propagate raw union across MULTIEQUAL and INDIRECT
        }
        if self.meta_of(parent) == Metatype::Ptr {
            if inslot < 0 {
                return Ok(true); // Don't resolve pointers "up", there's only 1 possibility
            }
            if self.test_array_arithmetic(op, inslot)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    // ---- scoring against prototypes --------------------------------------------------------

    /// Score a trial data-type against a parameter (`scoreParameter`).
    fn score_parameter(&self, ct: TypeId, proto: Option<&ProtoFacts>, param_slot: i32) -> i32 {
        if let Some(p) = proto {
            if p.input_locked && param_slot >= 0 {
                if let Some(&pt) = p.param_types.get(param_slot as usize) {
                    return score_locked_type(self.cx.types(), ct, pt);
                }
            }
        }
        let meta = self.meta_of(ct);
        if is_composite(meta) {
            return -1; // Vaguely unlikely thing to pass as a param
        }
        0
    }

    /// Score a trial data-type against the return data-type of a function (`scoreReturnType`).
    fn score_return_type(&self, ct: TypeId, proto: Option<&ProtoFacts>) -> i32 {
        if let Some(p) = proto {
            if p.output_locked {
                if let Some(ot) = p.output_type {
                    return score_locked_type(self.cx.types(), ct, ot);
                }
            }
        }
        let meta = self.meta_of(ct);
        if is_composite(meta) {
            return -1; // Vaguely unlikely thing to return from a function
        }
        0
    }

    /// Test if a parameter trial data-type is a pointer and if the pointed-to data-type is
    /// compatible with the size of the value being loaded or stored (`derefPointer`). Returns the
    /// score for how closely it fits and, if it does, the data-type of the pointer value.
    fn deref_pointer(&mut self, trial: &Trial, vn: VarnodeId) -> CoreResult<(Option<TypeId>, i32)> {
        let vn_size = self.vn_size(vn);
        if let Some(ptrto) = self.ptr_to(trial.fit_type).filter(|_| self.meta_of(trial.fit_type) == Metatype::Ptr) {
            let mut sub_type = Some(ptrto);
            while let Some(s) = sub_type {
                if self.size_of(s) <= vn_size {
                    break;
                }
                sub_type = self.cx.types_mut().get_sub_type(s, 0)?.map(|(t, _)| t);
            }
            if let Some(s) = sub_type {
                if self.size_of(s) == vn_size {
                    return Ok((Some(s), 10));
                }
            }
            let el = self.size_of(ptrto);
            if trial.max_length != 0 && el > 0 && vn_size % el == 0 {
                // Doesn't fit but could be multiple values at once
                let arr = self.cx.types_mut().get_type_array(vn_size / el, ptrto)?;
                return Ok((Some(arr), -4));
            }
            return Ok((None, -5)); // Score to something but it doesn't fit
        }
        Ok((None, -10)) // Dereferencing something that isn't even a pointer
    }

    // ---- creating trials -------------------------------------------------------------------

    /// Create new trials based on reads of the given varnode (`newTrialsDown`). If the varnode has
    /// already been visited, no new trials are created.
    fn new_trials_down(&mut self, vn: VarnodeId, ct: TypeId, score_index: usize, max: i32) -> CoreResult<()> {
        if !self.visited.insert((vn, score_index as i32)) {
            return Ok(()); // Already visited this varnode
        }
        if self.cx.vbank()[vn].is_type_lock() {
            let lock_type = self.cx.def_facing(vn)?;
            if !self.cx.types().get(lock_type).needs_resolution() {
                self.scores[score_index] += score_locked_type(self.cx.types(), ct, lock_type);
                return Ok(()); // Don't propagate through locked varnode
            }
        }
        let descend: Vec<OpId> = self.cx.vbank()[vn].descend().to_vec();
        for op in descend {
            let slot = self.cx.obank()[op].get_slot(vn).ok_or_else(|| err("Op does not read the varnode"))?;
            self.trial_next.push(Self::down_trial(op, slot as i32, vn, ct, score_index, max));
        }
        Ok(())
    }

    /// Create new trials based on the given input slot (`newTrials`). If the input slot is a
    /// varnode that has already been visited, no new trial is created.
    fn new_trials(&mut self, op: OpId, slot: usize, ct: TypeId, score_index: usize, max: i32) -> CoreResult<()> {
        let vn = self.input(op, slot)?;
        if !self.visited.insert((vn, score_index as i32)) {
            return Ok(()); // Already visited this varnode
        }
        if self.cx.vbank()[vn].is_type_lock() {
            let lock_type = self.cx.read_facing(vn, op)?;
            if !self.cx.types().get(lock_type).needs_resolution() {
                self.scores[score_index] += score_locked_type(self.cx.types(), ct, lock_type);
                return Ok(()); // Don't propagate through locked varnode
            }
        }
        self.trial_next.push(Self::up_trial(vn, ct, score_index, max)); // Try to fit up
        let descend: Vec<OpId> = self.cx.vbank()[vn].descend().to_vec();
        for read_op in descend {
            let inslot = self.cx.obank()[read_op].get_slot(vn).ok_or_else(|| err("Op does not read the varnode"))?;
            if read_op == op && inslot == slot {
                continue; // Don't go down the op we came from
            }
            self.trial_next.push(Self::down_trial(read_op, inslot as i32, vn, ct, score_index, max));
        }
        Ok(())
    }

    // ---- scoring a trial -------------------------------------------------------------------

    /// Try to fit the trial following data-flow down (`scoreTrialDown`): its data-type is fitted to
    /// its op as the incoming varnode and a score is computed and added to the score for the
    /// trial's union field. The fitting may produce a new data-type, which indicates scoring
    /// recurses into the output of the op (unless `last_level`).
    fn score_trial_down(&mut self, trial: &Trial, last_level: bool) -> CoreResult<()> {
        if trial.direction == Direction::FitUp {
            return Ok(()); // Trial doesn't push in this direction
        }
        let op = trial.op.ok_or_else(|| err("A downward trial has no op"))?;
        let mut res_type: Option<TypeId> = None; // Assume by default we don't propagate
        let mut max_length = 0;
        let meta = self.meta_of(trial.fit_type);
        let mut score = 0;
        let code = self.cx.obank()[op].code();
        use OpCode::*;
        match code {
            CpuiCopy | CpuiMultiequal | CpuiIndirect => {
                res_type = Some(trial.fit_type); // No score, but we can propagate
                max_length = trial.max_length;
            }
            CpuiLoad => {
                let out = self.output(op)?;
                let (t, s) = self.deref_pointer(trial, out)?;
                res_type = t;
                score = s;
            }
            CpuiStore => {
                if trial.inslot == 1 {
                    let v2 = self.input(op, 2)?;
                    let (ptrto, s) = self.deref_pointer(trial, v2)?;
                    score = s;
                    if let Some(ptrto) = ptrto {
                        if !last_level {
                            // Propagate to value being STOREd
                            self.new_trials(op, 2, ptrto, trial.score_index, 0)?;
                        }
                    }
                } else if trial.inslot == 2 {
                    if meta == Metatype::Code {
                        score = -5;
                    } else {
                        let v1 = self.input(op, 1)?;
                        let store_ptr = self.cx.read_facing(v1, op)?;
                        if !last_level && self.meta_of(store_ptr) == Metatype::Ptr {
                            let (size, ws) = {
                                let dt = self.cx.types().get(store_ptr);
                                (dt.size(), dt.as_pointer().map_or(0, |p| p.wordsize))
                            };
                            let ptr = self.cx.types_mut().get_type_pointer_strip_array(size, trial.fit_type, ws)?;
                            let fit_size = self.size_of(trial.fit_type);
                            self.new_trials(op, 1, ptr, trial.score_index, fit_size)?;
                        }
                        score = 1;
                    }
                }
            }
            CpuiCbranch => score = if meta == Metatype::Bool { 10 } else { -10 },
            CpuiBranchind => {
                score = if matches!(meta, Metatype::Ptr | Metatype::Float) || is_composite(meta) {
                    -5
                } else {
                    1
                };
            }
            CpuiCall | CpuiCallother => {
                if trial.inslot > 0 {
                    let proto = self.cx.call_proto(op);
                    score = self.score_parameter(trial.fit_type, proto.as_ref(), trial.inslot - 1);
                }
            }
            CpuiCallind => {
                if trial.inslot == 0 {
                    if meta == Metatype::Ptr {
                        let ptrto = self.ptr_to(trial.fit_type).ok_or_else(|| err("Pointer without target"))?;
                        score = if self.meta_of(ptrto) == Metatype::Code { 10 } else { -10 };
                    }
                } else {
                    let proto = self.cx.call_proto(op);
                    score = self.score_parameter(trial.fit_type, proto.as_ref(), trial.inslot - 1);
                }
            }
            CpuiReturn => {
                let proto = self.cx.function_proto();
                score = self.score_return_type(trial.fit_type, Some(&proto));
            }
            CpuiIntEqual | CpuiIntNotequal => {
                score = if is_composite_or_float(meta) { -1 } else { 1 };
            }
            CpuiIntSless | CpuiIntSlessequal | CpuiIntScarry | CpuiIntSborrow => {
                if is_composite_or_float(meta) {
                    score = -5;
                } else if matches!(meta, Metatype::Ptr | Metatype::Unknown | Metatype::Uint | Metatype::Bool) {
                    score = -1;
                } else {
                    score = 5;
                }
            }
            CpuiIntLess | CpuiIntLessequal | CpuiIntCarry => {
                if is_composite_or_float(meta) {
                    score = -5;
                } else if matches!(meta, Metatype::Ptr | Metatype::Unknown | Metatype::Uint) {
                    score = 5;
                } else if meta == Metatype::Int {
                    score = -5;
                }
            }
            CpuiIntZext => {
                score = match meta {
                    Metatype::Uint => 2,
                    Metatype::Int | Metatype::Bool => 1,
                    Metatype::Unknown => 0,
                    _ => -5, // struct,union,ptr,array,code,float
                };
            }
            CpuiIntSext => {
                score = match meta {
                    Metatype::Int => 2,
                    Metatype::Uint | Metatype::Bool => 1,
                    Metatype::Unknown => 0,
                    _ => -5, // struct,union,ptr,array,code,float
                };
            }
            CpuiIntAdd | CpuiIntSub | CpuiPtrsub => {
                if meta == Metatype::Ptr {
                    if trial.inslot >= 0 {
                        if trial.inslot > 1 {
                            return Err(err("Unexpected slot reading a pointer in an addition"));
                        }
                        let other = self.input(op, (1 - trial.inslot) as usize)?;
                        if self.cx.vbank()[other].is_constant() {
                            let mut base_type = Some(trial.fit_type);
                            let (voff, vsize) = {
                                let v = &self.cx.vbank()[other];
                                (v.offset(), v.size())
                            };
                            let mut off = sign_extend(voff as i64, vsize * 8 - 1);
                            if trial.max_length != 0 {
                                if off < 0 || off >= trial.max_length as i64 {
                                    base_type = None;
                                    score = -1; // Offset doesn't land in allowed range
                                } else {
                                    max_length = trial.max_length;
                                }
                            }
                            while off != 0 {
                                let Some(bt) = base_type else { break };
                                let mut par: Option<TypeId> = None;
                                let mut par_off: i64 = 0;
                                base_type =
                                    self.cx.types_mut().down_chain(bt, &mut off, &mut par, &mut par_off, true)?;
                            }
                            if let Some(bt) = base_type {
                                res_type = Some(bt);
                                let pt = self.ptr_to(bt).ok_or_else(|| err("Pointer without target"))?;
                                max_length = self.size_of(pt);
                                score = 5;
                            }
                        } else if trial.max_length != 0 {
                            score = 1;
                            let mut el_size: i32 = 1;
                            let vbank = self.cx.vbank();
                            if vbank[other].is_written() {
                                if let Some(mult_op) = vbank[other].def() {
                                    if self.cx.obank()[mult_op].code() == OpCode::CpuiIntMult {
                                        let mult_vn = self.input(mult_op, 1)?;
                                        if self.cx.vbank()[mult_vn].is_constant() {
                                            el_size = self.cx.vbank()[mult_vn].offset() as i32;
                                        }
                                    }
                                }
                            }
                            let pt = self.ptr_to(trial.fit_type).ok_or_else(|| err("Pointer without target"))?;
                            if self.cx.types().get(pt).align_size() == el_size {
                                score = if el_size == trial.max_length {
                                    2 // Only one element available, but variable index
                                } else {
                                    5
                                };
                                res_type = Some(trial.fit_type);
                                max_length = trial.max_length;
                            }
                        } else {
                            score = 5; // Indexing into something that is not an array
                        }
                    }
                } else if matches!(meta, Metatype::Int | Metatype::Uint | Metatype::Unknown) {
                    score = 1;
                    res_type = Some(trial.fit_type);
                } else if meta == Metatype::Bool {
                    score = -3;
                } else {
                    score = -5; // ARRAY STRUCT UNION CODE FLOAT
                }
            }
            CpuiInt2comp => {
                if is_composite_or_float(meta) {
                    score = -5;
                } else if matches!(meta, Metatype::Ptr | Metatype::Unknown | Metatype::Bool) {
                    score = -1;
                } else if meta == Metatype::Int {
                    score = 5;
                }
            }
            CpuiIntNegate | CpuiIntXor | CpuiIntAnd | CpuiIntOr | CpuiPopcount | CpuiLzcount => {
                score = Self::bit_op_score(meta);
            }
            CpuiIntLeft | CpuiIntRight => {
                if trial.inslot == 0 {
                    score = Self::bit_op_score(meta);
                } else if is_composite_or_float(meta) || meta == Metatype::Ptr {
                    score = -5;
                } else {
                    score = 1;
                }
            }
            CpuiIntSright => {
                if trial.inslot == 0 {
                    if is_composite_or_float(meta) {
                        score = -5;
                    } else if matches!(meta, Metatype::Ptr | Metatype::Bool | Metatype::Uint | Metatype::Unknown) {
                        score = -1;
                    } else {
                        score = 2;
                    }
                } else if is_composite_or_float(meta) || meta == Metatype::Ptr {
                    score = -5;
                } else {
                    score = 1;
                }
            }
            CpuiIntMult => {
                if is_composite_or_float(meta) {
                    score = -10;
                } else if matches!(meta, Metatype::Ptr | Metatype::Bool) {
                    score = -2;
                } else {
                    score = 5;
                }
            }
            CpuiIntDiv | CpuiIntRem => {
                if is_composite_or_float(meta) {
                    score = -10;
                } else if matches!(meta, Metatype::Ptr | Metatype::Bool) {
                    score = -2;
                } else if matches!(meta, Metatype::Uint | Metatype::Unknown) {
                    score = 5;
                }
            }
            CpuiIntSdiv | CpuiIntSrem => {
                if is_composite_or_float(meta) {
                    score = -10;
                } else if matches!(meta, Metatype::Ptr | Metatype::Bool) {
                    score = -2;
                } else if meta == Metatype::Int {
                    score = 5;
                }
            }
            CpuiBoolNegate | CpuiBoolAnd | CpuiBoolXor | CpuiBoolOr => {
                if meta == Metatype::Bool {
                    score = 10;
                } else if matches!(meta, Metatype::Int | Metatype::Uint | Metatype::Unknown) {
                    score = -1;
                } else {
                    score = -10;
                }
            }
            CpuiFloatEqual | CpuiFloatNotequal | CpuiFloatLess | CpuiFloatLessequal | CpuiFloatNan
            | CpuiFloatAdd | CpuiFloatDiv | CpuiFloatMult | CpuiFloatSub | CpuiFloatNeg
            | CpuiFloatAbs | CpuiFloatSqrt | CpuiFloatFloat2float | CpuiFloatTrunc | CpuiFloatCeil
            | CpuiFloatFloor | CpuiFloatRound => {
                score = if meta == Metatype::Float { 10 } else { -10 };
            }
            CpuiFloatInt2float => {
                if is_composite_or_float(meta) {
                    score = -10;
                } else if meta == Metatype::Ptr {
                    score = -5;
                } else if meta == Metatype::Int {
                    score = 5;
                }
            }
            CpuiPiece => {
                if is_composite_or_float(meta) {
                    score = -5;
                }
            }
            CpuiSubpiece => {
                let offset = TypeOp::compute_subpiece_byte_offset(&*self.cx, op)?;
                let out = self.output(op)?;
                res_type = self.score_truncation(trial.fit_type, out, offset, trial.score_index)?;
            }
            CpuiPtradd => {
                if meta == Metatype::Ptr {
                    if trial.inslot == 0 {
                        let ptrto = self.ptr_to(trial.fit_type).ok_or_else(|| err("Pointer without target"))?;
                        let elsize = self.cx.vbank()[self.input(op, 2)?].offset();
                        if self.cx.types().get(ptrto).align_size() as u64 == elsize {
                            score = 10;
                            res_type = Some(trial.fit_type);
                        }
                    } else {
                        score = -10;
                    }
                } else if is_composite_or_float(meta) {
                    score = -5;
                } else {
                    score = 1;
                }
            }
            CpuiSegmentop => {
                if trial.inslot == 2 {
                    if meta == Metatype::Ptr {
                        score = 5;
                    } else if is_composite_or_float(meta) {
                        score = -5;
                    } else {
                        score = -1;
                    }
                } else if is_composite_or_float(meta) || meta == Metatype::Ptr {
                    score = -2;
                }
            }
            _ => score = -10, // Doesn't fit
        }
        self.scores[trial.score_index] += score;
        if let Some(rt) = res_type {
            if !last_level {
                let out = self.output(op)?;
                self.new_trials_down(out, rt, trial.score_index, max_length)?;
            }
        }
        Ok(())
    }

    /// The common scoring of `INT_NEGATE`, `INT_XOR`, `INT_AND`, `INT_OR`, `POPCOUNT`, `LZCOUNT`
    /// and the shifted operand of `INT_LEFT` / `INT_RIGHT`.
    fn bit_op_score(meta: Metatype) -> i32 {
        if is_composite_or_float(meta) {
            -5
        } else if matches!(meta, Metatype::Ptr | Metatype::Bool) {
            -1
        } else if matches!(meta, Metatype::Uint | Metatype::Unknown) {
            2
        } else {
            0
        }
    }

    /// Try to fit the trial following data-flow up (`scoreTrialUp`).
    fn score_trial_up(&mut self, trial: &Trial, last_level: bool) -> CoreResult<()> {
        if trial.direction == Direction::FitDown {
            return Ok(()); // Trial doesn't push in this direction
        }
        let (written, constant) = {
            let v = &self.cx.vbank()[trial.vn];
            (v.is_written(), v.is_constant())
        };
        if !written {
            if constant {
                self.score_constant_fit(trial);
            }
            return Ok(()); // Nothing to propagate up through
        }
        let mut score = 0;
        let mut res_type: Option<TypeId> = None; // Assume by default we don't propagate
        let mut max_length = 0;
        let mut newslot = 0usize;
        let meta = self.meta_of(trial.fit_type);
        let def = self.cx.vbank()[trial.vn].def().ok_or_else(|| err("Written varnode has no defining op"))?;
        let code = self.cx.obank()[def].code();
        use OpCode::*;
        match code {
            CpuiCopy | CpuiMultiequal | CpuiIndirect => {
                res_type = Some(trial.fit_type); // No score, but we can propagate
                max_length = trial.max_length;
                newslot = 0;
            }
            CpuiLoad => {
                let in1_size = self.vn_size(self.input(def, 1)?);
                res_type = Some(self.cx.types_mut().get_type_pointer_strip_array(in1_size, trial.fit_type, 1)?);
                max_length = self.size_of(trial.fit_type);
                newslot = 1; // No score, but we can propagate
            }
            CpuiCall | CpuiCallother | CpuiCallind => {
                let proto = self.cx.call_proto(def);
                score = self.score_return_type(trial.fit_type, proto.as_ref());
            }
            CpuiIntEqual | CpuiIntNotequal | CpuiIntSless | CpuiIntSlessequal | CpuiIntScarry
            | CpuiIntSborrow | CpuiIntLess | CpuiIntLessequal | CpuiIntCarry | CpuiBoolNegate
            | CpuiBoolAnd | CpuiBoolXor | CpuiBoolOr | CpuiFloatEqual | CpuiFloatNotequal
            | CpuiFloatLess | CpuiFloatLessequal | CpuiFloatNan => {
                if meta == Metatype::Bool {
                    score = 10;
                } else if self.size_of(trial.fit_type) == 1 {
                    score = 1;
                } else {
                    score = -10;
                }
            }
            CpuiIntAdd | CpuiIntSub | CpuiPtrsub => {
                if meta == Metatype::Ptr {
                    score = 5;
                    let in1 = self.input(def, 1)?;
                    if trial.max_length == 0 && self.cx.vbank()[in1].is_constant() {
                        let ptrto = self.ptr_to(trial.fit_type).ok_or_else(|| err("Pointer without target"))?;
                        if self.cx.types().get(ptrto).align_size() == self.cx.vbank()[in1].offset() as i32 {
                            score += 1;
                        }
                    }
                } else if matches!(meta, Metatype::Int | Metatype::Uint) {
                    score = 5; // Don't try to back up further
                } else if is_composite_or_float(meta) {
                    score = -5;
                } else {
                    score = 1; // BOOL UNKNOWN
                }
            }
            CpuiInt2comp => {
                if is_composite_or_float(meta) {
                    score = -5;
                } else if matches!(meta, Metatype::Ptr | Metatype::Unknown | Metatype::Bool) {
                    score = -1;
                } else if meta == Metatype::Int {
                    score = 5;
                }
            }
            CpuiIntNegate | CpuiIntXor | CpuiIntAnd | CpuiIntOr | CpuiPopcount | CpuiLzcount
            | CpuiIntLeft | CpuiIntRight => {
                score = Self::bit_op_score(meta);
            }
            CpuiIntSright => {
                if is_composite_or_float(meta) {
                    score = -5;
                } else if matches!(meta, Metatype::Ptr | Metatype::Bool | Metatype::Uint | Metatype::Unknown) {
                    score = -1;
                } else {
                    score = 2;
                }
            }
            CpuiIntMult => {
                if is_composite_or_float(meta) {
                    score = -10;
                } else if matches!(meta, Metatype::Ptr | Metatype::Bool) {
                    score = -2;
                } else {
                    score = 5;
                }
            }
            CpuiIntDiv | CpuiIntRem => {
                if is_composite_or_float(meta) {
                    score = -10;
                } else if matches!(meta, Metatype::Ptr | Metatype::Bool) {
                    score = -2;
                } else if matches!(meta, Metatype::Uint | Metatype::Unknown) {
                    score = 5;
                }
            }
            CpuiIntSdiv | CpuiIntSrem => {
                if is_composite_or_float(meta) {
                    score = -10;
                } else if matches!(meta, Metatype::Ptr | Metatype::Bool) {
                    score = -2;
                } else if meta == Metatype::Int {
                    score = 5;
                }
            }
            CpuiFloatAdd | CpuiFloatDiv | CpuiFloatMult | CpuiFloatSub | CpuiFloatNeg
            | CpuiFloatAbs | CpuiFloatSqrt | CpuiFloatFloat2float | CpuiFloatCeil | CpuiFloatFloor
            | CpuiFloatRound | CpuiFloatInt2float => {
                score = if meta == Metatype::Float { 10 } else { -10 };
            }
            CpuiFloatTrunc => {
                score = if matches!(meta, Metatype::Int | Metatype::Uint) { 2 } else { -2 };
            }
            CpuiPiece => {
                if matches!(meta, Metatype::Float | Metatype::Bool) {
                    score = -5;
                } else if matches!(meta, Metatype::Code | Metatype::Ptr) {
                    score = -2;
                }
            }
            CpuiSubpiece => {
                if matches!(meta, Metatype::Int | Metatype::Uint | Metatype::Bool) {
                    let in1 = self.input(def, 1)?;
                    score = if self.cx.vbank()[in1].offset() == 0 { 3 } else { 1 }; // Likely truncation
                } else {
                    score = -5;
                }
            }
            CpuiPtradd => {
                if meta == Metatype::Ptr {
                    let ptrto = self.ptr_to(trial.fit_type).ok_or_else(|| err("Pointer without target"))?;
                    let elsize = self.cx.vbank()[self.input(def, 2)?].offset();
                    score = if self.cx.types().get(ptrto).align_size() as u64 == elsize { 10 } else { 2 };
                } else if is_composite_or_float(meta) {
                    score = -5;
                } else {
                    score = 1;
                }
            }
            _ => score = -10, // Datatype doesn't fit
        }
        self.scores[trial.score_index] += score;
        if let Some(rt) = res_type {
            if !last_level {
                self.new_trials(def, newslot, rt, trial.score_index, max_length)?;
            }
        }
        Ok(())
    }

    /// Score a truncation in the data-flow (`scoreTruncation`).
    ///
    /// The truncation may be an explicit `SUBPIECE`, or it may be implied. A score is computed for
    /// fitting a given data-type to the truncation, and a possible data-type to recurse is also
    /// computed. `offset` is the number of bytes truncated off the start of the data-type.
    fn score_truncation(
        &mut self,
        ct: TypeId,
        vn: VarnodeId,
        offset: i32,
        score_index: usize,
    ) -> CoreResult<Option<TypeId>> {
        let vn_size = self.vn_size(vn);
        let first = ct;
        let mut ct = Some(ct);
        let score;
        if self.meta_of(first) == Metatype::Union {
            let union_dt = first;
            ct = None; // Don't recurse a data-type from truncation of a union
            let mut sc = -10; // Negative score if the union has no field matching the size
            let fields: Vec<(i32, TypeId)> = self
                .cx
                .types()
                .get(union_dt)
                .as_union()
                .map(|u| u.fields.iter().map(|f| (f.offset, f.ty)).collect())
                .unwrap_or_default();
            for (foff, fty) in fields {
                if foff == offset && self.size_of(fty) == vn_size {
                    sc = 10;
                    if self.result.base() == union_dt {
                        sc += 5;
                    }
                    break;
                }
            }
            score = sc;
        } else {
            let mut sc = 10; // If we can find a size match for the truncation
            let mut cur_off = offset as i64;
            while let Some(c) = ct {
                if cur_off == 0 && self.size_of(c) == vn_size {
                    break;
                }
                let meta = self.meta_of(c);
                if meta == Metatype::Int || meta == Metatype::Uint {
                    if self.size_of(c) as i64 >= vn_size as i64 + cur_off {
                        sc = 1; // Size doesn't match, but still possibly a reasonable operation
                        break;
                    }
                } else if meta == Metatype::Array {
                    let el = self.cx.types().depend(c, 0).ok_or_else(|| err("Array without element"))?;
                    let al = self.cx.types().get(el).align_size();
                    if al < vn_size {
                        if al <= 0 {
                            return Err(err("Array element has no alignment size"));
                        }
                        if (cur_off + vn_size as i64) % al as i64 != 0 {
                            sc = -5; // Varnode is unaligned with array elements
                        } else {
                            sc = 1; // Varnode covers array elements
                        }
                        break;
                    }
                }
                match self.cx.types_mut().get_sub_type(c, cur_off)? {
                    Some((sub, newoff)) => {
                        ct = Some(sub);
                        cur_off = newoff;
                    }
                    None => ct = None,
                }
            }
            if ct.is_none() {
                sc = -10;
            }
            score = sc;
        }
        self.scores[score_index] += score;
        Ok(ct)
    }

    /// Score a trial data-type against a constant (`scoreConstantFit`).
    ///
    /// Assume the constant has no data-type of its own to match against. Evaluate if the constant
    /// looks like an integer or pointer etc. and score the trial data-type against that.
    fn score_constant_fit(&mut self, trial: &Trial) {
        let (size, val) = {
            let v = &self.cx.vbank()[trial.vn];
            (v.size(), v.offset())
        };
        let meta = self.meta_of(trial.fit_type);
        let score;
        if meta == Metatype::Bool {
            score = if size == 1 && val < 2 { 2 } else { -2 };
        } else if meta == Metatype::Float {
            let mut sc = -1;
            if let Some(format) = self.cx.float_format(size) {
                match format.get_class(val) {
                    FloatClass::Zero => sc = 2,
                    FloatClass::Normalized => {
                        let exp = format.exponent(val);
                        if exp < 7 && exp > -4 {
                            // Check for common exponent range
                            sc = 2;
                        }
                    }
                    _ => {}
                }
            }
            score = sc;
        } else if matches!(meta, Metatype::Int | Metatype::Uint | Metatype::Ptr) {
            if val == 0 {
                score = 2; // Zero is equally valid as pointer or integer
            } else {
                let spc = self.cx.spaces().space(self.cx.default_data_space());
                let mut looks_like_pointer = false;
                if val >= spc.pointer_lower_bound() && val <= spc.pointer_upper_bound() && bit_transitions(val, size) >= 3
                {
                    looks_like_pointer = true;
                }
                score = if meta == Metatype::Ptr {
                    if looks_like_pointer {
                        2
                    } else {
                        -2
                    }
                } else if looks_like_pointer {
                    1
                } else {
                    2
                };
            }
        } else if meta == Metatype::Array {
            score = 0; // Could be multiple values from an array
        } else {
            score = -2;
        }
        self.scores[trial.score_index] += score;
    }

    // ---- driving ---------------------------------------------------------------------------

    /// Score all the current trials (`runOneLevel`). If a trial recurses and this is not the final
    /// pass, build new trials for the recursion.
    fn run_one_level(&mut self, last_pass: bool) -> CoreResult<()> {
        let trials = std::mem::take(&mut self.trial_current);
        let mut outcome = Ok(());
        for trial in &trials {
            self.trial_count += 1;
            if self.trial_count > MAX_TRIALS {
                break; // Absolute number of trials reached
            }
            if let Err(e) = self.score_trial_down(trial, last_pass).and_then(|_| self.score_trial_up(trial, last_pass)) {
                outcome = Err(e);
                break;
            }
        }
        self.trial_current = trials;
        outcome
    }

    /// Assuming scoring is complete, compute the best index (`computeBestIndex`).
    fn compute_best_index(&mut self) -> CoreResult<()> {
        let mut best_score = *self.scores.first().ok_or_else(|| err("No scores"))?;
        let mut best_index = 0usize;
        for (i, &s) in self.scores.iter().enumerate().skip(1) {
            if s > best_score {
                best_score = s;
                best_index = i;
            }
        }
        self.result.field_num = best_index as i32 - 1; // Renormalize score index to field index
        self.result.resolve = self.fields[best_index].ok_or_else(|| err("No data-type for the best field"))?;
        Ok(())
    }

    /// Try to fit each possible field over multiple levels of the data-flow (`run`).
    fn run(&mut self) -> CoreResult<()> {
        self.trial_count = 0;
        for pass in 0..MAX_PASSES {
            if self.trial_current.is_empty() {
                break;
            }
            if self.trial_count > THRESHOLD {
                break; // Threshold reached, don't score any more trials
            }
            if pass + 1 == MAX_PASSES {
                self.run_one_level(true)?;
            } else {
                self.run_one_level(false)?;
                std::mem::swap(&mut self.trial_current, &mut self.trial_next);
                self.trial_next.clear();
            }
        }
        Ok(())
    }

    // ---- the three constructors ------------------------------------------------------------

    fn init_edge(&mut self, parent_type: TypeId, op: OpId, slot: i32) -> CoreResult<()> {
        if self.test_simple_cases(op, slot, parent_type)? {
            return Ok(());
        }
        let word_size = if self.meta_of(parent_type) == Metatype::Ptr {
            self.cx.types().get(parent_type).as_pointer().map_or(0, |p| p.wordsize)
        } else {
            0
        };
        let base = self.result.base_type;
        let num_fields = self.cx.types().num_depend(base);
        self.scores = vec![0; num_fields + 1];
        self.fields = vec![None; num_fields + 1];
        let parent_size = self.size_of(parent_type);
        let vn;
        if slot < 0 {
            vn = self.output(op)?;
            if self.vn_size(vn) != parent_size {
                self.scores[0] -= 10; // Data-type does not even match size of varnode
            } else {
                self.trial_current.push(Self::up_trial(vn, parent_type, 0, 0));
            }
        } else {
            vn = self.input(op, slot as usize)?;
            if self.vn_size(vn) != parent_size {
                self.scores[0] -= 10;
            } else {
                self.trial_current.push(Self::down_trial(op, slot, vn, parent_type, 0, 0));
            }
        }
        self.fields[0] = Some(parent_type);
        let opc = self.cx.obank()[op].code();
        // If the varnode is not a pointer or is not used in pointer arithmetic
        if word_size == 0
            || matches!(
                opc,
                OpCode::CpuiIntAdd | OpCode::CpuiPtradd | OpCode::CpuiPtrsub | OpCode::CpuiStore | OpCode::CpuiLoad
            )
        {
            self.scores[0] -= 1; // Without any other information, prefer a resolution from a specific field
        }
        self.visited.insert((vn, 0));
        for i in 0..num_fields {
            let mut field_type = self
                .cx
                .types()
                .depend(base, i)
                .ok_or_else(|| err("Union field does not exist"))?;
            let mut max_length = 0;
            if word_size != 0 {
                // If this is a pointer
                if self.meta_of(field_type) == Metatype::Array {
                    // Array gets stripped
                    max_length = self.size_of(field_type); // Keep track of original array size
                } else if self.size_of(field_type) < self.size_of(base) {
                    max_length = self.size_of(field_type);
                }
                // Create pointer to field type
                field_type = self.cx.types_mut().get_type_pointer_strip_array(parent_size, field_type, word_size)?;
            }
            if self.vn_size(vn) != self.size_of(field_type) {
                self.scores[i + 1] -= 10; // Data-type does not even match size of varnode, don't create trial
            } else if slot < 0 {
                self.trial_current.push(Self::up_trial(vn, field_type, i + 1, max_length));
            } else {
                self.trial_current.push(Self::down_trial(op, slot, vn, field_type, i + 1, max_length));
            }
            self.fields[i + 1] = Some(field_type);
            self.visited.insert((vn, (i + 1) as i32));
        }
        self.run()?;
        self.compute_best_index()
    }

    /// The type of the union's fields as `(offset, data-type)`.
    fn union_fields(&self, union_type: TypeId) -> CoreResult<Vec<(i32, TypeId)>> {
        self.cx
            .types()
            .get(union_type)
            .as_union()
            .map(|u| u.fields.iter().map(|f| (f.offset, f.ty)).collect())
            .ok_or_else(|| err("Expecting a union data-type"))
    }

    /// Narrow the resolved data-type to the truncated piece (`getExactPiece`). Where there is no
    /// such piece (a null data-type in C++, which would crash `Funcdata::getUnionField` on the
    /// edge) the un-narrowed field data-type is kept: the record still names the field, and
    /// `getUnionField` finds no size match.
    fn finish_truncated(&mut self, offset: i32, size: i32) -> CoreResult<()> {
        let res = self.result.resolve;
        if let Some(t) = self.cx.types_mut().get_exact_piece(res, offset, size)? {
            self.result.resolve = t;
        }
        Ok(())
    }

    fn init_subpiece(&mut self, union_type: TypeId, offset: i32, op: OpId) -> CoreResult<()> {
        let vn = self.output(op)?;
        let vn_size = self.vn_size(vn);
        let ufields = self.union_fields(union_type)?;
        let num_fields = ufields.len();
        self.scores = vec![0; num_fields + 1];
        self.fields = vec![None; num_fields + 1];
        self.fields[0] = Some(union_type);
        self.scores[0] = -10;
        for (i, &(foff, fty)) in ufields.iter().enumerate() {
            self.fields[i + 1] = Some(fty);
            if self.size_of(fty) != vn_size || foff != offset {
                self.scores[i + 1] = -10;
                continue;
            }
            self.new_trials_down(vn, fty, i + 1, 0)?;
        }
        std::mem::swap(&mut self.trial_current, &mut self.trial_next);
        if self.trial_current.len() > 1 {
            self.run()?;
        }
        self.compute_best_index()?;
        self.finish_truncated(offset, vn_size)
    }

    fn init_truncation(&mut self, union_type: TypeId, offset: i32, op: OpId, slot: i32) -> CoreResult<()> {
        if self.test_simple_cases(op, slot, union_type)? {
            return Ok(());
        }
        let vn = if slot < 0 { self.output(op)? } else { self.input(op, slot as usize)? };
        let ufields = self.union_fields(union_type)?;
        let num_fields = ufields.len();
        self.scores = vec![0; num_fields + 1];
        self.fields = vec![None; num_fields + 1];
        self.fields[0] = Some(union_type);
        self.scores[0] = -10; // Assume the untruncated entire union is not a good fit
        for (i, &(foff, fty)) in ufields.iter().enumerate() {
            self.fields[i + 1] = Some(fty);
            // Score the implied truncation
            if let Some(ct) = self.score_truncation(fty, vn, offset - foff, i + 1)? {
                if slot < 0 {
                    self.trial_current.push(Self::up_trial(vn, ct, i + 1, 0)); // Try to flow backward
                } else {
                    self.trial_current.push(Self::down_trial(op, slot, vn, ct, i + 1, 0)); // Flow downward
                }
                self.visited.insert((vn, (i + 1) as i32));
            }
        }
        if self.trial_current.len() > 1 {
            self.run()?;
        }
        self.compute_best_index()?;
        let vn_size = self.vn_size(vn);
        self.finish_truncated(offset, vn_size)
    }
}
