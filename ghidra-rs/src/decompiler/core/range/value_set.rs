//! [`ValueSet`], [`ValueSetRead`], [`Partition`] and the [`Widener`] strategies
//! (`ValueSet`, `ValueSetRead`, `Partition`, `Widener`, `WidenerFull`, `WidenerNone` in
//! `rangeutil.hh/.cc`).
//!
//! In C++ a `ValueSet` points at its `Varnode` (and the varnode points back through the
//! `Varnode::temp` union), and the solver threads the sets into an intrusive linked list of
//! `ValueSet *` and `Partition *`. Here the sets live in one `Vec` owned by the
//! [`ValueSetSolver`](super::ValueSetSolver) and everything else is an index into it; the
//! varnode-to-set direction is the solver's side table. See `docs/decompiler-shapes.md` (D22).

use crate::decompiler::core::ir::{IrGraph, OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::circle_range::CircleRange;

/// A constraint attached to a [`ValueSet`] (`ValueSet::Equation`): a further restriction on the
/// set of one input of the operation producing the varnode, arising from a branch condition.
#[derive(Clone, Copy, Debug)]
pub struct Equation {
    pub(super) slot: usize,
    pub(super) type_code: i32,
    pub(super) range: CircleRange,
}

impl Equation {
    /// An equation restricting input `slot` to `rng`, for values of characteristic `type_code`
    /// (`Equation(s,tc,rng)`).
    pub fn new(slot: usize, type_code: i32, rng: CircleRange) -> Equation {
        Equation { slot, type_code, range: rng }
    }
    /// The input slot the constraint is attached to.
    pub const fn slot(&self) -> usize {
        self.slot
    }
    /// The constraint characteristic: 0 absolute, 1 relative to a spacebase register.
    pub const fn type_code(&self) -> i32 {
        self.type_code
    }
    /// The range constraint.
    pub const fn range(&self) -> &CircleRange {
        &self.range
    }
}

/// A range of values attached to a varnode within the data-flow subsystem the
/// [`ValueSetSolver`](super::ValueSetSolver) analyses (`ValueSet`).
///
/// The value is the [`CircleRange`], read as absolute values (`type_code == 0`) or as offsets from
/// a stack pointer or other special register (`type_code != 0`). It is also a node of the
/// sub-graph overlaying the function's data-flow.
#[derive(Clone, Debug)]
pub struct ValueSet {
    pub(super) type_code: i32,
    pub(super) num_params: usize,
    pub(super) count: i32,
    pub(super) op_code: OpCode,
    pub(super) left_is_stable: bool,
    pub(super) right_is_stable: bool,
    /// The varnode this set describes; `None` only for the simulated root of the ordering.
    pub(super) vn: Option<VarnodeId>,
    pub(super) vn_size: i32,
    pub(super) range: CircleRange,
    pub(super) equations: Vec<Equation>,
    /// Index of the [`Partition`] this set heads, if it is a component head.
    pub(super) part_head: Option<usize>,
    /// Index of the next set in iteration order.
    pub(super) next: Option<usize>,
}

impl ValueSet {
    /// Maximum step inferred for a value set (`ValueSet::MAX_STEP`).
    pub const MAX_STEP: i32 = 32;

    /// The simulated root node of the topological ordering: no varnode.
    pub(super) fn root() -> ValueSet {
        ValueSet {
            type_code: 0,
            num_params: 0,
            count: 0,
            op_code: OpCode::CpuiMax,
            left_is_stable: false,
            right_is_stable: false,
            vn: None,
            vn_size: 0,
            range: CircleRange::default(),
            equations: Vec::new(),
            part_head: None,
            next: None,
        }
    }

    /// Attach a new set to `vn` and set its initial values (`setVarnode`):
    ///
    /// * a relative (`t_code != 0`) varnode gets offset 0,
    /// * a written varnode starts empty,
    /// * a constant gets the single value,
    /// * any other (input) varnode gets every value.
    ///
    /// `INDIRECT` is treated as `COPY`.
    pub(super) fn for_varnode(ir: &IrGraph, vn: VarnodeId, t_code: i32) -> ValueSet {
        let v = &ir.vbank[vn];
        let mut vs = ValueSet::root();
        vs.type_code = t_code;
        vs.vn = Some(vn);
        vs.vn_size = v.size();
        if vs.type_code != 0 {
            vs.op_code = OpCode::CpuiMax;
            vs.num_params = 0;
            vs.range.set_single(0, v.size()); // Treat as offset of 0 relative to special value
            vs.left_is_stable = true;
            vs.right_is_stable = true;
        } else if v.is_written() {
            let def = v.def().map(|op| &ir.obank[op]);
            vs.op_code = def.map_or(OpCode::CpuiMax, |op| op.code());
            if vs.op_code == OpCode::CpuiIndirect {
                // Treat CPUI_INDIRECT as CPUI_COPY
                vs.num_params = 1;
                vs.op_code = OpCode::CpuiCopy;
            } else {
                vs.num_params = def.map_or(0, |op| op.num_input());
            }
            vs.left_is_stable = false;
            vs.right_is_stable = false;
        } else if v.is_constant() {
            vs.op_code = OpCode::CpuiMax;
            vs.num_params = 0;
            vs.range.set_single(v.offset(), v.size());
            vs.left_is_stable = true;
            vs.right_is_stable = true;
        } else {
            // Some other form of input
            vs.op_code = OpCode::CpuiMax;
            vs.num_params = 0;
            vs.type_code = 0;
            vs.range.set_full(v.size());
            vs.left_is_stable = false;
            vs.right_is_stable = false;
        }
        vs
    }

    /// Mark the set as possibly containing any value (`setFull`).
    pub(super) fn set_full(&mut self) {
        self.range.set_full(self.vn_size);
        self.type_code = 0;
    }

    /// Insert an equation, keeping the array ordered on slot; an equation goes after existing
    /// ones with the same slot (`addEquation`).
    pub(super) fn add_equation(&mut self, slot: usize, type_code: i32, constraint: CircleRange) {
        let pos = self.equations.iter().position(|e| e.slot > slot).unwrap_or(self.equations.len());
        self.equations.insert(pos, Equation::new(slot, type_code, constraint));
    }

    /// Add a widening landmark: an equation on the pseudo-slot just past the real inputs
    /// (`addLandmark`).
    pub(super) fn add_landmark(&mut self, type_code: i32, constraint: CircleRange) {
        self.add_equation(self.num_params, type_code, constraint);
    }

    /// Does equation number `num` exist, apply to input `slot`, and have this set's type code
    /// (`doesEquationApply`)?
    pub(super) fn does_equation_apply(&self, num: usize, slot: usize) -> bool {
        self.equations
            .get(num)
            .is_some_and(|e| e.slot == slot && e.type_code == self.type_code)
    }

    /// The current iteration count (`getCount`).
    pub const fn get_count(&self) -> i32 {
        self.count
    }

    /// The range of a landmark equation, if one is attached (`getLandMark`). Any equation of the
    /// right type code can serve; the first such is returned.
    pub fn get_landmark(&self) -> Option<&CircleRange> {
        self.equations.iter().find(|e| e.type_code == self.type_code).map(|e| &e.range)
    }

    /// 0 for a normal constant, 1 for spacebase relative (`getTypeCode`).
    pub const fn get_type_code(&self) -> i32 {
        self.type_code
    }
    /// The varnode this set is attached to (`getVarnode`); `None` for the simulated root.
    pub const fn get_varnode(&self) -> Option<VarnodeId> {
        self.vn
    }
    /// The range of values (`getRange`).
    pub const fn get_range(&self) -> &CircleRange {
        &self.range
    }
    /// The op-code defining the varnode, `CpuiMax` for a constant or input. `INDIRECT` reads as
    /// `COPY`.
    pub const fn get_op_code(&self) -> OpCode {
        self.op_code
    }
    /// Number of input parameters of the defining op.
    pub const fn num_params(&self) -> usize {
        self.num_params
    }
    /// The equations attached to this set, ordered on slot.
    pub fn equations(&self) -> &[Equation] {
        &self.equations
    }
    /// Did the left boundary stay put in the last iteration (`isLeftStable`)?
    pub const fn is_left_stable(&self) -> bool {
        self.left_is_stable
    }
    /// Did the right boundary stay put in the last iteration (`isRightStable`)?
    pub const fn is_right_stable(&self) -> bool {
        self.right_is_stable
    }
}

/// A run of nodes, in the weak topological ordering, that are iterated together (`Partition`).
/// The nodes are chained through [`ValueSet::next`]; this holds the first and last.
#[derive(Clone, Copy, Debug, Default)]
pub struct Partition {
    pub(super) start_node: Option<usize>,
    pub(super) stop_node: Option<usize>,
    pub(super) is_dirty: bool,
}

/// The value set at the point a varnode is *read* by a particular op and slot: the varnode's
/// set, possibly narrowed by control-flow constraints that hold at that read (`ValueSetRead`).
/// Computed as a final step after the main iteration.
#[derive(Clone, Debug)]
pub struct ValueSetRead {
    pub(super) type_code: i32,
    pub(super) slot: usize,
    pub(super) op: OpId,
    pub(super) range: CircleRange,
    pub(super) equation_constraint: CircleRange,
    pub(super) equation_type_code: i32,
    pub(super) left_is_stable: bool,
    pub(super) right_is_stable: bool,
}

impl ValueSetRead {
    /// A read-set for input `slot` of `op` (`setPcodeOp`), with no equation yet.
    pub(super) fn new(op: OpId, slot: usize) -> ValueSetRead {
        ValueSetRead {
            type_code: 0,
            slot,
            op,
            range: CircleRange::default(),
            equation_constraint: CircleRange::default(),
            equation_type_code: -1,
            left_is_stable: false,
            right_is_stable: false,
        }
    }

    /// Record a restriction if it applies to this read's slot (`addEquation`).
    pub(super) fn add_equation(&mut self, slot: usize, type_code: i32, constraint: CircleRange) {
        if self.slot == slot {
            self.equation_type_code = type_code;
            self.equation_constraint = constraint;
        }
    }

    /// The op doing the read.
    pub const fn get_op(&self) -> OpId {
        self.op
    }
    /// The slot being read.
    pub const fn get_slot(&self) -> usize {
        self.slot
    }
    /// 0 for a normal constant, 1 for spacebase relative (`getTypeCode`).
    pub const fn get_type_code(&self) -> i32 {
        self.type_code
    }
    /// The range of values at the read (`getRange`).
    pub const fn get_range(&self) -> &CircleRange {
        &self.range
    }
    /// Did the left boundary stay put in the last iteration (`isLeftStable`)?
    pub const fn is_left_stable(&self) -> bool {
        self.left_is_stable
    }
    /// Did the right boundary stay put in the last iteration (`isRightStable`)?
    pub const fn is_right_stable(&self) -> bool {
        self.right_is_stable
    }
}

/// A widening strategy for the [`ValueSetSolver`](super::ValueSetSolver) iteration (`Widener`).
///
/// The widener decides when a set is *frozen* (no more change) and when, and by how much, a set
/// is artificially enlarged to reach its stable state sooner.
pub trait Widener {
    /// On entering a fresh partition, the value the iteration counter of its head `value_set`
    /// resets to (`determineIterationReset`).
    fn determine_iteration_reset(&self, value_set: &ValueSet) -> i32;

    /// Has `value_set` been frozen for the rest of the iteration (`checkFreeze`)?
    fn check_freeze(&self, value_set: &ValueSet) -> bool;

    /// For an iteration that is not stabilizing, try to widen the set. `range` is the set's
    /// previous range and receives the result; `new_range` is the current iteration. `false`
    /// if widening failed, which makes the caller set the value set to full (`doWidening`).
    fn do_widening(
        &self,
        value_set: &ValueSet,
        range: &mut CircleRange,
        new_range: &CircleRange,
    ) -> bool;
}

/// Normal widening (`WidenerFull`): at iteration `widen_iteration` widen against a landmark,
/// holding the stable boundary constant (or give up and produce a full range); at
/// `full_iteration` produce a full range.
#[derive(Clone, Copy, Debug)]
pub struct WidenerFull {
    widen_iteration: i32,
    full_iteration: i32,
}

impl WidenerFull {
    /// Widen at iteration 2, full at iteration 5 (the C++ defaults).
    pub const fn new() -> WidenerFull {
        WidenerFull { widen_iteration: 2, full_iteration: 5 }
    }
    /// Widen and go full at the given iterations (`WidenerFull(wide,full)`).
    pub const fn with_iterations(wide: i32, full: i32) -> WidenerFull {
        WidenerFull { widen_iteration: wide, full_iteration: full }
    }
}

impl Default for WidenerFull {
    fn default() -> Self {
        WidenerFull::new()
    }
}

impl Widener for WidenerFull {
    fn determine_iteration_reset(&self, value_set: &ValueSet) -> i32 {
        if value_set.get_count() >= self.widen_iteration {
            return self.widen_iteration; // Reset to point just after any widening
        }
        0 // Delay widening, if we haven't performed it yet
    }

    fn check_freeze(&self, value_set: &ValueSet) -> bool {
        value_set.get_range().is_full()
    }

    fn do_widening(
        &self,
        value_set: &ValueSet,
        range: &mut CircleRange,
        new_range: &CircleRange,
    ) -> bool {
        let count = value_set.get_count();
        if count < self.widen_iteration {
            *range = *new_range;
            return true;
        } else if count == self.widen_iteration {
            if let Some(landmark) = value_set.get_landmark() {
                let left_is_stable = range.get_min() == new_range.get_min();
                *range = *new_range; // Preserve any new step information
                if landmark.contains(range) {
                    range.widen(landmark, left_is_stable);
                    return true;
                }
                let mut constraint = *landmark;
                constraint.invert();
                if constraint.contains(range) {
                    range.widen(&constraint, left_is_stable);
                    return true;
                }
            }
        } else if count < self.full_iteration {
            *range = *new_range;
            return true;
        }
        false // Constrained widening failed (set to full)
    }
}

/// Freezes value sets at a fixed iteration instead of widening (`WidenerNone`): the sets keep the
/// first few values that reach each varnode, which shows the initial value and often the step.
#[derive(Clone, Copy, Debug)]
pub struct WidenerNone {
    freeze_iteration: i32,
}

impl WidenerNone {
    /// Freeze at iteration 3 (the C++ default).
    pub const fn new() -> WidenerNone {
        WidenerNone { freeze_iteration: 3 }
    }
}

impl Default for WidenerNone {
    fn default() -> Self {
        WidenerNone::new()
    }
}

impl Widener for WidenerNone {
    fn determine_iteration_reset(&self, value_set: &ValueSet) -> i32 {
        if value_set.get_count() >= self.freeze_iteration {
            return self.freeze_iteration; // Reset to point just after any widening
        }
        value_set.get_count()
    }

    fn check_freeze(&self, value_set: &ValueSet) -> bool {
        if value_set.get_range().is_full() {
            return true;
        }
        value_set.get_count() >= self.freeze_iteration
    }

    fn do_widening(
        &self,
        _value_set: &ValueSet,
        range: &mut CircleRange,
        new_range: &CircleRange,
    ) -> bool {
        *range = *new_range;
        true
    }
}
