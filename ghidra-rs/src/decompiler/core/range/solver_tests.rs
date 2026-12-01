//! Tests of [`ValueSet`], the [`Widener`]s, [`CircleRange::pull_back`] and the
//! [`ValueSetSolver`] on small hand-built control-flow graphs.
//!
//! `unittests/` has no value-set test, so the expected ranges were worked out by hand from the
//! C++ algorithm (each test says how).

use crate::decompiler::core::address::Address;
use crate::decompiler::core::ir::{varnode_flags, BlockId, FuncGraph, IrGraph, OpId, VarnodeId};
use crate::decompiler::core::space::{space_flags as sfl, AddrSpace, SpaceId};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::types::{CoreTypeSet, Metatype, TypeEnvironment, TypeFactory, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::*;

const RAM: SpaceId = SpaceId(2);
const REG: SpaceId = SpaceId(3);
const UNIQ: SpaceId = SpaceId(4);
const IOP: SpaceId = SpaceId(5);

fn ram(o: u64) -> Address {
    Address::new(RAM, o)
}
fn reg(o: u64) -> Address {
    Address::new(REG, o)
}

/// A function under construction.
struct Fx {
    mgr: AddrSpaceManager,
    tf: TypeFactory,
    int4: TypeId,
    f: FuncGraph,
    pc: u64,
    uniq: u64,
}

fn fx() -> Fx {
    let mut mgr = AddrSpaceManager::new();
    mgr.insert_space(AddrSpace::constant()).unwrap();
    mgr.insert_space(AddrSpace::other()).unwrap();
    mgr.insert_space(AddrSpace::processor("ram", false, 8, 1, RAM, sfl::HAS_PHYSICAL, 1, 1)).unwrap();
    mgr.insert_space(AddrSpace::processor("register", false, 8, 1, REG, sfl::HAS_PHYSICAL, 0, 0))
        .unwrap();
    mgr.insert_space(AddrSpace::unique(UNIQ, false, 0)).unwrap();
    mgr.insert_space(AddrSpace::iop(IOP)).unwrap();
    mgr.set_default_code_space(RAM).unwrap();
    mgr.set_default_data_space(RAM).unwrap();
    let env = TypeEnvironment {
        big_endian: false,
        default_size: 8,
        default_data_addr_size: 8,
        stack_pointer_size: Some(8),
        far_pointer: None,
        max_basetype_size: 10,
    };
    let mut tf = TypeFactory::new(env);
    tf.setup_sizes();
    tf.setup_core_types(CoreTypeSet::Sleigh).unwrap();
    let int4 = tf.get_base(4, Metatype::Int).unwrap();
    Fx { mgr, tf, int4, f: FuncGraph::new(UNIQ, 0x1000), pc: 0x1000, uniq: 0x100 }
}

impl Fx {
    fn block(&mut self) -> BlockId {
        let g = self.f.bblocks();
        self.f.blocks.new_block_basic(g).unwrap()
    }
    /// An edge; for a conditional block the false edge is added first.
    fn edge(&mut self, a: BlockId, b: BlockId) {
        let g = self.f.bblocks();
        self.f.blocks.add_edge(g, a, b).unwrap();
    }
    /// Order the blocks and compute dominators.
    fn structure(&mut self) {
        let g = self.f.bblocks();
        let mut roots = Vec::new();
        self.f.blocks.structure_loops(g, &mut roots).unwrap();
        self.f.blocks.calc_forward_dominator(g, &roots).unwrap();
    }
    fn input(&mut self, size: i32, addr: Address) -> VarnodeId {
        let v = self.f.ir.vbank.create(size, addr, self.int4, &self.mgr);
        let IrGraph { vbank, obank } = &mut self.f.ir;
        vbank.set_input(v, &mut obank.view_mut(crate::decompiler::core::ir::NoBlocks)).unwrap()
    }
    fn cnst(&mut self, size: i32, val: u64) -> VarnodeId {
        self.f.ir.new_constant(size, val, &mut self.tf, &self.mgr).unwrap()
    }
    fn set_in(&mut self, op: OpId, vn: VarnodeId, slot: usize) {
        self.f.ir.op_set_input(op, vn, slot, &mut self.tf, &self.mgr).unwrap();
    }
    /// Append a new op to `blk`, with `nin` empty input slots and an output of `out` bytes.
    fn make(&mut self, blk: BlockId, code: OpCode, nin: usize, out: Option<i32>) -> (OpId, Option<VarnodeId>) {
        self.pc += 4;
        let op = self.f.ir.new_op(nin, ram(self.pc));
        self.f.ir.op_set_opcode(op, code);
        self.f.op_insert(op, blk, None).unwrap();
        let o = out.map(|sz| {
            self.uniq += 8;
            let v = self.f.ir.vbank.create(sz, Address::new(UNIQ, self.uniq), self.int4, &self.mgr);
            self.f.ir.op_set_output(op, v, &self.mgr).unwrap()
        });
        (op, o)
    }
    /// An op with all inputs given, returning the op and its output.
    fn ins(&mut self, blk: BlockId, code: OpCode, ins: &[VarnodeId], out: i32) -> (OpId, VarnodeId) {
        let (op, o) = self.make(blk, code, ins.len(), Some(out));
        for (i, &v) in ins.iter().enumerate() {
            self.set_in(op, v, i);
        }
        (op, o.unwrap())
    }
    /// An op with no output (a `CBRANCH`).
    fn cbranch(&mut self, blk: BlockId, cond: VarnodeId) -> OpId {
        let (op, _) = self.make(blk, OpCode::CpuiCbranch, 2, None);
        let dest = self.cnst(1, 0);
        self.set_in(op, dest, 0);
        self.set_in(op, cond, 1);
        op
    }
    fn solve_with<W: Widener>(
        &self,
        sinks: &[VarnodeId],
        reads: &[OpId],
        stack_reg: Option<VarnodeId>,
        widener: &W,
        max: i32,
    ) -> ValueSetSolver {
        let mut s = ValueSetSolver::new();
        s.establish_value_sets(&self.f, sinks, reads, stack_reg, false);
        s.solve(&self.f.ir, max, widener);
        s
    }
}

fn range_of(s: &ValueSetSolver, vn: VarnodeId) -> String {
    s.value_set_of(vn).expect("in system").get_range().to_string()
}

/// A counting loop:
///
/// ```text
/// B0: i0 = COPY start
/// B1: i1 = MULTIEQUAL(i0, i2); c = INT_LESS(i1, limit); CBRANCH c   (false -> B3, true -> B2)
/// B2: i2 = INT_ADD(i1, step)
/// B3: (exit)
/// ```
struct Loop {
    x: Fx,
    i0: VarnodeId,
    i1: VarnodeId,
    i2: VarnodeId,
    add: OpId,
}

fn counting_loop(start: u64, step: u64, limit: Option<u64>) -> Loop {
    let mut x = fx();
    let (b0, b1, b2, b3) = (x.block(), x.block(), x.block(), x.block());
    x.edge(b0, b1);
    x.edge(b1, b3); // false
    x.edge(b1, b2); // true
    x.edge(b2, b1);
    let cs = x.cnst(4, start);
    let (_, i0) = x.ins(b0, OpCode::CpuiCopy, &[cs], 4);
    let (multi, i1) = x.make(b1, OpCode::CpuiMultiequal, 2, Some(4));
    let i1 = i1.unwrap();
    x.set_in(multi, i0, 0);
    if let Some(l) = limit {
        let cl = x.cnst(4, l);
        let (_, c) = x.ins(b1, OpCode::CpuiIntLess, &[i1, cl], 1);
        x.cbranch(b1, c);
    }
    let cstep = x.cnst(4, step);
    let (add, i2) = x.ins(b2, OpCode::CpuiIntAdd, &[i1, cstep], 4);
    x.set_in(multi, i2, 1);
    x.structure();
    Loop { x, i0, i1, i2, add }
}

// ---- ValueSet and the wideners ------------------------------------------------------------------

#[test]
fn value_set_initial_state_follows_the_varnode() {
    let mut x = fx();
    let b = x.block();
    let input = x.input(4, reg(0));
    let c = x.cnst(4, 0x42);
    let (_, w) = x.ins(b, OpCode::CpuiIntAdd, &[input, c], 4);
    let (_, ind) = x.ins(b, OpCode::CpuiCopy, &[w], 4);
    let ir = &x.f.ir;

    let vs = ValueSet::for_varnode(ir, input, 0);
    assert!(vs.get_range().is_full() && !vs.is_left_stable() && vs.get_op_code() == OpCode::CpuiMax);
    assert_eq!(vs.get_type_code(), 0);

    let vs = ValueSet::for_varnode(ir, c, 0);
    assert_eq!(vs.get_range().to_string(), "[42]");
    assert!(vs.is_left_stable() && vs.is_right_stable());

    let vs = ValueSet::for_varnode(ir, w, 0);
    assert!(vs.get_range().is_empty());
    assert_eq!((vs.get_op_code(), vs.num_params()), (OpCode::CpuiIntAdd, 2));

    let vs = ValueSet::for_varnode(ir, ind, 0);
    assert_eq!((vs.get_op_code(), vs.num_params()), (OpCode::CpuiCopy, 1));

    // A relative varnode starts at offset 0 of the special value, whatever it is
    let vs = ValueSet::for_varnode(ir, input, 1);
    assert_eq!(vs.get_type_code(), 1);
    assert_eq!(vs.get_range().to_string(), "[0]");
    assert!(vs.is_left_stable());
}

#[test]
fn equations_stay_ordered_on_slot() {
    let mut x = fx();
    let input = x.input(4, reg(0));
    let mut vs = ValueSet::for_varnode(&x.f.ir, input, 0);
    let r = |a: u64, b: u64| CircleRange::new(a, b, 4, 1);
    vs.add_equation(1, 0, r(1, 2));
    vs.add_equation(0, 0, r(3, 4));
    vs.add_equation(1, 0, r(5, 6));
    let slots: Vec<(usize, u64)> = vs.equations().iter().map(|e| (e.slot(), e.range().get_min())).collect();
    assert_eq!(slots, vec![(0, 3), (1, 1), (1, 5)]);
    assert!(vs.does_equation_apply(0, 0));
    assert!(!vs.does_equation_apply(0, 1));
    assert!(!vs.does_equation_apply(3, 1));
    // The type code has to match as well
    vs.add_equation(2, 1, r(7, 8));
    assert!(!vs.does_equation_apply(3, 2));
    // A landmark is any equation of this set's type
    assert_eq!(vs.get_landmark().map(|l| l.get_min()), Some(3));
    vs.add_landmark(0, r(9, 10));
    // (the input varnode has no op, so the pseudo-slot is 0) and goes after the earlier slot-0 equation
    let at_slot0: Vec<u64> =
        vs.equations().iter().filter(|e| e.slot() == vs.num_params()).map(|e| e.range().get_min()).collect();
    assert_eq!(at_slot0, vec![3, 9]);
}

#[test]
fn widener_full_schedule() {
    let mut x = fx();
    let input = x.input(1, reg(0));
    let mut vs = ValueSet::for_varnode(&x.f.ir, input, 0);
    vs.range = CircleRange::new(0, 3, 1, 1);
    let w = WidenerFull::new();
    let new_range = CircleRange::new(0, 4, 1, 1);

    vs.count = 1;
    assert_eq!(w.determine_iteration_reset(&vs), 0);
    vs.count = 7;
    assert_eq!(w.determine_iteration_reset(&vs), 2);
    assert!(!w.check_freeze(&vs));
    vs.range.set_full(1);
    assert!(w.check_freeze(&vs));
    vs.range = CircleRange::new(0, 3, 1, 1);

    // Before the widening iteration: take the new range
    vs.count = 1;
    let mut r = vs.range;
    assert!(w.do_widening(&vs, &mut r, &new_range));
    assert_eq!(r, new_range);
    // At the widening iteration with no landmark: fail (the caller sets the set full)
    vs.count = 2;
    let mut r = vs.range;
    assert!(!w.do_widening(&vs, &mut r, &new_range));
    // With a landmark that contains the new range: widen the right bound to the landmark
    vs.add_landmark(0, CircleRange::new(0, 10, 1, 1));
    let mut r = vs.range;
    assert!(w.do_widening(&vs, &mut r, &new_range));
    assert_eq!(r.to_string(), "[0,a)");
    // A landmark whose complement contains the new range widens against the complement
    let mut vs2 = ValueSet::for_varnode(&x.f.ir, input, 0);
    vs2.count = 2;
    vs2.range = CircleRange::new(20, 30, 1, 1);
    vs2.add_landmark(0, CircleRange::new(0, 10, 1, 1));
    let mut r = vs2.range;
    assert!(w.do_widening(&vs2, &mut r, &CircleRange::new(20, 31, 1, 1)));
    // left bound stable, so the right bound goes to the complement's right bound: [20,0)
    assert_eq!((r.get_min(), r.get_end()), (20, 0));
    // Between widening and full: take the new range; at full: fail
    vs.count = 4;
    let mut r = vs.range;
    assert!(w.do_widening(&vs, &mut r, &new_range));
    vs.count = 5;
    let mut r = vs.range;
    assert!(!w.do_widening(&vs, &mut r, &new_range));
    // Custom schedule
    let w2 = WidenerFull::with_iterations(1, 3);
    vs.count = 3;
    assert!(!w2.do_widening(&vs, &mut r, &new_range));
    assert_eq!(w2.determine_iteration_reset(&vs), 1);
}

#[test]
fn widener_none_freezes() {
    let mut x = fx();
    let input = x.input(1, reg(0));
    let mut vs = ValueSet::for_varnode(&x.f.ir, input, 0);
    vs.range = CircleRange::new(0, 3, 1, 1);
    let w = WidenerNone::new();
    vs.count = 2;
    assert_eq!(w.determine_iteration_reset(&vs), 2);
    assert!(!w.check_freeze(&vs));
    vs.count = 3;
    assert_eq!(w.determine_iteration_reset(&vs), 3);
    assert!(w.check_freeze(&vs));
    let mut r = vs.range;
    let nr = CircleRange::new(0, 9, 1, 1);
    assert!(w.do_widening(&vs, &mut r, &nr));
    assert_eq!(r, nr);
    vs.count = 0;
    vs.range.set_full(1);
    assert!(w.check_freeze(&vs));
}

// ---- pull_back through IR ops -------------------------------------------------------------------

#[test]
fn pull_back_through_binary_and_unary_ops() {
    let mut x = fx();
    let b = x.block();
    let input = x.input(4, reg(0));
    let c5 = x.cnst(4, 5);
    let (add, _) = x.ins(b, OpCode::CpuiIntAdd, &[input, c5], 4);
    // Same op with the constant first: slot 1 holds the unknown
    let c5b = x.cnst(4, 5);
    let (add2, _) = x.ins(b, OpCode::CpuiIntAdd, &[c5b, input], 4);
    let narrow = x.input(2, reg(0x10));
    let (zext, _) = x.ins(b, OpCode::CpuiIntZext, &[narrow], 4);
    let k = x.cnst(4, 1);
    let (unary_const, _) = x.ins(b, OpCode::CpuiCopy, &[k], 4);
    let input2 = x.input(4, reg(0x20));
    let (two_vars, _) = x.ins(b, OpCode::CpuiIntAdd, &[input, input2], 4);
    let ir = &x.f.ir;

    let mut r = CircleRange::new(10, 20, 4, 1);
    let pb = r.pull_back(ir, add, false).unwrap();
    assert_eq!((pb.vn, pb.const_markup), (input, None));
    assert_eq!((r.get_min(), r.get_end()), (5, 15));

    let mut r = CircleRange::new(10, 20, 4, 1);
    let pb = r.pull_back(ir, add2, false).unwrap();
    assert_eq!(pb.vn, input);
    assert_eq!((r.get_min(), r.get_end()), (5, 15));

    let mut r = CircleRange::new(1, 20, 4, 1);
    let pb = r.pull_back(ir, zext, false).unwrap();
    assert_eq!(pb.vn, narrow);
    assert_eq!((r.get_min(), r.get_end(), r.get_mask()), (1, 20, 0xffff));

    assert!(CircleRange::new(1, 2, 4, 1).pull_back(ir, unary_const, false).is_none());
    assert!(CircleRange::new(1, 2, 4, 1).pull_back(ir, two_vars, false).is_none());
}

#[test]
fn pull_back_reports_constant_markup() {
    let mut x = fx();
    let b = x.block();
    let input = x.input(4, reg(0));
    let c = x.cnst(4, 8);
    x.f.ir.vbank[c].set_flags(varnode_flags::MAPPED);
    let (add, _) = x.ins(b, OpCode::CpuiIntAdd, &[input, c], 4);
    let mut r = CircleRange::new(10, 20, 4, 1);
    let pb = r.pull_back(&x.f.ir, add, false).unwrap();
    // The constant was replaced by a fresh copy only if shared; here it is the one in the op
    let marked = pb.const_markup.expect("mapped constant is reported");
    assert!(x.f.ir.vbank[marked].is_constant());
    assert_eq!(x.f.ir.vbank[marked].offset(), 8);
}

#[test]
fn pull_back_intersects_the_nz_mask() {
    let mut x = fx();
    let b = x.block();
    let input = x.input(4, reg(0));
    let c = x.cnst(4, 5);
    let (add, _) = x.ins(b, OpCode::CpuiIntAdd, &[input, c], 4);
    x.f.ir.vbank[input].set_nz_mask(0xff);
    let ir = &x.f.ir;
    // [0x100,0x110) - 5 = [0xfb,0x10b); the mask [0,0x100) cuts it to [0xfb,0x100)
    let mut r = CircleRange::new(0x100, 0x110, 4, 1);
    r.pull_back(ir, add, true).unwrap();
    assert_eq!((r.get_min(), r.get_end()), (0xfb, 0x100));
    // Without the mask it is left alone
    let mut r = CircleRange::new(0x100, 0x110, 4, 1);
    r.pull_back(ir, add, false).unwrap();
    assert_eq!((r.get_min(), r.get_end()), (0xfb, 0x10b));
}

#[test]
fn pull_back_subpiece_of_known_zero_bytes() {
    let mut x = fx();
    let b = x.block();
    let input = x.input(4, reg(0));
    let zero = x.cnst(4, 0);
    let (sub, _) = x.ins(b, OpCode::CpuiSubpiece, &[input, zero], 1);
    x.f.ir.vbank[input].set_nz_mask(0xff);
    // Everything chopped off is known to be zero: the range survives with the bigger mask
    let mut r = CircleRange::new(3, 9, 1, 1);
    let pb = r.pull_back(&x.f.ir, sub, true).unwrap();
    assert_eq!(pb.vn, input);
    assert_eq!((r.get_min(), r.get_end(), r.get_mask()), (3, 9, 0xffff_ffff));
    // Without the nz mask the pull-back through SUBPIECE is impossible
    assert!(CircleRange::new(3, 9, 1, 1).pull_back(&x.f.ir, sub, false).is_none());
    // Some chopped byte might be non-zero
    x.f.ir.vbank[input].set_nz_mask(0xffff);
    assert!(CircleRange::new(3, 9, 1, 1).pull_back(&x.f.ir, sub, true).is_none());
}

// ---- the solver -----------------------------------------------------------------------------------

#[test]
fn guarded_counting_loop_stabilizes_on_the_guard() {
    // i = 0; while (i < 10) i = i + 1;
    // i1 = {0} U i2 and i2 = (i1 restricted to [0,10)) + 1, so i1 = [0,11) and i2 = [1,11)
    let l = counting_loop(0, 1, Some(10));
    let s = l.x.solve_with(&[l.i1], &[], None, &WidenerFull::new(), 1000);
    assert_eq!(range_of(&s, l.i0), "[0]");
    assert_eq!(range_of(&s, l.i1), "[0,b)");
    assert_eq!(range_of(&s, l.i2), "[1,b)");
    // The loop head carries the guard as its landmark
    let head = s.value_set_of(l.i1).unwrap();
    assert_eq!(head.get_landmark().map(|r| r.to_string()), Some("[0,a)".to_string()));
    assert!(s.num_iterations() > 0 && s.num_iterations() < 1000);
}

#[test]
fn guarded_stride_loop_keeps_its_step() {
    // i = 0; while (i < 16) i = i + 4;   i1 = {0,4,...,16} = [0,20) step 4
    let l = counting_loop(0, 4, Some(16));
    let s = l.x.solve_with(&[l.i1], &[], None, &WidenerFull::new(), 1000);
    assert_eq!(range_of(&s, l.i1), "[0,14,4)");
    assert_eq!(range_of(&s, l.i2), "[4,14,4)");
}

#[test]
fn unguarded_loop_widens_to_full() {
    // i = 0; for(;;) i = i + 1;  there is no landmark, so widening gives up
    let l = counting_loop(0, 1, None);
    let s = l.x.solve_with(&[l.i1], &[], None, &WidenerFull::new(), 1000);
    assert!(s.value_set_of(l.i1).unwrap().get_range().is_full());
    assert!(s.value_set_of(l.i2).unwrap().get_range().is_full());
}

#[test]
fn widener_none_freezes_the_first_values() {
    // The same loop frozen after three iterations: the first values show initial value and step
    let l = counting_loop(0, 1, None);
    let s = l.x.solve_with(&[l.i1], &[], None, &WidenerNone::new(), 1000);
    let r1 = s.value_set_of(l.i1).unwrap().get_range();
    assert!(!r1.is_full());
    assert_eq!(r1.get_min(), 0);
    assert_eq!(r1.get_step(), 1);
    assert!(r1.contains_val(0) && r1.contains_val(1) && r1.contains_val(2));
    assert!(!r1.contains_val(100));
}

#[test]
fn iteration_budget_stops_the_solver() {
    let l = counting_loop(0, 1, Some(10));
    let s = l.x.solve_with(&[l.i1], &[], None, &WidenerFull::new(), 2);
    assert_eq!(s.num_iterations(), 3); // counted, then the quit test fires
    assert!(range_of(&s, l.i1) != "[0,b)");
}

#[test]
fn loop_with_a_nonzero_start_and_a_sink_on_the_body() {
    let l = counting_loop(7, 1, Some(10));
    let s = l.x.solve_with(&[l.i2], &[], None, &WidenerFull::new(), 1000);
    assert_eq!(range_of(&s, l.i0), "[7]");
    assert_eq!(range_of(&s, l.i1), "[7,b)");
    assert_eq!(range_of(&s, l.i2), "[8,b)");
}

#[test]
fn guard_constrains_a_read_site_inside_the_loop() {
    // z = INT_ADD(i1, 100) in the loop body reads i1; at that read i1 is in [0,10)
    let mut l = counting_loop(0, 1, Some(10));
    let b2 = l.x.f.ir.obank[l.add].parent().unwrap(); // the loop body
    let c100 = l.x.cnst(4, 100);
    let (read_op, _) = l.x.ins(b2, OpCode::CpuiIntAdd, &[l.i1, c100], 4);
    let s = l.x.solve_with(&[l.i1], &[read_op], None, &WidenerFull::new(), 1000);
    assert_eq!(range_of(&s, l.i1), "[0,b)");
    let seq = l.x.f.ir.obank[read_op].seq_num();
    let read = s.value_set_read(&seq).expect("read site");
    assert_eq!((read.get_op(), read.get_slot(), read.get_type_code()), (read_op, 0, 0));
    assert_eq!(read.get_range().to_string(), "[0,a)");
    assert_eq!(s.value_set_reads().len(), 1);
}

/// ```text
/// B0: c = INT_LESS(x, 5); CBRANCH c        (false -> B2, true -> B1)
/// B1: a = INT_ADD(x, 1)
/// B2: b = INT_ADD(x, 2)
/// B3: m = MULTIEQUAL(a, b)
/// ```
struct Diamond {
    x: Fx,
    input: VarnodeId,
    a: VarnodeId,
    b: VarnodeId,
    m: VarnodeId,
    b1: BlockId,
    b2: BlockId,
}

fn diamond() -> Diamond {
    let mut x = fx();
    let (b0, b1, b2, b3) = (x.block(), x.block(), x.block(), x.block());
    x.edge(b0, b2); // false
    x.edge(b0, b1); // true
    x.edge(b1, b3);
    x.edge(b2, b3);
    let input = x.input(4, reg(0));
    let c5 = x.cnst(4, 5);
    let (_, c) = x.ins(b0, OpCode::CpuiIntLess, &[input, c5], 1);
    x.cbranch(b0, c);
    let c1 = x.cnst(4, 1);
    let (_, a) = x.ins(b1, OpCode::CpuiIntAdd, &[input, c1], 4);
    let c2 = x.cnst(4, 2);
    let (_, b) = x.ins(b2, OpCode::CpuiIntAdd, &[input, c2], 4);
    let (_, m) = x.ins(b3, OpCode::CpuiMultiequal, &[a, b], 4);
    x.structure();
    Diamond { x, input, a, b, m, b1, b2 }
}

#[test]
fn branch_condition_splits_the_input_range_per_edge() {
    let d = diamond();
    let s = d.x.solve_with(&[d.m], &[], None, &WidenerFull::new(), 1000);
    assert!(s.value_set_of(d.input).unwrap().get_range().is_full());
    // true edge: x in [0,5), a = x + 1 in [1,6)
    assert_eq!(range_of(&s, d.a), "[1,6)");
    // false edge: x in [5,0), b = x + 2 in [7,2)
    assert_eq!(range_of(&s, d.b), "[7,2)");
    // union: everything but 6
    assert_eq!(range_of(&s, d.m), "[7,6)");
}

#[test]
fn read_sites_on_each_side_of_a_branch() {
    let mut d = diamond();
    let c100 = d.x.cnst(4, 100);
    let (r_true, _) = d.x.ins(d.b1, OpCode::CpuiIntAdd, &[d.input, c100], 4);
    let c200 = d.x.cnst(4, 200);
    let (r_false, _) = d.x.ins(d.b2, OpCode::CpuiIntAdd, &[d.input, c200], 4);
    let s = d.x.solve_with(&[d.m], &[r_true, r_false], None, &WidenerFull::new(), 1000);
    let q = |op: OpId| s.value_set_read(&d.x.f.ir.obank[op].seq_num()).unwrap().get_range().to_string();
    assert_eq!(q(r_true), "[0,5)");
    assert_eq!(q(r_false), "[5,0)");
    // Iteration order of the reads follows the sequence numbers
    let keys: Vec<_> = s.value_set_reads().keys().collect();
    assert!(keys[0] < keys[1]);
}

#[test]
fn and_mask_is_not_pushed_forward_by_the_solver() {
    // rangeutil.cc has no INT_AND case in pushForwardBinary: the solver gives the full range and
    // leaves masks to the nzmask machinery in pullBack.
    let mut x = fx();
    let b = x.block();
    let input = x.input(4, reg(0));
    let c7 = x.cnst(4, 7);
    let (_, y) = x.ins(b, OpCode::CpuiIntAnd, &[input, c7], 4);
    x.structure();
    let s = x.solve_with(&[y], &[], None, &WidenerFull::new(), 100);
    assert!(s.value_set_of(y).unwrap().get_range().is_full());
}

#[test]
fn masked_index_range_comes_from_the_nz_mask() {
    // i = x & 7; a = i + 4; asking what values of i give a in [4,12): the nz mask of i is 7
    let mut x = fx();
    let b = x.block();
    let input = x.input(4, reg(0));
    let c7 = x.cnst(4, 7);
    let (_, i) = x.ins(b, OpCode::CpuiIntAnd, &[input, c7], 4);
    let c4 = x.cnst(4, 4);
    let (add, _) = x.ins(b, OpCode::CpuiIntAdd, &[i, c4], 4);
    x.f.ir.vbank[i].set_nz_mask(7);
    let mut r = CircleRange::new(4, 0x40, 4, 1);
    let pb = r.pull_back(&x.f.ir, add, true).unwrap();
    assert_eq!(pb.vn, i);
    assert_eq!((r.get_min(), r.get_end()), (0, 8));
}

#[test]
fn stack_relative_value_sets() {
    // p = sp + (-16): relative to sp, offset -16
    let mut x = fx();
    let b = x.block();
    let sp = x.input(8, reg(0x20));
    let cm16 = x.cnst(8, (-16i64) as u64);
    let (_, p) = x.ins(b, OpCode::CpuiIntAdd, &[sp, cm16], 8);
    let (_, q) = x.ins(b, OpCode::CpuiCopy, &[p], 8);
    x.structure();
    let s = x.solve_with(&[q], &[], Some(sp), &WidenerFull::new(), 100);
    let sp_set = s.value_set_of(sp).unwrap();
    assert_eq!((sp_set.get_type_code(), sp_set.get_range().to_string()), (1, "[0]".to_string()));
    let ps = s.value_set_of(p).unwrap();
    assert_eq!(ps.get_type_code(), 1);
    assert_eq!(ps.get_range().to_string(), "[fffffffffffffff0]");
    assert_eq!(s.value_set_of(q).unwrap().get_type_code(), 1);
    // Without declaring sp relative the same code is just an absolute (unknown) input
    let s = x.solve_with(&[q], &[], None, &WidenerFull::new(), 100);
    assert_eq!(s.value_set_of(p).unwrap().get_type_code(), 0);
    assert!(s.value_set_of(p).unwrap().get_range().is_full());
}

#[test]
fn relative_loop_is_constrained_by_a_pointer_comparison() {
    // p0 = sp - 16; do { p = p + 4 } while (p < sp)
    //   B0: p0 = INT_ADD(sp, -16)
    //   B1: p1 = MULTIEQUAL(p0, p2); c = INT_LESS(p1, sp); CBRANCH c  (false -> B3, true -> B2)
    //   B2: p2 = INT_ADD(p1, 4)
    let mut x = fx();
    let (b0, b1, b2, b3) = (x.block(), x.block(), x.block(), x.block());
    x.edge(b0, b1);
    x.edge(b1, b3);
    x.edge(b1, b2);
    x.edge(b2, b1);
    let sp = x.input(8, reg(0x20));
    let cm16 = x.cnst(8, (-16i64) as u64);
    let (_, p0) = x.ins(b0, OpCode::CpuiIntAdd, &[sp, cm16], 8);
    let (multi, p1) = x.make(b1, OpCode::CpuiMultiequal, 2, Some(8));
    let p1 = p1.unwrap();
    x.set_in(multi, p0, 0);
    let (_, c) = x.ins(b1, OpCode::CpuiIntLess, &[p1, sp], 1);
    x.cbranch(b1, c);
    let c4 = x.cnst(8, 4);
    let (_, p2) = x.ins(b2, OpCode::CpuiIntAdd, &[p1, c4], 8);
    x.set_in(multi, p2, 1);
    x.structure();
    let s = x.solve_with(&[p1], &[], Some(sp), &WidenerFull::new(), 1000);
    let set = s.value_set_of(p1).unwrap();
    assert_eq!(set.get_type_code(), 1);
    // The comparison is a landmark of the relative kind, so widening stops at the guard: p1 never
    // exceeds the guard (offset 0) by more than the final increment.
    let range = set.get_range();
    assert!(!range.is_full(), "relative guard should bound the loop, got {range}");
    assert_eq!(range.get_min(), (-16i64) as u64);
    assert!(range.contains_val(0) || range.contains_val(4));
    assert!(!range.contains_val(8));
}

#[test]
fn constants_feeding_unary_ops_are_roots() {
    // A COPY of a constant is a root; a constant into a binary op is not
    let mut x = fx();
    let b = x.block();
    let k = x.cnst(4, 9);
    let (_, y) = x.ins(b, OpCode::CpuiCopy, &[k], 4);
    let k2 = x.cnst(4, 1);
    let (_, z) = x.ins(b, OpCode::CpuiIntAdd, &[y, k2], 4);
    x.structure();
    let s = x.solve_with(&[z], &[], None, &WidenerFull::new(), 100);
    assert_eq!(range_of(&s, y), "[9]");
    assert_eq!(range_of(&s, z), "[a]");
    assert_eq!(s.value_sets().len(), 4); // z, y, k2, k
}

#[test]
fn calls_and_loads_produce_unknown_values() {
    let mut x = fx();
    let b = x.block();
    let addr = x.input(8, reg(0x30));
    let (_, loaded) = x.ins(b, OpCode::CpuiLoad, &[addr], 4);
    let k = x.cnst(4, 1);
    let (_, y) = x.ins(b, OpCode::CpuiIntAdd, &[loaded, k], 4);
    x.structure();
    let s = x.solve_with(&[y], &[], None, &WidenerFull::new(), 100);
    assert!(s.value_set_of(loaded).unwrap().get_range().is_full());
    assert!(s.value_set_of(y).unwrap().get_range().is_full());
    // The load's address was never entered into the system
    assert!(s.value_set_of(addr).is_none());
}

#[test]
fn indirect_is_unknown_unless_treated_as_copy() {
    let mut x = fx();
    let b = x.block();
    let k = x.cnst(4, 3);
    let (_, base) = x.ins(b, OpCode::CpuiCopy, &[k], 4);
    let (indirect, out) = x.make(b, OpCode::CpuiIndirect, 2, Some(4));
    let out = out.unwrap();
    x.set_in(indirect, base, 0);
    let iop = x.f.ir.new_varnode_iop(indirect, &mut x.tf, &x.mgr).unwrap();
    x.set_in(indirect, iop, 1);
    x.structure();

    let s = x.solve_with(&[out], &[], None, &WidenerFull::new(), 100);
    assert!(s.value_set_of(out).unwrap().get_range().is_full());

    let mut s = ValueSetSolver::new();
    s.establish_value_sets(&x.f, &[out], &[], None, true);
    s.solve(&x.f.ir, 100, &WidenerFull::new());
    assert_eq!(range_of(&s, out), "[3]");
}

#[test]
fn empty_system_solves_to_nothing() {
    let x = fx();
    let mut s = ValueSetSolver::new();
    s.establish_value_sets(&x.f, &[], &[], None, false);
    s.solve(&x.f.ir, 10, &WidenerFull::new());
    assert!(s.value_sets().is_empty());
    assert_eq!(s.num_iterations(), 0);
}
