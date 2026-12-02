//! Tests of the dynamic hash (`dynamic.cc`) over hand-built IR, and a cross-check of the hash
//! arithmetic against the Java-side port (`program::model::pcode::dynamic_hash`).

use crate::decompiler::core::address::Address;
use crate::decompiler::core::space::{space_flags as sfl, AddrSpace, SpaceId};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::types::{CoreTypeSet, Metatype, TypeEnvironment, TypeFactory, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;
use crate::program::model::address::{
    Address as JAddress, AddressSpace as JSpace, AddressSpaceType as JSpaceType,
};
use crate::program::model::pcode::dynamic_hash as java;
use crate::program::model::pcode::{
    OpCode as JOpCode, PcodeOp as JPcodeOp, SequenceNumber as JSeq, Varnode as JVarnode,
};

use super::dynamic_hash::{trans, DynamicHash, ToOpEdge};
use super::*;

const RAM: SpaceId = SpaceId(2);
const REG: SpaceId = SpaceId(3);
const UNIQ: SpaceId = SpaceId(4);

fn arch() -> AddrSpaceManager {
    let mut m = AddrSpaceManager::new();
    m.insert_space(AddrSpace::constant()).unwrap();
    m.insert_space(AddrSpace::other()).unwrap();
    // 4-byte addresses, like the Java-side fixtures
    m.insert_space(AddrSpace::processor("ram", false, 4, 1, RAM, sfl::HAS_PHYSICAL, 1, 1)).unwrap();
    m.insert_space(AddrSpace::processor("register", false, 4, 1, REG, sfl::HAS_PHYSICAL, 0, 0)).unwrap();
    m.insert_space(AddrSpace::unique(UNIQ, false, 0)).unwrap();
    m.set_default_code_space(RAM).unwrap();
    m.set_default_data_space(RAM).unwrap();
    m
}

fn ram(o: u64) -> Address {
    Address::new(RAM, o)
}

struct Fx {
    mgr: AddrSpaceManager,
    tf: TypeFactory,
    int4: TypeId,
    g: IrGraph,
}

fn fx() -> Fx {
    let mgr = arch();
    let mut tf = TypeFactory::new(TypeEnvironment {
        big_endian: false,
        default_size: 4,
        default_data_addr_size: 4,
        stack_pointer_size: Some(4),
        far_pointer: None,
        max_basetype_size: 10,
    });
    tf.setup_sizes();
    tf.setup_core_types(CoreTypeSet::Sleigh).unwrap();
    let int4 = tf.get_base(4, Metatype::Int).unwrap();
    Fx { mgr, tf, int4, g: IrGraph::new(UNIQ, 0x1000) }
}

impl Fx {
    /// A live op with its inputs (`None` slots left empty) and a new temporary output of size 4.
    fn op(&mut self, code: OpCode, pc: u64, ins: &[VarnodeId], out: bool) -> (OpId, Option<VarnodeId>) {
        let op = self.g.new_op(ins.len(), ram(pc));
        self.g.op_set_opcode(op, code);
        for (i, &v) in ins.iter().enumerate() {
            self.g.op_set_input(op, v, i, &mut self.tf, &self.mgr).unwrap();
        }
        let o = out.then(|| {
            let v = self.g.vbank.create_unique(4, self.int4, &self.mgr);
            self.g.op_set_output(op, v, &self.mgr).unwrap()
        });
        self.g.obank.mark_alive(op).unwrap();
        (op, o)
    }
    fn input(&mut self, off: u64) -> VarnodeId {
        let v = self.g.vbank.create(4, Address::new(REG, off), self.int4, &self.mgr);
        let IrGraph { vbank, obank } = &mut self.g;
        vbank.set_input(v, &mut obank.view_mut(NoBlocks)).unwrap()
    }
    fn konst(&mut self, val: u64) -> VarnodeId {
        self.g.new_constant(4, val, &mut self.tf, &self.mgr).unwrap()
    }
}

/// The values of the C++ `transtable`, indexed by op-code number.
const TRANSTABLE: [u32; 75] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, // ..RETURN
    11, 11, 13, 13, 15, 15, // equal, sless, less (and their "or equal"/"not" forms)
    17, 18, 19, 19, // zext, sext, add, sub
    21, 22, 23, 24, 25, 26, 27, 28, // carry .. or
    32, 30, 31, 32, 33, 34, 35, 36, // left (as mult), right, sright, mult, div, sdiv, rem, srem
    37, 38, 39, 40, // bool ops
    41, 41, 43, 43, // float equal, float less
    0, 46, // unused slot, nan
    47, 48, 49, 47, // float add, div, mult, sub (as add)
    51, 52, 53, 54, 55, 56, 57, 58, 59, // neg .. round
    60, 61, 62, 63, // multiequal, indirect, piece, subpiece
    0, 19, 19, // cast (skipped), ptradd and ptrsub (as add)
    67, 68, 69, 70, 71, 72, 73, 74,
];

#[test]
fn transtable_is_the_cpp_table() {
    for (n, &want) in TRANSTABLE.iter().enumerate() {
        let opc = OpCode::from_ordinal(n).unwrap();
        assert_eq!(trans(opc), want, "{opc:?}");
    }
    assert_eq!(trans(OpCode::CpuiMax), 0);
}

#[test]
fn transtable_matches_the_java_port() {
    use JOpCode::*;
    let java_ops = [
        (0, Unimplemented), (1, Copy), (2, Load), (3, Store), (4, Branch), (5, CBranch), (6, BranchInd),
        (7, Call), (8, CallInd), (9, CallOther), (10, Return), (11, IntEqual), (12, IntNotEqual),
        (13, IntSless), (14, IntSlessEqual), (15, IntLess), (16, IntLessEqual), (17, IntZext),
        (18, IntSext), (19, IntAdd), (20, IntSub), (21, IntCarry), (22, IntScarry), (23, IntSborrow),
        (24, Int2Comp), (25, IntNegate), (26, IntXor), (27, IntAnd), (28, IntOr), (29, IntLeft),
        (30, IntRight), (31, IntSright), (32, IntMult), (33, IntDiv), (34, IntSdiv), (35, IntRem),
        (36, IntSrem), (37, BoolNegate), (38, BoolXor), (39, BoolAnd), (40, BoolOr), (41, FloatEqual),
        (42, FloatNotEqual), (43, FloatLess), (44, FloatLessEqual), (46, FloatNan), (47, FloatAdd),
        (48, FloatDiv), (49, FloatMult), (50, FloatSub), (51, FloatNeg), (52, FloatAbs), (53, FloatSqrt),
        (54, FloatInt2Float), (55, FloatFloat2Float), (56, FloatTrunc), (57, FloatCeil), (58, FloatFloor),
        (59, FloatRound), (60, MultiEqual), (61, Indirect), (62, Piece), (63, Subpiece), (64, Cast),
        (65, PtrAdd), (66, PtrSub), (67, SegmentOp), (68, CpoolRef), (69, New), (70, Insert), (71, Zpull),
        (72, Popcount), (73, Lzcount), (74, Spull),
    ];
    for (n, jop) in java_ops {
        assert_eq!(jop as usize, n);
        let want = java::canonical_opcode(jop).map_or(0, |c| c as u32);
        assert_eq!(trans(OpCode::from_ordinal(n).unwrap()), want, "{jop:?}");
    }
}

#[test]
fn hash_bit_fields_match_the_java_port() {
    let h: u64 = (1 << 48) | (5 << 52) | (3 << 49) | (6 << 44) | (0x2a << 37) | (31 << 32) | 0xdead_beef;
    assert_eq!(DynamicHash::get_slot_from_hash(h), java::get_slot_from_hash(h as i64));
    assert_eq!(DynamicHash::get_slot_from_hash(h), -1);
    assert_eq!(DynamicHash::get_method_from_hash(h) as i32, java::get_method_from_hash(h as i64));
    assert_eq!(DynamicHash::get_op_code_from_hash(h) as i32, java::get_op_code_from_hash(h as i64));
    assert_eq!(DynamicHash::get_position_from_hash(h) as i32, java::get_position_from_hash(h as i64));
    assert_eq!(DynamicHash::get_total_from_hash(h) as i32, java::get_total_from_hash(h as i64));
    assert_eq!(DynamicHash::get_is_not_attached(h), java::get_is_not_attached(h as i64));
    assert_eq!(DynamicHash::clear_total_position(h) as i64, java::clear_total_position(h as i64));
    assert_eq!(DynamicHash::get_comparable(h) as i32, java::get_comparable(h as i64));
    assert_eq!(DynamicHash::get_method_from_hash(h), 6);
    assert_eq!(DynamicHash::get_op_code_from_hash(h), 0x2a);
    assert_eq!(DynamicHash::get_position_from_hash(h), 3);
    assert_eq!(DynamicHash::get_total_from_hash(h), 6);
    assert!(DynamicHash::get_is_not_attached(h));
    assert_eq!(DynamicHash::get_comparable(h), 0xdead_beef);
    // clearing the position and total leaves the rest, including the attachment bit
    let c = DynamicHash::clear_total_position(h);
    assert_eq!(DynamicHash::get_total_from_hash(c), 1);
    assert_eq!(DynamicHash::get_position_from_hash(c), 0);
    assert!(DynamicHash::get_is_not_attached(c));
    assert_eq!(DynamicHash::get_comparable(c), 0xdead_beef);
}

/// The hash of a constant input to an op, level 0, against the Java port's
/// `DynamicHash(PcodeOp, inputIndex)`.
#[test]
fn level0_hash_of_a_constant_equals_the_java_port() {
    for (opc, jopc) in [(OpCode::CpuiIntAdd, JOpCode::IntAdd), (OpCode::CpuiIntSub, JOpCode::IntSub), (OpCode::CpuiIntLessequal, JOpCode::IntLessEqual)] {
        for slot in [0usize, 1] {
            let mut f = fx();
            let c7 = f.konst(7);
            let r = f.input(0x10);
            let ins = if slot == 0 { [c7, r] } else { [r, c7] };
            let (op, _) = f.op(opc, 0x400100, &ins, true);
            let mut d = DynamicHash::new();
            d.calc_hash_varnode(&f.g, &f.mgr, c7, 0);

            let jram = JSpace::new("ram", 32, 1, JSpaceType::Ram, 1);
            let jconst = JSpace::new("const", 32, 1, JSpaceType::Constant, 0);
            let jc = JVarnode::new(JAddress::new(jconst, 7), 4);
            let jr = JVarnode::new(JAddress::new(jram.clone(), 0x2000), 4);
            let jins = if slot == 0 { vec![jc, jr] } else { vec![jr, jc] };
            let jop = JPcodeOp::new(
                jopc,
                JSeq::new(JAddress::new(jram, 0x400100), 0),
                jins,
                Some(JVarnode::new(JAddress::new(JSpace::new("u", 32, 1, JSpaceType::Unique, 2), 0x100), 4)),
            );
            let (jh, jaddr) = java::calc_level0_hash(&jop, slot).unwrap();
            assert_eq!(d.hash(), jh as u64, "{opc:?} slot {slot}");
            assert_eq!(d.address().offset, jaddr.offset() as u64);
            let _ = op;
        }
    }
}

#[test]
fn varnode_hash_fields_and_cast_transparency() {
    // u1 = ADD r0,#5 ; u2 = CAST u1 ; r = MULT u2,#3
    let mut f = fx();
    let r0 = f.input(0);
    let c5 = f.konst(5);
    let (op1, u1) = f.op(OpCode::CpuiIntAdd, 0x100, &[r0, c5], true);
    let u1 = u1.unwrap();
    let (_cast, u2) = f.op(OpCode::CpuiCast, 0x104, &[u1], true);
    let u2 = u2.unwrap();
    let c3 = f.konst(3);
    let (op3, _) = f.op(OpCode::CpuiIntMult, 0x108, &[u2, c3], true);

    let mut d = DynamicHash::new();
    d.calc_hash_varnode(&f.g, &f.mgr, u1, 0);
    let h1 = d.hash();
    assert_ne!(h1, 0);
    assert_eq!(DynamicHash::get_method_from_hash(h1), 0);
    assert_eq!(DynamicHash::get_op_code_from_hash(h1), 19); // attached to the ADD that defines it
    assert_eq!(DynamicHash::get_slot_from_hash(h1), -1);
    assert!(!DynamicHash::get_is_not_attached(h1));
    assert_eq!(d.address(), ram(0x100));

    // the same data-flow without the CAST gives the same hash for u1
    let mut g = fx();
    let r0 = g.input(0);
    let c5 = g.konst(5);
    let (_, v1) = g.op(OpCode::CpuiIntAdd, 0x100, &[r0, c5], true);
    let v1 = v1.unwrap();
    let c3 = g.konst(3);
    g.op(OpCode::CpuiIntMult, 0x108, &[v1, c3], true);
    let mut d2 = DynamicHash::new();
    d2.calc_hash_varnode(&g.g, &g.mgr, v1, 0);
    assert_eq!(d2.hash(), h1);

    // the CAST output hashes through the CAST to the ADD, but is attached to the MULT that reads it
    d.clear();
    d.calc_hash_varnode(&f.g, &f.mgr, u2, 0);
    assert_eq!(DynamicHash::get_op_code_from_hash(d.hash()), 32);
    assert_eq!(DynamicHash::get_slot_from_hash(d.hash()), 0);
    assert_eq!(d.address(), ram(0x108));
    let _ = (op1, op3);
}

#[test]
fn higher_methods_extend_the_subgraph_and_change_the_hash() {
    // u1 = ADD r0,#5 ; u2 = AND u1,#1 ; u3 = OR u2,#2
    let mut f = fx();
    let r0 = f.input(0);
    let c5 = f.konst(5);
    let (_, u1) = f.op(OpCode::CpuiIntAdd, 0x100, &[r0, c5], true);
    let c1 = f.konst(1);
    let (_, u2) = f.op(OpCode::CpuiIntAnd, 0x104, &[u1.unwrap(), c1], true);
    let c2 = f.konst(2);
    let (_, u3) = f.op(OpCode::CpuiIntOr, 0x108, &[u2.unwrap(), c2], true);
    f.op(OpCode::CpuiCopy, 0x10c, &[u3.unwrap()], true);
    let mut seen = Vec::new();
    for m in 0..4 {
        let mut d = DynamicHash::new();
        d.calc_hash_varnode(&f.g, &f.mgr, u2.unwrap(), m);
        assert_eq!(DynamicHash::get_method_from_hash(d.hash()), m);
        assert_eq!(d.address(), ram(0x104));
        seen.push(DynamicHash::get_comparable(d.hash()));
    }
    // method 1 (inputs) and 2 (outputs) each add an edge method 0 lacks; 3 has both
    assert_ne!(seen[0], seen[1]);
    assert_ne!(seen[0], seen[2]);
    assert_ne!(seen[1], seen[2]);
    assert_ne!(seen[3], seen[1]);
}

#[test]
fn unique_hash_distinguishes_by_opcode_and_counts_collisions() {
    // three ops at one address: two identical-looking ADDs and an AND
    let mut f = fx();
    let r0 = f.input(0);
    let r1 = f.input(4);
    let r2 = f.input(8);
    let c5 = f.konst(5);
    let (_, a) = f.op(OpCode::CpuiIntAdd, 0x100, &[r0, c5], true);
    let c5b = f.konst(5);
    let (_, b) = f.op(OpCode::CpuiIntAdd, 0x100, &[r1, c5b], true);
    let c1 = f.konst(1);
    let (_, c) = f.op(OpCode::CpuiIntAnd, 0x100, &[r2, c1], true);
    let (a, b, c) = (a.unwrap(), b.unwrap(), c.unwrap());

    let mut d = DynamicHash::new();
    d.unique_hash_varnode(&f.g, &f.mgr, c);
    let hc = d.hash();
    assert_ne!(hc, 0);
    assert_eq!(DynamicHash::get_total_from_hash(hc), 1); // unique
    assert_eq!(DynamicHash::get_position_from_hash(hc), 0);
    assert_eq!(DynamicHash::get_op_code_from_hash(hc), 27); // INT_AND
    assert_eq!(d.address(), ram(0x100));
    assert_eq!(d.find_varnode(&f.g, &f.mgr, &ram(0x100), hc), Some(c));

    d.unique_hash_varnode(&f.g, &f.mgr, a);
    let ha = d.hash();
    d.unique_hash_varnode(&f.g, &f.mgr, b);
    let hb = d.hash();
    // the two ADDs cannot be told apart by data-flow: two collisions, positions 0 and 1
    assert_eq!(DynamicHash::get_total_from_hash(ha), 2);
    assert_eq!(DynamicHash::get_total_from_hash(hb), 2);
    assert_eq!(DynamicHash::get_position_from_hash(ha), 0);
    assert_eq!(DynamicHash::get_position_from_hash(hb), 1);
    assert_eq!(DynamicHash::clear_total_position(ha), DynamicHash::clear_total_position(hb));
    assert_eq!(d.find_varnode(&f.g, &f.mgr, &ram(0x100), ha), Some(a));
    assert_eq!(d.find_varnode(&f.g, &f.mgr, &ram(0x100), hb), Some(b));
    // a hash that claims the wrong number of collisions finds nothing
    let wrong = DynamicHash::clear_total_position(ha) | (4u64 << 52);
    assert_eq!(d.find_varnode(&f.g, &f.mgr, &ram(0x100), wrong), None);
    // and no varnode at another address matches
    assert_eq!(d.find_varnode(&f.g, &f.mgr, &ram(0x200), ha), None);
}

#[test]
fn unique_hash_on_a_constant_uses_its_reader() {
    let mut f = fx();
    let r0 = f.input(0);
    let c = f.konst(0x1234);
    f.op(OpCode::CpuiIntAdd, 0x300, &[r0, c], true);
    let mut d = DynamicHash::new();
    d.unique_hash_varnode(&f.g, &f.mgr, c);
    let h = d.hash();
    assert_ne!(h, 0);
    assert_eq!(DynamicHash::get_slot_from_hash(h), 1);
    assert_eq!(d.address(), ram(0x300));
    assert_eq!(d.find_varnode(&f.g, &f.mgr, &ram(0x300), h), Some(c));
    // a different constant does not hash alike
    let mut e = DynamicHash::new();
    e.calc_hash_varnode(&f.g, &f.mgr, c, 0);
    let mut g = fx();
    let r = g.input(0);
    let c2 = g.konst(0x1235);
    g.op(OpCode::CpuiIntAdd, 0x300, &[r, c2], true);
    let mut e2 = DynamicHash::new();
    e2.calc_hash_varnode(&g.g, &g.mgr, c2, 0);
    assert_ne!(DynamicHash::get_comparable(e.hash()), DynamicHash::get_comparable(e2.hash()));
}

#[test]
fn op_hashes_and_the_cpp_unique_hash_quirk() {
    let mut f = fx();
    let r0 = f.input(0);
    let c5 = f.konst(5);
    let (op1, u1) = f.op(OpCode::CpuiIntAdd, 0x100, &[r0, c5], true);
    let c3 = f.konst(3);
    let (op2, _) = f.op(OpCode::CpuiIntMult, 0x108, &[u1.unwrap(), c3], true);

    let mut d = DynamicHash::new();
    for method in 4..7 {
        d.clear();
        d.calc_hash_op(&f.g, &f.mgr, op2, 0, method);
        let h = d.hash();
        assert_ne!(h, 0);
        assert_eq!(DynamicHash::get_method_from_hash(h), method);
        assert_eq!(DynamicHash::get_op_code_from_hash(h), 32);
        assert_eq!(DynamicHash::get_slot_from_hash(h), 0);
        assert_eq!(d.address(), ram(0x108));
        assert_eq!(d.find_op(&f.g, &f.mgr, &ram(0x108), h), Some(op2));
    }
    // a slot the op does not have gives no hash
    d.clear();
    d.calc_hash_op(&f.g, &f.mgr, op1, 5, 4);
    assert_eq!(d.hash(), 0);
    assert!(d.address().is_invalid());
    // output slot
    d.clear();
    d.calc_hash_op(&f.g, &f.mgr, op1, -1, 4);
    assert_eq!(DynamicHash::get_slot_from_hash(d.hash()), -1);

    // C++ quirk: `uniqueHash(op,..)` empties its candidate list, so it never produces a hash
    d.unique_hash_op(&f.g, &f.mgr, op2, 0);
    assert_eq!(d.hash(), 0);
    assert!(d.address().is_invalid());
}

#[test]
fn unique_hash_of_a_skipped_op_follows_the_data_flow() {
    // u1 = ADD r0,#5 ; u2 = CAST u1 ; r = MULT u2,#3: hashing the CAST's output slot moves to the MULT
    let mut f = fx();
    let r0 = f.input(0);
    let c5 = f.konst(5);
    let (_, u1) = f.op(OpCode::CpuiIntAdd, 0x100, &[r0, c5], true);
    let (cast, u2) = f.op(OpCode::CpuiCast, 0x104, &[u1.unwrap()], true);
    let c3 = f.konst(3);
    let (_mult, _) = f.op(OpCode::CpuiIntMult, 0x108, &[u2.unwrap(), c3], true);
    // the CAST reads u1 with no lone descendant problem: it is skipped in both directions; the call
    // returns hash 0 either way (the quirk), but must not fail
    let mut d = DynamicHash::new();
    d.unique_hash_op(&f.g, &f.mgr, cast, 0);
    assert_eq!(d.hash(), 0);
    d.unique_hash_op(&f.g, &f.mgr, cast, -1);
    assert_eq!(d.hash(), 0);
}

#[test]
fn edges_sort_by_address_order_then_slot() {
    let mut f = fx();
    let r0 = f.input(0);
    let c = f.konst(1);
    let (a, _) = f.op(OpCode::CpuiIntAdd, 0x100, &[r0, c], true);
    let (b, _) = f.op(OpCode::CpuiIntAdd, 0x200, &[r0, c], true);
    let ea = ToOpEdge::new(a, 1);
    let ea0 = ToOpEdge::new(a, 0);
    let eb = ToOpEdge::new(b, 0);
    assert!(ea.less(&f.g, &eb));
    assert!(!eb.less(&f.g, &ea));
    assert!(ea0.less(&f.g, &ea));
    assert!(!ea.less(&f.g, &ea0));
    assert!(!ea.less(&f.g, &ea));
    assert_eq!(ea.op(), a);
    assert_eq!(ea.slot(), 1);
}

#[test]
fn gather_first_level_vars_skips_dead_ops_and_dedups() {
    let mut f = fx();
    let r0 = f.input(0);
    let c = f.konst(1);
    // one op reading r0 in both slots: the varnode is listed once
    let (op, _) = f.op(OpCode::CpuiIntAdd, 0x100, &[r0, r0], true);
    let _ = c;
    let mut h = DynamicHash::new();
    h.calc_hash_varnode(&f.g, &f.mgr, r0, 0);
    let vars = DynamicHash::gather_first_level_vars(&f.g, &ram(0x100), h.hash());
    assert_eq!(vars, vec![r0]);
    assert_eq!(DynamicHash::gather_ops_at_address(&f.g, &ram(0x100)), vec![op]);
    f.g.obank.mark_dead(op).unwrap();
    assert!(DynamicHash::gather_ops_at_address(&f.g, &ram(0x100)).is_empty());
    assert!(DynamicHash::gather_first_level_vars(&f.g, &ram(0x100), h.hash()).is_empty());
}
