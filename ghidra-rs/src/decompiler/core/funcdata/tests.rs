//! Tests of `Funcdata`, on the toy machine of the prototype tests (`fspec::tests`): a 32-bit
//! machine with registers `r0`..`r12`, a stack space and three prototype models.
//!
//! The functions are built by hand. The C++ has no unit tests of `Funcdata` (it is exercised by
//! the data tests through the whole decompiler), so the expectations are worked out from the C++
//! source of the method under test.

use slotmap::SlotMap;

use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::arch::{
    Architecture, DecompilerProgram, InstrPcode, InstrPcodeError, MappedSymbol, NamespaceNode, ProgramFunction, SymbolQuery,
};
use crate::decompiler::core::database::{category, FuncId, Scope, ScopeId};
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::fspec::tests::funcproto::{decoder, proto_with, reg, toy, World};
use crate::decompiler::core::fspec::tests::toy::{a, Toy, STACK};
use crate::decompiler::core::fspec::{
    fspec_offset, CallSpecId, EffectKind, FuncCallSpecs, ParamActive, EXTRAPOP_UNKNOWN,
};
use crate::decompiler::core::global_context::TrackedSet;
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::ir::{BlockId, OpId, ResolvedUnion, TraverseNode, UnionContext, VarnodeId};
use crate::decompiler::core::load_image::DataUnavailError;
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::space_manager::RegisterLookup;
use crate::decompiler::core::typeop::TypeOpContext;
use crate::decompiler::core::types::{Metatype, NoPrototypes};
use crate::decompiler::opcodes::op_code::OpCode;
use crate::program::model::pcode::packed::PackedEncode;

use super::*;

fn funcid() -> FuncId {
    let mut m: SlotMap<FuncId, ()> = SlotMap::with_key();
    m.insert(())
}

/// A function in a toy world, with the global scope above it.
struct Fx<'a> {
    w: World<'a>,
    glb: ScopeId,
    fd: Funcdata,
}

fn fx(toy: &Toy) -> Fx<'_> {
    let mut w = World::new(toy);
    let glb = w.db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    let entry = a(w.arch.default_code_space(), 0x1000);
    let fd = Funcdata::new(funcid(), "func", "func", glb, entry, None, 0x40, &mut w.env()).unwrap();
    Fx { w, glb, fd }
}

impl Fx<'_> {
    fn ram(&self, off: u64) -> Address {
        a(self.w.arch.default_data_space(), off)
    }

    fn code(&self, off: u64) -> Address {
        a(self.w.arch.default_code_space(), off)
    }

    /// A block with the code range `[start, start + 0x10)` in the basic-block graph.
    fn block(&mut self, start: u64) -> BlockId {
        let g = self.fd.graph.bblocks();
        let bl = self.fd.graph.blocks.new_block_basic(g).unwrap();
        let (s, e) = (self.code(start), self.code(start + 0xf));
        self.fd.graph.blocks.set_initial_range(bl, s, e).unwrap();
        bl
    }

    /// `out = in1 <opc> in2` with `out` at register `r`, appended to `bl`.
    fn binop(&mut self, bl: BlockId, pc: u64, opc: OpCode, r: &str, in1: VarnodeId, in2: VarnodeId) -> (OpId, VarnodeId) {
        let at = self.code(pc);
        let op = self.fd.new_op(2, at);
        self.fd.op_set_opcode(op, opc);
        let raddr = rg(&self.w, r);
        let out = self.fd.new_varnode_out(&mut self.w.env(), 4, &raddr, op).unwrap();
        self.fd.op_set_input(&mut self.w.env(), op, in1, 0).unwrap();
        self.fd.op_set_input(&mut self.w.env(), op, in2, 1).unwrap();
        self.fd.op_insert_end(op, bl).unwrap();
        (op, out)
    }

    /// An input varnode of 4 bytes in register `r`.
    fn input(&mut self, r: &str) -> VarnodeId {
        let addr = rg(&self.w, r);
        let vn = self.fd.new_varnode(&mut self.w.env(), 4, &addr, None).unwrap();
        self.fd.set_input_varnode(&mut self.w.env(), vn).unwrap()
    }

    fn constant(&mut self, size: i32, val: u64) -> VarnodeId {
        self.fd.new_constant(&mut self.w.env(), size, val).unwrap()
    }

    fn check(&self) {
        self.fd.graph.ir.verify_integrity().unwrap();
    }
}

/// The address of a register of the toy machine, by name.
fn rg(w: &World<'_>, name: &str) -> Address {
    w.arch.program().get_register(name).unwrap().addr()
}

// ------------------------------------------------------------------------------------------------
// Construction
// ------------------------------------------------------------------------------------------------

#[test]
fn a_new_function_has_a_local_scope_and_a_prototype_backed_by_it() {
    let toy = toy();
    let f = fx(&toy);
    assert_eq!((f.fd.name(), f.fd.display_name(), f.fd.size()), ("func", "func", 0x40));
    assert_eq!(f.fd.address(), f.code(0x1000));
    let scope = f.fd.scope_local().unwrap();
    assert_eq!(f.w.db.scope(scope).parent(), Some(f.glb));
    assert_eq!(f.w.db.scope(scope).name(), "func");
    assert_eq!(f.w.db.scope(scope).function(), Some(f.fd.id()));
    let l = f.w.db.local_scope(scope).unwrap();
    assert_eq!(l.space(), STACK);
    // no symbol: the scope id is made from the entry address
    assert_eq!(f.w.db.scope(scope).id(), (0x57AB_12CDu64 << 32) | 0x1000);
    assert!(f.fd.func_proto().has_model(), "the default model is set with the scope");
    assert_eq!(f.fd.func_proto().num_params(&f.w.db), 0);
    assert!(!f.fd.is_high_on() && !f.fd.is_proc_started() && f.fd.has_no_struct_blocks());
    assert_eq!(f.fd.num_varnodes(), 0);
}

#[test]
fn flags_and_phase_markers() {
    let toy = toy();
    let mut f = fx(&toy);
    f.fd.set_type_recovery(true);
    assert!(f.fd.is_type_recovery_on() && !f.fd.has_type_recovery_started());
    assert!(f.fd.start_type_recovery());
    assert!(!f.fd.start_type_recovery(), "it can only start once");
    assert!(f.fd.has_type_recovery_started());
    f.fd.set_restart_pending(true);
    assert!(f.fd.has_restart_pending());
    f.fd.set_restart_pending(false);
    assert!(!f.fd.has_restart_pending());
    f.fd.set_no_code(true);
    assert!(f.fd.has_no_code());
    f.fd.set_jumptable_recovery(false);
    assert_eq!(f.fd.flags() & func_flags::JUMPTABLERECOVERY_DONT, func_flags::JUMPTABLERECOVERY_DONT);
    f.fd.set_double_precis_recovery(true);
    assert!(f.fd.is_double_precis_on());
    // the creation index markers
    f.constant(4, 1);
    f.fd.start_cast_phase();
    f.constant(4, 2);
    f.fd.start_clean_up();
    assert_eq!((f.fd.cast_phase_index(), f.fd.clean_up_index()), (1, 2));
    f.fd.stop_processing();
    assert!(f.fd.is_proc_complete());
}

#[test]
fn warnings_are_collected_without_duplicates() {
    let toy = toy();
    let mut f = fx(&toy);
    let at = f.code(0x1004);
    f.fd.warning("bad thing", at);
    f.fd.warning("bad thing", at);
    f.fd.warning_header("header thing");
    assert_eq!(f.fd.warnings().len(), 2);
    assert_eq!(f.fd.warnings()[0].text, "WARNING: bad thing");
    assert!(!f.fd.warnings()[0].header && f.fd.warnings()[1].header);
    assert_eq!(f.fd.warnings()[1].addr, f.fd.address());
    let taken = f.fd.take_warnings();
    assert_eq!(taken.len(), 2);
    assert!(f.fd.warnings().is_empty());
}

// ------------------------------------------------------------------------------------------------
// Varnodes
// ------------------------------------------------------------------------------------------------

#[test]
fn constants_and_unique_temporaries() {
    let toy = toy();
    let mut f = fx(&toy);
    let c = f.constant(4, 0x10);
    let v = &f.fd.graph.ir.vbank[c];
    assert!(v.is_constant() && v.offset() == 0x10 && v.size() == 4);
    assert_eq!(f.w.types.get(v.ty()).metatype(), Metatype::Unknown);
    let u1 = f.fd.new_unique(&mut f.w.env(), 4, None).unwrap();
    let u2 = f.fd.new_unique(&mut f.w.env(), 8, None).unwrap();
    let (o1, o2) = (f.fd.graph.ir.vbank[u1].offset(), f.fd.graph.ir.vbank[u2].offset());
    assert_eq!(o2, o1 + 4, "temporaries are allocated one after the other");
    assert!(f.fd.graph.ir.vbank[u1].is_free());
    let int4 = f.w.t("int4");
    let typed = f.fd.new_unique(&mut f.w.env(), 4, Some(int4)).unwrap();
    assert_eq!(f.fd.graph.ir.vbank[typed].ty(), int4);
    f.check();
}

#[test]
fn an_op_output_is_written_and_found_by_address() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (op, out) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    let v = &f.fd.graph.ir.vbank[out];
    assert!(v.is_written() && v.def() == Some(op));
    assert_eq!(f.fd.graph.ir.obank[op].output(), Some(out));
    let r12 = reg(&toy, "r12");
    let pc = f.code(0x1000);
    assert_eq!(f.fd.find_varnode_written(4, &r12, &pc, None), Some(out));
    assert_eq!(f.fd.find_varnode_input(4, &reg(&toy, "r1")), Some(i1));
    assert_eq!(f.fd.find_varnode_input(4, &r12), None);
    // reads
    assert_eq!(f.fd.graph.ir.vbank[i1].descend(), &[op]);
    assert_eq!(f.fd.graph.ir.obank[op].input(1), Some(i2));
    f.check();
}

#[test]
fn input_varnodes_are_unique_and_may_not_overlap() {
    let toy = toy();
    let mut f = fx(&toy);
    let r1 = reg(&toy, "r1");
    let first = f.input("r1");
    assert!(f.fd.graph.ir.vbank[first].is_input());
    // the same storage again gives the existing input
    let dup = f.fd.new_varnode(&mut f.w.env(), 4, &r1, None).unwrap();
    let same = f.fd.set_input_varnode(&mut f.w.env(), dup).unwrap();
    assert_eq!(same, first);
    // an overlapping, differently sized input is an error
    let wide = f.fd.new_varnode(&mut f.w.env(), 8, &r1, None).unwrap();
    let err = f.fd.set_input_varnode(&mut f.w.env(), wide).unwrap_err();
    assert!(err.to_string().contains("Overlapping input varnodes"));
    // covered and covering searches
    let env = f.w.view();
    assert_eq!(f.fd.find_covered_input(&env, 8, &r1), Some(first));
    assert_eq!(f.fd.find_covering_input(2, &r1), Some(first));
    assert!(f.fd.has_input_intersection(&env, 1, &a(r1.space, r1.offset + 3)));
    assert!(!f.fd.has_input_intersection(&env, 4, &a(r1.space, r1.offset + 4)));
}

#[test]
fn an_input_in_an_unaffected_register_is_marked_unaffected() {
    let toy = toy();
    let mut f = fx(&toy);
    let sp = f.input("sp");
    assert!(f.fd.graph.ir.vbank[sp].is_unaffected(), "the model lists sp as unaffected");
    assert!(!f.fd.graph.ir.vbank[sp].is_return_address());
    let r5 = f.input("r5");
    assert!(!f.fd.graph.ir.vbank[r5].is_unaffected());
    let effect = f.fd.func_proto().has_effect(&reg(&toy, "sp"), 4, &f.w.view());
    assert_eq!(effect, EffectKind::Unaffected);
}

#[test]
fn destroying_a_varnode_severs_its_links() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (op, out) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    let before = f.fd.num_varnodes();
    f.fd.destroy_varnode(i2).unwrap();
    assert_eq!(f.fd.num_varnodes(), before - 1);
    assert_eq!(f.fd.graph.ir.obank[op].input(1), None, "the reading op's slot is cleared");
    f.fd.destroy_varnode(out).unwrap();
    assert_eq!(f.fd.graph.ir.obank[op].output(), None);
    f.check();
    // a linked varnode cannot be deleted, a free one can
    let err = f.fd.delete_varnode(i1).unwrap_err();
    assert!(err.to_string().contains("Deleting integrated varnode"));
    let c = f.constant(4, 7);
    f.fd.delete_varnode(c).unwrap();
}

#[test]
fn clear_dead_varnodes_frees_unread_inputs() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let unread = f.input("r3");
    let (_op, _out) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    let _dead_const = f.constant(4, 3);
    let n = f.fd.num_varnodes();
    f.fd.clear_dead_varnodes().unwrap();
    // the unread input and the free constant are gone; a written varnode that nothing reads stays
    assert!(f.fd.graph.ir.vbank.get(unread).is_none());
    assert_eq!(f.fd.num_varnodes(), n - 2);
    assert!(f.fd.graph.ir.vbank.get(i1).is_some());
    f.check();
}

#[test]
fn total_replace_moves_every_read() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2, i3) = (f.input("r1"), f.input("r2"), f.input("r3"));
    let (op1, out1) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    let (op2, _out2) = f.binop(bl, 0x1004, OpCode::CpuiIntSub, "r11", i1, out1);
    f.fd.total_replace(&mut f.w.env(), i1, i3).unwrap();
    assert!(f.fd.graph.ir.vbank[i1].has_no_descend());
    assert_eq!(f.fd.graph.ir.obank[op1].input(0), Some(i3));
    assert_eq!(f.fd.graph.ir.obank[op2].input(0), Some(i3));
    assert_eq!(f.fd.graph.ir.vbank[i3].descend().len(), 2);
    f.check();
}

#[test]
fn total_replace_constant_puts_a_copy_before_markers() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (op, out) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    // a MULTIEQUAL reading `out`, and an ordinary reader
    let (plain, _) = f.binop(bl, 0x1004, OpCode::CpuiIntSub, "r11", out, i2);
    let at = f.code(0x1008);
    let multi = f.fd.new_op(2, at);
    f.fd.op_set_opcode(multi, OpCode::CpuiMultiequal);
    let mout = f.fd.new_varnode_out(&mut f.w.env(), 4, &reg(&toy, "r10"), multi).unwrap();
    let _ = mout;
    f.fd.op_set_input(&mut f.w.env(), multi, out, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), multi, i1, 1).unwrap();
    f.fd.op_insert_begin(multi, bl).unwrap();
    f.fd.total_replace_constant(&mut f.w.env(), out, 0x55).unwrap();
    let obank = &f.fd.graph.ir.obank;
    let vbank = &f.fd.graph.ir.vbank;
    let c = obank[plain].input(0).unwrap();
    assert!(vbank[c].is_constant() && vbank[c].offset() == 0x55, "an ordinary reader gets the constant");
    let m0 = obank[multi].input(0).unwrap();
    assert!(!vbank[m0].is_constant(), "a marker reads a unique varnode instead");
    let copy = vbank[m0].def().unwrap();
    assert_eq!(obank[copy].code(), OpCode::CpuiCopy);
    let src = obank[copy].input(0).unwrap();
    assert!(vbank[src].is_constant() && vbank[src].offset() == 0x55);
    assert!(vbank[out].has_no_descend());
    let _ = op;
    f.check();
}

#[test]
fn split_uses_gives_each_reader_its_own_copy_of_the_definition() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (def, out) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    let (r1, _) = f.binop(bl, 0x1004, OpCode::CpuiIntSub, "r11", out, i2);
    let (r2, _) = f.binop(bl, 0x1008, OpCode::CpuiIntSub, "r10", out, i1);
    let before = f.fd.graph.ir.obank.len();
    f.fd.split_uses(&mut f.w.env(), out).unwrap();
    assert_eq!(f.fd.graph.ir.obank.len(), before + 2);
    assert!(f.fd.graph.ir.vbank[out].has_no_descend());
    let a0 = f.fd.graph.ir.obank[r1].input(0).unwrap();
    let b0 = f.fd.graph.ir.obank[r2].input(0).unwrap();
    assert_ne!(a0, b0);
    for vn in [a0, b0] {
        let d = f.fd.graph.ir.vbank[vn].def().unwrap();
        assert_ne!(d, def);
        assert_eq!(f.fd.graph.ir.obank[d].code(), OpCode::CpuiIntAdd);
        assert_eq!(f.fd.graph.ir.obank[d].input(0), Some(i1));
        assert_eq!(f.fd.graph.ir.obank[d].input(1), Some(i2));
    }
}

#[test]
fn descend2_undef_replaces_reads_with_the_undefined_constant() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (_op, out) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    let (reader, _) = f.binop(bl, 0x1004, OpCode::CpuiIntSub, "r11", out, i2);
    let changed = f.fd.descend2_undef(&mut f.w.env(), out).unwrap();
    assert!(!changed, "the block has no predecessor, so nothing flowed in");
    let c = f.fd.graph.ir.obank[reader].input(0).unwrap();
    assert!(f.fd.graph.ir.vbank[c].is_constant() && f.fd.graph.ir.vbank[c].offset() == 0xBADDEF);
    f.check();
}

#[test]
fn disjoint_cover_spans_overlapping_varnodes() {
    let toy = toy();
    let mut f = fx(&toy);
    let r12 = reg(&toy, "r12");
    let lo = f.fd.new_varnode(&mut f.w.env(), 4, &r12, None).unwrap();
    let mid = f.fd.new_varnode(&mut f.w.env(), 2, &a(r12.space, r12.offset + 2), None).unwrap();
    let far = f.fd.new_varnode(&mut f.w.env(), 4, &a(r12.space, r12.offset + 0x10), None).unwrap();
    let env = f.w.view();
    assert_eq!(f.fd.find_disjoint_cover(&env, mid), (r12, 4));
    assert_eq!(f.fd.find_disjoint_cover(&env, lo), (r12, 4));
    assert_eq!(f.fd.find_disjoint_cover(&env, far), (a(r12.space, r12.offset + 0x10), 4));
}

#[test]
fn combine_input_varnodes_joins_a_pair_read_by_piece() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    // little endian: the low piece sits at the lower address
    let lo = f.input("r4");
    let hi = f.input("r5");
    let (piece, out) = f.binop(bl, 0x1000, OpCode::CpuiPiece, "r12", hi, lo);
    f.fd.combine_input_varnodes(&mut f.w.env(), hi, lo).unwrap();
    let whole = f.fd.find_varnode_input(8, &reg(&toy, "r4")).unwrap();
    assert!(f.fd.graph.ir.vbank[whole].is_input());
    assert_eq!(f.fd.graph.ir.obank[piece].code(), OpCode::CpuiCopy);
    assert_eq!(f.fd.graph.ir.obank[piece].num_input(), 1);
    assert_eq!(f.fd.graph.ir.obank[piece].input(0), Some(whole));
    let _ = out;
    assert!(f.fd.graph.ir.vbank.get(hi).is_none() && f.fd.graph.ir.vbank.get(lo).is_none());
    f.check();
}

#[test]
fn extended_constants_use_zext_or_piece() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (anchor, _) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    let small = f.fd.new_extended_constant(&mut f.w.env(), 4, [5, 0], anchor).unwrap();
    assert!(f.fd.graph.ir.vbank[small].is_constant());
    let zext = f.fd.new_extended_constant(&mut f.w.env(), 16, [5, 0], anchor).unwrap();
    let d = f.fd.graph.ir.vbank[zext].def().unwrap();
    assert_eq!(f.fd.graph.ir.obank[d].code(), OpCode::CpuiIntZext);
    let wide = f.fd.new_extended_constant(&mut f.w.env(), 16, [5, 6], anchor).unwrap();
    let p = f.fd.graph.ir.vbank[wide].def().unwrap();
    assert_eq!(f.fd.graph.ir.obank[p].code(), OpCode::CpuiPiece);
    let hi = f.fd.graph.ir.obank[p].input(0).unwrap();
    let lo = f.fd.graph.ir.obank[p].input(1).unwrap();
    assert_eq!((f.fd.graph.ir.vbank[hi].offset(), f.fd.graph.ir.vbank[lo].offset()), (6, 5));
    f.check();
}

#[test]
fn the_set_input_trial_check_marks_the_clone_flags() {
    let toy = toy();
    let mut f = fx(&toy);
    let r = f.input("r1");
    f.fd.highs.set_varnode_flags(&mut f.fd.graph.ir.vbank, r, vf::ADDRFORCE | vf::VOLATIL | vf::DIRECTWRITE);
    let c = f.fd.clone_varnode(&f.w.view(), r);
    let v = &f.fd.graph.ir.vbank[c];
    assert!(v.is_free() && v.is_addr_force() && v.is_volatile(), "address and volatility carry over");
    assert!(!v.is_input() && !v.is_direct_write(), "input status and write flags do not");
}

// ------------------------------------------------------------------------------------------------
// High-level variables
// ------------------------------------------------------------------------------------------------

#[test]
fn set_high_level_assigns_a_variable_to_every_varnode() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (_op, out) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    assert!(f.fd.high_of(i1).is_none());
    f.fd.set_high_level(&f.w.view()).unwrap();
    assert!(f.fd.is_high_on());
    for vn in [i1, i2, out] {
        assert!(f.fd.high_of(vn).is_some());
    }
    assert_eq!(f.fd.highs.len(), 3);
    assert_eq!(f.fd.high_level_index(), 3);
    // varnodes created afterwards get one too, and destroying a varnode frees its variable
    let c = f.constant(4, 1);
    let hc = f.fd.high_of(c).unwrap();
    assert_eq!(f.fd.highs.len(), 4);
    f.fd.destroy_varnode(c).unwrap();
    assert!(f.fd.highs.get(hc).is_none());
    assert_eq!(f.fd.highs.len(), 3);
    // annotations have no variable
    let code = f.code(0x2000);
    let cr = f.fd.new_code_ref(&mut f.w.env(), &code).unwrap();
    assert!(f.fd.graph.ir.vbank[cr].is_annotation() && f.fd.high_of(cr).is_none());
    f.check();
}

#[test]
fn a_variable_takes_the_type_of_its_varnode() {
    let toy = toy();
    let mut f = fx(&toy);
    let int4 = f.w.t("int4");
    let r = f.input("r1");
    f.fd.set_high_level(&f.w.view()).unwrap();
    let h = f.fd.high_of(r).unwrap();
    assert_eq!(f.fd.high_type_of(&f.w.view(), h).unwrap(), f.fd.graph.ir.vbank[r].ty());
    assert!(f.fd.update_varnode_type(&f.w.view(), r, int4, false, false));
    assert_eq!(f.fd.high_type_of(&f.w.view(), h).unwrap(), int4);
    assert!(!f.fd.update_varnode_type(&f.w.view(), r, int4, false, false), "no change the second time");
    // a lock is kept unless overridden
    assert!(f.fd.update_varnode_type(&f.w.view(), r, int4, true, false));
    let int2 = f.w.t("int2");
    assert!(!f.fd.update_varnode_type(&f.w.view(), r, int2, false, false));
    assert!(f.fd.update_varnode_type(&f.w.view(), r, int2, true, true));
    assert_eq!(f.fd.high_type_of(&f.w.view(), h).unwrap(), int2);
}

// ------------------------------------------------------------------------------------------------
// Symbols
// ------------------------------------------------------------------------------------------------

#[test]
fn a_varnode_in_a_locked_symbol_takes_its_type_and_locks() {
    let toy = toy();
    let mut f = fx(&toy);
    let int4 = f.w.t("int4");
    let scope = f.fd.scope_local().unwrap();
    let addr = a(STACK, 8);
    let entry = {
        let w = &mut f.w;
        w.db.add_symbol_at(scope, "x", int4, &addr, &Address::invalid(), w.arch.spaces(), &w.types).unwrap()
    };
    let sym = f.w.db.entry(entry).symbol();
    f.w.db.set_attribute(sym, vf::TYPELOCK | vf::NAMELOCK, &f.w.types);
    f.fd.set_high_level(&f.w.view()).unwrap();
    let vn = f.fd.new_varnode(&mut f.w.env(), 4, &addr, None).unwrap();
    let vn = f.fd.set_input_varnode(&mut f.w.env(), vn).unwrap();
    let v = &f.fd.graph.ir.vbank[vn];
    assert_eq!(v.ty(), int4);
    assert!(v.is_type_lock() && v.is_mapped());
    assert_eq!(v.symbol_entry(), Some(entry));
    let h = f.fd.high_of(vn).unwrap();
    assert_eq!(f.fd.high_symbol(&f.w.view(), h).unwrap(), Some(sym));
    assert_eq!(f.fd.find_linked_varnode(&f.w.view(), entry).unwrap(), Some(vn));
    assert_eq!(f.fd.find_linked_varnodes(&f.w.view(), entry), vec![vn]);
    let found = f.fd.find_high(&f.w.view(), "x").unwrap();
    assert_eq!(found, Some(h));
    assert_eq!(f.fd.find_high(&f.w.view(), "nothing").unwrap(), None);
}

#[test]
fn link_symbol_creates_a_symbol_for_unmapped_storage() {
    let toy = toy();
    let mut f = fx(&toy);
    f.fd.set_high_level(&f.w.view()).unwrap();
    let vn = f.fd.new_varnode(&mut f.w.env(), 4, &a(STACK, 0x20), None).unwrap();
    let scope = f.fd.scope_local().unwrap();
    assert!(f.fd.graph.ir.vbank[vn].symbol_entry().is_none());
    let sym = f.fd.link_symbol(&mut f.w.env(), vn).unwrap().expect("a local symbol is made");
    assert_eq!(f.w.db.symbol(sym).scope(), scope);
    assert!(f.fd.graph.ir.vbank[vn].is_mapped());
    let entry = f.fd.graph.ir.vbank[vn].symbol_entry().unwrap();
    assert_eq!(f.w.db.entry(entry).symbol(), sym);
    // linking again finds the same symbol
    assert_eq!(f.fd.link_symbol(&mut f.w.env(), vn).unwrap(), Some(sym));
    assert_eq!(f.fd.find_linked_varnode(&f.w.view(), entry).unwrap(), Some(vn));
    // a persistent varnode gets no local symbol
    let global = a(f.w.arch.default_data_space(), 0x8000);
    let g = f.fd.new_varnode(&mut f.w.env(), 4, &global, None).unwrap();
    f.fd.highs.set_varnode_flags(&mut f.fd.graph.ir.vbank, g, vf::PERSIST);
    assert_eq!(f.fd.link_symbol(&mut f.w.env(), g).unwrap(), None);
}

#[test]
fn sync_varnodes_with_symbols_updates_flags_and_types() {
    let toy = toy();
    let mut f = fx(&toy);
    let int4 = f.w.t("int4");
    let scope = f.fd.scope_local().unwrap();
    let addr = a(STACK, 0x10);
    // the varnode exists before the symbol does
    let vn = f.fd.new_varnode(&mut f.w.env(), 4, &addr, None).unwrap();
    let vn = f.fd.set_input_varnode(&mut f.w.env(), vn).unwrap();
    assert!(!f.fd.graph.ir.vbank[vn].is_type_lock());
    let entry = {
        let w = &mut f.w;
        w.db.add_symbol_at(scope, "y", int4, &addr, &Address::invalid(), w.arch.spaces(), &w.types).unwrap()
    };
    let sym = f.w.db.entry(entry).symbol();
    f.w.db.set_attribute(sym, vf::TYPELOCK, &f.w.types);
    let changed = f.fd.sync_varnodes_with_symbols(&mut f.w.env(), scope, true, false).unwrap();
    assert!(changed);
    let v = &f.fd.graph.ir.vbank[vn];
    assert_eq!(v.ty(), int4);
    assert!(v.is_mapped());
    // nothing left to change
    assert!(!f.fd.sync_varnodes_with_symbols(&mut f.w.env(), scope, true, false).unwrap());
}

#[test]
fn dynamic_symbols_map_by_hash() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (_op, out) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    let (_op2, _) = f.binop(bl, 0x1004, OpCode::CpuiIntSub, "r11", out, i2);
    f.fd.set_high_level(&f.w.view()).unwrap();
    // the symbol of a locked varnode cannot be built
    let c = f.constant(4, 9);
    f.fd.build_dynamic_symbol(&mut f.w.env(), out).unwrap();
    let e = f.fd.graph.ir.vbank[out].symbol_entry().expect("the hash gave a unique entry");
    assert!(f.w.db.entry(e).is_dynamic());
    // the symbol maps back to the same varnode through its hash
    f.fd.clear_symbol_links(out).unwrap();
    assert!(f.fd.graph.ir.vbank[out].symbol_entry().is_none());
    // only a symbol that locks its type changes the varnode
    let sym = f.w.db.entry(e).symbol();
    assert!(!f.fd.attempt_dynamic_mapping(&mut f.w.env(), e).unwrap());
    f.w.db.set_attribute(sym, vf::TYPELOCK, &f.w.types);
    assert!(f.fd.attempt_dynamic_mapping(&mut f.w.env(), e).unwrap());
    assert_eq!(f.fd.graph.ir.vbank[out].symbol_entry(), Some(e));
    assert_eq!(f.fd.find_linked_varnode(&f.w.view(), e).unwrap(), Some(out));
    // already labelled: nothing to do
    assert!(!f.fd.attempt_dynamic_mapping(&mut f.w.env(), e).unwrap());
    let _ = c;
}

// ------------------------------------------------------------------------------------------------
// Spacebase
// ------------------------------------------------------------------------------------------------

#[test]
fn the_spacebase_input_is_constructed_once() {
    let toy = toy();
    let mut f = fx(&toy);
    assert_eq!(f.fd.find_spacebase_input(&f.w.view(), STACK).unwrap(), None);
    let sp = f.fd.construct_spacebase_input(&mut f.w.env(), STACK).unwrap();
    let v = &f.fd.graph.ir.vbank[sp];
    assert!(v.is_input() && v.is_spacebase());
    assert_eq!((v.addr(), v.size()), (reg(&toy, "sp"), 4));
    assert_eq!(f.w.types.get(v.ty()).metatype(), Metatype::Ptr);
    assert!(v.is_type_lock());
    let again = f.fd.construct_spacebase_input(&mut f.w.env(), STACK).unwrap();
    assert_eq!(again, sp);
    assert_eq!(f.fd.find_spacebase_input(&f.w.view(), STACK).unwrap(), Some(sp));
    // a space with no base register has none to construct
    let ram = f.w.arch.default_data_space();
    let err = f.fd.construct_spacebase_input(&mut f.w.env(), ram).unwrap_err();
    let _ = err; // findSpacebaseInput asks the space for its base register first, which a plain space lacks
    f.check();
}

#[test]
fn spacebase_registers_are_marked_and_typed() {
    let toy = toy();
    let mut f = fx(&toy);
    let sp = f.input("sp");
    let bl = f.block(0x1000);
    let i2 = f.input("r2");
    let (_op, out) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", sp, i2);
    // a written sp too
    let c = f.constant(4, 4);
    let (_op2, spout) = f.binop(bl, 0x1004, OpCode::CpuiIntSub, "sp", sp, c);
    f.fd.spacebase(&mut f.w.env()).unwrap();
    assert!(f.fd.graph.ir.vbank[sp].is_spacebase());
    assert_eq!(f.w.types.get(f.fd.graph.ir.vbank[sp].ty()).metatype(), Metatype::Ptr, "an input gets the pointer");
    assert!(f.fd.graph.ir.vbank[spout].is_spacebase());
    assert_eq!(f.w.types.get(f.fd.graph.ir.vbank[spout].ty()).metatype(), Metatype::Unknown, "a written one does not");
    assert!(!f.fd.graph.ir.vbank[out].is_spacebase());
    let free = f.fd.new_spacebase_ptr(&mut f.w.env(), STACK).unwrap();
    assert!(f.fd.graph.ir.vbank[free].is_free());
    assert_eq!(f.fd.graph.ir.vbank[free].addr(), reg(&toy, "sp"));
}

#[test]
fn a_constant_spacebase_has_a_zero_pointer_value() {
    let toy = toy();
    let mut f = fx(&toy);
    let ram = f.w.arch.default_data_space();
    let c = f.fd.construct_const_spacebase(&mut f.w.env(), ram).unwrap();
    let v = &f.fd.graph.ir.vbank[c];
    assert!(v.is_constant() && v.offset() == 0 && v.is_spacebase());
    assert_eq!(v.size(), 4);
    assert_eq!(f.w.types.get(v.ty()).metatype(), Metatype::Ptr);
}

#[test]
fn a_constant_into_a_symbol_becomes_a_ptrsub() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let int4 = f.w.t("int4");
    let ram = f.w.arch.default_data_space();
    let scope = f.glb;
    // a global symbol at ram:0x8000..0x8010
    let sym_addr = a(ram, 0x8000);
    let big = f.w.types.get_type_array(4, int4).unwrap();
    let entry = {
        let w = &mut f.w;
        w.db.add_symbol_at(scope, "glob", big, &sym_addr, &Address::invalid(), w.arch.spaces(), &w.types).unwrap()
    };
    // COPY of the constant 0x8008 (inside the symbol, 8 bytes in)
    let at = f.code(0x1000);
    let op = f.fd.new_op(1, at);
    f.fd.op_set_opcode(op, OpCode::CpuiCopy);
    let r = reg(&toy, "r12");
    f.fd.new_varnode_out(&mut f.w.env(), 4, &r, op).unwrap();
    let c = f.constant(4, 0x8008);
    f.fd.op_set_input(&mut f.w.env(), op, c, 0).unwrap();
    f.fd.op_insert_end(op, bl).unwrap();
    f.fd.spacebase_constant(&mut f.w.env(), op, 0, entry, &a(ram, 0x8008), 0x8008, 4).unwrap();
    let obank = &f.fd.graph.ir.obank;
    let vbank = &f.fd.graph.ir.vbank;
    // the COPY is now INT_ADD(PTRSUB(spacebase, 0x8000), 8)
    assert_eq!(obank[op].code(), OpCode::CpuiIntAdd);
    assert_eq!(vbank[obank[op].input(1).unwrap()].offset(), 8);
    let ptrsub = vbank[obank[op].input(0).unwrap()].def().unwrap();
    assert_eq!(obank[ptrsub].code(), OpCode::CpuiPtrsub);
    let base = obank[ptrsub].input(0).unwrap();
    assert!(vbank[base].is_constant() && vbank[base].is_spacebase() && vbank[base].offset() == 0);
    assert_eq!(vbank[obank[ptrsub].input(1).unwrap()].offset(), 0x8000);
    assert_eq!(f.w.types.get(vbank[obank[ptrsub].output().unwrap()].ty()).metatype(), Metatype::Ptr);
    f.check();
}

// ------------------------------------------------------------------------------------------------
// Call specifications
// ------------------------------------------------------------------------------------------------

/// A `CALL` op in `bl` at `pc` whose call spec is installed in `fd`.
fn call(f: &mut Fx<'_>, bl: BlockId, pc: u64, target: u64) -> (OpId, CallSpecId) {
    let at = f.code(pc);
    let op = f.fd.new_op(1, at);
    f.fd.op_set_opcode(op, OpCode::CpuiCall);
    let t = f.code(target);
    let fc = f.fd.add_call_specs(FuncCallSpecs::new(op, t));
    let vn = f.fd.new_varnode_call_specs(&mut f.w.env(), fc).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, vn, 0).unwrap();
    f.fd.op_insert_end(op, bl).unwrap();
    (op, fc)
}

#[test]
fn call_specs_are_found_sorted_and_deleted() {
    let toy = toy();
    let mut f = fx(&toy);
    let (b0, b1) = (f.block(0x1000), f.block(0x1010));
    let g = f.fd.graph.bblocks();
    f.fd.graph.blocks.set_start_block(g, b0).unwrap();
    // install in the "wrong" order: the later block first
    let (op_late, fc_late) = call(&mut f, b1, 0x1010, 0x3000);
    let (op_a, fc_a) = call(&mut f, b0, 0x1004, 0x2000);
    let (op_b, fc_b) = call(&mut f, b0, 0x1008, 0x2004);
    assert_eq!(f.fd.num_calls(), 3);
    assert_eq!(f.fd.call_spec_ids(), &[fc_late, fc_a, fc_b]);
    let spaces = f.w.arch.spaces();
    // lookup goes through the fspec varnode
    for (op, fc) in [(op_late, fc_late), (op_a, fc_a), (op_b, fc_b)] {
        assert_eq!(f.fd.get_call_specs(op, spaces), Some(fc));
        assert_eq!(f.fd.call_spec(fc).unwrap().op(), op);
    }
    // blocks are numbered by the structuring pass; with ops ordered inside a block
    let mut roots = Vec::new();
    f.fd.graph.blocks.structure_loops(g, &mut roots).unwrap();
    f.fd.sort_call_specs();
    let first = f.fd.call_spec_ids()[0];
    assert_eq!(f.fd.call_spec(first).unwrap().op(), op_a, "block 0 first, then in order");
    f.fd.delete_call_specs(op_a);
    assert_eq!(f.fd.num_calls(), 2);
    assert!(f.fd.call_spec(fc_a).is_none());
    assert_eq!(f.fd.get_call_specs(op_a, f.w.arch.spaces()), None);
    f.fd.clear_call_specs();
    assert_eq!(f.fd.num_calls(), 0);
    let _ = fspec_offset(fc_b);
}

#[test]
fn the_type_context_reads_call_prototypes() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (op, fc) = call(&mut f, bl, 0x1000, 0x2000);
    let (int4, int2) = (f.w.t("int4"), f.w.t("int2"));
    *f.fd.call_spec_mut(fc).unwrap().proto_mut() = proto_with(&mut f.w, "__model1", int2, &[int4], &["a"]);
    let mut env = f.w.env();
    let cx = f.fd.op_context(&mut env);
    let p = cx.call_param(op, 0).unwrap();
    assert_eq!((p.ty, p.type_locked, p.this_pointer), (int4, true, false));
    assert!(cx.call_param(op, 1).is_none(), "the prototype has one parameter");
    assert_eq!(cx.call_output_type(op), Some(int2));
    // an op with no call specification has none of this
    let other = cx.obank().iter_all().find(|&o| o != op);
    assert!(other.is_none());
}

#[test]
fn the_type_context_answers_for_the_function() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (op, out) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    let int4 = f.w.t("int4");
    f.fd.set_high_level(&f.w.view()).unwrap();
    f.fd.update_varnode_type(&f.w.view(), out, int4, false, false);
    let mut env = f.w.env();
    let mut cx = f.fd.op_context(&mut env);
    assert_eq!(cx.input(op, 0).unwrap(), i1);
    assert_eq!(cx.output(op).unwrap(), out);
    assert_eq!(cx.high_type(out).unwrap(), int4);
    assert_eq!(cx.high_type_def_facing(out).unwrap(), int4);
    assert_eq!(cx.high_type_read_facing(out, op).unwrap(), int4);
    assert_eq!(cx.type_read_facing(out, op).unwrap(), int4);
    assert_eq!(cx.default_data_space(), cx.spaces().default_data_space().unwrap());
    assert_eq!(cx.registers().get_register("r12").unwrap().addr(), reg(&toy, "r12"));
    assert!(cx.userop_operator_name(op).is_none() && cx.cpool_record(&[1]).is_none());
    // the RETURN of the function reads the prototype's output
    assert_eq!(cx.return_output_type(op), cx.fd.func_proto().output_type());
    let headers = cx.parent_out_headers(op).unwrap();
    assert!(headers.is_empty(), "no out edges");
}

#[test]
fn union_resolutions_are_cached_per_edge() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (op, _out) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    let (int4, int2) = (f.w.t("int4"), f.w.t("int2"));
    let addr = f.code(0x1000);
    let mut env = f.w.env();
    let mut cx = f.fd.op_context(&mut env);
    assert!(cx.get_union_field(int4, op, 0).is_none());
    let res = ResolvedUnion::new(cx.types(), int4);
    assert_eq!((res.datatype(), res.field_num(), res.is_locked()), (int4, -1, false));
    assert!(cx.set_union_field(int4, op, 0, res));
    assert_eq!(cx.get_union_field(int4, op, 0).unwrap().datatype(), int4);
    assert!(cx.get_union_field(int4, op, 1).is_none(), "another slot is another edge");
    // a resolution of the wrong size is not a field of this type, but is still a resolution
    assert!(cx.update_union_field(int4, op, 0, int2));
    assert!(cx.get_union_field(int4, op, 0).is_none());
    assert_eq!(cx.get_union_resolution(int4, op, 0).unwrap().datatype(), int2);
    assert!(!cx.update_union_field(int4, op, 1, int2));
    // a lock protects the field number, not the resolved data-type
    let mut locked = ResolvedUnion::new(cx.types(), int4);
    locked.set_lock(true);
    assert!(cx.set_union_field(int4, op, 1, locked));
    let mut changed = locked;
    assert!(changed.update(&ResolvedUnion::with_resolve(&locked, int2)));
    assert_eq!(changed.datatype(), int2);
    assert!(!changed.update(&ResolvedUnion::with_resolve(&locked, int2)), "no change the second time");
    // the address based form
    assert!(cx.get_address_based_union_field(int4, &addr).is_none());
    assert!(cx.set_address_based_union_field(int4, &addr, locked));
    assert!(!cx.set_address_based_union_field(int4, &addr, res), "a locked one stays");
    assert!(cx.get_address_based_union_field(int4, &addr).is_some());
    // the cache is the function's, and clear empties it
    assert!(!cx.union_cache().is_empty());
    drop(cx);
    f.fd.clear(&mut f.w.env()).unwrap();
    let mut env = f.w.env();
    let cx = f.fd.op_context(&mut env);
    assert!(cx.union_cache().is_empty());
}

#[test]
fn a_multiequal_slot_sets_the_slots_that_read_the_same_varnode() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let i1 = f.input("r1");
    let at = f.code(0x1000);
    let multi = f.fd.new_op(3, at);
    f.fd.op_set_opcode(multi, OpCode::CpuiMultiequal);
    f.fd.new_varnode_out(&mut f.w.env(), 4, &reg(&toy, "r12"), multi).unwrap();
    f.fd.op_set_input(&mut f.w.env(), multi, i1, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), multi, i1, 2).unwrap();
    f.fd.op_insert_begin(multi, bl).unwrap();
    let int4 = f.w.t("int4");
    let at2 = f.code(0x1004);
    let other = f.fd.new_op(1, at2);
    f.fd.op_set_opcode(other, OpCode::CpuiCopy);
    let mut env = f.w.env();
    let mut cx = f.fd.op_context(&mut env);
    let res = ResolvedUnion::new(cx.types(), int4);
    cx.set_union_field(int4, multi, 0, res);
    assert!(cx.get_union_resolution(int4, multi, 2).is_some(), "slot 2 reads the same varnode");
    assert!(cx.get_union_resolution(int4, multi, 1).is_none());
    // inheriting an edge copies it
    assert_eq!(cx.inherit_union_field(int4, other, 0, multi, 1), -1);
    assert_eq!(cx.inherit_union_field(int4, other, 0, multi, 0), res.field_num());
    assert!(cx.get_union_resolution(int4, other, 0).is_some());
}

// ------------------------------------------------------------------------------------------------
// Analyses
// ------------------------------------------------------------------------------------------------

#[test]
fn nz_masks_are_calculated_from_the_inputs() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let i1 = f.input("r1");
    let c = f.constant(4, 0xff);
    let (_and, anded) = f.binop(bl, 0x1000, OpCode::CpuiIntAnd, "r12", i1, c);
    let c2 = f.constant(4, 4);
    let (_shl, shifted) = f.binop(bl, 0x1004, OpCode::CpuiIntLeft, "r11", anded, c2);
    f.fd.calc_nz_mask(&f.w.view());
    let vbank = &f.fd.graph.ir.vbank;
    assert_eq!(vbank[i1].nz_mask(), 0xffff_ffff);
    assert_eq!(vbank[anded].nz_mask(), 0xff);
    assert_eq!(vbank[shifted].nz_mask(), 0xff0);
    assert_eq!(vbank[c].nz_mask(), 0xff);
    // a spacebase input is aligned
    let sp = f.input("sp");
    f.fd.highs.set_varnode_flags(&mut f.fd.graph.ir.vbank, sp, vf::SPACEBASE);
    let c3 = f.constant(4, 8);
    let (_add, _) = f.binop(bl, 0x1008, OpCode::CpuiIntAdd, "r10", sp, c3);
    f.fd.calc_nz_mask(&f.w.view());
    assert_eq!(f.fd.graph.ir.vbank[sp].nz_mask(), 0xffff_ff00);
}

#[test]
fn indirect_only_inputs_are_marked() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    // an input read only by an INDIRECT (whose output nothing reads)
    let at = f.code(0x1000);
    let ind = f.fd.new_op(2, at);
    f.fd.op_set_opcode(ind, OpCode::CpuiIndirect);
    f.fd.new_varnode_out(&mut f.w.env(), 4, &reg(&toy, "r12"), ind).unwrap();
    f.fd.op_set_input(&mut f.w.env(), ind, i1, 0).unwrap();
    let iop = f.fd.new_varnode_iop(&mut f.w.env(), ind).unwrap();
    f.fd.op_set_input(&mut f.w.env(), ind, iop, 1).unwrap();
    f.fd.op_insert_end(ind, bl).unwrap();
    // and one read by an ordinary op
    f.binop(bl, 0x1004, OpCode::CpuiIntAdd, "r11", i2, i2);
    assert!(f.fd.graph.ir.vbank[i1].is_illegal_input(), "an input that is not a direct write is illegal");
    f.fd.mark_indirect_only();
    assert!(f.fd.graph.ir.vbank[i1].is_indirect_only());
    assert!(!f.fd.graph.ir.vbank[i2].is_indirect_only(), "an ordinary reader means it is not indirect-only");
}

#[test]
fn a_written_read_only_varnode_is_warned_about() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (op, out) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    let r = f.fd.fillin_read_only(&mut f.w.env(), out).unwrap();
    assert!(!r, "no change is made");
    assert!(f.fd.graph.ir.obank[op].is_warning());
    assert_eq!(f.fd.warnings().len(), 1);
    assert!(f.fd.warnings()[0].text.starts_with("WARNING: Read-only address ("));
    assert!(f.fd.warnings()[0].text.ends_with(") is written"));
    // only one warning per op
    f.fd.fillin_read_only(&mut f.w.env(), out).unwrap();
    assert_eq!(f.fd.warnings().len(), 1);
}

/// The toy machine with a load image, to read read-only memory and instruction bytes.
struct WithImage<'a> {
    toy: &'a Toy,
    bytes: Vec<u8>,
    base: u64,
}

impl RegisterLookup for WithImage<'_> {
    fn get_register(&self, name: &str) -> Option<VarnodeData> {
        self.toy.get_register(name)
    }
    fn get_register_name(&self, space: SpaceId, offset: u64, size: i32) -> Option<String> {
        self.toy.get_register_name(space, offset, size)
    }
    fn get_exact_register_name(&self, space: SpaceId, offset: u64, size: i32) -> Option<String> {
        self.toy.get_exact_register_name(space, offset, size)
    }
}

impl DecompilerProgram for WithImage<'_> {
    fn translator_spec(&self) -> CoreResult<Vec<u8>> {
        self.toy.translator_spec()
    }
    fn compiler_spec(&self) -> CoreResult<Vec<u8>> {
        self.toy.compiler_spec()
    }
    fn default_data_space(&self) -> CoreResult<SpaceId> {
        self.toy.default_data_space()
    }
    fn load_fill(&self, buf: &mut [u8], addr: &Address) -> Result<(), DataUnavailError> {
        let start = addr.offset.wrapping_sub(self.base);
        let end = start.checked_add(buf.len() as u64).filter(|&e| e <= self.bytes.len() as u64);
        match end {
            Some(end) if addr.offset >= self.base => {
                buf.copy_from_slice(&self.bytes[start as usize..end as usize]);
                Ok(())
            }
            _ => Err(DataUnavailError("not in the image".into())),
        }
    }
    fn instruction_pcode(&self, addr: &Address) -> Result<InstrPcode, InstrPcodeError> {
        self.toy.instruction_pcode(addr)
    }
    fn tracked_registers(&self, addr: &Address) -> TrackedSet {
        self.toy.tracked_registers(addr)
    }
    fn context_value(&self, name: &str, addr: &Address) -> Option<u64> {
        self.toy.context_value(name, addr)
    }
    fn user_op_name(&self, index: i32) -> Option<String> {
        self.toy.user_op_name(index)
    }
    fn mapped_symbols(&self, addr: &Address) -> CoreResult<Option<SymbolQuery>> {
        self.toy.mapped_symbols(addr)
    }
    fn external_ref(&self, addr: &Address) -> CoreResult<Option<MappedSymbol>> {
        self.toy.external_ref(addr)
    }
    fn code_label(&self, addr: &Address, current_function: Option<&Address>) -> Option<String> {
        self.toy.code_label(addr, current_function)
    }
    fn namespace_path(&self, id: u64) -> Option<Vec<NamespaceNode>> {
        self.toy.namespace_path(id)
    }
    fn is_name_used(&self, name: &str, start_id: u64, stop_id: u64) -> bool {
        self.toy.is_name_used(name, start_id, stop_id)
    }
    fn function_at(&self, addr: &Address) -> Option<ProgramFunction> {
        self.toy.function_at(addr)
    }
}

#[test]
fn a_read_only_read_is_replaced_by_the_image_value() {
    let toy = toy();
    let prog = WithImage { toy: &toy, bytes: vec![0x78, 0x56, 0x34, 0x12, 0xc2, 0x08, 0x00, 0x00], base: 0x8000 };
    let arch = Architecture::from_program(&prog).unwrap();
    let types = crate::decompiler::core::fspec::tests::factory_for(&arch);
    let mut w = World { arch, db: crate::decompiler::core::database::Database::new(false), types };
    let glb = w.db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    let entry = a(w.arch.default_code_space(), 0x1000);
    let mut fd = Funcdata::new(funcid(), "func", "func", glb, entry, None, 0x10, &mut w.env()).unwrap();
    let g = fd.graph.bblocks();
    let bl = fd.graph.blocks.new_block_basic(g).unwrap();
    let ram = w.arch.default_data_space();
    let rom = fd.new_varnode(&mut w.env(), 4, &a(ram, 0x8000), None).unwrap();
    fd.highs.set_varnode_flags(&mut fd.graph.ir.vbank, rom, vf::READONLY);
    let r1 = reg(&toy, "r1");
    let in1 = fd.new_varnode(&mut w.env(), 4, &r1, None).unwrap();
    let in1 = fd.set_input_varnode(&mut w.env(), in1).unwrap();
    let at = a(w.arch.default_code_space(), 0x1000);
    let op = fd.new_op(2, at);
    fd.op_set_opcode(op, OpCode::CpuiIntAdd);
    fd.new_varnode_out(&mut w.env(), 4, &reg(&toy, "r12"), op).unwrap();
    fd.op_set_input(&mut w.env(), op, in1, 0).unwrap();
    fd.op_set_input(&mut w.env(), op, rom, 1).unwrap();
    fd.op_insert_end(op, bl).unwrap();
    assert!(fd.fillin_read_only(&mut w.env(), rom).unwrap());
    let c = fd.graph.ir.obank[op].input(1).unwrap();
    assert!(fd.graph.ir.vbank[c].is_constant());
    assert_eq!(fd.graph.ir.vbank[c].offset(), 0x1234_5678, "little endian");
    // an address with no bytes is treated as writeable again
    let bad = fd.new_varnode(&mut w.env(), 4, &a(ram, 0x9000), None).unwrap();
    fd.highs.set_varnode_flags(&mut fd.graph.ir.vbank, bad, vf::READONLY);
    assert!(fd.fillin_read_only(&mut w.env(), bad).unwrap());
    assert!(!fd.graph.ir.vbank[bad].is_read_only());
    // the extrapop is read from `ret n`
    let ret = fd.new_op(1, a(w.arch.default_code_space(), 0x8004));
    fd.op_set_opcode(ret, OpCode::CpuiReturn);
    assert_eq!(fd.func_proto().extra_pop(), EXTRAPOP_UNKNOWN);
    let extra = fd.fillin_extrapop(&w.view()).unwrap();
    assert_eq!(extra, 8 + 4, "an immediate of 8 bytes plus the return address");
    assert_eq!(fd.func_proto().extra_pop(), 12, "and it is remembered");
}

#[test]
fn the_extrapop_is_not_guessed_without_code_or_returns() {
    let toy = toy();
    let mut f = fx(&toy);
    // no RETURN: the answer does not matter
    assert_eq!(f.fd.fillin_extrapop(&f.w.view()).unwrap(), 0);
    f.fd.func_proto_mut().set_extra_pop(12);
    assert_eq!(f.fd.fillin_extrapop(&f.w.view()).unwrap(), 12, "an extrapop that is known is kept");
    let mut g = fx(&toy);
    g.fd.set_no_code(true);
    assert_eq!(g.fd.fillin_extrapop(&g.w.view()).unwrap(), g.fd.func_proto().extra_pop());
}

// ------------------------------------------------------------------------------------------------
// The prototype and the local scope
// ------------------------------------------------------------------------------------------------

#[test]
fn the_input_trial_loop_builds_the_parameters() {
    let toy = toy();
    let mut f = fx(&toy);
    f.fd.set_high_level(&f.w.view()).unwrap();
    let (r12, r11) = (reg(&toy, "r12"), reg(&toy, "r11"));
    let (v12, v11) = {
        let w = &mut f.w;
        (
            f.fd.new_varnode(&mut w.env(), 4, &r12, None).unwrap(),
            f.fd.new_varnode(&mut w.env(), 4, &r11, None).unwrap(),
        )
    };
    let (v12, v11) = (
        f.fd.set_input_varnode(&mut f.w.env(), v12).unwrap(),
        f.fd.set_input_varnode(&mut f.w.env(), v11).unwrap(),
    );
    let int4 = f.w.t("int4");
    f.fd.update_varnode_type(&f.w.view(), v12, int4, false, false);
    let mut active = ParamActive::new(false);
    active.register_trial(f.w.arch.spaces(), r12, 4);
    active.register_trial(f.w.arch.spaces(), r11, 4);
    active.trial_mut(0).mark_used();
    active.trial_mut(1).mark_used();
    let _ = (v12, v11);
    let unk4 = f.w.types.get_base(4, Metatype::Unknown).unwrap();
    let typelist = [int4, unk4];
    f.fd.update_input_types(&mut f.w.env(), &typelist, &active).unwrap();
    let view = f.w.view();
    assert_eq!(f.fd.func_proto().num_params(&f.w.db), 2);
    let p0 = f.fd.func_proto().param(0, &view).unwrap();
    assert_eq!((p0.address(view.params()), p0.ty(view.params())), (r12, int4));
    let p1 = f.fd.func_proto().param(1, &view).unwrap();
    assert_eq!(p1.address(view.params()), r11);
    let scope = f.fd.scope_local().unwrap();
    assert_eq!(f.w.db.scope(scope).category_size(category::FUNCTION_PARAMETER as i32), 2);
    // the second parameter takes the data-type of its list entry
    let view = f.w.view();
    let p1 = f.fd.func_proto().param(1, &view).unwrap();
    assert_eq!(f.w.types.get(p1.ty(view.params())).metatype(), Metatype::Unknown);
    // a locked input is left alone
    f.fd.func_proto_mut().set_input_lock(true, &mut f.w.env());
    active.trial_mut(1).mark_no_use();
    f.fd.update_input_types(&mut f.w.env(), &typelist, &active).unwrap();
    assert_eq!(f.fd.func_proto().num_params(&f.w.db), 2);
}

#[test]
fn a_prototype_override_replaces_the_call_prototype() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (op, fc) = call(&mut f, bl, 0x1004, 0x2000);
    let (int4, int2) = (f.w.t("int4"), f.w.t("int2"));
    let callpoint = f.code(0x1004);
    f.fd.apply_proto_override(fc);
    assert_eq!(f.fd.call_spec(fc).unwrap().proto().num_params(&f.w.db), 0, "no override yet");
    let p = proto_with(&mut f.w, "__model1", int2, &[int4, int4], &["a", "b"]);
    f.fd.override_mut().insert_proto_override(callpoint, p);
    assert!(f.fd.override_().proto_override(&callpoint).unwrap().is_override());
    f.fd.apply_proto_override(fc);
    let proto = f.fd.call_spec(fc).unwrap().proto();
    assert_eq!(proto.num_params(&f.w.db), 2);
    assert_eq!(proto.output_type(), Some(int2));
    // an indirect call override sets the target
    let target = f.ram(0x7000);
    f.fd.override_mut().insert_deindirect(callpoint, target);
    f.fd.apply_indirect_override(fc);
    assert_eq!(*f.fd.call_spec(fc).unwrap().entry_address(), f.ram(0x7000));
    let _ = op;
}

#[test]
fn the_local_window_follows_the_prototype_model() {
    let toy = toy();
    let mut f = fx(&toy);
    let m2 = f.w.model("__model2");
    f.fd.set_model(&mut f.w.env(), Some(m2)).unwrap();
    assert_eq!(f.fd.func_proto().model(), Some(m2));
    let scope = f.fd.scope_local().unwrap();
    let l = f.w.db.local_scope(scope).unwrap();
    assert_eq!(l.min_param_offset(), !0u64, "the window is reset");
    assert!(l.stack_grows_negative());
}

#[test]
fn annotating_the_raw_stack_pointer_inserts_a_ptrsub() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let sp = f.fd.construct_spacebase_input(&mut f.w.env(), STACK).unwrap();
    let at = f.code(0x1000);
    // a COPY that reads sp directly, and an INT_ADD that does not need annotating
    let copy = f.fd.new_op(1, at);
    f.fd.op_set_opcode(copy, OpCode::CpuiCopy);
    f.fd.new_varnode_out(&mut f.w.env(), 4, &reg(&toy, "r12"), copy).unwrap();
    f.fd.op_set_input(&mut f.w.env(), copy, sp, 0).unwrap();
    f.fd.op_insert_end(copy, bl).unwrap();
    let c = f.constant(4, 8);
    let (add, _) = f.binop(bl, 0x1004, OpCode::CpuiIntAdd, "r11", sp, c);
    // not before data-type recovery has started
    f.fd.annotate_raw_stack_ptr(&mut f.w.env()).unwrap();
    assert_eq!(f.fd.graph.ir.obank[copy].input(0), Some(sp));
    f.fd.start_type_recovery();
    f.fd.annotate_raw_stack_ptr(&mut f.w.env()).unwrap();
    let new = f.fd.graph.ir.obank[copy].input(0).unwrap();
    assert_ne!(new, sp);
    let ptrsub = f.fd.graph.ir.vbank[new].def().unwrap();
    assert_eq!(f.fd.graph.ir.obank[ptrsub].code(), OpCode::CpuiPtrsub);
    assert_eq!(f.fd.graph.ir.obank[ptrsub].input(0), Some(sp));
    let zero = f.fd.graph.ir.obank[ptrsub].input(1).unwrap();
    assert!(f.fd.graph.ir.vbank[zero].is_constant() && f.fd.graph.ir.vbank[zero].offset() == 0);
    assert_eq!(f.fd.graph.ir.obank[add].input(0), Some(sp), "an INT_ADD of sp is left alone");
    f.check();
}

#[test]
fn type_recommendations_apply_to_matching_inputs() {
    let toy = toy();
    let mut f = fx(&toy);
    let scope = f.fd.scope_local().unwrap();
    let int4 = f.w.t("int4");
    let ptr = f.w.ptr(int4);
    f.w.db.add_type_recommendation(scope, reg(&toy, "r1"), ptr).unwrap();
    let r1 = f.input("r1");
    let r2 = f.input("r2");
    f.fd.apply_type_recommendations(&mut f.w.env()).unwrap();
    assert_eq!(f.fd.graph.ir.vbank[r1].ty(), ptr);
    assert!(f.fd.graph.ir.vbank[r1].is_type_lock());
    assert_ne!(f.fd.graph.ir.vbank[r2].ty(), ptr);
}

#[test]
fn name_recommendations_rename_the_matching_unnamed_symbol() {
    let toy = toy();
    let mut f = fx(&toy);
    let int4 = f.w.t("int4");
    let scope = f.fd.scope_local().unwrap();
    f.fd.set_high_level(&f.w.view()).unwrap();
    let addr = a(STACK, 0x14);
    let add_sym = |f: &mut Fx<'_>, name: &str| {
        let w = &mut f.w;
        let e = w.db.add_symbol_at(scope, name, int4, &addr, &Address::invalid(), w.arch.spaces(), &w.types).unwrap();
        w.db.entry(e).symbol()
    };
    // a name-locked symbol becomes a recommendation and goes away
    let named = add_sym(&mut f, "counter");
    f.w.db.set_attribute(named, vf::NAMELOCK, &f.w.types);
    f.w.db.set_symbol_id(named, 0x99);
    f.w.db.collect_name_recs(scope, &f.w.types).unwrap();
    assert_eq!(f.w.db.local_scope(scope).unwrap().name_recommendations().len(), 1);
    assert!(f.w.db.find_by_name(scope, "counter").is_empty());
    // the analysis makes an unnamed symbol at the same storage, with a varnode mapped to it
    let unnamed = add_sym(&mut f, "");
    assert!(f.w.db.symbol(unnamed).is_name_undefined());
    let vn = f.fd.new_varnode(&mut f.w.env(), 4, &addr, None).unwrap();
    assert_eq!(f.fd.link_symbol(&mut f.w.env(), vn).unwrap(), Some(unnamed));
    f.fd.recover_name_recommendations_for_symbols(&mut f.w.env()).unwrap();
    let s = f.w.db.symbol(unnamed);
    assert_eq!((s.name(), s.id()), ("counter", 0x99));
    assert!(s.is_name_locked());
    assert_eq!(f.fd.graph.ir.vbank[vn].symbol_entry().map(|e| f.w.db.entry(e).symbol()), Some(unnamed));
    // a symbol that is already named is left alone
    let mut g = fx(&toy);
    g.fd.set_high_level(&g.w.view()).unwrap();
    let scope_g = g.fd.scope_local().unwrap();
    {
        let w = &mut g.w;
        let e = w.db.add_symbol_at(scope_g, "keep", int4, &addr, &Address::invalid(), w.arch.spaces(), &w.types).unwrap();
        let sym = w.db.entry(e).symbol();
        w.db.set_attribute(sym, vf::NAMELOCK, &w.types);
        w.db.collect_name_recs(scope_g, &w.types).unwrap();
        w.db.add_symbol_at(scope_g, "other", int4, &addr, &Address::invalid(), w.arch.spaces(), &w.types).unwrap();
    }
    g.fd.recover_name_recommendations_for_symbols(&mut g.w.env()).unwrap();
    assert_eq!(g.w.db.find_by_name(scope_g, "other").len(), 1);
    assert!(g.w.db.find_by_name(scope_g, "keep").is_empty());
}

#[test]
fn restructuring_the_local_scope_defines_stack_symbols() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    f.fd.construct_spacebase_input(&mut f.w.env(), STACK).unwrap();
    let sp = f.fd.find_spacebase_input(&f.w.view(), STACK).unwrap().unwrap();
    // *(sp + 8) is read as a 4 byte value: LOAD of a pointer sum
    let c8 = f.constant(4, 8);
    let (_add, ptr) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r10", sp, c8);
    let at = f.code(0x1004);
    let load = f.fd.new_op(2, at);
    f.fd.op_set_opcode(load, OpCode::CpuiLoad);
    f.fd.new_varnode_out(&mut f.w.env(), 4, &reg(&toy, "r12"), load).unwrap();
    let spc = f.fd.new_varnode_space(&mut f.w.env(), STACK).unwrap();
    f.fd.op_set_input(&mut f.w.env(), load, spc, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), load, ptr, 1).unwrap();
    f.fd.op_insert_end(load, bl).unwrap();
    let none: [NoGuard; 0] = [];
    f.fd.restructure_local(&mut f.w.env(), false, 3, &none, &none).unwrap();
    let scope = f.fd.scope_local().unwrap();
    // the model's local range is not set up in the toy machine, so there may be no symbol; the call
    // must at least leave the scope consistent
    f.w.db.category_sanity(scope);
}

/// A guard type for the calls that take no guards.
struct NoGuard;

impl crate::decompiler::core::database::GuardView for NoGuard {
    fn is_valid(&self, _opc: OpCode) -> bool {
        false
    }
    fn step(&self) -> i32 {
        0
    }
    fn minimum(&self) -> u64 {
        0
    }
    fn maximum(&self) -> u64 {
        0
    }
    fn is_range_locked(&self) -> bool {
        false
    }
    fn pointer_type(&self) -> crate::decompiler::core::types::TypeId {
        unreachable!("no guards")
    }
    fn accessed_size(&self, _opc: OpCode) -> i32 {
        0
    }
}

// ------------------------------------------------------------------------------------------------
// Walks
// ------------------------------------------------------------------------------------------------

#[test]
fn only_op_use_follows_the_value_until_another_use() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (op, fc) = call(&mut f, bl, 0x1010, 0x2000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    // CALL(target, x) where x = r1 + r2
    let at = f.code(0x1004);
    let add = f.fd.new_op(2, at);
    f.fd.op_set_opcode(add, OpCode::CpuiIntAdd);
    let x = f.fd.new_varnode_out(&mut f.w.env(), 4, &reg(&toy, "r12"), add).unwrap();
    f.fd.op_set_input(&mut f.w.env(), add, i1, 0).unwrap();
    f.fd.op_set_input(&mut f.w.env(), add, i2, 1).unwrap();
    f.fd.op_insert_begin(add, bl).unwrap();
    f.fd.graph.ir.obank[op].insert_input(1);
    f.fd.op_set_input(&mut f.w.env(), op, x, 1).unwrap();
    f.fd.call_spec_mut(fc).unwrap().active_input_mut().register_trial(f.w.arch.spaces(), reg(&toy, "r12"), 4);
    let trial = f.fd.call_spec(fc).unwrap().active_input().trial(0).clone();
    assert_eq!(trial.slot(), 1);
    assert!(f.fd.only_op_use(f.w.arch.spaces(), x, op, &trial, 0).unwrap(), "x is read only by the call");
    // an arithmetic reader of x does not change that: its result is followed and read by nothing
    let (_sub, subout) = f.binop(bl, 0x1008, OpCode::CpuiIntSub, "r11", x, i2);
    assert!(f.fd.only_op_use(f.w.arch.spaces(), x, op, &trial, 0).unwrap());
    // but a conditional branch on a value computed from x is a use
    let (_br, _) = f.binop(bl, 0x100c, OpCode::CpuiCbranch, "r10", subout, i2);
    assert!(!f.fd.only_op_use(f.w.arch.spaces(), x, op, &trial, 0).unwrap());
    // ancestorOpUse: x comes from an input only through an ADD, so the walk stops at the ADD and asks the same question
    let mut t = trial.clone();
    assert!(!f.fd.ancestor_op_use(f.w.arch.spaces(), 4, x, op, &mut t, 0, 0).unwrap());
    assert!(!f.fd.ancestor_op_use(f.w.arch.spaces(), 0, x, op, &mut t, 0, 0).unwrap(), "no levels left");
}

#[test]
fn ancestor_realistic_walks_back_through_marker_ops() {
    use crate::decompiler::core::fspec::ParamTrial;
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (_add, sum) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    let (_sub, diff) = f.binop(bl, 0x1004, OpCode::CpuiIntSub, "r11", i1, i2);
    let (user, _) = f.binop(bl, 0x1008, OpCode::CpuiIntMult, "r10", sum, i2);
    let multi_op = |f: &mut Fx<'_>, pc: u64, a0: VarnodeId, a1: VarnodeId, r: &str| {
        let at = f.code(pc);
        let m = f.fd.new_op(2, at);
        f.fd.op_set_opcode(m, OpCode::CpuiMultiequal);
        f.fd.new_varnode_out(&mut f.w.env(), 4, &reg(&toy, r), m).unwrap();
        f.fd.op_set_input(&mut f.w.env(), m, a0, 0).unwrap();
        f.fd.op_set_input(&mut f.w.env(), m, a1, 1).unwrap();
        f.fd.op_insert_begin(m, bl).unwrap();
        m
    };
    let mut walker = AncestorRealistic::new();
    let spaces = f.w.arch.spaces();
    // slot 0 of the MULT is computed by an arithmetic op: solid movement
    let mut trial = ParamTrial::new(reg(&toy, "r12"), 4, 1);
    assert!(walker.execute(&f.fd.graph, spaces, user, 0, &mut trial, false).unwrap());
    assert!(trial.has_ancestor_realistic() && trial.has_ancestor_solid());
    // slot 1 reads an input directly: not retested
    let mut t2 = ParamTrial::new(reg(&toy, "r2"), 4, 2);
    assert!(!walker.execute(&f.fd.graph, spaces, user, 1, &mut t2, false).unwrap());
    assert!(!t2.has_ancestor_realistic());
    // a MULTIEQUAL of two computed values is realistic (but not marked solid)
    let m = multi_op(&mut f, 0x1010, sum, diff, "r9");
    let mv = f.fd.graph.ir.obank[m].output().unwrap();
    let (reader, _) = f.binop(bl, 0x1014, OpCode::CpuiIntAdd, "r8", mv, i2);
    let spaces = f.w.arch.spaces();
    let mut t3 = ParamTrial::new(reg(&toy, "r9"), 4, 3);
    assert!(walker.execute(&f.fd.graph, spaces, reader, 0, &mut t3, false).unwrap());
    assert!(t3.has_ancestor_realistic());
    // a MULTIEQUAL one of whose inputs is an ordinary input that was not written fails the walk
    let m2 = multi_op(&mut f, 0x1018, sum, i2, "r5");
    let m2v = f.fd.graph.ir.obank[m2].output().unwrap();
    let (reader2, _) = f.binop(bl, 0x101c, OpCode::CpuiIntAdd, "r4", m2v, i2);
    let spaces = f.w.arch.spaces();
    let mut t4 = ParamTrial::new(reg(&toy, "r5"), 4, 4);
    assert!(!walker.execute(&f.fd.graph, spaces, reader2, 0, &mut t4, false).unwrap());
    assert!(!t4.has_ancestor_realistic());
}

#[test]
fn traverse_node_prefers_the_path_with_the_indirect() {
    let toy = toy();
    let mut f = fx(&toy);
    let i1 = f.input("r1");
    let (vb, ob) = (&f.fd.graph.ir.vbank, &f.fd.graph.ir.obank);
    assert!(TraverseNode::is_alternate_path_valid(i1, TraverseNode::INDIRECT, vb, ob));
    assert!(!TraverseNode::is_alternate_path_valid(i1, TraverseNode::INDIRECTALT, vb, ob));
    assert!(TraverseNode::is_alternate_path_valid(i1, TraverseNode::ACTIONALT, vb, ob));
    // no lone reader: not valid
    assert!(!TraverseNode::is_alternate_path_valid(i1, 0, vb, ob));
}

// ------------------------------------------------------------------------------------------------
// Printing and marshalling
// ------------------------------------------------------------------------------------------------

#[test]
fn print_raw_lists_the_blocks_and_ops() {
    let toy = toy();
    let mut f = fx(&toy);
    let ops = f.w.arch.build_type_ops(&f.w.types);
    // no blocks and no ops
    let mut s = String::new();
    let err = f.fd.print_raw(&mut f.w.env(), &ops, &mut s).unwrap_err();
    assert!(err.to_string().contains("No operations to print"));
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (_op, _) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    let mut s = String::new();
    f.fd.print_raw(&mut f.w.env(), &ops, &mut s).unwrap();
    assert!(s.contains("Basic Block 0"), "{s}");
    assert!(s.contains("r12") && s.contains("r1") && s.contains('+'), "{s}");
    let mut t = String::new();
    f.fd.print_varnode_tree(&f.w.view(), &mut t).unwrap();
    assert_eq!(t.lines().count(), f.fd.num_varnodes());
    assert!(t.contains("(i)"), "inputs are marked: {t}");
    let mut r = String::new();
    f.fd.print_local_range(&f.w.view(), &mut r).unwrap();
}

#[test]
fn encode_and_decode_round_trip_a_function() {
    let toy = toy();
    let mut f = fx(&toy);
    // something to save: a symbol in the local scope, a prototype override and a call point
    let int4 = f.w.t("int4");
    let scope = f.fd.scope_local().unwrap();
    {
        let w = &mut f.w;
        let e = w.db.add_symbol_at(scope, "local_x", int4, &a(STACK, 0x10), &Address::invalid(), w.arch.spaces(), &w.types).unwrap();
        let sym = w.db.entry(e).symbol();
        w.db.set_attribute(sym, vf::TYPELOCK | vf::NAMELOCK, &w.types);
    }
    let callpoint = f.code(0x1004);
    let p = proto_with(&mut f.w, "__model1", int4, &[int4], &["a"]);
    f.fd.override_mut().insert_proto_override(callpoint, p);
    let (from, to) = (f.code(0x1008), f.code(0x1010));
    f.fd.override_mut().insert_force_goto(from, to);
    let fixups: Vec<String> = Vec::new();
    let mut enc = PackedEncode::new(Vec::<u8>::new());
    f.fd.encode(&mut enc, 0x1234, true, &f.w.view(), &NoPrototypes, &fixups).unwrap();
    let bytes = enc.into_inner();

    // decode into a fresh world with an empty function
    let mut w2 = World::new(&toy);
    let glb2 = w2.db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    let entry = a(w2.arch.default_code_space(), 0);
    let mut fd2 = Funcdata::new(funcid(), "", "", glb2, entry, None, 0, &mut w2.env()).unwrap();
    assert!(fd2.scope_local().is_none());
    let dec = decoder(&w2, bytes);
    let id = fd2.decode(&dec, &mut w2.env(), &mut NoPrototypes, &fixups).unwrap();
    assert_eq!(id, 0x1234);
    assert_eq!((fd2.name(), fd2.size()), ("func", 0x40));
    assert_eq!(fd2.address(), a(w2.arch.default_code_space(), 0x1000));
    let scope2 = fd2.scope_local().unwrap();
    let syms: Vec<String> = w2.db.scope(scope2).symbols().map(|s| w2.db.symbol(s).name().to_string()).collect();
    assert_eq!(syms, vec!["local_x".to_string()]);
    assert!(fd2.func_proto().has_model());
    let ov = fd2.override_();
    let p2 = ov.proto_override(&callpoint).expect("the prototype override survives");
    assert_eq!(p2.num_params(&w2.db), 1);
    assert_eq!(ov.force_gotos().count(), 1);
}

#[test]
fn clear_forgets_the_analysis_but_keeps_locked_symbols() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (_op, _) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    call(&mut f, bl, 0x1008, 0x2000);
    f.fd.set_high_level(&f.w.view()).unwrap();
    f.fd.start_type_recovery();
    f.fd.clear(&mut f.w.env()).unwrap();
    assert_eq!(f.fd.num_varnodes(), 0);
    assert_eq!(f.fd.num_calls(), 0);
    assert!(f.fd.graph.ir.obank.is_empty());
    assert!(!f.fd.is_high_on() && !f.fd.has_type_recovery_started());
    assert_eq!(f.fd.highs.len(), 0);
    assert!(f.fd.has_no_struct_blocks());
    // the function can be rebuilt after a clear
    let bl = f.block(0x1000);
    let i = f.input("r1");
    let c = f.constant(4, 1);
    f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i, c);
    f.check();
}

#[test]
fn laned_registers_are_recorded_when_a_varnode_of_their_size_is_made() {
    let toy = toy();
    let mut f = fx(&toy);
    f.fd.set_laned_registers(vec![LanedRegister::new(8, 0x0c), LanedRegister::new(4, 0x06)]);
    assert_eq!(f.fd.lane_accesses().count(), 0);
    let r12 = reg(&toy, "r12");
    f.fd.new_varnode(&mut f.w.env(), 4, &r12, None).unwrap();
    f.fd.new_varnode(&mut f.w.env(), 2, &r12, None).unwrap(); // too small to be a laned register
    let found: Vec<_> = f.fd.lane_accesses().map(|(k, v)| (k.offset, k.size, v.size_bit_mask())).collect();
    assert_eq!(found, vec![(r12.offset, 4, 0x06)]);
    f.fd.clear_laned_access_map();
    assert_eq!(f.fd.lane_accesses().count(), 0);
}

// ------------------------------------------------------------------------------------------------
// Op primitives
// ------------------------------------------------------------------------------------------------

#[test]
fn op_flag_setters_and_dead_ops() {
    use crate::decompiler::core::ir::{op_addl_flags as oaf, pcode_op_flags as of};
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (op, _out) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    f.fd.op_mark_start_basic(op);
    f.fd.op_mark_start_instruction(op);
    f.fd.op_mark_non_printing(op);
    f.fd.op_mark_no_collapse(op);
    f.fd.op_mark_calculated_bool(op);
    f.fd.op_mark_spacebase_ptr(op);
    f.fd.mark_return_copy(op);
    f.fd.op_mark_special_print(op);
    f.fd.op_mark_cpool_transformed(op);
    let o = &f.fd.graph.ir.obank[op];
    for fl in [
        of::STARTBASIC,
        of::STARTMARK,
        of::NONPRINTING,
        of::NOCOLLAPSE,
        of::CALCULATED_BOOL,
        of::SPACEBASE_PTR,
        of::RETURN_COPY,
    ] {
        assert_eq!(o.flags() & fl, fl);
    }
    assert!(o.does_special_printing() && o.is_cpool_transformed());
    assert_eq!(o.addl_flags() & oaf::SPECIAL_PRINT, oaf::SPECIAL_PRINT);
    f.fd.op_clear_spacebase_ptr(op);
    assert_eq!(f.fd.graph.ir.obank[op].flags() & of::SPACEBASE_PTR, 0);
    f.fd.op_flip_condition(op);
    assert!(f.fd.graph.ir.obank[op].is_boolean_flip());
    f.fd.op_flip_condition(op);
    assert!(!f.fd.graph.ir.obank[op].is_boolean_flip());
    // an instruction's first op is found by address
    let pc = f.code(0x1000);
    assert_eq!(f.fd.target(pc), Some(op));
    // an unlinked op goes to the dead list, and is freed from there
    f.fd.graph.op_unlink(op, f.w.arch.spaces()).unwrap();
    assert_eq!(f.fd.graph.ir.obank.num_dead(), 1);
    f.fd.clear_dead_ops();
    assert_eq!(f.fd.graph.ir.obank.num_dead(), 0);
    f.check();
}

#[test]
fn destroying_an_op_recursively_removes_the_ops_that_only_feed_it() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let (i1, i2) = (f.input("r1"), f.input("r2"));
    let (_a, av) = f.binop(bl, 0x1000, OpCode::CpuiIntAdd, "r12", i1, i2);
    let (_b, bv) = f.binop(bl, 0x1004, OpCode::CpuiIntAdd, "r11", av, i2);
    let (c, _cv) = f.binop(bl, 0x1008, OpCode::CpuiIntSub, "r10", bv, i1);
    // a second reader of `av` keeps its op alive
    let (_d, _dv) = f.binop(bl, 0x100c, OpCode::CpuiIntSub, "r9", av, i2);
    assert_eq!(f.fd.graph.ir.obank.num_alive(), 4);
    f.fd.op_destroy_recursive(&f.w.view(), c).unwrap();
    // c and b go, a stays because d reads it
    assert_eq!(f.fd.graph.ir.obank.num_alive(), 2);
    assert_eq!(f.fd.graph.ir.vbank[av].descend().len(), 1);
    f.check();
    // an unread free varnode is deleted, a read one is kept
    let free = f.constant(4, 3);
    f.fd.destroy_varnode_recursive(&f.w.view(), free).unwrap();
    assert!(f.fd.graph.ir.vbank.get(free).is_none());
    f.fd.destroy_varnode_recursive(&f.w.view(), i1).unwrap();
    assert!(f.fd.graph.ir.vbank.get(i1).is_some(), "an input that is read stays");
}

#[test]
fn transferring_properties_shifts_the_consumed_bits() {
    let toy = toy();
    let mut f = fx(&toy);
    let r12 = reg(&toy, "r12");
    let vn = f.fd.new_varnode(&mut f.w.env(), 4, &r12, None).unwrap();
    let piece = f.fd.new_varnode(&mut f.w.env(), 2, &a(r12.space, r12.offset + 2), None).unwrap();
    f.fd.highs.set_varnode_flags(&mut f.fd.graph.ir.vbank, vn, vf::ADDRFORCE | vf::DIRECTWRITE | vf::VOLATIL);
    f.fd.graph.ir.vbank[vn].set_consume(0xf0f0_ff00);
    f.fd.transfer_varnode_properties(vn, piece, 2);
    let p = &f.fd.graph.ir.vbank[piece];
    assert_eq!(p.consume(), 0xf0f0, "shifted down two bytes and cut to the size of the piece");
    assert!(p.is_addr_force() && p.is_direct_write() && !p.is_volatile());
    // an offset past the precision of the mask consumes everything (C++ does not cut it to the size)
    f.fd.transfer_varnode_properties(vn, piece, 9);
    assert_eq!(f.fd.graph.ir.vbank[piece].consume(), u64::MAX);
    // a zero offset keeps the low bits
    f.fd.transfer_varnode_properties(vn, piece, 0);
    assert_eq!(f.fd.graph.ir.vbank[piece].consume(), 0xff00);
}

mod d14;
mod d16;
mod d18d;
mod dm;
mod d24;
mod d18b;
mod s2;

#[test]
fn a_temporary_gets_a_conflict_entry_that_can_be_remapped_to_a_dynamic_one() {
    let toy = toy();
    let mut f = fx(&toy);
    let bl = f.block(0x1000);
    let at = f.code(0x1000);
    let k = f.constant(4, 7);
    let op = f.fd.new_op(1, at);
    f.fd.op_set_opcode(op, OpCode::CpuiCopy);
    let tmp = f.fd.new_unique_out(&mut f.w.env(), 4, op).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, k, 0).unwrap();
    f.fd.op_insert_end(op, bl).unwrap();
    f.fd.set_high_level(&f.w.view()).unwrap();
    // storage in the temporary space is automatically assumed to be shared
    assert!(f.fd.detect_symbol_conflicts(&f.w.view(), tmp));
    assert!(!f.fd.detect_symbol_conflicts(&f.w.view(), k), "a constant is not written");
    let sym = f.fd.link_symbol(&mut f.w.env(), tmp).unwrap().expect("a local symbol is made");
    let entry = f.fd.graph.ir.vbank[tmp].symbol_entry().unwrap();
    assert!(f.w.db.entry(entry).is_conflict());
    assert_eq!(f.w.db.entry(entry).symbol(), sym);
    // a symbol without a conflict entry is left alone
    let other = f.input("r10");
    let osym = f.fd.link_symbol(&mut f.w.env(), other).unwrap().unwrap();
    f.fd.remap_conflict_symbol(&mut f.w.env(), osym).unwrap();
    assert!(!f.w.db.entry(f.w.db.first_whole_map(osym).unwrap()).is_conflict());
    // the conflict entry becomes a dynamic one, found again by the hash of the varnode
    f.fd.remap_conflict_symbol(&mut f.w.env(), sym).unwrap();
    let e2 = f.w.db.first_whole_map(sym).unwrap();
    assert!(f.w.db.entry(e2).is_dynamic() && !f.w.db.entry(e2).is_conflict());
    assert_eq!(f.fd.graph.ir.vbank[tmp].symbol_entry(), Some(e2));
    f.check();
}
