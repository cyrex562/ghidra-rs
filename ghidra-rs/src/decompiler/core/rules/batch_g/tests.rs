//! Tests of the batch-g rules (`RuleOrPredicate`, `RuleStringCopy`, `RuleStringStore`).
//!
//! The C++ has no unit tests of the individual rules, so every test builds a function by hand on
//! the toy machine (the fixture of the batch-d tests) and states the rewrite the C++ source of the
//! rule prescribes. A positive test checks the new shape, a negative test that the rule returns 0
//! and changes nothing. The integrity of the op/varnode graph is verified after each rule.

use crate::decompiler::core::action::{ActionDatabase, Rule};
use crate::decompiler::core::address::Address;
use crate::decompiler::core::fspec::tests::funcproto::toy;
use crate::decompiler::core::fspec::tests::toy::{a, RAM, REG};
use crate::decompiler::core::ir::{BlockId, OpId, VarnodeId};
use crate::decompiler::core::rules::fixture::{fx, Fx};
use crate::decompiler::core::userop::{BUILTIN_STRINGDATA, BUILTIN_STRNCPY};
use crate::decompiler::opcodes::op_code::OpCode::*;

use super::*;

// ================================================================================================
// RuleOrPredicate
// ================================================================================================

/// The diamond `b0 -> (false: b1, true: b2) -> b3`, with `b0` the fixture's block, holding the
/// comparison `cond = (a == #0)` for a fresh input `a` and the `CBRANCH` on it. `b1` and `b2` each
/// hold a `COPY #0` (returned as `(z1, z2)`).
struct Diamond {
    b0: BlockId,
    b3: BlockId,
    cond_input: VarnodeId,
    z1: VarnodeId,
    z2: VarnodeId,
}

fn diamond(f: &mut Fx<'_>) -> Diamond {
    let (b1, b2, b3) = (f.block(), f.block(), f.block());
    let b0 = f.bl;
    let cond_input = f.inp(4);
    let zero = f.c(4, 0);
    let (_, cond) = f.op(CpuiIntEqual, 1, &[cond_input, zero]);
    f.cbranch(b0, cond);
    f.link(b0, b1);
    f.link(b0, b2);
    f.link(b1, b3);
    f.link(b2, b3);
    let c0 = f.c(4, 0);
    let (_, z1) = f.op_in(b1, CpuiCopy, 4, &[c0]);
    let c0 = f.c(4, 0);
    let (_, z2) = f.op_in(b2, CpuiCopy, 4, &[c0]);
    Diamond { b0, b3, cond_input, z1, z2 }
}

#[test]
fn or_predicate_merges_two_complementary_predicated_values_into_one_multiequal() {
    let t = toy();
    let mut f = fx(&t);
    let dm = diamond(&mut f);
    let (val1, val2) = (f.inp(4), f.inp(4));
    // tmp1 = cond ? val1 : 0  (zero on the false path); tmp2 = cond ? 0 : val2 (zero on the true path)
    let (_, tmp1) = f.multi(dm.b3, 4, &[dm.z1, val1]);
    let (_, tmp2) = f.multi(dm.b3, 4, &[val2, dm.z2]);
    let (or, _) = f.op_in(dm.b3, CpuiIntOr, 4, &[tmp1, tmp2]);
    assert_eq!(f.apply(&mut RuleOrPredicate::new("conditionalexe"), or), 1);
    assert_eq!(f.code(or), CpuiCopy);
    let src = f.ins(or);
    assert_eq!(src.len(), 1);
    let m = f.def(src[0]);
    assert_eq!(f.code(m), CpuiMultiequal);
    // val2 flows in along the false path (slot 0), val1 along the true path
    assert_eq!(f.ins(m), vec![val2, val1]);
    assert_eq!(f.ops_of(dm.b3).first(), Some(&m), "the new MULTIEQUAL is inserted at the start of the join block");
}

#[test]
fn or_predicate_needs_the_zero_sets_on_different_paths() {
    let t = toy();
    let mut f = fx(&t);
    let dm = diamond(&mut f);
    let (val1, val2) = (f.inp(4), f.inp(4));
    // both values are zero on the false path
    let (_, tmp1) = f.multi(dm.b3, 4, &[dm.z1, val1]);
    let (_, tmp2) = f.multi(dm.b3, 4, &[dm.z1, val2]);
    let (or, _) = f.op_in(dm.b3, CpuiIntOr, 4, &[tmp1, tmp2]);
    f.no_change(&mut RuleOrPredicate::new("conditionalexe"), or);
}

#[test]
fn or_predicate_rewrites_the_alternate_form_where_the_other_input_is_the_compared_value() {
    let t = toy();
    let mut f = fx(&t);
    let dm = diamond(&mut f);
    let val1 = f.inp(4);
    // tmp1 = (a == 0) ? val1 : 0 : the false path (a != 0) sets zero
    let (m, tmp1) = f.multi(dm.b3, 4, &[dm.z1, val1]);
    let (or, _) = f.op_in(dm.b3, CpuiIntOr, 4, &[tmp1, dm.cond_input]);
    assert_eq!(f.apply(&mut RuleOrPredicate::new("conditionalexe"), or), 1);
    // the zero is replaced by `a` itself, which is zero exactly where the zero would have been
    assert_eq!(f.ins(m), vec![dm.cond_input, val1]);
    assert_eq!((f.code(or), f.ins(or)), (CpuiCopy, vec![tmp1]));
}

#[test]
fn or_predicate_alternate_form_needs_the_zero_path_not_to_be_the_equal_path() {
    let t = toy();
    let mut f = fx(&t);
    let dm = diamond(&mut f);
    let val1 = f.inp(4);
    // zero is set on the true path, where a == 0 holds: rewriting would be wrong
    let (_, tmp1) = f.multi(dm.b3, 4, &[val1, dm.z2]);
    let (or, _) = f.op_in(dm.b3, CpuiIntOr, 4, &[dm.cond_input, tmp1]);
    f.no_change(&mut RuleOrPredicate::new("conditionalexe"), or);
}

#[test]
fn or_predicate_alternate_form_needs_a_single_use_of_the_multiequal() {
    let t = toy();
    let mut f = fx(&t);
    let dm = diamond(&mut f);
    let val1 = f.inp(4);
    let (_, tmp1) = f.multi(dm.b3, 4, &[dm.z1, val1]);
    f.op_in(dm.b3, CpuiIntXor, 4, &[tmp1, val1]); // a second reader of tmp1
    let (or, _) = f.op_in(dm.b3, CpuiIntOr, 4, &[tmp1, dm.cond_input]);
    f.no_change(&mut RuleOrPredicate::new("conditionalexe"), or);
}

#[test]
fn or_predicate_ignores_ops_without_a_predicated_input() {
    let t = toy();
    let mut f = fx(&t);
    let (x, y) = (f.inp(4), f.inp(4));
    let (or, _) = f.op(CpuiIntOr, 4, &[x, y]);
    f.no_change(&mut RuleOrPredicate::new("conditionalexe"), or);
}

// ================================================================================================
// RuleStringCopy
// ================================================================================================

/// Create the global symbol `name` (an array of `n` characters) at `RAM[off]`.
fn char_array(f: &mut Fx<'_>, name: &str, off: u64, n: i32) {
    let ch = f.w.t("char");
    let arr = f.w.types.get_type_array(n, ch).unwrap();
    let glb = f.w.db.global_scope().unwrap();
    f.w.db.add_symbol_at(glb, name, arr, &a(RAM, off), &Address::invalid(), f.w.arch.spaces(), &f.w.types).unwrap();
}

/// `RAM[off] = COPY #val` (one byte), appended to the first block.
fn copy_char(f: &mut Fx<'_>, off: u64, val: u64) -> OpId {
    let at = f.next_addr();
    let op = f.fd.new_op(1, at);
    f.fd.op_set_opcode(op, CpuiCopy);
    let c = f.c(1, val);
    let out = f.fd.new_varnode_out(&mut f.w.env(), 1, &a(RAM, off), op).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, c, 0).unwrap();
    f.fd.op_insert_end(op, f.bl).unwrap();
    // type recovery has made the stored value a character by the time the cleanup rules run
    let ch = f.w.t("char");
    f.fd.update_varnode_type(&f.w.view(), out, ch, true, true);
    op
}

/// The `CALLOTHER`s of the first block and the user-op id each one calls.
fn userop_calls(f: &Fx<'_>) -> Vec<(OpId, u64)> {
    f.ops_of(f.bl)
        .into_iter()
        .filter(|&o| f.code(o) == CpuiCallother)
        .map(|o| (o, f.val(f.ins(o)[0])))
        .collect()
}

#[test]
fn string_copy_collapses_a_run_of_character_copies_into_one_strncpy() {
    let t = toy();
    let mut f = fx(&t);
    char_array(&mut f, "buf", 0x3000, 8);
    let ops: Vec<OpId> = b"abcd\0".iter().enumerate().map(|(i, &c)| copy_char(&mut f, 0x3000 + i as u64, u64::from(c))).collect();
    // a reader of the last character, to see the flow through the replacement
    let last = f.out(ops[4]);
    let (user, _) = f.user(last);
    assert_eq!(f.apply(&mut RuleStringCopy::new("constsequence"), ops[0]), 1);

    let copies = f.codes().iter().filter(|&&c| c == CpuiCopy).count();
    assert_eq!(copies, 0, "every character COPY is gone");
    let calls = userop_calls(&f);
    assert_eq!(calls.len(), 2, "the string data op and the string copy: {calls:?}");
    let (string_op, _) = *calls.iter().find(|c| c.1 == u64::from(BUILTIN_STRINGDATA)).unwrap();
    let (copy_op, id) = *calls.iter().find(|c| c.1 != u64::from(BUILTIN_STRINGDATA)).unwrap();
    assert_eq!(id, u64::from(BUILTIN_STRNCPY));
    let ins = f.ins(copy_op);
    assert_eq!(ins.len(), 4);
    assert_eq!(f.out(string_op), ins[2], "the source is the internal string");
    assert_eq!(f.konst(ins[3]), (4, 5), "four characters and the terminator");
    // the destination is a pointer computed from the symbol's address
    assert_eq!(f.code(f.def(ins[1])), CpuiPtrsub);
    // what read the last character now reads an INDIRECT around the string copy
    let read = f.ins(user)[0];
    assert_eq!(f.code(f.def(read)), CpuiIndirect);
    let order = f.ops_of(f.bl);
    let pos = |o: OpId| order.iter().position(|&x| x == o).unwrap();
    assert!(pos(f.def(read)) < pos(copy_op), "the INDIRECT is inserted just before the string copy it refers to");
}

#[test]
fn string_copy_leaves_a_run_that_is_too_short_or_has_a_gap() {
    let t = toy();
    let mut f = fx(&t);
    char_array(&mut f, "buf", 0x3000, 8);
    let ops: Vec<OpId> = (0..3).map(|i| copy_char(&mut f, 0x3000 + i, 0x61 + i)).collect();
    f.no_change(&mut RuleStringCopy::new("constsequence"), ops[0]);
    // a gap at offset 3: the fourth character is stored at offset 4
    copy_char(&mut f, 0x3004, 0x65);
    f.no_change(&mut RuleStringCopy::new("constsequence"), ops[0]);
}

#[test]
fn string_copy_wants_the_root_to_be_the_first_of_the_run() {
    let t = toy();
    let mut f = fx(&t);
    char_array(&mut f, "buf", 0x3000, 8);
    let ops: Vec<OpId> = b"abcde".iter().enumerate().map(|(i, &c)| copy_char(&mut f, 0x3000 + i as u64, u64::from(c))).collect();
    // starting at the second character, a COPY to the previous element exists
    f.no_change(&mut RuleStringCopy::new("constsequence"), ops[1]);
    assert_eq!(userop_calls(&f).len(), 0);
}

#[test]
fn string_copy_does_not_fire_for_bytes_that_are_not_a_string() {
    let t = toy();
    let mut f = fx(&t);
    char_array(&mut f, "buf", 0x3000, 8);
    let ops: Vec<OpId> = [0xffu64, 0xfe, 0xfd, 0xfc].iter().enumerate().map(|(i, &c)| copy_char(&mut f, 0x3000 + i as u64, c)).collect();
    let before = f.codes();
    f.no_change(&mut RuleStringCopy::new("constsequence"), ops[0]);
    assert_eq!(f.codes(), before);
}

#[test]
fn string_copy_ignores_a_copy_of_a_non_constant_and_non_symbol_storage() {
    let t = toy();
    let mut f = fx(&t);
    let x = f.inp(1);
    let at = f.next_addr();
    let op = f.fd.new_op(1, at);
    f.fd.op_set_opcode(op, CpuiCopy);
    f.fd.new_varnode_out(&mut f.w.env(), 1, &a(RAM, 0x3000), op).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, x, 0).unwrap();
    f.fd.op_insert_end(op, f.bl).unwrap();
    f.no_change(&mut RuleStringCopy::new("constsequence"), op);
    // a constant copied to storage that no symbol covers
    let at = f.next_addr();
    let op = f.fd.new_op(1, at);
    f.fd.op_set_opcode(op, CpuiCopy);
    let c = f.c(1, 0x61);
    f.fd.new_varnode_out(&mut f.w.env(), 1, &a(RAM, 0x5000), op).unwrap();
    f.fd.op_set_input(&mut f.w.env(), op, c, 0).unwrap();
    f.fd.op_insert_end(op, f.bl).unwrap();
    f.no_change(&mut RuleStringCopy::new("constsequence"), op);
}

// ================================================================================================
// RuleStringStore
// ================================================================================================

/// A `char *` input varnode.
fn char_ptr(f: &mut Fx<'_>) -> VarnodeId {
    let ch = f.w.t("char");
    let pty = f.w.ptr(ch);
    let p = f.fd.new_varnode(&mut f.w.env(), 4, &a(REG, 0x300), Some(pty)).unwrap();
    f.fd.set_input_varnode(&mut f.w.env(), p).unwrap()
}

/// `STORE(ram, p + i, #c)` for each byte, the first through `p` itself and the others through
/// `PTRADD(p, #i, #1)`.
fn store_bytes(f: &mut Fx<'_>, p: VarnodeId, bytes: &[u8]) -> Vec<OpId> {
    let space = f.c(4, RAM.0 as u64);
    let mut stores = Vec::new();
    for (i, &b) in bytes.iter().enumerate() {
        let q = if i == 0 {
            p
        } else {
            let (ci, one) = (f.c(4, i as u64), f.c(4, 1));
            f.op(CpuiPtradd, 4, &[p, ci, one]).1
        };
        let v = f.c(1, u64::from(b));
        stores.push(f.op_noout(CpuiStore, &[space, q, v]));
    }
    stores
}

#[test]
fn string_store_collapses_a_run_of_character_stores_into_one_strncpy() {
    let t = toy();
    let mut f = fx(&t);
    let p = char_ptr(&mut f);
    let stores = store_bytes(&mut f, p, b"hello\0");
    assert_eq!(f.apply(&mut RuleStringStore::new("constsequence"), stores[0]), 1);
    let codes = f.codes();
    assert!(!codes.contains(&CpuiStore), "every STORE is gone: {codes:?}");
    assert!(!codes.contains(&CpuiPtradd), "the pointer arithmetic that fed only the STOREs is gone: {codes:?}");
    let calls = userop_calls(&f);
    let (copy_op, id) = *calls.iter().find(|c| c.1 != u64::from(BUILTIN_STRINGDATA)).unwrap();
    assert_eq!(id, u64::from(BUILTIN_STRNCPY));
    let ins = f.ins(copy_op);
    assert_eq!(ins[1], p, "the destination is the base pointer");
    assert_eq!(f.konst(ins[3]), (4, 6), "five characters and the terminator");
    assert_eq!(f.code(f.def(ins[2])), CpuiCallother, "the source is the internal string");
}

#[test]
fn string_store_adds_the_offset_of_a_root_that_does_not_start_at_the_pointer() {
    let t = toy();
    let mut f = fx(&t);
    let p = char_ptr(&mut f);
    // the sequence starts at p + 2: root is the PTRADD'd pointer
    let (c2, one) = (f.c(4, 2), f.c(4, 1));
    let (_, q) = f.op(CpuiPtradd, 4, &[p, c2, one]);
    let ch = f.w.t("char");
    let pty = f.w.ptr(ch);
    f.fd.update_varnode_type(&f.w.view(), q, pty, true, true);
    let stores = store_bytes(&mut f, q, b"wxyz");
    assert_eq!(f.apply(&mut RuleStringStore::new("constsequence"), stores[0]), 1);
    let calls = userop_calls(&f);
    let (copy_op, _) = *calls.iter().find(|c| c.1 != u64::from(BUILTIN_STRINGDATA)).unwrap();
    let dest = f.ins(copy_op)[1];
    let ptradd = f.def(dest);
    assert_eq!(f.code(ptradd), CpuiPtradd);
    let pins = f.ins(ptradd);
    assert_eq!(pins[0], p, "the base pointer is found behind the PTRADD");
    assert_eq!(f.konst(pins[1]), (4, 2), "the index is the offset of the root, in elements");
    assert_eq!(f.konst(pins[2]), (4, 1), "the element size");
}

#[test]
fn string_store_needs_the_minimum_number_of_stores_and_a_constant_of_the_element_size() {
    let t = toy();
    let mut f = fx(&t);
    let p = char_ptr(&mut f);
    let stores = store_bytes(&mut f, p, b"abc");
    f.no_change(&mut RuleStringStore::new("constsequence"), stores[0]);
    // a fourth store whose value is not a one-byte constant
    let space = f.c(4, RAM.0 as u64);
    let (c3, one) = (f.c(4, 3), f.c(4, 1));
    let (_, q) = f.op(CpuiPtradd, 4, &[p, c3, one]);
    let wide = f.c(4, 0x64);
    f.op_noout(CpuiStore, &[space, q, wide]);
    f.no_change(&mut RuleStringStore::new("constsequence"), stores[0]);
}

#[test]
fn string_store_ignores_stores_that_are_not_through_a_character_pointer() {
    let t = toy();
    let mut f = fx(&t);
    let space = f.c(4, RAM.0 as u64);
    let p = f.inp(4); // unknown type
    let v = f.c(1, 0x61);
    let st = f.op_noout(CpuiStore, &[space, p, v]);
    f.no_change(&mut RuleStringStore::new("constsequence"), st);
    let q = f.inp(4);
    let nonconst = f.inp(1);
    let st = f.op_noout(CpuiStore, &[space, q, nonconst]);
    f.no_change(&mut RuleStringStore::new("constsequence"), st);
}

// ================================================================================================
// registration
// ================================================================================================

#[test]
fn batch_g_registers_its_three_rules_and_leaves_the_constant_pool_rule_out() {
    const BATCH_G: [&str; 3] = ["RuleOrPredicate", "RuleStringCopy", "RuleStringStore"];
    let mut db = ActionDatabase::new();
    let before = db.unregistered_classes();
    for name in BATCH_G {
        assert!(before.iter().any(|c| c == name), "{name} must be a class of the universal action");
    }
    register_batch_g(&mut db).unwrap();
    let after = db.unregistered_classes();
    for name in BATCH_G {
        assert!(!after.iter().any(|c| c == name), "{name} must now resolve");
    }
    assert_eq!(before.len() - after.len(), BATCH_G.len());
    assert!(after.iter().any(|c| c == "RuleTransformCpool"), "the constant pool is not ported");
    assert!(register_batch_g(&mut db).is_err(), "a second registration is a duplicate");
}

#[test]
fn rules_carry_the_names_and_op_lists_of_the_c_plus_plus() {
    let r = RuleOrPredicate::new("conditionalexe");
    assert_eq!((r.base().name(), r.base().group()), ("orpredicate", "conditionalexe"));
    assert_eq!(r.op_list(), vec![CpuiIntOr, CpuiIntXor]);
    let r = RuleStringCopy::new("constsequence");
    assert_eq!((r.base().name(), r.op_list()), ("stringcopy", vec![CpuiCopy]));
    let r = RuleStringStore::new("constsequence");
    assert_eq!((r.base().name(), r.op_list()), ("stringstore", vec![CpuiStore]));
}
