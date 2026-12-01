//! Tests for [`VarnodeContext`](super::VarnodeContext).
//!
//! The context is exercised over a hand-assembled x86-64 program of the local Ghidra
//! distribution (see `x86_program`); a test that cannot find one says so and returns.

use std::sync::Arc;

use super::*;
use crate::app::plugin::core::analysis::test_support::{at, disassemble, x86_program, Block};
use crate::program::model::address::{Address, AddressSetView};
use crate::program::model::data::data_type::DataType;
use crate::program::model::lang::Language;
use crate::program::model::mem::MemoryBlock;
use crate::program::model::symbol::RefType;

const TEXT: i64 = 0x401000;
const RODATA: i64 = 0x402000;
const DATA: i64 = 0x403000;

/// `nop; nop; ret`.
const CODE: [u8; 3] = [0x90, 0x90, 0xc3];

/// `0x12345678`, zero, `0x80000000`, `0x0807060504030201`.
const DATA_BYTES: [u8; 20] = [
    0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0, 0, 0, 0, 0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
];

fn program() -> Option<Arc<ProgramDB>> {
    let program = x86_program(
        "varnode_context",
        &[
            Block { name: "text", start: TEXT, bytes: &CODE, execute: true },
            Block { name: "rodata", start: RODATA, bytes: &DATA_BYTES, execute: false },
            Block { name: "data", start: DATA, bytes: &DATA_BYTES, execute: false },
        ],
    )?;
    {
        let memory = program.get_memory();
        let memory = memory.read().unwrap();
        for (start, write) in [(TEXT, false), (RODATA, false), (DATA, true)] {
            memory.get_block(&at(&program, start)).unwrap().write().unwrap().set_write(write);
        }
    }
    Some(Arc::new(program))
}

/// A context over the test program.
pub(crate) fn x86_context() -> Option<VarnodeContext> {
    Some(VarnodeContext::new(program()?, None, false))
}

fn recording_context() -> Option<VarnodeContext> {
    Some(VarnodeContext::new(program()?, None, true))
}

fn ram(c: &VarnodeContext, offset: i64, size: i32) -> Varnode {
    Varnode::new(at(c.program(), offset), size)
}

fn reg_of(c: &VarnodeContext, name: &str) -> Register {
    ProcessorContextView::get_register(c, name).unwrap_or_else(|| panic!("no register {name}"))
}

fn rv(c: &VarnodeContext, name: &str) -> Varnode {
    c.get_register_varnode(&reg_of(c, name))
}

fn konst(c: &VarnodeContext, value: i64, size: i32) -> Varnode {
    c.create_constant_varnode(value, size)
}

fn space_name(c: &VarnodeContext, v: &Varnode) -> String {
    c.addr_factory.by_id(v.get_space_id()).map(|s| s.name().to_string()).unwrap_or_default()
}

/// Stores `value` into register `name` and merges it into the flow state.
fn set_reg(c: &mut VarnodeContext, name: &str, value: i64) {
    let out = rv(c, name);
    let value = konst(c, value, out.get_size());
    c.put_value(Some(&out), Some(value), false);
    c.propogate_results(true);
}

fn get_reg(c: &mut VarnodeContext, name: &str) -> Option<Varnode> {
    let v = rv(c, name);
    c.get_varnode_value(Some(&v), None)
}

fn get_reg_signed(c: &mut VarnodeContext, name: &str) -> Option<Varnode> {
    let v = rv(c, name);
    c.get_varnode_value_signed(Some(&v), true, None)
}

/// An evaluator that assumes values for unknown varnodes and allows or vetoes far reads.
struct Hooks {
    assumed: Option<i64>,
    allow: bool,
    access_requests: Vec<i64>,
}

impl Hooks {
    fn new(assumed: Option<i64>, allow: bool) -> Self {
        Self { assumed, allow, access_requests: Vec::new() }
    }
}

impl ContextEvaluator for Hooks {
    fn evaluate_context_before(&mut self, _c: &mut VarnodeContext, _i: &dyn Instruction) -> bool {
        false
    }
    fn evaluate_context(&mut self, _c: &mut VarnodeContext, _i: &dyn Instruction) -> bool {
        false
    }
    fn evaluate_reference(
        &mut self,
        _c: &mut VarnodeContext,
        _i: &dyn Instruction,
        _pcodeop: i32,
        _address: &Address,
        _size: i32,
        _data_type: Option<&dyn DataType>,
        _ref_type: RefType,
    ) -> bool {
        true
    }
    fn evaluate_constant(
        &mut self,
        _c: &mut VarnodeContext,
        _i: &dyn Instruction,
        _pcodeop: i32,
        constant: &Address,
        _size: i32,
        _data_type: Option<&dyn DataType>,
        _ref_type: RefType,
    ) -> Option<Address> {
        Some(constant.clone())
    }
    fn evaluate_destination(&mut self, _c: &mut VarnodeContext, _i: &dyn Instruction) -> bool {
        false
    }
    fn evaluate_return(&mut self, _r: &Varnode, _c: &mut VarnodeContext, _i: &dyn Instruction) -> bool {
        false
    }
    fn unknown_value(&mut self, _c: &mut VarnodeContext, _i: &dyn Instruction, _n: &Varnode) -> Option<i64> {
        self.assumed
    }
    fn follow_false_conditional_branches(&self) -> bool {
        false
    }
    fn evaluate_symbolic_reference(&mut self, _c: &mut VarnodeContext, _i: &dyn Instruction, _a: &Address) -> bool {
        true
    }
    fn allow_access(&mut self, _c: &mut VarnodeContext, addr: &Address) -> bool {
        self.access_requests.push(addr.offset());
        self.allow
    }
}

fn dynev(e: &mut Hooks) -> Option<&mut dyn ContextEvaluator> {
    Some(e)
}

// ---------------------------------------------------------------------- construction

#[test]
fn construction_sets_up_bad_and_suspect_spaces() {
    let Some(c) = x86_context() else { return };
    assert!(c.is_symbolic_space(c.bad_address().space()));
    assert_eq!(c.bad_varnode().get_size(), 0);
    assert_eq!(c.bad_varnode().get_address(), c.bad_address());
    assert_eq!(c.bad_space_id_value(), c.bad_address().space().space_id());
    assert!(c.is_suspect_constant(Some(&Varnode::new(c.suspect_zero_address().clone(), 4))));
    assert!(c.is_constant(Some(&Varnode::new(c.suspect_zero_address().clone(), 4))));
    assert!(!c.is_symbolic_space(c.suspect_zero_address().space()));
    assert!(!c.is_symbolic_space_id(0));
    assert!(c.is_bad_address(Some(c.bad_varnode())));
    assert!(!c.is_bad_address(None));
    assert!(!c.get_debug());
}

#[test]
fn create_constant_varnode_normalises_one_byte_constants() {
    let Some(c) = x86_context() else { return };
    assert_eq!(c.create_constant_varnode(0x1234, 1).get_offset(), 0x34);
    assert_eq!(c.create_constant_varnode(-1, 1).get_offset(), 0xff);
    assert_eq!(c.create_constant_varnode(0x1234, 2).get_offset(), 0x1234);
    assert_eq!(c.create_constant_varnode(-1, 8).get_offset(), -1);
    assert!(c.create_constant_varnode(5, 4).is_constant());
    assert_eq!(c.create_constant_varnode(5, 4).get_size(), 4);
}

#[test]
fn create_varnode_picks_constant_bad_or_symbolic_space() {
    let Some(mut c) = x86_context() else { return };
    assert!(c.create_varnode(7, 0, 4).is_constant());
    let space = c.get_address_space("Sym", 64);
    let sym = c.create_varnode(0x20, space, 8);
    assert!(c.is_symbol(Some(&sym)));
    assert_eq!(sym.get_offset(), 0x20);
    // an unknown space and the bad space itself are the bad address
    assert_eq!(c.create_varnode(1, 0x7777_7777, 4).get_address(), c.bad_address());
    assert_eq!(c.create_varnode(1, c.bad_space_id_value(), 4).get_address(), c.bad_address());
    assert_eq!(c.create_bad_varnode(), *c.bad_varnode());
}

#[test]
fn create_varnode_big_follows_the_java_range_checks() {
    let Some(mut c) = x86_context() else { return };
    assert_eq!(c.create_varnode_big(5, None, 9), None);
    assert_eq!(c.create_varnode_big(5, None, 4), Some(konst(&c, 5, 4)));
    // a space id that is not an int is a bad space
    assert_eq!(c.create_varnode_big(5, Some(i128::from(i32::MAX) + 1), 4), None);
    let space = c.get_address_space("Sym2", 64);
    let v = c.create_varnode_big(0x10, Some(i128::from(space)), 8).unwrap();
    assert_eq!(v.get_space_id(), space);
    assert_eq!(v.get_offset(), 0x10);
}

#[test]
fn get_address_space_reuses_names_and_widens_to_pointer_size() {
    let Some(mut c) = x86_context() else { return };
    let a = c.get_address_space("R", 8);
    assert_eq!(c.get_address_space("R", 64), a);
    assert!(c.is_symbolic_space_id(a));
    // a space smaller than a pointer is widened so its offsets can hold a pointer
    assert_eq!(c.addr_factory.by_id(a).unwrap().size(), 64);
    let b = c.get_address_space("R2", 64);
    assert_ne!(a, b);
}

// ---------------------------------------------------------------------- arithmetic

#[test]
fn add_wraps_constants_at_their_size() {
    let Some(mut c) = x86_context() else { return };
    for (size, max) in [(1, 0xffi64), (2, 0xffff), (4, 0xffff_ffff), (8, -1)] {
        let (a, b) = (konst(&c, max, size), konst(&c, 1, size));
        let sum = c.add(Some(&a), Some(&b), None).unwrap();
        assert!(sum.is_constant(), "size {size}");
        assert_eq!(sum.get_offset(), 0, "size {size}");
        assert_eq!(sum.get_size(), size);
    }
    let (a, b) = (konst(&c, 5, 4), konst(&c, 3, 4));
    assert_eq!(c.add(Some(&a), Some(&b), None).unwrap().get_offset(), 8);
    assert_eq!(c.add(None, Some(&b), None), None);
    assert_eq!(c.add(Some(&a), None, None), None);
}

#[test]
fn add_register_and_constant_makes_a_register_relative_value() {
    let Some(mut c) = x86_context() else { return };
    let (rax, ten) = (rv(&c, "RAX"), konst(&c, 0x10, 8));
    let sum = c.add(Some(&rax), Some(&ten), None).unwrap();
    assert!(c.is_symbol(Some(&sum)));
    assert_eq!(space_name(&c, &sum), "RAX");
    assert_eq!(sum.get_offset(), 0x10);
    assert_eq!(sum.get_size(), 8);
    // the constant is the addend whichever side it is on
    assert_eq!(c.add(Some(&ten), Some(&rax), None).unwrap(), sum);

    // register + register has no value, and neither has register + unknown
    assert_eq!(c.add(Some(&rax), Some(&rax), None), None);
    let rbx = rv(&c, "RBX");
    assert_eq!(c.add(Some(&rax), Some(&rbx), None), None);

    // a register-relative value keeps accumulating offsets
    let more = c.add(Some(&sum), Some(&konst(&c, 8, 8)), None);
    assert_eq!(more.map(|v| (space_name(&c, &v), v.get_offset())), Some(("RAX".to_string(), 0x18)));
}

#[test]
fn stack_register_values_live_in_a_stack_space() {
    let Some(mut c) = x86_context() else { return };
    assert_eq!(c.get_stack_register().map(|r| r.name().to_string()).as_deref(), Some("RSP"));
    assert_eq!(c.get_stack_varnode(), Some(rv(&c, "RSP")));
    let (rsp, eight) = (rv(&c, "RSP"), konst(&c, 8, 8));
    let sp8 = c.add(Some(&rsp), Some(&eight), None).unwrap();
    assert!(c.is_stack_symbolic_space(Some(&sp8)));
    assert!(c.is_stack_space_name("RSP"));
    assert!(c.is_stack_space_name("ESP"));
    assert!(!c.is_stack_space_name("RAX"));
    let rax_off = c.add(Some(&rv(&c, "RAX")), Some(&eight), None).unwrap();
    assert!(!c.is_stack_symbolic_space(Some(&rax_off)));
    assert!(!c.is_stack_symbolic_space(None));
}

#[test]
fn subtract_follows_the_java_cases() {
    let Some(mut c) = x86_context() else { return };
    // equal operands are zero, of at least one byte
    let rax = rv(&c, "RAX");
    let zero = c.subtract(Some(&rax), Some(&rax), None).unwrap();
    assert_eq!((zero.is_constant(), zero.get_offset(), zero.get_size()), (true, 0, 8));
    let empty = Varnode::new(c.suspect_zero_address().clone(), 0);
    assert_eq!(c.subtract(Some(&empty), Some(&empty), None).unwrap().get_size(), 1);
    // ... except a bad address
    let bad = c.bad_varnode().clone();
    assert_eq!(c.subtract(Some(&bad), Some(&bad), None), Some(bad.clone()));

    let (a, b) = (konst(&c, 10, 4), konst(&c, 3, 4));
    assert_eq!(c.subtract(Some(&a), Some(&b), None).unwrap().get_offset(), 7);
    // wraps at the size
    let wrapped = c.subtract(Some(&b), Some(&a), None).unwrap();
    assert_eq!(wrapped.get_offset(), 0xffff_fff9);

    // register - constant is register relative
    let rsp = rv(&c, "RSP");
    let sp = c.subtract(Some(&rsp), Some(&konst(&c, 8, 8)), None).unwrap();
    assert_eq!((space_name(&c, &sp), sp.get_offset()), ("RSP".to_string(), -8));
    // and a register-relative value moves back
    let rax_off = c.add(Some(&rax), Some(&konst(&c, 0x10, 8)), None).unwrap();
    let back = c.subtract(Some(&rax_off), Some(&konst(&c, 4, 8)), None).unwrap();
    assert_eq!((space_name(&c, &back), back.get_offset()), ("RAX".to_string(), 0xc));
    // not a constant second operand
    assert_eq!(c.subtract(Some(&rax), Some(&rv(&c, "RBX")), None), None);
    // a RAM address has no arithmetic
    assert_eq!(c.subtract(Some(&ram(&c, 0x1000, 8)), Some(&konst(&c, 1, 8)), None), None);
}

#[test]
fn and_or_and_left_on_constants() {
    let Some(mut c) = x86_context() else { return };
    let (a, b) = (konst(&c, 0xff0f, 4), konst(&c, 0xf0f0, 4));
    assert_eq!(c.and(Some(&a), Some(&b), None).unwrap().get_offset(), 0xf000);
    assert_eq!(c.and(Some(&a), Some(&a), None), Some(a.clone()));
    assert_eq!(c.or(Some(&konst(&c, 0xf0, 4)), Some(&konst(&c, 0x0f, 4)), None).unwrap().get_offset(), 0xff);
    assert_eq!(c.or(Some(&a), Some(&a), None), Some(a.clone()));
    // (value | 0) is the value, even when the value is not a constant
    let rax = rv(&c, "RAX");
    assert_eq!(c.or(Some(&rax), Some(&konst(&c, 0, 8)), None), Some(rax.clone()));
    // but a suspect zero is not trusted to be a no-op
    let suspect_zero = c.create_varnode(0, c.suspect_offset_space_id, 8);
    let or_suspect = c.or(Some(&konst(&c, 5, 8)), Some(&suspect_zero), None).unwrap();
    assert!(c.is_suspect_constant(Some(&or_suspect)));
    assert_eq!(or_suspect.get_offset(), 5);
    // a register or a non-constant has no or
    assert_eq!(c.or(Some(&rax), Some(&konst(&c, 1, 8)), None), None);

    let shifted = c.left(Some(&konst(&c, 1, 4)), Some(&konst(&c, 4, 4)), None).unwrap();
    assert_eq!((shifted.get_offset(), shifted.get_size()), (0x10, 4));
    // bits shifted past the size are lost
    assert_eq!(c.left(Some(&konst(&c, 0x8000_0000, 4)), Some(&konst(&c, 1, 4)), None).unwrap().get_offset(), 0);
    assert_eq!(c.left(Some(&konst(&c, 0x8000_0000, 8)), Some(&konst(&c, 1, 4)), None).unwrap().get_offset(), 0x1_0000_0000);
    assert_eq!(c.left(Some(&rax), Some(&konst(&c, 1, 4)), None), None);
}

#[test]
fn and_keeps_aligned_register_relative_values() {
    let Some(mut c) = x86_context() else { return };
    // RSP & -16 is an offset in the RSP space
    let aligned = c.and(Some(&rv(&c, "RSP")), Some(&konst(&c, -16, 8)), None).unwrap();
    assert_eq!((space_name(&c, &aligned), aligned.get_offset()), ("RSP".to_string(), 0));
    // an offset from an unknown register can be masked by an alignment mask
    let sym = c.add(Some(&rv(&c, "RAX")), Some(&konst(&c, 0x13, 8)), None).unwrap();
    let masked = c.and(Some(&sym), Some(&konst(&c, -8, 8)), None).unwrap();
    assert_eq!((space_name(&c, &masked), masked.get_offset()), ("RAX".to_string(), 0x10));
    // but not by an arbitrary mask
    assert_eq!(c.and(Some(&sym), Some(&konst(&c, 0xff, 8)), None), None);
    // a RAM location is not anded
    assert_eq!(c.and(Some(&ram(&c, 0x1000, 8)), Some(&konst(&c, 1, 8)), None), None);
}

#[test]
fn extend_value_sign_and_zero_extends_constants() {
    let Some(mut c) = x86_context() else { return };
    for (size, top_bit) in [(1, 0x80i64), (2, 0x8000), (4, 0x8000_0000)] {
        let input = konst(&c, top_bit, size);
        let out = Varnode::new(at(c.program(), 0), 8);
        let signed = c.extend_value(&out, std::slice::from_ref(&input), true, None).unwrap();
        assert_eq!((signed.is_constant(), signed.get_size()), (true, 8), "size {size}");
        assert_eq!(signed.get_offset(), -top_bit, "size {size}");
        let zero = c.extend_value(&out, std::slice::from_ref(&input), false, None).unwrap();
        assert_eq!((zero.get_offset(), zero.get_size()), (top_bit, 8), "size {size}");
        // a value without the top bit is the same either way
        let small = konst(&c, 0x7f, size);
        let both = (
            c.extend_value(&out, std::slice::from_ref(&small), true, None).unwrap().get_offset(),
            c.extend_value(&out, std::slice::from_ref(&small), false, None).unwrap().get_offset(),
        );
        assert_eq!(both, (0x7f, 0x7f), "size {size}");
    }
    // a constant that is not smaller than the output is left alone
    let eight = konst(&c, -5, 8);
    let out = Varnode::new(at(c.program(), 0), 8);
    assert_eq!(c.extend_value(&out, std::slice::from_ref(&eight), true, None), Some(eight.clone()));
    // a register extends into the symbolic space of that register
    let eax = rv(&c, "EAX");
    let extended = c.extend_value(&out, std::slice::from_ref(&eax), false, None).unwrap();
    assert_eq!((space_name(&c, &extended), extended.get_offset(), extended.get_size()), ("EAX".to_string(), 0, 8));
}

#[test]
fn copy_truncates_constants_to_the_destination_size() {
    let Some(mut c) = x86_context() else { return };
    c.flow_start(&at(c.program(), TEXT));
    set_reg(&mut c, "RAX", 0x1122_3344_5566_8788);
    let (ebx, rax) = (rv(&c, "EBX"), rv(&c, "RAX"));
    c.copy(&ebx, &rax, false, None);
    c.propogate_results(true);
    let low = get_reg(&mut c, "EBX").unwrap();
    assert_eq!((low.get_offset(), low.get_size()), (0x5566_8788, 4));
    // copying a register onto itself does nothing
    c.copy(&rax, &rax, false, None);
    // a constant into a memory location
    let target = ram(&c, DATA, 2);
    let konst2 = konst(&c, 0x1234, 8);
    c.put_value(Some(&target), Some(konst2), false);
    assert_eq!(c.get_varnode_value(Some(&target), None).unwrap().get_offset(), 0x1234);
}

// ---------------------------------------------------------------------- registers

#[test]
fn register_sub_pieces_are_read_from_the_bytes_of_the_full_register() {
    let Some(mut c) = x86_context() else { return };
    set_reg(&mut c, "RAX", 0x1122_3344_5566_8788);
    let eax = get_reg(&mut c, "EAX").unwrap();
    assert_eq!((eax.get_offset(), eax.get_size()), (0x5566_8788, 4));
    let ax = get_reg(&mut c, "AX").unwrap();
    assert_eq!((ax.get_offset(), ax.get_size()), (0x8788, 2));
    let al = get_reg(&mut c, "AL").unwrap();
    assert_eq!((al.get_offset(), al.get_size()), (0x88, 1));
    let ah = get_reg(&mut c, "AH").unwrap();
    assert_eq!((ah.get_offset(), ah.get_size()), (0x87, 1));
    let rax = get_reg(&mut c, "RAX").unwrap();
    assert_eq!((rax.get_offset(), rax.get_size()), (0x1122_3344_5566_8788, 8));

    // sign extension of the read
    assert_eq!(get_reg_signed(&mut c, "AX").unwrap().get_offset(), -30840);
    assert_eq!(get_reg_signed(&mut c, "EAX").unwrap().get_offset(), 0x5566_8788);
    set_reg(&mut c, "RBX", 0x8000_0000);
    assert_eq!(get_reg_signed(&mut c, "EBX").unwrap().get_offset(), -0x8000_0000);
    assert_eq!(get_reg(&mut c, "EBX").unwrap().get_offset(), 0x8000_0000);
}

#[test]
fn a_partial_register_write_does_not_define_the_whole_register() {
    let Some(mut c) = x86_context() else { return };
    set_reg(&mut c, "EAX", 0x1234_5678);
    assert_eq!(get_reg(&mut c, "EAX").unwrap().get_offset(), 0x1234_5678);
    assert_eq!(get_reg(&mut c, "AX").unwrap().get_offset(), 0x5678);
    // the upper half is unknown, so the register itself is returned
    assert_eq!(get_reg(&mut c, "RAX"), Some(rv(&c, "RAX")));
    // as is a register never written
    assert_eq!(get_reg(&mut c, "RCX"), Some(rv(&c, "RCX")));
    // writing the low byte of a known register keeps the other bytes
    set_reg(&mut c, "RDX", 0x1111_2222_3333_4444);
    set_reg(&mut c, "DL", 0x99);
    assert_eq!(get_reg(&mut c, "RDX").unwrap().get_offset(), 0x1111_2222_3333_4499);
}

#[test]
fn zero_and_minus_one_read_from_a_register_are_suspect() {
    let Some(mut c) = x86_context() else { return };
    set_reg(&mut c, "RAX", 0);
    set_reg(&mut c, "RBX", -1);
    set_reg(&mut c, "RCX", 5);
    let (zero, minus) = (get_reg(&mut c, "RAX").unwrap(), get_reg(&mut c, "RBX").unwrap());
    assert!(c.is_suspect_constant(Some(&zero)) && c.is_constant(Some(&zero)));
    assert_eq!(zero.get_offset(), 0);
    assert!(c.is_suspect_constant(Some(&minus)));
    assert_eq!(minus.get_offset(), -1);
    let five = get_reg(&mut c, "RCX").unwrap();
    assert!(!c.is_suspect_constant(Some(&five)) && five.is_constant());
    // suspect constants add like constants but stay suspect
    let sum = c.add(Some(&zero), Some(&konst(&c, 3, 8)), None).unwrap();
    assert!(c.is_suspect_constant(Some(&sum)));
    assert_eq!(sum.get_offset(), 3);
}

#[test]
fn an_unknown_value_becomes_a_new_register_relative_space() {
    let Some(mut c) = x86_context() else { return };
    c.flow_start(&at(c.program(), TEXT));
    let rax = rv(&c, "RAX");
    c.put_value(Some(&rax), None, false);
    c.propogate_results(true);
    let value = get_reg(&mut c, "RAX").unwrap();
    assert!(c.is_symbol(Some(&value)));
    assert!(!c.is_constant(Some(&value)));
    assert!(!c.is_bad_address(Some(&value)));
    assert_eq!((value.get_offset(), value.get_size()), (0, 8));
    assert!(space_name(&c, &value).starts_with("RAX-"));
    // the unknown value still takes constant offsets
    let off = c.add(Some(&value), Some(&konst(&c, 4, 8)), None).unwrap();
    assert_eq!((off.get_space_id(), off.get_offset()), (value.get_space_id(), 4));

    // a flag-sized register is not worth a symbolic space, and gets none
    let cf = rv(&c, "CF");
    c.put_value(Some(&cf), None, false);
    c.propogate_results(true);
    let flag = get_reg(&mut c, "CF").unwrap();
    assert!(c.is_bad_address(Some(&flag)) || flag == cf);
}

#[test]
fn bad_values_in_memory_are_bad_and_offsets_from_them_stay_bad() {
    let Some(mut c) = x86_context() else { return };
    let target = ram(&c, DATA, 4);
    c.put_value(Some(&target), None, false);
    let value = c.get_varnode_value(Some(&target), None).unwrap();
    assert!(c.is_bad_address(Some(&value)));
    let off = c.add(Some(&value), Some(&konst(&c, 4, 4)), None).unwrap();
    assert!(c.is_bad_address(Some(&off)));
    assert_eq!(off.get_offset(), 4);
    // a value read from the bad address offset space can't be stored
    let sym = Varnode::new(off.get_address().clone(), 4);
    let before = c.get_varnode_value(Some(&sym), None);
    c.put_value(Some(&sym), Some(konst(&c, 9, 4)), false);
    assert_eq!(c.get_varnode_value(Some(&sym), None), before);
}

#[test]
fn processor_context_interface_reads_and_writes_registers() {
    let Some(mut c) = x86_context() else { return };
    let rax = reg_of(&c, "RAX");
    assert!(ProcessorContextView::get_base_context_register(&c).is_none());
    assert!(!ProcessorContextView::get_registers(&c).is_empty());
    // an unwritten register has "a value" (itself) but no constant
    assert!(ProcessorContextView::has_value(&c, &rax));
    assert_eq!(ProcessorContextView::get_value(&c, &rax, false), None);
    assert!(ProcessorContextView::get_register_value(&c, &rax).is_none());

    ProcessorContext::set_value(&mut c, &rax, 0x42).unwrap();
    assert_eq!(ProcessorContextView::get_value(&c, &rax, false), Some(0x42));
    let value = ProcessorContextView::get_register_value(&c, &rax).unwrap();
    assert_eq!(value.unsigned_value(), Some(0x42));

    let rbx = reg_of(&c, "RBX");
    ProcessorContext::set_register_value(&mut c, RegisterValue::with_value(rbx.clone(), 7)).unwrap();
    assert_eq!(ProcessorContextView::get_value(&c, &rbx, false), Some(7));
    // the AL piece of the value just set
    let al = reg_of(&c, "AL");
    assert_eq!(ProcessorContextView::get_value(&c, &al, false), Some(0x42));

    // clearing starts a new symbolic space (once the instruction's temp values are flushed)
    c.propogate_results(true);
    c.flow_start(&at(c.program(), TEXT));
    ProcessorContext::clear_register(&mut c, &rax).unwrap();
    c.propogate_results(true);
    let cleared = get_reg(&mut c, "RAX").unwrap();
    assert!(c.is_symbol(Some(&cleared)));
    assert!(space_name(&c, &cleared).starts_with("RAX-"));
    assert_eq!(ProcessorContextView::get_value(&c, &rax, false), None);
}

#[test]
fn registers_are_found_by_name_and_by_varnode() {
    let Some(c) = x86_context() else { return };
    let rax = reg_of(&c, "RAX");
    assert_eq!(c.get_register_for_varnode(Some(&c.get_register_varnode(&rax))), Some(rax.clone()));
    assert_eq!(c.get_register_for_varnode(None), None);
    assert_eq!(c.get_register_for_varnode(Some(&ram(&c, 0x100, 4))), None);
    assert!(c.is_register(Some(&rv(&c, "RAX"))));
    assert!(!c.is_register(Some(&ram(&c, 0x100, 4))));
    assert!(!c.is_register(None));
    assert!(ProcessorContextView::get_register(&c, "NOT_A_REGISTER").is_none());
}

// ---------------------------------------------------------------------- flow state

#[test]
fn push_and_pop_mem_state_restore_registers_memory_and_last_set() {
    let Some(mut c) = x86_context() else { return };
    let a = at(c.program(), TEXT);
    c.flow_start(&a);
    set_reg(&mut c, "RAX", 5);
    let mem = ram(&c, DATA, 4);
    let value = konst(&c, 0x77, 4);
    c.put_value(Some(&mem), Some(value), false);
    let rax_reg = reg_of(&c, "RAX");
    assert_eq!(c.get_last_set_location(&rax_reg, None), Some(a.clone()));

    c.push_mem_state(false);
    c.flow_start(&at(c.program(), TEXT + 1));
    set_reg(&mut c, "RAX", 7);
    let other = konst(&c, 0x88, 4);
    c.put_value(Some(&mem), Some(other), false);
    assert_eq!(get_reg(&mut c, "RAX").unwrap().get_offset(), 7);
    assert_eq!(c.get_varnode_value(Some(&mem), None).unwrap().get_offset(), 0x88);
    assert_eq!(c.get_last_set_location(&rax_reg, None), Some(at(c.program(), TEXT + 1)));
    // a nested fork
    c.push_mem_state(false);
    set_reg(&mut c, "RAX", 9);
    assert_eq!(get_reg(&mut c, "RAX").unwrap().get_offset(), 9);
    c.pop_mem_state();
    assert_eq!(get_reg(&mut c, "RAX").unwrap().get_offset(), 7);

    c.pop_mem_state();
    assert_eq!(get_reg(&mut c, "RAX").unwrap().get_offset(), 5);
    assert_eq!(c.get_varnode_value(Some(&mem), None).unwrap().get_offset(), 0x77);
    assert_eq!(c.get_last_set_location(&rax_reg, None), Some(a));
}

#[test]
fn a_register_unset_on_one_path_is_unknown_after_popping_to_the_fork() {
    let Some(mut c) = x86_context() else { return };
    c.flow_start(&at(c.program(), TEXT));
    c.push_mem_state(false);
    set_reg(&mut c, "RSI", 3);
    assert_eq!(get_reg(&mut c, "RSI").unwrap().get_offset(), 3);
    c.pop_mem_state();
    // the other path never set it
    assert_eq!(get_reg(&mut c, "RSI"), Some(rv(&c, "RSI")));
}

#[test]
fn push_state_keeps_temp_unique_values_only_when_asked() {
    let Some(mut c) = x86_context() else { return };
    let unique = c.language.get_address_factory().get_unique_space().unwrap();
    let u = Varnode::new(Address::new(unique, 0x100), 4);
    let value = konst(&c, 5, 4);
    c.put_value(Some(&u), Some(value), false);
    assert_eq!(c.get_varnode_value(Some(&u), None).unwrap().get_offset(), 5);
    c.push_mem_state(true);
    c.put_value(Some(&u), Some(konst(&c, 6, 4)), false);
    c.pop_mem_state();
    // the temp unique saved at the push is restored
    assert_eq!(c.get_varnode_value(Some(&u), None).unwrap().get_offset(), 5);
    c.push_mem_state(false);
    c.pop_mem_state();
    assert_eq!(c.get_varnode_value(Some(&u), None), None);
}

#[test]
#[should_panic(expected = "popMemState without a pushMemState")]
fn pop_without_push_panics() {
    let Some(mut c) = x86_context() else { panic!("popMemState without a pushMemState") };
    c.pop_mem_state();
}

#[test]
fn start_and_end_state_are_recorded_per_instruction() {
    let Some(mut c) = recording_context() else { return };
    let (a, b) = (at(c.program(), TEXT), at(c.program(), TEXT + 1));
    let rax = reg_of(&c, "RAX");
    c.flow_start(&a);
    assert_eq!(c.current_address(), Some(&a));
    set_reg(&mut c, "RAX", 5);
    c.flow_end(&a);
    assert_eq!(c.current_address(), None);
    c.flow_start(&b);
    set_reg(&mut c, "RAX", 6);
    c.flow_end(&b);

    let none = SpecialAddress::no_address();
    // at the start of a nothing was known, at the end of a RAX was 5
    assert_eq!(c.get_register_varnode_value_at(&rax, &none, &a, false), None);
    assert_eq!(c.get_end_register_varnode_value(&rax, &none, &a, false).unwrap().get_offset(), 5);
    // b started with a's result and ended with its own
    assert_eq!(c.get_register_varnode_value_at(&rax, &none, &b, false).unwrap().get_offset(), 5);
    assert_eq!(c.get_end_register_varnode_value(&rax, &none, &b, false).unwrap().get_offset(), 6);
    let at_b = c.get_register_value_at(&rax, &b).unwrap();
    assert_eq!(at_b.unsigned_value(), Some(5));
    // an address never flowed through has the current state
    assert_eq!(c.get_register_value_from_to(&rax, &none, &at(c.program(), TEXT + 2)).unwrap().unsigned_value(), Some(6));
    assert_eq!(c.get_end_register_varnode_value(&rax, &none, &at(c.program(), TEXT + 2), false), None);
    // a symbolic start value is not a register value
    let rbx = reg_of(&c, "RBX");
    assert!(c.get_register_value_at(&rbx, &b).is_none());
}

#[test]
#[should_panic(expected = "recordStartEndState")]
fn end_state_needs_recording() {
    let Some(c) = x86_context() else { panic!("recordStartEndState") };
    let rax = reg_of(&c, "RAX");
    c.get_end_register_varnode_value(&rax, &SpecialAddress::no_address(), &at(c.program(), TEXT), false);
}

#[test]
fn last_set_locations_include_the_parent_register() {
    let Some(mut c) = x86_context() else { return };
    let (a, b) = (at(c.program(), TEXT), at(c.program(), TEXT + 1));
    let (rax, eax) = (reg_of(&c, "RAX"), reg_of(&c, "EAX"));
    assert_eq!(c.get_last_set_location(&rax, None), None);
    c.flow_start(&a);
    set_reg(&mut c, "EAX", 1);
    assert_eq!(c.get_last_set_location(&eax, None), Some(a.clone()));
    assert_eq!(c.get_last_set_location(&rax, None), Some(a.clone()));
    assert_eq!(c.get_last_set_location_of(&rv(&c, "RAX")), Some(a));
    c.flow_start(&b);
    set_reg(&mut c, "RAX", 2);
    assert_eq!(c.get_last_set_location(&rax, None), Some(b));
}

#[test]
fn propogate_value_sets_the_flow_state_directly() {
    let Some(mut c) = x86_context() else { return };
    let a = at(c.program(), TEXT);
    let rsp = reg_of(&c, "RSP");
    let node = rv(&c, "RSP");
    let value = konst(&c, 0x7000, 8);
    c.propogate_value(&rsp, &node, &value, &a);
    assert_eq!(get_reg(&mut c, "RSP").unwrap().get_offset(), 0x7000);
    assert_eq!(c.get_last_set_location(&rsp, None), Some(a.clone()));
    // the children of the register at least pointer size are marked set too
    assert_eq!(c.get_last_set_location_of(&node), Some(a));
}

#[test]
fn flow_to_address_files_the_list_as_java_does() {
    let Some(mut c) = x86_context() else { return };
    let (a, b, d) = (at(c.program(), TEXT), at(c.program(), TEXT + 1), at(c.program(), TEXT + 2));
    c.flow_to_address(&a, &b);
    assert_eq!(c.current_address(), Some(&b));
    // Java creates the missing list under the from address, so the to address has none yet
    assert_eq!(c.get_known_flow_to_addresses(&b), Vec::<Address>::new());
    assert_eq!(c.get_known_flow_to_addresses(&a), vec![a.clone()]);
    c.flow_to_address(&d, &a);
    assert_eq!(c.get_known_flow_to_addresses(&a), vec![a.clone(), d]);
}

// ---------------------------------------------------------------------- memory reads

#[test]
fn read_only_memory_constants_are_trusted() {
    let Some(mut c) = x86_context() else { return };
    c.flow_start(&at(c.program(), TEXT));
    let word = c.get_varnode_value(Some(&ram(&c, RODATA, 4)), None).unwrap();
    assert!(word.is_constant() && !c.is_suspect_constant(Some(&word)));
    assert_eq!((word.get_offset(), word.get_size()), (0x1234_5678, 4));
    let half = c.get_varnode_value(Some(&ram(&c, RODATA, 2)), None).unwrap();
    assert_eq!(half.get_offset(), 0x5678);
    let byte = c.get_varnode_value(Some(&ram(&c, RODATA, 1)), None).unwrap();
    assert_eq!(byte.get_offset(), 0x78);
    let quad = c.get_varnode_value(Some(&ram(&c, RODATA + 12, 8)), None).unwrap();
    assert!(quad.is_constant());
    assert_eq!(quad.get_offset(), 0x0807_0605_0403_0201);
}

#[test]
fn memory_reads_follow_java_for_zero_odd_sizes_and_the_high_bit() {
    let Some(mut c) = x86_context() else { return };
    c.flow_start(&at(c.program(), TEXT));
    // zero is not trusted, even in read-only memory
    assert_eq!(c.get_varnode_value(Some(&ram(&c, RODATA + 4, 4)), None), None);
    // only 1, 2, 4 and 8 byte reads
    assert_eq!(c.get_varnode_value(Some(&ram(&c, RODATA, 3)), None), None);
    // an int read sign-extends (Java masks it with an int)
    let high = c.get_varnode_value(Some(&ram(&c, RODATA + 8, 4)), None).unwrap();
    assert_eq!(high.get_offset(), -0x8000_0000);
    let signed = c.get_varnode_value_signed(Some(&ram(&c, RODATA, 2)), true, None).unwrap();
    assert_eq!(signed.get_offset(), 0x5678);
    // reading off the end of memory is not a value, and neither is a null/-1 location
    assert_eq!(c.get_varnode_value(Some(&ram(&c, 0x900000, 4)), None), None);
    assert_eq!(c.get_varnode_value(Some(&ram(&c, 0, 4)), None), None);
    assert_eq!(c.get_varnode_value(Some(&ram(&c, -1, 4)), None), None);
}

#[test]
fn writable_memory_constants_are_suspect_unless_the_evaluator_allows_them() {
    let Some(mut c) = x86_context() else { return };
    c.flow_start(&at(c.program(), TEXT));
    let word = ram(&c, DATA, 4);

    // no evaluator: a suspect constant
    let suspect = c.get_varnode_value(Some(&word), None).unwrap();
    assert!(c.is_suspect_constant(Some(&suspect)));
    assert_eq!(suspect.get_offset(), 0x1234_5678);

    // the data is far from the code, so the evaluator is asked, and trusts it on a yes
    let mut yes = Hooks::new(None, true);
    let trusted = c.get_varnode_value(Some(&word), dynev(&mut yes)).unwrap();
    assert!(trusted.is_constant() && !c.is_suspect_constant(Some(&trusted)));
    assert_eq!(yes.access_requests, vec![DATA, DATA]);

    // a no is no value at all
    let mut no = Hooks::new(None, false);
    assert_eq!(c.get_varnode_value(Some(&word), dynev(&mut no)), None);
    assert_eq!(no.access_requests, vec![DATA]);

    // just ahead of the current address the distance check does not ask the evaluator; only the
    // trust check does, and a no leaves the constant suspect
    c.flow_start(&at(c.program(), DATA - 8));
    let mut near = Hooks::new(None, false);
    let near_value = c.get_varnode_value(Some(&word), dynev(&mut near)).unwrap();
    assert!(c.is_suspect_constant(Some(&near_value)));
    assert_eq!(near.access_requests, vec![DATA]);
    // behind the current address it counts as far
    c.flow_start(&at(c.program(), DATA + 2));
    let mut behind = Hooks::new(None, false);
    assert_eq!(c.get_varnode_value(Some(&word), dynev(&mut behind)), None);
}

#[test]
fn memory_written_in_the_flow_hides_the_program_bytes() {
    let Some(mut c) = x86_context() else { return };
    c.flow_start(&at(c.program(), TEXT));
    let word = ram(&c, RODATA, 4);
    let other = konst(&c, 0x1111, 4);
    c.put_value(Some(&word), Some(other), false);
    assert_eq!(c.get_varnode_value(Some(&word), None).unwrap().get_offset(), 0x1111);
    // a byte of it
    assert_eq!(c.get_varnode_value(Some(&ram(&c, RODATA + 1, 1)), None).unwrap().get_offset(), 0x11);
    // the write is recorded for the last-set bookkeeping
    assert_eq!(c.get_last_set_location_of(&word), Some(at(c.program(), TEXT)));
}

#[test]
fn reading_code_is_flagged() {
    let Some(program) = program() else { return };
    disassemble(&program, TEXT);
    let mut c = VarnodeContext::new(program, None, false);
    c.flow_start(&at(c.program(), DATA));
    assert!(!c.read_executable_code());
    let value = c.get_varnode_value(Some(&ram(&c, TEXT, 1)), None).unwrap();
    assert_eq!(value.get_offset(), 0x90);
    assert!(c.read_executable_code());
    c.clear_read_executable_code();
    assert!(!c.read_executable_code());
    c.set_read_executable_code();
    assert!(c.read_executable_code());
}

#[test]
fn a_location_with_an_external_reference_is_that_external_location() {
    let Some(program) = program() else { return };
    let external = {
        let space = AddressSpace::new("EXTERNAL", 32, 1, AddressSpaceType::External, 2);
        Address::new(space, 0x44)
    };
    {
        let references = program.get_reference_store();
        let mut references = references.write().unwrap();
        references
            .add_memory_reference(
                at(&program, DATA + 16),
                external.clone(),
                RefType::Data,
                crate::program::model::symbol::SourceType::Imported,
                0,
            )
            .unwrap();
    }
    let mut c = VarnodeContext::new(program, None, false);
    c.flow_start(&at(c.program(), TEXT));
    let value = c.get_varnode_value(Some(&ram(&c, DATA + 16, 4)), None).unwrap();
    assert_eq!(value.get_size(), 0);
    assert_eq!(value.get_offset(), 0x44);
    assert!(c.is_external_space(value.get_space_id()));
}

// ---------------------------------------------------------------------- evaluator

#[test]
fn the_evaluator_supplies_assumed_values_for_unknown_registers() {
    let Some(program) = program() else { return };
    disassemble(&program, TEXT);
    let mut c = VarnodeContext::new(program, None, false);
    c.flow_start(&at(c.program(), TEXT));
    let rax = rv(&c, "RAX");

    assert_eq!(c.get_constant(Some(&rax), None), None);
    let mut assumes = Hooks::new(Some(0x1000), true);
    assert_eq!(c.get_constant(Some(&rax), dynev(&mut assumes)), Some(0x1000));
    // a constant needs no evaluator
    assert_eq!(c.get_constant(Some(&konst(&c, 3, 4)), None), Some(3));
    assert_eq!(c.get_constant(None, None), None);
    let mut nothing = Hooks::new(None, true);
    assert_eq!(c.get_constant(Some(&rax), dynev(&mut nothing)), None);

    // add: the assumed value of the register becomes the base
    let sum = c.add(Some(&rax), Some(&konst(&c, 0x10, 8)), dynev(&mut assumes)).unwrap();
    assert!(sum.is_constant());
    assert_eq!(sum.get_offset(), 0x1010);
    // without the assumption it is register relative
    let rel = c.add(Some(&rax), Some(&konst(&c, 0x10, 8)), dynev(&mut nothing)).unwrap();
    assert_eq!((space_name(&c, &rel), rel.get_offset()), ("RAX".to_string(), 0x10));

    // or and left use the assumed value as the constant
    let or = c.or(Some(&rax), Some(&konst(&c, 1, 8)), dynev(&mut assumes)).unwrap();
    assert_eq!(or.get_offset(), 0x1001);
    let shifted = c.left(Some(&rax), Some(&konst(&c, 4, 8)), dynev(&mut assumes)).unwrap();
    assert_eq!(shifted.get_offset(), 0x10000);

    // a register-relative value takes the assumed value of its base on a subtract (and, as Java's
    // `subtract` does, hands the result to `add`)
    let rel_sub = c.subtract(Some(&rel), Some(&konst(&c, 0x10, 8)), dynev(&mut assumes)).unwrap();
    assert!(rel_sub.is_constant());
    assert_eq!(rel_sub.get_offset(), 0x1010);

    // adding a register to its own register-relative value doubles the offset
    let doubled = c.add(Some(&rel), Some(&rax), dynev(&mut assumes)).unwrap();
    assert!(doubled.is_constant());
    assert_eq!(doubled.get_offset(), 0x10 + 0x1000 * 2);

    // an unknown register stays itself whatever the evaluator assumes
    let spare = rv(&c, "R15");
    let mut ev = Hooks::new(None, true);
    assert_eq!(c.get_varnode_value(Some(&spare), dynev(&mut ev)), Some(spare.clone()));
}

#[test]
fn get_varnode_in_space_builds_offsets_into_symbolic_spaces() {
    let Some(mut c) = x86_context() else { return };
    let space_id = c.get_address_space("RSP", 64);
    let space = konst(&c, i64::from(space_id), 4);
    let off = konst(&c, 0x18, 8);
    let v = c.get_varnode_in_space(Some(&space), Some(&off), 8, None).unwrap();
    assert_eq!((v.get_space_id(), v.get_offset(), v.get_size()), (space_id, 0x18, 8));
    assert!(c.is_stack_symbolic_space(Some(&v)));
    // a register offset is relative to the register's own space
    let by_reg = c.get_varnode_in_space(Some(&space), Some(&rv(&c, "RBX")), 8, None).unwrap();
    assert_eq!((space_name(&c, &by_reg), by_reg.get_offset()), ("RBX".to_string(), 0));
    // a RAM location, or nothing, has no offset
    assert_eq!(c.get_varnode_in_space(Some(&space), Some(&ram(&c, 0x100, 8)), 8, None), None);
    assert_eq!(c.get_varnode_in_space(Some(&space), None, 8, None), None);
    assert_eq!(c.get_varnode(0x7777_7777, 0, 4), None);
    assert_eq!(c.get_varnode(space_id, 0x20, 4).unwrap().get_offset(), 0x20);
}

// ---------------------------------------------------------------------- calling convention

#[test]
fn default_calling_convention_return_and_killed_varnodes() {
    let Some(mut c) = x86_context() else { return };
    let returns = c.get_return_varnode(None);
    assert!(!returns.is_empty(), "the default convention returns in a register");
    let rax_addr = rv(&c, "RAX").get_address().clone();
    assert_eq!(returns[0].get_address(), &rax_addr);
    // cached
    assert_eq!(c.get_return_varnode(None), returns);

    let killed = c.get_killed_varnodes(None);
    assert!(!killed.is_empty());
    for r in &returns {
        assert!(!killed.contains(r), "the return varnodes are not in the killed list");
    }
    assert_eq!(c.get_killed_varnodes(None), killed);
}

#[test]
fn a_function_with_its_own_calling_convention_uses_it() {
    let Some(program) = program() else { return };
    let entry = at(&program, TEXT);
    let id = {
        let mut body = AddressSet::new();
        body.add_range(&entry, &entry);
        program
            .create_function("f", &entry, &body, crate::program::model::symbol::SourceType::Imported)
            .unwrap()
    };
    let mut c = VarnodeContext::new(program.clone(), None, false);
    let default_returns = c.get_return_varnode(None);
    let func = program.get_function_store().read().unwrap().function(id).cloned().unwrap();
    // an unnamed convention is the default
    assert_eq!(c.get_return_varnode(Some(&func)), default_returns);
    assert_eq!(c.get_killed_varnodes(Some(&func)), c.get_killed_varnodes(None));

    // a named convention of the compiler spec
    let name = c.compiler_spec.as_ref().unwrap().get_calling_conventions().iter().filter_map(|m| m.name.clone()).collect::<Vec<_>>();
    assert!(!name.is_empty());
    program.get_function_store().write().unwrap().set_calling_convention(id, Some(&name[0]));
    let func = program.get_function_store().read().unwrap().function(id).cloned().unwrap();
    let returns = c.get_return_varnode(Some(&func));
    assert!(!returns.is_empty());
}

// ---------------------------------------------------------------------- program context

#[test]
fn a_program_context_gives_the_register_value_ranges_it_holds() {
    let Some(program) = program() else { return };
    let rax = program.get_language().get_register_by_name("RAX").unwrap();
    {
        let mut context = program.get_program_context().expect("a program context");
        context.set_value(&rax, &at(&program, TEXT), &at(&program, TEXT + 0xf), Some(5)).unwrap();
    }
    let c = VarnodeContext::new(program.clone(), Some(Box::new(program.program_context_handle())), false);

    let ranges: Vec<_> = c
        .get_register_value_address_ranges(&rax)
        .expect("a program context was given")
        .map(|r| (r.min_address().offset(), r.max_address().offset()))
        .collect();
    assert_eq!(ranges, vec![(TEXT, TEXT + 0xf)]);
    let mut set = AddressSet::new();
    set.add_range(&at(&program, TEXT), &at(&program, TEXT + 0xf));
    assert!(c.has_value_over_range(&rax, 5, &set));
    assert!(!c.has_value_over_range(&rax, 6, &set));
}

#[test]
fn without_a_program_context_there_are_no_register_value_ranges() {
    let Some(c) = x86_context() else { return };
    let rax = reg_of(&c, "RAX");
    assert!(c.get_register_value_address_ranges(&rax).is_none());
    assert!(!c.has_value_over_range(&rax, 1, &AddressSet::new()));
}

#[test]
fn debug_output_does_not_change_results() {
    let Some(mut c) = x86_context() else { return };
    c.set_debug(true);
    assert!(c.get_debug());
    c.flow_start(&at(c.program(), TEXT));
    set_reg(&mut c, "RAX", 0x10);
    let rax = rv(&c, "RAX");
    let sum = c.add(Some(&rax), Some(&konst(&c, 1, 8)), None);
    assert_eq!(sum.map(|v| space_name(&c, &v)), Some("RAX".to_string()));
    assert_eq!(get_reg(&mut c, "RAX").unwrap().get_offset(), 0x10);
}
