//! Tests of the memory banks, the op emulators and `EmulateFunction`. `unittests/` has no
//! emulation test, so these are hand-built cases.

use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::ir::{FuncGraph, OpId, VarnodeId};
use crate::decompiler::core::load_image::{DataUnavailError, LoadImage};
use crate::decompiler::core::op_behavior::OpBehavior;
use crate::decompiler::core::pcode_raw::PcodeOpRaw;
use crate::decompiler::core::space::{space_flags as sfl, AddrSpace, SpaceId};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::types::{CoreTypeSet, Metatype, TypeEnvironment, TypeFactory, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::*;

const RAM: SpaceId = SpaceId(2);
const REG: SpaceId = SpaceId(3);
const UNIQ: SpaceId = SpaceId(4);
const IOP: SpaceId = SpaceId(5);

fn arch(big_endian: bool) -> AddrSpaceManager {
    let mut m = AddrSpaceManager::new();
    m.insert_space(AddrSpace::constant()).unwrap();
    m.insert_space(AddrSpace::other()).unwrap();
    m.insert_space(AddrSpace::processor("ram", big_endian, 8, 1, RAM, sfl::HAS_PHYSICAL, 1, 1))
        .unwrap();
    m.insert_space(AddrSpace::processor("register", big_endian, 4, 1, REG, sfl::HAS_PHYSICAL, 0, 0))
        .unwrap();
    m.insert_space(AddrSpace::unique(UNIQ, big_endian, 0)).unwrap();
    m.insert_space(AddrSpace::iop(IOP)).unwrap();
    m.set_default_code_space(RAM).unwrap();
    m.set_default_data_space(RAM).unwrap();
    m
}

fn ram(o: u64) -> Address {
    Address::new(RAM, o)
}

/// A flat image of `bytes` at `base`; bytes past the end of a partly mapped read are zero.
struct Img {
    base: u64,
    bytes: Vec<u8>,
}

impl LoadImage for Img {
    fn file_name(&self) -> &str {
        "test"
    }
    fn load_fill(&self, buf: &mut [u8], addr: &Address) -> Result<(), DataUnavailError> {
        let start = addr.offset.wrapping_sub(self.base);
        if addr.offset < self.base || start >= self.bytes.len() as u64 {
            return Err(DataUnavailError(format!("no data at 0x{:x}", addr.offset)));
        }
        for (i, b) in buf.iter_mut().enumerate() {
            *b = self.bytes.get(start as usize + i).copied().unwrap_or(0);
        }
        Ok(())
    }
    fn arch_type(&self) -> String {
        "test".into()
    }
    fn adjust_vma(&mut self, _adjust: i64) {}
}

fn img() -> Img {
    Img { base: 0x1000, bytes: (0u8..64).collect() }
}

// ---------------------------------------------------------------------------------------------
// Memory banks
// ---------------------------------------------------------------------------------------------

#[test]
fn image_bank_values_both_endians() {
    let image = img();
    for big in [false, true] {
        let m = arch(big);
        let bank = MemoryBank::image(m.space(RAM), 8, 16, &image).unwrap();
        // bytes 0x1004..0x1008 are 4,5,6,7
        let le = 0x0706_0504u64;
        let be = 0x0405_0607u64;
        assert_eq!(bank.get_value(0x1004, 4).unwrap(), if big { be } else { le });
        // unaligned, spanning two words: bytes 0x1006..0x100a = 6,7,8,9
        let le = 0x0908_0706u64;
        let be = 0x0607_0809u64;
        assert_eq!(bank.get_value(0x1006, 4).unwrap(), if big { be } else { le });
        // a whole aligned word
        assert_eq!(
            bank.get_value(0x1008, 8).unwrap(),
            if big { 0x0809_0a0b_0c0d_0e0f } else { 0x0f0e_0d0c_0b0a_0908 }
        );
        // outside the image: zero
        assert_eq!(bank.get_value(0x9000, 4).unwrap(), 0);
        let mut buf = [0xffu8; 5];
        bank.get_chunk(0x100e, &mut buf); // crosses a 16 byte page
        assert_eq!(buf, [14, 15, 16, 17, 18]);
        // sizes beyond the word are rejected, and an image cannot be written
        assert!(bank.get_value(0x1000, 9).is_err());
        assert!(bank.get_value(0x1000, 0).is_err());
    }
    let m = arch(false);
    let mut bank = MemoryBank::image(m.space(RAM), 4, 16, &image).unwrap();
    let err = bank.set_value(0x1000, 4, 1).unwrap_err();
    assert!(err.to_string().contains("read-only"));
    assert!(bank.set_chunk(0x1000, &[1]).is_err());
}

#[test]
fn bank_constructors_validate_sizes() {
    let image = img();
    let m = arch(false);
    let spc = m.space(RAM);
    assert!(MemoryBank::image(spc, 3, 16, &image).is_err());
    assert!(MemoryBank::image(spc, 16, 16, &image).is_err());
    assert!(MemoryBank::image(spc, 8, 4, &image).is_err());
    assert!(MemoryBank::image(spc, 4, 12, &image).is_err());
    assert!(MemoryBank::hash_overlay(spc, 4, 16, 0, None).is_err());
}

#[test]
fn page_overlay_is_copy_on_write_over_an_image() {
    let image = img();
    for big in [false, true] {
        let m = arch(big);
        let spc = m.space(RAM);
        let under = MemoryBank::image(spc, 4, 16, &image).unwrap();
        let mut bank = MemoryBank::page_overlay(spc, 4, 16, Some(under)).unwrap();
        // reads fall through
        assert_eq!(bank.get_value(0x1000, 1).unwrap(), 0);
        assert_eq!(bank.get_value(0x1005, 1).unwrap(), 5);
        // a partial write keeps the rest of its page, from the image
        bank.set_value(0x1005, 2, 0xabcd).unwrap();
        assert_eq!(bank.get_value(0x1005, 2).unwrap(), 0xabcd);
        let mut buf = [0u8; 8];
        bank.get_chunk(0x1003, &mut buf);
        let want = if big { [3, 4, 0xab, 0xcd, 7, 8, 9, 10] } else { [3, 4, 0xcd, 0xab, 7, 8, 9, 10] };
        assert_eq!(buf, want);
        // a value spanning a word boundary and a page boundary
        bank.set_value(0x100e, 4, 0x1122_3344).unwrap();
        assert_eq!(bank.get_value(0x100e, 4).unwrap(), 0x1122_3344);
        let mut buf = [0u8; 4];
        bank.get_chunk(0x100e, &mut buf);
        assert_eq!(buf, if big { [0x11, 0x22, 0x33, 0x44] } else { [0x44, 0x33, 0x22, 0x11] });
        // neighbours untouched
        assert_eq!(bank.get_value(0x100d, 1).unwrap(), 13);
        assert_eq!(bank.get_value(0x1012, 1).unwrap(), 18);
    }
}

#[test]
fn page_overlay_without_underlying_bank_is_zero_filled() {
    let m = arch(false);
    let mut bank = MemoryBank::page_overlay(m.space(RAM), 8, 32, None).unwrap();
    assert_eq!(bank.get_value(0x40, 8).unwrap(), 0);
    let data: Vec<u8> = (1..=70).collect();
    bank.set_chunk(0x13, &data).unwrap(); // spans four pages
    let mut back = vec![0u8; 70];
    bank.get_chunk(0x13, &mut back);
    assert_eq!(back, data);
    let mut around = [0xffu8; 3];
    bank.get_chunk(0x10, &mut around);
    assert_eq!(around, [0, 0, 0]);
    assert_eq!(bank.get_value(0x13, 2).unwrap(), 0x0201);
}

#[test]
fn hash_overlay_reads_through_and_writes_words() {
    let image = img();
    for big in [false, true] {
        let m = arch(big);
        let spc = m.space(RAM);
        let under = MemoryBank::image(spc, 4, 16, &image).unwrap();
        let mut bank = MemoryBank::hash_overlay(spc, 4, 16, 64, Some(under)).unwrap();
        assert_eq!(bank.get_value(0x1004, 1).unwrap(), 4);
        bank.set_value(0x1006, 4, 0xdead_beef).unwrap(); // spans two words
        assert_eq!(bank.get_value(0x1006, 4).unwrap(), 0xdead_beef);
        assert_eq!(bank.get_value(0x1005, 1).unwrap(), 5);
        assert_eq!(bank.get_value(0x100a, 1).unwrap(), 10);
        // unaligned chunk access through the default word-wise page routines
        let mut buf = [0u8; 6];
        bank.get_chunk(0x1005, &mut buf);
        let want: [u8; 6] =
            if big { [5, 0xde, 0xad, 0xbe, 0xef, 10] } else { [5, 0xef, 0xbe, 0xad, 0xde, 10] };
        assert_eq!(buf, want);
        bank.set_chunk(0x1001, &[0xa1, 0xa2, 0xa3, 0xa4, 0xa5]).unwrap();
        let mut buf = [0u8; 7];
        bank.get_chunk(0x1000, &mut buf);
        assert_eq!(buf, [0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, if big { 0xde } else { 0xef }]);
    }
}

#[test]
fn hash_overlay_reports_when_full() {
    let m = arch(false);
    let mut bank = MemoryBank::hash_overlay(m.space(RAM), 4, 16, 2, None).unwrap();
    bank.set_value(0, 4, 1).unwrap();
    bank.set_value(4, 4, 2).unwrap();
    bank.set_value(4, 4, 3).unwrap(); // rewriting an existing word is fine
    assert_eq!(bank.get_value(4, 4).unwrap(), 3);
    let err = bank.set_value(8, 4, 4).unwrap_err();
    assert!(err.to_string().contains("hash_table is full"));
}

#[test]
fn construct_and_deconstruct_values() {
    assert_eq!(MemoryBank::construct_value(&[1, 2, 3], false), 0x030201);
    assert_eq!(MemoryBank::construct_value(&[1, 2, 3], true), 0x010203);
    let mut b = [0u8; 3];
    MemoryBank::deconstruct_value(&mut b, 0x0a0b0c, true);
    assert_eq!(b, [0x0a, 0x0b, 0x0c]);
    MemoryBank::deconstruct_value(&mut b, 0x0a0b0c, false);
    assert_eq!(b, [0x0c, 0x0b, 0x0a]);
}

#[test]
fn memory_state_routes_by_space() {
    let image = img();
    let m = arch(false);
    let mut state = MemoryState::new(&m);
    assert!(state.get_value(RAM, 0x1000, 4).unwrap_err().to_string().contains("unmapped memory space: ram"));
    assert!(state.set_value(RAM, 0, 4, 0).is_err());
    assert!(state.get_chunk(&mut [0u8; 2], RAM, 0).is_err());
    assert!(state.set_chunk(&[1], RAM, 0).is_err());
    // constants need no bank
    assert_eq!(state.get_value(SpaceId::CONSTANT, 0x77, 4).unwrap(), 0x77);

    let under = MemoryBank::image(m.space(RAM), 8, 16, &image).unwrap();
    state.set_memory_bank(MemoryBank::page_overlay(m.space(RAM), 8, 16, Some(under)).unwrap());
    state.set_memory_bank(MemoryBank::page_overlay(m.space(REG), 4, 16, None).unwrap());
    assert_eq!(state.get_value(RAM, 0x1008, 2).unwrap(), 0x0908);
    state.set_value(REG, 8, 4, 0x1234_5678).unwrap();
    assert_eq!(state.get_value(REG, 8, 4).unwrap(), 0x1234_5678);
    let vn = VarnodeData::new(REG, 8, 2);
    assert_eq!(state.get_value_vn(&vn).unwrap(), 0x5678);
    state.set_value_vn(&vn, 0xaaaa).unwrap();
    assert_eq!(state.get_value(REG, 8, 4).unwrap(), 0x1234_aaaa);
    let mut chunk = [0u8; 4];
    state.get_chunk(&mut chunk, REG, 8).unwrap();
    assert_eq!(chunk, [0xaa, 0xaa, 0x34, 0x12]);
    state.set_chunk(&[9, 9], RAM, 0x1000).unwrap();
    assert_eq!(state.get_value(RAM, 0x1000, 2).unwrap(), 0x0909);
    assert!(state.memory_bank(UNIQ).is_none());
    assert_eq!(state.memory_bank(RAM).unwrap().word_size(), 8);
}

struct Regs;
impl crate::decompiler::core::space_manager::RegisterLookup for Regs {
    fn get_register(&self, name: &str) -> Option<VarnodeData> {
        (name == "r1").then(|| VarnodeData::new(REG, 4, 4))
    }
    fn get_register_name(&self, _: SpaceId, _: u64, _: i32) -> Option<String> {
        None
    }
    fn get_exact_register_name(&self, _: SpaceId, _: u64, _: i32) -> Option<String> {
        None
    }
}

#[test]
fn memory_state_named_registers() {
    let m = arch(false);
    let mut state = MemoryState::new(&m);
    state.set_memory_bank(MemoryBank::page_overlay(m.space(REG), 4, 16, None).unwrap());
    state.set_value_named(&Regs, "r1", 0xfeed).unwrap();
    assert_eq!(state.get_value_named(&Regs, "r1").unwrap(), 0xfeed);
    assert_eq!(state.get_value(REG, 4, 4).unwrap(), 0xfeed);
    assert!(state.set_value_named(&Regs, "nope", 1).is_err());
    assert!(state.get_value_named(&Regs, "nope").is_err());
}

// ---------------------------------------------------------------------------------------------
// Emulation over a function graph
// ---------------------------------------------------------------------------------------------

struct Fx {
    mgr: AddrSpaceManager,
    tf: TypeFactory,
    int4: TypeId,
    g: FuncGraph,
    behaviors: Vec<Option<OpBehavior>>,
}

fn fx(big_endian: bool) -> Fx {
    let env = TypeEnvironment {
        big_endian,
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
    Fx {
        mgr: arch(big_endian),
        tf,
        int4,
        g: FuncGraph::new(UNIQ, 0x1000),
        behaviors: OpBehavior::register_instructions(None),
    }
}

impl Fx {
    fn op(&mut self, code: OpCode, pc: u64, nin: usize) -> OpId {
        let op = self.g.ir.new_op(nin, ram(pc));
        self.g.ir.op_set_opcode(op, code);
        op
    }
    /// An input varnode (free varnodes may have only one reader).
    fn inp(&mut self, size: i32, addr: Address) -> VarnodeId {
        let v = self.g.ir.vbank.create(size, addr, self.int4, &self.mgr);
        let crate::decompiler::core::ir::IrGraph { vbank, obank } = &mut self.g.ir;
        vbank.set_input(v, &mut obank.view_mut(crate::decompiler::core::ir::NoBlocks)).unwrap()
    }
    fn reg(&mut self, size: i32, off: u64) -> VarnodeId {
        self.inp(size, Address::new(REG, off))
    }
    fn konst(&mut self, size: i32, val: u64) -> VarnodeId {
        self.g.ir.new_constant(size, val, &mut self.tf, &self.mgr).unwrap()
    }
    fn set_in(&mut self, op: OpId, vn: VarnodeId, slot: usize) {
        self.g.ir.op_set_input(op, vn, slot, &mut self.tf, &self.mgr).unwrap();
    }
    fn set_out(&mut self, op: OpId, size: i32) -> VarnodeId {
        let v = self.g.ir.vbank.create_unique(size, self.int4, &self.mgr);
        self.g.ir.op_set_output(op, v, &self.mgr).unwrap()
    }
    /// `out = code(a, b)`, a binary op with a fresh unique output of `size`.
    fn bin(&mut self, code: OpCode, pc: u64, size: i32, a: VarnodeId, b: VarnodeId) -> (OpId, VarnodeId) {
        let op = self.op(code, pc, 2);
        self.set_in(op, a, 0);
        self.set_in(op, b, 1);
        let out = self.set_out(op, size);
        (op, out)
    }
    fn branchind(&mut self, pc: u64, target: VarnodeId) -> OpId {
        let op = self.op(OpCode::CpuiBranchind, pc, 1);
        self.set_in(op, target, 0);
        op
    }
    fn load(&mut self, pc: u64, size: i32, addr: VarnodeId) -> (OpId, VarnodeId) {
        let spc = self.konst(8, RAM.0 as u64);
        let op = self.op(OpCode::CpuiLoad, pc, 2);
        self.set_in(op, spc, 0);
        self.set_in(op, addr, 1);
        let out = self.set_out(op, size);
        (op, out)
    }
    fn emu<'a>(&'a self, image: &'a Img) -> EmulateFunction<'a> {
        EmulateFunction::new(PcodeOpEnv {
            graph: &self.g,
            mgr: &self.mgr,
            loader: image,
            behaviors: &self.behaviors,
            segment_ops: None,
        })
    }
}

#[test]
fn emulate_path_arithmetic() {
    let mut f = fx(false);
    let sw = f.reg(4, 0);
    let four = f.konst(4, 4);
    let two = f.konst(4, 2);
    let (add, t0) = f.bin(OpCode::CpuiIntAdd, 0x10, 4, sw, four);
    let (mult, t1) = f.bin(OpCode::CpuiIntMult, 0x14, 4, t0, two);
    let bi = f.branchind(0x18, t1);
    let image = img();
    let mut emu = f.emu(&image);
    let path = [bi, mult, add];
    assert_eq!(emu.emulate_path(3, &path, add, sw).unwrap(), 14);
    assert_eq!(emu.emulate_path(0x7fff_ffff, &path, add, sw).unwrap(), (0x8000_0003u64 * 2) & 0xffff_ffff);
    // starting in the middle of the path with an intermediate varnode
    assert_eq!(emu.emulate_path(100, &path, mult, t0).unwrap(), 200);
    assert_eq!(emu.num_load_points(), 0);
}

#[test]
fn emulate_path_table_load_collects_load_points() {
    let mut f = fx(false);
    let sw = f.reg(4, 0);
    let four = f.konst(8, 4);
    let base = f.konst(8, 0x1000);
    let off = f.konst(8, 0x2000);
    let (mult, t0) = f.bin(OpCode::CpuiIntMult, 0x10, 8, sw, four);
    let (add, t1) = f.bin(OpCode::CpuiIntAdd, 0x14, 8, t0, base);
    let (ld, t2) = f.load(0x18, 4, t1);
    let (add2, t3) = f.bin(OpCode::CpuiIntAdd, 0x1c, 4, t2, off);
    let bi = f.branchind(0x20, t3);
    // table of 32-bit words: 0x10, 0x20, 0x30 at 0x1000
    let mut bytes = vec![0u8; 16];
    for (i, v) in [0x10u32, 0x20, 0x30].iter().enumerate() {
        bytes[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    let image = Img { base: 0x1000, bytes };
    let mut emu = f.emu(&image);
    emu.set_load_collect(true);
    let path = [bi, add2, ld, add, mult];
    for (val, want) in [(0u64, 0x2010u64), (1, 0x2020), (2, 0x2030)] {
        assert_eq!(emu.emulate_path(val, &path, mult, sw).unwrap(), want);
        assert_eq!(emu.num_load_points(), val as usize + 1);
    }
    let mut points = emu.take_load_points();
    assert_eq!(points[0], LoadTable::new(ram(0x1000), 4));
    assert_eq!(points[2], LoadTable::new(ram(0x1008), 4));
    LoadTable::collapse_table(&mut points, &f.mgr);
    assert_eq!(points, vec![LoadTable::with_num(ram(0x1000), 4, 3)]);
    // switching collection off drops the records
    emu.set_load_collect(false);
    assert_eq!(emu.num_load_points(), 0);
    assert_eq!(emu.emulate_path(1, &path, mult, sw).unwrap(), 0x2020);
    assert!(emu.load_points().is_empty());
}

#[test]
fn emulate_path_load_beyond_image_fails_with_address() {
    let mut f = fx(false);
    let sw = f.reg(8, 0);
    let (ld, t1) = f.load(0x18, 4, sw);
    let bi = f.branchind(0x20, t1);
    let image = img();
    let mut emu = f.emu(&image);
    let err = emu.emulate_path(0x9000, &[bi, ld], ld, sw).unwrap_err();
    assert_eq!(
        err,
        EmulateError::LowLevel("Could not emulate address calculation at 0x00000018".to_string())
    );
    // in the image it works: bytes 0x1000.. are 0,1,2,3
    assert_eq!(emu.emulate_path(0x1000, &[bi, ld], ld, sw).unwrap(), 0x0302_0100);
}

#[test]
fn emulate_path_big_endian_load() {
    let mut f = fx(true);
    let sw = f.reg(8, 0);
    let (ld2, t2) = f.load(0x18, 2, sw);
    let bi2 = f.branchind(0x20, t2);
    let image = img();
    let mut emu = f.emu(&image);
    assert_eq!(emu.emulate_path(0x1004, &[bi2, ld2], ld2, sw).unwrap(), 0x0405);
    let mut f = fx(true);
    let sw = f.reg(8, 0);
    let (ld8, t8) = f.load(0x18, 8, sw);
    let bi8 = f.branchind(0x20, t8);
    let mut emu = f.emu(&image);
    assert_eq!(emu.emulate_path(0x1000, &[bi8, ld8], ld8, sw).unwrap(), 0x0001_0203_0405_0607);
}

#[test]
fn emulate_path_varnode_in_memory_reads_image() {
    // A varnode that was never written is read from the load image at its own address.
    let mut f = fx(false);
    let mem = f.inp(2, ram(0x1002));
    let ten = f.konst(2, 10);
    let sw = f.reg(2, 0);
    let (add, t) = f.bin(OpCode::CpuiIntAdd, 0x10, 2, mem, ten);
    let (add2, t2) = f.bin(OpCode::CpuiIntAdd, 0x12, 2, t, sw);
    let bi = f.branchind(0x14, t2);
    let image = img();
    let mut emu = f.emu(&image);
    assert_eq!(emu.emulate_path(1, &[bi, add2, add], add, sw).unwrap(), 0x0302 + 10 + 1);
}

#[test]
fn emulate_path_ignores_calls_and_stores_rejects_branches() {
    let mut f = fx(false);
    let sw = f.reg(4, 0);
    let one = f.konst(4, 1);
    let call = f.op(OpCode::CpuiCall, 0x10, 1);
    let tgt = f.konst(8, 0x500);
    f.set_in(call, tgt, 0);
    let callother = f.op(OpCode::CpuiCallother, 0x11, 0);
    let callind = f.op(OpCode::CpuiCallind, 0x12, 1);
    let ctgt = f.konst(8, 0x600);
    f.set_in(callind, ctgt, 0);
    let spc = f.konst(8, RAM.0 as u64);
    let st_off = f.konst(8, 0x1000);
    let st = f.op(OpCode::CpuiStore, 0x13, 3);
    f.set_in(st, spc, 0);
    f.set_in(st, st_off, 1);
    f.set_in(st, sw, 2);
    let (add, t) = f.bin(OpCode::CpuiIntAdd, 0x14, 4, sw, one);
    let bi = f.branchind(0x18, t);
    let image = img();
    let mut emu = f.emu(&image);
    assert_eq!(emu.emulate_path(41, &[bi, add, st, callind, callother, call], call, sw).unwrap(), 42);

    // a BRANCH, or a taken CBRANCH, aborts the emulation; an untaken CBRANCH falls through
    let br = f.op(OpCode::CpuiBranch, 0x30, 1);
    let btgt = f.konst(8, 0x40);
    f.set_in(br, btgt, 0);
    let cb = f.op(OpCode::CpuiCbranch, 0x31, 2);
    let ctgt = f.konst(8, 0x40);
    f.set_in(cb, ctgt, 0);
    f.set_in(cb, sw, 1);
    let bi2 = f.branchind(0x32, sw);
    let image = img();
    let mut emu = f.emu(&image);
    let err = emu.emulate_path(1, &[bi2, br], br, sw).unwrap_err();
    assert!(err.to_string().contains("Branch encountered"));
    let err = emu.emulate_path(1, &[bi2, cb], cb, sw).unwrap_err();
    assert!(err.to_string().contains("Branch encountered"));
    assert_eq!(emu.emulate_path(0, &[bi2, cb], cb, sw).unwrap(), 0);
    // an indirect branch in the middle of a path
    let bi3 = f.branchind(0x33, sw);
    let mut emu = f.emu(&image);
    let err = emu.emulate_path(1, &[bi2, bi3], bi3, sw).unwrap_err();
    assert!(err.to_string().contains("Indirect branch encountered"));
}

#[test]
fn emulate_path_boolean_flip_cbranch() {
    let mut f = fx(false);
    let sw = f.reg(4, 0);
    let cb = f.op(OpCode::CpuiCbranch, 0x31, 2);
    let target = f.konst(8, 0x40);
    f.set_in(cb, target, 0);
    f.set_in(cb, sw, 1);
    f.g.ir.obank[cb].set_flag(crate::decompiler::core::ir::pcode_op_flags::BOOLEAN_FLIP);
    let bi = f.branchind(0x32, sw);
    let image = img();
    let mut emu = f.emu(&image);
    // flipped: a zero condition is the one that branches
    assert!(emu.emulate_path(0, &[bi, cb], cb, sw).is_err());
    assert_eq!(emu.emulate_path(1, &[bi, cb], cb, sw).unwrap(), 1);
}

#[test]
fn emulate_path_unary_ops_and_indirect() {
    let mut f = fx(false);
    let sw = f.reg(2, 0);
    let neg = f.op(OpCode::CpuiInt2comp, 0x10, 1);
    f.set_in(neg, sw, 0);
    let t0 = f.set_out(neg, 2);
    let zext = f.op(OpCode::CpuiIntZext, 0x12, 1);
    f.set_in(zext, t0, 0);
    let t1 = f.set_out(zext, 4);
    let ind = f.op(OpCode::CpuiIndirect, 0x14, 2);
    f.set_in(ind, t1, 0);
    let iopc = f.konst(8, 0);
    f.set_in(ind, iopc, 1);
    let t2 = f.set_out(ind, 4);
    let bi = f.branchind(0x16, t2);
    let image = img();
    let mut emu = f.emu(&image);
    assert_eq!(emu.emulate_path(1, &[bi, ind, zext, neg], neg, sw).unwrap(), 0xffff);
}

#[test]
fn emulate_path_multiequal_start() {
    let mut f = fx(false);
    let a = f.reg(4, 0);
    let b = f.reg(4, 4);
    let one = f.konst(4, 1);
    let phi = f.op(OpCode::CpuiMultiequal, 0x10, 2);
    f.set_in(phi, a, 0);
    f.set_in(phi, b, 1);
    let t0 = f.set_out(phi, 4);
    let (add, t1) = f.bin(OpCode::CpuiIntAdd, 0x14, 4, t0, one);
    let bi = f.branchind(0x18, t1);
    let image = img();
    let mut emu = f.emu(&image);
    let path = [bi, add, phi];
    assert_eq!(emu.emulate_path(9, &path, phi, a).unwrap(), 10);
    assert_eq!(emu.emulate_path(20, &path, phi, b).unwrap(), 21);
    // a start varnode that is not a branch of the MULTIEQUAL, or a MULTIEQUAL first in the path
    let other = f.reg(4, 8);
    let mut emu = f.emu(&image);
    let err = emu.emulate_path(1, &path, phi, other).unwrap_err();
    assert!(err.to_string().contains("unresolved MULTIEQUAL"));
    let err = emu.emulate_path(1, &[phi, add], phi, a).unwrap_err();
    assert!(err.to_string().contains("unresolved MULTIEQUAL"));
    // a start op that is not in the path
    let err = emu.emulate_path(1, &[bi], add, t0).unwrap_err();
    assert_eq!(err.to_string(), "Bad jumptable emulation");
}

#[test]
fn execute_multiequal_follows_the_block_we_came_from() {
    let mut f = fx(false);
    let g = f.g.bblocks();
    let b0 = f.g.blocks.new_block(g).unwrap();
    let b1 = f.g.blocks.new_block(g).unwrap();
    let b2 = f.g.blocks.new_block(g).unwrap();
    f.g.blocks.add_edge(g, b0, b2).unwrap();
    f.g.blocks.add_edge(g, b1, b2).unwrap();
    let a = f.reg(4, 0);
    let b = f.reg(4, 4);
    let (c0, ta) = {
        let op = f.op(OpCode::CpuiCopy, 0x10, 1);
        f.set_in(op, a, 0);
        let o = f.set_out(op, 4);
        (op, o)
    };
    let (c1, tb) = {
        let op = f.op(OpCode::CpuiCopy, 0x14, 1);
        f.set_in(op, b, 0);
        let o = f.set_out(op, 4);
        (op, o)
    };
    let phi = f.op(OpCode::CpuiMultiequal, 0x20, 2);
    f.set_in(phi, ta, 0);
    f.set_in(phi, tb, 1);
    let out = f.set_out(phi, 4);
    f.g.ir.obank[c0].set_parent(Some(b0));
    f.g.ir.obank[c1].set_parent(Some(b1));
    f.g.ir.obank[phi].set_parent(Some(b2));
    let image = img();
    let mut emu = f.emu(&image);
    emu.set_varnode_value(a, 100);
    emu.set_varnode_value(b, 200);
    // coming from c1 (block b1): takes input 1
    emu.set_current_op(c1);
    emu.execute_current_op().unwrap();
    emu.set_current_op(phi);
    emu.execute_current_op().unwrap();
    assert_eq!(emu.get_varnode_value(out).unwrap(), 200);
    // coming from c0: input 0
    emu.set_current_op(c0);
    emu.execute_current_op().unwrap();
    emu.set_current_op(phi);
    emu.execute_current_op().unwrap();
    assert_eq!(emu.get_varnode_value(out).unwrap(), 100);
    // with no previous op the MULTIEQUAL cannot be executed
    let mut fresh = f.emu(&image);
    fresh.set_varnode_value(ta, 1);
    fresh.set_varnode_value(tb, 2);
    fresh.set_current_op(phi);
    assert!(fresh.execute_current_op().unwrap_err().to_string().contains("MULTIEQUAL"));
}

struct Seg;
impl SegmentOps for Seg {
    fn execute(&self, space: SpaceId, in1: u64, in2: u64) -> Option<u64> {
        (space == RAM).then(|| in1 * 16 + in2)
    }
}

#[test]
fn emulate_segment_op() {
    let mut f = fx(false);
    let seg = f.reg(4, 0);
    let off = f.konst(4, 5);
    let spc = f.konst(8, RAM.0 as u64);
    let sop = f.op(OpCode::CpuiSegmentop, 0x10, 3);
    f.set_in(sop, spc, 0);
    f.set_in(sop, seg, 1);
    f.set_in(sop, off, 2);
    let t = f.set_out(sop, 4);
    let bi = f.branchind(0x14, t);
    let image = img();
    let env = |segment_ops| PcodeOpEnv {
        graph: &f.g,
        mgr: &f.mgr,
        loader: &image,
        behaviors: &f.behaviors,
        segment_ops,
    };
    let seg_ops = Seg;
    let mut emu = EmulateFunction::new(env(Some(&seg_ops)));
    assert_eq!(emu.emulate_path(2, &[bi, sop], sop, seg).unwrap(), 37);
    let mut emu = EmulateFunction::new(env(None));
    let err = emu.emulate_path(2, &[bi, sop], sop, seg).unwrap_err();
    assert!(err.to_string().contains("Segment operand missing definition"));
}

#[test]
fn set_execute_address_finds_the_op() {
    let mut f = fx(false);
    let a = f.reg(4, 0);
    let one = f.konst(4, 1);
    let (add, _) = f.bin(OpCode::CpuiIntAdd, 0x10, 4, a, one);
    let image = img();
    let mut emu = f.emu(&image);
    assert!(emu.halted());
    emu.set_execute_address(&ram(0x10)).unwrap();
    assert_eq!(emu.execute_address(), ram(0x10));
    assert_eq!(emu.core().current_op(), Some(add));
    assert!(emu.current_behavior().is_some());
    emu.set_halt(false);
    assert!(!emu.halted());
    let err = emu.set_execute_address(&ram(0x9999)).unwrap_err();
    assert_eq!(err.to_string(), "Could not set execute address");
    let err = emu.set_execute_address(&Address::new(SpaceId::CONSTANT, 0)).unwrap_err();
    assert_eq!(err.to_string(), "Bad execute address");
}

#[test]
fn execute_current_op_runs_a_single_op() {
    let mut f = fx(false);
    let a = f.reg(4, 0);
    let b = f.konst(4, 6);
    let (add, t) = f.bin(OpCode::CpuiIntSub, 0x10, 4, a, b);
    let image = img();
    let mut emu = f.emu(&image);
    emu.set_varnode_value(a, 10);
    emu.set_current_op(add);
    emu.execute_current_op().unwrap();
    assert_eq!(emu.get_varnode_value(t).unwrap(), 4);
    assert_eq!(emu.core().last_op(), Some(add));
}

// ---------------------------------------------------------------------------------------------
// LoadTable
// ---------------------------------------------------------------------------------------------

#[test]
fn collapse_table_cases() {
    let m = arch(false);
    let lt = |a: u64, s: i32, n: i32| LoadTable::with_num(ram(a), s, n);

    let mut t: Vec<LoadTable> = Vec::new();
    LoadTable::collapse_table(&mut t, &m);
    assert!(t.is_empty());

    // already sorted and contiguous: merged into one
    let mut t = vec![lt(0x100, 4, 1), lt(0x104, 4, 1), lt(0x108, 4, 2)];
    LoadTable::collapse_table(&mut t, &m);
    assert_eq!(t, vec![lt(0x100, 4, 4)]);

    // unsorted: sorted, then merged
    let mut t = vec![lt(0x108, 4, 1), lt(0x100, 4, 1), lt(0x104, 4, 1)];
    LoadTable::collapse_table(&mut t, &m);
    assert_eq!(t, vec![lt(0x100, 4, 3)]);

    // two separate tables, and one with a different entry size
    let mut t = vec![
        lt(0x200, 4, 1),
        lt(0x100, 4, 1),
        lt(0x204, 4, 1),
        lt(0x104, 4, 1),
        lt(0x300, 8, 1),
    ];
    LoadTable::collapse_table(&mut t, &m);
    assert_eq!(t, vec![lt(0x100, 4, 2), lt(0x200, 4, 2), lt(0x300, 8, 1)]);

    // a single entry is untouched
    let mut t = vec![lt(0x100, 4, 5)];
    LoadTable::collapse_table(&mut t, &m);
    assert_eq!(t, vec![lt(0x100, 4, 5)]);
}

// ---------------------------------------------------------------------------------------------
// EmulateSnippet
// ---------------------------------------------------------------------------------------------

fn raw(code: OpCode, out: Option<VarnodeData>, ins: &[VarnodeData]) -> PcodeOpRaw {
    let mut op = PcodeOpRaw::new(OpBehavior::for_opcode(code, None).unwrap());
    op.set_seq_num(ram(0x400), 0);
    op.set_output(out);
    for i in ins {
        op.add_input(*i);
    }
    op
}

fn konst_vn(v: u64, size: u32) -> VarnodeData {
    VarnodeData::new(SpaceId::CONSTANT, v, size)
}

fn tmp(off: u64, size: u32) -> VarnodeData {
    VarnodeData::new(UNIQ, off, size)
}

fn run(s: &mut EmulateSnippet) -> EmulateResult<()> {
    s.reset_memory()?;
    while !s.halted() {
        s.execute_current_op()?;
    }
    Ok(())
}

#[test]
fn snippet_computes_with_temporaries_and_the_image() {
    let m = arch(false);
    let image = img();
    let mut s = EmulateSnippet::new(&m, &image);
    s.push_op(raw(OpCode::CpuiIntAdd, Some(tmp(0, 8)), &[konst_vn(0x1000, 8), konst_vn(8, 8)]));
    s.push_op(raw(
        OpCode::CpuiLoad,
        Some(tmp(8, 2)),
        &[konst_vn(RAM.0 as u64, 8), tmp(0, 8)],
    ));
    s.push_op(raw(OpCode::CpuiIntMult, Some(tmp(16, 4)), &[tmp(8, 2), konst_vn(3, 4)]));
    s.push_op(raw(OpCode::CpuiInt2comp, Some(tmp(24, 4)), &[tmp(16, 4)]));
    assert!(s.check_for_legal_code());
    run(&mut s).unwrap();
    assert_eq!(s.get_temp_value(0), 0x1008);
    assert_eq!(s.get_temp_value(8), 0x0908);
    assert_eq!(s.get_temp_value(16), 0x0908 * 3);
    assert_eq!(s.get_temp_value(24), (0u64.wrapping_sub(0x0908 * 3)) & 0xffff_ffff);
    assert_eq!(s.get_temp_value(99), 0);
    // reusable after a reset, with a preset temporary
    s.reset_memory().unwrap();
    assert_eq!(s.get_temp_value(8), 0);
    assert_eq!(s.execute_address(), ram(0x400));
    s.set_temp_value(0x80, 5);
    assert_eq!(s.get_varnode_value(&tmp(0x80, 4)).unwrap(), 5);
    assert!(s.get_varnode_value(&tmp(0x81, 4)).unwrap_err().to_string().contains("Read before write"));
}

#[test]
fn snippet_relative_branches() {
    let m = arch(false);
    let image = img();
    let mut s = EmulateSnippet::new(&m, &image);
    s.push_op(raw(OpCode::CpuiBranch, None, &[konst_vn(2, 8)]));
    s.push_op(raw(OpCode::CpuiCopy, Some(tmp(0, 4)), &[konst_vn(1, 4)]));
    s.push_op(raw(OpCode::CpuiCopy, Some(tmp(4, 4)), &[konst_vn(2, 4)]));
    s.push_op(raw(OpCode::CpuiCbranch, None, &[konst_vn(2, 8), tmp(4, 4)]));
    s.push_op(raw(OpCode::CpuiCopy, Some(tmp(8, 4)), &[konst_vn(3, 4)]));
    assert!(s.check_for_legal_code());
    run(&mut s).unwrap();
    // op 1 skipped; the CBRANCH is taken (temp 4 is non-zero) and jumps past the end
    assert_eq!(s.get_temp_value(0), 0);
    assert_eq!(s.get_temp_value(4), 2);
    assert_eq!(s.get_temp_value(8), 0);
    assert!(s.halted());

    // a branch out of bounds
    let mut s = EmulateSnippet::new(&m, &image);
    s.push_op(raw(OpCode::CpuiBranch, None, &[konst_vn(5, 8)]));
    assert!(run(&mut s).unwrap_err().to_string().contains("out of bounds"));
    // an absolute branch
    let mut s = EmulateSnippet::new(&m, &image);
    s.push_op(raw(OpCode::CpuiBranch, None, &[VarnodeData::new(RAM, 0x40, 8)]));
    assert!(run(&mut s).unwrap_err().to_string().contains("absolute branch"));
}

#[test]
fn snippet_legality_checks() {
    let m = arch(false);
    let image = img();
    let one_op = |op: PcodeOpRaw| {
        let mut s = EmulateSnippet::new(&m, &image);
        s.push_op(op);
        s
    };
    // writes to a normal register, reads from one
    assert!(!one_op(raw(OpCode::CpuiCopy, Some(VarnodeData::new(REG, 0, 4)), &[konst_vn(1, 4)]))
        .check_for_legal_code());
    assert!(!one_op(raw(OpCode::CpuiCopy, Some(tmp(0, 4)), &[VarnodeData::new(REG, 0, 4)]))
        .check_for_legal_code());
    // an absolute branch, STORE, CALL, BRANCHIND
    assert!(!one_op(raw(OpCode::CpuiBranch, None, &[VarnodeData::new(RAM, 0, 8)]))
        .check_for_legal_code());
    for code in [OpCode::CpuiStore, OpCode::CpuiCall, OpCode::CpuiBranchind, OpCode::CpuiNew] {
        assert!(!one_op(raw(code, None, &[tmp(0, 4)])).check_for_legal_code(), "{code:?}");
    }
    // the illegal ops error when executed
    let mut s = one_op(raw(OpCode::CpuiCall, None, &[tmp(0, 4)]));
    let err = run(&mut s).unwrap_err();
    assert!(err.to_string().contains("Illegal p-code operation in snippet: CALL"), "{err}");
    // an empty snippet cannot be reset
    let mut s = EmulateSnippet::new(&m, &image);
    assert!(s.reset_memory().is_err());
    assert!(s.check_for_legal_code());
}
