//! `RulePtrsubCharConstant`: a string in the load image behind a read-only global.

use super::*;
use crate::decompiler::core::address::{Range, VarnodeData};
use crate::decompiler::core::arch::{
    Architecture, DecompilerProgram, InstrPcode, InstrPcodeError, MappedSymbol, NamespaceNode, ProgramFunction,
    SymbolQuery,
};
use crate::decompiler::core::database::Database;
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::fspec::tests::factory_for;
use crate::decompiler::core::fspec::tests::toy::RAM;
use crate::decompiler::core::global_context::TrackedSet;
use crate::decompiler::core::inject::{InjectContext, InjectKind};
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::load_image::DataUnavailError;
use crate::decompiler::core::pcode_raw::PcodeOpRaw;
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::space_manager::RegisterLookup;

/// The toy machine with some bytes in its image.
struct StrToy<'t> {
    toy: &'t Toy,
    base: u64,
    data: &'static [u8],
}

impl RegisterLookup for StrToy<'_> {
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

impl DecompilerProgram for StrToy<'_> {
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
        if addr.space != RAM {
            return Err(DataUnavailError("no image".into()));
        }
        let end = self.base + self.data.len() as u64;
        let mut any = false;
        for (i, b) in buf.iter_mut().enumerate() {
            let off = addr.offset + i as u64;
            *b = if (self.base..end).contains(&off) {
                any = true;
                self.data[(off - self.base) as usize]
            } else {
                0
            };
        }
        if any {
            Ok(())
        } else {
            Err(DataUnavailError("no image".into()))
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

    fn inject_pcode(&self, name: &str, kind: InjectKind, context: &InjectContext) -> CoreResult<Vec<PcodeOpRaw>> {
        self.toy.inject_pcode(name, kind, context)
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

const BASE: u64 = 0x2000;

/// A function on the toy machine whose image holds the string `hello` at 0x2000, and the
/// `PTRSUB(spacebase, 0x2000)` of a `char *` that reads it.
fn with_string<'p>(prog: &'p StrToy<'p>, readonly: bool) -> (Fx<'p>, OpId, VarnodeId, TypeId) {
    let arch = Architecture::from_program(prog).unwrap();
    let types = factory_for(&arch);
    let mut f = fx_with(World { arch, db: Database::new(false), types });
    if readonly {
        let range = Range { space: RAM, first: BASE, last: BASE + 5 };
        f.w.db.set_property_range(vf::READONLY, &range, f.w.arch.spaces());
    }
    let sb = f.w.types.get_type_spacebase(RAM, Address::invalid()).unwrap();
    let psb = f.w.ptr(sb);
    let chr = f.w.t("char");
    let pchar = f.w.ptr(chr);
    let base = f.typed(4, psb);
    let off = f.c(4, BASE);
    let (op, out) = f.op(CpuiPtrsub, 4, &[base, off]);
    f.set_type(out, pchar);
    (f, op, out, pchar)
}

#[test]
fn ptrsub_char_constant_becomes_a_pointer_constant() {
    let t = toy();
    let prog = StrToy { toy: &t, base: BASE, data: b"hello\0" };
    let (mut f, op, out, pchar) = with_string(&prog, true);
    f.user(out);
    // PTRSUB(spacebase, 0x2000) that points at the string "hello": a COPY of the pointer constant
    assert_eq!(f.apply(&mut RulePtrsubCharConstant::new("cleanup"), op), 1);
    let ins = f.ins(op);
    assert_eq!((f.code(op), ins.len(), f.size(ins[0]), f.val(ins[0])), (CpuiCopy, 1, 4, BASE));
    assert_eq!(f.ty(ins[0]), pchar);
}

#[test]
fn ptrsub_char_constant_pushes_the_constant_into_a_constant_ptradd() {
    let t = toy();
    let prog = StrToy { toy: &t, base: BASE, data: b"hello\0" };
    let (mut f, op, out, pchar) = with_string(&prog, true);
    let idx = f.c(4, 3);
    let one = f.c(4, 1);
    let (add, _) = f.op(CpuiPtradd, 4, &[out, idx, one]);
    // &"hello"[3]: the PTRADD collapses into a constant of its own and the PTRSUB goes away
    assert_eq!(f.apply(&mut RulePtrsubCharConstant::new("cleanup"), op), 1);
    assert!(f.is_dead(op));
    let ins = f.ins(add);
    assert_eq!((f.code(add), ins.len(), f.val(ins[0])), (CpuiCopy, 1, BASE + 3));
    assert_eq!(f.ty(ins[0]), pchar);
}

#[test]
fn ptrsub_char_constant_declines_what_is_not_a_read_only_string() {
    let t = toy();
    let prog = StrToy { toy: &t, base: BASE, data: b"hello\0" };
    // the memory is not read-only
    let (mut f, op, out, _) = with_string(&prog, false);
    f.user(out);
    f.assert_no_change(&mut RulePtrsubCharConstant::new("cleanup"), op);
    // the pointer is not a pointer to characters
    let (mut g, op2, out2, _) = with_string(&prog, true);
    let int4 = g.w.t("int4");
    let pint = g.w.ptr(int4);
    assert!(g.fd.update_varnode_type(&g.w.view(), out2, pint, false, false));
    g.user(out2);
    g.assert_no_change(&mut RulePtrsubCharConstant::new("cleanup"), op2);
    // the bytes at the address are not a string
    let (mut h, op3, out3, _) = with_string(&prog, true);
    h.user(out3);
    let moved = h.c(4, 0x3000);
    h.fd.op_set_input(&mut h.w.env(), op3, moved, 1).unwrap();
    let range = Range { space: RAM, first: 0x3000, last: 0x3004 };
    h.w.db.set_property_range(vf::READONLY, &range, h.w.arch.spaces());
    h.assert_no_change(&mut RulePtrsubCharConstant::new("cleanup"), op3);
}

#[test]
fn ptrsub_char_constant_declines_a_pointer_that_is_not_into_a_space() {
    let t = toy();
    let mut f = fx(&t);
    let chr = f.w.t("char");
    let pchar = f.w.ptr(chr);
    let (p, c) = (f.typed(4, pchar), f.c(4, 2));
    let (op, out) = f.op(CpuiPtrsub, 4, &[p, c]);
    f.set_type(out, pchar);
    f.user(out);
    f.assert_no_change(&mut RulePtrsubCharConstant::new("cleanup"), op);
    // an input that is not a constant
    let int4 = f.w.t("int4");
    let (q, i) = (f.typed(4, pchar), f.typed(4, int4));
    let (op2, _) = f.op(CpuiPtrsub, 4, &[q, i]);
    f.assert_no_change(&mut RulePtrsubCharConstant::new("cleanup"), op2);
}
