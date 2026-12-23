//! `unittests/testfuncproto.cc` on a toy machine, and tests of function prototypes
//! ([`FuncProto`]), parameter stores ([`ProtoStore`]) and call specs ([`FuncCallSpecs`]).
//!
//! The C++ test builds an architecture for the `Toy:LE:32` language, adds three prototype models
//! through `<specextensions>` and parses C declarations. Here the machine is the toy machine of
//! `toy.rs` with the registers `r4`, `r5`, `r8`-`r12` added, the three models are encoded into its
//! compiler specification (the Java encoder's form), and a signature is a list of data-types from
//! the factory. The one model entry that cannot be written yet is the join entry of `__model2`
//! (`<addr space="join" piece1="r10" piece2="r9"/>`): the packed decoder cannot read the join space
//! (task R1), so `__model2` here has no entry for an 8-byte value in two registers and
//! `funcproto_join` has no counterpart.

use slotmap::SlotMap;

use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::arch::Architecture;
use crate::decompiler::core::database::{category, Database, FuncId, Scope, ScopeId};
use crate::decompiler::core::fspec::proto_ids::ATTRIB_MODEL;
use crate::decompiler::core::fspec::*;
use crate::decompiler::core::space_manager::RegisterLookup;
use crate::decompiler::core::types::{EncodeContext, Metatype, NoPrototypes, TypeFactory, TypeId};
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::*;
use crate::program::model::pcode::packed::{PackedDecode, PackedEncode};

use super::toy::{a, build, pentry, reg_list, Enc, Loc, Toy, REG, STACK};
use super::{factory_for, struct_of, ty};

// ------------------------------------------------------------------------------------------
// The machine and its three models
// ------------------------------------------------------------------------------------------

/// A prototype of the C++ test: `extrapop="unknown" stackshift="4"`.
fn model(e: &mut Enc, name: &str, input: impl FnOnce(&mut Enc), pointermax: bool) {
    e.open_element(ELEM_PROTOTYPE).unwrap();
    e.write_string(ATTRIB_NAME, name).unwrap();
    e.write_string(ATTRIB_EXTRAPOP, "unknown").unwrap();
    e.write_signed_integer(ATTRIB_STACKSHIFT, 4).unwrap();
    e.open_element(ELEM_INPUT).unwrap();
    if pointermax {
        e.write_signed_integer(ATTRIB_POINTERMAX, 4).unwrap();
    }
    input(e);
    pentry(e, 1, 500, 4, None, None, Loc::Stack(0));
    e.close_element(ELEM_INPUT).unwrap();
    e.open_element(ELEM_OUTPUT).unwrap();
    pentry(e, 1, 4, 0, None, None, Loc::Reg("r12"));
    e.close_element(ELEM_OUTPUT).unwrap();
    reg_list(e, ELEM_UNAFFECTED, &["sp"]);
    reg_list(e, ELEM_KILLEDBYCALL, &["r12", "r11"]);
    e.close_element(ELEM_PROTOTYPE).unwrap();
}

fn generic(e: &mut Enc, regs: &[&'static str]) {
    for r in regs {
        pentry(e, 1, 4, 0, None, None, Loc::Reg(r));
    }
}

pub(crate) fn spec(e: &mut Enc) {
    e.open_element(ELEM_DEFAULT_PROTO).unwrap();
    model(e, "__model1", |e| generic(e, &["r12", "r11", "r10", "r9", "r8"]), true);
    e.close_element(ELEM_DEFAULT_PROTO).unwrap();
    model(
        e,
        "__model2",
        |e| {
            pentry(e, 1, 4, 0, Some("ptr"), None, Loc::Reg("r1"));
            pentry(e, 1, 4, 0, Some("ptr"), None, Loc::Reg("r2"));
            for r in ["r3", "r4", "r5"] {
                pentry(e, 1, 4, 0, Some("float"), Some("float"), Loc::Reg(r));
            }
            generic(e, &["r10", "r9", "r8"]);
        },
        false,
    );
    model(
        e,
        "__model3",
        |e| {
            for (f, g) in [("r3", "r10"), ("r4", "r9"), ("r5", "r8")] {
                e.open_element(ELEM_GROUP).unwrap();
                pentry(e, 1, 4, 0, Some("float"), Some("float"), Loc::Reg(f));
                pentry(e, 1, 4, 0, None, None, Loc::Reg(g));
                e.close_element(ELEM_GROUP).unwrap();
            }
        },
        false,
    );
    e.open_element(ELEM_MODELALIAS).unwrap();
    e.write_string(ATTRIB_NAME, "__thiscall").unwrap();
    e.write_string(ATTRIB_PARENT, "__model1").unwrap();
    e.close_element(ELEM_MODELALIAS).unwrap();
}

pub(crate) fn toy() -> Toy {
    build(false, false, spec)
}

/// An architecture with its data-types and symbol table.
pub(crate) struct World<'a> {
    pub(crate) arch: Architecture<'a>,
    pub(crate) db: Database,
    pub(crate) types: TypeFactory,
}

impl<'a> World<'a> {
    pub(crate) fn new(toy: &'a Toy) -> World<'a> {
        let arch = Architecture::from_program(toy).unwrap();
        let types = factory_for(&arch);
        World { arch, db: Database::new(false), types }
    }

    pub(crate) fn env(&mut self) -> ProtoEnvMut<'_, 'a> {
        ProtoEnvMut::new(&mut self.arch, &mut self.db, &mut self.types)
    }

    pub(crate) fn view(&self) -> ProtoEnv<'_, 'a> {
        ProtoEnv::new(&self.arch, &self.db, &self.types)
    }

    pub(crate) fn t(&self, name: &str) -> TypeId {
        ty(&self.types, name)
    }

    pub(crate) fn model(&self, name: &str) -> ModelId {
        self.arch.model_by_name(name).unwrap()
    }

    pub(crate) fn ptr(&mut self, to: TypeId) -> TypeId {
        self.types.get_type_pointer(4, to, 1).unwrap()
    }

    /// `out func(ins...)` under `model`.
    fn assign(&mut self, model: &str, out: TypeId, ins: &[TypeId]) -> Vec<ParameterPieces> {
        let id = self.model(model);
        let proto = pieces_of(Some(id), out, ins, &[]);
        let mut res = Vec::new();
        self.arch.assign_parameter_storage(id, &mut self.types, &proto, &mut res, false).unwrap();
        res
    }
}

pub(crate) fn pieces_of(model: Option<ModelId>, out: TypeId, ins: &[TypeId], names: &[&str]) -> PrototypePieces {
    PrototypePieces {
        model,
        name: "func".into(),
        outtype: out,
        intypes: ins.to_vec(),
        innames: (0..ins.len()).map(|i| names.get(i).copied().unwrap_or("").to_string()).collect(),
        first_var_arg_slot: -1,
    }
}

pub(crate) fn reg(toy: &Toy, name: &str) -> Address {
    toy.get_register(name).unwrap().addr()
}

fn is_reg(toy: &Toy, piece: &ParameterPieces, name: &str) -> bool {
    piece.addr == reg(toy, name)
}

pub(crate) fn stack(off: u64) -> Address {
    a(STACK, off)
}

fn name_of(w: &World<'_>, id: Option<TypeId>) -> String {
    w.types.get(id.unwrap()).name().to_string()
}

// ------------------------------------------------------------------------------------------
// testfuncproto.cc: storage assignment
// ------------------------------------------------------------------------------------------

#[test]
fn funcproto_register() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (void, int4) = (w.types.get_type_void().unwrap(), w.t("int4"));
    let res = w.assign("__model1", void, &[int4, int4]);
    assert_eq!(res.len(), 3);
    assert!(res[0].addr.is_invalid()); // Placeholder for void return value
    assert!(is_reg(&toy, &res[1], "r12"));
    assert!(is_reg(&toy, &res[2], "r11"));
}

#[test]
fn funcproto_smallregister() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, int2, ch) = (w.t("int4"), w.t("int2"), w.t("char"));
    let res = w.assign("__model1", int4, &[ch, int4, int2, int4]);
    assert_eq!(res.len(), 5);
    for (p, r, t) in [(0, "r12", "int4"), (1, "r12", "char"), (2, "r11", "int4"), (3, "r10", "int2"), (4, "r9", "int4")] {
        assert!(is_reg(&toy, &res[p], r), "piece {p}");
        assert_eq!(name_of(&w, res[p].ty), t);
    }
}

#[test]
fn funcproto_stackalign() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, int2, int1) = (w.t("int4"), w.t("int2"), w.t("int1"));
    let p = w.ptr(int1);
    let res = w.assign("__model1", int4, &[int4, int4, int4, int4, int4, int2, p]);
    assert_eq!(res.len(), 8);
    assert!(is_reg(&toy, &res[0], "r12")); // output register
    for (i, r) in ["r12", "r11", "r10", "r9", "r8"].iter().enumerate() {
        assert!(is_reg(&toy, &res[i + 1], r));
        assert_eq!(res[i + 1].ty, res[0].ty);
    }
    assert_eq!(res[6].addr, stack(0));
    assert_eq!(name_of(&w, res[6].ty), "int2");
    assert_eq!(res[7].addr, stack(4));
    assert_eq!(w.types.get(res[7].ty.unwrap()).metatype(), Metatype::Ptr);
}

#[test]
fn funcproto_pointeroverflow() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, int2, int8) = (w.t("int4"), w.t("int2"), w.t("int8"));
    let res = w.assign("__model1", int2, &[int4, int8, int4]);
    assert_eq!(res.len(), 4);
    assert!(is_reg(&toy, &res[0], "r12")); // output register
    assert_eq!(name_of(&w, res[0].ty), "int2");
    assert!(is_reg(&toy, &res[1], "r12"));
    assert!(is_reg(&toy, &res[2], "r11"));
    let pt = res[2].ty.unwrap();
    assert_eq!(w.types.get(pt).metatype(), Metatype::Ptr);
    assert_eq!(w.types.get(w.types.get(pt).as_pointer().unwrap().ptrto).name(), "int8");
    assert_eq!(res[2].flags, piece_flags::INDIRECTSTORAGE);
    assert!(is_reg(&toy, &res[3], "r10"));
    assert_eq!(name_of(&w, res[3].ty), "int4");
}

#[test]
fn funcproto_stackoverflow() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, int8, ch) = (w.t("int4"), w.t("int8"), w.t("char"));
    let res = w.assign("__model2", ch, &[int4, int8, int4]);
    assert_eq!(res.len(), 4);
    assert!(is_reg(&toy, &res[0], "r12"));
    assert_eq!(name_of(&w, res[0].ty), "char");
    assert!(is_reg(&toy, &res[1], "r10"));
    assert_eq!(res[2].addr, stack(0)); // Should overflow to stack
    assert_eq!(name_of(&w, res[2].ty), "int8");
    assert!(is_reg(&toy, &res[3], "r9")); // Should resume with next register
}

#[test]
fn funcproto_nojoin() {
    // the C++ test: int8 cannot use a join when r10 is already consumed, so it goes to the stack
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, int8) = (w.t("int4"), w.t("int8"));
    let res = w.assign("__model2", int4, &[int4, int8, int4]);
    assert_eq!(res.len(), 4);
    assert!(is_reg(&toy, &res[1], "r10")); // r10 consumed by first parameter
    assert_eq!(res[2].addr, stack(0)); // Big param must go to stack, can't use join
    assert_eq!(name_of(&w, res[2].ty), "int8");
    assert!(is_reg(&toy, &res[3], "r9")); // Next param can go back to register
}

#[test]
fn funcproto_floatreg() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (void, int4, float4) = (w.types.get_type_void().unwrap(), w.t("int4"), w.t("float4"));
    let res = w.assign("__model2", void, &[int4, float4, float4, int4, float4]);
    assert_eq!(res.len(), 6);
    assert!(res[0].addr.is_invalid());
    for (i, r) in [(1, "r10"), (2, "r3"), (3, "r4"), (4, "r9"), (5, "r5")] {
        assert!(is_reg(&toy, &res[i], r), "piece {i}");
    }
    for i in [2, 3, 5] {
        assert_eq!(name_of(&w, res[i].ty), "float4");
    }
}

#[test]
fn funcproto_floattogeneric() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, float4) = (w.t("int4"), w.t("float4"));
    let res = w.assign("__model2", float4, &[int4, float4, float4, float4, float4, float4]);
    assert_eq!(res.len(), 7);
    assert!(is_reg(&toy, &res[0], "r12"));
    // If float registers are exhausted, it should pick up with generic registers
    for (i, r) in [(1, "r10"), (2, "r3"), (3, "r4"), (4, "r5"), (5, "r9"), (6, "r8")] {
        assert!(is_reg(&toy, &res[i], r), "piece {i}");
    }
}

#[test]
fn funcproto_grouped() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, float4) = (w.t("int4"), w.t("float4"));
    let res = w.assign("__model3", float4, &[int4, float4, float4, int4, float4]);
    assert_eq!(res.len(), 6);
    assert!(is_reg(&toy, &res[0], "r12"));
    assert!(is_reg(&toy, &res[1], "r10"));
    assert!(is_reg(&toy, &res[2], "r4"));
    assert!(is_reg(&toy, &res[3], "r5"));
    assert_eq!(res[4].addr, stack(0));
    assert_eq!(name_of(&w, res[4].ty), "int4");
    assert_eq!(res[5].addr, stack(4));
    assert_eq!(name_of(&w, res[5].ty), "float4");
}

#[test]
fn funcproto_hiddenreturn() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, int8) = (w.t("int4"), w.t("int8"));
    let res = w.assign("__model1", int8, &[int4, int4]);
    assert_eq!(res.len(), 4);
    assert!(is_reg(&toy, &res[0], "r12")); // Pointer to actual return value
    let ptrto = |w: &World<'_>, p: &ParameterPieces| {
        let t = w.types.get(p.ty.unwrap());
        assert_eq!(t.metatype(), Metatype::Ptr);
        w.types.get(t.as_pointer().unwrap().ptrto).name().to_string()
    };
    assert_eq!(ptrto(&w, &res[0]), "int8");
    assert!(is_reg(&toy, &res[1], "r12")); // Hidden return value pointer
    assert_eq!(res[1].flags, piece_flags::HIDDENRETPARM);
    assert_eq!(ptrto(&w, &res[1]), "int8");
    assert!(is_reg(&toy, &res[2], "r11")); // First formal parameter pushed to second slot
    assert!(is_reg(&toy, &res[3], "r10"));
}

#[test]
fn funcproto_mixedmeta() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, float4, ch) = (w.t("int4"), w.t("float4"), w.t("char"));
    let (pc, pi) = (w.ptr(ch), w.ptr(int4));
    let res = w.assign("__model2", int4, &[pc, int4, float4, pi]);
    assert_eq!(res.len(), 5);
    for (i, r) in [(0, "r12"), (1, "r1"), (2, "r10"), (3, "r3"), (4, "r2")] {
        assert!(is_reg(&toy, &res[i], r), "piece {i}");
    }
    assert_eq!(w.types.get(res[1].ty.unwrap()).metatype(), Metatype::Ptr);
    assert_eq!(w.types.get(res[4].ty.unwrap()).metatype(), Metatype::Ptr);
}

// ------------------------------------------------------------------------------------------
// testfuncproto.cc: recovering a prototype from trials
// ------------------------------------------------------------------------------------------

fn register_active(w: &World<'_>, toy: &Toy, active: &mut ParamActive, nm: &str) {
    let v = toy.get_register(nm).unwrap();
    active.register_trial(w.arch.spaces(), v.addr(), v.size as i32);
    let n = active.num_trials();
    active.trial_mut(n - 1).mark_active();
}

fn stack_active(w: &World<'_>, active: &mut ParamActive, off: u64, sz: i32) {
    active.register_trial(w.arch.spaces(), stack(off), sz);
    let n = active.num_trials();
    active.trial_mut(n - 1).mark_active();
}

fn register_used(toy: &Toy, t: &ParamTrial, nm: &str) -> bool {
    let v = toy.get_register(nm).unwrap();
    t.is_used() && *t.address() == v.addr() && t.size() == v.size as i32
}

fn stack_used(t: &ParamTrial, off: u64, sz: i32) -> bool {
    t.is_used() && *t.address() == stack(off) && t.size() == sz
}

fn derive(w: &World<'_>, model: &str, active: &mut ParamActive) {
    w.arch.model(w.model(model)).derive_input_map(w.arch.spaces(), active).unwrap();
}

#[test]
fn funcproto_recoverbasic() {
    let toy = toy();
    let w = World::new(&toy);
    let mut active = ParamActive::new(false);
    for r in ["r11", "r10", "r12"] {
        register_active(&w, &toy, &mut active, r);
    }
    derive(&w, "__model1", &mut active);
    assert_eq!(active.num_trials(), 3);
    for (i, r) in ["r12", "r11", "r10"].iter().enumerate() {
        assert!(register_used(&toy, active.trial(i), r));
    }
}

#[test]
fn funcproto_recoversmallreg() {
    let toy = toy();
    let w = World::new(&toy);
    let mut active = ParamActive::new(false);
    for r in ["r11", "r12l", "r10l"] {
        register_active(&w, &toy, &mut active, r);
    }
    derive(&w, "__model1", &mut active);
    assert_eq!(active.num_trials(), 3);
    for (i, r) in ["r12l", "r11", "r10l"].iter().enumerate() {
        assert!(register_used(&toy, active.trial(i), r));
    }
}

#[test]
fn funcproto_recoverunrefregister() {
    let toy = toy();
    let w = World::new(&toy);
    let mut active = ParamActive::new(false);
    for r in ["r12", "r10"] {
        register_active(&w, &toy, &mut active, r);
    }
    derive(&w, "__model1", &mut active);
    assert_eq!(active.num_trials(), 3);
    assert!(register_used(&toy, active.trial(0), "r12"));
    assert!(register_used(&toy, active.trial(1), "r11"));
    assert!(active.trial(1).is_unref());
    assert!(register_used(&toy, active.trial(2), "r10"));
}

#[test]
fn funcproto_recoverholes() {
    let toy = toy();
    let w = World::new(&toy);
    let mut active = ParamActive::new(false);
    register_active(&w, &toy, &mut active, "r8");
    register_active(&w, &toy, &mut active, "r12");
    stack_active(&w, &mut active, 0, 4);
    derive(&w, "__model1", &mut active);
    assert_eq!(active.num_trials(), 6);
    assert!(register_used(&toy, active.trial(0), "r12"));
    for i in 1..=3 {
        assert!(!active.trial(i).is_used());
        assert!(active.trial(i).is_unref());
    }
    assert!(!active.trial(4).is_used());
    assert!(!active.trial(5).is_used());
}

#[test]
fn funcproto_recoverstack() {
    let toy = toy();
    let w = World::new(&toy);
    let mut active = ParamActive::new(false);
    register_active(&w, &toy, &mut active, "r10");
    stack_active(&w, &mut active, 0, 2);
    register_active(&w, &toy, &mut active, "r8");
    stack_active(&w, &mut active, 4, 4);
    register_active(&w, &toy, &mut active, "r9");
    derive(&w, "__model2", &mut active);
    assert_eq!(active.num_trials(), 10);
    for i in 0..5 {
        assert!(active.trial(i).is_unref());
        assert!(!active.trial(i).is_used());
    }
    assert!(register_used(&toy, active.trial(5), "r10"));
    assert!(register_used(&toy, active.trial(6), "r9"));
    assert!(register_used(&toy, active.trial(7), "r8"));
    assert!(stack_used(active.trial(8), 0, 2));
    assert!(stack_used(active.trial(9), 4, 4));
}

#[test]
fn funcproto_recoverunrefstack() {
    let toy = toy();
    let w = World::new(&toy);
    let mut active = ParamActive::new(false);
    stack_active(&w, &mut active, 4, 4);
    stack_active(&w, &mut active, 12, 4);
    for r in ["r8", "r9", "r10"] {
        register_active(&w, &toy, &mut active, r);
    }
    derive(&w, "__model2", &mut active);
    assert_eq!(active.num_trials(), 12);
    for i in 0..5 {
        assert!(active.trial(i).is_unref());
        assert!(!active.trial(i).is_used());
    }
    assert!(register_used(&toy, active.trial(5), "r10"));
    assert!(register_used(&toy, active.trial(6), "r9"));
    assert!(register_used(&toy, active.trial(7), "r8"));
    assert!(stack_used(active.trial(8), 0, 4));
    assert!(active.trial(8).is_unref());
    assert!(stack_used(active.trial(9), 4, 4));
    assert!(stack_used(active.trial(10), 8, 4));
    assert!(active.trial(10).is_unref());
    assert!(stack_used(active.trial(11), 12, 4));
}

#[test]
fn funcproto_recovergroups() {
    let toy = toy();
    let w = World::new(&toy);
    let mut active = ParamActive::new(false);
    for r in ["r3", "r5", "r9"] {
        register_active(&w, &toy, &mut active, r);
    }
    derive(&w, "__model3", &mut active);
    assert_eq!(active.num_trials(), 3);
    assert!(register_used(&toy, active.trial(0), "r3"));
    assert!(register_used(&toy, active.trial(1), "r9"));
    assert!(register_used(&toy, active.trial(2), "r5"));
}

#[test]
fn funcproto_recoverfloat() {
    let toy = toy();
    let w = World::new(&toy);
    let mut active = ParamActive::new(false);
    for r in ["r10", "r5", "r3"] {
        register_active(&w, &toy, &mut active, r);
    }
    derive(&w, "__model2", &mut active);
    assert_eq!(active.num_trials(), 6);
    for i in 0..2 {
        assert!(active.trial(i).is_unref());
        assert!(!active.trial(i).is_used());
    }
    for (i, r) in [(2, "r3"), (3, "r4"), (4, "r5"), (5, "r10")] {
        assert!(register_used(&toy, active.trial(i), r), "trial {i}");
    }
}

#[test]
fn funcproto_recovermixedmeta() {
    let toy = toy();
    let w = World::new(&toy);
    let mut active = ParamActive::new(false);
    for r in ["r10", "r4", "r1"] {
        register_active(&w, &toy, &mut active, r);
    }
    derive(&w, "__model2", &mut active);
    assert_eq!(active.num_trials(), 6);
    assert!(register_used(&toy, active.trial(0), "r1"));
    assert!(active.trial(1).is_unref());
    assert!(!active.trial(1).is_used());
    assert!(register_used(&toy, active.trial(2), "r3"));
    assert!(register_used(&toy, active.trial(3), "r4"));
    assert!(active.trial(4).is_unref());
    assert!(!active.trial(4).is_used());
    assert!(register_used(&toy, active.trial(5), "r10"));
}

// ------------------------------------------------------------------------------------------
// ParameterBasic
// ------------------------------------------------------------------------------------------

#[test]
fn parameter_basic_locks_and_size_lock() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, unk4, int2) = (w.t("int4"), w.t("xunknown4"), w.t("int2"));
    let mut p = ParameterBasic::new("a", reg(&toy, "r12"), int4, 0);
    assert_eq!(p.size(&w.types), 4);
    assert!(!p.is_type_locked() && !p.is_name_locked() && !p.is_name_undefined());
    p.set_type_lock(true, &w.types);
    assert!(p.is_type_locked());
    assert!(!p.is_size_type_locked(), "only an unknown data-type is size locked");
    p.set_type_lock(false, &w.types);
    assert!(!p.is_type_locked());
    p.set_name_lock(true);
    p.set_this_pointer(true);
    assert!(p.is_name_locked() && p.is_this_pointer());
    p.set_name_lock(false);
    p.set_this_pointer(false);
    assert_eq!(p.flags(), 0);

    // an unknown data-type is size locked with its type lock, and can be overridden by a type of
    // the same size, then reset
    let mut u = ParameterBasic::new("", reg(&toy, "r11"), unk4, 0);
    assert!(u.is_name_undefined());
    assert!(u.override_size_lock_type(int4, &w.types).is_err(), "not size locked yet");
    u.set_type_lock(true, &w.types);
    assert!(u.is_type_locked() && u.is_size_type_locked());
    assert!(u.override_size_lock_type(int2, &w.types).unwrap_err().to_string().contains("different type size"));
    u.override_size_lock_type(int4, &w.types).unwrap();
    assert_eq!(u.ty(), int4);
    u.reset_size_lock_type(&mut w.types).unwrap();
    assert_eq!(w.types.get(u.ty()).metatype(), Metatype::Unknown);
    assert_eq!(u.size(&w.types), 4);
    u.set_type_lock(false, &w.types);
    assert!(!u.is_size_type_locked());

    let v = ParameterBasic::void(unk4);
    assert!(v.address().is_invalid() && v.name().is_empty());
    let pv = ProtoParameter::Basic(&v);
    assert!(pv.symbol().unwrap_err().to_string().contains("not a real symbol"));
}

// ------------------------------------------------------------------------------------------
// FuncProto over an internal store
// ------------------------------------------------------------------------------------------

/// A prototype `out name(ins...)` under `model`, locked as `setPieces` does.
pub(crate) fn proto_with(w: &mut World<'_>, model: &str, out: TypeId, ins: &[TypeId], names: &[&str]) -> FuncProto {
    let id = w.model(model);
    let void = w.types.get_type_void().unwrap();
    let mut fp = FuncProto::new();
    fp.set_internal(id, void, &w.arch);
    fp.set_pieces(&pieces_of(Some(id), out, ins, names), &mut w.env()).unwrap();
    fp
}

#[test]
fn set_pieces_locks_everything() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, int2) = (w.t("int4"), w.t("int2"));
    let fp = proto_with(&mut w, "__model1", int4, &[int4, int2], &["a", "b"]);
    let v = w.view();
    assert!(fp.has_model() && fp.has_matching_model(Some(w.model("__model1"))));
    assert_eq!(fp.model_name(&v), Some("__model1"));
    assert_eq!(fp.num_params(&w.db), 2);
    let (p0, p1) = (fp.param(0, &v).unwrap(), fp.param(1, &v).unwrap());
    assert_eq!(p0.name(v.params()), "a");
    assert_eq!(p0.address(v.params()), reg(&toy, "r12"));
    assert_eq!(p0.ty(v.params()), int4);
    assert_eq!(p1.address(v.params()), reg(&toy, "r11"));
    assert_eq!(p1.size(v.params()), 2);
    assert!(p0.is_type_locked(v.params()) && p1.is_type_locked(v.params()));
    assert!(fp.is_input_locked(&v) && fp.is_output_locked(&v) && fp.is_model_locked());
    let out = fp.output().unwrap();
    assert_eq!(out.address(v.params()), reg(&toy, "r12"));
    assert_eq!(fp.output_type(), Some(int4));
    assert!(fp.param(2, &v).is_none());
    // the model's extrapop is unknown, and the model is not __thiscall
    assert_eq!(fp.extra_pop(), EXTRAPOP_UNKNOWN);
    assert!(!fp.has_this_pointer());
    // the pieces come back
    let p = fp.pieces(&v).unwrap();
    assert_eq!(p.outtype, int4);
    assert_eq!(p.intypes, [int4, int2]);
    assert_eq!(p.innames, ["a", "b"]);
    assert_eq!(p.first_var_arg_slot, -1);
    assert_eq!(p.model, Some(w.model("__model1")));
    // summary for the data-type layer
    let s = fp.summary(&v);
    assert_eq!(s.model_name.as_deref(), Some("__model1"));
    assert_eq!((s.params, s.output), (vec![int4, int2], Some(int4)));
}

#[test]
fn locks_toggle_and_clear() {
    let toy = toy();
    let mut w = World::new(&toy);
    let int4 = w.t("int4");
    let mut fp = proto_with(&mut w, "__model1", int4, &[int4, int4], &["a", "b"]);
    fp.set_input_lock(false, &mut w.env());
    assert!(!fp.is_input_locked(&w.view()));
    assert!(fp.is_output_locked(&w.view()), "the output lock is separate");
    // clearing an unlocked input removes the parameters; a locked output stays
    fp.clear_unlocked_input(&mut w.env());
    assert_eq!(fp.num_params(&w.db), 0);
    fp.clear_unlocked_output(&mut w.env()).unwrap();
    assert_eq!(fp.output_type(), Some(int4), "locked output is kept");
    fp.set_output_lock(false, &mut w.env());
    fp.set_return_bytes_consumed(2);
    assert_eq!(fp.return_bytes_consumed(), 2);
    fp.clear_unlocked_output(&mut w.env()).unwrap();
    assert_eq!(w.types.get(fp.output_type().unwrap()).metatype(), Metatype::Void);
    assert_eq!(fp.return_bytes_consumed(), 0);
    // no parameters: the lock is the void-input lock
    fp.set_input_lock(true, &mut w.env());
    assert!(fp.is_input_locked(&w.view()) && fp.flags() & proto_flags::VOIDINPUTLOCK != 0);
    fp.clear_input(&mut w.env());
    assert!(!fp.is_input_locked(&w.view()));
}

#[test]
fn bytes_consumed_only_shrinks() {
    let mut fp = FuncProto::new();
    assert!(!fp.set_return_bytes_consumed(0));
    assert!(fp.set_return_bytes_consumed(4));
    assert!(!fp.set_return_bytes_consumed(8));
    assert!(fp.set_return_bytes_consumed(2));
    assert_eq!(fp.return_bytes_consumed(), 2);
}

#[test]
fn flags_and_injection() {
    let mut fp = FuncProto::new();
    assert_eq!(fp.inject_id(), -1);
    fp.set_inject_id(3);
    assert!(fp.is_inline() && fp.inject_id() == 3);
    fp.set_inject_id(-1);
    assert!(!fp.is_inline() && fp.inject_id() == -1);
    fp.set_inline(true);
    fp.set_no_return(true);
    fp.set_constructor(true);
    fp.set_destructor(true);
    fp.set_dotdotdot(true);
    fp.set_override(true);
    fp.set_input_errors(true);
    fp.set_output_errors(true);
    fp.set_model_lock(true);
    assert!(fp.is_inline() && fp.is_no_return() && fp.is_constructor() && fp.is_destructor());
    assert!(fp.is_dotdotdot() && fp.is_override() && fp.has_input_errors() && fp.has_output_errors());
    // errors, inline and lock are not comparable properties
    assert_eq!(fp.comparable_flags(), proto_flags::DOTDOTDOT | proto_flags::IS_CONSTRUCTOR | proto_flags::IS_DESTRUCTOR);
    // copyFlowEffects copies only inline and noreturn, and the injection
    let mut other = FuncProto::new();
    other.set_constructor(true);
    other.copy_flow_effects(&fp);
    assert!(other.is_inline() && other.is_no_return() && other.is_constructor() && !other.is_destructor());
    other.set_no_return(false);
    fp.set_inject_id(5);
    other.copy_flow_effects(&fp);
    assert!(other.is_no_return() && other.inject_id() == 5);
}

#[test]
fn this_pointer_is_marked_and_stored() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, int8, void) = (w.t("int4"), w.t("int8"), w.types.get_type_void().unwrap());
    let ptr = w.ptr(int4);
    let fp = proto_with(&mut w, "__thiscall", void, &[ptr, int4], &["self", "x"]);
    let v = w.view();
    assert!(fp.has_this_pointer(), "the model has a this pointer");
    assert!(fp.param(0, &v).unwrap().is_this_pointer(v.params()));
    assert!(!fp.param(1, &v).unwrap().is_this_pointer(v.params()));
    assert_eq!(fp.extra_pop(), EXTRAPOP_UNKNOWN);
    // with a hidden return pointer the this pointer is the second parameter
    let fp = proto_with(&mut w, "__thiscall", int8, &[ptr, int4], &["self", "x"]);
    let v = w.view();
    assert!(fp.param(0, &v).unwrap().is_hidden_return(v.params()));
    assert!(fp.param(1, &v).unwrap().is_this_pointer(v.params()));
    // the storage of the this pointer of a prototype that is not locked in
    let blank = {
        let id = w.model("__thiscall");
        let void = w.types.get_type_void().unwrap();
        let mut f = FuncProto::new();
        f.set_internal(id, void, &w.arch);
        f
    };
    assert_eq!(blank.this_pointer_storage(ptr, &mut w.env()).unwrap(), reg(&toy, "r12"));
    // a model without a this pointer has no such storage
    let std = proto_with(&mut w, "__model1", void, &[], &[]);
    assert!(std.this_pointer_storage(ptr, &mut w.env()).unwrap().is_invalid());
}

#[test]
fn update_all_types_records_unassignable_storage() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, void) = (w.t("int4"), w.types.get_type_void().unwrap());
    let mut fp = proto_with(&mut w, "__model3", void, &[], &[]);
    assert!(!fp.has_input_errors());
    // __model3 has no entry for an 8-byte value that fits no register and a stack of 500 bytes:
    // it does; so use a structure too big for anything to provoke the error
    let huge = {
        let fields: Vec<(String, TypeId)> = (0..130).map(|i| (format!("f{i}"), int4)).collect();
        let list: Vec<(&str, TypeId)> = fields.iter().map(|(n, t)| (n.as_str(), *t)).collect();
        struct_of(&mut w.types, "huge", &list)
    };
    let id = w.model("__model3");
    fp.update_all_types(&pieces_of(Some(id), void, &[huge], &["h"]), &mut w.env()).unwrap();
    assert!(fp.has_input_errors());
    assert_eq!(fp.num_params(&w.db), 0, "nothing is set after the error");
}

#[test]
fn param_shift_prepends_unknown_parameters() {
    let toy = toy();
    let mut w = World::new(&toy);
    let int4 = w.t("int4");
    let mut fp = proto_with(&mut w, "__model1", int4, &[int4, int4], &["a", "b"]);
    fp.param_shift(2, &mut w.env()).unwrap();
    let v = w.view();
    assert_eq!(fp.num_params(&w.db), 4);
    let names: Vec<&str> = (0..4).map(|i| fp.param(i, &v).unwrap().name(v.params())).collect();
    assert_eq!(names, ["", "", "a", "b"]);
    let addrs: Vec<Address> = (0..4).map(|i| fp.param(i, &v).unwrap().address(v.params())).collect();
    assert_eq!(addrs, [reg(&toy, "r12"), reg(&toy, "r11"), reg(&toy, "r10"), reg(&toy, "r9")]);
    assert_eq!(w.types.get(fp.param(0, &v).unwrap().ty(v.params())).metatype(), Metatype::Unknown);
    assert!(fp.is_input_locked(&v) && !fp.is_dotdotdot());
    assert!(matches!(fp.store(), Some(ProtoStore::Internal(_))));

    // an unlocked prototype only gets the extra parameters, and becomes varargs
    let mut fp = proto_with(&mut w, "__model1", int4, &[int4], &["a"]);
    fp.set_input_lock(false, &mut w.env());
    fp.set_output_lock(false, &mut w.env());
    fp.param_shift(1, &mut w.env()).unwrap();
    assert_eq!(fp.num_params(&w.db), 1);
    assert!(fp.is_dotdotdot());
    // no model, no shift
    let mut bare = FuncProto::new();
    assert!(bare.param_shift(1, &mut w.env()).is_err());
}

#[test]
fn custom_storage_replaces_the_models_addresses_and_keeps_names_and_types() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, float4) = (w.t("int4"), w.t("float4"));
    let mut fp = proto_with(&mut w, "__model1", int4, &[int4, float4], &["a", "b"]);
    assert!(!fp.has_custom_storage());
    let model_inputs: Vec<Address> = {
        let v = w.view();
        (0..2).map(|i| fp.param(i, &v).unwrap().address(v.params())).collect()
    };
    let model_output = fp.output().unwrap().address(w.view().params());

    // the storage the model assigned is not custom
    assert!(!fp.set_custom_storage(Some(model_output), &model_inputs, &mut w.env()).unwrap());
    assert!(!fp.has_custom_storage());
    // a different number of inputs is not this prototype's storage
    assert!(!fp.set_custom_storage(None, &model_inputs[..1], &mut w.env()).unwrap());

    // the parameters in other registers: the addresses change, the names and data-types stay
    let (r3, r4, r5) = (reg(&toy, "r3"), reg(&toy, "r4"), reg(&toy, "r5"));
    assert!(fp.set_custom_storage(Some(r5), &[r3, r4], &mut w.env()).unwrap());
    assert!(fp.has_custom_storage());
    let v = w.view();
    let got: Vec<(String, Address, TypeId)> = (0..2)
        .map(|i| {
            let p = fp.param(i, &v).unwrap();
            (p.name(v.params()).to_string(), p.address(v.params()), p.ty(v.params()))
        })
        .collect();
    assert_eq!(got, [("a".to_string(), r3, int4), ("b".to_string(), r4, float4)]);
    let out = fp.output().unwrap();
    assert_eq!((out.address(v.params()), out.ty(v.params())), (r5, int4));

    // a void return keeps no storage even when the program records some
    let void = w.types.get_type_void().unwrap();
    let mut nv = proto_with(&mut w, "__model1", void, &[int4], &["a"]);
    assert!(nv.set_custom_storage(Some(r5), &[r3], &mut w.env()).unwrap());
    assert!(nv.output().unwrap().address(w.view().params()).is_invalid());
}

#[test]
fn a_float_extension_parameter_can_be_given_its_register() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, float4) = (w.t("int4"), w.t("float4"));
    let mut fp = proto_with(&mut w, "__model1", int4, &[int4, float4], &["a", "b"]);
    let r4 = reg(&toy, "r4");
    // a plain address is left alone
    assert!(!fp.unjoin_float_extensions(&|_| true, &mut w.env()).unwrap());
    // `b` at an 8-byte register holding a 4-byte value is a float extension: a join of that register
    let join = w.arch.spaces_mut().construct_float_extension_address(&r4, 8, 4).unwrap();
    let model_a = fp.param(0, &w.view()).unwrap().address(w.view().params());
    assert!(fp.set_custom_storage(None, &[model_a, join], &mut w.env()).unwrap());
    assert_eq!(fp.param(1, &w.view()).unwrap().address(w.view().params()), join);
    // only the wanted parameters are given the register
    assert!(!fp.unjoin_float_extensions(&|i| i == 0, &mut w.env()).unwrap());
    assert!(fp.unjoin_float_extensions(&|i| i == 1, &mut w.env()).unwrap());
    let v = w.view();
    assert_eq!(fp.param(1, &v).unwrap().address(v.params()), r4);
    assert_eq!(fp.param(0, &v).unwrap().address(v.params()), model_a);
}

#[test]
fn custom_storage_larger_than_a_float_type_is_a_float_extension() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, float4) = (w.t("int4"), w.t("float4"));
    let mut fp = proto_with(&mut w, "__model1", int4, &[int4, float4], &["a", "b"]);
    let (r3, r4) = (reg(&toy, "r3"), reg(&toy, "r4"));
    // `MappedEntry.encode`: `b` is stored in an 8-byte register but its type is 4 bytes, so it is sent with a logical
    // size: the join of that register. `a` is an integer and keeps the plain address whatever the storage size says
    assert!(fp.set_custom_storage_sized(None, &[r3, r4], &[Some(8), Some(8)], &mut w.env()).unwrap());
    let v = w.view();
    assert_eq!(fp.param(0, &v).unwrap().address(v.params()), r3);
    let b = fp.param(1, &v).unwrap().address(v.params());
    assert!(b.is_join(w.arch.spaces()));
    let record = w.arch.spaces().find_join(b.offset).unwrap();
    assert!(record.is_float_extension());
    assert_eq!(record.piece(0).addr(), r4);
    // a storage of the type's own size, or a parameter the caller leaves out (a typedef), is not extended
    let mut same = proto_with(&mut w, "__model1", int4, &[int4, float4], &["a", "b"]);
    assert!(same.set_custom_storage_sized(None, &[r3, r4], &[None, Some(4)], &mut w.env()).unwrap());
    let v = w.view();
    assert_eq!(same.param(1, &v).unwrap().address(v.params()), r4);
    let mut typedef = proto_with(&mut w, "__model1", int4, &[int4, float4], &["a", "b"]);
    assert!(typedef.set_custom_storage_sized(None, &[r3, r4], &[None, None], &mut w.env()).unwrap());
    let v = w.view();
    assert_eq!(typedef.param(1, &v).unwrap().address(v.params()), r4);
}

#[test]
fn a_join_inside_a_larger_register_is_merged_as_the_client_stores_it() {
    let toy = toy();
    let mut w = World::new(&toy);
    let int4 = w.t("int4");
    let mut fp = proto_with(&mut w, "__model1", int4, &[int4, int4], &["a", "b"]);
    // nothing joined: nothing to merge (a void function's output has no address at all)
    assert!(!fp.merge_joins_as_client(&mut w.env()).unwrap());
    let void = w.types.get_type_void().unwrap();
    let mut no_output = proto_with(&mut w, "__model1", void, &[], &[]);
    assert!(!no_output.merge_joins_as_client(&mut w.env()).unwrap());
    // `a` in two 2-byte pieces at the start of the 8-byte `f0`, `b` in two pieces of different registers
    let f0 = reg(&toy, "f0");
    let halves = [VarnodeData::new(REG, f0.offset + 2, 2), VarnodeData::new(REG, f0.offset, 2)];
    let apart = [VarnodeData::new(REG, reg(&toy, "r0").offset, 2), VarnodeData::new(REG, reg(&toy, "r2").offset, 2)];
    let (join_a, join_b) = {
        let spaces = w.arch.spaces_mut();
        (spaces.find_add_join(&halves, 0).unwrap().unified().addr(), spaces.find_add_join(&apart, 0).unwrap().unified().addr())
    };
    assert!(fp.set_custom_storage(None, &[join_a, join_b], &mut w.env()).unwrap());
    // `Language.getRegister(f0, 4)` finds `f0`, so the client stores `a` at `f0`; the decompiler's own merge would
    // not (no 4-byte register is there). `b` stays a join
    assert!(fp.merge_joins_as_client(&mut w.env()).unwrap());
    let v = w.view();
    assert_eq!(fp.param(0, &v).unwrap().address(v.params()), f0);
    assert_eq!(fp.param(1, &v).unwrap().address(v.params()), join_b);
    assert!(!fp.merge_joins_as_client(&mut w.env()).unwrap());
}

#[test]
fn the_hidden_return_pointer_can_be_renamed() {
    let toy = toy();
    let mut w = World::new(&toy);
    let int4 = w.t("int4");
    let mut fp = proto_with(&mut w, "__model1", int4, &[int4], &["a"]);
    // no hidden return pointer: nothing to rename
    assert!(!fp.rename_hidden_return("__return_storage_ptr__", &mut w.env()).unwrap());
}

#[test]
fn storage_queries_follow_locked_parameters_then_the_model() {
    let toy = toy();
    let mut w = World::new(&toy);
    let int4 = w.t("int4");
    let mut fp = proto_with(&mut w, "__model1", int4, &[int4, int4], &["a", "b"]);
    let v = w.view();
    let (r12, r11, r8) = (reg(&toy, "r12"), reg(&toy, "r11"), reg(&toy, "r8"));
    // locked inputs: only the parameters count
    assert_eq!(fp.characterize_as_input_param(&r12, 4, &v), Containment::ContainsJustified);
    assert_eq!(fp.characterize_as_input_param(&r12, 2, &v), Containment::ContainsJustified);
    assert_eq!(fp.characterize_as_input_param(&a(REG, r12.offset + 2), 2, &v), Containment::ContainsUnjustified);
    assert_eq!(fp.characterize_as_input_param(&a(REG, r12.offset), 8, &v), Containment::ContainedBy);
    assert_eq!(fp.characterize_as_input_param(&r8, 4, &v), Containment::None, "r8 is a model entry but not a parameter");
    assert!(fp.possible_input_param(&r11, 4, &v) && !fp.possible_input_param(&r8, 4, &v));
    assert!(fp.unjustified_input_param(&a(REG, r12.offset + 2), 2, &v).is_some_and(|d| d.offset == r12.offset && d.size == 4));
    assert!(fp.unjustified_input_param(&r12, 2, &v).is_none());
    // both parameters lie in the range; the first of equal size wins
    let big = fp.biggest_contained_input_param(&a(REG, r11.offset), 8, &v).unwrap();
    assert_eq!((big.offset, big.size), (r12.offset, 4));
    assert!(fp.biggest_contained_input_param(&r8, 4, &v).is_none());
    // locked output
    assert_eq!(fp.characterize_as_output(&r12, 4, &v), Containment::ContainsJustified);
    assert_eq!(fp.characterize_as_output(&a(REG, r12.offset + 1), 1, &v), Containment::ContainsUnjustified);
    assert_eq!(fp.characterize_as_output(&r11, 4, &v), Containment::None);
    assert!(fp.possible_output_param(&r12, 4, &v) && !fp.possible_output_param(&r11, 4, &v));
    assert_eq!(fp.biggest_contained_output(&a(REG, r12.offset), 16, &v).map(|d| d.size), Some(4));
    // a varargs prototype goes straight to the model
    fp.set_dotdotdot(true);
    let v = w.view();
    assert_eq!(fp.characterize_as_input_param(&r8, 4, &v), Containment::ContainsJustified);
    assert!(fp.possible_input_param(&r8, 4, &v));
    // an unlocked void output is the model's
    let void = w.types.get_type_void().unwrap();
    let mut open = proto_with(&mut w, "__model1", void, &[], &[]);
    open.set_input_lock(false, &mut w.env());
    open.set_output_lock(false, &mut w.env());
    let v = w.view();
    assert_eq!(open.characterize_as_output(&r12, 4, &v), Containment::ContainsJustified);
    assert!(open.possible_output_param(&r12, 4, &v));
    assert_eq!(open.characterize_as_input_param(&r11, 4, &v), Containment::ContainsJustified);
    // a locked void output has no storage
    let locked_void = proto_with(&mut w, "__model1", void, &[], &[]);
    let v = w.view();
    assert_eq!(locked_void.characterize_as_output(&r12, 4, &v), Containment::None);
    assert!(!locked_void.possible_output_param(&r12, 4, &v));
    assert!(locked_void.biggest_contained_output(&r12, 4, &v).is_none());
    // void input lock: nothing is an input
    assert_eq!(locked_void.characterize_as_input_param(&r12, 4, &v), Containment::None);
    assert!(!locked_void.possible_input_param(&r12, 4, &v));
}

#[test]
fn effects_come_from_the_model_unless_overridden() {
    let toy = toy();
    let mut w = World::new(&toy);
    let int4 = w.t("int4");
    let fp = proto_with(&mut w, "__model1", int4, &[], &[]);
    let v = w.view();
    let (r11, r8, sp) = (reg(&toy, "r11"), reg(&toy, "r8"), reg(&toy, "sp"));
    assert_eq!(fp.has_effect(&r11, 4, &v), EffectKind::KilledByCall);
    assert_eq!(fp.has_effect(&sp, 4, &v), EffectKind::Unaffected);
    assert_eq!(fp.has_effect(&r8, 4, &v), EffectKind::Unknown);
    assert_eq!(fp.effects(&v).len(), v.arch.model(w.model("__model1")).effects().len());
    assert!(fp.likely_trash(&v).is_empty());
}

// ------------------------------------------------------------------------------------------
// Marshalling
// ------------------------------------------------------------------------------------------

pub(crate) fn encode_proto(w: &World<'_>, fp: &FuncProto, fixups: &Vec<String>) -> Vec<u8> {
    let mut e = PackedEncode::new(Vec::new());
    fp.encode(&mut e, &w.view(), &NoPrototypes, fixups).unwrap();
    e.into_inner()
}

pub(crate) fn decoder<'a>(w: &World<'a>, bytes: Vec<u8>) -> PackedDecode {
    PackedDecode::new(w.arch.spaces().marshal_factory_with_stack(), bytes)
}

/// A `<prototype>` with the given pieces written by hand, so that overrides can be given.
pub(crate) fn proto_doc(w: &World<'_>, toy: &Toy, extra: impl FnOnce(&mut Enc)) -> Vec<u8> {
    let int4 = w.t("int4");
    let mut e = PackedEncode::new(Vec::new());
    e.open_element(ELEM_PROTOTYPE).unwrap();
    e.write_string(ATTRIB_MODEL, "__model1").unwrap();
    e.write_signed_integer(ATTRIB_EXTRAPOP, 4).unwrap();
    e.open_element(ELEM_RETURNSYM).unwrap();
    reg(toy, "r12").encode_with_size(&mut e, w.arch.spaces(), 4).unwrap();
    w.types.encode_ref(int4, &mut e, &EncodeContext { spaces: w.arch.spaces(), protos: &NoPrototypes }).unwrap();
    e.close_element(ELEM_RETURNSYM).unwrap();
    extra(&mut e);
    e.close_element(ELEM_PROTOTYPE).unwrap();
    e.into_inner()
}

#[test]
fn encode_and_decode_an_internal_prototype() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, int2) = (w.t("int4"), w.t("int2"));
    let ptr = w.ptr(int4);
    let mut fp = proto_with(&mut w, "__model1", int4, &[int4, ptr, int2], &["a", "b", ""]);
    fp.set_no_return(true);
    fp.set_extra_pop(8);
    let fixups: Vec<String> = vec!["fix0".into(), "fix1".into()];
    fp.set_inject_id(1);
    let bytes = encode_proto(&w, &fp, &fixups);

    let mut back = {
        let void = w.types.get_type_void().unwrap();
        let mut b = FuncProto::new();
        b.set_internal(w.model("__model1"), void, &w.arch);
        b
    };
    let dec = decoder(&w, bytes.clone());
    back.decode(&dec, &mut w.env(), &mut NoPrototypes, &fixups).unwrap();
    let v = w.view();
    assert_eq!(back.model_name(&v), Some("__model1"));
    assert_eq!(back.extra_pop(), 8);
    assert!(back.is_no_return() && back.is_inline() && back.inject_id() == 1);
    assert!(back.is_input_locked(&v) && back.is_output_locked(&v) && back.is_model_locked());
    assert_eq!(back.num_params(&w.db), 3);
    for i in 0..3 {
        let (p, q) = (fp.param(i, &v).unwrap(), back.param(i, &v).unwrap());
        assert_eq!(p.name(v.params()), q.name(v.params()));
        assert_eq!(p.ty(v.params()), q.ty(v.params()));
        assert_eq!(p.address(v.params()), q.address(v.params()));
        assert_eq!(p.is_type_locked(v.params()), q.is_type_locked(v.params()));
    }
    assert!(back.output().unwrap().same_storage_and_type(&fp.output().unwrap(), v.params()));
    assert!(back.is_compatible(&fp, &v));
    // the encoding is stable
    assert_eq!(encode_proto(&w, &back, &fixups), bytes);
}

#[test]
fn decode_assigns_storage_to_internal_parameters_without_addresses() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, int2) = (w.t("int4"), w.t("int2"));
    let fixups: Vec<String> = Vec::new();
    // an <internallist> whose parameters have no storage: the model decides
    let bytes = {
        let void = w.types.get_type_void().unwrap();
        let ctx = EncodeContext { spaces: w.arch.spaces(), protos: &NoPrototypes };
        let mut e = PackedEncode::new(Vec::new());
        e.open_element(ELEM_PROTOTYPE).unwrap();
        e.write_string(ATTRIB_MODEL, "__model1").unwrap();
        e.open_element(ELEM_RETURNSYM).unwrap();
        Address::invalid().encode_with_size(&mut e, w.arch.spaces(), 0).unwrap();
        w.types.encode_ref(void, &mut e, &ctx).unwrap();
        e.close_element(ELEM_RETURNSYM).unwrap();
        e.open_element(ELEM_INTERNALLIST).unwrap();
        for (nm, t) in [("x", int4), ("y", int2)] {
            e.open_element(ELEM_PARAM).unwrap();
            e.write_string(ATTRIB_NAME, nm).unwrap();
            e.write_bool(ATTRIB_TYPELOCK, true).unwrap();
            Address::invalid().encode(&mut e, w.arch.spaces()).unwrap();
            w.types.encode_ref(t, &mut e, &ctx).unwrap();
            e.close_element(ELEM_PARAM).unwrap();
        }
        e.close_element(ELEM_INTERNALLIST).unwrap();
        e.close_element(ELEM_PROTOTYPE).unwrap();
        e.into_inner()
    };
    let mut fp = {
        let void = w.types.get_type_void().unwrap();
        let mut b = FuncProto::new();
        b.set_internal(w.model("__model1"), void, &w.arch);
        b
    };
    let dec = decoder(&w, bytes);
    fp.decode(&dec, &mut w.env(), &mut NoPrototypes, &fixups).unwrap();
    let v = w.view();
    assert_eq!(fp.num_params(&w.db), 2);
    let (x, y) = (fp.param(0, &v).unwrap(), fp.param(1, &v).unwrap());
    assert_eq!((x.name(v.params()), x.address(v.params())), ("x", reg(&toy, "r12")));
    assert_eq!((y.name(v.params()), y.address(v.params())), ("y", reg(&toy, "r11")));
    assert!(x.is_type_locked(v.params()) && y.is_type_locked(v.params()));
    assert!(fp.is_input_locked(&v) && fp.is_model_locked(), "locked input locks the model");
}

#[test]
fn decode_merges_effect_and_trash_overrides_with_the_model() {
    let toy = toy();
    let mut w = World::new(&toy);
    let r8 = reg(&toy, "r8");
    let (r11, sp) = (reg(&toy, "r11"), reg(&toy, "sp"));
    let bytes = {
        let w = &w;
        proto_doc(w, &toy, |e| {
            // r8 is not killed by the model: killed here; r11 is killed by the model: unaffected here
            e.open_element(ELEM_UNAFFECTED).unwrap();
            r11.encode_with_size(e, w.arch.spaces(), 4).unwrap();
            e.close_element(ELEM_UNAFFECTED).unwrap();
            e.open_element(ELEM_KILLEDBYCALL).unwrap();
            r8.encode_with_size(e, w.arch.spaces(), 4).unwrap();
            e.close_element(ELEM_KILLEDBYCALL).unwrap();
            e.open_element(ELEM_LIKELYTRASH).unwrap();
            e.open_element(ELEM_ADDR).unwrap();
            w.arch.spaces().encode_attributes(e, r8.space, r8.offset, Some(4)).unwrap();
            e.close_element(ELEM_ADDR).unwrap();
            e.close_element(ELEM_LIKELYTRASH).unwrap();
        })
    };
    let void = w.types.get_type_void().unwrap();
    let mut fp = FuncProto::new();
    fp.set_internal(w.model("__model1"), void, &w.arch);
    let fixups: Vec<String> = Vec::new();
    let dec = decoder(&w, bytes);
    fp.decode(&dec, &mut w.env(), &mut NoPrototypes, &fixups).unwrap();
    let v = w.view();
    assert_eq!(fp.has_effect(&r11, 4, &v), EffectKind::Unaffected, "the override replaces the model's record");
    assert_eq!(fp.has_effect(&r8, 4, &v), EffectKind::KilledByCall, "a new record is added");
    assert_eq!(fp.has_effect(&sp, 4, &v), EffectKind::Unaffected, "the model's other records are kept");
    assert!(fp.has_effect(&reg(&toy, "r12"), 4, &v) == EffectKind::KilledByCall);
    assert!(fp.effects(&v).windows(2).all(|p| EffectRecord::less_by_address(&p[0], &p[1])), "sorted by address");
    assert_eq!(fp.likely_trash(&v).len(), 1);

    // encoding writes just the overrides, and they decode to the same lists
    let bytes = encode_proto(&w, &fp, &fixups);
    let mut again = FuncProto::new();
    again.set_internal(w.model("__model1"), void, &w.arch);
    let dec = decoder(&w, bytes);
    again.decode(&dec, &mut w.env(), &mut NoPrototypes, &fixups).unwrap();
    let v = w.view();
    assert_eq!(again.effects(&v), fp.effects(&v));
    assert_eq!(again.likely_trash(&v), fp.likely_trash(&v));
    assert!(again.is_compatible(&fp, &v));
    // a prototype with other effects is not compatible
    let int4 = w.t("int4");
    let plain = proto_with(&mut w, "__model1", int4, &[], &[]);
    assert!(!plain.is_compatible(&fp, &w.view()));
}

#[test]
fn decode_rejects_bad_documents() {
    let toy = toy();
    let mut w = World::new(&toy);
    let void = w.types.get_type_void().unwrap();
    let fixups: Vec<String> = vec!["fix0".into()];
    let fresh = |w: &World<'_>| {
        let mut f = FuncProto::new();
        f.set_internal(w.model("__model1"), void, &w.arch);
        f
    };
    // an unknown call-fixup
    let bytes = proto_doc(&w, &toy, |e| {
        e.open_element(ELEM_INJECT).unwrap();
        e.write_string(ATTRIB_CONTENT, "nonesuch").unwrap();
        e.close_element(ELEM_INJECT).unwrap();
    });
    let mut fp = fresh(&w);
    let dec = decoder(&w, bytes);
    assert!(fp.decode(&dec, &mut w.env(), &mut NoPrototypes, &fixups).unwrap_err().to_string().contains("Unknown injection"));
    // a known one in-lines the function
    let bytes = proto_doc(&w, &toy, |e| {
        e.open_element(ELEM_INJECT).unwrap();
        e.write_string(ATTRIB_CONTENT, "fix0").unwrap();
        e.close_element(ELEM_INJECT).unwrap();
    });
    let mut fp = fresh(&w);
    let dec = decoder(&w, bytes);
    fp.decode(&dec, &mut w.env(), &mut NoPrototypes, &fixups).unwrap();
    assert!(fp.is_inline() && fp.inject_id() == 0);
    // no store
    let mut bare = FuncProto::new();
    let bytes = proto_doc(&w, &toy, |_| {});
    let dec = decoder(&w, bytes);
    assert!(bare.decode(&dec, &mut w.env(), &mut NoPrototypes, &fixups).unwrap_err().to_string().contains("storage must be set"));
    // an element that means nothing
    let bytes = proto_doc(&w, &toy, |e| {
        e.open_element(ELEM_VOID).unwrap();
        e.close_element(ELEM_VOID).unwrap();
    });
    let mut fp = fresh(&w);
    let dec = decoder(&w, bytes);
    assert!(fp.decode(&dec, &mut w.env(), &mut NoPrototypes, &fixups).is_err());
    // the extrapop can be the string unknown, and an unknown model name gets a placeholder model
    let mut e = PackedEncode::new(Vec::new());
    e.open_element(ELEM_PROTOTYPE).unwrap();
    e.write_string(ATTRIB_MODEL, "__mystery").unwrap();
    e.write_string(ATTRIB_EXTRAPOP, "unknown").unwrap();
    e.open_element(ELEM_RETURNSYM).unwrap();
    Address::invalid().encode(&mut e, w.arch.spaces()).unwrap();
    w.types.encode_ref(void, &mut e, &EncodeContext { spaces: w.arch.spaces(), protos: &NoPrototypes }).unwrap();
    e.close_element(ELEM_RETURNSYM).unwrap();
    e.close_element(ELEM_PROTOTYPE).unwrap();
    let mut fp = fresh(&w);
    let dec = decoder(&w, e.into_inner());
    fp.decode(&dec, &mut w.env(), &mut NoPrototypes, &fixups).unwrap();
    assert!(fp.is_model_unknown(&w.view()));
    assert_eq!(fp.extra_pop(), EXTRAPOP_UNKNOWN);
}

#[test]
fn print_raw_line() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, int2) = (w.t("int4"), w.t("int2"));
    let mut fp = proto_with(&mut w, "__model1", int4, &[int4, int2], &["a", "b"]);
    let mut s = String::new();
    fp.print_raw("foo", &mut s, &w.view()).unwrap();
    assert_eq!(s, "__model1 int4 foo(int4,int2) extrapop=32768");
    fp.set_dotdotdot(true);
    s.clear();
    fp.print_raw("foo", &mut s, &w.view()).unwrap();
    assert!(s.ends_with("foo(int4,int2,...) extrapop=32768"), "{s}");
    let mut bare = FuncProto::new();
    bare.set_dotdotdot(true);
    s.clear();
    bare.print_raw("bar", &mut s, &w.view()).unwrap();
    assert_eq!(s, "(no model)  bar(...) extrapop=32768");
}

#[test]
fn output_updates_follow_the_locks() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, unk4, int2) = (w.t("int4"), w.t("xunknown4"), w.t("int2"));
    let void = w.types.get_type_void().unwrap();
    let mut fp = FuncProto::new();
    fp.set_internal(w.model("__model1"), void, &w.arch);
    let trial = OutputTrial { addr: reg(&toy, "r12"), size: 4, ty: int4 };
    fp.update_output_types(Some(&trial), &mut w.env()).unwrap();
    assert_eq!(fp.output_type(), Some(int4));
    assert_eq!(fp.output().unwrap().address(w.view().params()), reg(&toy, "r12"));
    fp.update_output_types(None, &mut w.env()).unwrap();
    assert_eq!(fp.output_type(), Some(void), "no trial clears an unlocked output");
    // no types: an unknown of the trial's size
    fp.update_output_no_types(Some(&trial), &mut w.env()).unwrap();
    assert_eq!(w.types.get(fp.output_type().unwrap()).metatype(), Metatype::Unknown);
    assert_eq!(w.types.get(fp.output_type().unwrap()).size(), 4);
    fp.update_output_no_types(None, &mut w.env()).unwrap();
    assert_eq!(fp.output_type(), Some(void));
    // a locked output is not touched
    fp.set_output_lock(true, &mut w.env());
    fp.update_output_types(Some(&trial), &mut w.env()).unwrap();
    assert_eq!(fp.output_type(), Some(void));
    // a size-locked unknown output takes the data-type of a trial at the same storage
    fp.set_output_lock(false, &mut w.env());
    fp.set_output(&ParameterPieces { addr: reg(&toy, "r12"), ty: Some(unk4), flags: 0 }).unwrap();
    fp.set_output_lock(true, &mut w.env());
    assert!(fp.output().unwrap().is_size_type_locked(w.view().params()));
    fp.update_output_types(Some(&OutputTrial { addr: reg(&toy, "r11"), size: 4, ty: int4 }), &mut w.env()).unwrap();
    assert_eq!(fp.output_type(), Some(unk4), "other storage: no override");
    fp.update_output_types(Some(&trial), &mut w.env()).unwrap();
    assert_eq!(fp.output_type(), Some(int4), "same storage: overridden");
    fp.clear_unlocked_output(&mut w.env()).unwrap();
    assert_eq!(w.types.get(fp.output_type().unwrap()).metatype(), Metatype::Unknown, "reset to unknown");
    let _ = int2;
}

#[test]
fn inputs_from_pieces_respect_the_lock_and_mark_this() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, void) = (w.t("int4"), w.types.get_type_void().unwrap());
    let ptr = w.ptr(int4);
    let id = w.model("__thiscall");
    let mut fp = FuncProto::new();
    fp.set_internal(id, void, &w.arch);
    let pieces = [
        ParameterPieces { addr: reg(&toy, "r12"), ty: Some(ptr), flags: 0 },
        ParameterPieces { addr: reg(&toy, "r11"), ty: Some(int4), flags: 0 },
    ];
    fp.update_input_from_pieces(&pieces, &mut w.env()).unwrap();
    let v = w.view();
    assert_eq!(fp.num_params(&w.db), 2);
    assert!(fp.param(0, &v).unwrap().is_this_pointer(v.params()));
    // locked: unchanged
    fp.set_input_lock(true, &mut w.env());
    fp.update_input_from_pieces(&pieces[1..], &mut w.env()).unwrap();
    assert_eq!(fp.num_params(&w.db), 2);
    // set_param / remove_param shift the slots
    fp.set_input_lock(false, &mut w.env());
    fp.remove_param(0, &mut w.env()).unwrap();
    let v = w.view();
    assert_eq!(fp.num_params(&w.db), 1);
    assert_eq!(fp.param(0, &v).unwrap().address(v.params()), reg(&toy, "r11"));
    fp.set_param(2, "z", &pieces[0], &mut w.env()).unwrap();
    assert_eq!(fp.num_params(&w.db), 3);
    assert!(fp.param(1, &w.view()).is_none(), "a hole in an internal store has no parameter");
}

#[test]
fn copying_a_prototype_copies_the_store() {
    let toy = toy();
    let mut w = World::new(&toy);
    let int4 = w.t("int4");
    let mut fp = proto_with(&mut w, "__model1", int4, &[int4], &["a"]);
    fp.set_return_bytes_consumed(2);
    fp.set_no_return(true);
    let mut dup = FuncProto::new();
    dup.copy_from(&fp);
    let v = w.view();
    assert_eq!(dup.num_params(&w.db), 1);
    assert!(dup.is_no_return() && dup.is_model_locked());
    assert_eq!(dup.return_bytes_consumed(), 0, "C++ does not copy the return bytes hint");
    assert!(dup.is_compatible(&fp, &v));
    // changing the copy leaves the original alone
    dup.set_input_lock(false, &mut w.env());
    dup.clear_input(&mut w.env());
    assert_eq!(dup.num_params(&w.db), 0);
    assert_eq!(fp.num_params(&w.db), 1);
    dup.set_no_return(false);
    assert!(!dup.is_compatible(&fp, &w.view()));
}

#[test]
fn extra_pop_is_computed_from_stack_parameters() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, int8, void) = (w.t("int4"), w.t("int8"), w.types.get_type_void().unwrap());
    // 5 register parameters, then int8 and int4 on the stack: the stack parameters take 12 bytes
    let ins = [int4, int4, int4, int4, int4, int8, int4];
    let mut fp = proto_with(&mut w, "__model1", void, &ins, &[]);
    assert_eq!(fp.extra_pop(), EXTRAPOP_UNKNOWN);
    fp.resolve_extra_pop(&w.view());
    // a spacebase offset + size, rounded up to 4, is at least 4 for the return address
    let v = w.view();
    let last = fp.param(6, &v).unwrap();
    let expect = (last.address(v.params()).offset as i32 + 4 + 3) & 0xffffffc;
    assert_eq!(fp.extra_pop(), expect.max(4));
    // varargs with fixed parameters is cdecl
    fp.set_dotdotdot(true);
    fp.resolve_extra_pop(&w.view());
    assert_eq!(fp.extra_pop(), 4);
}

// ------------------------------------------------------------------------------------------
// FuncProto over a symbol store
// ------------------------------------------------------------------------------------------

/// A function scope under a global scope that owns the stack and register spaces.
fn function_scope(w: &mut World<'_>) -> ScopeId {
    let glb = w.db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    w.db.add_range(glb, REG, 0, u64::MAX);
    let sc = w.db.attach_scope(Scope::new_internal(7, "func"), Some(glb)).unwrap();
    let mut funcs: SlotMap<FuncId, ()> = SlotMap::with_key();
    let fid = funcs.insert(());
    w.db.restrict_scope(sc, fid);
    sc
}

#[test]
fn symbol_backed_parameters() {
    let toy = toy();
    let mut w = World::new(&toy);
    let (int4, int2) = (w.t("int4"), w.t("int2"));
    let sc = function_scope(&mut w);
    let mut fp = FuncProto::new();
    fp.set_scope(sc, Address::invalid(), &mut w.env()).unwrap();
    assert_eq!(fp.model_name(&w.view()), Some("__model1"), "the default model is set");
    assert!(matches!(fp.store(), Some(ProtoStore::Symbol(_))));
    assert_eq!(fp.num_params(&w.db), 0);

    let piece = |reg_name: &str, t: TypeId, flags: u32| ParameterPieces { addr: reg(&toy, reg_name), ty: Some(t), flags };
    fp.set_param(0, "a", &piece("r12", int4, 0), &mut w.env()).unwrap();
    fp.set_param(1, "b", &piece("r11", int2, piece_flags::TYPELOCK | piece_flags::NAMELOCK), &mut w.env()).unwrap();
    assert_eq!(fp.num_params(&w.db), 2);
    assert_eq!(w.db.scope(sc).category_size(i32::from(category::FUNCTION_PARAMETER)), 2);
    let sym1 = {
        let v = w.view();
        let p = fp.param(1, &v).unwrap();
        assert_eq!((p.name(v.params()), p.size(v.params()), p.ty(v.params())), ("b", 2, int2));
        assert_eq!(p.address(v.params()), reg(&toy, "r11"));
        assert!(p.is_type_locked(v.params()) && p.is_name_locked(v.params()));
        assert!(!fp.param(0, &v).unwrap().is_type_locked(v.params()));
        assert!(matches!(p, ProtoParameter::Symbol(_)));
        p.symbol().unwrap()
    };
    assert!(!fp.is_input_locked(&w.view()), "the first parameter is not locked");

    // setting the same storage keeps the symbol, and changes name and lock
    fp.set_param(1, "bee", &piece("r11", int2, 0), &mut w.env()).unwrap();
    assert_eq!(fp.param(1, &w.view()).unwrap().symbol().unwrap(), sym1);
    assert_eq!(w.db.symbol(sym1).name(), "bee");
    assert!(!w.db.symbol(sym1).is_type_locked());
    // different storage replaces the symbol
    fp.set_param(1, "c", &piece("r10", int2, 0), &mut w.env()).unwrap();
    let v = w.view();
    let new_sym = fp.param(1, &v).unwrap().symbol().unwrap();
    assert_ne!(new_sym, sym1);
    assert!(w.db.get_symbol(sym1).is_none(), "the old symbol is removed");
    assert_eq!(fp.param(1, &v).unwrap().address(v.params()), reg(&toy, "r10"));
    assert_eq!(fp.num_params(&w.db), 2);

    // locking the input locks the type (and the name, for a named parameter)
    fp.set_input_lock(true, &mut w.env());
    let v = w.view();
    assert!(fp.is_input_locked(&v) && fp.param(0, &v).unwrap().is_name_locked(v.params()));
    // remove the first parameter: the second takes its place
    fp.remove_param(0, &mut w.env()).unwrap();
    let v = w.view();
    assert_eq!(fp.num_params(&w.db), 1);
    assert_eq!(fp.param(0, &v).unwrap().name(v.params()), "c");
    fp.clear_input(&mut w.env());
    assert_eq!(fp.num_params(&w.db), 0);
    // a symbol store writes nothing for its parameters, and cannot decode them
    let fixups: Vec<String> = Vec::new();
    let bytes = encode_proto(&w, &fp, &fixups);
    let mut again = FuncProto::new();
    again.set_scope(sc, Address::invalid(), &mut w.env()).unwrap();
    let dec = decoder(&w, bytes);
    again.decode(&dec, &mut w.env(), &mut NoPrototypes, &fixups).unwrap();
    assert!(again.has_matching_model(fp.model()));
}
