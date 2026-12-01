//! `unittests/testparamstore.cc`: storage assignment for function signatures, against the
//! storage the C++ decompiler is known to assign.
//!
//! The C++ test parses C declarations (`parse_protopieces`, `parse_C`) and register names
//! (`translate->getRegister`). Here a signature is given as type names and the structures are
//! built by [`define`]; storage is written in the test's own notation: a register (`EDI`,
//! `XMM0:4` for the low four bytes), a stack range (`stack8:10` is ten bytes at offset 8, offsets
//! in hex), `join A B` for a logical value held in several pieces (most significant first), or
//! `void`.
//!
//! The x86-64 and AArch64 cases run unchanged. PowerPC and MIPS need those languages from the
//! Ghidra distribution; the cases skip with a message if the distribution is missing a language.

use crate::decompiler::core::address::VarnodeData;
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::arch::{Architecture, ProgramDbDecompilerProgram};
use crate::decompiler::core::space_manager::RegisterLookup;
use crate::decompiler::core::fspec::{ParameterPieces, PrototypePieces};
use crate::decompiler::core::types::{Metatype, TypeFactory, TypeId};

use super::{factory_with_data_organization, program_for, struct_of, ty};

pub(super) struct Env<'a, 'b> {
    pub(super) arch: &'b mut Architecture<'a>,
    pub(super) decomp: &'b ProgramDbDecompilerProgram<'a>,
    pub(super) types: TypeFactory,
    pub(super) model: String,
}

/// `parseType`: define a structure of the named fields, whose types are already known.
pub(super) fn define(env: &mut Env<'_, '_>, name: &str, fields: &[(&str, &str)]) {
    let list: Vec<(&str, TypeId)> = fields.iter().map(|&(n, t)| (n, type_named(&mut env.types, t))).collect();
    struct_of(&mut env.types, name, &list);
}

/// A data-type by name: a core type, a structure defined earlier, or `*name` for a pointer to
/// one of them (of the architecture's pointer size).
pub(super) fn type_named(types: &mut TypeFactory, name: &str) -> TypeId {
    match name.strip_prefix('*') {
        Some(target) => {
            let to = type_named(types, target);
            let size = types.size_of_pointer();
            types.get_type_pointer(size, to, 1).unwrap()
        }
        None => ty(types, name),
    }
}

/// `parseStore`: `None` for `void`.
pub(super) fn parse_store(env: &mut Env<'_, '_>, name: &str) -> Option<VarnodeData> {
    if name == "void" {
        return None;
    }
    if let Some(rest) = name.strip_prefix("stack") {
        let (off, size) = match rest.split_once(':') {
            Some((o, s)) => (o, s.parse::<u32>().unwrap()),
            None => (rest, 1),
        };
        let stack = env.arch.stack_space().unwrap();
        return Some(VarnodeData::new(stack, u64::from_str_radix(off, 16).unwrap(), size));
    }
    if name.starts_with("join") {
        let mut pieces = Vec::new();
        for el in name.split(' ').skip(1) {
            pieces.push(parse_store(env, el).unwrap());
        }
        // a single piece join is a 4-byte float in a bigger register
        let size = if pieces.len() == 1 { 4 } else { 0 };
        let rec = env.arch.spaces_mut().find_add_join(&pieces, size).unwrap();
        return Some(*rec.unified());
    }
    let (regname, sz) = match name.split_once(':') {
        Some((r, s)) => (r, s.parse::<u32>().unwrap()),
        None => (name, 0),
    };
    let mut res = env.decomp.get_register(regname).unwrap_or_else(|| panic!("no register {regname}"));
    if sz != 0 {
        if env.arch.spaces().space(res.space).is_big_endian() {
            res.offset += (res.size - sz) as u64;
        }
        res.size = sz;
    }
    Some(res)
}

/// `assignParameterStorage` for `ret func(args)`: the storage of the output, then the inputs.
pub(super) fn assign_pieces(env: &mut Env<'_, '_>, ret: &str, args: &[&str]) -> CoreResult<Vec<ParameterPieces>> {
    let outtype = type_named(&mut env.types, ret);
    let intypes: Vec<TypeId> = args.iter().map(|a| type_named(&mut env.types, a)).collect();
    let id = env.arch.model_by_name(&env.model).unwrap();
    let proto = PrototypePieces {
        model: Some(id),
        name: "func".into(),
        outtype,
        innames: vec![String::new(); intypes.len()],
        intypes,
        first_var_arg_slot: -1,
    };
    let mut res: Vec<ParameterPieces> = Vec::new();
    env.arch.assign_parameter_storage(id, &mut env.types, &proto, &mut res, false)?;
    Ok(res)
}

/// `test`: does assigning storage to `ret func(args)` give `stores` (output first)?
pub(super) fn test(env: &mut Env<'_, '_>, ret: &str, args: &[&str], stores: &str) -> bool {
    let res = assign_pieces(env, ret, args).unwrap();
    let expected: Vec<Option<VarnodeData>> = stores.split(',').map(|s| parse_store(env, s)).collect();
    let ok = expected.len() == res.len()
        && expected.iter().zip(&res).all(|(vd, piece)| match vd {
            None => env.types.get(piece.ty.unwrap()).metatype() == Metatype::Void,
            Some(v) => {
                v.space == piece.addr.space
                    && v.offset == piece.addr.offset
                    && v.size as i32 == env.types.get(piece.ty.unwrap()).size()
            }
        });
    if !ok {
        let got: Vec<String> = res
            .iter()
            .map(|p| format!("{:?}/{:x}:{}", p.addr.space, p.addr.offset, p.ty.map(|t| env.types.get(t).size()).unwrap_or(-1)))
            .collect();
        eprintln!("MISMATCH {ret} func({args:?}) expected {stores} got {got:?}");
    }
    ok
}

macro_rules! check {
    ($env:expr, $ret:expr, [$($arg:expr),* $(,)?], $stores:expr) => {
        let args: &[&str] = &[$($arg),*];
        assert!(super::paramstore::test($env, $ret, args, $stores), "{} func({}) -> {}", $ret, args.join(","), $stores);
    };
}
pub(super) use check;

/// Run `body` against the model of a real language, or skip it.
pub(super) fn with_model(language: &str, cspec: &str, model: &str, body: impl FnOnce(&mut Env<'_, '_>)) {
    let test_name = format!("paramstore {language} {model}");
    let Some(program) = program_for(&test_name, language, cspec) else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let mut arch = match Architecture::from_program(&decomp) {
        Ok(arch) => arch,
        // The Java model's `<datatype_at>` filter does not survive a restore from XML (its
        // filter is left unset), so a specification using it cannot be encoded for the decompiler.
        Err(e) if e.to_string().contains("DatatypeMatchFilter.type_filter not set") => {
            eprintln!("SKIPPED {test_name}: the Java model cannot encode this specification: {e}");
            return;
        }
        Err(e) => panic!("{test_name}: {e}"),
    };
    let types = factory_with_data_organization(&arch, &decomp);
    let mut env = Env { arch: &mut arch, decomp: &decomp, types, model: model.to_string() };
    body(&mut env);
}

#[test]
fn paramstore_x64() {
    with_model("x86:LE:64:default", "gcc", "__stdcall", |env| {
        check!(env, "void", ["int4", "int4"], "void,EDI,ESI");
        check!(env, "void", ["float4", "float4"], "void,XMM0:4,XMM1:4");
        check!(env, "void", ["int2", "int4", "int1"], "void,DI,ESI,DX:1");
        check!(env, "void", ["int8", "int8"], "void,RDI,RSI");
        check!(env, "void", ["float8", "float8"], "void,XMM0:8,XMM1:8");
        check!(env, "void", ["int4", "float4", "int4", "float4"], "void,EDI,XMM0:4,ESI,XMM1:4");
        check!(env, "void", ["float4", "int4", "float4", "int4"], "void,XMM0:4,EDI,XMM1:4,ESI");
        check!(env, "void", ["int4", "float8", "float8", "int4"], "void,EDI,XMM0:8,XMM1:8,ESI");
        check!(env, "void", ["float8", "int8", "int8", "float8"], "void,XMM0:8,RDI,RSI,XMM1:8");
        check!(env, "void", ["float10"], "void,stack8:10");
        check!(env, "void", ["float4", "float10", "float4"], "void,XMM0:4,stack8:10,XMM1:4");
        define(env, "intfloatpair", &[("a", "int4"), ("b", "float4")]);
        check!(env, "void", ["intfloatpair"], "void,RDI");
        define(env, "longfloatpair", &[("a", "int8"), ("b", "float4")]);
        check!(env, "void", ["int4", "longfloatpair"], "void,EDI,join XMM0:8 RSI");
        define(env, "longdoublepair", &[("a", "int8"), ("b", "float8")]);
        check!(env, "void", ["int4", "longdoublepair"], "void,EDI,join XMM0:8 RSI");
        define(env, "intdoublepair", &[("a", "int4"), ("b", "float8")]);
        check!(env, "void", ["int4", "intdoublepair"], "void,EDI,join XMM0:8 RSI");
        define(env, "floatintpair", &[("a", "float4"), ("b", "int4")]);
        check!(env, "void", ["int4", "floatintpair"], "void,EDI,RSI");
        define(env, "doubleintpair", &[("a", "float8"), ("b", "int4")]);
        check!(env, "void", ["int4", "doubleintpair"], "void,EDI,join RSI XMM0:8");
        define(env, "intintfloat", &[("a", "int4"), ("b", "int4"), ("c", "float4")]);
        check!(env, "void", ["int4", "intintfloat"], "void,EDI,join XMM0:4 RSI");
        define(env, "intintfloatfloat", &[("a", "int4"), ("b", "int4"), ("c", "float4"), ("d", "float4")]);
        check!(env, "void", ["int4", "intintfloatfloat"], "void,EDI,join XMM0:8 RSI");
        define(env, "intfloatfloatint", &[("a", "int4"), ("b", "float4"), ("c", "float4"), ("d", "int4")]);
        check!(env, "void", ["int4", "intfloatfloatint"], "void,EDI,join RDX RSI");
        define(env, "intfloatfloat", &[("a", "int4"), ("b", "float4"), ("c", "float4")]);
        check!(env, "void", ["int4", "intfloatfloat"], "void,EDI,join XMM0:4 RSI");
        define(env, "floatfloatpair", &[("a", "float4"), ("b", "float4")]);
        check!(env, "void", ["int4", "floatfloatpair"], "void,EDI,XMM0:8");
        define(env, "doublefloatpair", &[("a", "float8"), ("b", "float4")]);
        check!(env, "void", ["int4", "doublefloatpair"], "void,EDI,join XMM1:8 XMM0:8");
        define(env, "floatfloatfloat", &[("a", "float4"), ("b", "float4"), ("c", "float4")]);
        check!(env, "void", ["floatfloatfloat", "int8"], "void,join XMM1:4 XMM0:8,RDI");
        define(env, "intintintint", &[("a", "int4"), ("b", "int4"), ("c", "int4"), ("d", "int4")]);
        check!(env, "void", ["intintintint"], "void,join RSI RDI");
        check!(env, "void", ["int4", "intintintint"], "void,EDI,join RDX RSI");
        define(env, "intintintintint", &[("a", "int4"), ("b", "int4"), ("c", "int4"), ("d", "int4"), ("e", "int4")]);
        check!(env, "void", ["intintintintint"], "void,stack8:20");
        check!(
            env,
            "void",
            ["float4", "float4", "float4", "float4", "float4", "float4", "float4", "float4", "longfloatpair"],
            "void,XMM0:4,XMM1:4,XMM2:4,XMM3:4,XMM4:4,XMM5:4,XMM6:4,XMM7:4,stack8:16"
        );
        check!(env, "void", ["xunknown4", "xunknown8"], "void,EDI,RSI");
        check!(env, "intintintint", [], "join RDX RAX");
        check!(env, "floatintpair", [], "RAX");
        check!(env, "longfloatpair", [], "join XMM0:8 RAX");
        check!(env, "longdoublepair", [], "join XMM0:8 RAX");
        check!(env, "doubleintpair", [], "join RAX XMM0:8");
        check!(env, "floatfloatfloat", [], "join XMM1:4 XMM0:8");
        define(env, "doubledoublepair", &[("a", "float8"), ("b", "float8")]);
        check!(env, "doubledoublepair", [], "join XMM1:8 XMM0:8");
        check!(env, "floatfloatpair", [], "XMM0:8");
        check!(env, "intintintintint", [], "RAX,RDI");
        define(env, "doubleintintint", &[("a", "float8"), ("b", "int4"), ("c", "int4"), ("d", "int4")]);
        check!(env, "doubleintintint", [], "RAX,RDI");
    });
}

#[test]
fn paramstore_aarch64_cdecl() {
    with_model("AARCH64:LE:64:v8A", "default", "__cdecl", |env| {
        check!(env, "void", ["int2", "int4", "int1"], "void,w0:2,w1,w2:1");
        check!(env, "void", ["int4", "int4"], "void,w0,w1");
        check!(env, "void", ["int8", "int8"], "void,x0,x1");
        check!(env, "void", ["float4", "float4"], "void,s0,s1");
        check!(env, "void", ["float8", "float8"], "void,d0,d1");
        check!(env, "void", ["int4", "float4", "int4", "float4"], "void,w0,s0,w1,s1");
        check!(env, "void", ["float4", "int4", "float4", "int4"], "void,s0,w0,s1,w1");
        check!(env, "void", ["int4", "float8", "float8", "int4"], "void,w0,d0,d1,w1");
        check!(env, "void", ["float8", "int8", "int8", "float8"], "void,d0,x0,x1,d1");
        check!(env, "void", ["float16"], "void,q0");
        check!(env, "void", ["float4", "float16"], "void,s0,q1");
        check!(
            env,
            "void",
            ["int4", "int4", "int4", "int4", "int4", "int4", "int4", "int4", "int4", "int4"],
            "void,w0,w1,w2,w3,w4,w5,w6,w7,stack0:4,stack8:4"
        );
        check!(
            env,
            "void",
            ["float4", "float4", "float4", "float4", "float4", "float4", "float4", "float4", "float4", "float4"],
            "void,s0,s1,s2,s3,s4,s5,s6,s7,stack0:4,stack8:4"
        );
        check!(
            env,
            "void",
            ["float4", "float4", "float4", "float4", "float4", "float4", "float4", "float4", "float16"],
            "void,s0,s1,s2,s3,s4,s5,s6,s7,stack0:16"
        );
        check!(
            env,
            "void",
            ["float4", "float4", "float4", "float4", "float4", "float4", "float4", "float4", "float4", "float16"],
            "void,s0,s1,s2,s3,s4,s5,s6,s7,stack0:4,stack10:16"
        );
        check!(
            env,
            "void",
            ["int4", "int4", "int4", "int4", "int4", "int4", "int4", "int4", "int4", "float4"],
            "void,w0,w1,w2,w3,w4,w5,w6,w7,stack0:4,s0"
        );
        check!(
            env,
            "void",
            ["float4", "float4", "float4", "float4", "float4", "float4", "float4", "float4", "float4", "int4"],
            "void,s0,s1,s2,s3,s4,s5,s6,s7,stack0:4,w0"
        );

        define(env, "intpair", &[("a", "int4"), ("b", "int4")]);
        check!(env, "void", ["intpair"], "void,x0");
        define(env, "longpair", &[("a", "int8"), ("b", "int8")]);
        check!(env, "void", ["longpair"], "void,join x1 x0");
        define(env, "longquad", &[("a", "int8"), ("b", "int8"), ("c", "int8"), ("d", "int8")]);
        check!(env, "void", ["longquad"], "void,x0");
        define(env, "floatdouble", &[("a", "float4"), ("b", "float8")]);
        check!(env, "void", ["floatdouble"], "void,join x1 x0");
        define(env, "intfloat", &[("a", "int4"), ("b", "float4")]);
        check!(env, "void", ["intfloat"], "void,x0");
        define(env, "longdoublestruct", &[("a", "int8"), ("b", "float8")]);
        check!(env, "void", ["longdoublestruct"], "void,join x1 x0");

        check!(env, "int4", [], "w0");
        check!(env, "float4", [], "s0");
        check!(env, "float8", [], "d0");
        check!(env, "intpair", [], "x0");
        check!(env, "longpair", [], "join x1 x0");
        check!(env, "longquad", [], "void,x8");

        define(env, "floatpair", &[("a", "float4"), ("b", "float4")]);
        check!(env, "void", ["floatpair"], "void,join s1 s0");
        define(env, "floatpairpair", &[("a", "floatpair"), ("b", "floatpair")]);
        check!(env, "void", ["floatpairpair"], "void,join s3 s2 s1 s0");
        define(env, "doublequad", &[("a", "float8"), ("b", "float8"), ("c", "float8"), ("d", "float8")]);
        check!(env, "void", ["doublequad"], "void,join d3 d2 d1 d0");
    });
}

#[test]
fn paramstore_ppc64be_stdcall() {
    with_model("PowerPC:BE:64:default", "default", "__stdcall", |env| {
        check!(env, "void", ["int4", "float4", "float8"], "void,r3:4,join f1,f2");
        check!(env, "void", ["float8", "int8", "float8"], "void,f1,r4,f2");
        define(env, "sparm", &[("a", "int4"), ("dd", "float8")]);
        check!(
            env,
            "void",
            ["int4", "float8", "int4", "float16", "sparm", "float8", "sparm", "int4", "float8"],
            "void,r3:4,f1,r5:4,join f2 f3,join r8 r9,f4,stack70:16,stack84:4,f5"
        );
    });
}

#[test]
fn paramstore_mips32be_stdcall() {
    with_model("MIPS:BE:32:default", "default", "__stdcall", |env| {
        check!(env, "void", ["int2", "int4", "char"], "void,a0:2,a1,a2:1");
        check!(env, "void", ["float8", "float8"], "void,f12_13,f14_15");
        check!(env, "void", ["float4", "float4"], "void,f12,f14");
        check!(env, "void", ["float4", "float8"], "void,f12,f14_15");
        check!(env, "void", ["float8", "float4"], "void,f12_13,f14");
        check!(env, "void", ["int4", "int4", "int4", "int4"], "void,a0,a1,a2,a3");
        check!(env, "void", ["float8", "int4", "float8"], "void,f12_13,a2,stack10:8");
        check!(env, "void", ["float8", "int4", "int4"], "void,f12_13,a2,a3");
        check!(env, "void", ["float4", "int4", "int4"], "void,f12,a1,a2");
        check!(env, "void", ["int4", "int4", "int4", "float8"], "void,a0,a1,a2,stack10:8");
        check!(env, "void", ["int4", "int4", "int4", "float4"], "void,a0,a1,a2,a3");
        check!(env, "void", ["int4", "int4", "float8"], "void,a0,a1,join a2 a3");
        check!(env, "void", ["int4", "float8"], "void,a0,join a2 a3");
        check!(env, "void", ["float4", "float4", "float4", "float4"], "void,f12,f14,a2,a3");
        check!(env, "void", ["float4", "int4", "float4", "int4"], "void,f12,a1,a2,a3");
        check!(env, "void", ["float8", "float4", "float4"], "void,f12_13,f14,a3");
        check!(env, "void", ["float4", "float4", "float8"], "void,f12,f14,join a2 a3");
        check!(env, "void", ["int4", "float4", "int4", "float4"], "void,a0,a1,a2,a3");
        check!(env, "void", ["int4", "float4", "int4", "int4"], "void,a0,a1,a2,a3");
        check!(env, "void", ["int4", "int4", "float4", "int4"], "void,a0,a1,a2,a3");
        check!(env, "int4", [], "v0");
        check!(env, "float4", [], "f0");
        check!(env, "float8", [], "f0_1");
        define(env, "onefieldstruct", &[("a", "int4")]);
        define(env, "twofieldstruct", &[("a", "int4"), ("b", "int4")]);
        check!(env, "onefieldstruct", ["int4"], "v0,a0,a1");
        check!(env, "twofieldstruct", ["int4"], "v0,a0,a1");
        check!(env, "void", ["twofieldstruct"], "void,join a0 a1");
        define(env, "intdouble", &[("a", "int4"), ("b", "float8")]);
        check!(env, "void", ["intdouble"], "void,join a0 a1 a2 a3");
    });
}
