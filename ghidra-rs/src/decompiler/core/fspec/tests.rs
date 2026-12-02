//! Tests of the prototype models.
//!
//! * `toy`: entries, lists, rules, trials and models built from hand-encoded specifications over
//!   a toy machine, so they need no Ghidra installation;
//! * `real`: the models of the real x86-64 (gcc, windows), AArch64 and ARM specifications,
//!   decoded through the [`Architecture`], and storage assignment against values derived from
//!   those specifications by hand;
//! * `paramstore`: `unittests/testparamstore.cc`;
//! * `funcproto`: `unittests/testfuncproto.cc` on the toy machine, and the function prototypes,
//!   parameter stores and call specs (`FuncProto`, `ProtoStore`, `FuncCallSpecs`).
//!
//! The tests that need a compiled language use the installed Ghidra distribution and skip (with
//! a message) without one.

use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
    require_ghidra_distribution, SleighLanguageProvider,
};
use crate::decompiler::core::types::{CoreTypeSet, DatatypeKind, TypeEnvironment, TypeFactory, TypeField, TypeId};
use crate::decompiler::core::arch::{Architecture, DecompilerProgram};
use crate::program::database::ProgramDB;
use crate::program::model::lang::{CompilerSpecID, LanguageID};
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::ids::{ELEM_COMPILER_SPEC, ELEM_DATA_ORGANIZATION};
use crate::program::model::pcode::packed::PackedDecode;
use crate::program::util::default_language_service::DefaultLanguageService;

mod callspecs;
pub(crate) mod funcproto;
mod paramstore;
mod real;
pub(crate) mod toy;

/// A program of the named language and compiler specification, or `None` (with a message) if
/// there is no Ghidra distribution.
pub(crate) fn program_for(test: &str, language: &str, cspec: &str) -> Option<ProgramDB> {
    let dist = require_ghidra_distribution(test)?;
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    let lang = service.get_sleigh_language(&LanguageID::new(language).unwrap()).ok()?;
    let program = ProgramDB::new("t".into(), lang).unwrap();
    program.set_compiler_spec_id(CompilerSpecID::new(Some(cspec)));
    Some(program)
}

/// A data-type factory for an architecture, with the standalone core types (`int4`, `float8`,
/// `xunknown4`, ...).
pub(crate) fn factory_for(arch: &Architecture<'_>) -> TypeFactory {
    let mut f = TypeFactory::new(TypeEnvironment::from_spaces(arch.spaces()).unwrap());
    f.setup_sizes();
    f.setup_core_types(CoreTypeSet::Sleigh).unwrap();
    f
}

/// A data-type factory as the architecture would build it: the sizes and alignments of the
/// `<data_organization>` of the compiler specification (which `Architecture` does not decode
/// yet, see D3a), then the standalone core types.
pub(crate) fn factory_with_data_organization(arch: &Architecture<'_>, program: &dyn DecompilerProgram) -> TypeFactory {
    let mut f = TypeFactory::new(TypeEnvironment::from_spaces(arch.spaces()).unwrap());
    let dec = PackedDecode::new(arch.spaces().marshal_factory(), program.compiler_spec().unwrap());
    dec.open_element_with_id(ELEM_COMPILER_SPEC).unwrap();
    // the Java encoder writes the data organization before any prototype
    while dec.peek_element().unwrap() != 0 {
        if dec.peek_element().unwrap() == ELEM_DATA_ORGANIZATION.id {
            f.decode_data_organization(&dec).unwrap();
            break;
        }
        let id = dec.open_element().unwrap();
        dec.close_element_skipping(id).unwrap();
    }
    f.setup_sizes();
    f.setup_core_types(CoreTypeSet::Sleigh).unwrap();
    f
}

/// The core data-type with the given name.
pub(crate) fn ty(f: &TypeFactory, name: &str) -> TypeId {
    f.find_by_name(name).unwrap_or_else(|| panic!("no type named {name}"))
}

/// Build and complete a structure whose fields are laid out by `assignRawFields`.
pub(crate) fn struct_of(f: &mut TypeFactory, name: &str, list: &[(&str, TypeId)]) -> TypeId {
    let id = f.get_type_struct(name).unwrap();
    let mut fd: Vec<TypeField> = list.iter().map(|&(n, t)| TypeField::new(-1, -1, n, t)).collect();
    f.assign_raw_struct_fields(id, &mut fd, &mut Vec::new()).unwrap();
    assert!(matches!(f.get(id).kind(), DatatypeKind::Struct(_)));
    id
}
