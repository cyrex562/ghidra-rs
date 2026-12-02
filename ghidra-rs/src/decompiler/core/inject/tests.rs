//! Tests of payload decoding and the library's registry (no program needed).

use crate::decompiler::core::fspec::CallFixupLibrary;
use crate::decompiler::core::space::{space_flags, AddrSpace, SpaceId};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::*;
use crate::program::model::pcode::packed::{PackedDecode, PackedEncode};

use super::*;

fn manager() -> AddrSpaceManager {
    let mut m = AddrSpaceManager::new();
    m.insert_space(AddrSpace::constant()).unwrap();
    m.insert_space(AddrSpace::other()).unwrap();
    m.insert_space(AddrSpace::processor("ram", false, 4, 1, SpaceId(2), space_flags::HAS_PHYSICAL, 1, 1)).unwrap();
    m
}

type Enc = PackedEncode<Vec<u8>>;

fn param(e: &mut Enc, tag: ElementId, name: &str, size: i64) {
    e.open_element(tag).unwrap();
    e.write_string(ATTRIB_NAME, name).unwrap();
    e.write_signed_integer(ATTRIB_SIZE, size).unwrap();
    e.close_element(tag).unwrap();
}

fn body(e: &mut Enc) {
    e.open_element(ELEM_BODY).unwrap();
    e.write_string(ATTRIB_CONTENT, "never read").unwrap();
    e.close_element(ELEM_BODY).unwrap();
}

/// `<callfixup name=..><target name=../><pcode><body/></pcode></callfixup>`
fn callfixup(name: &str) -> Vec<u8> {
    let mut e = Enc::new(Vec::new());
    e.open_element(ELEM_CALLFIXUP).unwrap();
    e.write_string(ATTRIB_NAME, name).unwrap();
    e.open_element(ELEM_TARGET).unwrap();
    e.write_string(ATTRIB_NAME, "target").unwrap();
    e.close_element(ELEM_TARGET).unwrap();
    e.open_element(ELEM_PCODE).unwrap();
    body(&mut e);
    e.close_element(ELEM_PCODE).unwrap();
    e.close_element(ELEM_CALLFIXUP).unwrap();
    e.into_inner()
}

/// `<callotherfixup targetop=..><pcode ..><input/>..<output/>..<body/></pcode></callotherfixup>`
fn callother(target: &str, ins: &[(&str, i64)], outs: &[(&str, i64)]) -> Vec<u8> {
    let mut e = Enc::new(Vec::new());
    e.open_element(ELEM_CALLOTHERFIXUP).unwrap();
    e.write_string(ATTRIB_TARGETOP, target).unwrap();
    e.open_element(ELEM_PCODE).unwrap();
    e.write_signed_integer(ATTRIB_PARAMSHIFT, 2).unwrap();
    e.write_bool(ATTRIB_INCIDENTALCOPY, true).unwrap();
    for (n, s) in ins {
        param(&mut e, ELEM_INPUT, n, *s);
    }
    for (n, s) in outs {
        param(&mut e, ELEM_OUTPUT, n, *s);
    }
    body(&mut e);
    e.close_element(ELEM_PCODE).unwrap();
    e.close_element(ELEM_CALLOTHERFIXUP).unwrap();
    e.into_inner()
}

fn decode(lib: &mut PcodeInjectLibrary, kind: InjectKind, name: &str, bytes: Vec<u8>) -> crate::decompiler::core::error::CoreResult<i32> {
    let m = manager();
    let d = PackedDecode::new(m.marshal_factory(), bytes);
    lib.decode_inject("test", name, kind, &d)
}

#[test]
fn kinds_round_trip_the_c_plus_plus_codes() {
    for (code, kind) in [
        (1, InjectKind::CallFixup),
        (2, InjectKind::CallOtherFixup),
        (3, InjectKind::CallMechanism),
        (4, InjectKind::ExecutablePcode),
    ] {
        assert_eq!(kind.code(), code);
        assert_eq!(InjectKind::from_code(code), Some(kind));
    }
    assert_eq!(InjectKind::from_code(0), None);
    assert_eq!(InjectKind::from_code(5), None);
}

#[test]
fn a_callfixup_takes_its_name_from_the_element_and_is_registered() {
    let mut lib = PcodeInjectLibrary::new(0);
    let id = decode(&mut lib, InjectKind::CallFixup, "", callfixup("alloca_probe")).unwrap();
    assert_eq!(id, 0);
    let p = lib.payload(id).unwrap();
    assert_eq!((p.name(), p.kind(), p.source()), ("alloca_probe", InjectKind::CallFixup, "test"));
    assert_eq!((p.size_input(), p.size_output(), p.param_shift()), (0, 0, 0));
    assert_eq!(lib.payload_id(InjectKind::CallFixup, "alloca_probe"), Some(0));
    // the four name spaces are separate
    assert_eq!(lib.payload_id(InjectKind::CallOtherFixup, "alloca_probe"), None);
    assert_eq!(lib.payload_id(InjectKind::ExecutablePcode, "alloca_probe"), None);
    assert_eq!(lib.call_fixup_name(0), "alloca_probe");
    assert_eq!(lib.call_fixup_name(1), "");
    assert_eq!(lib.call_fixup_name(-1), "");
    assert_eq!(lib.call_other_target(0), "");
    assert_eq!(lib.len(), 1);
    assert!(lib.payload(7).is_none() && lib.payload(-1).is_none());

    let second = decode(&mut lib, InjectKind::CallFixup, "", callfixup("security_check_cookie")).unwrap();
    assert_eq!(second, 1);
    assert_eq!(lib.call_fixup_name(1), "security_check_cookie");

    // the narrow trait D10 reads
    let fixups: &dyn CallFixupLibrary = &lib;
    assert_eq!(fixups.call_fixup_id("security_check_cookie").unwrap(), 1);
    assert_eq!(fixups.call_fixup_name(0).unwrap(), "alloca_probe");
    assert!(fixups.call_fixup_name(5).unwrap_err().to_string().contains("Bad call-fixup id"));
    assert!(fixups.call_fixup_id("nope").unwrap_err().to_string().contains("Unknown injection: nope"));
}

#[test]
fn registering_a_name_twice_is_an_error_for_each_kind() {
    let mut lib = PcodeInjectLibrary::new(0);
    decode(&mut lib, InjectKind::CallFixup, "", callfixup("a")).unwrap();
    let err = decode(&mut lib, InjectKind::CallFixup, "", callfixup("a")).unwrap_err();
    assert!(err.to_string().contains("Duplicate <callfixup>: a"), "{err}");
    // the failed decode took no id
    assert_eq!(lib.len(), 1);

    decode(&mut lib, InjectKind::CallOtherFixup, "", callother("op", &[], &[])).unwrap();
    let err = decode(&mut lib, InjectKind::CallOtherFixup, "", callother("op", &[], &[])).unwrap_err();
    assert!(err.to_string().contains("Duplicate <callotherfixup>: op"), "{err}");
}

#[test]
fn a_callotherfixup_reads_flags_and_numbers_inputs_before_outputs() {
    let mut lib = PcodeInjectLibrary::new(0);
    let id = decode(&mut lib, InjectKind::CallOtherFixup, "", callother("setmode", &[("a", 4), ("b", 0)], &[("res", 8)])).unwrap();
    let p = lib.payload(id).unwrap();
    assert_eq!(p.name(), "setmode");
    assert_eq!(p.kind(), InjectKind::CallOtherFixup);
    assert_eq!(p.param_shift(), 2);
    assert!(p.is_incidental_copy());
    assert!(!p.is_dynamic());
    assert_eq!((p.size_input(), p.size_output()), (2, 1));
    let idx: Vec<(&str, i32, u32)> = p.inputs().iter().chain(p.outputs()).map(|x| (x.name(), x.index(), x.size())).collect();
    assert_eq!(idx, [("a", 0, 4), ("b", 1, 0), ("res", 2, 8)]);
    assert_eq!(p.input(1).name(), "b");
    assert_eq!(p.output(0).name(), "res");
    assert_eq!(lib.call_other_target(id), "setmode");
    assert_eq!(lib.payload_id(InjectKind::CallOtherFixup, "setmode"), Some(id));
}

#[test]
fn a_callotherfixup_without_a_pcode_child_is_an_error() {
    let mut e = Enc::new(Vec::new());
    e.open_element(ELEM_CALLOTHERFIXUP).unwrap();
    e.write_string(ATTRIB_TARGETOP, "x").unwrap();
    e.open_element(ELEM_BODY).unwrap();
    e.close_element(ELEM_BODY).unwrap();
    e.close_element(ELEM_CALLOTHERFIXUP).unwrap();
    let mut lib = PcodeInjectLibrary::new(0);
    let err = decode(&mut lib, InjectKind::CallOtherFixup, "", e.into_inner()).unwrap_err();
    assert!(err.to_string().contains("does not contain a <pcode> tag"), "{err}");
}

#[test]
fn a_parameter_needs_a_name() {
    let mut e = Enc::new(Vec::new());
    e.open_element(ELEM_PCODE).unwrap();
    e.open_element(ELEM_INPUT).unwrap();
    e.write_signed_integer(ATTRIB_SIZE, 4).unwrap();
    e.close_element(ELEM_INPUT).unwrap();
    e.close_element(ELEM_PCODE).unwrap();
    let mut lib = PcodeInjectLibrary::new(0);
    let err = decode(&mut lib, InjectKind::ExecutablePcode, "s", e.into_inner()).unwrap_err();
    assert!(err.to_string().contains("Missing inject parameter name"), "{err}");
}

#[test]
fn a_call_mechanism_pcode_names_its_hook() {
    for (upon, suffix) in [("uponentry", "@@inject_uponentry"), ("uponreturn", "@@inject_uponreturn")] {
        let mut e = Enc::new(Vec::new());
        e.open_element(ELEM_PCODE).unwrap();
        e.write_string(ATTRIB_INJECT, upon).unwrap();
        e.write_signed_integer(ATTRIB_PARAMSHIFT, 1).unwrap();
        body(&mut e);
        e.close_element(ELEM_PCODE).unwrap();
        let mut lib = PcodeInjectLibrary::new(0);
        let id = decode(&mut lib, InjectKind::CallMechanism, "model", e.into_inner()).unwrap();
        let p = lib.payload(id).unwrap();
        assert_eq!(p.name(), format!("model{suffix}"));
        assert_eq!(p.param_shift(), 1);
        assert_eq!(lib.call_mechanism_name(id), format!("model{suffix}"));
        assert_eq!(lib.payload_id(InjectKind::CallMechanism, &format!("model{suffix}")), Some(id));
    }
}

#[test]
fn an_executable_script_accepts_the_five_pcode_elements_and_no_other() {
    let mut lib = PcodeInjectLibrary::new(0);
    for (i, tag) in [ELEM_PCODE, ELEM_CASE_PCODE, ELEM_ADDR_PCODE, ELEM_DEFAULT_PCODE, ELEM_SIZE_PCODE].into_iter().enumerate() {
        let mut e = Enc::new(Vec::new());
        e.open_element(tag).unwrap();
        param(&mut e, ELEM_INPUT, "idx", 4);
        param(&mut e, ELEM_OUTPUT, "out", 8);
        body(&mut e);
        e.close_element(tag).unwrap();
        let id = decode(&mut lib, InjectKind::ExecutablePcode, &format!("script{i}"), e.into_inner()).unwrap();
        assert_eq!(id, i as i32);
        let p = lib.payload(id).unwrap();
        assert_eq!((p.size_input(), p.size_output()), (1, 1));
        assert_eq!(lib.payload_id(InjectKind::ExecutablePcode, &format!("script{i}")), Some(id));
    }
    let mut e = Enc::new(Vec::new());
    e.open_element(ELEM_BODY).unwrap();
    e.close_element(ELEM_BODY).unwrap();
    let err = decode(&mut lib, InjectKind::ExecutablePcode, "bad", e.into_inner()).unwrap_err();
    assert!(err.to_string().contains("Expecting <pcode>"), "{err}");
}

#[test]
fn a_dynamic_payload_is_flagged() {
    let mut e = Enc::new(Vec::new());
    e.open_element(ELEM_PCODE).unwrap();
    e.write_bool(ATTRIB_DYNAMIC, true).unwrap();
    e.close_element(ELEM_PCODE).unwrap();
    let mut lib = PcodeInjectLibrary::new(0);
    let id = decode(&mut lib, InjectKind::ExecutablePcode, "dyn", e.into_inner()).unwrap();
    assert!(lib.payload(id).unwrap().is_dynamic());
}

#[test]
fn the_context_is_a_value_the_caller_fills() {
    use crate::decompiler::core::address::{Address, VarnodeData};
    let mut c = InjectContext::new();
    assert!(c.base_addr.is_invalid() && c.next_addr.is_invalid() && c.call_addr.is_invalid());
    c.base_addr = Address::new(SpaceId(2), 0x1000);
    c.input_list.push(VarnodeData::new(SpaceId(2), 8, 4));
    c.output.push(VarnodeData::new(SpaceId(2), 16, 4));
    c.clear();
    assert!(c.input_list.is_empty() && c.output.is_empty());
    assert_eq!(c.base_addr, Address::new(SpaceId(2), 0x1000));
}

#[test]
fn the_unique_base_is_what_the_library_was_made_with() {
    assert_eq!(PcodeInjectLibrary::new(0x40).unique_base(), 0x40);
    assert!(PcodeInjectLibrary::new(0).is_empty());
}
