//! P-code injection over the program model: the payloads of the language's compiler
//! specification instantiated in an [`InjectContext`], and the processor specification as the
//! decompiler wants it.
//!
//! The template expansion itself is shared with the XML test program: see
//! [`inject_expand`](super::super::inject_expand). See `docs/decompiler-shapes.md`, D15a and F2.

use std::any::Any;

use crate::program::model::lang::BasicCompilerSpec;

use super::*;

use crate::decompiler::core::inject::{InjectContext, InjectKind};
use crate::program::model::lang::inject_payload_jump_assist::InjectPayloadJumpAssist;
use crate::program::model::lang::inject_payload_segment::InjectPayloadSegment;
use crate::program::model::lang::inject_payload_sleigh::InjectPayloadSleigh;
use super::super::inject_expand::{expand_inject, InstructionFacts};
use super::super::ids::ATTRIB_VECTOR_LANE_SIZES;
use crate::decompiler::core::userop::{ATTRIB_INPUTOP, ATTRIB_OUTPUTOP};
use crate::program::model::pcode::address_xml;
use crate::program::model::pcode::ids::{
    ElementId, ATTRIB_DYNAMIC, ATTRIB_FORMAT, ATTRIB_INCIDENTALCOPY, ATTRIB_NAME, ATTRIB_PARAMSHIFT, ATTRIB_SIZE,
    ATTRIB_VOLATILE, ELEM_ADDR_PCODE, ELEM_CASE_PCODE, ELEM_DEFAULT_PCODE, ELEM_INPUT, ELEM_JUMPASSIST, ELEM_OUTPUT,
    ELEM_PROCESSOR_SPEC, ELEM_RANGE, ELEM_REGISTER, ELEM_REGISTER_DATA, ELEM_SIZE_PCODE, ELEM_VOLATILE,
};
use std::sync::Arc;

impl ProgramDbDecompilerProgram<'_> {
    /// The p-code of the payload `name` of the language's compiler specification, resolved in
    /// `context` (`DecompileCallback.getPcodeInject`): the next address is the instruction's
    /// fall-through and `inst_ref` its first primary call reference.
    pub(super) fn inject_pcode_ops(&self, name: &str, kind: InjectKind, context: &InjectContext) -> CoreResult<Vec<PcodeOpRaw>> {
        let spec = self
            .program
            .basic_compiler_spec()
            .ok_or_else(|| CoreError::low("the program's compiler spec is not offered by its language"))?;
        expand_inject(&self.convert, &spec, name, kind, context, |base| {
            let model = self
                .to_model_address(base)
                .ok_or_else(|| CoreError::low(format!("pcode inject error at {:?}:0x{:x}: unknown address space", base.space, base.offset)))?;
            let instr = self.instruction_at(&model).ok_or_else(|| {
                CoreError::low(format!("pcode inject error at {:?}:0x{:x}: instruction not found", base.space, base.offset))
            })?;
            let next = self
                .to_address(&model.add_wrap(i64::from(instr.get_default_fall_through_offset())))
                .ok_or_else(|| CoreError::low("the instruction falls through to an address the decompiler cannot name"))?;
            let refaddr = self
                .program
                .references_from(&model)
                .iter()
                .find(|r| r.is_primary() && r.reference_type().is_call())
                .and_then(|r| self.to_address(&r.to_address()));
            Ok(InstructionFacts { next, refaddr })
        })
    }

    /// The `<processor_spec>` document: what the language's processor specification declared
    /// that the decompiler reads, as `DecompInterface` sends it (it sends the `.pspec` text):
    /// the `<segmentop>` and `<jumpassist>` elements, the `<volatile>` element with its op names
    /// and ranges, and the `<register_data>` registers that have lane sizes or are volatile.
    pub(super) fn encode_processor_spec(&self) -> CoreResult<Vec<u8>> {
        let spec = self
            .program
            .basic_compiler_spec()
            .ok_or_else(|| CoreError::low("the program's compiler spec is not offered by its language"))?;
        encode_processor_spec(&spec, &self.language)
    }
}

/// The `<processor_spec>` document of `language` with the compiler specification `spec` (the
/// `.pspec` content `DecompInterface` sends), shared by the program database's program and the
/// data tests' program. The empty document if the specification declares nothing the decompiler
/// reads.
pub(in crate::decompiler::core::arch) fn encode_processor_spec(
    spec: &BasicCompilerSpec,
    language: &SleighLanguage,
) -> CoreResult<Vec<u8>> {
    {
        let library = spec.pcode_inject_library();
        let from_pspec = |p: &Arc<dyn InjectPayloadSleigh>| p.get_source().starts_with("pspec");
        let mut encoder = PackedEncode::new(Vec::<u8>::new());
        let mut any = false;
        encoder.open_element(ELEM_PROCESSOR_SPEC)?;
        // jump-assist payloads of one <jumpassist> element are named `<name>_<script>`
        let mut groups: Vec<(String, Vec<(ElementId, Arc<dyn InjectPayloadSleigh>)>)> = Vec::new();
        for payload in library.get_exe_pcode_payloads().filter(|p| from_pspec(p)) {
            let any_payload: &dyn Any = payload.as_any();
            if let Some(segment) = any_payload.downcast_ref::<InjectPayloadSegment>() {
                segment.encode(&mut encoder)?;
                any = true;
            } else if any_payload.downcast_ref::<InjectPayloadJumpAssist>().is_some() {
                let name = payload.get_name();
                let Some((base, suffix)) = name.rsplit_once('_') else { continue };
                let elem = match suffix {
                    "index2case" => ELEM_CASE_PCODE,
                    "index2addr" => ELEM_ADDR_PCODE,
                    "defaultaddr" => ELEM_DEFAULT_PCODE,
                    "calcsize" => ELEM_SIZE_PCODE,
                    _ => continue,
                };
                match groups.iter_mut().find(|g| g.0 == base) {
                    Some(g) => g.1.push((elem, Arc::clone(payload))),
                    None => groups.push((base.to_string(), vec![(elem, Arc::clone(payload))])),
                }
            }
        }
        for (base, members) in groups {
            encoder.open_element(ELEM_JUMPASSIST)?;
            encoder.write_string(ATTRIB_NAME, &base)?;
            for (elem, payload) in members {
                encode_script(&mut encoder, elem, payload.as_ref())?;
            }
            encoder.close_element(ELEM_JUMPASSIST)?;
            any = true;
        }
        let data = language.pspec_decompiler_data();
        if let Some(ops) = data.volatile_ops() {
            encoder.open_element(ELEM_VOLATILE)?;
            encoder.write_string(ATTRIB_INPUTOP, &ops.input_op)?;
            encoder.write_string(ATTRIB_OUTPUTOP, &ops.output_op)?;
            if let Some(format) = &ops.format {
                encoder.write_string(ATTRIB_FORMAT, format)?;
            }
            for (first, last) in data.volatile_ranges() {
                encoder.open_element(ELEM_RANGE)?;
                address_xml::encode_attributes_range(&mut encoder, first, last)?;
                encoder.close_element(ELEM_RANGE)?;
            }
            encoder.close_element(ELEM_VOLATILE)?;
            any = true;
        }
        if !data.register_data().is_empty() {
            encoder.open_element(ELEM_REGISTER_DATA)?;
            for reg in data.register_data() {
                encoder.open_element(ELEM_REGISTER)?;
                encoder.write_string(ATTRIB_NAME, &reg.name)?;
                if let Some(sizes) = &reg.lane_sizes {
                    encoder.write_string(ATTRIB_VECTOR_LANE_SIZES, sizes)?;
                }
                if reg.volatile {
                    encoder.write_bool(ATTRIB_VOLATILE, true)?;
                }
                encoder.close_element(ELEM_REGISTER)?;
            }
            encoder.close_element(ELEM_REGISTER_DATA)?;
            any = true;
        }
        encoder.close_element(ELEM_PROCESSOR_SPEC)?;
        // no element: no document
        Ok(if any { encoder.into_inner() } else { Vec::new() })
    }
}

/// Encode one script of a `<jumpassist>` as the element the decompiler expects, with the flags
/// and parameters of the payload (the body is never read by the decompiler).
fn encode_script(encoder: &mut dyn Encoder, elem: ElementId, payload: &dyn InjectPayloadSleigh) -> io::Result<()> {
    encoder.open_element(elem)?;
    if payload.get_param_shift() != 0 {
        encoder.write_signed_integer(ATTRIB_PARAMSHIFT, i64::from(payload.get_param_shift()))?;
    }
    if payload.pcode_template().is_none() && payload.parse_string().is_none() {
        encoder.write_bool(ATTRIB_DYNAMIC, true)?;
    }
    if payload.is_incidental_copy() {
        encoder.write_bool(ATTRIB_INCIDENTALCOPY, true)?;
    }
    for param in payload.get_input() {
        encoder.open_element(ELEM_INPUT)?;
        encoder.write_string(ATTRIB_NAME, param.get_name())?;
        encoder.write_signed_integer(ATTRIB_SIZE, i64::from(param.get_size()))?;
        encoder.close_element(ELEM_INPUT)?;
    }
    for param in payload.get_output() {
        encoder.open_element(ELEM_OUTPUT)?;
        encoder.write_string(ATTRIB_NAME, param.get_name())?;
        encoder.write_signed_integer(ATTRIB_SIZE, i64::from(param.get_size()))?;
        encoder.close_element(ELEM_OUTPUT)?;
    }
    encoder.close_element(elem)
}
