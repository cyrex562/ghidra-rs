//! P-code injection over the program model: the payloads of the language's compiler
//! specification instantiated in an [`InjectContext`], and the processor specification as the
//! decompiler wants it.
//!
//! The program side's `InjectPayloadSleigh::inject` cannot expand a template yet (it needs a
//! snippet walker that does not exist), so the expansion is ported here from
//! `InjectPayloadSleigh::setupParameters`, `SleighBuilder::dump`, `PcodeBuilder::build`,
//! `PcodeCacher` and `ConstTpl::fix`/`fixSpace` of the C++ decompiler, over the program side's
//! `ConstructTpl`. See `docs/decompiler-shapes.md`, D15a.

use std::any::Any;

use super::*;

use crate::decompiler::core::address::calc_mask;
use crate::decompiler::core::inject::{InjectContext, InjectKind};
use crate::program::model::lang::inject_payload::InjectParameter;
use crate::program::model::lang::inject_payload_jump_assist::InjectPayloadJumpAssist;
use crate::program::model::lang::inject_payload_segment::InjectPayloadSegment;
use crate::program::model::lang::inject_payload_sleigh::InjectPayloadSleigh;
use crate::program::model::lang::sleigh::template::{ConstTpl, ConstTplSelect, ConstTplType, ConstructTpl, VarnodeTpl};
use super::super::ids::ATTRIB_VECTOR_LANE_SIZES;
use crate::decompiler::core::userop::{ATTRIB_INPUTOP, ATTRIB_OUTPUTOP};
use crate::program::model::pcode::address_xml;
use crate::program::model::pcode::ids::{
    ElementId, ATTRIB_DYNAMIC, ATTRIB_FORMAT, ATTRIB_INCIDENTALCOPY, ATTRIB_NAME, ATTRIB_PARAMSHIFT, ATTRIB_SIZE,
    ATTRIB_VOLATILE, ELEM_ADDR_PCODE, ELEM_CASE_PCODE, ELEM_DEFAULT_PCODE, ELEM_INPUT, ELEM_JUMPASSIST, ELEM_OUTPUT,
    ELEM_PROCESSOR_SPEC, ELEM_RANGE, ELEM_REGISTER, ELEM_REGISTER_DATA, ELEM_SIZE_PCODE, ELEM_VOLATILE,
};
use std::sync::Arc;

/// The values the placeholders of a template resolve to (`ParserWalker` in snippet state).
struct Walker<'w, 'a> {
    program: &'w ProgramDbDecompilerProgram<'a>,
    base: Address,
    next: Address,
    refaddr: Option<Address>,
    dest: Address,
    /// The varnode of each parameter, by the parameter's index (the `FixedHandle`s).
    handles: Vec<VarnodeData>,
    unique: SpaceId,
}

/// The decompiler offset of `value` bytes shifted down, for a handle of `VOffsetPlus` into a
/// constant.
fn shifted(value: u64, bytes: u64) -> u64 {
    value.checked_shr((8 * bytes) as u32).unwrap_or(0)
}

impl Walker<'_, '_> {
    fn handle(&self, index: i16) -> CoreResult<&VarnodeData> {
        usize::try_from(index)
            .ok()
            .and_then(|i| self.handles.get(i))
            .ok_or_else(|| CoreError::low(format!("p-code injection uses undefined operand {index}")))
    }

    fn addr_size(&self, space: SpaceId) -> u64 {
        self.program
            .convert
            .model_space(space)
            .map_or(0, |s| (s.size().max(0) as u64 + 7) / 8)
    }

    /// `ConstTpl::fix`: the value of a constant in this context.
    fn fix(&self, c: &ConstTpl) -> CoreResult<u64> {
        Ok(match c.tp {
            ConstTplType::JStart => self.base.offset,
            ConstTplType::JNext => self.next.offset,
            ConstTplType::JNext2 => return Err(CoreError::low("Cannot use inst_next2 in a p-code injection")),
            ConstTplType::JFlowRef => self
                .refaddr
                .ok_or_else(|| CoreError::low("The p-code injection uses inst_ref, but the instruction has no call reference"))?
                .offset,
            ConstTplType::JFlowRefSize => self
                .refaddr
                .map(|a| self.addr_size(a.space))
                .ok_or_else(|| CoreError::low("The p-code injection uses inst_ref, but the instruction has no call reference"))?,
            ConstTplType::JFlowDest => self.dest.offset,
            ConstTplType::JFlowDestSize => self.addr_size(self.dest.space),
            ConstTplType::JCurSpaceSize => self.addr_size(self.base.space),
            ConstTplType::JCurSpace => self.base.space.0 as u64,
            ConstTplType::Handle => {
                let hand = self.handle(c.handle_index)?;
                match c.select {
                    Some(ConstTplSelect::VSpace) => hand.space.0 as u64,
                    Some(ConstTplSelect::VOffset) => hand.offset,
                    Some(ConstTplSelect::VSize) => hand.size as u64,
                    Some(ConstTplSelect::VOffsetPlus) => {
                        if hand.space != SpaceId::CONSTANT {
                            // Adjust offset by truncation amount
                            hand.offset.wrapping_add(c.value_real & 0xffff)
                        } else {
                            // A constant: return a shifted value
                            shifted(hand.offset, c.value_real >> 16)
                        }
                    }
                    None => return Err(CoreError::low("handle constant has no selector")),
                }
            }
            ConstTplType::JRelative | ConstTplType::Real => c.value_real,
            ConstTplType::SpaceId => {
                let space = c.value_spaceid.as_ref().ok_or_else(|| CoreError::low("space constant has no space"))?;
                self.program
                    .space_id_of(space)
                    .ok_or_else(|| CoreError::low(format!("p-code injection names address space {} unknown to the decompiler", space.name())))?
                    .0 as u64
            }
        })
    }

    /// `ConstTpl::fixSpace`: the address space a constant stands for.
    fn fix_space(&self, c: &ConstTpl) -> CoreResult<SpaceId> {
        match c.tp {
            ConstTplType::JCurSpace => Ok(self.base.space),
            ConstTplType::Handle if c.select == Some(ConstTplSelect::VSpace) => Ok(self.handle(c.handle_index)?.space),
            ConstTplType::SpaceId => self.fix(c).map(|v| SpaceId(v as u8)),
            ConstTplType::JFlowRef => self
                .refaddr
                .map(|a| a.space)
                .ok_or_else(|| CoreError::low("The p-code injection uses inst_ref, but the instruction has no call reference")),
            _ => Err(CoreError::low("ConstTpl is not a spaceid as expected")),
        }
    }

    /// `SleighBuilder::generateLocation`: a concrete varnode from its template.
    fn location(&self, vn: &VarnodeTpl) -> CoreResult<VarnodeData> {
        let space = self.fix_space(&vn.space)?;
        let size = self.fix(&vn.size)?;
        let offset = self.fix(&vn.offset)?;
        let offset = if space == SpaceId::CONSTANT {
            offset & calc_mask(size as i32)
        } else if space == self.unique {
            offset
        } else {
            self.program.wrap_offset(space, offset)
        };
        Ok(VarnodeData::new(space, offset, size as u32))
    }
}

impl ProgramDbDecompilerProgram<'_> {
    /// Wrap an offset to the extent of a space (`AddrSpace::wrapOffset`).
    fn wrap_offset(&self, space: SpaceId, offset: u64) -> u64 {
        match self.convert.model_space(space) {
            Some(s) => {
                let highest = (s.max_offset() as u64) / s.unit_size().max(1) as u64;
                offset & highest
            }
            None => offset,
        }
    }

    /// The unique space's decompiler index.
    fn unique_space(&self) -> CoreResult<SpaceId> {
        self.convert
            .model_spaces()
            .find_map(|(id, s)| (s.space_type() == AddressSpaceType::Unique).then_some(id))
            .ok_or_else(|| CoreError::low("the language has no unique space"))
    }

    /// `InjectPayloadSleigh::checkParameterRestrictions`: the context's storage must fit the
    /// payload's declared parameters.
    fn check_parameter_restrictions(
        context: &InjectContext,
        inputs: &[InjectParameter],
        outputs: &[InjectParameter],
        source: &str,
    ) -> CoreResult<()> {
        if inputs.len() != context.input_list.len() {
            return Err(CoreError::low(format!(
                "Injection parameter list has different number of parameters than p-code operation: {source}"
            )));
        }
        for (param, vn) in inputs.iter().zip(&context.input_list) {
            let sz = param.get_size();
            if sz != 0 && sz as i64 != vn.size as i64 {
                return Err(CoreError::low(format!("P-code input parameter size does not match injection specification: {source}")));
            }
        }
        if outputs.len() != context.output.len() {
            return Err(CoreError::low(format!("Injection output does not match output of p-code operation: {source}")));
        }
        for (param, vn) in outputs.iter().zip(&context.output) {
            let sz = param.get_size();
            if sz != 0 && sz as i64 != vn.size as i64 {
                return Err(CoreError::low(format!("P-code output size does not match injection specification: {source}")));
            }
        }
        Ok(())
    }

    /// The p-code of the payload `name` of the language's compiler specification, resolved in
    /// `context` (`DecompileCallback.getPcodeInject`).
    pub(super) fn inject_pcode_ops(&self, name: &str, kind: InjectKind, context: &InjectContext) -> CoreResult<Vec<PcodeOpRaw>> {
        let missing = || CoreError::low(format!("No p-code injection with name: {name}"));
        let spec = self
            .program
            .basic_compiler_spec()
            .ok_or_else(|| CoreError::low("the program's compiler spec is not offered by its language"))?;
        let payload = spec.pcode_inject_library().get_sleigh_payload(kind.code(), name).ok_or_else(missing)?;
        let template = spec
            .pcode_inject_library()
            .compiled_template(payload.as_ref())
            .map_err(|e| CoreError::low(format!("The p-code of injection {name} does not compile: {e}")))?
            .ok_or_else(|| {
                CoreError::low(format!("The p-code injection {name} generates its p-code dynamically and has none to give"))
            })?;
        let inputs = payload.get_input();
        let outputs = payload.get_output();
        let source = payload.get_source();
        Self::check_parameter_restrictions(context, &inputs, &outputs, &source)?;

        let base = context.base_addr;
        let (next, refaddr) = if kind == InjectKind::ExecutablePcode {
            // Executable p-code has no underlying instruction: the fake context stands
            (context.next_addr, None)
        } else {
            let model = self
                .to_model_address(&base)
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
            (next, refaddr)
        };

        // setupParameters: every parameter's index names the handle holding its varnode
        let mut handles = vec![None; inputs.len() + outputs.len()];
        for (param, vn) in inputs.iter().zip(&context.input_list).chain(outputs.iter().zip(&context.output)) {
            let slot = usize::try_from(param.get_index())
                .ok()
                .filter(|&i| i < handles.len())
                .ok_or_else(|| CoreError::low(format!("Bad index of injection parameter {}", param.get_name())))?;
            handles[slot] = Some(*vn);
        }
        let handles = handles
            .into_iter()
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| CoreError::low(format!("Injection parameters of {name} are not consecutively indexed")))?;
        let walker = Walker { program: self, base, next, refaddr, dest: context.call_addr, handles, unique: self.unique_space()? };
        self.build_template(&template, &walker)
    }

    /// `PcodeBuilder::build` over a snippet, through the `PcodeCacher`: the ops of the template
    /// with their placeholders resolved, labels turned into relative offsets.
    fn build_template(&self, template: &ConstructTpl, walker: &Walker<'_, '_>) -> CoreResult<Vec<PcodeOpRaw>> {
        use crate::decompiler::opcodes::op_code::OpCode as Code;
        let mut ops: Vec<PcodeOpRaw> = Vec::new();
        let mut labels: Vec<Option<usize>> = Vec::new();
        // (op index, label id): relative branch targets awaiting resolution
        let mut label_refs: Vec<(usize, u64)> = Vec::new();
        for tpl in &template.vec {
            match tpl.opc {
                Code::CpuiMultiequal => return Err(CoreError::low("build directive in a p-code injection")),
                Code::CpuiIndirect => return Err(CoreError::low("delayslot directive in a p-code injection")),
                Code::CpuiPtrsub => return Err(CoreError::low("crossbuild directive in a p-code injection")),
                Code::CpuiPtradd => {
                    // A label: the id is the offset of its first input
                    let id = tpl
                        .input
                        .first()
                        .map(|v| v.offset.value_real as usize)
                        .ok_or_else(|| CoreError::low("label directive without an id"))?;
                    if labels.len() <= id {
                        labels.resize(id + 1, None);
                    }
                    labels[id] = Some(ops.len());
                }
                opc => {
                    let behavior = self
                        .convert
                        .behavior(opc.ordinal())
                        .ok_or_else(|| CoreError::low(format!("no behavior for p-code opcode {opc:?}")))?;
                    let mut raw = PcodeOpRaw::new(behavior.clone());
                    raw.set_seq_num(walker.base, ops.len() as u32);
                    for (slot, vn) in tpl.input.iter().enumerate() {
                        let mut data = walker.location(vn)?;
                        if slot == 0 && matches!(opc, Code::CpuiLoad | Code::CpuiStore) {
                            // The space operand: the decompiler's space index, 8 bytes wide (D4)
                            data.size = 8;
                        }
                        raw.add_input(data);
                    }
                    if tpl.input.first().is_some_and(|v| v.offset.tp == ConstTplType::JRelative) {
                        label_refs.push((ops.len(), raw.input(0).offset));
                    }
                    if let Some(out) = &tpl.output {
                        raw.set_output(Some(walker.location(out)?));
                    }
                    ops.push(raw);
                }
            }
        }
        // PcodeCacher::resolveRelatives
        for (index, id) in label_refs {
            let target = usize::try_from(id)
                .ok()
                .and_then(|i| labels.get(i).copied().flatten())
                .ok_or_else(|| CoreError::low("Reference to non-existant sleigh label"))?;
            let size = ops[index].input(0).size;
            let rel = (target as i64 - index as i64) as u64 & calc_mask(size as i32);
            let mut inputs = ops[index].inputs().to_vec();
            inputs[0].offset = rel;
            ops[index].clear_inputs();
            for input in inputs {
                ops[index].add_input(input);
            }
        }
        Ok(ops)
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
        let data = self.language.pspec_decompiler_data();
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
