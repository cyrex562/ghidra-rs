//! The expansion of a compiler specification's p-code injection payload in an
//! [`InjectContext`], shared by every [`DecompilerProgram`](super::DecompilerProgram) whose
//! language is a `SleighLanguage`.
//!
//! The program side's `InjectPayloadSleigh::inject` cannot expand a template yet (it needs a
//! snippet walker that does not exist), so the expansion is ported here from
//! `InjectPayloadSleigh::setupParameters`, `SleighBuilder::dump`, `PcodeBuilder::build`,
//! `PcodeCacher` and `ConstTpl::fix`/`fixSpace` of the C++ decompiler, over the program side's
//! `ConstructTpl`. It depends on the compiler spec's inject library and on the
//! [`ModelSpaces`] conversion only, so the program database and the XML test program use the
//! same code; what differs between them is where the address of the instruction after the
//! injected one, and its call reference, come from ([`InstructionFacts`]). See
//! `docs/decompiler-shapes.md`, D15a and F2.

use crate::decompiler::core::address::{calc_mask, Address, VarnodeData};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::inject::{InjectContext, InjectKind};
use crate::decompiler::core::pcode_raw::PcodeOpRaw;
use crate::decompiler::core::space::SpaceId;
use crate::program::model::address::AddressSpaceType;
use crate::program::model::lang::inject_payload::InjectParameter;
use crate::program::model::lang::sleigh::template::{ConstTpl, ConstTplSelect, ConstTplType, ConstructTpl, VarnodeTpl};
use crate::program::model::lang::BasicCompilerSpec;

use super::model_spaces::ModelSpaces;

/// What the underlying instruction contributes to the placeholders of a template
/// (`inst_next` and `inst_ref`).
pub(super) struct InstructionFacts {
    /// The address after the instruction (`inst_next`).
    pub next: Address,
    /// The destination of the instruction's first primary call reference (`inst_ref`).
    pub refaddr: Option<Address>,
}


/// The values the placeholders of a template resolve to (`ParserWalker` in snippet state).
struct Walker<'w> {
    convert: &'w ModelSpaces,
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

impl Walker<'_> {
    fn handle(&self, index: i16) -> CoreResult<&VarnodeData> {
        usize::try_from(index)
            .ok()
            .and_then(|i| self.handles.get(i))
            .ok_or_else(|| CoreError::low(format!("p-code injection uses undefined operand {index}")))
    }

    fn addr_size(&self, space: SpaceId) -> u64 {
        self.convert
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
                self.convert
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
            wrap_offset(self.convert, space, offset)
        };
        Ok(VarnodeData::new(space, offset, size as u32))
    }
}

/// Wrap an offset to the extent of a space (`AddrSpace::wrapOffset`).
fn wrap_offset(convert: &ModelSpaces, space: SpaceId, offset: u64) -> u64 {
    match convert.model_space(space) {
        Some(s) => {
            let highest = (s.max_offset() as u64) / s.unit_size().max(1) as u64;
            offset & highest
        }
        None => offset,
    }
}

/// The unique space's decompiler index.
fn unique_space(convert: &ModelSpaces) -> CoreResult<SpaceId> {
    convert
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
/// `PcodeBuilder::build` over a snippet, through the `PcodeCacher`: the ops of the template
/// with their placeholders resolved, labels turned into relative offsets.
fn build_template(convert: &ModelSpaces, template: &ConstructTpl, walker: &Walker<'_>) -> CoreResult<Vec<PcodeOpRaw>> {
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
                let behavior = convert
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
/// The p-code of the payload `name` of the compiler specification `spec`, resolved in `context`
/// (`DecompileCallback.getPcodeInject`). `facts` supplies the underlying instruction's
/// contribution; it is called only for payload kinds that have an instruction (not executable
/// p-code, whose fake context stands in).
pub(super) fn expand_inject(
    convert: &ModelSpaces,
    spec: &BasicCompilerSpec,
    name: &str,
    kind: InjectKind,
    context: &InjectContext,
    facts: impl FnOnce(&Address) -> CoreResult<InstructionFacts>,
) -> CoreResult<Vec<PcodeOpRaw>> {
    let missing = || CoreError::low(format!("No p-code injection with name: {name}"));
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
    check_parameter_restrictions(context, &inputs, &outputs, &source)?;

    let base = context.base_addr;
    let (next, refaddr) = if kind == InjectKind::ExecutablePcode {
        // Executable p-code has no underlying instruction: the fake context stands
        (context.next_addr, None)
    } else {
        let facts = facts(&base)?;
        (facts.next, facts.refaddr)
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
    let walker = Walker { convert, base, next, refaddr, dest: context.call_addr, handles, unique: unique_space(convert)? };
    build_template(convert, &template, &walker)
}
