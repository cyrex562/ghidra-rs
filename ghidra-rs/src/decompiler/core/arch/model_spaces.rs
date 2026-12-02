//! The conversion between the program model's address spaces, addresses and p-code and the
//! decompiler's: [`ModelSpaces`].
//!
//! Both [`ProgramDbDecompilerProgram`](super::ProgramDbDecompilerProgram) and
//! [`XmlTestProgram`](super::XmlTestProgram) get their p-code from a `SleighLanguage` and must
//! agree on how the model's spaces become decompiler [`SpaceId`]s (see the module docs of
//! `program_db` for the index rule), so the table and the op conversion live here once.

use std::collections::HashMap;
use std::sync::Arc;

use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::op_behavior::OpBehavior;
use crate::decompiler::core::pcode_raw::PcodeOpRaw;
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::opcodes::op_code::OpCode as CoreOpCode;
use crate::program::model::address::{
    Address as ModelAddress, AddressFactory, AddressSpace as ModelSpace, AddressSpaceType,
};
use crate::program::model::pcode::{OpCode as ModelOpCode, PcodeOp, Varnode};

use super::architecture::UniqueLayout;
use super::program_db::decompiler_index;

/// The model's index for the constant space (`SpaceNames.CONSTANT_SPACE_INDEX`).
const CONSTANT_INDEX: usize = 0;

/// The correspondence between a language's address spaces and decompiler [`SpaceId`]s, with the
/// conversion of model p-code to [`PcodeOpRaw`] that depends on it.
pub(super) struct ModelSpaces {
    /// The model space of each decompiler index.
    spaces: Vec<Option<Arc<ModelSpace>>>,
    /// The decompiler index of each model `space_id()` (the value that LOAD and STORE carry as
    /// their space operand).
    by_model_id: HashMap<i32, SpaceId>,
    behaviors: Vec<Option<OpBehavior>>,
}

impl ModelSpaces {
    /// Index every space of `factory`.
    ///
    /// # Errors
    /// Fails if two spaces get the same decompiler index, or the constant space is missing.
    pub(super) fn new(
        factory: &dyn AddressFactory,
        behaviors: Vec<Option<OpBehavior>>,
    ) -> CoreResult<Self> {
        let mut spaces: Vec<Option<Arc<ModelSpace>>> = Vec::new();
        let mut by_model_id = HashMap::new();
        for space in factory.get_all_address_spaces() {
            let Some(index) = decompiler_index(&space) else { continue };
            if spaces.len() <= index as usize {
                spaces.resize(index as usize + 1, None);
            }
            if let Some(prev) = &spaces[index as usize] {
                return Err(CoreError::low(format!(
                    "Address spaces {} and {} both have decompiler index {index}",
                    prev.name(),
                    space.name()
                )));
            }
            by_model_id.insert(space.space_id(), SpaceId(index));
            spaces[index as usize] = Some(space);
        }
        // The constant space is not always enumerated by a factory; the decompiler always has it.
        if spaces.is_empty() || spaces[CONSTANT_INDEX].is_none() {
            if spaces.is_empty() {
                spaces.push(None);
            }
            let constant = factory.get_constant_space().ok_or_else(|| CoreError::low("language has no constant space"))?;
            by_model_id.insert(constant.space_id(), SpaceId::CONSTANT);
            spaces[CONSTANT_INDEX] = Some(constant);
        }
        Ok(ModelSpaces { spaces, by_model_id, behaviors })
    }

    /// The model space at a decompiler index, if the language has one there.
    pub(super) fn model_space(&self, id: SpaceId) -> Option<&Arc<ModelSpace>> {
        self.spaces.get(id.index()).and_then(Option::as_ref)
    }

    /// Every model space with its decompiler index, in index order.
    pub(super) fn model_spaces(&self) -> impl Iterator<Item = (SpaceId, &Arc<ModelSpace>)> {
        self.spaces.iter().enumerate().filter_map(|(i, s)| s.as_ref().map(|s| (SpaceId(i as u8), s)))
    }

    /// The behavior registered for an op-code ordinal.
    pub(super) fn behavior(&self, ordinal: usize) -> Option<&OpBehavior> {
        self.behaviors.get(ordinal).and_then(Option::as_ref)
    }

    /// The decompiler index of a model space.
    pub(super) fn space_id_of(&self, space: &ModelSpace) -> Option<SpaceId> {
        self.by_model_id.get(&space.space_id()).copied()
    }

    /// The decompiler address of a model address, or `None` for a space the decompiler never
    /// sees.
    pub(super) fn to_address(&self, addr: &ModelAddress) -> Option<Address> {
        let space = self.space_id_of(addr.space())?;
        Some(Address::new(space, self.offset_of(addr)))
    }

    /// The offset the decompiler uses for a model address: the offset in addressable words, or
    /// for the constant space the value itself.
    pub(super) fn offset_of(&self, addr: &ModelAddress) -> u64 {
        if addr.space().space_type() == AddressSpaceType::Constant {
            addr.offset() as u64
        } else {
            addr.addressable_word_offset() as u64
        }
    }

    /// The model address of a decompiler address, or `None` for a space or offset the program
    /// model cannot hold.
    pub(super) fn to_model_address(&self, addr: &Address) -> Option<ModelAddress> {
        let space = self.spaces.get(addr.space.index())?.as_ref()?;
        Some(ModelAddress::new(
            Arc::clone(space),
            (addr.offset as i64).wrapping_mul(space.unit_size() as i64),
        ))
    }

    fn varnode_data(&self, vn: &Varnode) -> Result<VarnodeData, CoreError> {
        let space = self.space_id_of(vn.get_address().space()).ok_or_else(|| {
            CoreError::low(format!("p-code uses address space {} unknown to the decompiler", vn.get_address().space().name()))
        })?;
        let offset = self.offset_of(vn.get_address());
        // The decompiler's temporaries start at `UniqueLayout::Analysis`; a unique-space varnode
        // from the language must stay below it.
        if vn.get_address().space().space_type() == AddressSpaceType::Unique && offset >= UniqueLayout::Analysis.offset() {
            return Err(CoreError::low(format!(
                "unique space offset 0x{offset:x} reaches the range reserved for decompiler analysis"
            )));
        }
        Ok(VarnodeData::new(space, offset, vn.get_size().max(0) as u32))
    }

    /// One model p-code op as the decompiler's raw op, numbered `(addr, index)`.
    pub(super) fn raw_op(&self, op: &PcodeOp, addr: Address, index: u32) -> Result<PcodeOpRaw, CoreError> {
        let opcode = CoreOpCode::from_ordinal(op.opcode as usize)
            .ok_or_else(|| CoreError::low(format!("unknown p-code opcode {}", op.opcode as i32)))?;
        let behavior = self
            .behaviors
            .get(opcode.ordinal())
            .and_then(Option::as_ref)
            .ok_or_else(|| CoreError::low(format!("no behavior for p-code opcode {opcode:?}")))?;
        let mut raw = PcodeOpRaw::new(behavior.clone());
        raw.set_seq_num(addr, index);
        if let Some(out) = op.get_output() {
            raw.set_output(Some(self.varnode_data(out)?));
        }
        for (slot, input) in op.get_inputs().iter().enumerate() {
            let is_space_operand =
                slot == 0 && matches!(op.opcode, ModelOpCode::Load | ModelOpCode::Store);
            if is_space_operand {
                // The first operand of LOAD/STORE names a space: a constant holding the model's
                // space id. The decompiler holds the space's index (`<spaceid>`), 8 bytes wide.
                let model_id = input.get_offset() as i32;
                let space = self.by_model_id.get(&model_id).copied().ok_or_else(|| {
                    CoreError::low(format!("LOAD/STORE names an address space unknown to the decompiler: {model_id}"))
                })?;
                raw.add_input(VarnodeData::new(SpaceId::CONSTANT, space.0 as u64, 8));
            } else {
                raw.add_input(self.varnode_data(input)?);
            }
        }
        Ok(raw)
    }
}
