//! [`DecompilerProgram`] over the crate's `ProgramDB`: what `DecompileCallback` serves to the
//! native decompiler, answered directly.
//!
//! This is the one place that converts between the program model (`program::model::address`,
//! `program::model::pcode`) and the decompiler core (`SpaceId`, `Address`, `VarnodeData`).
//!
//! # Space indices
//!
//! The decompiler's [`SpaceId`] of a model space is the index the model gives it
//! (`AddressSpace::unique`, which is the index the `.sla` file assigned), except that the
//! constant space is always 0 and the `OTHER` space always 1 (`SpaceNames`). This is what
//! `SleighLanguage.encodeTranslator` writes as each space's `index`, so the table the
//! [`Architecture`](super::Architecture) decodes from [`encode_translator`]'s output agrees with
//! the indices used here without any lookup.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use crate::app::util::pseudo_disassembler::PseudoDisassembler;
use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::float_format::FloatFormatSet;
use crate::decompiler::core::global_context::{TrackedContext, TrackedSet};
use crate::decompiler::core::load_image::DataUnavailError;
use crate::decompiler::core::op_behavior::OpBehavior;
use crate::decompiler::core::pcode_raw::PcodeOpRaw;
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::space_manager::RegisterLookup;
use crate::decompiler::opcodes::op_code::OpCode as CoreOpCode;
use crate::program::database::mem::memory_map_db::MemoryMapDB;
use crate::program::database::ProgramDB;
use crate::program::model::address::{
    Address as ModelAddress, AddressFactory, AddressSpace as ModelSpace, AddressSpaceType,
};
use crate::program::model::lang::sleigh::SleighLanguage;
use crate::program::model::lang::{CompilerSpec, Language, Register};
use crate::program::model::listing::{Instruction, Program, ProgramContext};
use crate::program::model::mem::Memory;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{
    ATTRIB_BIGENDIAN, ATTRIB_DEFAULTSPACE, ATTRIB_DELAY, ATTRIB_INDEX, ATTRIB_NAME,
    ATTRIB_PHYSICAL, ATTRIB_SIZE, ATTRIB_SPACE, ATTRIB_UNIQBASE, ATTRIB_WORDSIZE, ELEM_SLEIGH,
    ELEM_SPACE, ELEM_SPACES, ELEM_SPACE_OTHER, ELEM_SPACE_UNIQUE, ELEM_TRUNCATE_SPACE,
};
use crate::program::model::pcode::packed::PackedEncode;
use crate::program::model::pcode::{OpCode as ModelOpCode, PcodeOp};

use super::architecture::UniqueLayout;
use super::program::{DecompilerProgram, InstrPcode, InstrPcodeError};

/// The model's index for the constant space (`SpaceNames.CONSTANT_SPACE_INDEX`).
const CONSTANT_INDEX: u8 = 0;
/// The model's index for the `OTHER` space (`SpaceNames.OTHER_SPACE_INDEX`).
const OTHER_INDEX: u8 = 1;

/// The decompiler index of a model space, or `None` for a space the decompiler never sees
/// (stack, join, register-less pseudo spaces, ...) or whose index does not fit.
fn decompiler_index(space: &ModelSpace) -> Option<u8> {
    match space.space_type() {
        AddressSpaceType::Constant => Some(CONSTANT_INDEX),
        AddressSpaceType::Other => Some(OTHER_INDEX),
        AddressSpaceType::Ram | AddressSpaceType::Register | AddressSpaceType::Unique => {
            let index = space.unique();
            (index > OTHER_INDEX as i32 && index <= SpaceId::MAX_INDEX as i32).then_some(index as u8)
        }
        _ => None,
    }
}

/// Encode the `<sleigh>` element sent to the decompiler for `language`
/// (`SleighLanguage.encodeTranslator`): endianness, the start of the unique space available to
/// the decompiler, every `RAM`, `register`, `unique` and `OTHER` space of `factory`, and the
/// spaces the language description truncates.
///
/// Like Java, spaces of any other type (constant, stack, join, `CODE`, ...) are not written;
/// the decompiler creates the ones it needs. The `OTHER` space is written with the index the
/// decompiler requires of it (1).
pub fn encode_translator(
    language: &SleighLanguage,
    factory: &dyn AddressFactory,
    unique_offset: u64,
    encoder: &mut dyn Encoder,
) -> io::Result<()> {
    encoder.open_element(ELEM_SLEIGH)?;
    encoder.write_bool(ATTRIB_BIGENDIAN, language.is_big_endian())?;
    encoder.write_unsigned_integer(ATTRIB_UNIQBASE, unique_offset)?;
    encoder.open_element(ELEM_SPACES)?;
    let default = factory
        .get_default_address_space()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "language has no default space"))?;
    encoder.write_string(ATTRIB_DEFAULTSPACE, default.name())?;

    for space in factory.get_all_address_spaces() {
        let (tag, delay) = match space.space_type() {
            AddressSpaceType::Ram => (ELEM_SPACE, 1),
            AddressSpaceType::Register => (ELEM_SPACE, 0),
            AddressSpaceType::Unique => (ELEM_SPACE_UNIQUE, 0),
            AddressSpaceType::Other => (ELEM_SPACE_OTHER, 0),
            _ => continue,
        };
        let index = decompiler_index(&space).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("space {} has an index the decompiler cannot use: {}", space.name(), space.unique()),
            )
        })?;
        encoder.open_element(tag)?;
        encoder.write_string(ATTRIB_NAME, space.name())?;
        encoder.write_signed_integer(ATTRIB_INDEX, index as i64)?;
        let bits = space.size().min(64); // size in bits
        encoder.write_signed_integer(ATTRIB_SIZE, ((bits + 7) / 8) as i64)?;
        if space.unit_size() > 1 {
            encoder.write_unsigned_integer(ATTRIB_WORDSIZE, space.unit_size() as u64)?;
        }
        encoder.write_bool(ATTRIB_BIGENDIAN, language.is_big_endian())?;
        encoder.write_signed_integer(ATTRIB_DELAY, delay)?;
        encoder.write_bool(ATTRIB_PHYSICAL, true)?;
        encoder.close_element(tag)?;
    }
    encoder.close_element(ELEM_SPACES)?;

    if let Some(description) = language.get_sleigh_language_description() {
        let mut names: Vec<String> = description.get_truncated_space_names().into_iter().collect();
        names.sort();
        for name in names {
            let size = description.get_truncated_space_size(&name).unwrap_or(0);
            encoder.open_element(ELEM_TRUNCATE_SPACE)?;
            encoder.write_string(ATTRIB_SPACE, &name)?;
            encoder.write_signed_integer(ATTRIB_SIZE, size as i64)?;
            encoder.close_element(ELEM_TRUNCATE_SPACE)?;
        }
    }
    encoder.close_element(ELEM_SLEIGH)
}

/// A [`DecompilerProgram`] over an open `ProgramDB`.
///
/// Cheap to build and `Sync`; build one per program, then one
/// [`Architecture`](super::Architecture) per decompiling thread.
pub struct ProgramDbDecompilerProgram<'a> {
    program: &'a ProgramDB,
    /// Another handle on the same program, owned: the instructions the listing builds keep an
    /// `Arc<dyn Program>` (their p-code overrides read the program's references).
    shared: Arc<ProgramDB>,
    language: Arc<SleighLanguage>,
    factory: Arc<dyn AddressFactory>,
    memory: Arc<dyn Memory>,
    /// The model space of each decompiler index.
    spaces: Vec<Option<Arc<ModelSpace>>>,
    /// The decompiler index of each model `space_id()` (the value that LOAD and STORE carry as
    /// their space operand).
    by_model_id: HashMap<i32, SpaceId>,
    floats: FloatFormatSet,
    behaviors: Vec<Option<OpBehavior>>,
}

impl<'a> ProgramDbDecompilerProgram<'a> {
    /// Wrap `program`.
    ///
    /// # Errors
    /// Fails if the language's spaces cannot be given distinct decompiler indices, or its
    /// unique space starts inside the range reserved for decompiler analysis
    /// ([`UniqueLayout::Analysis`]): the temporaries the decompiler allocates would then collide
    /// with the language's.
    pub fn new(program: &'a ProgramDB) -> CoreResult<Self> {
        let language = Arc::clone(program.get_language());
        let factory: Arc<dyn AddressFactory> = SleighLanguage::get_address_factory(&language);
        let unique_base = language.get_unique_base();
        if unique_base >= UniqueLayout::Analysis.offset() {
            return Err(CoreError::low(format!(
                "The unique space base 0x{unique_base:x} reaches the range reserved for decompiler analysis (0x{:x})",
                UniqueLayout::Analysis.offset()
            )));
        }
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
        if spaces.is_empty() || spaces[CONSTANT_INDEX as usize].is_none() {
            if spaces.is_empty() {
                spaces.push(None);
            }
            let constant = factory.get_constant_space().ok_or_else(|| CoreError::low("language has no constant space"))?;
            by_model_id.insert(constant.space_id(), SpaceId::CONSTANT);
            spaces[CONSTANT_INDEX as usize] = Some(constant);
        }
        let memory = MemoryMapDB::as_memory(&program.get_memory());
        let floats = FloatFormatSet::with_defaults();
        let behaviors = OpBehavior::register_instructions(Some(Arc::new(floats.clone())));
        Ok(ProgramDbDecompilerProgram { program, shared: Arc::new(program.shared_handle()), language, factory, memory, spaces, by_model_id, floats, behaviors })
    }

    /// The program this wraps.
    pub fn program(&self) -> &'a ProgramDB {
        self.program
    }

    /// The decompiler index of a model space.
    fn space_id_of(&self, space: &ModelSpace) -> Option<SpaceId> {
        self.by_model_id.get(&space.space_id()).copied()
    }

    /// The decompiler address of a model address, or `None` for a space the decompiler never
    /// sees.
    pub fn to_address(&self, addr: &ModelAddress) -> Option<Address> {
        let space = self.space_id_of(addr.space())?;
        Some(Address::new(space, self.offset_of(addr)))
    }

    /// The offset the decompiler uses for a model address: the offset in addressable words, or
    /// for the constant space the value itself.
    fn offset_of(&self, addr: &ModelAddress) -> u64 {
        if addr.space().space_type() == AddressSpaceType::Constant {
            addr.offset() as u64
        } else {
            addr.addressable_word_offset() as u64
        }
    }

    /// The model address of a decompiler address, or `None` for a space or offset the program
    /// model cannot hold.
    pub fn to_model_address(&self, addr: &Address) -> Option<ModelAddress> {
        let space = self.spaces.get(addr.space.index())?.as_ref()?;
        Some(ModelAddress::new(
            Arc::clone(space),
            (addr.offset as i64).wrapping_mul(space.unit_size() as i64),
        ))
    }

    fn varnode_data(&self, vn: &crate::program::model::pcode::Varnode) -> Result<VarnodeData, CoreError> {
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

    fn raw_op(&self, op: &PcodeOp, addr: Address, index: u32) -> Result<PcodeOpRaw, CoreError> {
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

    /// The instruction at `addr`: the listing's, or else one disassembled in place without
    /// changing the program (`DecompileCallback.getInstruction`).
    fn instruction_at(&self, addr: &ModelAddress) -> Option<Arc<dyn Instruction>> {
        {
            let listing = self.program.get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            if let Some(id) = listing.instruction_at(addr) {
                let program: Arc<dyn Program> = self.shared.clone();
                let instruction = listing.to_instruction(id, &*self.memory, Some(program), Arc::clone(&self.factory))?;
                return Some(Arc::new(instruction));
            }
        }
        let mut pseudo = PseudoDisassembler::new(self.program);
        let instruction = pseudo.disassemble(addr).ok()??;
        Some(Arc::new(instruction))
    }
}

impl RegisterLookup for ProgramDbDecompilerProgram<'_> {
    fn get_register(&self, name: &str) -> Option<VarnodeData> {
        let reg = Language::get_register_by_name(&*self.language, name)?;
        let space = self.space_id_of(&reg.address_space())?;
        Some(VarnodeData::new(space, self.offset_of(reg.address()), reg.minimum_byte_size().max(0) as u32))
    }

    fn get_register_name(&self, space: SpaceId, offset: u64, size: i32) -> Option<String> {
        let addr = self.to_model_address(&Address::new(space, offset))?;
        let reg = Language::get_register_at(&*self.language, &addr, size)?;
        Some(reg.name().to_string())
    }

    fn get_exact_register_name(&self, space: SpaceId, offset: u64, size: i32) -> Option<String> {
        let name = self.get_register_name(space, offset, size)?;
        let exact = self.get_register(&name)?;
        (exact.size as i32 == size).then_some(name)
    }
}

impl DecompilerProgram for ProgramDbDecompilerProgram<'_> {
    fn translator_spec(&self) -> CoreResult<Vec<u8>> {
        let mut encoder = PackedEncode::new(Vec::<u8>::new());
        encode_translator(&self.language, &*self.factory, self.language.get_unique_base(), &mut encoder)?;
        Ok(encoder.into_inner())
    }

    fn compiler_spec(&self) -> CoreResult<Vec<u8>> {
        let spec = self
            .program
            .basic_compiler_spec()
            .ok_or_else(|| CoreError::low("the program's compiler spec is not offered by its language"))?;
        let mut encoder = PackedEncode::new(Vec::<u8>::new());
        CompilerSpec::encode(&*spec, &mut encoder)?;
        Ok(encoder.into_inner())
    }

    fn default_data_space(&self) -> CoreResult<SpaceId> {
        let space = Language::get_default_data_space(&*self.language);
        self.space_id_of(&space).ok_or_else(|| {
            CoreError::low(format!("default data space {} is unknown to the decompiler", space.name()))
        })
    }

    fn float_formats(&self) -> FloatFormatSet {
        self.floats.clone()
    }

    fn load_fill(&self, buf: &mut [u8], addr: &Address) -> Result<(), DataUnavailError> {
        let unavailable = || DataUnavailError(format!("GHIDRA has no data in the loadimage at {:?}:0x{:x}", addr.space, addr.offset));
        let model = self.to_model_address(addr).ok_or_else(unavailable)?;
        // `DecompileCallback.getBytes`: register space has no bytes
        if model.space().space_type() == AddressSpaceType::Register || buf.is_empty() {
            return if buf.is_empty() { Ok(()) } else { Err(unavailable()) };
        }
        buf.fill(0);
        let read = self.memory.get_bytes(&model, buf);
        if read == 0 {
            return Err(unavailable());
        }
        Ok(())
    }

    fn instruction_pcode(&self, addr: &Address) -> Result<InstrPcode, InstrPcodeError> {
        let printed = || format!("{:?}:0x{:x}", addr.space, addr.offset);
        let model = self.to_model_address(addr).ok_or_else(|| InstrPcodeError::BadData(printed()))?;
        let instruction = self.instruction_at(&model).ok_or_else(|| InstrPcodeError::BadData(printed()))?;
        let length = instruction.get_default_fall_through_offset().max(0) as u32;
        let ops = instruction.get_pcode_with_overrides(true);
        if ops.len() == 1 && ops[0].opcode == ModelOpCode::Unimplemented {
            return Err(InstrPcodeError::Unimplemented { length, message: printed() });
        }
        let raw = ops
            .iter()
            .enumerate()
            .map(|(i, op)| self.raw_op(op, *addr, i as u32))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(InstrPcode { length, ops: raw })
    }

    fn tracked_registers(&self, addr: &Address) -> TrackedSet {
        let Some(model) = self.to_model_address(addr) else { return TrackedSet::new() };
        let context = self.program.program_context_handle();
        let mut set = TrackedSet::new();
        for reg in context.get_registers() {
            if reg.is_processor_context() {
                continue;
            }
            let Some(value) = context.get_value(&reg, &model, false) else { continue };
            let Some(space) = self.space_id_of(&reg.address_space()) else { continue };
            set.push(TrackedContext {
                loc: VarnodeData::new(space, self.offset_of(reg.address()), reg.minimum_byte_size().max(0) as u32),
                val: value as u64,
            });
        }
        set
    }

    fn context_value(&self, name: &str, addr: &Address) -> Option<u64> {
        let model = self.to_model_address(addr)?;
        let context = self.program.program_context_handle();
        let reg: Register = context.get_register(name)?;
        context.get_value(&reg, &model, false).map(|v| v as u64)
    }

    fn user_op_name(&self, index: i32) -> Option<String> {
        Language::get_user_defined_op_name(&*self.language, index)
    }
}
