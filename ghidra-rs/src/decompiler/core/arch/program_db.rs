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

use std::sync::Mutex;

use crate::program::disassemble::disassembler::{DisassembledBlock, DisassembledInstruction, Disassembler};
use crate::program::model::lang::register_value::RegisterValue;
use crate::program::model::mem::MemoryBufferImpl;
use crate::util::task::DummyMonitor;
use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::comment::{comment_type, ProgramComment};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::float_format::FloatFormatSet;
use crate::decompiler::core::global_context::{TrackedContext, TrackedSet};
use crate::decompiler::core::inject::{InjectContext, InjectKind};
use crate::decompiler::core::load_image::DataUnavailError;
use crate::decompiler::core::op_behavior::OpBehavior;
use crate::decompiler::core::pcode_raw::PcodeOpRaw;
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::space_manager::RegisterLookup;
use crate::decompiler::core::types::ProgramDataOrganization;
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
use super::model_spaces::ModelSpaces;
use crate::program::database::function::FunctionRecord;
use crate::program::database::symbol::dynamic_symbol::label_address_string;
use crate::program::model::symbol::{Namespace, Reference, SymbolTable, GLOBAL_NAMESPACE_ID};

mod data_types;
pub(crate) use data_types::describe_with_organization;
mod inject;
pub(super) use inject::encode_processor_spec;

use super::program::{DecompilerProgram, InstrPcode, InstrPcodeError};
use super::symbol_query::{
    DataTypeRef, Hole, MappedSymbol, NamespaceNode, ProgramFunction, SymbolBody, SymbolQuery,
};

/// The model's index for the constant space (`SpaceNames.CONSTANT_SPACE_INDEX`).
const CONSTANT_INDEX: u8 = 0;
/// The model's index for the `OTHER` space (`SpaceNames.OTHER_SPACE_INDEX`).
const OTHER_INDEX: u8 = 1;

/// The decompiler index of a model space, or `None` for a space the decompiler never sees
/// (stack, join, register-less pseudo spaces, ...) or whose index does not fit.
pub(super) fn decompiler_index(space: &ModelSpace) -> Option<u8> {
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
            // C++ `TruncationTag::decode` reads the size with `readUnsignedInteger`, which the packed decoder only
            // accepts as an unsigned integer (Java writes it signed, which the XML form the stock bridge uses for
            // the language hides), so a truncated language (the PowerPC e500 ones) would not open.
            encoder.write_unsigned_integer(ATTRIB_SIZE, size.max(0) as u64)?;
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
    convert: ModelSpaces,
    floats: FloatFormatSet,
    /// What `DecompileCallback` keeps between calls: the entry of the function being decompiled and the
    /// pseudo-disassembly it answers instructions the listing lacks from.
    /// One per decompiling thread: a `DecompileCallback` serves a single function at a time.
    pseudo: Mutex<HashMap<std::thread::ThreadId, PseudoState>>,
}

/// `DecompileCallback`'s `funcEntry` and `lastPseudoInstructionBlock`. (Java also keeps the
/// `pseudoDisassembler`, whose context it resets for each function; the disassembler here is made for each
/// block, so none of its context outlives one.)
#[derive(Default)]
struct PseudoState {
    func_entry: Option<ModelAddress>,
    block: Option<DisassembledBlock>,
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
        let memory = MemoryMapDB::as_memory(&program.get_memory());
        let floats = FloatFormatSet::with_defaults();
        let behaviors = OpBehavior::register_instructions(Some(Arc::new(floats.clone())));
        let convert = ModelSpaces::new(&*factory, behaviors)?;
        Ok(ProgramDbDecompilerProgram {
            program,
            shared: Arc::new(program.shared_handle()),
            language,
            factory,
            memory,
            convert,
            floats,
            pseudo: Mutex::new(HashMap::new()),
        })
    }

    /// Establish the function the next decompilation is of (`DecompileCallback.setFunction`): its entry
    /// supplies the context register value every instruction the listing lacks is disassembled with, and
    /// the pseudo-disassembled block of the previous function is dropped.
    pub fn set_function_entry(&self, entry: &ModelAddress) {
        let mut states = self.pseudo.lock().unwrap_or_else(|p| p.into_inner());
        let state = states.entry(std::thread::current().id()).or_default();
        state.func_entry = Some(entry.clone());
        state.block = None;
    }

    /// The program this wraps.
    pub fn program(&self) -> &'a ProgramDB {
        self.program
    }

    /// The sizes of the program's data organization that name and size the decompiler's core
    /// data-types (`PcodeDataTypeManager`'s `dataOrganization`, the compiler specification's
    /// `<data_organization>`).
    ///
    /// # Errors
    /// The language does not offer the compiler specification the program names.
    pub fn data_organization(&self) -> CoreResult<ProgramDataOrganization> {
        let spec = self
            .program
            .basic_compiler_spec()
            .ok_or_else(|| CoreError::low("the program's compiler spec is not offered by its language"))?;
        let org = CompilerSpec::get_data_organization(&*spec);
        Ok(ProgramDataOrganization {
            char_size: org.get_char_size(),
            char_signed: org.is_signed_char(),
            wide_char_size: org.get_wide_char_size(),
            short_size: org.get_short_size(),
            int_size: org.get_integer_size(),
            long_size: org.get_long_size(),
            long_long_size: org.get_long_long_size(),
            float_size: org.get_float_size(),
            double_size: org.get_double_size(),
            long_double_size: org.get_long_double_size(),
            pointer_size: org.get_pointer_size(),
            size_alignment: org.get_size_alignment_entries(),
        })
    }

    /// The decompiler index of a model space.
    fn space_id_of(&self, space: &ModelSpace) -> Option<SpaceId> {
        self.convert.space_id_of(space)
    }

    /// The decompiler address of a model address, or `None` for a space the decompiler never
    /// sees.
    pub fn to_address(&self, addr: &ModelAddress) -> Option<Address> {
        self.convert.to_address(addr)
    }

    /// The offset the decompiler uses for a model address: the offset in addressable words, or
    /// for the constant space the value itself.
    fn offset_of(&self, addr: &ModelAddress) -> u64 {
        self.convert.offset_of(addr)
    }

    /// The language's address factory. Its spaces have the decompiler indices as `unique()`, so a
    /// packed decoder over it resolves the space indices the decompiler writes into the
    /// program's own spaces.
    pub fn address_factory(&self) -> Arc<dyn AddressFactory> {
        Arc::clone(&self.factory)
    }

    /// The model address of a decompiler address, or `None` for a space or offset the program
    /// model cannot hold.
    pub fn to_model_address(&self, addr: &Address) -> Option<ModelAddress> {
        self.convert.to_model_address(addr)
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
        let instruction = self.pseudo_disassemble(addr)?;
        // Java's `Disassembler.getDisassembler(program, ...)` mints `PseudoInstruction(program, ..)`,
        // so the overrides (call fixups) can consult the program's function manager
        let program: Arc<dyn Program> = self.shared.clone();
        Some(Arc::new(instruction.in_program(program)))
    }

    /// `DecompileCallback.pseudoDisassemble`: the instruction at `addr` of the block last disassembled, or
    /// of a new block of up to 64 instructions from `addr`, flowing from the context register value the
    /// program has at the function's entry (not at `addr`: the bytes of a jump-table target are decoded in
    /// the mode the function is in). `None` where the bytes are no instruction.
    fn pseudo_disassemble(&self, addr: &ModelAddress) -> Option<DisassembledInstruction> {
        let mut states = self.pseudo.lock().unwrap_or_else(|p| p.into_inner());
        let state = states.entry(std::thread::current().id()).or_default();
        if let Some(block) = &state.block {
            if let Some(instruction) = block.get_instruction_at(addr) {
                return Some(instruction.clone());
            }
            if block.get_instruction_conflict().is_some_and(|e| *addr == e.get_instruction_address()) {
                return None;
            }
            state.block = None;
        }
        let context = self.program.program_context_handle();
        // Without a function (the architecture used outside a decompilation) the address stands in for its entry
        let entry = state.func_entry.clone().unwrap_or_else(|| addr.clone());
        let entry_context: Option<RegisterValue> =
            ProgramContext::get_register_value(&context, &ProgramContext::get_base_context_register(&context), &entry);
        let mut disassembler = Disassembler::get_program_disassembler(self.program, Arc::new(DummyMonitor), None);
        let buffer = MemoryBufferImpl::new(Arc::clone(&self.memory), addr.clone());
        let block = disassembler.pseudo_disassemble_block(Box::new(buffer), entry_context.as_ref(), 64);
        let found = block.as_ref().and_then(|block| {
            let conflict = block.get_instruction_conflict();
            // Look for zero-byte run first: don't return any of the zero-byte instructions
            if conflict.is_some_and(|e| e.get_conflict_message().starts_with("Maximum run of Zero-Byte")) {
                return None;
            }
            block.get_instruction_at(addr).cloned()
        });
        state.block = block;
        found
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

    fn processor_spec(&self) -> CoreResult<Vec<u8>> {
        self.encode_processor_spec()
    }

    fn inject_pcode(&self, name: &str, kind: InjectKind, context: &InjectContext) -> CoreResult<Vec<PcodeOpRaw>> {
        self.inject_pcode_ops(name, kind, context)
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
            .map(|(i, op)| self.convert.raw_op(op, *addr, i as u32))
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

    fn mapped_symbols(&self, addr: &Address) -> CoreResult<Option<SymbolQuery>> {
        let Some(model) = self.to_model_address(addr) else { return Ok(None) };
        Ok(Some(self.lookup_symbol(addr, &model)))
    }

    fn external_ref(&self, addr: &Address) -> CoreResult<Option<MappedSymbol>> {
        let Some(model) = self.to_model_address(addr) else { return Ok(None) };
        let (func, shell) = match self.external_reference_at(&model) {
            Some((to, label)) => {
                let functions = self.program.get_function_store();
                let functions = functions.read().unwrap_or_else(|p| p.into_inner());
                match functions.function_at(&to) {
                    Some(f) => (Some(f.clone()), None),
                    None => (None, Some((to, label))),
                }
            }
            None => {
                let functions = self.program.get_function_store();
                let functions = functions.read().unwrap_or_else(|p| p.into_inner());
                (functions.function_at(&model).cloned(), None)
            }
        };
        if let Some((to, label)) = shell {
            // An external location with no function: a shell symbol named for the location
            let id = self.external_symbol_id(&to, &model);
            return Ok(Some(MappedSymbol {
                namespace: 0,
                body: SymbolBody::FunctionShell { name: label, id, addr: *addr },
            }));
        }
        let Some(func) = func else { return Ok(None) };
        // `HighFunctionSymbol(addr, 2, hfunc)`: the symbol sits at the queried address
        Ok(Some(MappedSymbol {
            namespace: self.function_namespace(&func),
            body: SymbolBody::Function {
                name: self.program.function_name_at(func.entry()).unwrap_or_default(),
                id: func.symbol_id().unwrap_or(0) as u64,
                entry: *addr,
                size: 2,
            },
        }))
    }

    fn code_label(&self, addr: &Address, current_function: Option<&Address>) -> Option<String> {
        let model = self.to_model_address(addr)?;
        let current = current_function.and_then(|a| self.to_model_address(a));
        let (sym, prefix) = {
            let symbols = self.program.get_symbol_table();
            let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
            let sym = symbols.get_primary_symbol(&model).ok()??;
            let parent = if sym.get_parent_id() == GLOBAL_NAMESPACE_ID {
                None
            } else {
                symbols.get_namespace_by_id(sym.get_parent_id()).ok().flatten()
            };
            let prefix = parent.and_then(|ns| self.namespace_prefix(&ns, current.as_ref()));
            (sym, prefix)
        };
        // `Symbol.getName()`: a default-named function symbol reads as the function's name
        let name = self.program.symbol_display_name(&*sym);
        Some(match prefix {
            Some(prefix) => format!("{prefix}_{name}"),
            None => name,
        })
    }

    fn namespace_path(&self, id: u64) -> Option<Vec<NamespaceNode>> {
        let symbols = self.program.get_symbol_table();
        let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
        let mut chain: Vec<Arc<dyn Namespace>> = Vec::new();
        let mut cur = symbols.get_namespace_by_id(id as i64).ok()??;
        loop {
            let library = cur.is_library();
            let parent = cur.get_parent_namespace();
            chain.push(cur);
            if library {
                break; // a library namespace is the root
            }
            match parent {
                Some(p) => cur = p,
                None => break,
            }
        }
        chain.reverse();
        // chain[0] is the root (global or library namespace); the path is what follows it
        Some(
            chain
                .iter()
                .skip(1)
                .map(|ns| NamespaceNode { id: ns.get_id() as u64, name: ns.get_name() })
                .collect(),
        )
    }

    fn is_name_used(&self, name: &str, start_id: u64, stop_id: u64) -> bool {
        const MAX_SYMBOL_COUNT: usize = 16;
        let symbols = self.program.get_symbol_table();
        let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
        let Some(start) = symbols.get_namespace_by_id(start_id as i64).ok().flatten() else {
            return false;
        };
        let mut path: Vec<i64> = Vec::new();
        let mut cur = Some(start);
        while let Some(ns) = cur {
            let id = ns.get_id();
            if id as u64 == stop_id || id == GLOBAL_NAMESPACE_ID || ns.is_library() {
                break;
            }
            path.push(id);
            cur = ns.get_parent_namespace();
        }
        let mut count = 0;
        let Ok(found) = symbols.get_symbols_by_name(name) else { return false };
        for sym in found {
            count += 1;
            if count > MAX_SYMBOL_COUNT {
                break;
            }
            let parent = sym.get_parent_id();
            if parent == GLOBAL_NAMESPACE_ID {
                continue; // common case that cannot match anything in the path
            }
            if path.contains(&parent) {
                return true;
            }
        }
        count > MAX_SYMBOL_COUNT
    }

    fn function_comments(&self, func: &Address, filter: u32) -> CoreResult<Vec<ProgramComment>> {
        use crate::program::model::listing::CommentType;
        // `getComments`: nothing unless a function starts at the address
        let Some(function) = self.function_at(func) else { return Ok(Vec::new()) };
        let mut out = Vec::new();
        let comment_at = |ty: CommentType, addr: &Address| -> Option<String> {
            self.program.get_comment(ty, &self.to_model_address(addr)?)
        };
        // `encodeHeaderComment`: the plate comment at the entry point is part of the header
        if filter & 8 != 0 {
            if let Some(text) = comment_at(CommentType::Plate, &function.entry) {
                out.push(ProgramComment {
                    comment_type: comment_type::HEADER,
                    func: function.entry,
                    addr: function.entry,
                    text,
                });
            }
        }
        // `encodeCommentsType`, over the function body in address order
        let in_body = |a: &Address| {
            function.body.iter().any(|(first, last)| a.space == first.space && a.offset >= first.offset && a.offset <= *last)
        };
        for (flag, ty, kind) in [
            (1u32, CommentType::Eol, comment_type::USER1),
            (2, CommentType::Pre, comment_type::USER2),
            (4, CommentType::Post, comment_type::USER3),
            (8, CommentType::Plate, comment_type::HEADER),
        ] {
            if filter & flag == 0 {
                continue;
            }
            let mut addrs: Vec<Address> = self
                .program
                .comment_addresses(ty)
                .iter()
                .filter_map(|a| self.to_address(a))
                .filter(|a| in_body(a))
                .collect();
            addrs.sort();
            for addr in addrs {
                // plate comments on the function entry address are part of the header
                if ty == CommentType::Plate && addr == *func {
                    continue;
                }
                if let Some(text) = comment_at(ty, &addr) {
                    out.push(ProgramComment { comment_type: kind, func: *func, addr, text });
                }
            }
        }
        Ok(out)
    }

    fn function_at(&self, addr: &Address) -> Option<ProgramFunction> {
        let model = self.to_model_address(addr)?;
        // `getFunctionAt`: through an external reference at the address, to the function there
        let target = match self.external_reference_at(&model) {
            Some((to, _)) => to,
            None => model,
        };
        let (f, no_return) = {
            let functions = self.program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            let f = functions.function_at(&target)?.clone();
            // `Function.hasNoReturn`: a thunk is no-return if the function it thunks is
            let no_return = functions.has_no_return(f.id());
            (f, no_return)
        };
        let mut body = Vec::new();
        for r in f.body().to_list() {
            body.push((self.to_address(r.min_address())?, self.offset_of(r.max_address())));
        }
        Some(ProgramFunction {
            name: self.program.function_name_at(f.entry()).unwrap_or_default(),
            id: f.symbol_id().unwrap_or(0) as u64,
            entry: self.to_address(f.entry())?,
            body,
            is_thunk: f.is_thunk(),
            is_external: f.is_external(),
            is_no_return: no_return,
            calling_convention: f.calling_convention().map(str::to_string),
        })
    }
}

/// `DecompileCallback.getExternalReference`: a pointer data item at exactly `addr` whose primary
/// reference is external gives the external address referred to and the external location's
/// label.
pub(crate) fn external_reference_of(program: &ProgramDB, addr: &ModelAddress) -> Option<(ModelAddress, String)> {
    {
        let listing = program.get_listing_store();
        let listing = listing.read().unwrap_or_else(|p| p.into_inner());
        let data = listing.defined_data_at(addr)?;
        if !data.is_pointer() {
            return None;
        }
    }
    let reference = program.references_from(addr).into_iter().find(|r| r.is_primary())?;
    let to = reference.to_address();
    if !to.is_external_address() {
        return None;
    }
    let externals = program.get_external_store();
    let externals = externals.read().unwrap_or_else(|p| p.into_inner());
    let loc = externals.location_at(&to).ok().flatten()?;
    let label = externals.display_name(loc.id())?;
    Some((to, label))
}

/// The distance from a function's entry within which a query still returns the function symbol
/// (`DecompileCallback.MAX_FUNCTION_OFFCUT`).
const MAX_FUNCTION_OFFCUT: u64 = 8;

/// The mutability of memory (`MutabilitySettingsDefinition`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mutability {
    Normal,
    Volatile,
    Constant,
}

impl ProgramDbDecompilerProgram<'_> {
    /// A pointer data item at exactly `addr` whose primary reference is external
    /// (`getExternalReference`): the external address referred to and the external location's
    /// label.
    fn external_reference_at(&self, addr: &ModelAddress) -> Option<(ModelAddress, String)> {
        external_reference_of(self.program, addr)
    }

    /// The id of the symbol of an external location, else the dynamic symbol id of `addr`.
    fn external_symbol_id(&self, to: &ModelAddress, addr: &ModelAddress) -> u64 {
        let symbols = self.program.get_symbol_table();
        let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
        if let Ok(syms) = symbols.get_symbols(to) {
            if let Some(s) = syms.first() {
                return s.get_id() as u64;
            }
        }
        // `getDynamicSymbolID(addr)`: the id of the dynamic symbol the address has, if any
        symbols.get_primary_symbol(addr).ok().flatten().map_or(0, |s| s.get_id() as u64)
    }

    /// The decompiler's namespace id of the namespace a symbol lives in: 0 for the global
    /// namespace and for a library (`encodeResult`).
    fn namespace_id_of(&self, parent_id: i64) -> u64 {
        if parent_id == GLOBAL_NAMESPACE_ID {
            return 0;
        }
        let symbols = self.program.get_symbol_table();
        let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
        match symbols.get_namespace_by_id(parent_id).ok().flatten() {
            Some(ns) if ns.is_library() => 0,
            _ => parent_id as u64,
        }
    }

    /// The namespace id of the symbol of a function.
    ///
    /// `HighFunctionSymbol.getNamespace`: a thunk in the global namespace takes the namespace of
    /// the function it thunks, which for an external function is the namespace of its location.
    fn function_namespace(&self, f: &FunctionRecord) -> u64 {
        let functions = self.program.get_function_store();
        let functions = functions.read().unwrap_or_else(|p| p.into_inner());
        let mut current = f.clone();
        for _ in 0..=functions.function_count() {
            let parent = match current.external() {
                Some(location) => {
                    let externals = self.program.get_external_store();
                    let externals = externals.read().unwrap_or_else(|p| p.into_inner());
                    externals.location(location).and_then(|l| l.namespace_id())
                }
                None => current.symbol_id().and_then(|id| {
                    let symbols = self.program.get_symbol_table();
                    let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
                    symbols.get_symbol(id).ok().flatten().map(|s| s.get_parent_id())
                }),
            };
            let namespace = parent.map_or(0, |p| self.namespace_id_of(p));
            if namespace != 0 {
                return namespace;
            }
            // Thunks can be in a different namespace than the thunked function. We choose the
            // thunk's namespace unless it is the global namespace
            match current.thunk_target().and_then(|target| functions.function(target)) {
                Some(next) => current = next.clone(),
                None => return 0,
            }
        }
        0
    }

    /// `getNamespacePrefix`: the names of the namespaces down to `ns` joined by `_`, nothing for
    /// the global namespace or for the function being decompiled.
    fn namespace_prefix(&self, ns: &Arc<dyn Namespace>, current: Option<&ModelAddress>) -> Option<String> {
        if ns.get_id() == GLOBAL_NAMESPACE_ID {
            return None;
        }
        if let (Some(f), Some(cur)) = (ns.as_function(), current) {
            if f.get_entry_point() == *cur {
                return None;
            }
        }
        let name = ns.get_name();
        match ns.get_parent_namespace().and_then(|p| self.namespace_prefix(&p, current)) {
            Some(parent) => Some(format!("{parent}_{name}")),
            None => Some(name),
        }
    }

    /// The mutability of the memory at an address regardless of the data there
    /// (`MappedEntry.getMutabilityOfAddress`).
    fn mutability_of(&self, addr: &ModelAddress) -> Mutability {
        if Language::is_volatile(&*self.language, addr) {
            return Mutability::Volatile;
        }
        if let Some(block) = self.memory.get_block(addr) {
            if block.is_volatile() {
                return Mutability::Volatile;
            }
            if !block.is_write() {
                // read-only block: any write reference to the address makes it normal memory
                let refs = self.program.references_to(addr);
                if refs.iter().take(100).any(|r| r.reference_type().is_write()) {
                    return Mutability::Normal;
                }
                return Mutability::Constant;
            }
        }
        Mutability::Normal
    }

    /// A one-byte hole at the address (`encodeHole(encoder, addr)`).
    fn hole_at(&self, addr: &Address, model: &ModelAddress) -> SymbolQuery {
        let m = self.mutability_of(model);
        SymbolQuery::Hole(Hole {
            first: *addr,
            last: addr.offset,
            read_only: m == Mutability::Constant,
            volatile: m == Mutability::Volatile,
        })
    }

    /// `DecompileCallback.getMappedSymbols`, with `lookupSymbol`'s order of preference.
    fn lookup_symbol(&self, addr: &Address, model: &ModelAddress) -> SymbolQuery {
        // 1. an external reference through a pointer
        if let Some((_, label)) = self.external_reference_at(model) {
            return SymbolQuery::Symbol(MappedSymbol {
                namespace: 0,
                body: SymbolBody::ExternRef { name: label, addr: *addr, ref_addr: *addr },
            });
        }
        // 2. a function containing the address
        let function = {
            let functions = self.program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            functions.function_containing(model).cloned()
        };
        if let Some(func) = function {
            return self.function_query(addr, model, &func);
        }
        // 3. a register is not a symbol
        if model.space().space_type() == AddressSpaceType::Register {
            return self.hole_at(addr, model);
        }
        // 4. data
        if let Some(q) = self.data_query(addr, model) {
            return q;
        }
        // 5. a global label with no data-type
        let label = {
            let symbols = self.program.get_symbol_table();
            let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
            match symbols.get_primary_symbol(model) {
                Ok(Some(sym)) if sym.get_parent_id() == GLOBAL_NAMESPACE_ID => Some(sym),
                _ => None,
            }
        };
        let label = label.map(|sym| self.program.symbol_display_name(&*sym));
        match label {
            Some(name) => SymbolQuery::Symbol(MappedSymbol {
                namespace: 0,
                body: SymbolBody::Label { name, addr: *addr },
            }),
            None => self.hole_at(addr, model),
        }
    }

    /// `encodeFunction`: the function symbol if the address is the entry point or just past it,
    /// else the hole of the body range around the address.
    fn function_query(&self, addr: &Address, model: &ModelAddress, func: &FunctionRecord) -> SymbolQuery {
        let entry = func.entry();
        let range = func.body().to_list().into_iter().find(|r| r.contains(model));
        let hole = |last: u64| {
            SymbolQuery::Hole(Hole { first: *addr, last, read_only: true, volatile: false })
        };
        let Some(range) = range else { return hole(addr.offset) };
        if !range.contains(entry) {
            return hole(self.offset_of(range.max_address()));
        }
        let entry_off = self.offset_of(entry);
        if addr.offset < entry_off {
            return hole(entry_off.wrapping_sub(1));
        }
        if addr.offset - entry_off < MAX_FUNCTION_OFFCUT {
            let size = (self.offset_of(range.max_address()).wrapping_sub(entry_off) as i64 + 1)
                .clamp(1, MAX_FUNCTION_OFFCUT as i64) as i32;
            let Some(entry_addr) = self.to_address(entry) else { return hole(addr.offset) };
            return SymbolQuery::Symbol(MappedSymbol {
                namespace: self.function_namespace(func),
                body: SymbolBody::Function {
                    name: self.program.function_name_at(entry).unwrap_or_default(),
                    id: func.symbol_id().unwrap_or(0) as u64,
                    entry: entry_addr,
                    size,
                },
            });
        }
        hole(self.offset_of(range.max_address()))
    }

    /// `encodeData`: the defined data containing the address, or an undefined byte of a memory
    /// block that has a symbol or is constant. `None` if the address holds no data.
    fn data_query(&self, addr: &Address, model: &ModelAddress) -> Option<SymbolQuery> {
        let (data_addr, type_name, length, desc) = {
            let listing = self.program.get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            match listing.defined_data_containing(model) {
                Some(d) => {
                    let dt = d.data_type();
                    let length = d.length() as i32;
                    (d.address().clone(), dt.get_name(), length, self.describe_data_type(&**dt, length))
                }
                None => {
                    // undefined data: a byte of memory that is not part of an instruction
                    if self.memory.get_block(model).is_none() || listing.instruction_containing(model).is_some() {
                        return None;
                    }
                    (model.clone(), "undefined".to_string(), 1, self.describe_default_data_type())
                }
            }
        };
        let is_default = type_name == "undefined" && length == 1;
        let symbol = {
            let symbols = self.program.get_symbol_table();
            let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
            symbols.get_primary_symbol(&data_addr).ok().flatten()
        };
        // `MappedDataEntry.getMutability`: a setting the data holds of its own is the mutability,
        // else that of the address
        let mutability = match self.program.data_mutability(&data_addr) {
            Some(crate::program::model::data::mutability_settings_definition::VOLATILE) => Mutability::Volatile,
            Some(crate::program::model::data::mutability_settings_definition::CONSTANT) => Mutability::Constant,
            Some(crate::program::model::data::mutability_settings_definition::WRITABLE) => Mutability::Normal,
            _ => self.mutability_of(&data_addr),
        };
        let (name, id, namespace) = match &symbol {
            Some(sym) => (sym.get_name().to_string(), sym.get_id() as u64, self.namespace_id_of(sym.get_parent_id())),
            None => {
                if is_default && mutability == Mutability::Normal {
                    return Some(self.hole_at(addr, model));
                }
                // `SymbolUtilities.getDynamicName(program, address)`: `UNK_` for an address no
                // reference reaches, `DAT_` for one a data reference does, a type's own prefix
                // for defined data (`DWORD_`, `PTR_`, ...)
                let dynamic = {
                    let symbols = self.program.get_symbol_table();
                    let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
                    symbols.dynamic_name_at(&data_addr).ok().flatten()
                };
                (dynamic.unwrap_or_else(|| format!("DAT_{}", label_address_string(&data_addr))), 0, 0)
            }
        };
        let data = self.to_address(&data_addr)?;
        Some(SymbolQuery::Symbol(MappedSymbol {
            namespace,
            body: SymbolBody::Data {
                name,
                id,
                addr: data,
                data_type: DataTypeRef { name: type_name, size: length, desc },
                read_only: mutability == Mutability::Constant,
                volatile: mutability == Mutability::Volatile,
            },
        }))
    }
}
