//! The program's code-unit store: the concrete half of Java's `CodeManager` that holds the
//! instructions of a `ProgramDB`, keyed by address, on the instruction arena
//! (`OWNERSHIP_MIGRATION.md`, "Instruction/CodeUnit arena").
//!
//! An instruction is stored as an [`InstructionRecord`] (address, prototype, overrides) plus the
//! context register value it was decoded under, and named by a `Copy` [`InstructionId`] — the
//! record key, monotonic and never reused. Behaviour is answered by resolving the record against
//! a [`ProgramInstructionSnapshot`] (the instruction's bytes read from program memory plus its
//! context) through an [`InstructionView`]; nothing in the store holds a back-reference to the
//! program.
//!
//! Undefined data is implied, as in Java: every address of memory not covered by an instruction
//! is an undefined 1-byte code unit (`??` / `XXh`). [`ListingStore::code_units`] walks a range in
//! address order yielding [`CodeUnitSummary`]s, the flattened, UI-facing description of each code
//! unit.
//!
//! # What of `CodeManager` is here
//!
//! `createCodeUnit(Address, InstructionPrototype, MemBuffer, ProcessorContextView, int)` with its
//! `checkValidAddressRange` conflict checks and messages, `getInstructionAt` /
//! `getInstructionContaining` / `getInstructionAfter` / `getInstructionBefore`,
//! `getNumInstructions`, `isUndefined`, and `clearCodeUnits`. Defined data of fixed-length types
//! (`createCodeUnit(Address, DataType, int)`, `getDefinedDataAt` / `getDefinedDataContaining`,
//! pointer data references from `addDataReferences`) shares the address space with the
//! instructions. Comments, properties, and the change events Java fires through the program are
//! not in this store yet; the [`CodeManager`] trait remains the
//! full Java surface.
//!
//! [`CodeManager`]: super::code_manager::CodeManager

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use crate::app::util::pseudo_instruction::byte_cache_size;
use crate::program::database::code::default_references::add_references_for_instruction;
use crate::program::database::references::ReferenceStore;
use crate::program::disassemble::{DisassembledInstruction, DisassemblerInstructionContext};
use crate::program::model::address::{Address, AddressFactory, AddressSet, AddressSetView};
use crate::program::model::lang::instruction_context::InstructionContextError;
use crate::program::model::lang::instruction_prototype::GetPseudoParserContextError;
use crate::program::model::lang::parser_context::ParserContext;
use crate::program::model::lang::processor_context_view::ProcessorContextView;
use crate::program::model::lang::register_value::RegisterValue;
use crate::program::model::lang::sleigh::SleighLanguage;
use crate::program::model::lang::unknown_context_exception::UnknownContextException;
use crate::program::model::listing::instruction::{Instruction, MAX_LENGTH_OVERRIDE};
use crate::program::model::listing::instruction_record::{
    FallThroughOverride, InstructionRecord, InstructionSnapshot, InstructionView, SharedPrototype,
};
use crate::program::model::listing::program::Program;
use crate::program::model::listing::FlowOverride;
use crate::program::model::mem::{ByteMemBufferImpl, MemBuffer, Memory, MemoryAccessException};
use crate::program::util::CodeUnitInsertionException;
use crate::docking::settings::settings::Settings;
use crate::program::model::data::data_type::DataType;
use crate::program::database::register::SharedProgramContext;
use crate::program::model::listing::AnalysisChanges;
use crate::program::model::data::pointer_data_type;
use crate::program::model::symbol::{RefType, RefTypeFactory, Reference, SourceType};

/// What makes a data type's value an address (`getValueClass` is `Address.class`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddressKind {
    /// A pointer, or a typedef of one: the value is the address the bytes name.
    Pointer,
    /// An `ImageBaseOffset32/64`: the value is the program's image base plus the bytes.
    ImageBaseOffset,
}

/// Names an instruction in a [`ListingStore`]: the record key, assigned in creation order and
/// never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InstructionId(u64);

/// What the store keeps per instruction.
struct StoredInstruction {
    record: InstructionRecord,
    /// The base context register value the instruction was decoded under (Java saves it to the
    /// program context over the instruction's range).
    context: Option<RegisterValue>,
}

/// The instructions of one program, in address order. See the module docs.
pub struct ListingStore {
    language: Arc<SleighLanguage>,
    next_id: u64,
    records: HashMap<InstructionId, StoredInstruction>,
    by_address: BTreeMap<Address, InstructionId>,
    /// The defined data, by minimum address (Java's data table). Never overlaps an instruction
    /// or other data.
    data: BTreeMap<Address, DefinedData>,
    /// The program's references (Java's `CodeManager.refManager`): default references are added
    /// as instructions are created and removed as code units are cleared. Lock order: the
    /// listing before the references.
    references: Arc<RwLock<ReferenceStore>>,
    /// Code and data created since the last [`take_changes`](Self::take_changes), for
    /// auto-analysis.
    changes: AnalysisChanges,
    /// The program's register context, which each created instruction's context register value
    /// is saved into (Java's `CodeManager.contextMgr`). Lock order: the listing before the
    /// context.
    program_context: Option<SharedProgramContext>,
    /// The program's image base (shared with the program), which the image-base-offset
    /// components of structures are relative to.
    image_base: Option<Arc<RwLock<Address>>>,
    /// The mutability setting (`MutabilitySettingsDefinition`) of the defined data that has one
    /// of its own, by the data's address: `Data.setLong` of the setting. Java keeps a data's
    /// settings in the data type manager's settings table, which `clearCodeUnits` deletes the
    /// range of (`dataManager.deleteAddressRange`); here they go with the data they are of.
    mutability: BTreeMap<Address, i32>,
}

impl ListingStore {
    /// An empty listing for a program in `language`, with a reference store of its own.
    pub fn new(language: Arc<SleighLanguage>) -> Self {
        Self::with_references(language, Arc::new(RwLock::new(ReferenceStore::new())))
    }

    /// An empty listing for a program in `language` that maintains the default references of
    /// its instructions in `references` (the program's reference store).
    pub fn with_references(language: Arc<SleighLanguage>, references: Arc<RwLock<ReferenceStore>>) -> Self {
        ListingStore {
            language,
            next_id: 1,
            records: HashMap::new(),
            by_address: BTreeMap::new(),
            data: BTreeMap::new(),
            references,
            changes: AnalysisChanges::new(),
            program_context: None,
            image_base: None,
            mutability: BTreeMap::new(),
        }
    }

    /// Gives the listing the program's image base, so that the references of the
    /// image-base-offset components of created structures can be made.
    pub fn set_image_base_handle(&mut self, image_base: Arc<RwLock<Address>>) {
        self.image_base = Some(image_base);
    }

    /// Gives the listing the program's register context: from here on every created instruction
    /// saves the context register value it was decoded under over its range
    /// (`CodeManager.saveInstructionContext`).
    pub fn set_program_context(&mut self, context: SharedProgramContext) {
        self.program_context = Some(context);
    }

    /// Drains the code and data created since the last call (Java reports these to
    /// `AutoAnalysisManager` through `codeDefined` and `CODE_ADDED` events).
    pub fn take_changes(&mut self) -> AnalysisChanges {
        std::mem::take(&mut self.changes)
    }

    /// The reference store this listing maintains default references in.
    pub fn references(&self) -> Arc<RwLock<ReferenceStore>> {
        Arc::clone(&self.references)
    }

    /// Creates an instruction at `address` decoded by `prototype` under `context` (the base
    /// context register value, if the language has one). A `length` of 0 uses the prototype's
    /// length; a shorter positive `length` becomes the record's length override.
    ///
    /// Port of `CodeManager.createCodeUnit(Address, InstructionPrototype, MemBuffer,
    /// ProcessorContextView, int)`: the bytes are the program's (`memory`), not a caller buffer.
    ///
    /// A `flow_override` other than `None` is the one `CodeManager.addInstructions` applies after
    /// creating an instruction whose pseudo-instruction carried it (`setFlowOverride`); applying
    /// it before the default references are laid down gives them the overridden flow type, which
    /// is the type Java's retyping loop leaves them with.
    ///
    /// # Errors
    /// A [`CodeUnitInsertionException`], with Java's messages, when the instruction would run off
    /// its address space or out of `memory`, overlap an existing instruction, or `length` is
    /// longer than the prototype.
    pub fn create_instruction(
        &mut self,
        memory: &dyn Memory,
        address: Address,
        prototype: SharedPrototype,
        context: Option<RegisterValue>,
        length: i32,
        flow_override: FlowOverride,
    ) -> Result<InstructionId, CodeUnitInsertionException> {
        let parsed_length = prototype.get_length();
        let forced_length_override = Self::check_length_override(length, &prototype)?;
        let length = if length == 0 { parsed_length } else { length };
        let end = address
            .add_no_wrap(i64::from(length) - 1)
            .map_err(|_| CodeUnitInsertionException::new("Code unit would extend beyond Address space"))?;
        self.check_valid_address_range(memory, &address, &end)?;

        let mut record = InstructionRecord::new(address.clone(), prototype);
        if forced_length_override != 0 {
            record.set_length_override(forced_length_override);
        }
        record.set_flow_override(flow_override);
        let id = InstructionId(self.next_id);
        self.next_id += 1;
        if let (Some(program_context), Some(value)) = (&self.program_context, &context) {
            if value.has_any_value() {
                program_context
                    .context()
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .save_instruction_context(&address, &end, value);
            }
        }
        self.records.insert(id, StoredInstruction { record, context });
        self.by_address.insert(address.clone(), id);
        self.changes.record_code_added(&address, &end);
        self.add_references_for_instruction(id, memory);
        Ok(id)
    }

    /// Sets instruction `id`'s flow override. Port of `InstructionDB.setFlowOverride`: returns
    /// `false`, changing nothing, when `flow` is the instruction's current override; otherwise
    /// stores it and retypes the instruction's flow references that were of the same kind
    /// (call, jump or terminator) as its flow type before the change. Each is retyped to
    /// `RefTypeFactory.getDefaultMemoryRefType` under the new override, unless that is not a
    /// flow type or the reference already has it; the retyped reference keeps its source and
    /// primary flag. The instruction's address is recorded as changed code, as
    /// `AutoAnalysisManager.handleOverrides` reports `FLOW_OVERRIDE_CHANGED` to `codeDefined`.
    ///
    /// Takes the reference store's write lock (listing before references).
    ///
    /// # Panics
    /// As [`ListingStore::record`].
    pub fn set_flow_override(&mut self, id: InstructionId, flow: FlowOverride, memory: &dyn Memory) -> bool {
        if self.record(id).flow_override() == flow {
            return false;
        }
        let address = self.record(id).address().clone();
        let snapshot = self.snapshot(id, memory);
        let original_flow_type = InstructionView::new(self.record(id), &snapshot).flow_type();
        self.records.get_mut(&id).expect("record exists").record.set_flow_override(flow);

        let view = InstructionView::new(self.record(id), &snapshot);
        let same_flow_type = |reference_type: RefType| {
            (original_flow_type.is_call() && reference_type.is_call())
                || (original_flow_type.is_jump() && reference_type.is_jump())
                || (original_flow_type.is_terminal() && reference_type.is_terminal())
        };
        let mut references = self.references.write().unwrap_or_else(|p| p.into_inner());
        for reference in references.flow_references_from(&address) {
            let old_type = reference.reference_type();
            if !same_flow_type(old_type) {
                continue;
            }
            let Some(new_type) =
                RefTypeFactory::get_default_memory_ref_type(&view, reference.operand_index(), &reference.to_address(), memory)
            else {
                continue;
            };
            if !new_type.is_flow() || new_type == old_type {
                continue;
            }
            references.delete(reference.id());
            let Ok(added) = references.add_memory_reference(
                reference.from_address(),
                reference.to_address(),
                new_type,
                reference.source(),
                reference.operand_index(),
            ) else {
                continue;
            };
            if reference.is_primary() {
                references.set_primary(added.id(), true);
            }
        }
        drop(references);
        self.changes.record_code_added(&address, &address);
        true
    }

    /// Sets instruction `id`'s fall-through. Port of `InstructionDB.setFallThrough(Address)`: an address equal to the
    /// default fall-through clears the override (and the fall-through reference); `None` removes the fall-through
    /// (the instruction becomes terminal: no reference is added, the override records the removal); another address
    /// redirects it and gets a `FALL_THROUGH` reference from the instruction. Returns `false` when nothing changed.
    ///
    /// Takes the reference store's write lock (listing before references).
    ///
    /// # Panics
    /// As [`ListingStore::record`].
    pub fn set_fall_through(&mut self, id: InstructionId, fall_through: Option<Address>, memory: &dyn Memory) -> bool {
        let address = self.record(id).address().clone();
        let snapshot = self.snapshot(id, memory);
        let default = InstructionView::new(self.record(id), &snapshot).default_fall_through();
        let before = self.record(id).fall_through_override().cloned();
        let clear_fall_through_refs = |references: &mut ReferenceStore, keep: Option<&Address>| {
            for reference in references.references_from(&address) {
                if reference.reference_type() == RefType::FallThrough && keep != Some(&reference.to_address()) {
                    references.delete(reference.id());
                }
            }
        };
        let mut references = self.references.write().unwrap_or_else(|p| p.into_inner());
        let after = if fall_through == default {
            clear_fall_through_refs(&mut references, None);
            None
        } else {
            match fall_through {
                None => {
                    clear_fall_through_refs(&mut references, None);
                    Some(FallThroughOverride::Removed)
                }
                Some(target) => {
                    clear_fall_through_refs(&mut references, Some(&target));
                    let _ = references.add_memory_reference(
                        address.clone(),
                        target.clone(),
                        RefType::FallThrough,
                        SourceType::UserDefined,
                        crate::program::model::listing::code_unit::MNEMONIC,
                    );
                    Some(FallThroughOverride::Target(target))
                }
            }
        };
        drop(references);
        if before == after {
            return false;
        }
        self.records.get_mut(&id).expect("record exists").record.set_fall_through_override(after);
        self.changes.record_code_added(&address, &address);
        true
    }

    /// Lays down instruction `id`'s default references (`CodeManager.addReferencesForInstruction`).
    fn add_references_for_instruction(&self, id: InstructionId, memory: &dyn Memory) {
        let snapshot = self.snapshot(id, memory);
        let view = InstructionView::new(self.record(id), &snapshot);
        let mut references = self.references.write().unwrap_or_else(|p| p.into_inner());
        add_references_for_instruction(&mut references, &view, memory, &*self.language);
    }

    /// Port of `InstructionDB.checkLengthOverride(int, InstructionPrototype)`: the length override
    /// a requested `length` forces, 0 for none (0, the prototype's length, or longer).
    ///
    /// # Errors
    /// A negative `length` (Java's `IllegalArgumentException`), one that is not a multiple of the
    /// instruction alignment, or one above [`MAX_LENGTH_OVERRIDE`].
    fn check_length_override(length: i32, prototype: &SharedPrototype) -> Result<i32, CodeUnitInsertionException> {
        if length < 0 {
            return Err(CodeUnitInsertionException::new("Negative length not permitted"));
        }
        let instr_proto_length = prototype.get_length();
        if length == 0 || length >= instr_proto_length {
            return Ok(0);
        }
        let align = prototype.get_language().get_instruction_alignment();
        if align > 0 && length % align != 0 {
            return Err(CodeUnitInsertionException::new(format!(
                "Length({length}) override must be a multiple of {align} bytes"
            )));
        }
        if length > MAX_LENGTH_OVERRIDE {
            return Err(CodeUnitInsertionException::new(format!("Unsupported length override: {length}")));
        }
        Ok(length)
    }

    /// Port of the private `CodeManager.checkValidAddressRange` for instructions.
    fn check_valid_address_range(
        &self,
        memory: &dyn Memory,
        start: &Address,
        end: &Address,
    ) -> Result<(), CodeUnitInsertionException> {
        let length = end.subtract(start) + 1;
        let mut addr = start.clone();
        loop {
            if !memory.contains(&addr) {
                return Err(CodeUnitInsertionException::new(format!(
                    "Insufficent memory at address {start} (length: {length} bytes)"
                )));
            }
            if &addr == end {
                break;
            }
            addr = addr.add_wrap(1);
        }
        let conflict = self
            .by_address
            .range(start.clone()..=end.clone())
            .next()
            .map(|(_, id)| *id)
            .or_else(|| self.instruction_containing(start));
        if let Some(id) = conflict {
            let record = &self.records[&id].record;
            return Err(CodeUnitInsertionException::new(format!(
                "Conflicting instruction exists at address {} to {}",
                record.address(),
                Self::max_address(record)
            )));
        }
        let conflict = self
            .data
            .range(start.clone()..=end.clone())
            .next()
            .map(|(_, d)| d)
            .or_else(|| self.defined_data_containing(start));
        if let Some(data) = conflict {
            return Err(CodeUnitInsertionException::new(format!(
                "Conflicting data exists at address {} to {}",
                data.address(),
                data.max_address()
            )));
        }
        Ok(())
    }

    /// Creates data of `data_type` at `address`. Port of `CodeManager.createCodeUnit(Address,
    /// DataType, int)`: the length is the data type's (`length` is ignored, as Java ignores it for
    /// a fixed-length type), or for a dynamic type (a string) the length it measures from the
    /// bytes at the address, bounded by the positive `length` given; an unsized pointer is the
    /// pointer size of the address space; the default data type
    /// (`DataType.DEFAULT`, undefined) stores nothing and answers an undefined 1-byte unit.
    /// Pointer data gets its default reference, as `addDataReferences` lays it down: a DATA
    /// reference (source DEFAULT, operand 0) from the data to the pointer's value, unless the
    /// value is not a loaded memory address, or is 0 or all ones.
    ///
    /// Not here: factory, function-definition and bit-field data types, and
    /// the offset-reference flavour of a pointer-typedef's reference, and Java's 64-bit address-segment limit on pointer
    /// references.
    ///
    /// # Errors
    /// A [`CodeUnitInsertionException`], with Java's messages, when the data type has no
    /// length or is zero-length, the data would run off its address space or out of `memory`,
    /// or it would overlap an instruction or other data.
    pub fn create_data(
        &mut self,
        memory: &dyn Memory,
        address: Address,
        data_type: Arc<dyn DataType>,
        length: i32,
    ) -> Result<DefinedData, CodeUnitInsertionException> {
        let length = Self::resolve_data_length(memory, &address, &data_type, length, self.default_pointer_size())?;
        let end = address
            .add_no_wrap(i64::from(length) - 1)
            .map_err(|_| CodeUnitInsertionException::new("Code unit would extend beyond Address space"))?;
        self.check_valid_address_range(memory, &address, &end)?;
        let data = DefinedData { address: address.clone(), length: length as usize, data_type };
        if data.data_type.is_default_data_type() {
            return Ok(data);
        }
        self.changes.record_data_added(&address, &end);
        self.data.insert(address, data.clone());
        self.add_data_references(&data, memory);
        Ok(data)
    }

    /// Whether `data_type` is a pointer or a typedef of one (`pointer __((offset(0x10)))`), whose
    /// unsized form takes the pointer size of the address space it is defined in.
    pub(crate) fn is_pointer_or_pointer_typedef(data_type: &Arc<dyn DataType>) -> bool {
        data_type.as_pointer().is_some()
            || data_type.as_typedef().is_some_and(|typedef| typedef.get_base_data_type().as_pointer().is_some())
    }

    /// The pointer size of the program's data organization: the default address space's (the size of an
    /// unsized pointer wherever it is, even in an overlay of a wider space such as a debug section's).
    fn default_pointer_size(&self) -> i32 {
        crate::program::model::lang::Language::get_default_space(&*self.language).pointer_size()
    }

    /// The length data of `data_type` at `address` would have: the type's own, or for a dynamic
    /// type (a string) the length it measures from the bytes at the address, bounded by the
    /// caller's `length` when given (Java: `Dynamic.getLength(buf, length)`), or for an unsized
    /// pointer the program's default pointer size (Java: the program data type manager's data
    /// organization).
    fn resolve_data_length(
        memory: &dyn Memory,
        address: &Address,
        data_type: &Arc<dyn DataType>,
        length: i32,
        default_pointer_size: i32,
    ) -> Result<i32, CodeUnitInsertionException> {
        let length = match data_type.as_dynamic() {
            None if Self::is_pointer_or_pointer_typedef(data_type) && data_type.has_language_dependant_length() => {
                default_pointer_size
            }
            Some(dynamic) => {
                let buffer = MemoryRefBuffer { memory, address: address.clone() };
                dynamic.get_dynamic_length(&buffer, length)
            }
            None => data_type.get_length(),
        };
        if length < 0 {
            return Err(CodeUnitInsertionException::new(format!(
                "Failed to resolve data length for {}",
                data_type.get_name()
            )));
        }
        if length == 0 || data_type.is_zero_length() {
            return Err(CodeUnitInsertionException::new(format!(
                "Zero-length data not allowed {}",
                data_type.get_name()
            )));
        }
        Ok(length)
    }

    /// Creates data as [`create_data`](Self::create_data) does, first clearing the defined data
    /// it would overlap whose type is undefined (an `undefined4`, an `undefined1[32]`): Java's
    /// `DataUtilities.createData(..., ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA)`. Data of
    /// any other type, and instructions, still conflict.
    ///
    /// # Errors
    /// As [`create_data`](Self::create_data).
    pub fn create_data_clearing_undefined(
        &mut self,
        memory: &dyn Memory,
        address: Address,
        data_type: Arc<dyn DataType>,
        length: i32,
    ) -> Result<DefinedData, CodeUnitInsertionException> {
        let resolved = Self::resolve_data_length(memory, &address, &data_type, length, self.default_pointer_size())?;
        let end = address
            .add_no_wrap(i64::from(resolved) - 1)
            .map_err(|_| CodeUnitInsertionException::new("Code unit would extend beyond Address space"))?;
        let mut overlapping: Vec<Address> =
            self.data.range(address.clone()..=end.clone()).map(|(a, _)| a.clone()).collect();
        if let Some(containing) = self.defined_data_containing(&address) {
            overlapping.push(containing.address().clone());
        }
        for start in overlapping {
            if self.data.get(&start).is_some_and(|d| is_undefined_data_type(d.data_type().as_ref())) {
                self.remove_data(&start);
            }
        }
        self.create_data(memory, address, data_type, length)
    }

    /// Creates data as [`create_data`](Self::create_data) does, clearing the data that is in the
    /// way when it cannot be created otherwise: Java's `DataUtilities.createData(...,
    /// ClearDataMode.CLEAR_ALL_CONFLICT_DATA)` for an `address` that no data contains but may
    /// start.
    ///
    /// When the data does not fit, `checkEnoughSpace` clears what is at `address` (the single
    /// code unit there) if no defined data starts within the new data, and otherwise everything
    /// the new data covers (data of any type; an instruction in the way is not cleared). Then it
    /// is created.
    ///
    /// # Errors
    /// A [`CodeUnitInsertionException`] when `address` is in an instruction, the data's length
    /// cannot be resolved, an instruction starts within it, or it still cannot be created.
    pub fn create_data_clearing_conflicts(
        &mut self,
        memory: &dyn Memory,
        address: Address,
        data_type: Arc<dyn DataType>,
        length: i32,
    ) -> Result<DefinedData, CodeUnitInsertionException> {
        use std::ops::Bound::{Excluded, Unbounded};

        if self.instruction_containing(&address).is_some() {
            return Err(CodeUnitInsertionException::new(format!("Could not create Data at address {address}")));
        }
        // the data type's instance: its length cannot be had for a type that has none
        let new_length = Self::resolve_data_length(memory, &address, &data_type, length, self.default_pointer_size())?;
        if let Ok(created) = self.create_data(memory, address.clone(), data_type.clone(), length) {
            return Ok(created);
        }

        // checkEnoughSpace
        let not_enough_space =
            || CodeUnitInsertionException::new(format!("Not enough space to create DataType {}", data_type.get_display_name()));
        let existing_length = self.data.get(&address).map_or(1, |d| d.length() as i64);
        let end = address.add_no_wrap(existing_length - 1).map_err(|_| not_enough_space())?;
        let new_end = address.add_no_wrap(i64::from(new_length) - 1).map_err(|_| not_enough_space())?;

        if let Some(id) = self.instruction_after(&end) {
            if *self.records[&id].record.address() <= new_end {
                return Err(not_enough_space());
            }
        }
        let next_data_start =
            self.data.range((Excluded(end), Unbounded)).next().map(|(start, _)| start.clone());
        match next_data_start {
            Some(start) if start <= new_end => self.clear_code_units(&address, &new_end),
            _ => self.clear_code_units(&address, &address),
        }
        self.create_data(memory, address, data_type, length)
    }

    /// Creates data as [`create_data`](Self::create_data) does, clearing the code unit at `address`
    /// when it cannot be created otherwise: Java's `DataUtilities.createData(...,
    /// ClearDataMode.CLEAR_SINGLE_DATA)`, whose `catch (CodeUnitInsertionException)` runs
    /// `listing.clearCodeUnits(addr, addr, false)` and tries again. Data of the same type already
    /// there is returned as it is; data of another type (a `string` where a `TerminatedCString` is
    /// asked for) is replaced when the new data does not reach past it.
    ///
    /// # Errors
    /// As [`create_data`](Self::create_data), for the second attempt.
    pub fn create_data_clearing_single(
        &mut self,
        memory: &dyn Memory,
        address: Address,
        data_type: Arc<dyn DataType>,
        length: i32,
    ) -> Result<DefinedData, CodeUnitInsertionException> {
        if let Some(existing) = self.defined_data_containing(&address) {
            if existing.address() == &address && existing.data_type().is_equivalent(data_type.as_ref()) {
                return Ok(existing.clone());
            }
        }
        if let Ok(created) = self.create_data(memory, address.clone(), data_type.clone(), length) {
            return Ok(created);
        }
        self.clear_code_units(&address, &address);
        self.create_data(memory, address, data_type, length)
    }

    /// Whether `[start, end]` holds only undefined data: no instruction, and no defined data but
    /// of an undefined type (an `undefined4`, an array of them). The listing half of
    /// `DataUtilities.isUndefinedRange`, which first checks that both addresses are in the same
    /// memory block.
    pub fn is_undefined_range(&self, start: &Address, end: &Address) -> bool {
        if start > end || self.instruction_containing(start).is_some() {
            return false;
        }
        if range_inclusive(&self.by_address, start, end).next().is_some() {
            return false;
        }
        self.defined_data_containing(start)
            .into_iter()
            .chain(self.defined_data_in(start, end))
            .all(|data| is_undefined_data_type(data.data_type().as_ref()))
    }

    /// Port of `CodeManager.addDataReferences`: the references of the new data.
    fn add_data_references(&self, data: &DefinedData, memory: &dyn Memory) {
        let mut long_segment_addresses = Vec::new();
        self.add_references_of(&data.address, data.data_type.as_ref(), data.length, memory, &mut long_segment_addresses);
    }

    /// The private `addDataReferences(Data, List<Address>)` on the data (or component) of
    /// `data_type` and `length` at `address`: a value that is an address (a pointer, a pointer
    /// typedef, an image-base offset) gets its data reference, and any other type that can hold
    /// one (`containsAddressComponents`: an array, a structure, through typedefs) is walked
    /// component by component, the components of arrays and nested structures too.
    fn add_references_of(
        &self,
        address: &Address,
        data_type: &dyn DataType,
        length: usize,
        memory: &dyn Memory,
        long_segment_addresses: &mut Vec<Address>,
    ) {
        use crate::program::model::data::array::Array as _;
        use crate::program::model::data::composite::Composite as _;
        use crate::program::model::data::data_type_component::DataTypeComponent as _;
        use crate::program::model::data::typedef::TypeDef as _;
        let big_endian = self.language.is_big_endian();
        if Self::has_address_value(data_type) {
            let mut bytes = vec![0u8; length];
            if memory.get_bytes(address, &mut bytes) != length {
                return;
            }
            if let Some(to) = self.address_value_of(data_type, address, bytes, big_endian) {
                self.create_reference(address, data_type, to, long_segment_addresses);
            }
            return;
        }
        if !Self::contains_address_components(data_type) {
            return;
        }
        // a dynamic type lays its components out from the bytes it is applied to
        // (`DynamicDataType`: `Data.getComponent(i)` of Java's walk)
        if let Some(dynamic) = data_type.as_dynamic_data_type() {
            let buffer = MemoryRefBuffer { memory, address: address.clone() };
            for component in dynamic.get_all_components(&buffer).into_iter().flatten().flatten() {
                let from = address.add_wrap(i64::from(component.get_offset()));
                let component_length = component.get_length().max(0) as usize;
                self.add_references_of(&from, component.get_data_type().as_ref(), component_length, memory, long_segment_addresses);
            }
            return;
        }
        // the type the components are of: through typedefs
        let owned = Self::through_typedefs(data_type);
        let base: &dyn DataType = owned.as_deref().unwrap_or(data_type);
        if let Some(array) = base.as_array() {
            let element = array.get_data_type();
            let element_length = array.get_element_length().max(0) as usize;
            if element_length == 0 {
                return;
            }
            for i in 0..array.get_num_elements().max(0) as usize {
                let from = address.add_wrap((i * element_length) as i64);
                self.add_references_of(&from, element.as_ref(), element_length, memory, long_segment_addresses);
            }
        } else if let Some(structure) = base.as_structure() {
            for component in structure.get_defined_components() {
                let from = address.add_wrap(i64::from(component.get_offset()));
                let component_length = component.get_length().max(0) as usize;
                self.add_references_of(&from, component.get_data_type().as_ref(), component_length, memory, long_segment_addresses);
            }
        }
    }

    /// The type under the typedefs of `data_type`; `None` when it is not a typedef.
    fn through_typedefs(data_type: &dyn DataType) -> Option<Box<dyn DataType>> {
        use crate::program::model::data::typedef::TypeDef as _;
        let mut owned: Option<Box<dyn DataType>> = None;
        loop {
            let current: &dyn DataType = owned.as_deref().unwrap_or(data_type);
            let Some(next) = current.as_typedef().map(|typedef| typedef.get_base_data_type()) else { return owned };
            owned = Some(next);
        }
    }

    /// What makes the value of `data_type` an `Address` (`getValueClass` is `Address.class`):
    /// a pointer or an image-base offset, either itself or under typedefs. `None` for any
    /// other type.
    fn address_kind(data_type: &dyn DataType) -> Option<AddressKind> {
        use crate::program::model::data::ibo32_data_type::IBO32_NAME;
        use crate::program::model::data::ibo64_data_type::IBO64_NAME;
        use crate::program::model::data::typedef::TypeDef as _;
        let mut owned: Option<Box<dyn DataType>> = None;
        loop {
            let current: &dyn DataType = owned.as_deref().unwrap_or(data_type);
            if current.as_pointer().is_some() {
                return Some(AddressKind::Pointer);
            }
            if current.get_name() == IBO32_NAME || current.get_name() == IBO64_NAME {
                return Some(AddressKind::ImageBaseOffset);
            }
            let next = current.as_typedef().map(|typedef| typedef.get_base_data_type())?;
            owned = Some(next);
        }
    }

    /// Whether a value of `data_type` is an `Address` (see [`ListingStore::address_kind`]).
    fn has_address_value(data_type: &dyn DataType) -> bool {
        Self::address_kind(data_type).is_some()
    }

    /// The private `containsAddressComponents`: the type, through arrays and typedefs, is a
    /// type with an address value or a structure with a defined component that contains one.
    fn contains_address_components(data_type: &dyn DataType) -> bool {
        use crate::program::model::data::array::Array as _;
        use crate::program::model::data::composite::Composite as _;
        use crate::program::model::data::data_type_component::DataTypeComponent as _;
        use crate::program::model::data::typedef::TypeDef as _;
        if Self::has_address_value(data_type) {
            return true;
        }
        // "Assume DynamicDataType could produce an Address component"
        if data_type.as_dynamic_data_type().is_some() {
            return true;
        }
        if let Some(typedef) = data_type.as_typedef() {
            return Self::contains_address_components(typedef.get_base_data_type().as_ref());
        }
        if let Some(array) = data_type.as_array() {
            return Self::contains_address_components(array.get_data_type().as_ref());
        }
        if let Some(structure) = data_type.as_structure() {
            return structure
                .get_defined_components()
                .iter()
                .any(|component| Self::contains_address_components(component.get_data_type().as_ref()));
        }
        false
    }

    /// `Data.getValue()` as an address: a pointer's value, or an image-base offset's (the
    /// image base plus the offset; a zero offset is not an address, as in `getAddressValue`).
    fn address_value_of(&self, data_type: &dyn DataType, at: &Address, bytes: Vec<u8>, big_endian: bool) -> Option<Address> {
        let length = bytes.len();
        match Self::address_kind(data_type)? {
            AddressKind::Pointer => {
                let buf = ByteMemBufferImpl::new(at.clone(), bytes, big_endian);
                pointer_data_type::get_address_value_default(&buf, length as i32, &DefaultSettings)
            }
            AddressKind::ImageBaseOffset => {
                let image_base = self.image_base.as_ref()?;
                let offset = bytes.iter().enumerate().fold(0u64, |acc, (i, b)| {
                    let shift = if big_endian { 8 * (length - 1 - i) } else { 8 * i };
                    acc | (u64::from(*b) << shift)
                });
                if offset == 0 {
                    return None;
                }
                Some(image_base.read().unwrap_or_else(|p| p.into_inner()).add_wrap(offset as i64))
            }
        }
    }

    /// The private `CodeManager.createReference`: a DATA reference from `from` to `to`, none
    /// when `to` is not a loaded memory address, is 0 or all ones, or (64-bit address spaces)
    /// would be a third distinct upper half among this data's references
    /// (`exceedsLimitOn64BitAddressSegments`). A pointer-typedef with a component offset makes an
    /// offset reference whose base address is `to` less the offset, so that the reference
    /// still ends at the pointer's value (`addOffsetMemReference`).
    fn create_reference(&self, from: &Address, data_type: &dyn DataType, to: Address, long_segment_addresses: &mut Vec<Address>) {
        // `CodeManager.MAX_SEGMENT_LIMIT`
        const MAX_SEGMENT_LIMIT: usize = 2;
        if !to.is_loaded_memory_address() {
            return;
        }
        let offset = to.offset();
        if offset == 0 || offset == to.space().max_address().offset() {
            return; // treat 0 and all f's as uninitialized pointer value
        }
        // for 64 bit programs, no pointers on random bytes may pollute the 32 bit segment map
        if to.space().size() > 32 {
            let masked = to.offset() as u64 & 0xffff_ffff_0000_0000;
            let known = long_segment_addresses.iter().any(|a| a.offset() as u64 & 0xffff_ffff_0000_0000 == masked);
            if !known {
                if long_segment_addresses.len() >= MAX_SEGMENT_LIMIT {
                    return; // don't add the reference - probably garbage
                }
                long_segment_addresses.push(to.clone());
            }
        }
        let mut references = self.references.write().unwrap_or_else(|p| p.into_inner());
        if let Some(typedef) = data_type.as_typedef() {
            let component_offset =
                crate::program::database::data::pointer_typedef_inspector::get_pointer_component_offset(typedef);
            if component_offset != 0 {
                let base = to.subtract_wrap(component_offset);
                let _ = references.add_offset_mem_reference(
                    from.clone(),
                    base,
                    true,
                    component_offset,
                    RefType::Data,
                    SourceType::Default,
                    0,
                );
                return;
            }
        }
        let _ = references.add_memory_reference(from.clone(), to, RefType::Data, SourceType::Default, 0);
    }

    /// Sets the mutability setting of the defined data starting at `address`
    /// (`MutabilitySettingsDefinition.setChoice` on the data): `NORMAL`, `VOLATILE`, `CONSTANT`
    /// or `WRITABLE`. The setting lives as long as the data: clearing the data clears it.
    /// Returns whether there is defined data starting at `address` to hold it.
    pub fn set_data_mutability(&mut self, address: &Address, choice: i32) -> bool {
        if !self.data.contains_key(address) {
            return false;
        }
        self.mutability.insert(address.clone(), choice);
        true
    }

    /// The mutability setting the data starting at `address` holds of its own, if one was set
    /// (see [`ListingStore::set_data_mutability`]).
    pub fn data_mutability(&self, address: &Address) -> Option<i32> {
        self.mutability.get(address).copied()
    }

    /// Removes the defined data starting at `address`, and the settings it held.
    fn remove_data(&mut self, address: &Address) {
        self.data.remove(address);
        self.mutability.remove(address);
    }

    /// The defined data starting at `address`. Port of `CodeManager.getDefinedDataAt`.
    pub fn defined_data_at(&self, address: &Address) -> Option<&DefinedData> {
        self.data.get(address)
    }

    /// The defined data whose range contains `address`. Port of
    /// `CodeManager.getDefinedDataContaining`.
    pub fn defined_data_containing(&self, address: &Address) -> Option<&DefinedData> {
        let (start, data) = self.data.range(..=address.clone()).next_back()?;
        if !start.same_address_space(address) {
            return None;
        }
        (data.max_address() >= *address).then_some(data)
    }

    /// The defined data starting in `[start, end]`, in address order.
    pub fn defined_data_in<'a>(&'a self, start: &Address, end: &Address) -> impl Iterator<Item = &'a DefinedData> + 'a {
        range_inclusive(&self.data, start, end).map(|(_, d)| d)
    }

    /// Every defined data unit, in address order. Port of `Listing.getDefinedData(true)`.
    pub fn defined_data(&self) -> impl Iterator<Item = &DefinedData> + '_ {
        self.data.values()
    }

    /// The number of defined data units. Port of `CodeManager.getNumDefinedDataUnits`.
    pub fn num_defined_data(&self) -> usize {
        self.data.len()
    }

    /// The summaries of the defined data starting in `[start, end]`, in address order (the
    /// data counterpart of [`ListingStore::instruction_summaries`]).
    pub fn data_summaries<'a>(
        &'a self,
        memory: &'a dyn Memory,
        start: &Address,
        end: &Address,
    ) -> impl Iterator<Item = CodeUnitSummary> + 'a {
        let big_endian = self.language.is_big_endian();
        self.defined_data_in(start, end).map(move |d| d.summary(memory, big_endian))
    }

    fn max_address(record: &InstructionRecord) -> Address {
        record.address().add_wrap(i64::from(record.length()) - 1)
    }

    /// The instruction starting at `address`. Port of `CodeManager.getInstructionAt`.
    pub fn instruction_at(&self, address: &Address) -> Option<InstructionId> {
        self.by_address.get(address).copied()
    }

    /// The instruction whose range contains `address`. Port of
    /// `CodeManager.getInstructionContaining(Address, boolean)` (no length-override pass-through).
    pub fn instruction_containing(&self, address: &Address) -> Option<InstructionId> {
        let (start, id) = self.by_address.range(..=address.clone()).next_back()?;
        if !start.same_address_space(address) {
            return None;
        }
        let record = &self.records[id].record;
        (Self::max_address(record) >= *address).then_some(*id)
    }

    /// The first instruction starting after `address`. Port of `CodeManager.getInstructionAfter`.
    pub fn instruction_after(&self, address: &Address) -> Option<InstructionId> {
        use std::ops::Bound::{Excluded, Unbounded};
        self.by_address.range((Excluded(address.clone()), Unbounded)).next().map(|(_, id)| *id)
    }

    /// The last instruction starting before `address`. Port of
    /// `CodeManager.getInstructionBefore`.
    pub fn instruction_before(&self, address: &Address) -> Option<InstructionId> {
        self.by_address.range(..address.clone()).next_back().map(|(_, id)| *id)
    }

    /// The instructions starting in `[start, end]`, in address order.
    pub fn instructions_in<'a>(
        &'a self,
        start: &Address,
        end: &Address,
    ) -> impl Iterator<Item = InstructionId> + 'a {
        range_inclusive(&self.by_address, start, end).map(|(_, id)| *id)
    }

    /// The number of instructions. Port of `CodeManager.getNumInstructions`.
    pub fn num_instructions(&self) -> usize {
        self.records.len()
    }

    /// Whether no instruction or defined data intersects `[start, end]`. Port of
    /// `CodeManager.isUndefined`.
    pub fn is_undefined(&self, start: &Address, end: &Address) -> bool {
        range_inclusive(&self.by_address, start, end).next().is_none()
            && self.instruction_containing(start).is_none()
            && range_inclusive(&self.data, start, end).next().is_none()
            && self.defined_data_containing(start).is_none()
    }

    /// The addresses of `set` in initialized memory that no instruction or defined data covers.
    /// Port of `CodeManager.getUndefinedRanges(AddressSetView, boolean initializedMemoryOnly =
    /// true, TaskMonitor)`.
    pub fn undefined_ranges(&self, memory: &dyn Memory, set: &dyn AddressSetView) -> AddressSet {
        let mut undefined = set.intersect(&*memory.get_all_initialized_address_set());
        for range in set.address_ranges() {
            let (min, max) = (range.min_address(), range.max_address());
            let first = self.instruction_containing(min).into_iter();
            for id in first.chain(self.instructions_in(min, max)) {
                let record = &self.records[&id].record;
                undefined.delete_range(record.address(), &Self::max_address(record));
            }
            let first = self.defined_data_containing(min).into_iter();
            for data in first.chain(self.defined_data_in(min, max)) {
                undefined.delete_range(data.address(), &data.max_address());
            }
        }
        undefined
    }

    /// Removes every instruction and defined data intersecting `[start, end]`, and every
    /// reference from `[start, end]` widened to the start of the code unit containing `start`
    /// (default and
    /// user references alike, as Java's `refManager.removeAllReferencesFrom(start, end)`). Port
    /// of `CodeManager.clearCodeUnits(Address, Address, boolean, TaskMonitor)` without clearing
    /// context or delay-slot range adjustment.
    pub fn clear_code_units(&mut self, start: &Address, end: &Address) {
        let mut doomed: Vec<Address> =
            range_inclusive(&self.by_address, start, end).map(|(a, _)| a.clone()).collect();
        let mut doomed_data: Vec<Address> =
            range_inclusive(&self.data, start, end).map(|(a, _)| a.clone()).collect();
        let mut refs_start = start.clone();
        if let Some(id) = self.instruction_containing(start) {
            refs_start = self.records[&id].record.address().clone();
            doomed.push(refs_start.clone());
        } else if let Some(data) = self.defined_data_containing(start) {
            refs_start = data.address().clone();
            doomed_data.push(refs_start.clone());
        }
        for addr in doomed_data {
            self.remove_data(&addr);
        }
        self.references
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove_all_references_from_range(&refs_start, end);
        for addr in doomed {
            if let Some(id) = self.by_address.remove(&addr) {
                self.records.remove(&id);
            }
        }
    }

    /// The record of `id`.
    ///
    /// # Panics
    /// If `id` is not (or no longer) in this store.
    pub fn record(&self, id: InstructionId) -> &InstructionRecord {
        &self.entry(id).record
    }

    /// The context register value `id` was decoded under.
    ///
    /// # Panics
    /// As [`ListingStore::record`].
    pub fn context_value(&self, id: InstructionId) -> Option<&RegisterValue> {
        self.entry(id).context.as_ref()
    }

    fn entry(&self, id: InstructionId) -> &StoredInstruction {
        self.records.get(&id).unwrap_or_else(|| panic!("{id:?} is not in this listing"))
    }

    /// The snapshot `id` is resolved against: its bytes read from `memory` now, and its context.
    /// Build an [`InstructionView`] over it (`InstructionView::new(store.record(id), &snapshot)`)
    /// to ask the instruction anything.
    ///
    /// # Panics
    /// As [`ListingStore::record`].
    pub fn snapshot(&self, id: InstructionId, memory: &dyn Memory) -> ProgramInstructionSnapshot {
        let entry = self.entry(id);
        let address = entry.record.address().clone();
        let mut bytes = vec![0u8; byte_cache_size(entry.record.prototype().as_ref()).max(0) as usize];
        let read = memory.get_bytes(&address, &mut bytes);
        bytes.truncate(read);
        ProgramInstructionSnapshot {
            mem: ByteMemBufferImpl::new(address, bytes, self.language.is_big_endian()),
            context: DisassemblerInstructionContext::new(Arc::clone(&self.language), entry.context.clone()),
            own_context: std::cell::OnceCell::new(),
        }
    }

    /// Instruction `id` as an [`Instruction`] trait object, for code that asks instructions
    /// questions through the trait (`CodeUnitFormat`, p-code): a
    /// [`DisassembledInstruction`] over the instruction's current bytes and context, with the
    /// record's flow and fall-through overrides. With `program`, labels, symbols, stored
    /// references and neighbours come from it (`PseudoInstruction(Program, ...)`).
    ///
    /// This is the bridge until a program-backed `InstructionDB` resolves an [`InstructionId`]
    /// against the store; a pseudo instruction has no length override, so a length-overridden
    /// record yields `None`, as does one whose bytes can no longer be read.
    ///
    /// # Panics
    /// As [`ListingStore::record`].
    pub fn to_instruction(
        &self,
        id: InstructionId,
        memory: &dyn Memory,
        program: Option<Arc<dyn Program>>,
        addr_factory: Arc<dyn AddressFactory>,
    ) -> Option<DisassembledInstruction> {
        let record = self.record(id);
        if record.length_override() != 0 {
            return None;
        }
        let snapshot = self.snapshot(id, memory);
        let address = record.address().clone();
        let prototype = Arc::clone(record.prototype());
        let mut instruction = match program {
            Some(program) => {
                DisassembledInstruction::with_program(program, address, prototype, &snapshot.mem, snapshot.context)
            }
            None => DisassembledInstruction::with_address_factory(
                addr_factory,
                address,
                prototype,
                &snapshot.mem,
                snapshot.context,
            ),
        }
        .ok()?;
        if record.flow_override() != FlowOverride::None {
            instruction.set_flow_override(record.flow_override());
        }
        match record.fall_through_override() {
            Some(FallThroughOverride::Removed) => instruction.set_fall_through(None),
            Some(FallThroughOverride::Target(target)) => instruction.set_fall_through(Some(target.clone())),
            None => {}
        }
        Some(instruction)
    }

    /// The code units intersecting `[start, end]` of `memory`, in address order: each
    /// instruction and defined data (the one containing `start` included), and an undefined
    /// 1-byte unit at every other memory address. Addresses outside memory are skipped. See [`CodeUnitSummary`].
    pub fn code_units<'a>(&'a self, memory: &'a dyn Memory, start: &Address, end: &Address) -> CodeUnits<'a> {
        let mut blocks: Vec<(Address, Address, bool)> = memory
            .get_blocks()
            .iter()
            .map(|b| (b.get_start(), b.get_end(), b.is_initialized()))
            .filter(|(s, e, _)| s.same_address_space(start) && *e >= *start && *s <= *end)
            .collect();
        blocks.sort_by(|a, b| a.0.cmp(&b.0));
        let first = self
            .instruction_containing(start)
            .map(|id| self.records[&id].record.address().clone())
            .or_else(|| self.defined_data_containing(start).map(|d| d.address().clone()))
            .unwrap_or_else(|| start.clone());
        CodeUnits { store: self, memory, blocks, cursor: Some(first), end: end.clone() }
    }

    /// The summaries of the instructions starting in `[start, end]`, in address order, without
    /// walking the undefined bytes between them (what a listing snapshot of a large program
    /// wants).
    pub fn instruction_summaries<'a>(
        &'a self,
        memory: &'a dyn Memory,
        start: &Address,
        end: &Address,
    ) -> impl Iterator<Item = CodeUnitSummary> + 'a {
        self.instructions_in(start, end).map(move |id| self.instruction_summary(id, memory))
    }

    /// The summary of instruction `id`.
    ///
    /// # Panics
    /// As [`ListingStore::record`].
    pub fn instruction_summary(&self, id: InstructionId, memory: &dyn Memory) -> CodeUnitSummary {
        let record = self.record(id);
        let snapshot = self.snapshot(id, memory);
        let view = InstructionView::new(record, &snapshot);
        let length = record.length().max(1) as usize;
        let mut bytes = vec![0u8; length];
        let read = memory.get_bytes(record.address(), &mut bytes);
        bytes.truncate(read);
        // one pass over the operands, laid out as InstructionView::display_string does
        let mnemonic = view.mnemonic();
        let num_operands = view.num_operands();
        let mut operands = Vec::with_capacity(num_operands.max(0) as usize);
        let mut operand_text = view.separator(0).unwrap_or_default();
        for i in 0..num_operands {
            let rep = view.default_operand_representation(i);
            operand_text.push_str(&rep);
            operands.push(rep);
            if let Some(sep) = view.separator(i + 1) {
                operand_text.push_str(&sep);
            }
        }
        CodeUnitSummary {
            address: record.address().clone(),
            length,
            bytes,
            kind: CodeUnitKind::Instruction(id),
            mnemonic,
            operands,
            operand_text,
        }
    }
}

/// `Undefined.isUndefined(DataType)`: the default data type, an `undefinedN`, or an array of them.
fn is_undefined_data_type(data_type: &dyn DataType) -> bool {
    if data_type.is_default_data_type() || data_type.is_undefined_type() {
        return true;
    }
    data_type.as_array().is_some_and(|array| {
        let element = array.get_data_type();
        element.is_undefined_type() || element.is_default_data_type()
    })
}

/// A [`MemBuffer`] over a borrowed [`Memory`], starting at `address`: what Java's
/// `MemoryBufferImpl` gives a dynamic data type to size itself from.
struct MemoryRefBuffer<'a> {
    memory: &'a dyn Memory,
    address: Address,
}

impl MemBuffer for MemoryRefBuffer<'_> {
    fn get_address(&self) -> Address {
        self.address.clone()
    }

    fn get_byte(&self, offset: i32) -> Result<u8, MemoryAccessException> {
        let address = self
            .address
            .add_no_wrap(i64::from(offset))
            .map_err(|e| MemoryAccessException::new(e.to_string()))?;
        self.memory.get_byte(&address)
    }

    fn get_bytes(&self, buf: &mut [u8], offset: i32) -> usize {
        match self.address.add_no_wrap(i64::from(offset)) {
            Ok(address) => self.memory.get_bytes(&address, buf),
            Err(_) => 0,
        }
    }

    fn is_big_endian(&self) -> bool {
        self.memory.is_big_endian()
    }
}

/// A defined data unit of a [`ListingStore`]: its address, length and data type (Java's data
/// record, resolved).
#[derive(Clone)]
pub struct DefinedData {
    address: Address,
    length: usize,
    data_type: Arc<dyn DataType>,
}

impl std::fmt::Debug for DefinedData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DefinedData")
            .field("address", &self.address)
            .field("length", &self.length)
            .field("data_type", &self.data_type.get_name())
            .finish()
    }
}

/// The settings of a data unit with none of its own: every definition's default.
struct DefaultSettings;
impl Settings for DefaultSettings {}

impl DefinedData {
    /// The data's (minimum) address.
    pub fn address(&self) -> &Address {
        &self.address
    }

    /// The data's last address.
    pub fn max_address(&self) -> Address {
        self.address.add_wrap(self.length as i64 - 1)
    }

    /// The data's length in bytes.
    pub fn length(&self) -> usize {
        self.length
    }

    /// The data's type.
    pub fn data_type(&self) -> &Arc<dyn DataType> {
        &self.data_type
    }

    /// Whether the data is a pointer (Java: `DataDB.isPointer`, the base data type, through a
    /// typedef, is a `Pointer`).
    pub fn is_pointer(&self) -> bool {
        ListingStore::is_pointer_or_pointer_typedef(&self.data_type)
    }

    fn read_bytes(&self, memory: &dyn Memory) -> Vec<u8> {
        let mut bytes = vec![0u8; self.length];
        let read = memory.get_bytes(&self.address, &mut bytes);
        bytes.truncate(read);
        bytes
    }

    fn buffer(&self, memory: &dyn Memory, big_endian: bool) -> ByteMemBufferImpl {
        ByteMemBufferImpl::new(self.address.clone(), self.read_bytes(memory), big_endian)
    }

    /// `Data.getDefaultLabelPrefix(DataTypeDisplayOptions.DEFAULT)` of this data when `at` is its
    /// start, and `DataType.getDefaultOffcutLabelPrefix` for the offcut address `at` inside it
    /// (`SymbolUtilities.generateOffcutDataName`), over its bytes read from `memory` now. A string
    /// takes its label from its characters (`StringDataInstance.getLabel`: `s_` and the text);
    /// the other types answer their fixed prefix. `None` for a type without one. A data whose
    /// bytes cannot all be read answers the type's prefix that needs no bytes.
    pub fn default_label_prefix_at(&self, memory: &dyn Memory, big_endian: bool, at: &Address) -> Option<String> {
        let bytes = self.read_bytes(memory);
        if bytes.len() < self.length {
            return self.data_type.get_default_label_prefix();
        }
        let buf = ByteMemBufferImpl::new(self.address.clone(), bytes, big_endian);
        let options = &crate::program::model::data::data_type_display_options::DEFAULT;
        let diff = at.subtract(&self.address);
        if diff == 0 {
            self.data_type.get_default_label_prefix_for_data(&buf, &DefaultSettings, self.length as i32, options)
        } else {
            self.data_type.get_default_offcut_label_prefix(&buf, &DefaultSettings, self.length as i32, options, diff as i32)
        }
    }

    /// A pointer's value read from `memory` now (`Data.getValue` of pointer data); `None` for
    /// other data or an unreadable or invalid value.
    pub fn pointer_value(&self, memory: &dyn Memory, big_endian: bool) -> Option<Address> {
        if !self.is_pointer() {
            return None;
        }
        let buf = self.buffer(memory, big_endian);
        pointer_data_type::get_address_value_default(&buf, self.length as i32, &DefaultSettings)
    }

    /// The data as a [`CodeUnitSummary`]: the data type's mnemonic and default value
    /// representation, over its bytes read from `memory` now.
    pub fn summary(&self, memory: &dyn Memory, big_endian: bool) -> CodeUnitSummary {
        let bytes = self.read_bytes(memory);
        let buf = ByteMemBufferImpl::new(self.address.clone(), bytes.clone(), big_endian);
        let mnemonic = self.data_type.get_mnemonic(&DefaultSettings);
        let value = if bytes.len() < self.length {
            "??".to_string()
        } else {
            self.data_type.get_representation(&buf, &DefaultSettings, self.length as i32)
        };
        CodeUnitSummary {
            address: self.address.clone(),
            length: self.length,
            bytes,
            kind: CodeUnitKind::Data,
            mnemonic,
            operands: vec![value.clone()],
            operand_text: value,
        }
    }
}

/// The snapshot a program instruction is resolved against: its bytes (read from program memory
/// when the snapshot was taken) and the context it was decoded under.
pub struct ProgramInstructionSnapshot {
    mem: ByteMemBufferImpl,
    context: DisassemblerInstructionContext,
    /// The instruction's own parser context, built on first use: every prototype query asks
    /// for it, and building it dominates the cost of describing an instruction.
    own_context: std::cell::OnceCell<Option<Box<dyn ParserContext>>>,
}

impl InstructionSnapshot for ProgramInstructionSnapshot {
    fn mem_buffer(&self) -> &dyn MemBuffer {
        &self.mem
    }

    /// Built once per snapshot and handed out as copies ([`ParserContext::clone_box`]); a
    /// context that cannot be copied is built on every call.
    fn own_parser_context(&self, record: &InstructionRecord) -> Result<Box<dyn ParserContext>, MemoryAccessException> {
        if let Some(cached) = self.own_context.get() {
            if let Some(copy) = cached.as_ref().and_then(|context| context.clone_box()) {
                return Ok(copy);
            }
            return record.prototype().get_parser_context(&self.mem, &self.context);
        }
        let built = record.prototype().get_parser_context(&self.mem, &self.context)?;
        let _ = self.own_context.set(built.clone_box());
        Ok(built)
    }

    fn processor_context(&self) -> &dyn ProcessorContextView {
        &self.context
    }

    /// A delay-slot or cross-build instruction parsed out of this instruction's cached bytes, as
    /// `PseudoInstruction` does (Java's `InstructionDB` asks the listing; the bytes are the same).
    fn parser_context_at(
        &self,
        record: &InstructionRecord,
        address: &Address,
    ) -> Result<Box<dyn ParserContext>, InstructionContextError> {
        record
            .prototype()
            .get_pseudo_parser_context(address, &self.mem, &self.context)
            .map_err(|e| match e {
                GetPseudoParserContextError::UnknownContext(e) => e.into(),
                GetPseudoParserContextError::MemoryAccess(e) => e.into(),
                _ => UnknownContextException::with_message(format!(
                    "Could not generate ParserContext for instruction at: {address}"
                ))
                .into(),
            })
    }
}

/// What kind of code unit a [`CodeUnitSummary`] describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeUnitKind {
    /// An instruction in the store.
    Instruction(InstructionId),
    /// An undefined byte (Java's `DefaultDataType`, mnemonic `??`).
    Undefined,
    /// Defined data in the store (see [`ListingStore::defined_data_at`] at the summary's
    /// address).
    Data,
}

/// One code unit, flattened for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeUnitSummary {
    /// The code unit's (minimum) address.
    pub address: Address,
    /// Its length in bytes.
    pub length: usize,
    /// Its bytes; shorter than `length` (empty for uninitialized memory) where unreadable.
    pub bytes: Vec<u8>,
    /// Instruction, defined data or undefined.
    pub kind: CodeUnitKind,
    /// The mnemonic: the instruction's, the data type's for defined data
    /// (`DataType.getMnemonic`: `addr` for a pointer, `dq` for a qword), or `??` for undefined
    /// data.
    pub mnemonic: String,
    /// Each operand's default representation (`getDefaultOperandRepresentation`); for data, the
    /// one default value representation (`Data.getDefaultValueRepresentation`: `6Ah` for an
    /// undefined byte, `00bc06b8` for a pointer, `??` if unreadable).
    pub operands: Vec<String>,
    /// Everything after the mnemonic as Java's `toString` lays it out, separators included
    /// (`RAX,qword ptr [0x1000]`).
    pub operand_text: String,
}

impl CodeUnitSummary {
    /// Whether this is an instruction.
    pub fn is_instruction(&self) -> bool {
        matches!(self.kind, CodeUnitKind::Instruction(_))
    }

    /// Whether this is defined data.
    pub fn is_defined_data(&self) -> bool {
        self.kind == CodeUnitKind::Data
    }

    fn undefined(address: Address, byte: Option<u8>) -> Self {
        // DefaultDataType.getMnemonic / Undefined1DataType.getRepresentation
        let value = byte.map_or_else(|| "??".to_string(), |b| format!("{b:02X}h"));
        CodeUnitSummary {
            address,
            length: 1,
            bytes: byte.into_iter().collect(),
            kind: CodeUnitKind::Undefined,
            mnemonic: "??".to_string(),
            operands: vec![value.clone()],
            operand_text: value,
        }
    }
}

/// The code units of a range; see [`ListingStore::code_units`].
pub struct CodeUnits<'a> {
    store: &'a ListingStore,
    memory: &'a dyn Memory,
    /// The memory blocks intersecting the range: start, end, initialized.
    blocks: Vec<(Address, Address, bool)>,
    cursor: Option<Address>,
    end: Address,
}

impl Iterator for CodeUnits<'_> {
    type Item = CodeUnitSummary;

    fn next(&mut self) -> Option<CodeUnitSummary> {
        loop {
            let cur = self.cursor.take()?;
            if cur > self.end {
                return None;
            }
            let Some(&(_, ref block_end, initialized)) =
                self.blocks.iter().find(|(s, e, _)| *s <= cur && cur <= *e)
            else {
                // skip to the next block, if any
                self.cursor = self.blocks.iter().map(|(s, _, _)| s).find(|s| **s > cur).cloned();
                continue;
            };
            let block_end = block_end.clone();
            if let Some(id) = self.store.instruction_at(&cur) {
                let summary = self.store.instruction_summary(id, self.memory);
                self.cursor = cur.add_no_wrap(summary.length as i64).ok();
                return Some(summary);
            }
            if let Some(data) = self.store.defined_data_at(&cur) {
                let summary = data.summary(self.memory, self.store.language.is_big_endian());
                self.cursor = cur.add_no_wrap(summary.length as i64).ok();
                return Some(summary);
            }
            let byte = if initialized { self.memory.get_byte(&cur).ok() } else { None };
            self.cursor = if cur >= block_end { cur.next().ok() } else { Some(cur.add_wrap(1)) };
            return Some(CodeUnitSummary::undefined(cur, byte));
        }
    }
}

/// The entries of `map` whose address lies in `[start, end]`, in address order; empty when `start > end`.
///
/// `BTreeMap::range` panics on a reversed range, while Java's `AddressSet(start, end)` and
/// `Listing.getDefinedData(start, true)` followed up to `end` simply yield nothing (for instance a
/// `DemangledAddressTable` of length 0 asks for `[start, start - 1]`).
fn range_inclusive<'a, V>(
    map: &'a BTreeMap<Address, V>,
    start: &Address,
    end: &Address,
) -> impl Iterator<Item = (&'a Address, &'a V)> + 'a {
    (start <= end).then(|| map.range(start.clone()..=end.clone())).into_iter().flatten()
}

#[cfg(test)]
mod tests;
