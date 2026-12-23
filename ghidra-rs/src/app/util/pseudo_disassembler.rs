//! Port of `ghidra.app.util.PseudoDisassembler`.
//!
//! Useful for disassembling and getting an `Instruction` at a location in memory when you don't
//! want the program to be changed. The instructions that are created are pseudo instructions
//! ([`DisassembledInstruction`]): they act like regular instructions in most respects, but they
//! don't exist in the program. No references or symbols are created, and nothing is saved when
//! the program is saved.
//!
//! The class is also a probable-subroutine checker: [`PseudoDisassembler::is_valid_subroutine`]
//! and friends follow flow from a candidate entry point to decide whether it looks like a
//! well-behaved subroutine.
//!
//! # Shape
//!
//! Java declares a concrete class that nothing extends, so this is a struct over the
//! [`ProgramDB`] it checks (`shape_rules.py`: R14). It was a dependency-cycle cut-point trait
//! before; nothing implemented it. Every Java overload set is one Rust method with a
//! disambiguating suffix (Rust has no overloading): `disassemble`/`disassemble_with_context`/
//! `disassemble_bytes`/`disassemble_bytes_with_context`, and likewise for the validity checks.
//! The `PseudoDisassemblerContext` those overloads take is
//! [`PseudoDisassemblerContext`](super::pseudo_disassembler_context::PseudoDisassemblerContext).
//!
//! Java's static helpers (`getNormalizedDisassemblyAddress`,
//! `getTargetContextRegisterValueForDisassembly`, `hasLowBitCodeModeInAddrValues` and the two
//! `setTargetContextForDisassembly` overloads) don't use instance state, so -- mirroring how
//! `Loader`'s static `isLoadingDisabled`/`setLoadingDisabled` became free functions in
//! [`loader`](crate::app::util::opinion::loader) -- they are free functions in this module.
//!
//! # Where the program is read from
//!
//! Instructions are decoded by the same sleigh path the real
//! [`Disassembler`](crate::program::disassemble::disassembler::Disassembler) uses
//! (`pseudo_disassemble_block`, no listing writes). Existing code and data, references, functions
//! and memory blocks are read from the program's stores, each store locked only for the one
//! query (the global lock order is functions, symbols, listing, references, and no two are held
//! at once). The context a flow starts from is the program's own register context
//! ([`PseudoDisassemblerContext::for_program`]): the values stored in it and, behind them, the
//! language's and compiler spec's defaults.
//!
//! # Not ported
//!
//! * `applyDataType(Address, DataType)`, which returns a `PseudoData`: the concrete `PseudoData`
//!   class is not ported (`pseudo_data.rs` is the trait cut-point). Its one use here,
//!   `getIndirectAddr`, is ported directly as the pointer-value read it performs.
//! * The `instr == null` branches of `checkValidSubroutine` and `followSubFlows`: Java's private
//!   `pseudoDisassemble` throws `UnknownInstructionException` on every failure and never returns
//!   `null`, so they cannot run (including the "target is in the uninitialized EXTERNAL block"
//!   carve-out, which is inside one of them). A failed disassembly makes the check answer
//!   `false`, as the thrown exception does in Java.

use thiserror::Error;

use std::ops::Deref;
use std::sync::Arc;

use crate::app::util::pseudo_disassembler_context::PseudoDisassemblerContext;
use crate::app::util::pseudo_flow_processor::PseudoFlowProcessor;
use crate::docking::settings::settings::Settings;
use crate::program::database::program_db::ProgramDB;
use crate::program::disassemble::disassembler::{DisassembledBlock, DisassembledInstruction, Disassembler};
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::data::pointer_data_type;
use crate::program::model::lang::register_value::RegisterValue;
use crate::program::model::lang::{
    DisassemblerContext, InsufficientBytesException, UnknownContextException, UnknownInstructionException,
};
use crate::program::model::lang::language::Language as _;
use crate::program::model::lang::sleigh::SleighLanguage;
use crate::program::model::listing::code_unit::CodeUnit;
use crate::program::model::listing::instruction::Instruction;
use crate::program::model::listing::Program;
use crate::program::model::mem::memory_block::EXTERNAL_BLOCK_NAME;
use crate::program::model::mem::{
    ByteMemBufferImpl, DumbMemBufferImpl, MemBuffer, Memory, MemoryBufferImpl,
};
use crate::program::model::pcode::OpCode;
use crate::program::model::symbol::{RefType, Reference as _};
use crate::program::database::function::FunctionStore;
use crate::program::database::mem::MemoryMapDB;
use crate::util::task::DummyMonitor;
use crate::util::Msg;

/// Name of the register used by processors that use the lower bit of addresses to switch into an
/// alternate code mode, such as ARM -> Thumb.
///
/// Port of `PseudoDisassembler.LOW_BIT_CODE_MODE_REGISTER_NAME`.
const LOW_BIT_CODE_MODE_REGISTER_NAME: &str = "LowBitCodeMode";

/// Default maximum number of instructions checked by
/// [`PseudoDisassembler::check_valid_subroutine`] and friends.
///
/// Port of `PseudoDisassembler.DEFAULT_MAX_INSTRUCTIONS`.
pub const DEFAULT_MAX_INSTRUCTIONS: i32 = 4000;

/// Only let this many consecutive instructions with the same repeated bytes through.
///
/// Port of `PseudoDisassembler.MAX_REPEAT_BYTES_LIMIT`.
pub const MAX_REPEAT_BYTES_LIMIT: i32 = 4;

/// Combines the checked exceptions declared on `PseudoDisassembler.disassemble`'s overloads.
///
/// Java's private `pseudoDisassemble` only ever throws `UnknownInstructionException`, which
/// `disassemble` turns into a `null` result; the other two are declared but never thrown, so
/// the [`PseudoDisassembler::disassemble`] family does not produce them today.
#[derive(Debug, Error)]
pub enum DisassembleError {
    #[error(transparent)]
    InsufficientBytes(#[from] InsufficientBytesException),
    #[error(transparent)]
    UnknownInstruction(#[from] UnknownInstructionException),
    #[error(transparent)]
    UnknownContext(#[from] UnknownContextException),
}

/// The settings of a data unit with none of its own: every definition's default.
struct DefaultSettings;
impl Settings for DefaultSettings {}

/// Disassembles and analyzes code without altering the underlying program.
///
/// Port of `ghidra.app.util.PseudoDisassembler`; see the module docs.
pub struct PseudoDisassembler<P: Deref<Target = ProgramDB> = Arc<ProgramDB>> {
    program: P,
    /// The program's memory, for block queries, bytes and instruction buffers.
    memory: Arc<dyn Memory>,
    language: Arc<SleighLanguage>,
    pointer_size: i32,
    /// Whether the language has a `LowBitCodeMode` register (`hasLowBitCodeModeInAddrValues`).
    has_low_bit_code_mode: bool,
    max_instructions: i32,
    respect_execute_flag: bool,
    /// Number of the last instructions disassembled in `checkValidSubroutine`.
    last_check_valid_disassembly_count: i32,
    last_pseudo_instruction_block: Option<DisassembledBlock>,
    pseudo_disassembler: Option<Disassembler>,
}

impl<P: Deref<Target = ProgramDB>> PseudoDisassembler<P> {
    /// Creates a pseudo disassembler for `program`. Port of `PseudoDisassembler(Program)`.
    ///
    /// `program` is anything that dereferences to the [`ProgramDB`]: an `Arc` for a disassembler
    /// that outlives its caller, or a plain `&ProgramDB` for an analyzer, which is only handed a
    /// borrow of the program it runs on.
    pub fn new(program: P) -> Self {
        let language = Arc::clone(program.get_language());
        let memory = MemoryMapDB::as_memory(&program.get_memory());
        let pointer_size = language.get_default_space().pointer_size();
        // `hasLowBitCodeModeInAddrValues(program)`: `getRegister` also finds the context
        // register's bit fields (ARM's `LowBitCodeMode`), which `getRegisters` does not list
        let has_low_bit_code_mode = language.get_register_by_name(LOW_BIT_CODE_MODE_REGISTER_NAME).is_some();
        PseudoDisassembler {
            program,
            memory,
            language,
            pointer_size,
            has_low_bit_code_mode,
            max_instructions: DEFAULT_MAX_INSTRUCTIONS,
            respect_execute_flag: false,
            last_check_valid_disassembly_count: 0,
            last_pseudo_instruction_block: None,
            pseudo_disassembler: None,
        }
    }

    /// The program this disassembler checks.
    pub fn program(&self) -> &ProgramDB {
        &self.program
    }

    /// Sets the maximum number of instructions to check.
    ///
    /// Port of `setMaxInstructions(int)`.
    pub fn set_max_instructions(&mut self, max_num_instructions: i32) {
        self.max_instructions = max_num_instructions;
    }

    /// The last number of disassembled instructions (or the number of initial contiguous
    /// instructions if `require_contiguous` was requested) after a `check_valid_subroutine` or
    /// `is_valid_subroutine` call.
    ///
    /// Port of `getLastCheckValidInstructionCount()`.
    pub fn get_last_check_valid_instruction_count(&self) -> i32 {
        self.last_check_valid_disassembly_count
    }

    /// Sets whether to respect the Execute bit on memory, if present on any memory block.
    ///
    /// Port of `setRespectExecuteFlag(boolean)`.
    pub fn set_respect_execute_flag(&mut self, respect: bool) {
        self.respect_execute_flag = respect;
    }

    /// A fresh context over the program's register context (Java's
    /// `new PseudoDisassemblerContext(programContext)`).
    fn new_context(&self) -> PseudoDisassemblerContext {
        PseudoDisassemblerContext::for_program(self.program())
    }

    /// Disassembles a single instruction. The program is not affected. `None` if the bytes do
    /// not form an instruction.
    ///
    /// Port of `disassemble(Address)`.
    pub fn disassemble(&mut self, addr: &Address) -> Result<Option<DisassembledInstruction>, DisassembleError> {
        let mut context = self.new_context();
        self.disassemble_with_context(addr, &mut context, false)
    }

    /// Disassembles a single instruction with the given context. The program is not affected.
    /// `None` if the bytes do not form an instruction.
    ///
    /// `_is_in_delay_slot` is accepted for parity: Java's body never reads it.
    ///
    /// Port of `disassemble(Address, PseudoDisassemblerContext, boolean)`.
    pub fn disassemble_with_context(
        &mut self,
        addr: &Address,
        disassembler_context: &mut PseudoDisassemblerContext,
        _is_in_delay_slot: bool,
    ) -> Result<Option<DisassembledInstruction>, DisassembleError> {
        let addr = set_target_context_for_disassembly_with_context(disassembler_context, addr.clone());
        let entry_context = Self::target_start_context(&addr, disassembler_context);

        // Only disassemble one instruction, and always re-disassemble in case context has
        // changed.
        match self.pseudo_disassemble(&addr, entry_context.as_ref(), 1, true) {
            Ok(instr) => Ok(Some(instr)),
            Err(_) => Ok(None),
        }
    }

    /// Disassembles a location in memory with the given bytes, instead of whatever is in the
    /// program at the address. Useful when the address has no bytes defined.
    ///
    /// Port of `disassemble(Address, byte[])`.
    pub fn disassemble_bytes(
        &mut self,
        addr: &Address,
        bytes: &[u8],
    ) -> Result<Option<DisassembledInstruction>, DisassembleError> {
        let mut context = self.new_context();
        self.disassemble_bytes_with_context(addr, bytes, &mut context)
    }

    /// Disassembles a location in memory with the given bytes and context.
    ///
    /// As in Java, this replaces the disassembler later calls reuse with a fresh one that does
    /// not have [`MAX_REPEAT_BYTES_LIMIT`] set.
    ///
    /// Port of `disassemble(Address, byte[], PseudoDisassemblerContext)`.
    pub fn disassemble_bytes_with_context(
        &mut self,
        addr: &Address,
        bytes: &[u8],
        disassembler_context: &mut PseudoDisassemblerContext,
    ) -> Result<Option<DisassembledInstruction>, DisassembleError> {
        let addr = set_target_context_for_disassembly_with_context(disassembler_context, addr.clone());
        let target_context = Self::target_start_context(&addr, disassembler_context);

        let mut disassembler = Disassembler::get_program_disassembler(self.program(), Arc::new(DummyMonitor), None);
        let mem_buffer = ByteMemBufferImpl::new(addr.clone(), bytes.to_vec(), self.language.is_big_endian());
        let block = disassembler.pseudo_disassemble_block(Box::new(mem_buffer), target_context.as_ref(), 1);
        self.pseudo_disassembler = Some(disassembler);
        Ok(block.and_then(|block| block.get_instruction_at(&addr).cloned()))
    }

    /// Interprets the bytes at a location in memory as an address and returns it. The bytes
    /// needed are the same size as those needed to represent `to_addr`, so this is somewhat
    /// generic. `None` if the location is not in memory or holds no valid address.
    ///
    /// Port of `getIndirectAddr(Address)`.
    pub fn get_indirect_addr(&self, to_addr: &Address) -> Option<Address> {
        let buf = DumbMemBufferImpl::new(Arc::clone(&self.memory), to_addr.clone());
        // check that address is defined in memory
        buf.get_byte(0).ok()?;
        pointer_data_type::get_address_value_default(&buf, to_addr.space().pointer_size(), &DefaultSettings)
    }

    /// Checks that this entry point leads to a well behaved subroutine: it should return, hit
    /// no bad instructions, have only one entry point, and not overlap any existing data or
    /// instructions.
    ///
    /// Port of `isValidSubroutine(Address)`.
    pub fn is_valid_subroutine(&mut self, entry_point: &Address) -> bool {
        self.is_valid_subroutine_allow_existing(entry_point, false)
    }

    /// Checks that this entry point leads to a well behaved subroutine, optionally allowing it
    /// to flow into existing instructions (but not data, and not causing offcut references).
    ///
    /// Port of `isValidSubroutine(Address, boolean)`.
    pub fn is_valid_subroutine_allow_existing(&mut self, entry_point: &Address, allow_existing_code: bool) -> bool {
        self.check_valid_subroutine(entry_point, allow_existing_code, true, false)
    }

    /// Checks that this entry point leads to a well behaved subroutine, optionally allowing it
    /// to flow into existing code and optionally requiring it to terminate.
    ///
    /// Port of `isValidSubroutine(Address, boolean, boolean)`.
    pub fn is_valid_subroutine_full(
        &mut self,
        entry_point: &Address,
        allow_existing_code: bool,
        must_terminate: bool,
    ) -> bool {
        self.check_valid_subroutine(entry_point, allow_existing_code, must_terminate, false)
    }

    /// Checks that this entry point leads to valid code: it may have multiple entries into the
    /// body, the intent is that it be valid code (not nice code), and it hits no bad
    /// instructions.
    ///
    /// Port of `isValidCode(Address)`.
    pub fn is_valid_code(&mut self, entry_point: &Address) -> bool {
        self.check_valid_subroutine(entry_point, true, false, false)
    }

    /// [`PseudoDisassembler::is_valid_code`] with the given disassembly context.
    ///
    /// Port of `isValidCode(Address, PseudoDisassemblerContext)`.
    pub fn is_valid_code_with_context(
        &mut self,
        entry_point: &Address,
        context: &mut PseudoDisassemblerContext,
    ) -> bool {
        self.check_valid_subroutine_with_context(entry_point, context, true, false)
    }

    /// Processes a subroutine using the processor function, which controls what flows are
    /// followed and when to stop. Returns the address set of instructions that were followed.
    ///
    /// Port of `followSubFlows(Address, int, PseudoFlowProcessor)`.
    pub fn follow_sub_flows(
        &mut self,
        entry_point: &Address,
        max_instr: i32,
        processor: &mut dyn PseudoFlowProcessor,
    ) -> AddressSet {
        let mut context = self.new_context();
        self.follow_sub_flows_with_context(entry_point, &mut context, max_instr, processor)
    }

    /// [`PseudoDisassembler::follow_sub_flows`] from the given initial processor context.
    ///
    /// As in Java, the first instruction is disassembled at `entry_point` as given, before any
    /// low-bit code mode adjustment (the adjusted address only seeds the context and the
    /// all-zero check).
    ///
    /// Port of `followSubFlows(Address, PseudoDisassemblerContext, int, PseudoFlowProcessor)`.
    pub fn follow_sub_flows_with_context(
        &mut self,
        entry_point: &Address,
        proc_context: &mut PseudoDisassemblerContext,
        max_instr: i32,
        processor: &mut dyn PseudoFlowProcessor,
    ) -> AddressSet {
        let mut body = AddressSet::new();
        let mut instr_starts = AddressSet::new();

        let mut target = Some(entry_point.clone());

        let entry_point = set_target_context_for_disassembly_with_context(proc_context, entry_point.clone());
        let entry_context = Self::target_start_context(&entry_point, proc_context);

        let mut target_list: Vec<Address> = Vec::new(); // list of valid targets
        let mut untried_target_list: Vec<Address> = Vec::new();

        // if entry point starts with 00 byte instruction, assume not valid
        let mut ptr_bytes = vec![0u8; self.pointer_size as usize];
        if self.memory.get_bytes(&entry_point, &mut ptr_bytes) == ptr_bytes.len() && ptr_bytes.iter().all(|b| *b == 0) {
            return body;
        }

        // look some number of fallthroughs to see if this is a valid run of instructions.
        let mut i = 0;
        while let Some(current) = target.clone() {
            if i >= max_instr {
                break;
            }
            i += 1;

            let Ok(instr) = self.pseudo_disassemble(&current, entry_context.as_ref(), self.max_instructions, false)
            else {
                // bad instruction
                processor.process(None);
                return body;
            };

            if !processor.process(Some(&instr)) {
                return body;
            }

            let (min, max) = (instr.get_min_address(), instr.get_max_address());
            body.add_range(&min, &max);
            instr_starts.add_range(&min, &min);

            // check whether processor wants to follow flow on this instruction
            if !processor.follow_flows(&instr) {
                target = Self::get_next_target(&body, &mut untried_target_list);
                continue;
            }

            let flow_type = instr.get_flow_type();
            let mut new_target = None;
            if instr.has_fallthrough() {
                // if instruction has fall thru
                new_target = instr.get_fall_through();
            } else {
                // check if any forward jump reference is targeted right after this instruction
                let next_addr = max.next().ok();
                if next_addr.as_ref().is_some_and(|next| target_list.contains(next)) {
                    new_target = next_addr;
                } else if flow_type.is_jump() {
                    // if this is a jump, and jumps forward only some number of bytes make that
                    // the new target.
                    if let Some(flows) = instr.get_flows() {
                        new_target = flows.into_iter().find(|address| !body.contains(address));
                    }
                }

                if new_target.is_none() {
                    new_target = Self::get_next_target(&body, &mut untried_target_list);
                }
            }

            // if this is a jump, add its targets to list of valid forward reference
            // continuation points.
            if flow_type.is_jump() {
                for address in instr.get_flows().unwrap_or_default() {
                    target_list.push(address.clone());
                    untried_target_list.push(address);
                }
            }
            target = new_target;
        }

        body
    }

    /// Gets a new target address from the untried target list if it can find one not already in
    /// `body`, removing it from the list.
    fn get_next_target(body: &AddressSet, untried_target_list: &mut Vec<Address>) -> Option<Address> {
        let index = untried_target_list.iter().position(|possible| !body.contains(possible))?;
        Some(untried_target_list.remove(index))
    }

    /// Checks if there is a valid subroutine starting at the target address, by following the
    /// flow until a terminator is reached. If a bad instruction is hit, or it does not flow
    /// well, the answer is false.
    ///
    /// `require_contiguous` says the caller will want some number of contiguous instructions;
    /// [`PseudoDisassembler::get_last_check_valid_instruction_count`] then holds the number of
    /// initial contiguous ones.
    ///
    /// Port of `checkValidSubroutine(Address, boolean, boolean, boolean)`.
    pub fn check_valid_subroutine(
        &mut self,
        entry_point: &Address,
        allow_existing_instructions: bool,
        must_terminate: bool,
        require_contiguous: bool,
    ) -> bool {
        let mut context = self.new_context();
        self.check_valid_subroutine_with_context_full(
            entry_point,
            &mut context,
            allow_existing_instructions,
            must_terminate,
            require_contiguous,
        )
    }

    /// [`PseudoDisassembler::check_valid_subroutine`] with the processor context to use when
    /// pseudo disassembling instructions.
    ///
    /// Port of `checkValidSubroutine(Address, PseudoDisassemblerContext, boolean, boolean)`.
    pub fn check_valid_subroutine_with_context(
        &mut self,
        entry_point: &Address,
        proc_context: &mut PseudoDisassemblerContext,
        allow_existing_instructions: bool,
        must_terminate: bool,
    ) -> bool {
        self.check_valid_subroutine_with_context_full(
            entry_point,
            proc_context,
            allow_existing_instructions,
            must_terminate,
            false,
        )
    }

    /// [`PseudoDisassembler::check_valid_subroutine_with_context`], optionally requiring the
    /// initial run of instructions to be contiguous.
    ///
    /// Port of `checkValidSubroutine(Address, PseudoDisassemblerContext, boolean, boolean,
    /// boolean)`.
    pub fn check_valid_subroutine_with_context_full(
        &mut self,
        entry_point: &Address,
        proc_context: &mut PseudoDisassemblerContext,
        allow_existing_instructions: bool,
        must_terminate: bool,
        require_contiguous: bool,
    ) -> bool {
        let mut contiguous_set = AddressSet::new();

        self.last_check_valid_disassembly_count = 0;

        if !entry_point.is_memory_address() {
            return false;
        }
        let mut body = AddressSet::new();
        let mut instr_starts = AddressSet::new();
        let exec_set = self.execute_set();

        let entry_point = set_target_context_for_disassembly_with_context(proc_context, entry_point.clone());
        let entry_context = Self::target_start_context(&entry_point, proc_context);

        let mut target = Some(entry_point.clone());

        let mut target_list: Vec<Address> = Vec::new(); // list of valid targets
        let mut untried_target_list: Vec<Address> = Vec::new();
        let mut did_terminate = false;
        let mut did_call_valid_subroutine = false;

        // if entry point starts with 00 byte instruction, assume not valid
        let mut first_long = [0u8; 8];
        if self.memory.get_bytes(&entry_point, &mut first_long) < first_long.len() || first_long == [0u8; 8] {
            return false;
        }

        // look some number of fallthroughs to see if this is a valid run of instructions.
        let mut i = 0;
        while let Some(current) = target.clone() {
            if i >= self.max_instructions {
                break;
            }
            i += 1;

            let Ok(instr) = self.pseudo_disassemble(&current, entry_context.as_ref(), self.max_instructions, false)
            else {
                // bad instruction
                return false;
            };

            // count valid instructions encountered; if checking contiguous only count if
            // instructions merge into the first range
            if contiguous_set.is_empty()
                || !require_contiguous
                // `Address::is_successor(self, other)` is true when self follows other
                || current.is_successor(contiguous_set.first_range().expect("not empty").max_address())
            {
                contiguous_set.add_range(&instr.get_min_address(), &instr.get_max_address());
                self.last_check_valid_disassembly_count += 1;
            }

            // check if we are getting into bad instruction runs
            if self.last_pseudo_instruction_block.as_ref().is_some_and(|b| b.get_instruction_conflict().is_some()) {
                return false;
            }

            let mut max_addr = instr.get_max_address();

            let mut new_target: Option<Address> = None;
            body.add_range(&current, &max_addr);
            instr_starts.add_address(&current);

            // If this is a delay slot instruction - make sure delay slots disassemble OK
            let delay_slots = instr.get_delay_slot_depth();
            let mut addr = max_addr.clone();
            for _ in 0..delay_slots {
                let Ok(next) = addr.add_no_wrap(1) else {
                    return false;
                };
                addr = next;
                let Ok(ds_instr) =
                    self.pseudo_disassemble(&addr, entry_context.as_ref(), self.max_instructions, false)
                else {
                    return false;
                };
                max_addr = ds_instr.get_max_address();
                body.add_range(&addr, &max_addr);
                instr_starts.add_address(&addr);
                addr = max_addr.clone();
            }

            let flow_type = instr.get_flow_type();
            if flow_type.is_terminal() {
                did_terminate |= Self::is_really_return(&instr);
            }

            // if instruction has fall thru
            let mut fall_thru: Option<Address> = None;
            if instr.has_fallthrough() {
                if self.check_non_returning(flow_type, &instr) {
                    target = Self::get_next_target(&body, &mut untried_target_list);
                    continue;
                }
                new_target = instr.get_fall_through();
                fall_thru = new_target.clone();
            } else {
                // check if any forward jump reference is targeted right after this instruction
                let next_addr = max_addr.next().ok();
                if next_addr.as_ref().is_some_and(|next| target_list.contains(next)) {
                    new_target = next_addr;
                } else if flow_type.is_jump() {
                    // if this is a jump, and jumps forward only some number of bytes make that
                    // the new target.
                    if let Some(flows) = instr.get_flows() {
                        new_target = flows.into_iter().find(|address| !body.contains(address));
                    }
                }

                if new_target.is_none() {
                    new_target = Self::get_next_target(&body, &mut untried_target_list);
                }
            }

            // if this is a jump, add its targets to list of valid forward reference
            // continuation points.
            if flow_type.is_jump() {
                let flows = instr.get_flows().unwrap_or_default();
                if !flows.is_empty() {
                    for address in flows {
                        // if jump target is the same as the fallthru; instructions with delay
                        // slots are allowed.
                        if fall_thru.as_ref() == Some(&address) && !instr.get_prototype().has_delay_slots() {
                            return false;
                        }
                        // if this code jumps to an existing function, allow it
                        if self.function_exists_at(&address) {
                            did_call_valid_subroutine = true;
                            new_target = Self::get_next_target(&body, &mut untried_target_list);
                            continue;
                        }
                        target_list.push(address.clone());
                        untried_target_list.push(address);
                    }
                } else if flow_type.is_computed() {
                    did_terminate = true;
                }
            }
            if flow_type.is_call() || (flow_type.is_jump() && flow_type.is_computed()) {
                let mut flows = instr.get_flows().unwrap_or_default();
                if flows.is_empty() {
                    // Java's pseudo instruction was created with the program, so its
                    // `getReferencesFrom()` is the reference manager's references from the
                    // address (none for code that is not disassembled yet), not the references
                    // its operands would make.
                    if let Some(first) = self.program().references_from(&instr.get_min_address()).first() {
                        flows = vec![first.to_address().clone()];
                    }
                }
                for flow in &flows {
                    // does this reference a valid function?
                    if self.function_exists_at(flow) {
                        did_call_valid_subroutine = true;
                    }
                    // if respecting execute flag on memory, test to make sure we did not flow
                    // into non-execute memory
                    if self.respect_execute_flag && !exec_set.is_empty() && !exec_set.contains(flow) && !flow.is_external_address() {
                        // flowing into non-executable, but readable memory is bad
                        if let Some(block) = self.memory.get_block(flow) {
                            if block.is_read() && block.get_name() != EXTERNAL_BLOCK_NAME {
                                return false;
                            }
                        }
                    }
                }
            }
            target = new_target;
        }

        // get rid of anything on target list that is in body of instruction
        let mut remaining = Vec::new();
        for target_addr in std::mem::take(&mut target_list) {
            if body.contains(&target_addr) {
                // if this target does not refer to an instruction start.
                if !instr_starts.contains(&target_addr) {
                    return false;
                }
            } else if self.max_instructions <= 0 {
                // if there was a maximum, then don't worry about targets that were never
                // followed
                remaining.push(target_addr);
            }
        }

        // if target list is empty, and we are at a terminal instruction
        if remaining.is_empty() && (did_terminate || !must_terminate || did_call_valid_subroutine) {
            // check that the body of the function doesn't break any rules.
            return self.check_pseudo_body(
                &entry_point,
                &body,
                &instr_starts,
                allow_existing_instructions,
                did_call_valid_subroutine,
            );
        }

        false
    }

    /// Disassembles a block of instructions at `addr`, or answers from the last block.
    ///
    /// # Arguments
    /// * `entry_context` - context at the start of the block
    /// * `max_instr` - maximum number of instructions to disassemble
    /// * `force_redisassembly` - force re-disassembly (don't use the cached block)
    ///
    /// Port of the private `pseudoDisassemble(Address, RegisterValue, int, boolean)`.
    fn pseudo_disassemble(
        &mut self,
        addr: &Address,
        entry_context: Option<&RegisterValue>,
        max_instr: i32,
        force_redisassembly: bool,
    ) -> Result<DisassembledInstruction, UnknownInstructionException> {
        if !force_redisassembly {
            if let Some(block) = &self.last_pseudo_instruction_block {
                if let Some(instr) = block.get_instruction_at(addr) {
                    return Ok(instr.clone());
                }
                if let Some(error) = block.get_instruction_conflict() {
                    if *addr == error.get_instruction_address() {
                        return Err(UnknownInstructionException::with_message(error.get_conflict_message()));
                    }
                }
                self.last_pseudo_instruction_block = None;
            }
        }

        match &mut self.pseudo_disassembler {
            None => {
                let mut disassembler =
                    Disassembler::get_program_disassembler(self.program(), Arc::new(DummyMonitor), None);
                disassembler.set_repeat_pattern_limit(MAX_REPEAT_BYTES_LIMIT);
                self.pseudo_disassembler = Some(disassembler);
            }
            Some(disassembler) if force_redisassembly => disassembler.reset_disassembler_context(),
            Some(_) => {}
        }
        let disassembler = self.pseudo_disassembler.as_mut().expect("just created");

        let buffer = MemoryBufferImpl::new(Arc::clone(&self.memory), addr.clone());
        self.last_pseudo_instruction_block = disassembler.pseudo_disassemble_block(Box::new(buffer), entry_context, max_instr);
        if let Some(block) = &self.last_pseudo_instruction_block {
            let error = block.get_instruction_conflict();
            // Look for zero-byte run first
            if let Some(error) = error.filter(|e| e.get_conflict_message().starts_with("Maximum run of Zero-Byte")) {
                // Don't return any of the zero-byte instructions
                return Err(UnknownInstructionException::with_message(error.get_conflict_message()));
            }
            if let Some(instr) = block.get_instruction_at(addr) {
                return Ok(instr.clone());
            }
            if let Some(error) = error {
                if *addr == error.get_instruction_address() {
                    return Err(UnknownInstructionException::with_message(error.get_conflict_message()));
                }
            }
            if self.program().is_external_block_address(addr) {
                return Err(UnknownInstructionException::with_message(format!(
                    "Unable to disassemble EXTERNAL block location: {addr}"
                )));
            }
        }
        Err(UnknownInstructionException::with_message("Invalid instruction address (improperly aligned)"))
    }

    /// Port of the private `checkNonReturning(FlowType, Instruction)`: whether `instr` is a call
    /// to a function marked no-return.
    fn check_non_returning(&self, flow_type: RefType, instr: &DisassembledInstruction) -> bool {
        if !flow_type.is_call() {
            return false;
        }

        let flows = instr.get_flows().unwrap_or_default();
        let functions = self.program().get_function_store();
        let functions = functions.read().unwrap_or_else(|p| p.into_inner());
        let mut no_return = None;
        if let Some(first) = flows.first() {
            no_return = functions.function_at(first).map(|f| functions.has_no_return(f.id()));
        } else if flow_type.is_computed() && !flow_type.is_conditional() {
            for op_index in 0..instr.get_num_operands() {
                if instr.get_operand_ref_type(op_index).is_indirect() {
                    if let Some(addr) = CodeUnit::get_address(instr, op_index) {
                        no_return = self.referenced_function_no_return(&functions, &addr);
                    }
                }
            }
        }
        no_return == Some(true)
    }

    /// Port of `FunctionManagerDB.getReferencedFunction(Address)` reduced to its no-return flag:
    /// the function at `address`, or else, for defined data there, the function at the target of
    /// the data's primary reference (a pointer to an import, say). `None` if there is none.
    ///
    /// Takes the listing's and then the references' read locks while the caller holds the
    /// functions' (the global lock order).
    fn referenced_function_no_return(&self, functions: &FunctionStore, address: &Address) -> Option<bool> {
        if let Some(function) = functions.function_at(address) {
            return Some(functions.has_no_return(function.id()));
        }
        let listing = self.program().get_listing_store();
        let listing = listing.read().unwrap_or_else(|p| p.into_inner());
        listing.defined_data_containing(address)?;
        let references = listing.references();
        let references = references.read().unwrap_or_else(|p| p.into_inner());
        let target = references.primary_reference_from(address, 0)?.to_address().clone();
        functions.function_at(&target).map(|f| functions.has_no_return(f.id()))
    }

    /// Whether the program has a function whose entry is `address`.
    fn function_exists_at(&self, address: &Address) -> bool {
        let functions = self.program().get_function_store();
        let exists = functions.read().unwrap_or_else(|p| p.into_inner()).function_at(address).is_some();
        exists
    }

    /// Makes sure the instruction really has a return in it.
    ///
    /// Port of the private `isReallyReturn(Instruction)`.
    fn is_really_return(instr: &DisassembledInstruction) -> bool {
        instr.get_pcode().iter().any(|op| op.get_opcode() == OpCode::Return)
    }

    /// Port of the private `checkPseudoBody`: whether the body traversed to a terminal has no
    /// anomalies in it -- existing data or instructions, offcut references, a second entry.
    fn check_pseudo_body(
        &self,
        entry: &Address,
        body: &AddressSet,
        starts: &AddressSet,
        allow_existing_instructions: bool,
        did_call_valid_subroutine: bool,
    ) -> bool {
        // check that body does not wander into non-executable memory
        let exec_set = self.execute_set();
        if self.respect_execute_flag && !exec_set.is_empty() && !exec_set.contains_set(body) {
            return false;
        }

        // check that the body traversed to a terminal does not have any anomalies in it:
        // existing instructions/data
        {
            let listing = self.program().get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            for range in body.address_ranges() {
                if listing.defined_data_in(range.min_address(), range.max_address()).next().is_some() {
                    return false;
                }
            }
        }

        let mut strictly_body = body.subtract(starts);
        if self.has_low_bit_code_mode {
            // the entry may be offcut by the mode bit
            let after_entry = entry.add(1).unwrap_or_else(|_| entry.clone());
            strictly_body.delete_range(entry, &after_entry);
        }
        let references = self.program().get_reference_store();
        let references = references.read().unwrap_or_else(|p| p.into_inner());
        for range in strictly_body.address_ranges() {
            if references.destination_addresses(range.min_address(), range.max_address()).next().is_some() {
                return false; // don't allow offcut references
            }
        }

        // if existing instructions are allowed, don't worry about multiple entry points either.
        if allow_existing_instructions {
            return true;
        }

        {
            let listing = self.program().get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            for range in body.address_ranges() {
                if listing.instructions_in(range.min_address(), range.max_address()).next().is_some() {
                    return false;
                }
            }
        }

        // don't allow one instruction
        if !did_call_valid_subroutine && starts.min_address() == starts.max_address() {
            return false;
        }

        // if there are any references internally, that isn't the entry point, it is a bad
        // subroutine.
        for range in body.address_ranges() {
            for to_addr in references.destination_addresses(range.min_address(), range.max_address()) {
                if to_addr != entry {
                    if self.has_low_bit_code_mode && entry.add(1).is_ok_and(|after| after == *to_addr) {
                        continue;
                    }
                    return false;
                }
            }
        }
        true
    }

    /// The program's executable memory: `Memory.getExecuteSet()`.
    fn execute_set(&self) -> AddressSet {
        let mut set = AddressSet::new();
        for block in self.memory.get_blocks() {
            if block.is_execute() {
                set.add_range(&block.get_start(), &block.get_end());
            }
        }
        set
    }

    /// Gets the context register's value for a flow starting at `target`.
    ///
    /// Port of the private `getTargetStartContext(Address, PseudoDisassemblerContext)`.
    fn target_start_context(target: &Address, proc_context: &mut PseudoDisassemblerContext) -> Option<RegisterValue> {
        proc_context.flow_start(target);
        proc_context.entry_context()
    }
}

/// Get an address that can be used for disassembly. Useful for some processors where pointers to
/// code have 1 added to them for different modes such as Thumb mode for ARM.
///
/// Port of `PseudoDisassembler.getNormalizedDisassemblyAddress(Program, Address)`.
pub fn get_normalized_disassembly_address(program: &dyn Program, addr: Address) -> Address {
    if !addr.is_memory_address() {
        return addr;
    }
    if program.get_register(LOW_BIT_CODE_MODE_REGISTER_NAME).is_none() {
        return addr;
    }
    if addr.offset() & 1 == 0 {
        return addr;
    }
    Address::new(addr.space().clone(), addr.offset() & !0x1)
}

/// The `RegisterValue` setting for the context register to disassemble correctly at the given
/// address, or `None` if no setting is needed.
///
/// Port of `PseudoDisassembler.getTargetContextRegisterValueForDisassembly(Program, Address)`.
pub fn get_target_context_register_value_for_disassembly(
    program: &dyn Program,
    addr: &Address,
) -> Option<RegisterValue> {
    let low_bit_code_mode = program.get_register(LOW_BIT_CODE_MODE_REGISTER_NAME)?;
    if addr.offset() & 1 == 1 {
        Some(RegisterValue::with_value(low_bit_code_mode, 1))
    } else {
        None
    }
}

/// True if `program` uses the low bit of an address to change Instruction Set mode.
///
/// Port of `PseudoDisassembler.hasLowBitCodeModeInAddrValues(Program)`.
pub fn has_low_bit_code_mode_in_addr_values(program: &dyn Program) -> bool {
    program
        .get_register(LOW_BIT_CODE_MODE_REGISTER_NAME)
        .is_some()
}

/// If `program`'s processor uses the low bit of an address to change to a new Instruction Set
/// mode, check the low bit and change the instruction state at the address.
///
/// Port of `PseudoDisassembler.setTargetContextForDisassembly(Program, Address)`.
pub fn set_target_context_for_disassembly(program: &dyn Program, addr: Address) -> Address {
    if !addr.is_memory_address() {
        Msg::error(
            "PseudoDisassembler",
            &format!("Invalid attempt to adjust disassembler context at {addr}"),
        );
        return addr;
    }

    if addr.offset() & 1 == 0 {
        return addr;
    }

    let Some(low_bit_code_mode) = program.get_register(LOW_BIT_CODE_MODE_REGISTER_NAME) else {
        return addr;
    };

    let new_addr = Address::new(addr.space().clone(), addr.offset() & !0x1);
    if let Some(mut program_context) = program.get_program_context() {
        let register = low_bit_code_mode;
        let _ = program_context.set_value(&register, &new_addr, &new_addr, Some(1));
    }
    new_addr
}

/// In order to check a location to see if it disassembles from an address reference, the address
/// is checked for low-bit code switch behavior. If it does switch, the context is changed.
///
/// Port of `PseudoDisassembler.setTargetContextForDisassembly(DisassemblerContext, Address)`.
pub fn set_target_context_for_disassembly_with_context(
    proc_context: &mut dyn DisassemblerContext,
    addr: Address,
) -> Address {
    if !addr.is_memory_address() {
        Msg::error(
            "PseudoDisassembler",
            &format!("Invalid attempt to adjust disassembler context at {addr}"),
        );
        return addr;
    }

    if addr.offset() & 1 == 0 {
        return addr;
    }

    let Some(low_bit_code_mode) = proc_context.get_register(LOW_BIT_CODE_MODE_REGISTER_NAME)
    else {
        return addr;
    };

    let new_addr = Address::new(addr.space().clone(), addr.offset() & !0x1);
    proc_context.set_future_register_value(
        new_addr.clone(),
        RegisterValue::with_value(low_bit_code_mode, 1),
    );
    new_addr
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::lang::{ProcessorContextView, Register, RegisterRef};
    use crate::program::model::address::{AddressRange, AddressRangeIterator, AddressSetView, AddressSpace, AddressSpaceType};
    use crate::program::model::listing::context_change_exception::ContextChangeException;
    use crate::program::model::listing::ProgramContext;
    use std::cell::RefCell;

    fn mock_space() -> std::sync::Arc<AddressSpace> {
        // 32-bit address space => `AddressSpace::pointer_size()` == 4.
        AddressSpace::new("ram", 32, 1, AddressSpaceType::Ram, 0)
    }

    fn mock_address(offset: i64) -> Address {
        Address::new(mock_space(), offset)
    }

    fn mock_register(name: &str) -> RegisterRef {
        let space = AddressSpace::new("register", 32, 1, AddressSpaceType::Register, 1);
        Register::new(name, "mock register", Address::new(space, 0), 1, false, 0)
    }

    // `RegisterRef` (`Rc<RefCell<Register>>`) is not `Send + Sync`, so it can't be stored as a
    // field on a `Program` implementor (`Program: Send + Sync`); build it fresh on each call
    // instead.
    struct MockProgram {
        has_low_bit_register: bool,
        program_context: Option<crate::program::model::listing::ManagerCell<MockProgramContext>>,
    }

    impl crate::framework::model::DomainObject for MockProgram {}

    impl Program for MockProgram {
        fn get_name(&self) -> String {
            "mock.bin".to_string()
        }

        fn get_language_id(&self) -> String {
            "test:LE:32:default".to_string()
        }

        fn get_register(&self, name: &str) -> Option<RegisterRef> {
            if self.has_low_bit_register && name == LOW_BIT_CODE_MODE_REGISTER_NAME {
                Some(mock_register(LOW_BIT_CODE_MODE_REGISTER_NAME))
            } else {
                None
            }
        }

        fn get_program_context(&self) -> Option<crate::program::model::listing::ManagerGuard<'_, dyn ProgramContext>> {
        match &self.program_context {
            Some(cell) => Some(crate::program::model::listing::ManagerGuard::lock(cell)),
            None => None,
        }
    }
    }

    struct MockProgramContext {
        set_value_calls: Vec<(String, i64, i64, Option<i128>)>,
    }

    impl ProgramContext for MockProgramContext {
        fn has_non_flowing_context(&self) -> bool {
            false
        }
        fn get_flow_value(&self, value: RegisterValue) -> RegisterValue {
            value
        }
        fn get_non_flow_value(
            &self,
            _value: RegisterValue,
        ) -> Option<RegisterValue> {
            None
        }
        fn get_register(&self, _name: &str) -> Option<RegisterRef> {
            None
        }
        fn get_registers(&self) -> Vec<RegisterRef> {
            Vec::new()
        }
        fn get_registers_with_values(&self) -> Vec<RegisterRef> {
            Vec::new()
        }
        fn get_value(&self, _register: &Register, _address: &Address, _signed: bool) -> Option<i128> {
            None
        }
        fn get_register_value(
            &self,
            _register: &Register,
            _address: &Address,
        ) -> Option<RegisterValue> {
            None
        }
        fn set_register_value(
            &mut self,
            _start: &Address,
            _end: &Address,
            _value: RegisterValue,
        ) -> Result<(), ContextChangeException> {
            Ok(())
        }
        fn get_non_default_value(
            &self,
            _register: &Register,
            _address: &Address,
        ) -> Option<RegisterValue> {
            None
        }
        fn set_value(
            &mut self,
            register: &Register,
            start: &Address,
            end: &Address,
            value: Option<i128>,
        ) -> Result<(), ContextChangeException> {
            self.set_value_calls.push((
                register.name().to_string(),
                start.offset(),
                end.offset(),
                value,
            ));
            Ok(())
        }
        fn get_register_value_address_ranges(
            &self,
            _register: &Register,
        ) -> Box<dyn AddressRangeIterator> {
            Box::new(crate::program::model::address::EmptyAddressRangeIterator)
        }
        fn get_register_value_address_ranges_in_range(
            &self,
            _register: &Register,
            _start: &Address,
            _end: &Address,
        ) -> Box<dyn AddressRangeIterator> {
            Box::new(crate::program::model::address::EmptyAddressRangeIterator)
        }
        fn get_register_value_range_containing(
            &self,
            _register: &Register,
            addr: &Address,
        ) -> AddressRange {
            AddressRange::new(addr.clone(), addr.clone())
        }
        fn get_default_register_value_address_ranges(
            &self,
            _register: &Register,
        ) -> Box<dyn AddressRangeIterator> {
            Box::new(crate::program::model::address::EmptyAddressRangeIterator)
        }
        fn get_default_register_value_address_ranges_in_range(
            &self,
            _register: &Register,
            _start: &Address,
            _end: &Address,
        ) -> Box<dyn AddressRangeIterator> {
            Box::new(crate::program::model::address::EmptyAddressRangeIterator)
        }
        fn get_context_registers(&self) -> Vec<RegisterRef> {
            Vec::new()
        }
        fn remove(
            &mut self,
            _start: &Address,
            _end: &Address,
            _register: &Register,
        ) -> Result<(), ContextChangeException> {
            Ok(())
        }
        fn get_register_names(&self) -> Vec<String> {
            Vec::new()
        }
        fn has_value_over_range(
            &self,
            _reg: &Register,
            _value: i128,
            _addr_set: &dyn AddressSetView,
        ) -> bool {
            false
        }
        fn get_default_value(
            &self,
            _register: &Register,
            _address: &Address,
        ) -> Option<RegisterValue> {
            None
        }
        fn get_base_context_register(&self) -> RegisterRef {
            panic!("no base context register in mock")
        }
        fn get_default_disassembly_context(&self) -> RegisterValue {
            RegisterValue::with_value(mock_register("context"), 1)
        }
        fn set_default_disassembly_context(&mut self, _value: RegisterValue) {}
        fn get_disassembly_context(&self, _address: &Address) -> RegisterValue {
            RegisterValue::with_value(mock_register("context"), 1)
        }
    }

    #[test]
    fn get_normalized_disassembly_address_clears_low_bit_only_when_register_present() {
        let with_register = MockProgram {
            has_low_bit_register: true,
            program_context: None,
        };
        let without_register = MockProgram {
            has_low_bit_register: false,
            program_context: None,
        };

        assert_eq!(
            get_normalized_disassembly_address(&with_register, mock_address(0x1001)).offset(),
            0x1000
        );
        assert_eq!(
            get_normalized_disassembly_address(&with_register, mock_address(0x1000)).offset(),
            0x1000
        );
        assert_eq!(
            get_normalized_disassembly_address(&without_register, mock_address(0x1001)).offset(),
            0x1001
        );
    }

    #[test]
    fn has_low_bit_code_mode_in_addr_values_reflects_register_presence() {
        let with_register = MockProgram {
            has_low_bit_register: true,
            program_context: None,
        };
        let without_register = MockProgram {
            has_low_bit_register: false,
            program_context: None,
        };

        assert!(has_low_bit_code_mode_in_addr_values(&with_register));
        assert!(!has_low_bit_code_mode_in_addr_values(&without_register));
    }

    #[test]
    fn get_target_context_register_value_for_disassembly_only_odd_offsets() {
        let program = MockProgram {
            has_low_bit_register: true,
            program_context: None,
        };

        let odd = get_target_context_register_value_for_disassembly(&program, &mock_address(0x1001));
        assert!(odd.is_some());
        assert_eq!(odd.unwrap().unsigned_value_ignore_mask(), 1);

        let even = get_target_context_register_value_for_disassembly(&program, &mock_address(0x1000));
        assert!(even.is_none());
    }

    #[test]
    fn set_target_context_for_disassembly_clears_bit_and_records_context_write() {
        let mut program = MockProgram {
            has_low_bit_register: true,
            program_context: Some(crate::program::model::listing::ManagerCell::new(MockProgramContext {
                set_value_calls: Vec::new(),
            })),
        };

        let result = set_target_context_for_disassembly(&mut program, mock_address(0x2001));
        assert_eq!(result.offset(), 0x2000);
        assert_eq!(
            program.program_context.unwrap().lock().set_value_calls,
            vec![(
                LOW_BIT_CODE_MODE_REGISTER_NAME.to_string(),
                0x2000,
                0x2000,
                Some(1)
            )]
        );
    }

    struct MockDisassemblerContext {
        base_register: RegisterRef,
        future_values: RefCell<Vec<Address>>,
    }

    impl ProcessorContextView for MockDisassemblerContext {
        fn get_base_context_register(&self) -> Option<RegisterRef> {
            Some(self.base_register.clone())
        }
        fn get_registers(&self) -> Vec<RegisterRef> {
            vec![self.base_register.clone()]
        }
        fn get_register(&self, name: &str) -> Option<RegisterRef> {
            if self.base_register.name() == name {
                Some(self.base_register.clone())
            } else {
                None
            }
        }
        fn get_value(&self, _register: &Register, _signed: bool) -> Option<i128> {
            None
        }
        fn get_register_value(&self, _register: &Register) -> Option<RegisterValue> {
            None
        }
        fn has_value(&self, _register: &Register) -> bool {
            false
        }
    }

    impl crate::program::model::lang::ProcessorContext for MockDisassemblerContext {
        fn set_value(&mut self, _register: &Register, _value: i128) -> Result<(), ContextChangeException> {
            Ok(())
        }
        fn set_register_value(
            &mut self,
            _value: RegisterValue,
        ) -> Result<(), ContextChangeException> {
            Ok(())
        }
        fn clear_register(&mut self, _register: &Register) -> Result<(), ContextChangeException> {
            Ok(())
        }
    }

    impl DisassemblerContext for MockDisassemblerContext {
        fn set_future_register_value(&mut self, address: Address, _value: RegisterValue) {
            self.future_values.borrow_mut().push(address);
        }
        fn set_future_register_value_for_flow(
            &mut self,
            from_addr: Address,
            _to_addr: Address,
            _value: RegisterValue,
        ) {
            self.future_values.borrow_mut().push(from_addr);
        }
    }

    #[test]
    fn set_target_context_for_disassembly_with_context_records_future_value_on_odd_offset() {
        let mut ctx = MockDisassemblerContext {
            base_register: mock_register(LOW_BIT_CODE_MODE_REGISTER_NAME),
            future_values: RefCell::new(Vec::new()),
        };

        let result = set_target_context_for_disassembly_with_context(&mut ctx, mock_address(0x3001));

        assert_eq!(result.offset(), 0x3000);
        assert_eq!(
            ctx.future_values.into_inner(),
            vec![mock_address(0x3000)]
        );
    }

    /// Tests over real x86-64 programs (see `test_support`); each returns early, saying why, when
    /// there is no Ghidra distribution to take the language from.
    mod program_tests {
        use super::*;
        use crate::app::plugin::core::analysis::test_support::{at, disassemble, x86_program, Block};
        use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
            require_ghidra_distribution, SleighLanguageProvider,
        };
        use crate::program::model::data::data_type::DataType;
        use crate::program::model::data::pointer_data_type::PointerDataType;
        use crate::program::model::lang::LanguageID;
        use crate::program::model::mem::Memory as _;
        use crate::program::model::symbol::SourceType;
        use crate::program::util::default_language_service::DefaultLanguageService;

        /// `push rbp; mov rbp,rsp; xor eax,eax; pop rbp; ret`
        const PROLOGUE: [u8; 8] = [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];

        fn padded(bytes: &[u8]) -> Vec<u8> {
            let mut code = bytes.to_vec();
            code.resize(0x100, 0xcc);
            code
        }

        /// A program with `code` at 0x1000 in an executable block, prepared by `prepare`, and a
        /// pseudo disassembler over it.
        fn pseudo_with(test: &str, code: &[u8], prepare: impl FnOnce(&ProgramDB)) -> Option<PseudoDisassembler> {
            let code = padded(code);
            let program = x86_program(test, &[Block { name: "text", start: 0x1000, bytes: &code, execute: true }])?;
            prepare(&program);
            Some(PseudoDisassembler::new(Arc::new(program)))
        }

        /// `hasLowBitCodeModeInAddrValues` finds ARM's `LowBitCodeMode`, a bit field of the context register that
        /// `getRegisters` does not list, so a Windows-on-ARM `.pdata` reference to the odd address of a Thumb function
        /// (its entry plus one) is not an offcut reference and the function is a valid subroutine; a reference
        /// anywhere else inside the body still is one.
        #[test]
        fn thumb_entry_reference_to_the_odd_address_is_not_offcut() {
            use crate::app::plugin::core::analysis::test_support::program_of_language;
            // push {r4,lr}; movs r0,#0; pop {r4,pc}; nop; nop (the check wants eight readable bytes)
            let code = [0x10, 0xb5, 0x00, 0x20, 0x10, 0xbd, 0x00, 0xbf, 0x00, 0xbf];
            let Some(program) = program_of_language(
                "thumb_entry_reference_to_the_odd_address_is_not_offcut",
                "ARM:LE:32:v8",
                &[Block { name: "text", start: 0x1000, bytes: &code, execute: true }],
            ) else {
                return;
            };
            let program = Arc::new(program);
            assert!(PseudoDisassembler::new(Arc::clone(&program)).has_low_bit_code_mode);
            let from = at(&program, 0x2000);
            let store = program.get_reference_store();
            store
                .write()
                .unwrap()
                .add_memory_reference(from.clone(), at(&program, 0x1001), RefType::Data, SourceType::Default, 0)
                .unwrap();
            let thumb = at(&program, 0x1001);
            assert!(PseudoDisassembler::new(Arc::clone(&program)).is_valid_subroutine_full(&thumb, true, true));

            // a reference to the middle of the body is offcut
            store
                .write()
                .unwrap()
                .add_memory_reference(from, at(&program, 0x1003), RefType::Data, SourceType::Default, 0)
                .unwrap();
            assert!(!PseudoDisassembler::new(program).is_valid_subroutine_full(&thumb, true, true));
        }

        fn pseudo(test: &str, code: &[u8]) -> Option<PseudoDisassembler> {
            pseudo_with(test, code, |_| {})
        }

        fn entry(pd: &PseudoDisassembler, offset: i64) -> Address {
            at(pd.program(), offset)
        }

        fn num_instructions(pd: &PseudoDisassembler) -> i64 {
            Program::get_num_instructions(pd.program())
        }

        /// Records what `follow_sub_flows` hands a processor.
        struct Recorder {
            seen: Vec<Option<String>>,
            /// `process` answers false once it has seen this many instructions.
            limit: usize,
            follow: bool,
        }

        impl Recorder {
            fn new() -> Self {
                Recorder { seen: Vec::new(), limit: usize::MAX, follow: true }
            }
        }

        impl PseudoFlowProcessor for Recorder {
            fn process(&mut self, instr: Option<&DisassembledInstruction>) -> bool {
                self.seen.push(instr.map(|i| i.to_string()));
                self.seen.len() <= self.limit
            }

            fn follow_flows(&self, _instr: &DisassembledInstruction) -> bool {
                self.follow
            }
        }

        #[test]
        fn a_function_prologue_through_ret_is_a_valid_subroutine() {
            let Some(mut pd) = pseudo("a_function_prologue_through_ret_is_a_valid_subroutine", &PROLOGUE) else {
                return;
            };
            let start = entry(&pd, 0x1000);
            assert!(pd.is_valid_subroutine(&start));
            assert_eq!(pd.get_last_check_valid_instruction_count(), 5);
            assert!(pd.is_valid_code(&start));
            assert!(pd.is_valid_subroutine_full(&start, false, true));
            // nothing was written
            assert_eq!(num_instructions(&pd), 0);
        }

        /// An import thunk (`jmp [rip+disp]` through a pointer in readable, non-executable memory) is a
        /// valid subroutine: Java's pseudo instruction takes its references from the program, which has
        /// none for code that is not disassembled yet, not from the operands the bytes would make.
        #[test]
        fn a_jump_through_a_data_pointer_is_a_valid_subroutine_until_it_is_disassembled() {
            let thunk = padded(&[0xff, 0x25, 0xfa, 0x0f, 0x00, 0x00]); // jmp [0x2000]
            let pointers = [0u8; 8];
            let Some(program) = x86_program(
                "a_jump_through_a_data_pointer_is_a_valid_subroutine_until_it_is_disassembled",
                &[
                    Block { name: "text", start: 0x1000, bytes: &thunk, execute: true },
                    Block { name: "iat", start: 0x2000, bytes: &pointers, execute: false },
                ],
            ) else {
                return;
            };
            let mut pd = PseudoDisassembler::new(Arc::new(program));
            let start = entry(&pd, 0x1000);
            assert!(pd.is_valid_subroutine_allow_existing(&start, true));
            assert_eq!(num_instructions(&pd), 0);
        }

        #[test]
        fn a_run_of_zero_bytes_is_not_valid() {
            let Some(program) = x86_program(
                "a_run_of_zero_bytes_is_not_valid",
                &[Block { name: "text", start: 0x1000, bytes: &[0u8; 0x100], execute: true }],
            ) else {
                return;
            };
            let mut pd = PseudoDisassembler::new(Arc::new(program));
            let start = entry(&pd, 0x1000);
            assert!(!pd.is_valid_subroutine(&start));
            assert!(!pd.is_valid_code(&start));
            assert_eq!(pd.get_last_check_valid_instruction_count(), 0);
            // followSubFlows gives up at once on an all-zero entry
            let mut recorder = Recorder::new();
            assert!(pd.follow_sub_flows(&start, 10, &mut recorder).is_empty());
            assert!(recorder.seen.is_empty());
        }

        #[test]
        fn an_illegal_opcode_is_not_valid() {
            // 0x06 (push es) does not exist in 64-bit mode
            let Some(mut pd) = pseudo("an_illegal_opcode_is_not_valid", &[0x06, 0xc3]) else { return };
            let start = entry(&pd, 0x1000);
            assert!(!pd.is_valid_subroutine(&start));
            assert!(!pd.is_valid_code(&start));
            assert!(pd.disassemble(&start).unwrap().is_none());
        }

        #[test]
        fn a_bad_instruction_partway_through_is_not_valid() {
            let Some(mut pd) = pseudo("a_bad_instruction_partway_through_is_not_valid", &[0x90, 0x90, 0x06, 0xc3])
            else {
                return;
            };
            let start = entry(&pd, 0x1000);
            assert!(!pd.is_valid_subroutine(&start));
            assert!(!pd.is_valid_code(&start));
        }

        #[test]
        fn flow_into_defined_data_is_invalid() {
            let Some(mut pd) = pseudo_with("flow_into_defined_data_is_invalid", &PROLOGUE, |program| {
                let pointer = PointerDataType::new_with(None::<Arc<dyn DataType>>, 4, None).unwrap();
                program.create_data(&at(program, 0x1004), Arc::new(pointer)).unwrap();
            }) else {
                return;
            };
            let start = entry(&pd, 0x1000);
            assert!(!pd.is_valid_subroutine(&start));
            // data is not something even valid code may run into
            assert!(!pd.is_valid_subroutine_allow_existing(&start, true));
            assert!(!pd.is_valid_code(&start));
        }

        #[test]
        fn existing_instructions_are_only_accepted_when_allowed() {
            let Some(mut pd) = pseudo_with("existing_instructions_are_only_accepted_when_allowed", &PROLOGUE, |program| {
                disassemble(program, 0x1000);
            }) else {
                return;
            };
            let start = entry(&pd, 0x1000);
            assert_eq!(num_instructions(&pd), 5);
            assert!(!pd.is_valid_subroutine(&start));
            assert!(pd.is_valid_subroutine_allow_existing(&start, true));
            assert!(pd.is_valid_code(&start));
            // the listing is as it was
            assert_eq!(num_instructions(&pd), 5);
        }

        /// ```text
        /// 0x1000: push rbp; call 0x3000; pop rbp; ret       0x3000 (not executable, readable): ret
        /// ```
        fn call_to_data_program(test: &str, data_executable: bool) -> Option<PseudoDisassembler> {
            let code = padded(&[0x55, 0xe8, 0xfa, 0x1f, 0x00, 0x00, 0x5d, 0xc3]);
            let data = [0xc3u8; 0x10];
            let program = x86_program(
                test,
                &[
                    Block { name: "text", start: 0x1000, bytes: &code, execute: true },
                    Block { name: "data", start: 0x3000, bytes: &data, execute: data_executable },
                ],
            )?;
            {
                let memory = program.get_memory();
                let memory = memory.read().unwrap();
                let block = memory.get_block(&at(&program, 0x3000)).unwrap();
                block.write().unwrap().set_read(true);
            }
            Some(PseudoDisassembler::new(Arc::new(program)))
        }

        #[test]
        fn a_call_into_a_non_executable_block_is_invalid_when_respecting_the_execute_flag() {
            let Some(mut pd) = call_to_data_program("a_call_into_a_non_executable_block", false) else { return };
            let start = entry(&pd, 0x1000);
            assert!(pd.is_valid_subroutine(&start), "execute flags are ignored by default");

            pd.set_respect_execute_flag(true);
            assert!(!pd.is_valid_subroutine(&start));
            assert!(!pd.is_valid_code(&start));
        }

        #[test]
        fn a_call_into_an_executable_block_is_valid_when_respecting_the_execute_flag() {
            let Some(mut pd) = call_to_data_program("a_call_into_an_executable_block", true) else { return };
            pd.set_respect_execute_flag(true);
            let start = entry(&pd, 0x1000);
            assert!(pd.is_valid_subroutine(&start));
        }

        #[test]
        fn disassemble_decodes_one_instruction_and_leaves_the_listing_untouched() {
            let Some(mut pd) =
                pseudo("disassemble_decodes_one_instruction_and_leaves_the_listing_untouched", &PROLOGUE)
            else {
                return;
            };
            let start = entry(&pd, 0x1000);
            let instr = pd.disassemble(&start).unwrap().expect("push rbp");
            assert_eq!(instr.get_mnemonic_string(), "PUSH");
            assert_eq!(instr.get_length(), 1);
            assert_eq!(instr.to_string(), "PUSH RBP");
            assert_eq!(instr.get_min_address(), start);

            // the second instruction, decoded from a second call
            let second = pd.disassemble(&entry(&pd, 0x1001)).unwrap().expect("mov rbp,rsp");
            assert_eq!(second.to_string(), "MOV RBP,RSP");
            assert_eq!(second.get_length(), 3);

            // nothing in memory there
            assert!(pd.disassemble(&entry(&pd, 0x9000)).unwrap().is_none());
            assert_eq!(num_instructions(&pd), 0);
            let listing = pd.program().get_listing_store();
            assert!(listing.read().unwrap().instruction_at(&start).is_none());
        }

        #[test]
        fn disassemble_bytes_uses_the_given_bytes_not_the_programs() {
            let Some(mut pd) = pseudo("disassemble_bytes_uses_the_given_bytes_not_the_programs", &PROLOGUE) else {
                return;
            };
            // over the program's `push rbp`
            let over = pd.disassemble_bytes(&entry(&pd, 0x1000), &[0x90]).unwrap().expect("nop");
            assert_eq!(over.to_string(), "NOP");
            // where the program has no memory at all
            let beyond = pd.disassemble_bytes(&entry(&pd, 0x8000), &[0xc3]).unwrap().expect("ret");
            assert_eq!(beyond.to_string(), "RET");
            // bad bytes are no instruction
            assert!(pd.disassemble_bytes(&entry(&pd, 0x1000), &[0x06]).unwrap().is_none());
            assert_eq!(num_instructions(&pd), 0);
        }

        #[test]
        fn max_instructions_bounds_the_walk() {
            // push rax; push rcx; push rdx; push rbx; push rsp; ret
            let Some(mut pd) = pseudo("max_instructions_bounds_the_walk", &[0x50, 0x51, 0x52, 0x53, 0x54, 0xc3])
            else {
                return;
            };
            let start = entry(&pd, 0x1000);
            assert!(pd.is_valid_subroutine(&start));
            assert_eq!(pd.get_last_check_valid_instruction_count(), 6);

            pd.set_max_instructions(3);
            // the ret is never reached, so the subroutine does not terminate ...
            assert!(!pd.is_valid_subroutine(&start));
            assert_eq!(pd.get_last_check_valid_instruction_count(), 3);
            // ... but it is valid code
            assert!(pd.is_valid_code(&start));
        }

        #[test]
        fn a_long_run_of_one_repeated_byte_is_not_valid() {
            // the pseudo disassembler lets 4 consecutive instructions of the same byte through
            let four = [0x90, 0x90, 0x90, 0x90, 0xc3];
            let Some(mut pd) = pseudo("a_long_run_of_one_repeated_byte_four", &four) else { return };
            let start = entry(&pd, 0x1000);
            assert!(pd.is_valid_subroutine(&start));

            let five = [0x90, 0x90, 0x90, 0x90, 0x90, 0xc3];
            let Some(mut pd) = pseudo("a_long_run_of_one_repeated_byte_five", &five) else { return };
            let start = entry(&pd, 0x1000);
            assert!(!pd.is_valid_subroutine(&start));
            assert!(!pd.is_valid_code(&start));
        }

        #[test]
        fn contiguous_instructions_are_counted_up_to_the_first_gap() {
            // nop; nop; jmp +2; (cc cc); nop; ret
            let code = [0x90, 0x90, 0xeb, 0x02, 0xcc, 0xcc, 0x90, 0xc3];
            let Some(mut pd) = pseudo("contiguous_instructions_are_counted_up_to_the_first_gap", &code) else {
                return;
            };
            let start = entry(&pd, 0x1000);
            assert!(pd.check_valid_subroutine(&start, false, true, false));
            assert_eq!(pd.get_last_check_valid_instruction_count(), 5);

            assert!(pd.check_valid_subroutine(&start, false, true, true));
            assert_eq!(pd.get_last_check_valid_instruction_count(), 3);
        }

        #[test]
        fn a_lone_instruction_is_a_subroutine_only_when_existing_code_is_allowed() {
            let Some(mut pd) = pseudo("a_lone_instruction_is_a_subroutine", &[0xc3]) else { return };
            let start = entry(&pd, 0x1000);
            assert!(!pd.is_valid_subroutine(&start));
            assert!(pd.is_valid_subroutine_allow_existing(&start, true));
        }

        #[test]
        fn a_jump_to_an_existing_function_is_a_valid_subroutine() {
            // jmp 0x1100
            let code = [0xe9, 0xfb, 0x00, 0x00, 0x00];
            let Some(mut pd) = pseudo_with("a_jump_to_an_existing_function", &code, |program| {
                let function = at(program, 0x1100);
                let body = AddressSet::from_address(function.clone());
                program.create_function("callee", &function, &body, SourceType::Imported).unwrap();
            }) else {
                return;
            };
            let start = entry(&pd, 0x1000);
            assert!(pd.is_valid_subroutine(&start));
        }

        #[test]
        fn a_call_to_a_no_return_function_ends_the_fallthrough() {
            // call 0x1100; (illegal)
            let code = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0x06];
            let Some(mut pd) = pseudo_with("a_call_to_a_no_return_function", &code, |program| {
                let function = at(program, 0x1100);
                let body = AddressSet::from_address(function.clone());
                let id = program.create_function("die", &function, &body, SourceType::Imported).unwrap();
                program.get_function_store().write().unwrap().set_no_return(id, true);
            }) else {
                return;
            };
            let start = entry(&pd, 0x1000);
            // the bad byte after the call is never reached
            assert!(pd.is_valid_code(&start));

            // were the function not marked, the walk would run into the bad byte
            let function = entry(&pd, 0x1100);
            let functions = pd.program().get_function_store();
            let id = functions.read().unwrap().function_at(&function).unwrap().id();
            functions.write().unwrap().set_no_return(id, false);
            assert!(!pd.is_valid_code(&start));
        }

        #[test]
        fn follow_sub_flows_reports_every_instruction_and_a_bad_one_as_none() {
            let Some(mut pd) = pseudo("follow_sub_flows_reports_every_instruction", &[0x90, 0x50, 0x06]) else {
                return;
            };
            let start = entry(&pd, 0x1000);
            let mut recorder = Recorder::new();
            let body = pd.follow_sub_flows(&start, 10, &mut recorder);
            assert_eq!(recorder.seen, vec![Some("NOP".to_string()), Some("PUSH RAX".to_string()), None]);
            assert!(body.contains(&entry(&pd, 0x1000)) && body.contains(&entry(&pd, 0x1001)));
            assert!(!body.contains(&entry(&pd, 0x1002)));
        }

        #[test]
        fn follow_sub_flows_stops_when_the_processor_says_so_or_flows_are_not_followed() {
            let Some(mut pd) = pseudo("follow_sub_flows_stops", &[0x90, 0x90, 0x90, 0xc3]) else { return };
            let start = entry(&pd, 0x1000);

            // the processor halts on the third instruction, which is not added to the body
            let mut stop = Recorder { limit: 2, ..Recorder::new() };
            let body = pd.follow_sub_flows(&start, 10, &mut stop);
            assert_eq!(body.num_addresses(), 2);

            // flows not followed: no new target is found, so the walk ends after one
            let mut no_follow = Recorder { follow: false, ..Recorder::new() };
            let body = pd.follow_sub_flows(&start, 10, &mut no_follow);
            assert_eq!(body.num_addresses(), 1);
            assert_eq!(no_follow.seen.len(), 1);

            // the instruction budget
            let mut budget = Recorder::new();
            let body = pd.follow_sub_flows(&start, 2, &mut budget);
            assert_eq!(body.num_addresses(), 2);
        }

        #[test]
        fn get_indirect_addr_reads_a_pointer_from_memory() {
            let mut bytes = vec![0u8; 0x20];
            bytes[..8].copy_from_slice(&0x1234u64.to_le_bytes());
            let Some(program) = x86_program(
                "get_indirect_addr_reads_a_pointer_from_memory",
                &[Block { name: "data", start: 0x2000, bytes: &bytes, execute: false }],
            ) else {
                return;
            };
            let pd = PseudoDisassembler::new(Arc::new(program));
            let pointed = pd.get_indirect_addr(&entry(&pd, 0x2000)).expect("a pointer");
            assert_eq!(pointed.offset(), 0x1234);
            // an unmapped location holds no pointer
            assert!(pd.get_indirect_addr(&entry(&pd, 0x9000)).is_none());
        }

        // ---- PseudoDisassemblerTest.testToStringArmSeparator ---------------------------------

        /// Port of `PseudoDisassemblerTest.setUp`: an ARM program with a 64-byte executable
        /// `.text` at 0, where the instruction bytes are set by the test.
        fn arm_program(test: &str) -> Option<ProgramDB> {
            let dist = require_ghidra_distribution(test)?;
            let service =
                DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
            let language = service.get_sleigh_language(&LanguageID::new("ARM:LE:32:v8").unwrap()).ok()?;
            let program = ProgramDB::new("test".into(), language.clone()).unwrap();
            {
                let memory = program.get_memory();
                let mut memory = memory.write().unwrap();
                let start = Address::new(language.get_default_space(), 0);
                let handle = memory
                    .create_initialized_block(".text", &start, Some(&mut &[0u8; 0x40][..]), 0x40, None, false)
                    .unwrap();
                handle.write().unwrap().set_execute(true);
            }
            Some(program)
        }

        fn set_bytes(program: &ProgramDB, offset: i64, bytes: &[u8]) {
            let memory = program.get_memory();
            let mut memory = memory.write().unwrap();
            Memory::set_bytes(&mut *memory, &at(program, offset), bytes).unwrap();
        }

        #[test]
        fn instruction_text_follows_the_context_the_flow_starts_with() {
            let Some(program) = arm_program("instruction_text_follows_the_context_the_flow_starts_with") else {
                return;
            };
            let mut pd = PseudoDisassembler::new(Arc::new(program));
            let zero = entry(&pd, 0);

            // thumb: strb.w r0,[r8,r0,lsl 0x1]
            set_bytes(pd.program(), 0, &[0x08, 0xf8, 0x10, 0x00]);
            let mut thumb = pd.new_context();
            let tmode = ProcessorContextView::get_register(&thumb, "TMode").expect("TMode");
            thumb.set_value_at(&tmode, &zero, Some(1));
            let instr = pd.disassemble_with_context(&zero, &mut thumb, false).unwrap().expect("strb.w");
            // want to make sure all markup is printed
            assert_eq!(instr.to_string(), "strb.w r0,[r8,r0,lsl #0x1]");

            // arm: nopeq
            set_bytes(pd.program(), 0, &[0x00, 0xf0, 0x20, 0x03]);
            let mut arm = pd.new_context();
            arm.set_value_at(&tmode, &zero, Some(0));
            let instr = pd.disassemble_with_context(&zero, &mut arm, false).unwrap().expect("nopeq");
            assert_eq!(instr.to_string(), "nopeq");
        }
    }
}
