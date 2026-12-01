//! Port of `ghidra.app.plugin.core.analysis.ScalarOperandAnalyzer` ("Scalar Operand References"):
//! a scalar operand that is a valid address becomes a memory reference. Programs whose addresses
//! do not appear directly in code (RISC processors, aligned instruction sets) and those that start
//! at address 0 do not use it by default.
//!
//! [`ElfScalarOperandAnalyzer`](super::elf_scalar_operand_analyzer::ElfScalarOperandAnalyzer) is
//! the ELF flavor: Java's subclass, which here wraps one of these (a trait object cannot be
//! extended) and answers for the ELF programs this one declines.
//!
//! # Not ported
//!
//! * `checkForJumpTable`, which a scalar that points inside code (an offcut function reference)
//!   leads to: it searches around the scalar for an [`AddressTable`] and adds an *offset*
//!   reference (`addOffsetMemReference`) to it. The program's reference store holds no offset
//!   references, so there is nothing to add; the offcut scalar is rejected, as Java does after the
//!   search.
//! * A relocation table: a [`ProgramDB`] has none, so no scalar is taken for an address by a
//!   relocation.
//!
//! [`AddressTable`]: crate::app::plugin::core::disassembler::address_table::AddressTable

use std::sync::Arc;

use crate::app::cmd::function::create_function_cmd::function_containing;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::app::util::opinion::elf_loader::ElfLoader;
use crate::framework::options::Options;
use crate::program::database::code::listing_store::{InstructionId, ProgramInstructionSnapshot};
use crate::program::database::mem::MemoryMapDB;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressFactory, AddressSetView, AddressSpace};
use crate::program::model::block::flow_view::ProgramHandles;
use crate::program::model::lang::ghidra_language_property_keys::ADDRESSES_DO_NOT_APPEAR_DIRECTLY_IN_CODE;
use crate::program::model::lang::language::Language as _;
use crate::program::model::listing::instruction::OperandValue;
use crate::program::model::listing::instruction_record::InstructionView;
use crate::program::model::listing::Program;
use crate::program::model::mem::Memory;
use crate::program::model::scalar::scalar::Scalar;
use crate::program::model::symbol::{RefTypeFactory, SourceType, SymbolTable};
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// Runs `f` over instruction `id` of `program`, with the listing read-locked and the instruction
/// resolved against the program's current bytes.
pub(crate) fn with_instruction<R>(
    program: &ProgramDB,
    id: InstructionId,
    f: impl FnOnce(&InstructionView<'_, ProgramInstructionSnapshot>) -> R,
) -> R {
    let listing = program.get_listing_store();
    let listing = listing.read().unwrap_or_else(|p| p.into_inner());
    let memory = MemoryMapDB::as_memory(&program.get_memory());
    let snapshot = listing.snapshot(id, memory.as_ref());
    let view = InstructionView::new(listing.record(id), &snapshot);
    f(&view)
}

/// What the analyzers ask of an instruction, read once.
pub(crate) struct InstructionFacts {
    pub id: InstructionId,
    pub min: Address,
    pub length: i32,
    pub mnemonic: String,
    /// The operands' objects, by operand index.
    pub operands: Vec<Vec<OperandValue>>,
}

/// Reads [`InstructionFacts`] of instruction `id`.
pub(crate) fn instruction_facts(program: &ProgramDB, id: InstructionId) -> InstructionFacts {
    with_instruction(program, id, |view| InstructionFacts {
        id,
        min: view.record().address().clone(),
        length: view.record().length(),
        mnemonic: view.mnemonic(),
        operands: (0..view.num_operands()).map(|i| view.op_objects(i)).collect(),
    })
}

/// The program's memory.
pub(crate) fn memory_of(program: &ProgramDB) -> Arc<dyn Memory> {
    MemoryMapDB::as_memory(&program.get_memory())
}

/// The scalar analyzer. Port of `ScalarOperandAnalyzer`.
pub struct ScalarOperandAnalyzer {
    base: AbstractAnalyzerBase,
    relocation_guide_enabled: bool,
}

impl ScalarOperandAnalyzer {
    /// `ScalarOperandAnalyzer.NAME`.
    pub const NAME: &'static str = "Scalar Operand References";
    /// `ScalarOperandAnalyzer.DESCRIPTION`.
    pub const DESCRIPTION: &'static str = "Analyzes scalar operands for references to valid addresses.";
    /// `OPTION_NAME_RELOCATION_GUIDE`.
    pub const OPTION_NAME_RELOCATION_GUIDE: &'static str = "Relocation Table Guide";
    const OPTION_DESCRIPTION_RELOCATION_GUIDE: &'static str =
        "Select this check box to use relocation table entries to guide pointer analysis.";
    const OPTION_DEFAULT_RELOCATION_GUIDE_ENABLED: bool = true;

    /// `ScalarOperandAnalyzer()`: an instruction analyzer two steps before `REFERENCE_ANALYSIS`.
    pub fn new() -> Self {
        Self::with_name(Self::NAME, Self::DESCRIPTION)
    }

    /// `ScalarOperandAnalyzer(String, String)`.
    pub fn with_name(name: &str, description: &str) -> Self {
        let mut base = AbstractAnalyzerBase::new(name, description, AnalyzerType::InstructionAnalyzer);
        base.set_priority(AnalysisPriority::reference_analysis().before().before());
        ScalarOperandAnalyzer { base, relocation_guide_enabled: Self::OPTION_DEFAULT_RELOCATION_GUIDE_ENABLED }
    }

    /// Whether the `Relocation Table Guide` option is on.
    pub fn relocation_guide_enabled(&self) -> bool {
        self.relocation_guide_enabled
    }

    /// `added`: checks the operands of every instruction in `set`.
    pub(crate) fn analyze(
        &self,
        program: &ProgramDB,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        elf_flavor: bool,
    ) -> Result<(), CancelledException> {
        monitor.initialize(set.num_addresses() as i64);
        let mut count = 0;
        // Iterate over all new instructions, evaluating each operand
        let ids: Vec<InstructionId> = {
            let listing = program.get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            let mut ids = Vec::new();
            for range in set.address_ranges() {
                ids.extend(listing.instructions_in(range.min_address(), range.max_address()));
            }
            ids
        };
        for id in ids {
            monitor.check_cancelled()?;
            count += 1;
            monitor.set_progress(count);
            self.check_operands(program, &instruction_facts(program, id), elf_flavor);
        }
        Ok(())
    }

    /// `checkOperands`: a scalar operand that is a valid address gets a reference.
    pub(crate) fn check_operands(&self, program: &ProgramDB, instr: &InstructionFacts, elf_flavor: bool) {
        let memory = memory_of(program);
        // Check for scalar operands that are a valid address
        for (i, objects) in instr.operands.iter().enumerate() {
            let op_index = i as i32;
            for object in objects {
                let OperandValue::Scalar(scalar) = object else { continue };

                // if a relocation exists, assume this is a valid address
                let found = Self::relocated_scalar(program, memory.as_ref(), instr, scalar);

                if !found {
                    // don't do any addresses that could be numbers, even if they are in the
                    //   address space.
                    let value = scalar.get_unsigned_value();
                    if value < 4096
                        || matches!(
                            value,
                            0xffff
                                | 0xff00
                                | 0xff_ffff
                                | 0xff_0000
                                | 0xff_00ff
                                | 0xffff_ffff
                                | 0xffff_ff00
                                | 0xffff_0000
                                | 0xff00_0000
                        )
                    {
                        continue;
                    }
                }

                // check the address in this space first
                if self.add_reference(program, instr, op_index, instr.min.space(), scalar, elf_flavor) {
                    continue;
                }

                // then check all spaces
                let spaces = program.get_language().get_address_factory().get_address_spaces();
                for space in spaces {
                    if self.add_reference(program, instr, op_index, &space, scalar, elf_flavor) {
                        break;
                    }
                }
            }
        }
    }

    /// Whether a relocation covers a byte of `instr` and the bytes there are `scalar`.
    fn relocated_scalar(program: &ProgramDB, memory: &dyn Memory, instr: &InstructionFacts, scalar: &Scalar) -> bool {
        let Some(relocations) = Program::get_relocation_table(program) else { return false };
        let size = match scalar.bit_length() {
            8 => 1usize,
            16 => 2,
            32 => 4,
            64 => 8,
            _ => return false,
        };
        let mut found = false;
        for r in 0..instr.length {
            let addr = instr.min.add_wrap(i64::from(r));
            if !relocations.has_relocation(&addr) {
                continue;
            }
            // don't care if the bytes are unreadable, squelch it
            let mut buf = [0u8; 8];
            if memory.get_bytes(&addr, &mut buf[..size]) != size {
                continue;
            }
            let value = if memory.is_big_endian() {
                buf[..size].iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
            } else {
                buf[..size].iter().rev().fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
            };
            // sign-extend the bytes as the Java `getByte`/`getShort`/`getInt`/`getLong` do
            let shift = 64 - 8 * size as u32;
            let signed = ((value << shift) as i64) >> shift;
            if signed == scalar.get_signed_value() {
                found = true;
            }
        }
        found
    }

    /// `addReference`: makes `scalar`, read as an address in `space`, a reference of operand
    /// `op_index` when it is a believable one. True if one was made.
    pub(crate) fn add_reference(
        &self,
        program: &ProgramDB,
        instr: &InstructionFacts,
        op_index: i32,
        space: &Arc<AddressSpace>,
        scalar: &Scalar,
        elf_flavor: bool,
    ) -> bool {
        if elf_flavor && Self::elf_rejects(program, instr, scalar) {
            return false;
        }
        let Ok(addr) = space.checked_address(scalar.get_unsigned_value() as i64) else { return false };

        // if the reference is not in memory or to a well known location, then don't create it
        // because we are not sure it is correct
        if !memory_of(program).contains(&addr) {
            let symbols = program.get_symbol_table();
            let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
            let primary = symbols.get_primary_symbol(&addr).ok().flatten();
            if primary.is_none_or(|s| s.get_source() == SourceType::Default) {
                return false;
            }
        }

        //check that the target does not fall inside a defined function
        if Self::check_offcut_func_ref(program, &addr) {
            return false;
        }

        // if the operand already has a reference, don't make a new one!  Someone less speculative
        //   probably knew better!
        let references = program.get_reference_store();
        if !references
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .references_from_operand(&instr.min, op_index)
            .is_empty()
        {
            return false;
        }

        let memory = memory_of(program);
        let Some(ref_type) = with_instruction(program, instr.id, |view| {
            RefTypeFactory::get_default_memory_ref_type(view, op_index, &addr, memory.as_ref())
        }) else {
            return false;
        };
        let added = references
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .add_memory_reference(instr.min.clone(), addr, ref_type, SourceType::Analysis, op_index)
            .is_ok();
        added
    }

    /// `ElfScalarOperandAnalyzer.addReference`'s two rejections: an `add` of a scalar that lands in
    /// a `.got` block, and a `push` in a `.plt` block, are not addresses.
    fn elf_rejects(program: &ProgramDB, instr: &InstructionFacts, scalar: &Scalar) -> bool {
        if !ElfLoader::is_elf_program(program) {
            return false;
        }
        let memory = memory_of(program);
        if instr.mnemonic.eq_ignore_ascii_case("add") {
            if let Ok(got_addr) = instr.min.add(scalar.get_unsigned_value() as i64) {
                if let Some(block) = memory.get_block(&got_addr) {
                    if block.get_name().contains(".got") {
                        return true;
                    }
                }
            }
        } else if instr.mnemonic.eq_ignore_ascii_case("push") {
            if let Some(block) = memory.get_block(&instr.min) {
                if block.get_name().contains(".plt") {
                    return true;
                }
            }
        }
        false
    }

    /// `checkOffcutFuncRef`: whether `addr` falls inside an instruction, or inside a function's
    /// body away from its entry point.
    pub(crate) fn check_offcut_func_ref(program: &ProgramDB, addr: &Address) -> bool {
        let handles = ProgramHandles::of(program);
        let instr = handles.lock().instruction_containing(addr);
        // no instruction, not offcut
        let Some(instr) = instr else { return false };
        // in the middle of an instruction, offcut
        if instr.min != *addr {
            return true;
        }
        // in the middle of a function body, offcut
        function_containing(program, addr).is_some_and(|function| function.entry() != addr)
    }

    /// `getDefaultEnablement2`: whether a program is the kind scalars are addresses in.
    pub(crate) fn default_enablement_2(program: &dyn Program) -> bool {
        let Some(db) = program.as_program_db() else { return false };
        // don't do risc processors, their addresses don't appear directly in code
        let language = db.get_language();
        if language.get_property_as_boolean(ADDRESSES_DO_NOT_APPEAR_DIRECTLY_IN_CODE, false) {
            return false;
        }

        // don't analyze programs starting at 0
        let min_address = db
            .get_memory()
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get_block_handles()
            .iter()
            .map(|b| b.read().unwrap_or_else(|p| p.into_inner()).get_start())
            .min();
        match min_address {
            None => return false,
            Some(min) if min.offset() == 0 => return false,
            Some(_) => {}
        }

        // languages that are alligned, tend not to have direct addresses.
        if language.get_instruction_alignment() != 1 {
            return false;
        }

        // only analyze programs with address spaces > 16 bits
        language.get_default_space().size() >= 32
    }
}

impl Default for ScalarOperandAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for ScalarOperandAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    fn can_analyze(&self, program: &dyn Program) -> bool {
        !ElfLoader::is_elf_program(program)
    }

    fn get_default_enablement(&self, program: &dyn Program) -> bool {
        if ElfLoader::is_elf_program(program) {
            return false;
        }
        Self::default_enablement_2(program)
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let Some(program) = program.as_program_db() else { return Ok(false) };
        self.analyze(program, set, monitor, false)?;
        Ok(true)
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        options.register_option(
            Self::OPTION_NAME_RELOCATION_GUIDE,
            Box::new(self.relocation_guide_enabled),
            None,
            Self::OPTION_DESCRIPTION_RELOCATION_GUIDE,
        );
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.relocation_guide_enabled =
            options.get_boolean(Self::OPTION_NAME_RELOCATION_GUIDE, self.relocation_guide_enabled);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, disassemble, label, run_added, x86_program, Block};
    use crate::app::services::analyzer::Analyzer;
    use crate::app::util::opinion::elf_loader::ELF_NAME;
    use crate::program::model::symbol::Reference as _;

    /// `mov eax, 0x2000` / `mov ebx, 0x10` / `mov ecx, 0x3000` / `ret`, with `.data` at 0x2000.
    /// 0x3000 is not mapped, and 0x10 is a small number.
    fn program(test: &str) -> Option<ProgramDB> {
        let mut code = vec![0xccu8; 0x40];
        code[..5].copy_from_slice(&[0xb8, 0x00, 0x20, 0x00, 0x00]);
        code[5..10].copy_from_slice(&[0xbb, 0x10, 0x00, 0x00, 0x00]);
        code[10..15].copy_from_slice(&[0xb9, 0x00, 0x30, 0x00, 0x00]);
        code[15] = 0xc3;
        let data = [0u8; 0x20];
        let db = x86_program(
            test,
            &[
                Block { name: ".text", start: 0x401000, bytes: &code, execute: true },
                Block { name: ".data", start: 0x2000, bytes: &data, execute: false },
            ],
        )?;
        disassemble(&db, 0x401000);
        Some(db)
    }

    fn references_from(db: &ProgramDB, offset: i64) -> Vec<(i64, i32)> {
        db.references_from(&at(db, offset)).iter().map(|r| (r.to_address().offset(), r.operand_index())).collect()
    }

    #[test]
    fn it_is_the_scalar_operand_references_instruction_analyzer() {
        let analyzer = ScalarOperandAnalyzer::new();
        let analyzer: &dyn Analyzer = &analyzer;
        assert_eq!(analyzer.get_name(), "Scalar Operand References");
        assert_eq!(analyzer.get_analysis_type(), AnalyzerType::InstructionAnalyzer);
        // REFERENCE_ANALYSIS.before().before()
        assert_eq!(analyzer.get_priority().priority(), AnalysisPriority::reference_analysis().priority() - 2);
        assert!(ScalarOperandAnalyzer::new().relocation_guide_enabled());
    }

    #[test]
    fn a_scalar_that_is_a_mapped_address_gets_a_data_reference() {
        let Some(mut db) = program("a_scalar_that_is_a_mapped_address_gets_a_data_reference") else { return };
        assert!(run_added(&mut ScalarOperandAnalyzer::new(), &mut db, None));
        assert_eq!(references_from(&db, 0x401000), vec![(0x2000, 1)]);
        let reference = &db.references_from(&at(&db, 0x401000))[0];
        assert!(reference.reference_type().is_data());
        assert_eq!(reference.source(), SourceType::Analysis);
    }

    #[test]
    fn a_small_or_unmapped_scalar_does_nothing() {
        let Some(mut db) = program("a_small_or_unmapped_scalar_does_nothing") else { return };
        run_added(&mut ScalarOperandAnalyzer::new(), &mut db, None);
        // 0x10 is below 4096
        assert_eq!(references_from(&db, 0x401005), vec![]);
        // 0x3000 is not in memory and has no symbol
        assert_eq!(references_from(&db, 0x40100a), vec![]);
    }

    #[test]
    fn an_unmapped_scalar_with_a_real_symbol_is_a_reference() {
        let Some(mut db) = program("an_unmapped_scalar_with_a_real_symbol_is_a_reference") else { return };
        label(&db, 0x3000, "external_thing");
        run_added(&mut ScalarOperandAnalyzer::new(), &mut db, None);
        assert_eq!(references_from(&db, 0x40100a), vec![(0x3000, 1)]);
    }

    #[test]
    fn a_scalar_into_the_middle_of_an_instruction_is_not_a_reference() {
        let Some(mut db) = program("a_scalar_into_the_middle_of_an_instruction_is_not_a_reference") else { return };
        // 0x401001 is inside the first mov; as a scalar it is a mapped, offcut address
        {
            let memory = db.get_memory();
            let mut memory = memory.write().unwrap();
            memory.set_bytes(&at(&db, 0x40100a), &[0xb9, 0x01, 0x10, 0x40, 0x00]).unwrap();
        }
        db.get_listing_store().write().unwrap().clear_code_units(&at(&db, 0x40100a), &at(&db, 0x40100e));
        disassemble(&db, 0x40100a);
        run_added(&mut ScalarOperandAnalyzer::new(), &mut db, None);
        assert_eq!(references_from(&db, 0x40100a), vec![]);
    }

    #[test]
    fn an_existing_operand_reference_is_left_alone() {
        let Some(mut db) = program("an_existing_operand_reference_is_left_alone") else { return };
        {
            let references = db.get_reference_store();
            references
                .write()
                .unwrap()
                .add_memory_reference(
                    at(&db, 0x401000),
                    at(&db, 0x2010),
                    crate::program::model::symbol::RefType::Read,
                    SourceType::UserDefined,
                    1,
                )
                .unwrap();
        }
        run_added(&mut ScalarOperandAnalyzer::new(), &mut db, None);
        assert_eq!(references_from(&db, 0x401000), vec![(0x2010, 1)]);
    }

    #[test]
    fn elf_programs_use_the_elf_flavor_not_this_one() {
        let Some(db) = program("elf_programs_use_the_elf_flavor_not_this_one") else { return };
        let analyzer = ScalarOperandAnalyzer::new();
        let analyzer: &dyn Analyzer = &analyzer;
        assert!(analyzer.can_analyze(&db));
        db.set_executable_format(ELF_NAME);
        assert!(!analyzer.can_analyze(&db));
        assert!(!analyzer.get_default_enablement(&db));
    }

    #[test]
    fn x86_programs_not_based_at_zero_enable_by_default() {
        let Some(db) = program("x86_programs_not_based_at_zero_enable_by_default") else { return };
        let analyzer = ScalarOperandAnalyzer::new();
        let analyzer: &dyn Analyzer = &analyzer;
        assert!(analyzer.get_default_enablement(&db));
    }
}
