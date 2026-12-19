//! Port of `ghidra.app.plugin.core.analysis.MipsPreAnalyzer` (from the MIPS processor module), the
//! `MIPS UnAlligned Instruction Fix` analyzer.
//!
//! MIPS reads and writes a word at an unaligned address with a pair of instructions
//! (`lwl`/`lwr`, `swl`/`swr`, and the doubleword `ldl`/`ldr`, `sdl`/`sdr`) that each touch part of
//! the word. Their p-code, taken alone, is a read-modify-write of the aligned word around the
//! address. The processor module's sleigh specification has a second form of each instruction,
//! selected by the `PAIR_INSTRUCTION_FLAG` context register, in which one of the pair does the whole
//! access and the other does nothing. This analyzer finds the pairs and sets the flag over them.
//!
//! For each instruction of the new code that is one of the eight (the primary opcode is tested
//! first, in the byte that holds it for the language's endianness), it follows up to five
//! instructions of flow (through a delay slot, an unconditional jump or the fall-through) for the
//! partner: the same mnemonic family, offsets 3 (or 7) apart, the same base register and the same
//! destination register (or the one it was `move`d to). Every instruction of a pair is cleared,
//! given `PAIR_INSTRUCTION_FLAG = 1`, and disassembled again. Code in `MIPS16` or `microMIPS`
//! mode and release 6 code is skipped.
//!
//! # Not ported
//!
//! * Telling the manager what was disassembled again: the program's store records the code it
//!   creates and the manager reads that journal (as for the other analyzers here), where Java's
//!   comment says nobody is notified because the analyzer runs before everything else.

use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::program::database::code::listing_store::{InstructionId, ListingStore};
use crate::program::database::program_db::ProgramDB;
use crate::program::disassemble::DisassembledInstruction;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::lang::sleigh::SleighLanguage;
use crate::program::model::lang::{Language, RegisterRef};
use crate::program::model::listing::code_unit::CodeUnit;
use crate::program::model::listing::{Instruction, OperandValue, Program, ProgramContext};
use crate::program::model::mem::Memory;
use crate::program::model::scalar::Scalar;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

use crate::app::cmd::disassemble::disassemble_command::DisassembleCommand;

/// How many instructions of flow are searched for a pair's partner.
const PAIR_SEARCH_DEPTH: usize = 5;

/// How often (in addresses) the monitor is updated.
const NOTIFICATION_INTERVAL: u64 = 1024;

/// The `MIPS UnAlligned Instruction Fix` analyzer.
pub struct MipsPreAnalyzer {
    base: AbstractAnalyzerBase,
    /// `alternateReg`: the register a `move` copied the first instruction's register into.
    alternate_reg: Option<RegisterRef>,
}

impl MipsPreAnalyzer {
    /// The analyzer's name.
    pub const NAME: &'static str = "MIPS UnAlligned Instruction Fix";
    const DESCRIPTION: &'static str =
        "Analyze MIPS Instructions for unaligned load pairs ldl/ldr sdl/sdr lwl/lwr swl/swr.";

    /// `MipsPreAnalyzer()`: an instruction analyzer, enabled by default, that runs right after
    /// block analysis, before any code fixup, since it changes the nature of an instruction.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(Self::NAME, Self::DESCRIPTION, AnalyzerType::InstructionAnalyzer);
        base.set_priority(AnalysisPriority::block_analysis().after());
        base.set_default_enablement(true);
        MipsPreAnalyzer { base, alternate_reg: None }
    }
}

impl Default for MipsPreAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

/// An instruction of the listing, as the analyzer reads it.
struct Listed {
    instruction: DisassembledInstruction,
}

/// Read access to the listing for the pair search.
struct ListingView<'a> {
    program: &'a ProgramDB,
    listing: &'a ListingStore,
    memory: &'a dyn Memory,
}

impl ListingView<'_> {
    fn load(&self, id: InstructionId) -> Option<Listed> {
        let language = self.program.get_language().clone();
        let factory = SleighLanguage::get_address_factory(&language);
        self.listing
            .to_instruction(id, self.memory, None, factory)
            .map(|instruction| Listed { instruction })
    }

    fn at(&self, address: &Address) -> Option<Listed> {
        self.listing.instruction_at(address).and_then(|id| self.load(id))
    }

    fn after(&self, address: &Address) -> Option<Listed> {
        self.listing.instruction_after(address).and_then(|id| self.load(id))
    }

    fn before(&self, address: &Address) -> Option<Listed> {
        self.listing.instruction_before(address).and_then(|id| self.load(id))
    }
}

/// `checkPossiblePairInstruction`: whether the word at `addr` is one of the eight unaligned
/// instructions, by the primary opcode (in the byte that holds it for the language's endianness).
fn check_possible_pair_instruction(program: &ProgramDB, memory: &dyn Memory, big_endian: bool, addr: &Address) -> bool {
    // LE binary has primary op-code at different location
    let at = if big_endian {
        addr.clone()
    } else {
        match addr.add(3) {
            Ok(at) => at,
            // could walk off the end of memory, just ignore
            Err(_) => return false,
        }
    };
    let _ = program;
    let Ok(byte) = memory.get_byte(&at) else { return false };
    let prime_opcode = (byte >> 2) & 0x3f;
    // Generally, the load/store left instruction comes before the right, but here a pair will be
    // found in any order.
    matches!(
        prime_opcode,
        34 | 38 // lwl lwr
        | 42 | 46 // swl swr
        | 26 | 27 // ldl ldr
        | 44 | 45 // sdl sdr
    )
}

/// `getInstObjs`: the destination register, base register and offset of a load or store.
/// `None` unless the first operand is a single register.
fn get_inst_objs(instruction: &DisassembledInstruction) -> Option<(RegisterRef, Option<RegisterRef>, Option<Scalar>)> {
    let outputs = instruction.get_op_objects(0);
    let destination = match outputs.as_slice() {
        [OperandValue::Register(register)] => register.clone(),
        _ => return None,
    };
    let mut base = None;
    let mut offset = None;
    for object in instruction.get_op_objects(1) {
        match object {
            OperandValue::Register(register) => base = Some(register),
            OperandValue::Scalar(scalar) => offset = Some(scalar),
            _ => {}
        }
    }
    Some((destination, base, offset))
}

/// `getInstPairRange`: the instruction's address, from the instruction before when it is in a
/// delay slot (the pair's code is cleared and disassembled again with its branch).
fn get_inst_pair_range(view: &ListingView<'_>, instruction: &DisassembledInstruction) -> (Address, Address) {
    let end = instruction.get_min_address();
    let mut start = end.clone();
    if instruction.is_in_delay_slot() {
        if let Some(previous) = view.before(&end) {
            start = previous.instruction.get_min_address();
        }
    }
    (start, end)
}

impl MipsPreAnalyzer {
    /// `skipif16orR6`: `MIPS16` and `microMIPS` code, and release 6 code, have no unaligned pairs
    /// of this form.
    fn skip_if_16_or_r6(program: &ProgramDB, address: &Address) -> bool {
        let context = program.get_program_context_store();
        let context = context.read().unwrap_or_else(|p| p.into_inner());
        let value = |name: &str| context.get_register(name).and_then(|register| context.get_value(&register, address, false));
        let isamode = value("ISA_MODE");
        let ismbit = value("ISAModeSwitch");
        let rel6bit = value("REL6");
        let micro16bit = value("RELP");

        let mut skip = false;
        if isamode == Some(1) && micro16bit == Some(1) {
            skip = true;
        }
        if ismbit == Some(1) && micro16bit == Some(1) {
            skip = true;
        }
        if rel6bit == Some(1) {
            skip = true;
        }
        skip
    }

    /// `getNextInstruction`: the instruction the flow reaches from `current`.
    fn get_next_instruction(view: &ListingView<'_>, current: Listed) -> Option<Listed> {
        // if instruction has a delay slot, check the delay slot instr
        if current.instruction.get_delay_slot_depth() > 0 {
            return view.after(&current.instruction.get_min_address());
        }

        // if instruction is in delay slot, follow delay branch
        let mut current = current;
        while current.instruction.is_in_delay_slot() {
            current = view.before(&current.instruction.get_min_address())?;
        }

        // follow all jump flows
        let flow_type = current.instruction.get_flow_type();
        if flow_type.is_jump() && !flow_type.is_conditional() {
            let flows = current.instruction.get_flows().unwrap_or_default();
            let first = flows.first()?;
            return view.at(first);
        }

        // go to fall thru
        let fall_through = current.instruction.get_fall_through()?;
        view.at(&fall_through)
    }

    /// `checkForMove`: a `move` of the first instruction's register into another register keeps
    /// that register as the partner's alternate destination (a hack, as Java says, for what should
    /// be real data flow).
    fn check_for_move(&mut self, start: &DisassembledInstruction, current: &DisassembledInstruction) {
        if current.get_mnemonic_string() == "move" {
            let reg = Instruction::get_register(start, 0);
            let alt = Instruction::get_register(current, 1);
            if let (Some(reg), Some(alt)) = (reg, alt) {
                if reg == alt {
                    self.alternate_reg = Instruction::get_register(current, 0);
                }
            }
        }
    }

    /// `checkPair`: `current` is the partner of `start` if the mnemonics are of one family, the
    /// offsets are 3 (words) or 7 (doublewords) apart, and the base and destination registers
    /// match.
    #[allow(clippy::too_many_arguments)]
    fn check_pair(
        &self,
        offset1: &Scalar,
        offset2: &Scalar,
        base1: &RegisterRef,
        base2: &RegisterRef,
        dest1: &RegisterRef,
        dest2: &RegisterRef,
        start: &DisassembledInstruction,
        current: &DisassembledInstruction,
    ) -> bool {
        let str1 = start.get_mnemonic_string();
        let str2 = current.get_mnemonic_string();

        // Check for delay slot
        let start_index1 = usize::from(str1.starts_with('_'));
        let start_index2 = usize::from(str2.starts_with('_'));

        // Check mnemonics are matching
        let (Some(family1), Some(family2)) =
            (str1.get(start_index1..start_index1 + 2), str2.get(start_index2..start_index2 + 2))
        else {
            return false;
        };
        if family1 != family2 {
            return false;
        }

        // Check offset
        let diff = (offset2.get_signed_value() - offset1.get_signed_value()).abs();
        if (str1.ends_with("wl") || str1.ends_with("wr")) && diff != 3 {
            return false;
        } else if (str1.ends_with("dl") || str1.ends_with("dr")) && diff != 7 {
            return false;
        }

        // Check base and destination registers
        base1 == base2 && (dest1 == dest2 || self.alternate_reg.as_ref() == Some(dest2))
    }

    /// `getPairInstruction`: `current` if it pairs with `start`.
    fn get_pair_instruction(&self, start: &DisassembledInstruction, current: &DisassembledInstruction) -> bool {
        let Some((dest1, Some(base1), Some(offset1))) = get_inst_objs(start) else { return false };
        let Some((dest2, Some(base2), Some(offset2))) = get_inst_objs(current) else { return false };
        self.check_pair(&offset1, &offset2, &base1, &base2, &dest1, &dest2, start, current)
    }

    /// `findPair`: given one instruction, finds the corresponding paired instruction among the
    /// next five reached by flow, and adds both to `pair_set`.
    fn find_pair(
        &mut self,
        view: &ListingView<'_>,
        big_endian: bool,
        pair_bit: &RegisterRef,
        pair_set: &mut Vec<(Address, Address)>,
        start: Listed,
    ) {
        let start_address = start.instruction.get_min_address();
        let in_pair_bit = {
            let context = view.program.get_program_context_store();
            let context = context.read().unwrap_or_else(|p| p.into_inner());
            context.get_value(pair_bit, &start_address, false) == Some(1)
        };
        if in_pair_bit {
            return;
        }

        // Search for a paired instruction, for 5 instructions in fallthru, or jump flow
        self.alternate_reg = None;
        let mut current = Listed { instruction: start.instruction.clone() };
        for _ in 0..PAIR_SEARCH_DEPTH {
            // Follow through to get the instruction we want to inspect
            let Some(next) = Self::get_next_instruction(view, current) else { return };
            self.check_for_move(&start.instruction, &next.instruction);

            if check_possible_pair_instruction(view.program, view.memory, big_endian, &next.instruction.get_min_address())
                && self.get_pair_instruction(&start.instruction, &next.instruction)
            {
                pair_set.push(get_inst_pair_range(view, &start.instruction));
                pair_set.push(get_inst_pair_range(view, &next.instruction));
                return;
            }
            current = next;
        }
    }

    /// `redoAllPairs`: clear each pair instruction, set `PAIR_INSTRUCTION_FLAG` on it and
    /// disassemble it again.
    fn redo_all_pairs(program: &ProgramDB, pair_bit: &RegisterRef, pair_set: &AddressSet, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
        let mut count = 0u64;
        let total = pair_set.num_address_ranges() as u64;
        if total > NOTIFICATION_INTERVAL {
            monitor.initialize(total as i64);
        }
        for range in pair_set.address_ranges() {
            monitor.check_cancelled()?;
            if total > NOTIFICATION_INTERVAL {
                if count % NOTIFICATION_INTERVAL == 0 {
                    monitor.set_progress(count as i64);
                }
                count += 1;
            }
            let (min, max) = (range.min_address(), range.max_address());
            program.get_listing_store().write().unwrap_or_else(|p| p.into_inner()).clear_code_units(&min, &max);

            // Set bits
            let _ = program
                .get_program_context_store()
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .set_value(pair_bit, &min, &max, Some(1));

            // Disassemble all again
            let mut range_set = AddressSet::new();
            range_set.add_range(&min, &max);
            DisassembleCommand::with_start_set(range_set.clone(), Some(range_set), false).apply(program, monitor);
        }
        Ok(())
    }
}

impl AbstractAnalyzer for MipsPreAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    fn can_analyze(&self, program: &dyn Program) -> bool {
        program
            .as_program_db()
            .is_some_and(|db| db.get_language().processor_name().is_some_and(|name| name == "MIPS"))
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let Some(program) = program.as_program_db() else { return Ok(false) };
        let pair_bit = program
            .get_program_context_store()
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get_register("PAIR_INSTRUCTION_FLAG");
        let Some(pair_bit) = pair_bit else { return Ok(false) };
        let big_endian = program.get_language().is_big_endian();

        // removeUninitializedBlock: no use going through uninitialized or unloaded blocks
        let mut set = AddressSet::from_set(set);
        let memory = program.get_memory();
        {
            let memory = memory.read().unwrap_or_else(|p| p.into_inner());
            for handle in memory.get_block_handles() {
                let block = handle.read().unwrap_or_else(|p| p.into_inner());
                if block.is_initialized() && block.get_start().space().is_loaded_memory_space() {
                    continue;
                }
                set.delete_range(&block.get_start(), &block.get_end());
            }
        }

        let location_count = set.num_addresses() as u64;
        if location_count > NOTIFICATION_INTERVAL {
            monitor.initialize(location_count as i64);
        }

        let mut pair_ranges: Vec<(Address, Address)> = Vec::new();
        let mut pair_set = AddressSet::new();
        {
            let memory = memory.read().unwrap_or_else(|p| p.into_inner());
            let listing = program.get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            let view = ListingView { program, listing: &listing, memory: &*memory };
            let mut count = 0u64;
            for addr in set.addresses(true) {
                monitor.check_cancelled()?;
                if location_count > NOTIFICATION_INTERVAL {
                    if count % NOTIFICATION_INTERVAL == 0 {
                        monitor.set_progress(count as i64);
                    }
                    count += 1;
                }

                if (addr.offset() & 0x3) != 0 {
                    continue;
                }
                if pair_set.contains(&addr) {
                    continue;
                }
                if !check_possible_pair_instruction(program, &*memory, big_endian, &addr) {
                    continue;
                }
                let Some(instruction) = view.at(&addr) else { continue };
                if Self::skip_if_16_or_r6(program, &addr) {
                    continue;
                }
                let before = pair_ranges.len();
                self.find_pair(&view, big_endian, &pair_bit, &mut pair_ranges, instruction);
                for (start, end) in &pair_ranges[before..] {
                    pair_set.add_range(start, end);
                }
            }
        }

        Self::redo_all_pairs(program, &pair_bit, &pair_set, monitor)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, disassemble, program_of_language, run_added, Block};
    use crate::app::services::analyzer::Analyzer;
    use crate::program::model::pcode::OpCode;

    const BASE: i64 = 0x1000;

    /// Little endian MIPS32 code at `BASE`:
    ///
    /// ```text
    /// 0x1000  lwl  v1,0xe5(s8)     ; with the lwr below, an unaligned word load
    /// 0x1004  lwr  v1,0xe2(s8)
    /// 0x1008  swl  v0,0x10(s8)     ; with the swr below, an unaligned word store
    /// 0x100c  nop
    /// 0x1010  swr  v0,0x13(s8)
    /// 0x1014  jr   ra
    /// 0x1018  nop
    /// 0x101c  lwl  a0,0x20(s8)     ; no partner
    /// 0x1020  jr   ra
    /// 0x1024  nop
    /// ```
    fn code() -> Vec<u8> {
        [
            0x8bc3_00e5u32,
            0x9bc3_00e2,
            0xabc2_0010,
            0,
            0xbbc2_0013,
            0x03e0_0008,
            0,
            0x8bc4_0020,
            0x03e0_0008,
            0,
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect()
    }

    fn mips_program(test: &str) -> Option<ProgramDB> {
        let code = code();
        let program = program_of_language(
            test,
            "MIPS:LE:32:default",
            &[Block { name: ".text", start: BASE, bytes: &code, execute: true }],
        )?;
        disassemble(&program, BASE);
        disassemble(&program, BASE + 0x1c);
        Some(program)
    }

    /// The p-code operations of the instruction at `offset`.
    fn pcode_at(program: &ProgramDB, offset: i64) -> Vec<OpCode> {
        let memory = Program::get_memory(program).expect("memory");
        let listing = program.get_listing_store();
        let listing = listing.read().unwrap();
        let id = listing.instruction_at(&at(program, offset)).expect("an instruction");
        let language = program.get_language().clone();
        let instruction = listing
            .to_instruction(id, &*memory, None, SleighLanguage::get_address_factory(&language))
            .expect("an instruction");
        instruction.get_pcode().iter().map(|op| op.get_opcode()).collect()
    }

    /// The flag at `offset` (0 where nothing set it).
    fn pair_flag(program: &ProgramDB, offset: i64) -> i128 {
        let context = program.get_program_context_store();
        let context = context.read().unwrap();
        let register = context.get_register("PAIR_INSTRUCTION_FLAG").unwrap();
        context.get_value(&register, &at(program, offset), false).unwrap_or(0)
    }

    #[test]
    fn it_is_the_instruction_analyzer_that_runs_right_after_block_analysis() {
        let analyzer = MipsPreAnalyzer::new();
        let analyzer: &dyn Analyzer = &analyzer;
        assert_eq!(analyzer.get_name(), "MIPS UnAlligned Instruction Fix");
        assert_eq!(
            analyzer.get_description(),
            "Analyze MIPS Instructions for unaligned load pairs ldl/ldr sdl/sdr lwl/lwr swl/swr."
        );
        assert_eq!(analyzer.get_analysis_type(), AnalyzerType::InstructionAnalyzer);
        // BLOCK_ANALYSIS.after()
        assert_eq!(analyzer.get_priority().priority(), AnalysisPriority::block_analysis().after().priority());
    }

    #[test]
    fn only_a_mips_program_can_be_analyzed() {
        let Some(program) = mips_program("only_a_mips_program_can_be_analyzed") else { return };
        assert!(Analyzer::can_analyze(&MipsPreAnalyzer::new(), &program));
        assert!(Analyzer::get_default_enablement(&MipsPreAnalyzer::new(), &program));
        let Some(x86) = crate::app::plugin::core::analysis::test_support::x86_program(
            "only_a_mips_program_can_be_analyzed",
            &[Block { name: ".text", start: 0x1000, bytes: &[0xc3], execute: true }],
        ) else {
            return;
        };
        assert!(!Analyzer::can_analyze(&MipsPreAnalyzer::new(), &x86));
    }

    #[test]
    fn a_matched_load_pair_becomes_one_load_and_a_no_op() {
        let Some(mut program) = mips_program("a_matched_load_pair_becomes_one_load_and_a_no_op") else { return };
        // alone, each of the pair reads the aligned word around the address and merges its part
        assert!(pcode_at(&program, BASE + 4).contains(&OpCode::IntAnd));
        assert_eq!(pair_flag(&program, BASE), 0);

        assert!(run_added(&mut MipsPreAnalyzer::new(), &mut program, None));

        // little endian: lwl does nothing and lwr does the whole (unaligned) load
        let lwl = pcode_at(&program, BASE);
        assert!(!lwl.contains(&OpCode::Load) && !lwl.contains(&OpCode::IntAnd), "{lwl:?}");
        let lwr = pcode_at(&program, BASE + 4);
        assert!(lwr.contains(&OpCode::Load) && !lwr.contains(&OpCode::IntAnd), "{lwr:?}");
        // the flag is set where the pair is, and the pair is still code
        assert_eq!(pair_flag(&program, BASE), 1);
        assert_eq!(pair_flag(&program, BASE + 4), 1);
    }

    #[test]
    fn a_matched_store_pair_becomes_one_store_and_a_no_op() {
        let Some(mut program) = mips_program("a_matched_store_pair_becomes_one_store_and_a_no_op") else { return };
        assert!(pcode_at(&program, BASE + 0x10).contains(&OpCode::IntAnd));

        assert!(run_added(&mut MipsPreAnalyzer::new(), &mut program, None));

        // the pair is found across the nop between them; swr does the whole store
        let swr = pcode_at(&program, BASE + 0x10);
        assert!(swr.contains(&OpCode::Store) && !swr.contains(&OpCode::IntAnd), "{swr:?}");
        assert_eq!(pair_flag(&program, BASE + 8), 1);
        assert_eq!(pair_flag(&program, BASE + 0x10), 1);
        // the nop between them is untouched
        assert_eq!(pair_flag(&program, BASE + 0xc), 0);
    }

    #[test]
    fn an_instruction_with_no_partner_is_left_alone() {
        let Some(mut program) = mips_program("an_instruction_with_no_partner_is_left_alone") else { return };
        let before = pcode_at(&program, BASE + 0x1c);

        assert!(run_added(&mut MipsPreAnalyzer::new(), &mut program, None));

        assert_eq!(pcode_at(&program, BASE + 0x1c), before);
        assert_eq!(pair_flag(&program, BASE + 0x1c), 0);
    }

    #[test]
    fn code_outside_the_given_set_is_not_looked_at() {
        let Some(mut program) = mips_program("code_outside_the_given_set_is_not_looked_at") else { return };
        let mut set = AddressSet::new();
        set.add_range(&at(&program, BASE + 8), &at(&program, BASE + 0x13));

        assert!(run_added(&mut MipsPreAnalyzer::new(), &mut program, Some(&set)));

        assert_eq!(pair_flag(&program, BASE), 0);
        assert_eq!(pair_flag(&program, BASE + 8), 1);
    }
}
