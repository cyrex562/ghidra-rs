//! The decompiler's `DecompilerProgram` seam over real imported programs: for every instruction
//! of the PE (x86-64) and ARM test binaries, the p-code the seam hands the decompiler is the p-code
//! of the instruction's `SleighInstructionPrototype`, after mapping the program model's spaces to the
//! decompiler's.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
use ghidra_rs::decompiler::core::address::VarnodeData;
use ghidra_rs::decompiler::core::arch::{Architecture, DecompilerProgram, InstrPcodeError, ProgramDbDecompilerProgram};
use ghidra_rs::decompiler::core::space::SpaceId;
use ghidra_rs::program::database::mem::memory_map_db::MemoryMapDB;
use ghidra_rs::program::database::program_db::ProgramDB;
use ghidra_rs::program::model::address::AddressFactory;
use ghidra_rs::program::model::lang::sleigh::SleighLanguage;
use ghidra_rs::program::model::listing::FlowOverride;
use ghidra_rs::program::model::listing::{CodeUnit, Instruction};
use ghidra_rs::program::model::pcode::{OpCode as ModelOpCode, PcodeOp, Varnode};
use ghidra_ui_model::program_import::{import_elf, import_pe, AnalysisMode, ImportedProgram};

fn fixture(dir: &str, name: &str) -> PathBuf {
    ghidra_rs::app::decompiler::decomp_interface::deterministic_decompile_limits();
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures").join(dir).join(name)
}

struct Tally {
    instructions: usize,
    unimplemented: usize,
    overridden: usize,
    ops: usize,
}

/// A space's name as the program model spells it (the decompiler's constant space is `const`).
fn model_name(name: &str) -> &str {
    if name == "const" {
        "constant"
    } else {
        name
    }
}

/// Compare a model varnode with the decompiler's, by space *name*, offset and size.
fn same_varnode(arch: &Architecture<'_>, model: &Varnode, raw: &VarnodeData, what: &str) {
    assert_eq!(model_name(arch.spaces().space(raw.space).name()), model.get_address().space().name(), "{what}: space");
    assert_eq!(raw.size as i32, model.get_size(), "{what}: size");
    assert_eq!(raw.offset, model.get_address().addressable_word_offset() as u64, "{what}: offset");
}

fn compare_all(p: &ImportedProgram, block: &str) -> Tally {
    let program: &Arc<ProgramDB> = p.live.as_ref().expect("a live program").program();
    let decomp = ProgramDbDecompilerProgram::new(program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let factory = SleighLanguage::get_address_factory(program.get_language());
    let memory = MemoryMapDB::as_memory(&program.get_memory());
    let text = memory.get_block_by_name(block).unwrap_or_else(|| panic!("no block {block}"));
    let (start, end) = (text.get_start(), text.get_end());

    let listing = program.get_listing_store();
    let listing = listing.read().unwrap();
    let mut tally = Tally { instructions: 0, unimplemented: 0, overridden: 0, ops: 0 };
    let ids: Vec<_> = listing.instructions_in(&start, &end).collect();
    assert!(ids.len() > 50, "only {} instructions in {block}", ids.len());
    for id in ids {
        let dyn_factory: Arc<dyn AddressFactory> = factory.clone();
        let Some(instr) = listing.to_instruction(id, &*memory, None, dyn_factory) else { continue };
        let at = instr.get_min_address();
        let addr = decomp.to_address(&at).expect("a code address");
        assert_eq!(addr.space, arch.default_code_space());
        let expected: Vec<PcodeOp> = instr.get_prototype().get_pcode(&instr, None);
        tally.instructions += 1;
        if instr.get_flow_override() != FlowOverride::None {
            tally.overridden += 1; // the seam applies the override; the prototype's p-code does not
            continue;
        }
        let got = decomp.instruction_pcode(&addr);
        if expected.len() == 1 && expected[0].opcode == ModelOpCode::Unimplemented {
            tally.unimplemented += 1;
            let Err(InstrPcodeError::Unimplemented { length, .. }) = got else { panic!("{at}: expected <unimpl>") };
            assert_eq!(length as i32, instr.get_default_fall_through_offset(), "{at}");
            continue;
        }
        let got = got.unwrap_or_else(|e| panic!("{at}: {e}"));
        assert_eq!(got.length as i32, instr.get_default_fall_through_offset(), "{at}: length");
        assert_eq!(got.ops.len(), expected.len(), "{at}: op count");
        for (i, (raw, model)) in got.ops.iter().zip(&expected).enumerate() {
            let what = format!("{at} op {i} {}", model.get_mnemonic());
            tally.ops += 1;
            assert_eq!(raw.opcode().ordinal() as i32, model.opcode as i32, "{what}: opcode");
            assert_eq!(raw.addr(), addr, "{what}: address");
            match (raw.output(), model.get_output()) {
                (None, None) => {}
                (Some(r), Some(m)) => same_varnode(&arch, m, r, &format!("{what} output")),
                _ => panic!("{what}: output presence"),
            }
            assert_eq!(raw.num_input(), model.get_num_inputs(), "{what}: input count");
            for (slot, (r, m)) in raw.inputs().iter().zip(model.get_inputs()).enumerate() {
                if slot == 0 && matches!(model.opcode, ModelOpCode::Load | ModelOpCode::Store) {
                    // a constant that names the space: the decompiler's index of the model's space
                    let named = factory.get_address_space_by_id(m.get_offset() as i32).expect("space of LOAD/STORE");
                    assert_eq!(r.space, SpaceId::CONSTANT, "{what}: space operand");
                    assert_eq!(model_name(arch.spaces().space(r.space_from_const()).name()), named.name(), "{what}: space operand");
                } else {
                    same_varnode(&arch, m, r, &format!("{what} input {slot}"));
                }
            }
        }
    }
    tally
}

#[test]
fn pe_x86_64_instruction_pcode_matches_the_prototype() {
    let Some(dist) = require_ghidra_distribution("pe_x86_64_instruction_pcode_matches_the_prototype") else { return };
    let p = import_pe(&fixture("pe", "funcs-O0.exe"), &dist, AnalysisMode::Default).unwrap();
    let t = compare_all(&p, ".text");
    eprintln!("PE: {} instructions, {} ops, {} unimplemented, {} with flow overrides", t.instructions, t.ops, t.unimplemented, t.overridden);
    assert!(t.ops > t.instructions);
}

#[test]
fn arm_instruction_pcode_matches_the_prototype() {
    let Some(dist) = require_ghidra_distribution("arm_instruction_pcode_matches_the_prototype") else { return };
    let p = import_elf(&fixture("elf", "funcs-thumb-O0"), &dist, AnalysisMode::Default).unwrap();
    let t = compare_all(&p, ".text");
    eprintln!("ARM: {} instructions, {} ops, {} unimplemented, {} with flow overrides", t.instructions, t.ops, t.unimplemented, t.overridden);
    assert!(t.ops > t.instructions);
}
