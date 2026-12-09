//! Port of `ghidra.app.cmd.function.FunctionPurgeAnalysisCmd`: finds the stack purge of the
//! functions of 32-bit (or smaller) x86 programs, from the `RET imm16` that ends them, and so
//! tells a callee-cleaned (`__stdcall`) function from a caller-cleaned (`__cdecl`) one.
//!
//! For each function whose entry point is in the set and whose purge is not yet known (`-1`, or
//! beyond `+-128` bytes), the command looks in the function body for a terminal instruction: a
//! `RET` or `RETF`, else a terminal `CALL` (a call whose return is overridden). A `RET`'s purge is
//! its first scalar operand (none: 0); a terminal call takes the purge of the function it calls,
//! unless that function does not return. For 16-bit (segmented) x86 the function's calling
//! convention is also set to the near/far, `__cdecl`/`__stdcall` model that fits the return
//! opcode.
//!
//! # Divergences
//!
//! * Java reports progress by subtracting an address range from the set for each function; the
//!   progress here is the count of functions visited.
//! * `getFunctions(entryPoints, true)` is the functions with an entry point in the set, taken
//!   from the function store's entry-point order.

use crate::app::cmd::function::create_function_cmd::get_function_body;
use crate::app::plugin::core::analysis::scalar_operand_analyzer::{memory_of, with_instruction};
use crate::framework::cmd::background_command::{BackgroundCommand, BackgroundCommandBase};
use crate::program::database::function::FunctionId;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::lang::language::Language as _;
use crate::program::model::lang::{CompilerSpec, PrototypeModel, UNKNOWN_EXTRAPOP};
use crate::program::model::listing::function::UNKNOWN_STACK_DEPTH_CHANGE;
use crate::program::model::mem::Memory;
use crate::program::model::symbol::{Reference, SourceType};
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;
use std::sync::Arc;

/// `STDCALL_FAR`.
const STDCALL_FAR: usize = 0;
/// `CDECL_FAR`.
const CDECL_FAR: usize = 1;
/// `STDCALL_NEAR`.
const STDCALL_NEAR: usize = 2;
/// `CDECL_NEAR`.
const CDECL_NEAR: usize = 3;

/// The number of instructions `findPurgeInstruction` looks through.
const MAX_INSTRUCTIONS: i32 = 2048;

/// What the command asks of a terminating instruction.
struct PurgeInstruction {
    address: Address,
    is_call: bool,
    /// The first scalar operand, signed (`getScalar(0)`).
    scalar: Option<i64>,
}

/// The command. Port of `FunctionPurgeAnalysisCmd`.
pub struct FunctionPurgeAnalysisCmd {
    base: BackgroundCommandBase,
    entry_points: AddressSet,
}

impl FunctionPurgeAnalysisCmd {
    /// `FunctionPurgeAnalysisCmd(AddressSetView)`: `entries` indicates the entry points of the
    /// functions whose purge is to be analyzed.
    pub fn new(entries: &dyn AddressSetView) -> Self {
        FunctionPurgeAnalysisCmd {
            base: BackgroundCommandBase::new("Compute Function Purge", true, true, false),
            entry_points: AddressSet::from_set(entries),
        }
    }

    /// The command's status message.
    pub fn status_msg(&self) -> Option<&str> {
        self.base.get_status_msg()
    }

    /// `applyTo(Program, TaskMonitor)`: false for a program that is not 32-bit or smaller x86,
    /// and when cancelled.
    pub fn apply(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> bool {
        let language = program.get_language();
        let default_space = language.get_default_space();
        if default_space.size() > 32 || language.processor_name().as_deref() != Some("x86") {
            return false;
        }
        // For 16-bit x86, prepare to establish near/far calling convention models
        let segmented = {
            let segmented_space = language.get_segmented_space();
            !segmented_space.is_empty() && segmented_space == default_space.name()
        };
        let near_far_models = if segmented { self.setup_near_far_models(program) } else { None };

        let entries = function_entries_in(program, &self.entry_points);
        monitor.initialize(entries.len() as i64);
        monitor.set_progress(0);
        for (done, entry) in entries.iter().enumerate() {
            if monitor.is_cancelled() {
                break;
            }
            monitor.set_progress(done as i64);
            let id = {
                let functions = program.get_function_store();
                let functions = functions.read().unwrap_or_else(|p| p.into_inner());
                match functions.function_at(entry) {
                    Some(record) => record.id(),
                    None => continue,
                }
            };
            monitor.set_message(&format!("Purge {}", function_name(program, id)));
            // a cancelled function leaves the loop's own check to stop the command
            let _ = self.analyze_function(program, id, near_far_models.as_ref(), monitor);
        }
        if monitor.is_cancelled() {
            self.base.set_status_msg("Function Purge analysis cancelled");
            return false;
        }
        true
    }

    /// `setupNearFarModels`: for x86 16-bit, finds the models stdcallnear, stdcallfar, cdeclnear
    /// and cdeclfar of the compiler spec, so they can be applied when the purge is set.
    fn setup_near_far_models(&mut self, program: &ProgramDB) -> Option<[Option<Arc<PrototypeModel>>; 4]> {
        let mut models: [Option<Arc<PrototypeModel>>; 4] = [None, None, None, None];
        let mut count_models = 0;
        let spec = program.basic_compiler_spec()?;
        for model in spec.get_calling_conventions() {
            if model.is_merged() {
                continue;
            }
            let pos = if model.get_stackshift() == 4 {
                match model.get_extrapop() {
                    UNKNOWN_EXTRAPOP => Some(STDCALL_FAR),
                    4 => Some(CDECL_FAR),
                    _ => None,
                }
            } else if model.get_stackshift() == 2 {
                match model.get_extrapop() {
                    UNKNOWN_EXTRAPOP => Some(STDCALL_NEAR),
                    2 => Some(CDECL_NEAR),
                    _ => None,
                }
            } else {
                None
            };
            if let Some(pos) = pos {
                if models[pos].is_none() {
                    models[pos] = Some(model);
                    count_models += 1;
                }
            }
        }
        if count_models < 4 {
            self.base.set_status_msg("FunctionPurgeAnalysis is missing full range of near/far prototype models");
        }
        Some(models)
    }

    /// `analyzeFunction`: finds the function's purge instruction and sets the purge it encodes.
    fn analyze_function(
        &self,
        program: &ProgramDB,
        id: FunctionId,
        near_far_models: Option<&[Option<Arc<PrototypeModel>>; 4]>,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        let mut purge = {
            let functions = program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            functions.stack_purge_size(id).unwrap_or(UNKNOWN_STACK_DEPTH_CHANGE)
        };
        if purge == -1 || purge > 128 || purge < -128 {
            let Some(purge_instruction) = self.locate_purge_instruction(program, id, monitor)? else { return Ok(()) };
            purge = self.get_purge_value(program, &purge_instruction);
            // if couldn't find it, don't set it!
            if purge != -1 {
                let functions = program.get_function_store();
                functions.write().unwrap_or_else(|p| p.into_inner()).set_stack_purge_size(id, purge);
            }
            self.set_prototype_model(program, id, &purge_instruction, near_far_models);
        }
        Ok(())
    }

    /// `setPrototypeModel`: for 16-bit x86, the model matching the opcode of the return.
    fn set_prototype_model(
        &self,
        program: &ProgramDB,
        id: FunctionId,
        purge_instruction: &PurgeInstruction,
        near_far_models: Option<&[Option<Arc<PrototypeModel>>; 4]>,
    ) {
        let Some(near_far_models) = near_far_models else { return };
        if purge_instruction.is_call {
            return;
        }
        let functions = program.get_function_store();
        let mut functions = functions.write().unwrap_or_else(|p| p.into_inner());
        if functions.signature_source(id) != SourceType::Default {
            return;
        }
        let mut first = [0u8; 1];
        if memory_of(program).get_bytes(&purge_instruction.address, &mut first) != 1 {
            return;
        }
        let model = match first[0] {
            0xc3 => &near_far_models[CDECL_NEAR],
            0xcb => &near_far_models[CDECL_FAR],
            0xc2 => &near_far_models[STDCALL_NEAR],
            0xca => &near_far_models[STDCALL_FAR],
            _ => return,
        };
        if let Some(name) = model.as_ref().and_then(|m| m.get_name()) {
            functions.set_calling_convention(id, Some(&name));
        }
    }

    /// `locatePurgeInstruction`: the function body's purge instruction, else, in case the body
    /// is wrong, the one of the body computed from the flow.
    fn locate_purge_instruction(
        &self,
        program: &ProgramDB,
        id: FunctionId,
        monitor: &dyn TaskMonitor,
    ) -> Result<Option<PurgeInstruction>, CancelledException> {
        let (body, entry) = {
            let functions = program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            let Some(record) = functions.function(id) else { return Ok(None) };
            (record.body().clone(), record.entry().clone())
        };
        if let Some(found) = find_purge_instruction(program, &body) {
            return Ok(Some(found));
        }
        // look harder, maybe something wrong with body, compute with flow
        monitor.check_cancelled()?;
        let body = get_function_body(program, &entry, false, monitor);
        Ok(find_purge_instruction(program, &body))
    }

    /// `getPurgeValue`: the purge encoded in a terminating instruction (`-1`: none found).
    fn get_purge_value(&self, program: &ProgramDB, instr: &PurgeInstruction) -> i32 {
        if instr.is_call {
            // is an override call-return, terminal/call: find a reference to a function, and take
            // its purge
            let references = program.references_from(&instr.address);
            for reference in references {
                if !reference.reference_type().is_flow() {
                    continue;
                }
                let functions = program.get_function_store();
                let functions = functions.read().unwrap_or_else(|p| p.into_inner());
                if let Some(record) = functions.function_at(&reference.to_address()) {
                    // don't take the purge of a non-returning function
                    if !functions.has_no_return(record.id()) {
                        return functions.stack_purge_size(record.id()).unwrap_or(UNKNOWN_STACK_DEPTH_CHANGE);
                    }
                }
            }
            -1
        } else {
            // x86 has a scalar operand to purge value from the stack
            instr.scalar.unwrap_or(0) as i32
        }
    }
}

impl BackgroundCommand<ProgramDB> for FunctionPurgeAnalysisCmd {
    fn base(&self) -> &BackgroundCommandBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut BackgroundCommandBase {
        &mut self.base
    }

    fn apply_to(&mut self, obj: &mut ProgramDB, monitor: &dyn TaskMonitor) -> bool {
        self.apply(obj, monitor)
    }
}

/// The functions with an entry point in `set`, in entry-point order.
fn function_entries_in(program: &ProgramDB, set: &dyn AddressSetView) -> Vec<Address> {
    let functions = program.get_function_store();
    let functions = functions.read().unwrap_or_else(|p| p.into_inner());
    let mut entries = Vec::new();
    let mut ranges = set.address_ranges();
    while let Some(range) = ranges.next() {
        let last = range.max_address();
        entries.extend(
            functions.functions_at_or_after(range.min_address()).take_while(|f| f.entry() <= last).map(|f| f.entry().clone()),
        );
    }
    entries
}

/// The name of function `id`.
fn function_name(program: &ProgramDB, id: FunctionId) -> String {
    let functions = program.get_function_store();
    let functions = functions.read().unwrap_or_else(|p| p.into_inner());
    let externals = program.get_external_store();
    let externals = externals.read().unwrap_or_else(|p| p.into_inner());
    let symbols = program.get_symbol_table();
    let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
    functions.function_name(id, &symbols, &externals).unwrap_or_default()
}

/// `findPurgeInstruction`: a terminating instruction of `body` with a purge encoded in it. A
/// `RET` is preferred; a terminating `CALL` is the last resort. Only the first 2048 instructions
/// are looked at.
fn find_purge_instruction(program: &ProgramDB, body: &dyn AddressSetView) -> Option<PurgeInstruction> {
    let mut count = MAX_INSTRUCTIONS;
    let mut backup_purge: Option<PurgeInstruction> = None;
    let mut ranges = body.address_ranges();
    while let Some(range) = ranges.next() {
        let ids: Vec<_> = {
            let listing = program.get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            listing.instructions_in(range.min_address(), range.max_address()).collect()
        };
        for id in ids {
            if count <= 0 {
                return backup_purge;
            }
            count -= 1;
            let (address, flow, mnemonic, scalar) = with_instruction(program, id, |view| {
                (view.record().address().clone(), view.flow_type(), view.mnemonic().to_lowercase(), view.scalar(0))
            });
            if flow.is_terminal() {
                if mnemonic == "ret" || mnemonic == "retf" {
                    // x86 has a scalar operand to purge value from the stack
                    return Some(PurgeInstruction { address, is_call: false, scalar: scalar.map(|s| s.get_signed_value()) });
                } else if flow.is_call() {
                    // use as last resort, if we can't find RET
                    backup_purge = Some(PurgeInstruction { address, is_call: true, scalar: None });
                }
            }
        }
    }
    backup_purge
}

#[cfg(test)]
mod tests;
