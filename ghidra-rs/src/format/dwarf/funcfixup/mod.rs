//! The DWARF function fixups: add-in logic that fixes/modifies/tweaks DWARF functions before they
//! are written to the Ghidra program. See [`dwarf_function_fixup`].

pub mod dwarf_function_fixup;
pub mod output_param_check_dwarf_function_fixup;
pub mod param_name_dwarf_function_fixup;
pub mod param_spill_dwarf_function_fixup;
pub mod sanity_check_dwarf_function_fixup;
pub mod storage_verification_dwarf_function_fixup;
pub mod this_calling_convention_dwarf_function_fixup;

use crate::format::dwarf::dwarf_function::{CommitMode, DWARFFunction};
use crate::format::dwarf::dwarf_program::DWARFProgram;
use crate::format::dwarf::funcfixup::dwarf_function_fixup::{find_fixups, FixupContext};
use crate::program::database::program_db::ProgramDB;

/// `DWARFFunction.runFixups()`: runs all the fixups over the function, in priority order. A fixup
/// that gives up makes the function's signature commit mode `Skip`, which ends the run.
pub fn run_fixups(dfunc: &mut DWARFFunction<'_>, prog: &DWARFProgram, program: &ProgramDB) {
    let context = FixupContext { prog, program };
    for fixup in find_fixups() {
        if fixup.fixup_dwarf_function(dfunc, &context).is_err() {
            dfunc.signature_commit_mode = CommitMode::Skip;
        }
        if dfunc.signature_commit_mode == CommitMode::Skip {
            break;
        }
    }
}
