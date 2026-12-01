//! Port of `ghidra.app.util.bin.format.dwarf.funcfixup.DWARFFunctionFixup`: add-in logic to
//! fix/modify/tweak DWARF functions before they are written to the Ghidra program.
//!
//! Java finds the fixups with a `ClassSearcher` scan and orders them by the priority in their
//! `@ExtensionPointProperties` (higher numbers run earlier); the fixups of the crate are listed
//! by [`find_fixups`], in that order, and each reports its priority through
//! [`DWARFFunctionFixup::priority`].

use crate::format::dwarf::dwarf_exception::DWARFException;
use crate::format::dwarf::dwarf_function::DWARFFunction;
use crate::format::dwarf::dwarf_program::DWARFProgram;
use crate::format::dwarf::funcfixup::output_param_check_dwarf_function_fixup::OutputParamCheckDWARFFunctionFixup;
use crate::format::dwarf::funcfixup::param_name_dwarf_function_fixup::ParamNameDWARFFunctionFixup;
use crate::format::dwarf::funcfixup::param_spill_dwarf_function_fixup::ParamSpillDWARFFunctionFixup;
use crate::format::dwarf::funcfixup::sanity_check_dwarf_function_fixup::SanityCheckDWARFFunctionFixup;
use crate::format::dwarf::funcfixup::storage_verification_dwarf_function_fixup::StorageVerificationDWARFFunctionFixup;
use crate::format::dwarf::funcfixup::this_calling_convention_dwarf_function_fixup::ThisCallingConventionDWARFFunctionFixup;
use crate::program::database::program_db::ProgramDB;
use crate::util::classfinder::extension_point::ExtensionPoint;

/// Priority constant for normal early fixups.
pub const PRIORITY_NORMAL_EARLY: i32 = 4000;
/// Priority constant for normal fixups.
pub const PRIORITY_NORMAL: i32 = 3000;
/// Priority constant for normal late fixups.
pub const PRIORITY_NORMAL_LATE: i32 = 2000;
/// Priority constant for last fixups.
pub const PRIORITY_LAST: i32 = 1000;

/// What a fixup may look at besides the function: the DWARF program and the Ghidra program the
/// function is being written to (Java's fixups reach them through `dfunc.getProgram()`).
pub struct FixupContext<'c> {
    /// The DWARF program the function was read from.
    pub prog: &'c DWARFProgram,
    /// The Ghidra program.
    pub program: &'c ProgramDB,
}

/// Interface for add-in logic to fix/modify/tweak DWARF functions before they are written to the
/// Ghidra program.
///
/// New instances are not shared between programs or analysis sessions, but will be re-used to
/// handle the various functions found in a single binary.
pub trait DWARFFunctionFixup: ExtensionPoint + Send + Sync {
    /// The fixup's `@ExtensionPointProperties` priority: higher numbers run earlier.
    fn priority(&self) -> i32;

    /// The fixup's class name, which orders fixups of the same priority.
    fn name(&self) -> &'static str;

    /// Called before a [`DWARFFunction`] is used to create a Ghidra function.
    ///
    /// If processing of the function should terminate (and the function be skipped), return a
    /// [`DWARFException`].
    ///
    /// # Errors
    /// A [`DWARFException`] if the function cannot be fixed.
    fn fixup_dwarf_function(&self, dfunc: &mut DWARFFunction<'_>, context: &FixupContext<'_>) -> Result<(), DWARFException>;
}

/// The current fixups, in the order they run (`DWARFFunctionFixup.findFixups()`): by descending
/// priority, and by name among equals.
pub fn find_fixups() -> Vec<Box<dyn DWARFFunctionFixup>> {
    let mut fixups: Vec<Box<dyn DWARFFunctionFixup>> = vec![
        Box::new(ThisCallingConventionDWARFFunctionFixup),
        Box::new(OutputParamCheckDWARFFunctionFixup),
        Box::new(ParamSpillDWARFFunctionFixup),
        Box::new(SanityCheckDWARFFunctionFixup),
        Box::new(ParamNameDWARFFunctionFixup),
        Box::new(StorageVerificationDWARFFunctionFixup),
    ];
    fixups.sort_by(|a, b| b.priority().cmp(&a.priority()).then_with(|| a.name().cmp(b.name())));
    fixups
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priority_constants_have_expected_values() {
        assert_eq!(PRIORITY_NORMAL_EARLY, 4000);
        assert_eq!(PRIORITY_NORMAL, 3000);
        assert_eq!(PRIORITY_NORMAL_LATE, 2000);
        assert_eq!(PRIORITY_LAST, 1000);
    }

    #[test]
    fn the_fixups_run_by_descending_priority() {
        let fixups = find_fixups();
        assert_eq!(
            fixups.iter().map(|f| f.name()).collect::<Vec<_>>(),
            vec![
                "ThisCallingConventionDWARFFunctionFixup",
                "OutputParamCheckDWARFFunctionFixup",
                "ParamSpillDWARFFunctionFixup",
                "SanityCheckDWARFFunctionFixup",
                "ParamNameDWARFFunctionFixup",
                "StorageVerificationDWARFFunctionFixup",
            ]
        );
        let priorities: Vec<i32> = fixups.iter().map(|f| f.priority()).collect();
        assert!(priorities.windows(2).all(|w| w[0] >= w[1]), "{priorities:?}");
        assert_eq!(priorities[0], PRIORITY_NORMAL);
        assert_eq!(*priorities.last().unwrap(), PRIORITY_LAST - 1);
    }
}
