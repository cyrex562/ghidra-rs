//! Port of `ghidra.app.util.bin.format.dwarf.funcfixup.SanityCheckDWARFFunctionFixup`: checks for
//! errors and prevents probable bad function info from being locked in.

use crate::format::dwarf::dwarf_exception::DWARFException;
use crate::format::dwarf::dwarf_function::DWARFFunction;
use crate::format::dwarf::funcfixup::dwarf_function_fixup::{DWARFFunctionFixup, FixupContext, PRIORITY_NORMAL_LATE};
use crate::util::classfinder::extension_point::ExtensionPoint;

/// Gives up on a function with no parameters whose local variables had problems.
pub struct SanityCheckDWARFFunctionFixup;

impl ExtensionPoint for SanityCheckDWARFFunctionFixup {}

impl DWARFFunctionFixup for SanityCheckDWARFFunctionFixup {
    fn priority(&self) -> i32 {
        PRIORITY_NORMAL_LATE
    }

    fn name(&self) -> &'static str {
        "SanityCheckDWARFFunctionFixup"
    }

    fn fixup_dwarf_function(&self, dfunc: &mut DWARFFunction<'_>, context: &FixupContext<'_>) -> Result<(), DWARFException> {
        // if there were no defined parameters and we had problems decoding local variables,
        // don't force the method to have an empty param signature because there are other
        // issues afoot.
        if dfunc.params.is_empty() && dfunc.local_var_errors {
            context.prog.log_warning_at(
                context.program,
                &dfunc.address,
                &dfunc.name.get_name(),
                "Inconsistent function signature information, leaving undefined",
            );
            return Err(DWARFException::with_message("Failed sanity check"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fixup_is_a_late_normal_fixup() {
        let fixup = SanityCheckDWARFFunctionFixup;
        assert_eq!(fixup.priority(), PRIORITY_NORMAL_LATE);
        assert_eq!(fixup.name(), "SanityCheckDWARFFunctionFixup");
    }
}
