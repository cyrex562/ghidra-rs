//! Port of `ghidra.app.util.bin.format.dwarf.funcfixup.OutputParamCheckDWARFFunctionFixup`:
//! complains about function parameters that are marked as 'output' and don't have storage
//! locations.

use crate::format::dwarf::dwarf_exception::DWARFException;
use crate::format::dwarf::dwarf_function::DWARFFunction;
use crate::format::dwarf::funcfixup::dwarf_function_fixup::{DWARFFunctionFixup, FixupContext, PRIORITY_NORMAL_LATE};
use crate::util::classfinder::extension_point::ExtensionPoint;

/// Warns about output parameters that nothing else has given storage.
pub struct OutputParamCheckDWARFFunctionFixup;

impl ExtensionPoint for OutputParamCheckDWARFFunctionFixup {}

impl DWARFFunctionFixup for OutputParamCheckDWARFFunctionFixup {
    fn priority(&self) -> i32 {
        PRIORITY_NORMAL_LATE
    }

    fn name(&self) -> &'static str {
        "OutputParamCheckDWARFFunctionFixup"
    }

    fn fixup_dwarf_function(&self, dfunc: &mut DWARFFunction<'_>, context: &FixupContext<'_>) -> Result<(), DWARFException> {
        // Complain about parameters that are marked as 'output' that haven't been handled by some
        // other fixup, as we don't know what to do with them.
        for dvar in &dfunc.params {
            if dvar.is_output_parameter && dvar.is_missing_storage() {
                context.prog.log_warning_at(
                    context.program,
                    &dfunc.address,
                    &dfunc.name.get_name(),
                    &format!("Unsupported output parameter {}", dvar.name.get_name()),
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fixup_is_a_late_normal_fixup() {
        let fixup = OutputParamCheckDWARFFunctionFixup;
        assert_eq!(fixup.priority(), PRIORITY_NORMAL_LATE);
        assert_eq!(fixup.name(), "OutputParamCheckDWARFFunctionFixup");
    }
}
