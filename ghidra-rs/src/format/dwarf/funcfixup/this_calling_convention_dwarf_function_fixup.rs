//! Port of
//! `ghidra.app.util.bin.format.dwarf.funcfixup.ThisCallingConventionDWARFFunctionFixup`: updates
//! the function's calling convention (if unset) if there is a `this` parameter.

use crate::format::dwarf::dwarf_exception::DWARFException;
use crate::format::dwarf::dwarf_function::DWARFFunction;
use crate::format::dwarf::funcfixup::dwarf_function_fixup::{DWARFFunctionFixup, FixupContext, PRIORITY_NORMAL};
use crate::util::classfinder::extension_point::ExtensionPoint;

/// `Function.THIS_PARAM_NAME`.
const THIS_PARAM_NAME: &str = "this";
/// `CompilerSpec.CALLING_CONVENTION_thiscall`.
const CALLING_CONVENTION_THISCALL: &str = "__thiscall";

/// Gives a function with a `this` parameter the `__thiscall` convention.
pub struct ThisCallingConventionDWARFFunctionFixup;

impl ExtensionPoint for ThisCallingConventionDWARFFunctionFixup {}

impl DWARFFunctionFixup for ThisCallingConventionDWARFFunctionFixup {
    fn priority(&self) -> i32 {
        PRIORITY_NORMAL
    }

    fn name(&self) -> &'static str {
        "ThisCallingConventionDWARFFunctionFixup"
    }

    fn fixup_dwarf_function(&self, dfunc: &mut DWARFFunction<'_>, context: &FixupContext<'_>) -> Result<(), DWARFException> {
        if dfunc.params.is_empty() || dfunc.calling_convention_name.is_some() {
            // if someone else set calling convention, don't override it
            return Ok(());
        }
        let first_param_name = dfunc.params[0].name.clone();
        if dfunc.params[0].is_this {
            if !first_param_name.is_anon() && first_param_name.get_original_name() != Some(THIS_PARAM_NAME) {
                context.prog.log_warning_at(
                    context.program,
                    &dfunc.address,
                    &dfunc.name.get_name(),
                    &format!("Renamed parameter \"{}\" to {THIS_PARAM_NAME}", first_param_name.get_name()),
                );
            }
            dfunc.params[0].name = first_param_name.replace_name(THIS_PARAM_NAME, Some(THIS_PARAM_NAME));
            dfunc.calling_convention_name = Some(CALLING_CONVENTION_THISCALL.to_string());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fixup_is_a_normal_priority_fixup() {
        let fixup = ThisCallingConventionDWARFFunctionFixup;
        assert_eq!(fixup.priority(), PRIORITY_NORMAL);
        assert_eq!(fixup.name(), "ThisCallingConventionDWARFFunctionFixup");
    }
}
