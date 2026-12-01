//! Port of `ghidra.app.util.bin.format.dwarf.funcfixup.ParamNameDWARFFunctionFixup`: ensures that
//! function parameter names are unique and valid.

use crate::format::dwarf::dwarf_exception::DWARFException;
use crate::format::dwarf::dwarf_function::DWARFFunction;
use crate::format::dwarf::funcfixup::dwarf_function_fixup::{DWARFFunctionFixup, FixupContext, PRIORITY_LAST};
use crate::format::dwarf::name_deduper::NameDeduper;
use crate::util::classfinder::extension_point::ExtensionPoint;

/// Renames the parameters and local variables whose names clash.
pub struct ParamNameDWARFFunctionFixup;

impl ExtensionPoint for ParamNameDWARFFunctionFixup {}

impl DWARFFunctionFixup for ParamNameDWARFFunctionFixup {
    fn priority(&self) -> i32 {
        PRIORITY_LAST
    }

    fn name(&self) -> &'static str {
        "ParamNameDWARFFunctionFixup"
    }

    fn fixup_dwarf_function(&self, dfunc: &mut DWARFFunction<'_>, context: &FixupContext<'_>) -> Result<(), DWARFException> {
        // Fix any dups among the parameters, to-be-added-local vars, and already present local vars
        let mut name_deduper = NameDeduper::new();
        name_deduper.add_reserved_names(dfunc.get_all_param_names());
        name_deduper.add_reserved_names(dfunc.get_all_local_variable_names());
        name_deduper.add_used_names(dfunc.get_non_param_symbol_names(context.program));

        for param in dfunc.params.iter_mut() {
            if let Some(new_name) = name_deduper.get_unique_name(Some(&param.name.get_name())) {
                param.name = param.name.replace_name(&new_name, param.name.get_original_name());
            }
        }
        for local_var in dfunc.local_vars.iter_mut() {
            if let Some(new_name) = name_deduper.get_unique_name(Some(&local_var.name.get_name())) {
                local_var.name = local_var.name.replace_name(&new_name, local_var.name.get_original_name());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fixup_runs_near_last() {
        let fixup = ParamNameDWARFFunctionFixup;
        assert_eq!(fixup.priority(), PRIORITY_LAST);
        assert_eq!(fixup.name(), "ParamNameDWARFFunctionFixup");
    }
}
