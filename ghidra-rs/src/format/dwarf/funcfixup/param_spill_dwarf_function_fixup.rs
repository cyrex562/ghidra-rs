//! Port of `ghidra.app.util.bin.format.dwarf.funcfixup.ParamSpillDWARFFunctionFixup`: steals the
//! storage location from parameters that are defined in a function's local variable area,
//! because the storage location isn't the parameter location during the call, but its location
//! after being spilled. A local variable is created at that storage location.

use crate::format::dwarf::dwarf_exception::DWARFException;
use crate::format::dwarf::dwarf_function::DWARFFunction;
use crate::format::dwarf::dwarf_variable::DWARFVariable;
use crate::format::dwarf::funcfixup::dwarf_function_fixup::{DWARFFunctionFixup, FixupContext, PRIORITY_NORMAL_LATE};
use crate::util::classfinder::extension_point::ExtensionPoint;

/// Moves spilled parameters' storage into local variables named `<param>_local`.
pub struct ParamSpillDWARFFunctionFixup;

impl ExtensionPoint for ParamSpillDWARFFunctionFixup {}

impl DWARFFunctionFixup for ParamSpillDWARFFunctionFixup {
    fn priority(&self) -> i32 {
        PRIORITY_NORMAL_LATE
    }

    fn name(&self) -> &'static str {
        "ParamSpillDWARFFunctionFixup"
    }

    fn fixup_dwarf_function(&self, dfunc: &mut DWARFFunction<'_>, context: &FixupContext<'_>) -> Result<(), DWARFException> {
        let mut spills = Vec::new();
        for param in dfunc.params.iter_mut() {
            if !param.is_stack_storage() {
                continue;
            }
            let param_stack_offset = param.get_stack_offset();
            // the function's own locals are looked at after the loop, so a spill is checked
            // against the spills already made
            if is_in_local_var_storage_area(context, param_stack_offset) {
                spills.push((param.clone(), param_stack_offset));
                param.clear_storage();
                param.comment = None;
            }
        }
        for (param, param_stack_offset) in spills {
            if dfunc.get_local_var_by_offset(param_stack_offset).is_none() {
                let param_name = param.name.get_name();
                let mut param_spill = DWARFVariable::from_data_type(
                    param.name.replace_name(&format!("{param_name}_local"), Some(&format!("{param_name}_local"))),
                    param.data_type.clone(),
                );
                param_spill.set_stack_storage(context.prog, param_stack_offset);
                param_spill.comment = param.comment.clone();
                dfunc.local_vars.push(param_spill);
            }
        }
        Ok(())
    }
}

fn is_in_local_var_storage_area(context: &FixupContext<'_>, offset: i64) -> bool {
    let params_have_positive_offset = context.prog.stack_grows_negative();
    (params_have_positive_offset && offset < 0) || (!params_have_positive_offset && offset >= 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fixup_runs_late_and_is_named_for_its_java_class() {
        let fixup = ParamSpillDWARFFunctionFixup;
        assert_eq!(fixup.priority(), PRIORITY_NORMAL_LATE);
        assert_eq!(fixup.name(), "ParamSpillDWARFFunctionFixup");
    }
}
