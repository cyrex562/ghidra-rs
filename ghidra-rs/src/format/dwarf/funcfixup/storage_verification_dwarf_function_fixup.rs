//! Port of `ghidra.app.util.bin.format.dwarf.funcfixup.StorageVerificationDWARFFunctionFixup`:
//! downgrades the function's signature commit mode to FORMAL-param-info-only if there are problems
//! with param storage info.
//!
//! Does not check the function's return value storage as that typically won't have information
//! because DWARF does not specify that.

use crate::format::dwarf::dwarf_exception::DWARFException;
use crate::format::dwarf::dwarf_function::{CommitMode, DWARFFunction};
use crate::format::dwarf::funcfixup::dwarf_function_fixup::{DWARFFunctionFixup, FixupContext, PRIORITY_LAST};
use crate::util::classfinder::extension_point::ExtensionPoint;

/// Falls back to formal parameter information when the storage is unusable.
pub struct StorageVerificationDWARFFunctionFixup;

impl ExtensionPoint for StorageVerificationDWARFFunctionFixup {}

impl DWARFFunctionFixup for StorageVerificationDWARFFunctionFixup {
    fn priority(&self) -> i32 {
        PRIORITY_LAST - 1
    }

    fn name(&self) -> &'static str {
        "StorageVerificationDWARFFunctionFixup"
    }

    fn fixup_dwarf_function(&self, dfunc: &mut DWARFFunction<'_>, context: &FixupContext<'_>) -> Result<(), DWARFException> {
        if dfunc.signature_commit_mode == CommitMode::NoParams {
            // storage will already be ignored
            return Ok(());
        }

        let reg_mappings = context.prog.get_register_mappings();
        let ignore_storage = context.prog.get_import_options().ignore_param_storage
            || reg_mappings.is_some_and(|m| m.is_use_formal_parameter_storage());
        let is_empty_signature = dfunc.params.is_empty() && dfunc.retval.is_missing_storage();
        if reg_mappings.is_none() || ignore_storage || is_empty_signature {
            dfunc.signature_commit_mode = CommitMode::Formal;
            return Ok(());
        }

        let mut storage_is_good = true;
        for param in &dfunc.params {
            if param.is_missing_storage() && !param.is_zero_byte() {
                storage_is_good = false;
                break;
            }
            // downgrade to formal if the location info for the param starts somewhere inside the
            // function instead of at the entry point
            if !param.is_location_valid_on_entry() {
                storage_is_good = false;
                break;
            }
        }
        if !storage_is_good {
            dfunc.signature_commit_mode = CommitMode::Formal;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fixup_runs_last_of_all() {
        let fixup = StorageVerificationDWARFFunctionFixup;
        assert_eq!(fixup.priority(), PRIORITY_LAST - 1);
        assert_eq!(fixup.name(), "StorageVerificationDWARFFunctionFixup");
    }
}
