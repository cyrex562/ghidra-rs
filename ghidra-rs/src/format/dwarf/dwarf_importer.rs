//! Port of `ghidra.app.util.bin.format.dwarf.DWARFImporter`: imports DWARF information into a
//! Ghidra program according to the [`DWARFImportOptions`](super::dwarf_import_options::DWARFImportOptions).
//!
//! `moveTypesIntoSourceFolders` ([`DWARFDataTypeManager::move_types_into_source_folders`](super::dwarf_data_type_manager::DWARFDataTypeManager::move_types_into_source_folders))
//! runs when `organize_types_by_source_file` is set, after the types are imported and before the
//! functions are, as a signature here names its types by category path.
//!
//! # Not ported
//!
//! `addSourceLineInfo` (the program's source map) and the macro
//! enum creation (`DWARFMacroEnumCreator`). `importAllDataTypes` converts every type of the DWARF
//! (in the order of the DIEs, which decides the `.conflict` names of same-named types), and the
//! types a function's signature needs are then found converted; the import writes functions and
//! their signatures only.

use std::sync::Arc;
use std::time::Instant;

use crate::format::dwarf::dwarf_function_importer::DWARFFunctionImporter;
use crate::format::dwarf::dwarf_program::DWARFProgram;
use crate::program::database::program_db::ProgramDB;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// Imports DWARF information into a program. See the module docs.
pub struct DWARFImporter<'p> {
    prog: Arc<DWARFProgram>,
    program: &'p ProgramDB,
}

impl<'p> DWARFImporter<'p> {
    /// `DWARFImporter(DWARFProgram, TaskMonitor)`, importing into the Ghidra `program` the DWARF
    /// was read from.
    pub fn new(prog: Arc<DWARFProgram>, program: &'p ProgramDB) -> Self {
        DWARFImporter { prog, program }
    }

    /// `performImport()`: imports DWARF information according to the import options set;
    /// returns the summary of what was done.
    ///
    /// # Errors
    /// [`CancelledException`] if the monitor is cancelled.
    pub fn perform_import(&self, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
        monitor.set_indeterminate(false);
        let start = Instant::now();
        let import_summary = self.prog.get_import_summary();
        if self.prog.get_import_options().import_data_types {
            self.prog.get_dwarf_dtm().import_all_data_types(&self.prog, monitor)?;
        }
        if self.prog.get_import_options().organize_types_by_source_file {
            // Java moves the types after the functions are imported, as the signatures hold the types
            // themselves; here they name them by path, so the move comes first
            self.prog.get_dwarf_dtm().move_types_into_source_folders(
                self.prog.get_uncategorized_root_dni().get_organizational_category_path(),
                &self.prog.get_root_dni().as_category_path(),
                monitor,
            )?;
        }
        if self.prog.get_import_options().import_funcs {
            let function_start = Instant::now();
            let mut importer = DWARFFunctionImporter::new(Arc::clone(&self.prog), self.program);
            importer.import_functions(monitor)?;
            import_summary.set_funcs_elapsed_ms(function_start.elapsed().as_millis() as u64);
        }
        import_summary.set_total_elapsed_ms(start.elapsed().as_millis() as u64);
        Ok(())
    }
}
