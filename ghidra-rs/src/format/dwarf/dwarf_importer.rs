//! Port of `ghidra.app.util.bin.format.dwarf.DWARFImporter`: imports DWARF information into a
//! Ghidra program according to the [`DWARFImportOptions`](super::dwarf_import_options::DWARFImportOptions).
//!
//! # Not ported
//!
//! `importAllDataTypes` (committing every DWARF type to the program's data type manager) and
//! `moveTypesIntoSourceFolders`, `addSourceLineInfo` (the program's source map) and the macro
//! enum creation (`DWARFMacroEnumCreator`). The types a function's signature needs are converted
//! as the function is imported; the import writes functions and their signatures only.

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
