//! Port of `ghidra.app.util.bin.format.dwarf.DWARFImportSummary`: information about what actions
//! were performed during a DWARF import.
//!
//! # Rust shape
//!
//! Java's package-access fields are incremented in place by many collaborators that hold the
//! summary by shared reference. Here the counters and sets live behind one [`Mutex`], and each
//! field has a small mutator/getter; the four fields Java makes public keep their
//! `increment_*`/`get_*` pair.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};

use crate::format::dwarf::dwarf_source_language::DWARFSourceLanguage;
use crate::format::dwarf::expression::dwarf_expression::DWARFExpression;
use crate::format::seam_stubs::DWARFCompilationUnit;
use crate::util::msg::Msg;

const ORIGINATOR: &str = "DWARFImportSummary";

#[derive(Debug, Default)]
struct SummaryData {
    data_type_elapsed_ms: u64,
    funcs_elapsed_ms: u64,
    macro_elapsed_ms: u64,
    total_elapsed_ms: u64,
    data_types_added: i32,
    funcs_added: i32,
    funcs_updated: i32,
    func_signatures_added: i32,
    global_vars_added: i32,
    relocation_error_var_defs: HashSet<String>,
    expr_read_error: i32,
    type_remappings: HashSet<String>,
    param_zero_len_data_type: i32,
    bad_source_file_count: i32,
    num_enums_created: i32,
    tombstoned_source_line_entry_skipped_count: i32,
    dwarf_vers: BTreeSet<i32>,
    comp_unit_count: i32,
    die_count: i32,
    comp_dirs: BTreeSet<String>,
    comp_names: Vec<String>,
    producers: BTreeSet<String>,
    source_langs: BTreeSet<String>,
    failed_expressions: HashMap<DWARFExpression, i32>,
}

/// Information about what actions were performed during a DWARF import. See the module docs.
#[derive(Debug, Default)]
pub struct DWARFImportSummary {
    data: Mutex<SummaryData>,
}

macro_rules! counter {
    ($($field:ident, $incr:ident, $get:ident, $set:ident;)*) => {
        $(
            #[doc = concat!("Adds one to `", stringify!($field), "`.")]
            pub fn $incr(&self) {
                self.lock().$field += 1;
            }

            #[doc = concat!("The value of `", stringify!($field), "`.")]
            pub fn $get(&self) -> i32 {
                self.lock().$field
            }

            #[doc = concat!("Sets `", stringify!($field), "`.")]
            pub fn $set(&self, value: i32) {
                self.lock().$field = value;
            }
        )*
    };
}

impl DWARFImportSummary {
    /// A summary with nothing recorded.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, SummaryData> {
        self.data.lock().unwrap_or_else(|p| p.into_inner())
    }

    counter! {
        data_types_added, increment_data_types_added, get_data_types_added, set_data_types_added;
        funcs_added, increment_funcs_added, get_funcs_added, set_funcs_added;
        funcs_updated, increment_funcs_updated, get_funcs_updated, set_funcs_updated;
        func_signatures_added, increment_func_signatures_added, get_func_signatures_added, set_func_signatures_added;
        global_vars_added, increment_global_vars_added, get_global_vars_added, set_global_vars_added;
        expr_read_error, increment_expr_read_error, get_expr_read_error, set_expr_read_error;
        param_zero_len_data_type, increment_param_zero_len_data_type, get_param_zero_len_data_type, set_param_zero_len_data_type;
        bad_source_file_count, increment_bad_source_file_count, get_bad_source_file_count, set_bad_source_file_count;
        num_enums_created, increment_num_enums_created, get_num_enums_created, set_num_enums_created;
        tombstoned_source_line_entry_skipped_count, increment_tombstoned_source_line_entry_skipped_count,
            get_tombstoned_source_line_entry_skipped_count, set_tombstoned_source_line_entry_skipped_count;
        comp_unit_count, increment_comp_unit_count, get_comp_unit_count, set_comp_unit_count;
        die_count, increment_die_count, get_die_count, set_die_count;
    }

    /// Records the milliseconds the data type import took.
    pub fn set_data_type_elapsed_ms(&self, ms: u64) {
        self.lock().data_type_elapsed_ms = ms;
    }

    /// Records the milliseconds the function and symbol import took.
    pub fn set_funcs_elapsed_ms(&self, ms: u64) {
        self.lock().funcs_elapsed_ms = ms;
    }

    /// Records the milliseconds the macro enum import took.
    pub fn set_macro_elapsed_ms(&self, ms: u64) {
        self.lock().macro_elapsed_ms = ms;
    }

    /// Records the milliseconds the whole import took.
    pub fn set_total_elapsed_ms(&self, ms: u64) {
        self.lock().total_elapsed_ms = ms;
    }

    /// Records a DWARF version found in a compilation unit.
    pub fn add_dwarf_version(&self, version: i32) {
        self.lock().dwarf_vers.insert(version);
    }

    /// Records a data type whose meaning changed between compilation units (`typeRemappings`).
    pub fn add_type_remapping(&self, description: String) {
        self.lock().type_remappings.insert(description);
    }

    /// Records a static variable whose location was missing (`relocationErrorVarDefs`).
    pub fn add_relocation_error_var_def(&self, description: String) {
        self.lock().relocation_error_var_defs.insert(description);
    }

    /// `addCompunitInfo(List<DWARFCompilationUnit>)`: the compile directories, names, producers
    /// and source languages of the units.
    pub fn add_compunit_info(&self, comp_units: &[&dyn DWARFCompilationUnit]) {
        let mut data = self.lock();
        for cu in comp_units {
            if let Some(dir) = cu.get_compile_directory().filter(|d| !d.trim().is_empty()) {
                data.comp_dirs.insert(dir);
            }
            if let Some(name) = cu.get_name().filter(|n| !n.trim().is_empty()) {
                data.comp_names.push(name);
            }
            if let Some(producer) = cu.get_producer().filter(|p| !p.trim().is_empty()) {
                data.producers.insert(producer);
            }
            let lang = cu.get_language();
            if lang != -1 {
                data.source_langs.insert(match DWARFSourceLanguage::find(lang as u32) {
                    Ok(language) => format!("{language:?}"),
                    Err(value) => format!("Unknown DWARF Value: 0x{value:x}"),
                });
            }
        }
    }

    /// `addProblematicDWARFExpression(DWARFExpression)`: counts an expression that could not be
    /// evaluated, by its generic form.
    pub fn add_problematic_dwarf_expression(&self, expr: Option<&DWARFExpression>) {
        if let Some(expr) = expr {
            *self.lock().failed_expressions.entry(expr.to_generic_form()).or_insert(0) += 1;
        }
    }

    /// The generic forms of the expressions that failed, with how often each did.
    pub fn get_failed_expressions(&self) -> Vec<(DWARFExpression, i32)> {
        self.lock().failed_expressions.iter().map(|(e, c)| (e.clone(), *c)).collect()
    }

    /// The names of the compilation units recorded by [`Self::add_compunit_info`].
    pub fn get_comp_names(&self) -> Vec<String> {
        self.lock().comp_names.clone()
    }

    /// The DWARF versions recorded, sorted.
    pub fn get_dwarf_versions(&self) -> Vec<i32> {
        self.lock().dwarf_vers.iter().copied().collect()
    }

    /// `logSummaryResults()`: writes the summary to the message log.
    pub fn log_summary_results(&self) {
        let data = self.lock();
        let info = |s: String| Msg::info(ORIGINATOR, &s);
        let error = |s: String| Msg::error(ORIGINATOR, &s);
        if data.total_elapsed_ms > 0 {
            info(format!(
                "DWARF ver{:?}, {} compUnits, {} DIES, import - total elapsed: {}ms",
                data.dwarf_vers, data.comp_unit_count, data.die_count, data.total_elapsed_ms
            ));
        }
        if data.data_type_elapsed_ms > 0 {
            info(format!("DWARF data type import - elapsed: {}ms", data.data_type_elapsed_ms));
        }
        if data.funcs_elapsed_ms > 0 {
            info(format!("DWARF func & symbol import - elapsed: {}ms", data.funcs_elapsed_ms));
        }
        if data.data_types_added > 0 {
            info(format!("DWARF types imported: {}", data.data_types_added));
        }
        if data.funcs_added > 0 {
            info(format!("DWARF funcs added: {}", data.funcs_added));
        }
        if data.func_signatures_added > 0 {
            info(format!("DWARF function signatures added: {}", data.func_signatures_added));
        }
        if data.num_enums_created > 0 {
            info(format!("DWARF enums created from macro info entries: {}", data.num_enums_created));
        }
        if data.macro_elapsed_ms > 0 {
            info(format!("DWARF enums from macros - elapsed: {}ms", data.macro_elapsed_ms));
        }
        if !data.comp_dirs.is_empty() {
            info(format!("DWARF compile dirs: {:?}", data.comp_dirs));
        }
        if !data.producers.is_empty() {
            info(format!("DWARF producers: {:?}", data.producers));
        }
        if !data.source_langs.is_empty() {
            info(format!("DWARF source languages: {:?}", data.source_langs));
        }
        for name in &data.comp_names {
            info(format!("DWARF compUnit: {name}"));
        }
        if !data.type_remappings.is_empty() {
            error(
                "DWARF data type remappings (DWARF data type definitions that changed meaning in different compile units):"
                    .to_string(),
            );
            error("  Data type -> changed to -> Data Type".to_string());
            for (x, s) in data.type_remappings.iter().enumerate() {
                error(format!("  {s}"));
                if x > 1000 {
                    error(format!("...omitting {} additional type remapping warnings.", data.type_remappings.len() - 1000));
                    break;
                }
            }
        }
        if !data.relocation_error_var_defs.is_empty() {
            error("DWARF static variables with missing address info:".to_string());
            error("  [Variable symbolic name  : variable data type]".to_string());
            for var_def in &data.relocation_error_var_defs {
                error(format!("  {var_def}"));
            }
        }
        if !data.failed_expressions.is_empty() {
            error("DWARF un-recoverable expressions:".to_string());
            for (expr, count) in &data.failed_expressions {
                error(format!("  {expr:?} -> {count}"));
            }
        }
        if data.param_zero_len_data_type > 0 {
            error(format!("DWARF zero-length parameters: {}", data.param_zero_len_data_type));
        }
        if data.expr_read_error > 0 {
            error(format!("DWARF expression failed to read: {}", data.expr_read_error));
        }
        if data.bad_source_file_count > 0 {
            error(format!("DWARF source file info errors: {}", data.bad_source_file_count));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_start_at_zero_and_count_up() {
        let summary = DWARFImportSummary::new();
        assert_eq!(summary.get_funcs_added(), 0);
        summary.increment_funcs_added();
        summary.increment_funcs_added();
        assert_eq!(summary.get_funcs_added(), 2);
        summary.increment_bad_source_file_count();
        summary.increment_tombstoned_source_line_entry_skipped_count();
        assert_eq!(summary.get_bad_source_file_count(), 1);
        assert_eq!(summary.get_tombstoned_source_line_entry_skipped_count(), 1);
        summary.set_data_types_added(5);
        assert_eq!(summary.get_data_types_added(), 5);
    }

    #[test]
    fn dwarf_versions_are_kept_sorted_and_unique() {
        let summary = DWARFImportSummary::new();
        summary.add_dwarf_version(5);
        summary.add_dwarf_version(4);
        summary.add_dwarf_version(5);
        assert_eq!(summary.get_dwarf_versions(), vec![4, 5]);
    }

    #[test]
    fn problematic_expressions_are_counted_by_their_generic_form() {
        let summary = DWARFImportSummary::new();
        summary.add_problematic_dwarf_expression(None);
        assert!(summary.get_failed_expressions().is_empty());
        let expr = DWARFExpression::default();
        summary.add_problematic_dwarf_expression(Some(&expr));
        summary.add_problematic_dwarf_expression(Some(&expr));
        assert_eq!(summary.get_failed_expressions(), vec![(DWARFExpression::default(), 2)]);
    }

    #[test]
    fn compilation_unit_info_skips_blank_values() {
        struct Cu;
        impl DWARFCompilationUnit for Cu {
            fn get_dwarf_version(&self) -> i16 {
                5
            }
            fn get_compile_directory(&self) -> Option<String> {
                Some("  ".to_string())
            }
            fn get_name(&self) -> Option<String> {
                Some("main.c".to_string())
            }
            fn get_language(&self) -> i32 {
                -1
            }
        }
        let summary = DWARFImportSummary::new();
        summary.add_compunit_info(&[&Cu]);
        assert_eq!(summary.get_comp_names(), vec!["main.c".to_string()]);
        summary.log_summary_results();
    }
}
