//! Port of `ghidra.app.cmd.function.DecompilerParallelConventionAnalysisCmd`: decompile one
//! function with the `paramid` simplification, and give it the calling convention the decompiler
//! settles on.
//!
//! # Differences from Java
//!
//! * The "parallel" is the caller's: the command works on one function with the
//!   [`DecompInterface`] it is given, as Java's does; the analyzer runs the functions one after
//!   another.
//! * **Namespaces are not modelled** by the program's function store (every function is in the
//!   global namespace), so the branches that read a function's parent namespace are left out:
//!   `isInStdNamespace` (never true), the "decompiler found one more parameter in a class method:
//!   `__thiscall`" promotion, and `NamespaceUtils.convertNamespaceToClass`.
//! * **Custom variable storage is not modelled** (a function's parameters are formal, their
//!   storage assigned by the convention), so `hasCustomVariableStorage` is never true.
//! * `DecompileOptions.grabFromProgram` is not applied; see [`DecompilerParameterIdCmd`](super::DecompilerParameterIdCmd).

use crate::app::cmd::function::decompiler_parameter_id_cmd::func_is_external_glue;
use crate::app::decompiler::{DecompInterface, DecompileOptions};
use crate::program::database::function::function_store::FunctionId;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::lang::compiler_spec::{
    CompilerSpec, CALLING_CONVENTION_CDECL, CALLING_CONVENTION_DEFAULT, CALLING_CONVENTION_STDCALL, CALLING_CONVENTION_UNKNOWN,
};
use crate::program::model::listing::Program;
use crate::program::model::symbol::SourceType;
use crate::util::task::TaskMonitor;

/// The command. Port of `DecompilerParallelConventionAnalysisCmd`.
pub struct DecompilerParallelConventionAnalysisCmd<'a, 'p> {
    function: Address,
    decompiler: &'a DecompInterface<'p>,
    decompiler_timeout_secs: i32,
    status_msg: Option<String>,
}

/// `createDecompilerInterface`: a decompiler for the calling-convention analysis: the `paramid`
/// style, no unreachable-code elimination (a switch could be there).
///
/// # Errors
/// The decompiler's message when the program cannot be opened.
pub fn create_decompiler_interface(program: &ProgramDB) -> Result<DecompInterface<'_>, String> {
    let mut decompiler = DecompInterface::new();
    decompiler.set_simplification_style("paramid");
    let mut options = DecompileOptions::new();
    options.set_eliminate_unreachable(false);
    decompiler.set_options(options);
    if !decompiler.open_program(program) {
        let mut message = "Unable to create decompiler for program".to_string();
        if let Some(last) = decompiler.get_last_message() {
            message.push('\n');
            message.push_str(last);
        }
        return Err(message);
    }
    Ok(decompiler)
}

impl<'a, 'p> DecompilerParallelConventionAnalysisCmd<'a, 'p> {
    /// The constructor: the function at `function` (its entry point), the interface to decompile
    /// it with and the timeout.
    pub fn new(function: Address, decompiler: &'a DecompInterface<'p>, decompiler_timeout_secs: i32) -> Self {
        DecompilerParallelConventionAnalysisCmd { function, decompiler, decompiler_timeout_secs, status_msg: None }
    }

    /// `getStatusMsg`.
    pub fn get_status_msg(&self) -> Option<&str> {
        self.status_msg.as_deref()
    }

    /// `applyTo`: false when a message was set (the decompile failed, or the convention could not
    /// be applied); a cancelled monitor just ends the command.
    pub fn apply_to(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> bool {
        if monitor.is_cancelled() {
            return true;
        }
        monitor.set_message(&format!("Decompile {}", self.function));
        self.status_msg = None;
        self.analyze_function(program, monitor);
        !self.status_msg.as_deref().is_some_and(|m| !m.is_empty())
    }

    fn analyze_function(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor) {
        let entry = self.function.clone();
        let (id, source) = {
            let store = program.get_function_store();
            let functions = store.read().unwrap_or_else(|p| p.into_inner());
            let Some(record) = functions.function_at(&entry) else { return };
            // if the calling convention is known, there is nothing to find out
            if record.is_thunk()
                || functions.calling_convention_of(record.id()).is_some_and(|c| c != CALLING_CONVENTION_UNKNOWN)
                || record.is_external()
            {
                return;
            }
            (record.id(), functions.signature_source(record.id()))
        };
        if func_is_external_glue(program, &entry) {
            return;
        }
        if monitor.is_cancelled() {
            return;
        }
        // reset the source type so that no signature information goes to the decompiler; it is
        // set back afterwards
        set_signature_source(program, id, SourceType::Default);
        let final_source = self.decompile_and_update(program, &entry, id, source, monitor);
        set_signature_source(program, id, final_source);
    }

    fn decompile_and_update(
        &mut self,
        program: &ProgramDB,
        entry: &Address,
        id: FunctionId,
        source: SourceType,
        monitor: &dyn TaskMonitor,
    ) -> SourceType {
        let results = self.decompiler.decompile_function_at(entry, self.decompiler_timeout_secs, monitor);
        if !results.decompile_completed() {
            self.status_msg = results.get_error_message().map(str::to_string);
            return source;
        }
        if monitor.is_cancelled() {
            return source;
        }
        let Some(high) = results.high_function() else { return source };
        let model_name = high.prototype.calling_convention.clone().unwrap_or_else(|| CALLING_CONVENTION_DEFAULT.to_string());
        // what the decompiler answers when it does not know the convention is the default model
        if model_name == CALLING_CONVENTION_DEFAULT {
            return source;
        }
        match update_calling_convention(program, id, source, model_name) {
            Ok(source) => source,
            Err(message) => {
                self.status_msg = Some(message);
                source
            }
        }
    }
}

fn set_signature_source(program: &ProgramDB, id: FunctionId, source: SourceType) {
    let store = program.get_function_store();
    store.write().unwrap_or_else(|p| p.into_inner()).set_signature_source(id, source);
}

/// `updateCallingConvention`: set the convention the decompiler found. A `__stdcall` function
/// with parameters and no stack purge cannot be one, in a 32-bit x86 program: it is `__cdecl`.
/// A function whose signature had no source gets `ANALYSIS`; the source to keep is returned.
fn update_calling_convention(program: &ProgramDB, id: FunctionId, source: SourceType, model_name: String) -> Result<SourceType, String> {
    let mut model_name = model_name;
    let store = program.get_function_store();
    let mut functions = store.write().unwrap_or_else(|p| p.into_inner());
    let parameter_count = functions.signature(id).map_or(0, |s| s.parameters.len());
    if model_name == CALLING_CONVENTION_STDCALL
        && functions.stack_purge_size(id) == Some(0)
        && parameter_count > 0
        && Program::get_language_id(program).starts_with("x86:LE:32")
    {
        // if it has parameters, and there is no purge, it can't be a stdcall
        model_name = CALLING_CONVENTION_CDECL.to_string();
    }
    let known = program.basic_compiler_spec().is_some_and(|spec| spec.get_calling_convention(&model_name).is_some());
    if !known {
        return Err(format!("Unknown calling convention: {model_name}"));
    }
    functions.set_calling_convention(id, Some(&model_name));
    Ok(if source == SourceType::Default { SourceType::Analysis } else { source })
}
