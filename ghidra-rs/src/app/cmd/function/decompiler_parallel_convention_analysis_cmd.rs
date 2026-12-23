//! Port of `ghidra.app.cmd.function.DecompilerParallelConventionAnalysisCmd`: decompile one
//! function with the `paramid` simplification, and give it the calling convention the decompiler
//! settles on.
//!
//! # Differences from Java
//!
//! * The "parallel" is the caller's: the command works on one function with the
//!   [`DecompInterface`] it is given, as Java's does; the analyzer runs the functions one after
//!   another.
//! * The parent namespace of a function is the parent of its function symbol (a function in a
//!   namespace is one the demangler put there), which `updateCallingConvention` reads: the std
//!   namespace is not a class, a method the decompiler finds one more parameter in is
//!   `__thiscall`, and a `__thiscall` function turns its namespace into a class.
//! * **Custom variable storage is not modelled** (a function's parameters are formal, their
//!   storage assigned by the convention), so `hasCustomVariableStorage` is never true.
//! * `DecompileOptions.grabFromProgram` is not applied; see [`DecompilerParameterIdCmd`](super::DecompilerParameterIdCmd).

use crate::app::cmd::function::decompiler_parameter_id_cmd::func_is_external_glue;
use crate::app::decompiler::{DecompInterface, DecompileOptions};
use crate::program::database::function::function_store::FunctionId;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::lang::compiler_spec::{
    CompilerSpec, CALLING_CONVENTION_CDECL, CALLING_CONVENTION_DEFAULT, CALLING_CONVENTION_STDCALL, CALLING_CONVENTION_THISCALL,
    CALLING_CONVENTION_UNKNOWN,
};
use crate::program::model::listing::Program;
use crate::program::model::symbol::SourceType;
use crate::util::task::TaskMonitor;

/// `STD_NAMESPACE`.
const STD_NAMESPACE: &str = "std";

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
            // `isInStdNamespace`: the functions of the C++ standard library (`std::min<unsigned long>`, ...) are left
            // as the demangler made them, so the decompiler is never asked about them
            if is_in_std_namespace(program, &functions, record.id()) {
                return;
            }
            // if the calling convention is known, there is nothing to find out
            if record.is_thunk()
                || functions.has_custom_variable_storage(record.id())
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
        match update_calling_convention(program, id, source, high.prototype.params.len(), high.stored_hidden_return, model_name) {
            Ok(source) => source,
            Err(message) => {
                self.status_msg = Some(message);
                source
            }
        }
    }
}

/// `isInStdNamespace`: the parent namespace of the function is `std`, a namespace of the global one.
fn is_in_std_namespace(
    program: &ProgramDB,
    functions: &crate::program::database::function::function_store::FunctionStore,
    id: FunctionId,
) -> bool {
    use crate::program::model::symbol::{Symbol, SymbolTable, GLOBAL_NAMESPACE_ID};
    let symbols = program.get_symbol_table();
    let mut symbols = symbols.write().unwrap_or_else(|p| p.into_inner());
    let parent = functions
        .function(id)
        .and_then(|f| f.symbol_id())
        .and_then(|symbol_id| symbols.get_symbol(symbol_id).ok().flatten())
        .and_then(|symbol| symbols.get_symbol(symbol.get_parent_id()).ok().flatten());
    parent.is_some_and(|p| p.get_name() == STD_NAMESPACE && p.get_parent_id() == GLOBAL_NAMESPACE_ID)
}

fn set_signature_source(program: &ProgramDB, id: FunctionId, source: SourceType) {
    let store = program.get_function_store();
    store.write().unwrap_or_else(|p| p.into_inner()).set_signature_source(id, source);
}

/// `updateCallingConvention`: set the convention the decompiler found. A function in a namespace
/// (not `std`) that has one parameter fewer than the decompiler found is `__thiscall` when the
/// specification has that convention. A `__stdcall` function with parameters and no stack purge
/// cannot be one, in a 32-bit x86 program: it is `__cdecl`. A `__thiscall` function turns the
/// namespace it is in into a class. A function whose signature had no source gets `ANALYSIS`; the
/// source to keep is returned.
fn update_calling_convention(
    program: &ProgramDB,
    id: FunctionId,
    source: SourceType,
    decompiled_parameter_count: usize,
    hidden_return: bool,
    model_name: String,
) -> Result<SourceType, String> {
    use crate::program::model::symbol::{Symbol, SymbolTable, SymbolType, GLOBAL_NAMESPACE_ID};
    let mut model_name = model_name;
    let store = program.get_function_store();
    let mut functions = store.write().unwrap_or_else(|p| p.into_inner());
    // `Function.getParameterCount` counts the auto-parameters: the hidden return pointer of a
    // function that returns a structure by value is one the decompiler finds as well
    let parameter_count =
        functions.signature(id).map_or(0, |s| s.parameters.len()) + usize::from(hidden_return);
    let spec = program.basic_compiler_spec();

    // the parent namespace of the function: the parent of its symbol
    let symbols = program.get_symbol_table();
    let mut symbols = symbols.write().unwrap_or_else(|p| p.into_inner());
    let parent = functions
        .function(id)
        .and_then(|f| f.symbol_id())
        .and_then(|symbol_id| symbols.get_symbol(symbol_id).ok().flatten())
        .and_then(|symbol| symbols.get_symbol(symbol.get_parent_id()).ok().flatten());
    let parent = parent.filter(|p| p.get_id() != GLOBAL_NAMESPACE_ID);

    // do the number of parameters disagree and decompiler says there is one more
    if parameter_count + 1 == decompiled_parameter_count {
        // does it have a namespace; prevent accidental treatment of std namespace as class
        if parent.as_ref().is_some_and(|p| p.get_name() != STD_NAMESPACE)
            && spec.as_ref().is_some_and(|spec| spec.get_calling_convention(CALLING_CONVENTION_THISCALL).is_some())
        {
            model_name = CALLING_CONVENTION_THISCALL.to_string();
        }
    }
    if model_name == CALLING_CONVENTION_STDCALL
        && functions.stack_purge_size(id) == Some(0)
        && parameter_count > 0
        && Program::get_language_id(program).starts_with("x86:LE:32")
    {
        // if it has parameters, and there is no purge, it can't be a stdcall
        model_name = CALLING_CONVENTION_CDECL.to_string();
    }
    if let Some(parent) = &parent {
        if parent.get_symbol_type() == SymbolType::Namespace && model_name == CALLING_CONVENTION_THISCALL {
            let _ = symbols.convert_namespace_to_class(parent.get_id());
        }
        if model_name == CALLING_CONVENTION_THISCALL {
            // the `this` of the function points to the structure of its class, which the type store
            // gets when the function's parameters are first asked for (`findOrCreateClassStruct`)
            let mut parent_namespace = Vec::new();
            let mut ancestor_id = parent.get_parent_id();
            while ancestor_id != GLOBAL_NAMESPACE_ID && parent_namespace.len() < 64 {
                let Some(ancestor) = symbols.get_symbol(ancestor_id).ok().flatten() else { break };
                parent_namespace.push(ancestor.get_name().to_string());
                ancestor_id = ancestor.get_parent_id();
            }
            parent_namespace.reverse();
            program.find_or_create_class_structure(&parent_namespace, parent.get_name());
        }
    }
    let known = spec.is_some_and(|spec| spec.get_calling_convention(&model_name).is_some());
    if !known {
        return Err(format!("Unknown calling convention: {model_name}"));
    }
    functions.set_calling_convention(id, Some(&model_name));
    crate::app::decompiler::decomp_interface::relayout_stack_parameters(program, &mut functions, id, source);
    Ok(if source == SourceType::Default { SourceType::Analysis } else { source })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, disassemble, x86_program, Block};
    use crate::program::model::address::AddressSet;
    use crate::program::model::symbol::SymbolTable;
    use crate::util::task::DummyMonitor;

    /// `int add(int a, int b)` at -O0, at 0x1000 in `.text`.
    const ADD_O0: [u8; 18] =
        [0x55, 0x48, 0x89, 0xe5, 0x89, 0x7d, 0xfc, 0x89, 0x75, 0xf8, 0x8b, 0x45, 0xfc, 0x03, 0x45, 0xf8, 0x5d, 0xc3];

    fn program(test: &str) -> Option<ProgramDB> {
        let program = x86_program(test, &[Block { name: ".text", start: 0x1000, bytes: &ADD_O0, execute: true }])?;
        let body = AddressSet::from_start_end(at(&program, 0x1000), at(&program, 0x1011));
        program.create_function("add", &at(&program, 0x1000), &body, SourceType::UserDefined).unwrap();
        disassemble(&program, 0x1000);
        Some(program)
    }

    /// Moves the function at 0x1000 into the namespace path `path` (each a child of the one before, the first of
    /// the global namespace).
    fn move_into(program: &ProgramDB, path: &[&str]) -> FunctionId {
        let id = program.get_function_store().read().unwrap().function_at(&at(program, 0x1000)).unwrap().id();
        let symbols = program.get_symbol_table();
        let mut symbols = symbols.write().unwrap();
        let mut namespace = symbols.get_namespace_by_id(0).unwrap().unwrap();
        for name in path {
            namespace = symbols.get_or_create_name_space(namespace, name, SourceType::Analysis).unwrap();
        }
        let symbol_id = program.get_function_store().read().unwrap().function(id).unwrap().symbol_id().unwrap();
        symbols.set_symbol_name_and_namespace(symbol_id, "add", Some(namespace.get_id()), SourceType::Analysis).unwrap();
        id
    }

    fn in_std(program: &ProgramDB, id: FunctionId) -> bool {
        let store = program.get_function_store();
        let functions = store.read().unwrap();
        is_in_std_namespace(program, &functions, id)
    }

    #[test]
    fn only_a_function_directly_in_the_global_std_namespace_is_in_std() {
        let Some(program) = program("only_a_function_directly_in_the_global_std_namespace_is_in_std") else { return };
        let id = program.get_function_store().read().unwrap().function_at(&at(&program, 0x1000)).unwrap().id();
        assert!(!in_std(&program, id), "global namespace");
        move_into(&program, &["geo"]);
        assert!(!in_std(&program, id), "geo");
        move_into(&program, &["geo", "std"]);
        assert!(!in_std(&program, id), "geo::std is not std");
        move_into(&program, &["std", "detail"]);
        assert!(!in_std(&program, id), "std::detail is not std itself");
        move_into(&program, &["std"]);
        assert!(in_std(&program, id), "std");
    }

    #[test]
    fn the_calling_convention_analysis_leaves_a_std_function_alone_and_identifies_another() {
        let Some(program) = program("the_calling_convention_analysis_leaves_a_std_function_alone_and_identifies_another") else {
            return;
        };
        let id = move_into(&program, &["std"]);
        let decompiler = create_decompiler_interface(&program).unwrap();
        let mut cmd = DecompilerParallelConventionAnalysisCmd::new(at(&program, 0x1000), &decompiler, 60);
        assert!(cmd.apply_to(&program, &DummyMonitor));
        let convention = |program: &ProgramDB| {
            let store = program.get_function_store();
            let functions = store.read().unwrap();
            let name = functions.calling_convention_of(id).map(str::to_string);
            name
        };
        assert!(convention(&program).map_or(true, |c| c == CALLING_CONVENTION_UNKNOWN), "std function: {:?}", convention(&program));

        move_into(&program, &["geo"]);
        let mut cmd = DecompilerParallelConventionAnalysisCmd::new(at(&program, 0x1000), &decompiler, 60);
        assert!(cmd.apply_to(&program, &DummyMonitor), "{:?}", cmd.get_status_msg());
        assert!(convention(&program).is_some_and(|c| c != CALLING_CONVENTION_UNKNOWN), "geo function: {:?}", convention(&program));
    }

    /// A function in a namespace (not `std`) whose stored signature has one parameter fewer than the
    /// decompiler finds is `__thiscall`; but when the signature returns a structure by value, the
    /// hidden return pointer is an auto-parameter `Function.getParameterCount` counts, and the extra
    /// parameter the decompiler finds is that pointer, not `this` (`std::string to_string(int)`).
    #[test]
    fn a_hidden_return_pointer_is_not_taken_for_this() {
        use crate::program::database::function::StoredSignature;
        use crate::program::model::data::function_definition_value::SignatureDataType;
        // `mov eax, ecx; ret`: reads its first (`__fastcall`) argument register, which the signature
        // below does not declare
        let Some(program) = x86_program(
            "a_hidden_return_pointer_is_not_taken_for_this",
            &[Block { name: ".text", start: 0x1000, bytes: &[0x89, 0xc8, 0xc3], execute: true }],
        ) else {
            return;
        };
        let body = AddressSet::from_start_end(at(&program, 0x1000), at(&program, 0x1002));
        program.create_function("get", &at(&program, 0x1000), &body, SourceType::UserDefined).unwrap();
        disassemble(&program, 0x1000);
        let id = move_into(&program, &["geo"]);
        let convention = |program: &ProgramDB| {
            let store = program.get_function_store();
            let functions = store.read().unwrap();
            let name = functions.calling_convention_of(id).map(str::to_string);
            name
        };
        let reset = |program: &ProgramDB, return_type| {
            let store = program.get_function_store();
            let mut functions = store.write().unwrap();
            functions.set_calling_convention(id, None);
            let signature = StoredSignature { return_type, parameters: Vec::new(), has_var_args: false };
            functions.set_signature(id, signature, SourceType::Imported);
        };
        let decompiler = create_decompiler_interface(&program).unwrap();
        let run = |program: &ProgramDB| {
            let mut cmd = DecompilerParallelConventionAnalysisCmd::new(at(program, 0x1000), &decompiler, 60);
            assert!(cmd.apply_to(program, &DummyMonitor), "{:?}", cmd.get_status_msg());
        };
        let int = || SignatureDataType::BuiltIn("int".to_string());

        reset(&program, SignatureDataType::Array { element: Box::new(int()), count: 16 });
        run(&program);
        assert_ne!(convention(&program).as_deref(), Some(CALLING_CONVENTION_THISCALL), "hidden return pointer");

        reset(&program, int());
        run(&program);
        assert_eq!(convention(&program).as_deref(), Some(CALLING_CONVENTION_THISCALL), "a real extra parameter");
    }
}
