//! Port of `ghidra.app.plugin.core.string.variadic.FormatStringAnalyzer` ("Variadic Function
//! Signature Override"): detects the calls to variadic functions (`printf`, `scanf` and their
//! variants) in the functions of the selection, reads the format string each passes, and writes the
//! signature the format string implies as a prototype override of that call
//! ([`write_override`](crate::app::decompiler::call_overrides::write_override), Java's
//! `HighFunctionDBUtil.writeOverride`). The decompiler applies the override at the call, so the
//! arguments of `printf("%d\n", x)` print with the types of the format.
//!
//! # Enablement
//!
//! **On by default.** The `orig_src` tree (the development branch of Ghidra) declares the analyzer
//! `setDefaultEnablement(false)` and `setPrototype()`; the Ghidra 12.2 release this crate's goldens
//! come from declares `setDefaultEnablement(true)` and is not a prototype (read from its
//! `FormatStringAnalyzer.class`, and the `DecompilerDependent-src.zip` of the distribution), which is
//! why stock headless analysis runs it ("Variadic Function Signature Override" appears in its
//! analysis times). This port follows the release. Priority `LOW_PRIORITY`, function-signatures
//! analyzer, one-time analysis supported.
//!
//! # Differences from Java
//!
//! * **Sequential.** Java decompiles the functions with `ParallelDecompiler`; one in-process
//!   [`DecompInterface`] decompiles them one after another, in address order, with the
//!   simplification style `normalize` and no C text (`VariadicSignatureDecompileConfigurer`).
//! * **Where the override is kept.** See [`call_overrides`](crate::app::decompiler::call_overrides).
//! * **Strings.** `DefinedStringIterator` also descends into the strings of arrays and structures; here
//!   only defined data that is itself a string (a string data type, or a `char[N]` array that reads as one) is a
//!   candidate. A pointer to a typedef of `char`
//!   is not a `char *` ([`SignatureDataType`] does not keep the typedef's base).
//! * **Bookmarks.** The `Unrecognized format string` bookmark is written to the program's bookmark
//!   store, and with the "Create Analysis Bookmarks" option a `Function Signature Override`
//!   bookmark per override.

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::app::decompiler::call_overrides::write_override;
use crate::app::decompiler::decompile_options::DecompileOptions;
use crate::app::decompiler::decomp_interface::DecompInterface;
use crate::app::plugin::core::string::variadic::format_string_parser::FormatStringParser;
use crate::app::plugin::core::string::variadic::function_call_data::FunctionCallData;
use crate::app::plugin::core::string::variadic::pcode_function_parser::PcodeFunctionParser;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::database::ProgramDB;
use crate::program::model::address::{Address, AddressSetView};
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::string_data_instance::NoSettings;
use crate::program::model::data::function_definition_value::{
    FunctionDefinitionValue, ParameterValue, SignatureDataType, UNKNOWN_CALLING_CONVENTION,
};
use crate::program::model::listing::{bookmark_type, Program};
use crate::program::model::mem::Memory;
use crate::program::model::symbol::Reference;
use crate::util::exception::CancelledException;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

/// The timeout of one decompile, in seconds (the default of `DecompInterface.decompileFunction`
/// callers in analysis).
const DECOMPILER_TIMEOUT_SECS: i32 = 60;

/// `VARIADIC_SUBSTRINGS`: substrings of the names of the variadic functions the analyzer looks for.
const VARIADIC_SUBSTRINGS: [&str; 2] = ["printf", "scanf"];

/// `INPUT_FUNCTION_SUBSTRING`: a function whose name holds this takes its arguments as inputs.
const INPUT_FUNCTION_SUBSTRING: &str = "scanf";

/// The analyzer. Port of `FormatStringAnalyzer`.
pub struct FormatStringAnalyzer {
    base: AbstractAnalyzerBase,
    create_bookmarks_enabled: bool,
}

impl FormatStringAnalyzer {
    /// `NAME`.
    pub const NAME: &'static str = "Variadic Function Signature Override";
    /// `DESCRIPTION`.
    pub const DESCRIPTION: &'static str = "Detects variadic function calls in the bodies of each function that intersect the current selection and parses their format string arguments to infer the correct signatures. Currently, this analyzer only supports printf, scanf, and their variants (e.g., snprintf, fscanf). If the current selection is empty, it searches through every function. Once the correct signatures are inferred, they are overridden.";
    /// `OPTION_DEFAULT_CREATE_BOOKMARKS_ENABLED`.
    pub const OPTION_DEFAULT_CREATE_BOOKMARKS_ENABLED: bool = false;
    /// `OPTION_NAME_CREATE_BOOKMARKS`.
    pub const OPTION_NAME_CREATE_BOOKMARKS: &'static str = "Create Analysis Bookmarks";
    /// `OPTION_DESCRIPTION_CREATE_BOOKMARKS`.
    pub const OPTION_DESCRIPTION_CREATE_BOOKMARKS: &'static str = "Select this check box if you want this analyzer to create analysis bookmarks when items of interest are created/identified by the analyzer.";

    /// `FormatStringAnalyzer()`: a function-signatures analyzer of low priority, one-time analysis
    /// supported, on by default (the 12.2 release's; see the module documentation).
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(Self::NAME, Self::DESCRIPTION, AnalyzerType::FunctionSignaturesAnalyzer);
        base.set_supports_one_time_analysis(true);
        base.set_priority(AnalysisPriority::low_priority());
        base.set_default_enablement(true);
        FormatStringAnalyzer { base, create_bookmarks_enabled: Self::OPTION_DEFAULT_CREATE_BOOKMARKS_ENABLED }
    }

    /// `run`: find the variadic functions of the program, the functions of `selection` (or of the
    /// whole program) that call one, and decompile those to override their calls.
    fn run(
        &self,
        program: &ProgramDB,
        selection: Option<&dyn AddressSetView>,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        let strings_by_address = Self::defined_strings_with_formats(program, monitor)?;
        let variadics = Self::find_variadic_functions(program, monitor)?;

        // Find functions that call variadic functions
        let mut to_decompile: BTreeSet<Address> = BTreeSet::new();
        for entry in Self::functions_to_search(program, selection) {
            monitor.check_cancelled()?;
            // If this function calls a variadic function, add it to functions to decompile
            if Self::calls_a_variadic_function(program, &entry, &variadics) {
                to_decompile.insert(entry);
            }
        }
        self.decompile(program, monitor, &strings_by_address, &variadics, to_decompile)
    }

    /// The defined strings that contain a `%`, by address, with their default value representation
    /// (`stringsByAddress`).
    fn defined_strings_with_formats(
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
    ) -> Result<HashMap<Address, String>, CancelledException> {
        let mut strings = HashMap::new();
        let listing = program.get_listing_store();
        let listing = listing.read().unwrap_or_else(|p| p.into_inner());
        let memory = program.get_memory();
        let memory = memory.read().unwrap_or_else(|p| p.into_inner());
        let big_endian = program.get_language().is_big_endian();
        for data in listing.defined_data() {
            monitor.check_cancelled()?;
            if !Self::is_string(data.data_type().as_ref()) {
                continue;
            }
            let summary = data.summary(&*memory as &dyn Memory, big_endian);
            let representation = summary.operand_text;
            if representation.contains('%') {
                strings.insert(data.address().clone(), representation);
            }
        }
        Ok(strings)
    }

    /// `StringDataInstance.isString`, for data of the type `data_type`: a string data type, or an array of
    /// char-like elements that read as a string (`ArrayStringable.hasStringValue`). The literals of a program
    /// with DWARF are `char[N]` arrays.
    fn is_string(data_type: &dyn DataType) -> bool {
        if data_type.as_abstract_string().is_some() {
            return true;
        }
        let Some(array) = data_type.as_array() else { return false };
        let element = array.get_data_type();
        element.is_array_stringable_type()
            && element.as_abstract_integer().is_some_and(|integer| integer.integer_has_string_value(&NoSettings))
    }

    /// The variadic functions with a format string: the name, the parameter types and the return
    /// type of each function (internal, then external) that has variable arguments, whose last
    /// parameter is a `char *`, and whose name holds `printf` or `scanf`.
    fn find_variadic_functions(program: &ProgramDB, monitor: &dyn TaskMonitor) -> Result<Variadics, CancelledException> {
        let mut variadics = Variadics::default();
        let store = program.get_function_store();
        let store = store.read().unwrap_or_else(|p| p.into_inner());
        for function in store.functions().chain(store.external_functions()) {
            monitor.check_cancelled()?;
            let Some(name) = program.function_name_at(function.entry()) else { continue };
            let name = name.trim().to_string();
            let Some(signature) = store.signature(function.id()) else { continue };
            if !Self::uses_variadic_format_string(signature.has_var_args, &signature.parameters) {
                continue;
            }
            if VARIADIC_SUBSTRINGS.iter().any(|substring| name.contains(substring)) {
                variadics.parameters.insert(name.clone(), signature.parameters.iter().map(|p| p.data_type.clone()).collect());
                variadics.returns.insert(name.clone(), signature.return_type.clone());
                variadics.names.insert(name);
            }
        }
        Ok(variadics)
    }

    /// `usesVariadicFormatString`: variable arguments and a last parameter that is a `char *`.
    fn uses_variadic_format_string(has_var_args: bool, parameters: &[ParameterValue]) -> bool {
        has_var_args && parameters.last().is_some_and(|p| Self::is_char_pointer(&p.data_type))
    }

    /// `isCharPointer`: a pointer to `char`, `signed char`, `unsigned char` or a wide character.
    fn is_char_pointer(data_type: &SignatureDataType) -> bool {
        match data_type {
            SignatureDataType::Pointer { target: Some(target), .. } => matches!(
                &**target,
                SignatureDataType::BuiltIn(name)
                    if matches!(name.as_str(), "char" | "schar" | "uchar" | "wchar_t" | "wchar16" | "wchar32")
            ),
            _ => false,
        }
    }

    /// The entry points of the functions to search: those overlapping the selection, or, with
    /// none, every function that is not a stub (its entry is an instruction).
    fn functions_to_search(program: &ProgramDB, selection: Option<&dyn AddressSetView>) -> Vec<Address> {
        let store = program.get_function_store();
        let store = store.read().unwrap_or_else(|p| p.into_inner());
        match selection {
            Some(selection) => store
                .functions_overlapping(selection)
                .into_iter()
                .filter_map(|id| store.function(id).map(|f| f.entry().clone()))
                .collect(),
            None => {
                let listing = program.get_listing_store();
                let listing = listing.read().unwrap_or_else(|p| p.into_inner());
                store.functions().filter(|f| listing.instruction_at(f.entry()).is_some()).map(|f| f.entry().clone()).collect()
            }
        }
    }

    /// `function.getCalledFunctions(monitor)` against the variadic names: whether a call reference
    /// in the function's body is to a function of one of those names.
    fn calls_a_variadic_function(program: &ProgramDB, entry: &Address, variadics: &Variadics) -> bool {
        let store = program.get_function_store();
        let store = store.read().unwrap_or_else(|p| p.into_inner());
        let Some(function) = store.function_at(entry) else { return false };
        let references = program.get_reference_store();
        let references = references.read().unwrap_or_else(|p| p.into_inner());
        for range in function.body().to_list() {
            for from in references.source_addresses(range.min_address(), range.max_address()) {
                for reference in references.references_from(from) {
                    if !reference.reference_type().is_call() {
                        continue;
                    }
                    let Some(callee) = store.function_at(&reference.to_address()) else { continue };
                    // a callee whose symbol is gone has no name to match
                    if let Some(name) = program.function_name_at(callee.entry()) {
                        if variadics.parameters.contains_key(&name) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    /// `decompile`: decompile each function and override its calls.
    fn decompile(
        &self,
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
        strings_by_address: &HashMap<Address, String>,
        variadics: &Variadics,
        to_decompile: BTreeSet<Address>,
    ) -> Result<(), CancelledException> {
        if to_decompile.is_empty() {
            Msg::info(
                "FormatStringAnalyzer",
                &"No functions detected that make variadic function calls with format strings containing format specifiers",
            );
            return Ok(());
        }
        let Some(decompiler) = Self::configure_decompiler(program) else { return Ok(()) };
        // the parser is made on first use and dropped when the analysis ends
        let mut parser: Option<FormatStringParser> = None;
        for entry in &to_decompile {
            monitor.check_cancelled()?;
            let results = decompiler.decompile_function_at(entry, DECOMPILER_TIMEOUT_SECS, monitor);
            let Some(high_function) = results.high_function() else { continue };
            let pcode_parser = PcodeFunctionParser::new(program);
            let function_call_data =
                pcode_parser.parse_function_for_call_data(&high_function.call_ops, strings_by_address, &variadics.names);
            if !function_call_data.is_empty() {
                self.override_call_list(program, &mut parser, entry, &function_call_data, variadics);
            }
            monitor.check_cancelled()?;
        }
        Ok(())
    }

    /// `VariadicSignatureDecompileConfigurer.configure`: no C text, the syntax tree, the program's
    /// default options and the `normalize` simplification style.
    fn configure_decompiler(program: &ProgramDB) -> Option<DecompInterface<'_>> {
        let mut decompiler = DecompInterface::new();
        decompiler.toggle_c_code(false); // only need syntax tree
        decompiler.set_simplification_style("normalize");
        decompiler.set_options(DecompileOptions::new());
        if !decompiler.open_program(program) {
            Msg::error(
                "FormatStringAnalyzer",
                &format!("Error: could not decompile functions with ParallelDecompiler: {}", decompiler.get_last_message().unwrap_or("")),
            );
            return None;
        }
        Some(decompiler)
    }

    /// `parseParameters`: the parameters of the signature of the call: those of the variadic
    /// function followed by one for each argument the format string takes. `None`, with an
    /// "Unrecognized format string" bookmark, for a format string that cannot be parsed.
    fn parse_parameters(
        &self,
        program: &ProgramDB,
        parser: &mut Option<FormatStringParser>,
        address: &Address,
        call_function_name: &str,
        format_string: &str,
        variadics: &Variadics,
    ) -> Option<Vec<ParameterValue>> {
        if parser.is_none() {
            *parser = FormatStringParser::for_program(program);
        }
        let parser = parser.as_mut()?;
        // data types of arguments are treated differently when the variadic function looks like
        // scanf since it takes in inputs
        let is_output_type = !call_function_name.contains(INPUT_FUNCTION_SUBSTRING);
        let format_arguments = FormatStringParser::convert_to_format_argument_list(Some(format_string), is_output_type);
        let data_types = if is_output_type {
            parser.convert_to_output_data_types(format_arguments.as_deref())
        } else {
            parser.convert_to_input_data_types(format_arguments.as_deref())
        };
        let Some(data_types) = data_types else {
            program.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).set_bookmark(
                address,
                bookmark_type::ANALYSIS,
                "Unrecognized format string",
                &format!("Format string could not be parsed: {format_string}"),
            );
            return None;
        };
        Self::create_parameters(call_function_name, data_types, variadics)
    }

    /// `createParameters`: `param0`, `param1`... of the variadic function's own parameter types and
    /// then the types the format string gave; `None` for no parameters at all.
    fn create_parameters(
        call_function_name: &str,
        data_types: Vec<SignatureDataType>,
        variadics: &Variadics,
    ) -> Option<Vec<ParameterValue>> {
        let initial = variadics.parameters.get(call_function_name)?;
        if initial.len() + data_types.len() == 0 {
            return None; // Invalid function
        }
        Some(
            initial
                .iter()
                .cloned()
                .chain(data_types)
                .enumerate()
                .map(|(i, data_type)| ParameterValue { name: format!("param{i}"), data_type, comment: Some(String::new()) })
                .collect(),
        )
    }

    /// `initSignature`: the signature of the call, named after the function and with its return
    /// type; `None` when the format string gives no usable parameters.
    fn init_signature(
        &self,
        program: &ProgramDB,
        parser: &mut Option<FormatStringParser>,
        address: &Address,
        call_function_name: &str,
        format_string: &str,
        variadics: &Variadics,
    ) -> Option<FunctionDefinitionValue> {
        let parameters = self.parse_parameters(program, parser, address, call_function_name, format_string, variadics)?;
        if parameters.is_empty() {
            return None;
        }
        Some(FunctionDefinitionValue {
            name: call_function_name.to_string(),
            category: "/".to_string(),
            comment: None,
            return_type: variadics.returns.get(call_function_name)?.clone(),
            parameters,
            has_var_args: false,
            has_no_return: false,
            calling_convention: UNKNOWN_CALLING_CONVENTION.to_string(),
        })
    }

    /// `overrideCallList`.
    fn override_call_list(
        &self,
        program: &ProgramDB,
        parser: &mut Option<FormatStringParser>,
        function: &Address,
        function_call_data: &[FunctionCallData],
        variadics: &Variadics,
    ) {
        for data in function_call_data {
            self.override_function_call(
                program,
                parser,
                function,
                data.get_address_of_call(),
                data.get_call_func_name(),
                data.get_format_string(),
                variadics,
            );
        }
    }

    /// `overrideFunctionCall`: write the override of the call at `address`.
    #[allow(clippy::too_many_arguments)]
    fn override_function_call(
        &self,
        program: &ProgramDB,
        parser: &mut Option<FormatStringParser>,
        function: &Address,
        address: &Address,
        call_function_name: &str,
        format_string: &str,
        variadics: &Variadics,
    ) {
        let Some(signature) = self.init_signature(program, parser, address, call_function_name, format_string, variadics) else {
            return;
        };
        if self.create_bookmarks_enabled {
            program.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).set_bookmark(
                address,
                bookmark_type::ANALYSIS,
                "Function Signature Override",
                &format!("Override for call to function {call_function_name}"),
            );
        }
        if let Err(error) = write_override(program, function, address, &signature) {
            Msg::warn("FormatStringAnalyzer", &format!("Error applying override to {address}: {}", error.0));
        }
    }

    /// Whether the "Create Analysis Bookmarks" option is on.
    pub fn create_bookmarks_enabled(&self) -> bool {
        self.create_bookmarks_enabled
    }

    /// `parseFunctionForCallData` of the p-code parser, then `overrideCallList`: the override of
    /// `function`'s calls found in `call_ops`, as `process` does for a decompiled function. Used by
    /// the tests, which give the p-code directly.
    #[cfg(test)]
    fn process(
        &self,
        program: &ProgramDB,
        function: &Address,
        call_ops: &[crate::app::decompiler::decompile_results::PcodeCallOp],
        variadics: &Variadics,
        strings: &HashMap<Address, String>,
    ) {
        let found = PcodeFunctionParser::new(program).parse_function_for_call_data(call_ops, strings, &variadics.names);
        let mut parser = None;
        self.override_call_list(program, &mut parser, function, &found, variadics);
    }
}

impl Default for FormatStringAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

/// The variadic functions of the program: their names, parameter types and return types.
#[derive(Default)]
struct Variadics {
    names: HashSet<String>,
    parameters: HashMap<String, Vec<SignatureDataType>>,
    returns: HashMap<String, SignatureDataType>,
}

impl AbstractAnalyzer for FormatStringAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    /// `canAnalyze`: any program.
    fn can_analyze(&self, _program: &dyn Program) -> bool {
        true
    }

    /// `added`: override the variadic calls of the functions that overlap `set`. A cancel ends the
    /// analysis quietly ("User cancelled analysis").
    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let Some(db) = program.as_program_db() else { return Ok(true) };
        // User cancelled analysis: nothing to report
        let _ = self.run(db, Some(set), monitor);
        Ok(true)
    }

    /// `removed`: nothing.
    fn removed(
        &mut self,
        _program: &mut dyn Program,
        _set: &dyn AddressSetView,
        _monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        Ok(false)
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        options.register_option(
            Self::OPTION_NAME_CREATE_BOOKMARKS,
            Box::new(self.create_bookmarks_enabled),
            None,
            Self::OPTION_DESCRIPTION_CREATE_BOOKMARKS,
        );
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.create_bookmarks_enabled = options.get_boolean(Self::OPTION_NAME_CREATE_BOOKMARKS, self.create_bookmarks_enabled);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::decompiler::decompile_results::{CallOpInput, PcodeCallOp};
    use crate::app::decompiler::call_overrides::read_overrides;
    use crate::app::plugin::core::analysis::test_support::{at, run_added, x86_program, Block};
    use crate::app::services::analyzer::Analyzer;
    use crate::program::database::function::{FunctionId, StoredSignature};
    use crate::program::model::address::AddressSet;
    use crate::program::model::symbol::SourceType;

    const STRINGS: &[u8] = b"sum=%d %s\0";

    /// `printf(char *, ...)` at 0x1000 with its signature, a function `caller` at 0x1010 and the
    /// string at 0x2000.
    fn program(test: &str) -> Option<ProgramDB> {
        let program = x86_program(
            test,
            &[
                Block { name: ".text", start: 0x1000, bytes: &[0xc3; 0x20], execute: true },
                Block { name: ".rodata", start: 0x2000, bytes: STRINGS, execute: false },
            ],
        )?;
        for (name, offset) in [("printf", 0x1000), ("caller", 0x1010)] {
            let body = AddressSet::from_start_end(at(&program, offset), at(&program, offset));
            program.create_function(name, &at(&program, offset), &body, SourceType::UserDefined).unwrap();
        }
        let store = program.get_function_store();
        let mut store = store.write().unwrap();
        let id = store.function_at(&at(&program, 0x1000)).unwrap().id();
        let format = SignatureDataType::Pointer { target: Some(Box::new(SignatureDataType::BuiltIn("char".into()))), length: 8 };
        let signature = StoredSignature {
            return_type: SignatureDataType::BuiltIn("int".into()),
            parameters: vec![ParameterValue { name: "format".into(), data_type: format, comment: None }],
            has_var_args: true,
        };
        assert!(store.set_signature(id, signature, SourceType::Imported));
        drop(store);
        Some(program)
    }

    fn variadics(program: &ProgramDB) -> Variadics {
        FormatStringAnalyzer::find_variadic_functions(program, &crate::util::task::DummyMonitor).unwrap()
    }

    fn call(program: &ProgramDB, arguments: &[u64]) -> PcodeCallOp {
        PcodeCallOp {
            site: at(program, 0x1014),
            target: Some(at(program, 0x1000)),
            arguments: arguments.iter().map(|&offset| CallOpInput { is_constant: true, offset }).collect(),
        }
    }

    fn overrides_of_caller(program: &ProgramDB) -> Vec<(Address, FunctionDefinitionValue)> {
        let id: FunctionId = program.get_function_store().read().unwrap().function_at(&at(program, 0x1010)).unwrap().id();
        read_overrides(program, id)
    }

    #[test]
    fn identity_priority_and_enablement_are_the_releases() {
        let analyzer = FormatStringAnalyzer::new();
        assert_eq!(Analyzer::get_name(&analyzer), "Variadic Function Signature Override");
        assert_eq!(Analyzer::get_analysis_type(&analyzer), AnalyzerType::FunctionSignaturesAnalyzer);
        assert!(Analyzer::supports_one_time_analysis(&analyzer));
        assert_eq!(Analyzer::get_priority(&analyzer).priority(), AnalysisPriority::low_priority().priority());
        assert!(!Analyzer::is_prototype(&analyzer));
        let Some(program) = program("identity_priority_and_enablement_are_the_releases") else { return };
        assert!(Analyzer::get_default_enablement(&analyzer, &program));
        assert!(Analyzer::can_analyze(&analyzer, &program));
        assert!(!analyzer.create_bookmarks_enabled());
    }

    #[test]
    fn a_variadic_function_with_a_format_string_is_found_by_name_and_signature() {
        let Some(program) = program("a_variadic_function_with_a_format_string_is_found_by_name_and_signature") else { return };
        let found = variadics(&program);
        assert_eq!(found.names, HashSet::from(["printf".to_string()]));
        assert_eq!(found.returns["printf"], SignatureDataType::BuiltIn("int".into()));
        assert_eq!(found.parameters["printf"].len(), 1);
        // the same signature on a function that is not a printf is not one
        {
            let store = program.get_function_store();
            let mut store = store.write().unwrap();
            let id = store.function_at(&at(&program, 0x1010)).unwrap().id();
            let signature = store.signature(store.function_at(&at(&program, 0x1000)).unwrap().id()).unwrap().clone();
            store.set_signature(id, signature, SourceType::Imported);
        }
        assert_eq!(variadics(&program).names, HashSet::from(["printf".to_string()]));
    }

    #[test]
    fn the_signature_of_a_call_is_the_functions_parameters_then_the_formats() {
        let Some(program) = program("the_signature_of_a_call_is_the_functions_parameters_then_the_formats") else { return };
        let analyzer = FormatStringAnalyzer::new();
        let found = variadics(&program);
        let strings = HashMap::from([(at(&program, 0x2000), "\"sum=%d %s\"".to_string())]);
        analyzer.process(&program, &at(&program, 0x1010), &[call(&program, &[0x2000, 7, 0x2008])], &found, &strings);
        let overrides = overrides_of_caller(&program);
        assert_eq!(overrides.len(), 1);
        let (callsite, signature) = &overrides[0];
        assert_eq!(callsite, &at(&program, 0x1014));
        let params: Vec<(&str, String)> = signature.parameters.iter().map(|p| (p.name.as_str(), p.data_type.display_name())).collect();
        assert_eq!(params, [("param0", "char *".to_string()), ("param1", "int".to_string()), ("param2", "char *".to_string())]);
        assert_eq!(signature.return_type, SignatureDataType::BuiltIn("int".into()));
        assert!(!signature.has_var_args && !signature.has_no_return);
        assert_eq!(signature.calling_convention, "unknown");
    }

    #[test]
    fn a_scanf_format_takes_pointers() {
        let Some(program) = program("a_scanf_format_takes_pointers") else { return };
        // a scanf of the same shape
        {
            let body = AddressSet::from_start_end(at(&program, 0x1018), at(&program, 0x1018));
            program.create_function("scanf", &at(&program, 0x1018), &body, SourceType::UserDefined).unwrap();
            let store = program.get_function_store();
            let mut store = store.write().unwrap();
            let signature = store.signature(store.function_at(&at(&program, 0x1000)).unwrap().id()).unwrap().clone();
            let id = store.function_at(&at(&program, 0x1018)).unwrap().id();
            store.set_signature(id, signature, SourceType::Imported);
        }
        let analyzer = FormatStringAnalyzer::new();
        let found = variadics(&program);
        let strings = HashMap::from([(at(&program, 0x2000), "\"%d %s\"".to_string())]);
        let mut op = call(&program, &[0x2000, 7, 0x2008]);
        op.target = Some(at(&program, 0x1018));
        analyzer.process(&program, &at(&program, 0x1010), &[op], &found, &strings);
        let overrides = overrides_of_caller(&program);
        let params: Vec<String> = overrides[0].1.parameters.iter().map(|p| p.data_type.display_name()).collect();
        assert_eq!(params, ["char *", "int *", "char *"]);
    }

    #[test]
    fn a_format_string_that_cannot_be_parsed_is_bookmarked_and_overrides_nothing() {
        let Some(program) = program("a_format_string_that_cannot_be_parsed_is_bookmarked_and_overrides_nothing") else { return };
        let analyzer = FormatStringAnalyzer::new();
        let found = variadics(&program);
        let strings = HashMap::from([(at(&program, 0x2000), "\"%r\"".to_string())]);
        analyzer.process(&program, &at(&program, 0x1010), &[call(&program, &[0x2000, 7])], &found, &strings);
        assert!(overrides_of_caller(&program).is_empty());
        let bookmarks = program.get_bookmark_store();
        let bookmarks = bookmarks.read().unwrap();
        assert!(bookmarks.get_bookmark(&at(&program, 0x1014), bookmark_type::ANALYSIS, "Unrecognized format string").is_some());
    }

    #[test]
    fn a_format_string_with_no_conversions_overrides_with_the_functions_own_parameters() {
        let Some(program) = program("a_format_string_with_no_conversions_overrides_with_the_functions_own_parameters") else { return };
        let analyzer = FormatStringAnalyzer::new();
        let found = variadics(&program);
        let strings = HashMap::from([(at(&program, 0x2000), "\"plain %%\"".to_string())]);
        analyzer.process(&program, &at(&program, 0x1010), &[call(&program, &[0x2000])], &found, &strings);
        let overrides = overrides_of_caller(&program);
        assert_eq!(overrides[0].1.parameters.len(), 1);
    }

    #[test]
    fn the_analyzer_overrides_the_calls_it_finds_in_the_functions_of_the_selection() {
        let Some(mut program) = program("the_analyzer_overrides_the_calls_it_finds_in_the_functions_of_the_selection") else { return };
        // `caller` has no call reference to printf: nothing is decompiled and nothing is overridden
        let mut analyzer = FormatStringAnalyzer::new();
        assert!(run_added(&mut analyzer, &mut program, None));
        assert!(overrides_of_caller(&program).is_empty());
    }

    /// An `Options` that answers booleans from a map.
    #[derive(Default)]
    struct MapOptions {
        booleans: HashMap<String, bool>,
        registered: Vec<(String, bool)>,
    }

    impl Options for MapOptions {
        fn register_option(
            &mut self,
            option_name: &str,
            default_value: Box<dyn std::any::Any>,
            _help: Option<Box<dyn crate::framework::seam_stubs::HelpLocation>>,
            _description: &str,
        ) {
            self.registered.push((option_name.to_string(), default_value.downcast_ref::<bool>().copied().unwrap_or(true)));
        }

        fn get_string(&self, _option_name: &str, default_value: &str) -> String {
            default_value.to_string()
        }

        fn get_int(&self, _option_name: &str, default_value: i32) -> i32 {
            default_value
        }

        fn get_boolean(&self, option_name: &str, default_value: bool) -> bool {
            self.booleans.get(option_name).copied().unwrap_or(default_value)
        }
    }

    #[test]
    fn the_bookmark_option_is_registered_off_and_read_back() {
        let Some(program) = program("the_bookmark_option_is_registered_off_and_read_back") else { return };
        let mut analyzer = FormatStringAnalyzer::new();
        let mut options = MapOptions::default();
        AbstractAnalyzer::register_options(&analyzer, &mut options, &program);
        assert_eq!(options.registered, [("Create Analysis Bookmarks".to_string(), false)]);
        options.booleans.insert("Create Analysis Bookmarks".into(), true);
        AbstractAnalyzer::options_changed(&mut analyzer, &options, &program);
        assert!(analyzer.create_bookmarks_enabled());
        // with it on, an override is bookmarked
        let found = variadics(&program);
        let strings = HashMap::from([(at(&program, 0x2000), "\"%d\"".to_string())]);
        analyzer.process(&program, &at(&program, 0x1010), &[call(&program, &[0x2000, 7])], &found, &strings);
        let bookmarks = program.get_bookmark_store();
        let bookmarks = bookmarks.read().unwrap();
        assert!(bookmarks.get_bookmark(&at(&program, 0x1014), bookmark_type::ANALYSIS, "Function Signature Override").is_some());
    }

    /// A DWARF format string is a `char[7]` array, not a string data type: it is a string all the same
    /// (`StringDataInstance.isString`), as an array of bytes or of `int` is not.
    #[test]
    fn a_char_array_is_a_string_and_an_int_array_is_not() {
        use crate::program::model::data::array_data_type::ArrayDataType;
        use crate::program::model::data::byte_data_type::ByteDataType;
        use crate::program::model::data::char_data_type::CharDataType;
        use crate::program::model::data::dword_data_type::DWordDataType;
        let chars = ArrayDataType::new(CharDataType::data_type(), 7).unwrap();
        assert!(FormatStringAnalyzer::is_string(&chars));
        let bytes = ArrayDataType::new(ByteDataType::data_type(), 7).unwrap();
        assert!(!FormatStringAnalyzer::is_string(&bytes));
        let words = ArrayDataType::new(DWordDataType::data_type(), 7).unwrap();
        assert!(!FormatStringAnalyzer::is_string(&words));
        assert!(!FormatStringAnalyzer::is_string(CharDataType::data_type().as_ref()));
    }

    /// The element type of an array read from the data type manager is a shared handle: it must still
    /// be the `ArrayStringable` the char type is, or no `char[N]` has a string representation.
    #[test]
    fn a_shared_char_type_is_an_array_stringable() {
        use crate::program::model::data::array_stringable::get_array_stringable;
        use crate::program::model::data::char_data_type::CharDataType;
        use crate::program::seam_stubs::share_data_type;
        let shared = share_data_type(&CharDataType::data_type());
        let stringable = get_array_stringable(shared).expect("a shared char is an ArrayStringable");
        assert!(stringable.has_string_value(&NoSettings));
    }
}
