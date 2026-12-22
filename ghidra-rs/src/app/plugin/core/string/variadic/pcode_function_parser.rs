//! Port of `ghidra.app.plugin.core.string.variadic.PcodeFunctionParser`: finds, in the p-code of a
//! decompiled function, the calls to variadic functions that pass a format string.
//!
//! # Rust shape
//!
//! Java takes the `PcodeOpAST`s of the `HighFunction`; the decompile here gives the `CALL` ops as
//! [`PcodeCallOp`] values (the only ops the parser looks at). `addressToCandidateData` maps the
//! address of each defined string that contains a `%` to its `getDefaultValueRepresentation` text,
//! which is all the parser takes from the `Data` for a whole string; for an offcut reference into a
//! larger string it looks the containing `Data` up in the program.
//!
//! The parameter count and signature of a callee are the function store's
//! ([`StoredSignature`](crate::program::database::function::StoredSignature)); a parameter's
//! source is the signature's (the store keeps one source for the whole signature, where Java keeps
//! one per parameter).

use std::collections::{HashMap, HashSet};

use crate::app::decompiler::decompile_results::PcodeCallOp;
use crate::app::plugin::core::string::variadic::function_call_data::FunctionCallData;
use crate::program::database::ProgramDB;
use crate::program::model::address::{Address, AddressFactory};
use crate::program::model::data::char_data_type::CharDataType;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::function_definition_value::SignatureDataType;
use crate::program::model::data::signed_char_data_type::SignedCharDataType;
use crate::program::model::data::string_data_instance::{get_string_data_instance, StringDataInstance};
use crate::program::model::data::unsigned_char_data_type::UnsignedCharDataType;
use crate::program::model::data::wide_char_data_type::WideCharDataType;
use crate::program::model::mem::{ByteMemBufferImpl, Memory};
use crate::program::model::symbol::SourceType;

/// `NULL_TERMINATOR_PROBE`: the length passed to ask a string to find its own end.
const NULL_TERMINATOR_PROBE: i32 = -1;

/// The most bytes of memory read for one format string probe.
const MAX_PROBE_BYTES: usize = 4096;

/// The parser. Port of `PcodeFunctionParser`.
pub struct PcodeFunctionParser<'a> {
    program: &'a ProgramDB,
}

impl<'a> PcodeFunctionParser<'a> {
    /// `PcodeFunctionParser(Program)`.
    pub fn new(program: &'a ProgramDB) -> Self {
        PcodeFunctionParser { program }
    }

    /// `parseFunctionForCallData`: take the `CALL` ops of a function and find the calls to
    /// variadic functions that use format strings.
    ///
    /// * `pcode_ops`: the `CALL` ops of the function.
    /// * `address_to_candidate_data`: the address of each defined string that holds a `%`, to its
    ///   default value representation.
    /// * `variadic_function_names`: the variadic functions to look for.
    ///
    /// Returns the calls found, in the order of the ops.
    pub fn parse_function_for_call_data(
        &self,
        pcode_ops: &[PcodeCallOp],
        address_to_candidate_data: &HashMap<Address, String>,
        variadic_function_names: &HashSet<String>,
    ) -> Vec<FunctionCallData> {
        let mut call_data = Vec::new();
        for call_op in pcode_ops {
            let Some(call_target) = &call_op.target else { continue };
            let Some((name, parameter_count, signature_set, parameters)) = self.callee(call_target) else { continue };
            if !variadic_function_names.contains(&name) {
                continue;
            }
            // `<=` since the first input of the call is the call target, and so not a function
            // argument
            if call_op.arguments.len() < parameter_count {
                continue;
            }
            let has_defined_format_string =
                self.search_for_variadic_call_data(call_op, parameter_count, &name, address_to_candidate_data, &mut call_data);
            if !has_defined_format_string {
                self.search_for_hidden_format_strings(call_op, parameter_count, &name, signature_set, &parameters, &mut call_data);
            }
        }
        call_data
    }

    /// The function at `target`: its name, parameter count, whether its signature was set (its
    /// source is not `DEFAULT`) and its parameters' types.
    ///
    /// `searchForHiddenFormatStrings` reads the format parameter with `Function.getParameter(int)`.
    /// For a thunk that is `null` in the release: `FunctionDB.getParameterCount` follows the thunk
    /// to the function it thunks, but `getParameter(int)` reads the thunk's own (empty) variables.
    /// So a call through a thunk, as every call to a function of an object module's EXTERNAL block
    /// is, never has a hidden format string found: the "signature set" answer is false for it.
    fn callee(&self, target: &Address) -> Option<(String, usize, bool, Vec<SignatureDataType>)> {
        let store = self.program.get_function_store();
        let store = store.read().unwrap_or_else(|p| p.into_inner());
        let function = store.function_at(target)?;
        let id = function.id();
        let name = self.program.function_name_at(function.entry())?;
        let parameters: Vec<SignatureDataType> =
            store.signature(id).map(|s| s.parameters.iter().map(|p| p.data_type.clone()).collect()).unwrap_or_default();
        Some((name, parameters.len(), !function.is_thunk() && store.signature_source(id) != SourceType::Default, parameters))
    }

    /// `convertAddressToRamSpace`: the address in the default address space with the offset of
    /// `address`.
    fn convert_address_to_ram_space(&self, offset: u64) -> Option<Address> {
        let space = self.program.get_language().get_address_factory().get_default_address_space()?;
        Some(space.address(offset as i64))
    }

    /// `searchForVariadicCallData`: the format string is the last parameter of the function (the
    /// `...` is not a parameter). It is a defined string, or an offcut reference into one.
    fn search_for_variadic_call_data(
        &self,
        call_op: &PcodeCallOp,
        parameter_count: usize,
        function_name: &str,
        address_to_candidate_data: &HashMap<Address, String>,
        call_data: &mut Vec<FunctionCallData>,
    ) -> bool {
        // input 0 is the call target, so the format string is input `parameter_count`
        let Some(v) = parameter_count.checked_sub(1).and_then(|slot| call_op.arguments.get(slot)) else { return false };
        let Some(ram_space_address) = self.convert_address_to_ram_space(v.offset) else { return false };
        if let Some(representation) = address_to_candidate_data.get(&ram_space_address) {
            call_data.push(FunctionCallData::new(call_op.site.clone(), function_name, representation.clone()));
            return true;
        }
        // check for offcut references into a larger defined string
        let Some(containing) = self.program.defined_data_containing(&ram_space_address) else { return false };
        if !address_to_candidate_data.contains_key(containing.address()) {
            return false;
        }
        let memory = self.program.get_memory();
        let memory = memory.read().unwrap_or_else(|p| p.into_inner());
        let big_endian = self.program.get_language().is_big_endian();
        let mut bytes = vec![0u8; containing.length()];
        let read = memory.get_bytes(containing.address(), &mut bytes);
        bytes.truncate(read);
        let buffer = ByteMemBufferImpl::new(containing.address().clone(), bytes, big_endian);
        let data_type = containing.data_type();
        let settings = data_type.get_default_settings();
        let entire = get_string_data_instance(&**data_type, &buffer, &*settings, containing.length() as i32);
        let offset = ram_space_address.offset() - containing.address().offset();
        let Some(sub_string) = entire.get_byte_offcut(offset as i32).get_string_value() else { return false };
        call_data.push(FunctionCallData::new(call_op.site.clone(), function_name, sub_string));
        true
    }

    /// `searchForHiddenFormatStrings`: the call has no format string defined as a string; when the
    /// function is a variadic one, read the bytes the argument points to as a string and see
    /// whether it is a format string.
    fn search_for_hidden_format_strings(
        &self,
        call_op: &PcodeCallOp,
        parameter_count: usize,
        function_name: &str,
        signature_set: bool,
        parameters: &[SignatureDataType],
        call_data: &mut Vec<FunctionCallData>,
    ) {
        let Some(format_string_slot) = parameter_count.checked_sub(1) else { return };
        if !signature_set {
            return;
        }
        let Some(SignatureDataType::Pointer { target, .. }) = parameters.get(format_string_slot) else { return };
        // +1 in Java since the first input of the call is the call target address
        let Some(argument) = call_op.arguments.get(format_string_slot) else { return };
        if !argument.is_constant {
            return;
        }
        let Some(candidate) = self.find_null_terminated_string(argument.offset, target.as_deref()) else { return };
        if candidate.contains('%') {
            call_data.push(FunctionCallData::new(call_op.site.clone(), function_name, candidate));
        }
    }

    /// `findNullTerminatedString`: the string whose characters are of the type `char_type` that
    /// starts at the address with the constant `offset`, or `None` if it is not a constant, the
    /// type is not a character type or there is no string there.
    pub(crate) fn find_null_terminated_string(&self, offset: u64, char_type: Option<&SignatureDataType>) -> Option<String> {
        let ram_space_address = self.convert_address_to_ram_space(offset)?;
        let data_type: Box<dyn DataType> = match char_type? {
            SignatureDataType::BuiltIn(name) => match name.as_str() {
                "char" => Box::new(CharDataType::new(None)),
                "schar" => Box::new(SignedCharDataType::new(None)),
                "uchar" => Box::new(UnsignedCharDataType::new(None)),
                "wchar_t" => Box::new(WideCharDataType::new(None)),
                _ => return None,
            },
            _ => return None,
        };
        let memory = self.program.get_memory();
        let memory = memory.read().unwrap_or_else(|p| p.into_inner());
        let mut bytes = vec![0u8; MAX_PROBE_BYTES];
        let read = memory.get_bytes(&ram_space_address, &mut bytes);
        if read == 0 {
            return None;
        }
        bytes.truncate(read);
        let big_endian = self.program.get_language().is_big_endian();
        let buffer = ByteMemBufferImpl::new(ram_space_address, bytes, big_endian);
        let settings = data_type.get_default_settings();
        // `StringDataInstance.getStringDataInstance` checks that the type is appropriate and gives
        // the null instance, of length -1, if it is not
        let detected_length = get_string_data_instance(&*data_type, &buffer, &*settings, NULL_TERMINATOR_PROBE).get_string_length();
        if detected_length == -1 {
            return None;
        }
        StringDataInstance::new_element(&*data_type, &*settings, &buffer, detected_length, true).get_string_value()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::decompiler::decompile_results::CallOpInput;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
    use crate::program::database::function::StoredSignature;
    use crate::program::model::address::AddressSet;
    use crate::program::model::data::function_definition_value::ParameterValue;

    const FORMAT: &[u8] = b"sum=%d\n\0plain\0";

    /// `printf(char *, ...)` at 0x1000 with its signature applied, a function `caller` at 0x1010,
    /// and the string `sum=%d\n` at 0x2000.
    fn program(test: &str) -> Option<ProgramDB> {
        let program = x86_program(
            test,
            &[
                Block { name: ".text", start: 0x1000, bytes: &[0xc3; 0x20], execute: true },
                Block { name: ".rodata", start: 0x2000, bytes: FORMAT, execute: false },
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

    fn call(program: &ProgramDB, arguments: &[u64]) -> PcodeCallOp {
        PcodeCallOp {
            site: at(program, 0x1014),
            target: Some(at(program, 0x1000)),
            arguments: arguments.iter().map(|&offset| CallOpInput { is_constant: true, offset }).collect(),
        }
    }

    fn names(names: &[&str]) -> HashSet<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn a_call_with_a_defined_format_string_is_found() {
        let Some(program) = program("a_call_with_a_defined_format_string_is_found") else { return };
        let parser = PcodeFunctionParser::new(&program);
        let candidates = HashMap::from([(at(&program, 0x2000), "\"sum=%d\\n\"".to_string())]);
        let found = parser.parse_function_for_call_data(&[call(&program, &[0x2000, 5])], &candidates, &names(&["printf"]));
        assert_eq!(found, vec![FunctionCallData::new(at(&program, 0x1014), "printf", "\"sum=%d\\n\"")]);
    }

    #[test]
    fn a_call_to_a_function_that_is_not_variadic_is_not() {
        let Some(program) = program("a_call_to_a_function_that_is_not_variadic_is_not") else { return };
        let parser = PcodeFunctionParser::new(&program);
        let candidates = HashMap::from([(at(&program, 0x2000), "\"sum=%d\"".to_string())]);
        // the callee is not in the set of variadic names
        assert!(parser.parse_function_for_call_data(&[call(&program, &[0x2000, 5])], &candidates, &names(&["scanf"])).is_empty());
        // a call whose target is no function
        let mut op = call(&program, &[0x2000, 5]);
        op.target = Some(at(&program, 0x1008));
        assert!(parser.parse_function_for_call_data(&[op], &candidates, &names(&["printf"])).is_empty());
        // no target at all
        let mut op = call(&program, &[0x2000, 5]);
        op.target = None;
        assert!(parser.parse_function_for_call_data(&[op], &candidates, &names(&["printf"])).is_empty());
    }

    #[test]
    fn a_call_with_no_argument_beyond_the_parameters_is_skipped() {
        let Some(program) = program("a_call_with_no_argument_beyond_the_parameters_is_skipped") else { return };
        let parser = PcodeFunctionParser::new(&program);
        let candidates = HashMap::from([(at(&program, 0x2000), "\"%d\"".to_string())]);
        // `getNumInputs() <= getParameterCount()`: just the target, no arguments
        assert!(parser.parse_function_for_call_data(&[call(&program, &[])], &candidates, &names(&["printf"])).is_empty());
        // the format string alone is enough: one parameter, one argument
        assert_eq!(parser.parse_function_for_call_data(&[call(&program, &[0x2000])], &candidates, &names(&["printf"])).len(), 1);
    }

    #[test]
    fn a_string_not_defined_is_probed_for_a_format() {
        let Some(program) = program("a_string_not_defined_is_probed_for_a_format") else { return };
        let parser = PcodeFunctionParser::new(&program);
        // no defined string at 0x2000: the bytes there are read as a string, which holds a `%`
        let found = parser.parse_function_for_call_data(&[call(&program, &[0x2000, 5])], &HashMap::new(), &names(&["printf"]));
        assert_eq!(found, vec![FunctionCallData::new(at(&program, 0x1014), "printf", "sum=%d\n")]);
        // the string at 0x2008 has no `%`
        assert!(parser.parse_function_for_call_data(&[call(&program, &[0x2008, 5])], &HashMap::new(), &names(&["printf"])).is_empty());
        // an argument that is not a constant is not a string address
        let mut op = call(&program, &[0x2000, 5]);
        op.arguments[0].is_constant = false;
        assert!(parser.parse_function_for_call_data(&[op], &HashMap::new(), &names(&["printf"])).is_empty());
    }

    #[test]
    fn a_function_whose_signature_was_not_set_is_not_probed() {
        let Some(program) = program("a_function_whose_signature_was_not_set_is_not_probed") else { return };
        {
            let store = program.get_function_store();
            let mut store = store.write().unwrap();
            let id = store.function_at(&at(&program, 0x1000)).unwrap().id();
            assert!(store.set_signature_source(id, SourceType::Default));
        }
        let parser = PcodeFunctionParser::new(&program);
        assert!(parser.parse_function_for_call_data(&[call(&program, &[0x2000, 5])], &HashMap::new(), &names(&["printf"])).is_empty());
    }

    #[test]
    fn a_call_through_a_thunk_is_not_probed_for_a_hidden_format_string() {
        let Some(program) = program("a_call_through_a_thunk_is_not_probed_for_a_hidden_format_string") else { return };
        let thunk_entry = at(&program, 0x1008);
        let target = program.get_function_store().read().unwrap().function_at(&at(&program, 0x1000)).unwrap().id();
        let body = AddressSet::from_start_end(thunk_entry.clone(), thunk_entry.clone());
        program.create_thunk_function("printf_thunk", &thunk_entry, &body, target, SourceType::Imported).unwrap();
        let parser = PcodeFunctionParser::new(&program);
        let names = names(&["printf", "printf_thunk"]);
        // the thunk has the parameter count of printf, one, yet no parameter of its own to read
        let mut op = call(&program, &[0x2000, 5]);
        op.target = Some(thunk_entry);
        assert!(parser.parse_function_for_call_data(&[op], &HashMap::new(), &names).is_empty());
        // the same call straight to printf does find the format string
        let found = parser.parse_function_for_call_data(&[call(&program, &[0x2000, 5])], &HashMap::new(), &names);
        assert_eq!(found.len(), 1);
    }

    #[test]
    fn a_null_terminated_string_is_read_with_the_type_of_the_pointer() {
        let Some(program) = program("a_null_terminated_string_is_read_with_the_type_of_the_pointer") else { return };
        let parser = PcodeFunctionParser::new(&program);
        let char_type = SignatureDataType::BuiltIn("char".into());
        assert_eq!(parser.find_null_terminated_string(0x2000, Some(&char_type)).as_deref(), Some("sum=%d\n"));
        assert_eq!(parser.find_null_terminated_string(0x2008, Some(&char_type)).as_deref(), Some("plain"));
        // not a character type, no type, no memory
        assert_eq!(parser.find_null_terminated_string(0x2000, Some(&SignatureDataType::BuiltIn("int".into()))), None);
        assert_eq!(parser.find_null_terminated_string(0x2000, None), None);
        assert_eq!(parser.find_null_terminated_string(0x9000, Some(&char_type)), None);
    }
}
