//! The call-site prototype overrides of `HighFunctionDBUtil` over a [`ProgramDB`]: `writeOverride`,
//! the reading back that `HighFunction.grabOverrides` does with `readOverride`, and
//! `getFirstVarArg`.
//!
//! In Java an override is a label symbol `prt_<address>_<hash>` placed at the call-site address in
//! the `override` namespace of the function, and the hash names a function-definition data type
//! (category `/AutoCat`, name `dt_<hash>`) that holds the signature. The program model of this
//! crate has neither function namespaces nor a data-type manager to put such types in, and its
//! function signatures are plain values ([`FunctionDefinitionValue`]); the override is therefore
//! kept in the function store, keyed by function and call site ([`FunctionStore::set_call_override`]),
//! and is the signature itself. The decompiler reads it back in
//! [`DecompInterface`](crate::app::decompiler::DecompInterface) as `HighFunction.encode` writes
//! `<override><protooverride>`.
//!
//! The trait method [`HighFunctionDBUtil::write_override`](crate::program::model::pcode::high_function_db_util::HighFunctionDBUtil)
//! keeps its seam (it has no implementer behind it); this is the concrete path analysis uses, as
//! `recovered_prototype_commit` is for `commitParamsToDatabase`.

use crate::program::database::function::FunctionId;
use crate::program::database::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::function_definition_value::FunctionDefinitionValue;
use crate::program::model::symbol::Reference;
use crate::util::exception::InvalidInputException;

/// `HighFunctionDBUtil.AUTO_CAT`: the category the override signatures are stored in.
pub const AUTO_CAT: &str = "/AutoCat";

/// `DataTypeSymbol`'s name root for call-prototype overrides (`new DataTypeSymbol(fsig, "prt",
/// AUTO_CAT)`).
pub const OVERRIDE_NAME_ROOT: &str = "prt";

/// `HighFunctionDBUtil.writeOverride`: commit an overriding prototype for the call at `callsite`
/// of the function whose entry point is `function`. The override applies only to the call site
/// in that function; calls to the same callee elsewhere are unaffected. Used for indirect calls
/// and for calls to a function with a variable number of parameters. An override already at the
/// call site is replaced (`writeSymbol(..., clearold = true)`).
///
/// Java copies the signature into a fresh `FunctionDefinitionDataType` (calling convention,
/// arguments, return type, `hasVarArgs`, `hasNoReturn`) renamed after its hash; the copy here is
/// the stored value.
///
/// # Errors
/// [`InvalidInputException`] when `function` is not a function of the program (Java: "Could not
/// create \"override\" namespace").
pub fn write_override(
    program: &ProgramDB,
    function: &Address,
    callsite: &Address,
    sig: &FunctionDefinitionValue,
) -> Result<(), InvalidInputException> {
    let store = program.get_function_store();
    let mut store = store.write().unwrap_or_else(|p| p.into_inner());
    let Some(id) = store.function_at(function).map(|f| f.id()) else {
        return Err(InvalidInputException("Could not create \"override\" namespace".to_string()));
    };
    let fsig = FunctionDefinitionValue {
        name: "tmpname".to_string(),
        category: AUTO_CAT.to_string(),
        comment: None,
        return_type: sig.return_type.clone(),
        parameters: sig.parameters.clone(),
        has_var_args: sig.has_var_args,
        has_no_return: sig.has_no_return,
        calling_convention: sig.calling_convention.clone(),
    };
    store.set_call_override(id, callsite.clone(), fsig);
    Ok(())
}

/// The call prototype overrides of the function `id`, by call-site address, in address order
/// (`HighFunction.grabOverrides` with `HighFunctionDBUtil.readOverride` on each `prt_` label of the
/// function's `override` namespace).
pub fn read_overrides(program: &ProgramDB, id: FunctionId) -> Vec<(Address, FunctionDefinitionValue)> {
    let store = program.get_function_store();
    let store = store.read().unwrap_or_else(|p| p.into_inner());
    store.call_overrides(id).map(|(addr, sig)| (addr.clone(), sig.clone())).collect()
}

/// `HighFunctionDBUtil.getFirstVarArg`: if there is a call at `addr` to a function that takes
/// variable arguments, the index of the first variable argument (that function's parameter
/// count); `-1` otherwise. Only the primary call reference of the address is looked at.
pub fn get_first_var_arg(program: &ProgramDB, addr: &Address) -> i32 {
    for reference in program.references_from(addr) {
        if reference.is_primary() && reference.reference_type().is_call() {
            let store = program.get_function_store();
            let store = store.read().unwrap_or_else(|p| p.into_inner());
            if let Some(func) = store.function_at(&reference.to_address()) {
                if let Some(sig) = store.signature(func.id()) {
                    if sig.has_var_args {
                        return sig.parameters.len() as i32;
                    }
                }
            }
            break;
        }
    }
    -1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
    use crate::program::model::address::AddressSet;
    use crate::program::model::symbol::SourceType;
    use crate::program::model::data::function_definition_value::{ParameterValue, SignatureDataType};

    /// `ret` at 0x1000 (function `f`), `ret` at 0x1010 (function `g`).
    fn program(test: &str) -> Option<ProgramDB> {
        let program = x86_program(test, &[Block { name: ".text", start: 0x1000, bytes: &[0xc3; 0x20], execute: true }])?;
        for (name, offset) in [("f", 0x1000), ("g", 0x1010)] {
            let body = AddressSet::from_start_end(at(&program, offset), at(&program, offset));
            program.create_function(name, &at(&program, offset), &body, SourceType::UserDefined).unwrap();
        }
        Some(program)
    }

    fn signature(params: usize) -> FunctionDefinitionValue {
        FunctionDefinitionValue {
            name: "printf".into(),
            category: "/".into(),
            comment: None,
            return_type: SignatureDataType::BuiltIn("int".into()),
            parameters: (0..params)
                .map(|i| ParameterValue { name: format!("param{i}"), data_type: SignatureDataType::BuiltIn("int".into()), comment: None })
                .collect(),
            has_var_args: false,
            has_no_return: false,
            calling_convention: "unknown".into(),
        }
    }

    #[test]
    fn an_override_is_kept_per_function_and_call_site_and_replaced_by_the_next_write() {
        let Some(program) = program("an_override_is_kept_per_function_and_call_site_and_replaced_by_the_next_write") else { return };
        let (f, g) = (at(&program, 0x1000), at(&program, 0x1010));
        let id = |entry: &Address| program.get_function_store().read().unwrap().function_at(entry).unwrap().id();
        write_override(&program, &f, &at(&program, 0x1004), &signature(2)).unwrap();
        write_override(&program, &f, &at(&program, 0x1008), &signature(1)).unwrap();
        let read = read_overrides(&program, id(&f));
        assert_eq!(read.iter().map(|(a, _)| a.offset()).collect::<Vec<_>>(), vec![0x1004, 0x1008]);
        assert_eq!(read[0].1.parameters.len(), 2);
        assert_eq!(read[0].1.name, "tmpname");
        assert_eq!(read[0].1.category, AUTO_CAT);
        // the same call site again replaces it
        write_override(&program, &f, &at(&program, 0x1004), &signature(3)).unwrap();
        let read = read_overrides(&program, id(&f));
        assert_eq!(read.len(), 2);
        assert_eq!(read[0].1.parameters.len(), 3);
        // another function's overrides are its own
        assert!(read_overrides(&program, id(&g)).is_empty());
    }

    #[test]
    fn writing_to_an_address_that_is_no_function_fails() {
        let Some(program) = program("writing_to_an_address_that_is_no_function_fails") else { return };
        let error = write_override(&program, &at(&program, 0x1004), &at(&program, 0x1008), &signature(1)).unwrap_err();
        assert!(error.0.contains("override"));
    }

    #[test]
    fn removing_a_function_removes_its_overrides() {
        let Some(program) = program("removing_a_function_removes_its_overrides") else { return };
        let f = at(&program, 0x1000);
        write_override(&program, &f, &at(&program, 0x1004), &signature(1)).unwrap();
        let id = program.get_function_store().read().unwrap().function_at(&f).unwrap().id();
        assert!(program.remove_function(&f));
        assert!(read_overrides(&program, id).is_empty());
    }

    #[test]
    fn without_a_call_reference_there_is_no_first_var_arg() {
        let Some(program) = program("without_a_call_reference_there_is_no_first_var_arg") else { return };
        assert_eq!(get_first_var_arg(&program, &at(&program, 0x1004)), -1);
    }
}
