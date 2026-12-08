//! Port of `ghidra.feature.fid.service.FidServiceUtil`.

use std::collections::HashSet;

use crate::program::database::function::function_store::FunctionId;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::AddressSetView;
use crate::program::model::symbol::Reference;

/// Computes the parent functions of a function (who calls me?): the functions that contain a call
/// reference to its entry point.
///
/// Port of `FidServiceUtil.computeParents`.
pub fn compute_parents(program: &ProgramDB, function: FunctionId) -> HashSet<FunctionId> {
    let functions = program.get_function_store();
    let functions = functions.read().unwrap_or_else(|p| p.into_inner());
    let references = program.get_reference_store();
    let references = references.read().unwrap_or_else(|p| p.into_inner());
    let mut results = HashSet::new();
    let Some(record) = functions.function(function) else { return results };
    for reference in references.references_to(record.entry()) {
        if reference.reference_type().is_call() {
            if let Some(parent) = functions.function_containing(&reference.from_address()) {
                results.insert(parent.id());
            }
        }
    }
    results
}

/// Computes the child functions of a function (who do I call?): the functions that a call
/// reference from its body points at the entry point of.
///
/// Port of `FidServiceUtil.computeChildren`.
pub fn compute_children(program: &ProgramDB, function: FunctionId) -> HashSet<FunctionId> {
    let functions = program.get_function_store();
    let functions = functions.read().unwrap_or_else(|p| p.into_inner());
    let references = program.get_reference_store();
    let references = references.read().unwrap_or_else(|p| p.into_inner());
    let mut results = HashSet::new();
    let Some(record) = functions.function(function) else { return results };
    for range in record.body().address_ranges() {
        for address in references.source_addresses(range.min_address(), range.max_address()) {
            for reference in references.references_from(address) {
                if reference.reference_type().is_call() {
                    if let Some(child) = functions.function_at(&reference.to_address()) {
                        results.insert(child.id());
                    }
                }
            }
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feature::fid::hash::test_support::{function_with_body, toy_address, toy_program};
    use crate::program::model::symbol::{RefType, SourceType};

    /// Functions at 0x1000, 0x1002 and 0x1004 (two code units each); calls 0x1000 -> 0x1002,
    /// 0x1001 -> 0x1004 and 0x1004 -> 0x1002, and a jump 0x1002 -> 0x1004.
    fn program() -> (std::sync::Arc<ProgramDB>, [FunctionId; 3]) {
        let program = toy_program(&[0x31, 0x00, 0x31, 0x00, 0x31, 0x00, 0x31, 0x00]);
        let ids = [0x1000, 0x1002, 0x1004].map(|entry| function_with_body(&program, entry, &[(entry, entry + 1)]).id());
        let add = |from: i64, to: i64, ty: RefType| {
            program
                .get_reference_store()
                .write()
                .unwrap()
                .add_memory_reference(toy_address(&program, from), toy_address(&program, to), ty, SourceType::Analysis, 0)
                .unwrap();
        };
        add(0x1000, 0x1002, RefType::UnconditionalCall);
        add(0x1001, 0x1004, RefType::UnconditionalCall);
        add(0x1004, 0x1002, RefType::UnconditionalCall);
        add(0x1002, 0x1004, RefType::UnconditionalJump);
        (program, ids)
    }

    #[test]
    fn the_children_are_the_functions_a_call_from_the_body_enters() {
        let (program, [a, b, c]) = program();
        assert_eq!(compute_children(&program, a), HashSet::from([b, c]));
        assert_eq!(compute_children(&program, c), HashSet::from([b]));
        assert!(compute_children(&program, b).is_empty(), "a jump is not a call");
    }

    #[test]
    fn the_parents_are_the_functions_containing_a_call_to_the_entry() {
        let (program, [a, b, c]) = program();
        assert_eq!(compute_parents(&program, b), HashSet::from([a, c]));
        assert_eq!(compute_parents(&program, c), HashSet::from([a]), "the jump from b does not count");
        assert!(compute_parents(&program, a).is_empty());
    }

    #[test]
    fn a_call_into_the_middle_of_a_function_is_not_a_child() {
        let (program, [a, ..]) = program();
        // 0x1001 is inside b's body: not the entry of any function
        program
            .get_reference_store()
            .write()
            .unwrap()
            .add_memory_reference(
                toy_address(&program, 0x1000),
                toy_address(&program, 0x1003),
                RefType::UnconditionalCall,
                SourceType::Analysis,
                1,
            )
            .unwrap();
        assert_eq!(compute_children(&program, a).len(), 2);
    }
}
