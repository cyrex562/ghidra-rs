//! Tests of the DWARF import over real compiler output: the `gcc -g` fixtures
//! `funcs-O0-g` and `funcs-O2-g` (DWARF 5, x86-64), read from their sections.
//!
//! They need the local Ghidra distribution for the x86-64 language; a test that cannot find one
//! says so and returns.

use std::sync::Arc;

use crate::app::plugin::core::analysis::dwarf_analyzer::{DWARFAnalyzer, DWARF_LOADED_OPTION_NAME};
use crate::app::plugin::core::analysis::parity::{frames_from_store, signatures_from_program, FrameVariableRow};
use crate::app::services::abstract_analyzer::AbstractAnalyzer;
use crate::app::services::analyzer::Analyzer;
use crate::app::util::importer::message_log::MessageLog;
use crate::format::dwarf::attribs::dwarf_attribute_id::DWARFAttributeId;
use crate::format::dwarf::dwarf_data_type_manager::DWARFType;
use crate::format::dwarf::dwarf_function::DWARFFunction;
use crate::format::dwarf::dwarf_import_options::DWARFImportOptions;
use crate::format::dwarf::dwarf_program::DWARFProgram;
use crate::format::dwarf::dwarf_tag::DWARFTag;
use crate::format::dwarf::dwarf_test_support::{fixture_program, FUNCS_O0_G, FUNCS_O2_G};
use crate::format::dwarf::expression::dwarf_expression::DWARFExpression;
use crate::format::dwarf::expression::dwarf_expression_opcode::DWARFExpressionOpCode;
use crate::format::dwarf::sectionprovider::base_section_provider::BaseSectionProvider;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{AddressSet, AddressSetView};
use crate::program::model::data::function_definition_value::SignatureDataType;
use crate::util::task::DummyMonitor;

/// The program of a fixture, its DWARF read but nothing imported.
fn indexed(test: &str, elf: &[u8]) -> Option<(ProgramDB, Arc<DWARFProgram>)> {
    let db = fixture_program(test, elf)?;
    let provider = BaseSectionProvider::new(Arc::new(db.shared_handle()));
    let prog = DWARFProgram::new(&db, DWARFImportOptions::new(), Box::new(provider)).unwrap();
    prog.init(&DummyMonitor).unwrap();
    Some((db, prog))
}

/// The program of a fixture, with the DWARF analyzer's import done.
fn imported(test: &str, elf: &[u8]) -> Option<ProgramDB> {
    let mut db = fixture_program(test, elf)?;
    let mut analyzer = DWARFAnalyzer::new();
    assert!(Analyzer::can_analyze(&analyzer, &db));
    let mut log = MessageLog::new();
    let imported = AbstractAnalyzer::added(&mut analyzer, &mut db, &AddressSet::new(), &DummyMonitor, &mut log).unwrap();
    assert!(imported, "{}", log);
    Some(db)
}

fn subprograms<'a>(prog: &'a DWARFProgram) -> Vec<(String, crate::format::dwarf::die_aggregate::DIEAggregate<'a>)> {
    prog.get_die_container()
        .all_aggregates()
        .filter(|diea| diea.get_tag() == Some(DWARFTag::DwTagSubprogram))
        .map(|diea| (diea.get_name().unwrap_or_default(), diea))
        .collect()
}

#[test]
fn the_compilation_unit_header_and_root_die_are_read() {
    let Some((_db, prog)) = indexed("the_compilation_unit_header_and_root_die_are_read", FUNCS_O0_G) else { return };
    let units = prog.get_die_container().get_compilation_units();
    assert_eq!(units.len(), 1);
    let cu = &units[0];
    assert_eq!(cu.get_dwarf_version(), 5);
    assert_eq!(cu.get_pointer_size(), 8);
    assert_eq!(cu.get_int_size(), 4);
    assert_eq!(cu.get_unit_number(), 0);
    assert!(cu.get_name().is_some_and(|n| n.ends_with("funcs.c")), "{:?}", cu.get_name());
    assert!(cu.get_producer().is_some_and(|p| p.starts_with("GNU C")), "{:?}", cu.get_producer());
    assert!(cu.get_language() > 0, "{}", cu.get_language());
    assert!(cu.get_compile_directory().is_some());
    // the unit covers the program's code: its low_pc is the first function's
    assert_eq!(cu.get_pc_range().from(), 0x401156);
    assert!(cu.get_line().is_some_and(|line| line.get_end_offset() > 0), "the .debug_line table was read");
    assert!(cu.get_abbreviation(1).is_some());
    assert!(cu.get_abbreviation(0).is_none(), "code 0 ends the DIE list and is no abbreviation");
    assert!(prog.get_import_summary().get_die_count() > 20);
    assert_eq!(prog.get_import_summary().get_comp_unit_count(), 1);
    assert_eq!(prog.get_import_summary().get_dwarf_versions(), vec![5]);
}

#[test]
fn the_dies_form_a_tree_whose_subprograms_are_the_programs_functions() {
    let Some((_db, prog)) = indexed("the_dies_form_a_tree_whose_subprograms_are_the_programs_functions", FUNCS_O0_G) else {
        return;
    };
    let container = prog.get_die_container();
    let root = container.get_die_by_index(0).unwrap();
    assert_eq!(root.get_tag(), Some(DWARFTag::DwTagCompileUnit));
    assert_eq!(root.get_depth(), 0);
    assert!(root.get_parent().is_none());
    let names: Vec<String> = subprograms(&prog).into_iter().map(|(n, _)| n).collect();
    for expected in ["leaf_add", "fact", "triple", "apply", "classify", "die", "main"] {
        assert!(names.iter().any(|n| n == expected), "{expected} in {names:?}");
    }
    // every subprogram DIE is a child of the compile unit, and its parameters are its children
    let leaf_add = subprograms(&prog).into_iter().find(|(n, _)| n == "leaf_add").unwrap().1;
    assert_eq!(leaf_add.get_head_fragment().get_parent().map(|p| p.get_index()), Some(0));
    let params = leaf_add.get_function_param_list();
    assert_eq!(params.iter().map(|p| p.get_name().unwrap()).collect::<Vec<_>>(), vec!["a", "b"]);
    assert!(params.iter().all(|p| p.get_tag() == Some(DWARFTag::DwTagFormalParameter)));
    assert_eq!(leaf_add.get_head_fragment().get_children().len(), 2);
    // a parameter's type reference leads to the base type "int"
    let int = params[0].get_type_ref().unwrap();
    assert_eq!(int.get_tag(), Some(DWARFTag::DwTagBaseType));
    assert_eq!(int.get_name().as_deref(), Some("int"));
    assert_eq!(int.get_unsigned_long(DWARFAttributeId::DwAtByteSize, -1), 4);
}

#[test]
fn a_subprograms_attributes_are_read_with_their_forms() {
    let Some((_db, prog)) = indexed("a_subprograms_attributes_are_read_with_their_forms", FUNCS_O0_G) else { return };
    let all = subprograms(&prog);
    let find = |name: &str| all.iter().find(|(n, _)| n == name).unwrap().1.clone();
    let leaf_add = find("leaf_add");
    let range = leaf_add.get_pc_range();
    assert_eq!((range.from(), range.to()), (0x401156, 0x401171));
    assert!(leaf_add.get_bool(DWARFAttributeId::DwAtExternal, false));
    assert!(!find("triple").get_bool(DWARFAttributeId::DwAtExternal, false), "triple is static");
    assert!(find("die").get_bool(DWARFAttributeId::DwAtNoreturn, false));
    assert!(!leaf_add.get_bool(DWARFAttributeId::DwAtNoreturn, false));
    // the frame base is the call frame CFA
    let frame_base = leaf_add.get_location_list(DWARFAttributeId::DwAtFrameBase).unwrap();
    let location = frame_base.get_location_containing(0x401156).unwrap();
    let cu = leaf_add.get_head_fragment().get_compilation_unit_arc();
    let expression = DWARFExpression::read(location.get_expr(), cu.as_ref()).unwrap();
    assert_eq!(expression.get_instruction_count(), 1);
    assert_eq!(expression.get_instruction(0).unwrap().opcode, DWARFExpressionOpCode::DW_OP_call_frame_cfa);
    // a parameter's location is frame base relative: DW_OP_fbreg -20
    let a = leaf_add.get_function_param_list().into_iter().next().unwrap();
    let location = a.get_location(DWARFAttributeId::DwAtLocation, 0x401156).unwrap().unwrap();
    let expression = DWARFExpression::read(location.get_expr(), cu.as_ref()).unwrap();
    assert_eq!(expression.get_instruction(0).unwrap().opcode, DWARFExpressionOpCode::DW_OP_fbreg);
    assert_eq!(expression.get_instruction(0).unwrap().get_operand_value(0), -20);
    // the declarations of the called library functions have no body
    assert!(all.iter().any(|(n, d)| n == "printf" && d.is_dangling_declaration()));
}

#[test]
fn names_come_from_the_dies_with_the_uncategorized_root_for_types() {
    let Some((_db, prog)) = indexed("names_come_from_the_dies_with_the_uncategorized_root_for_types", FUNCS_O0_G) else {
        return;
    };
    let leaf_add = subprograms(&prog).into_iter().find(|(n, _)| n == "leaf_add").unwrap().1;
    let name = prog.get_name(&leaf_add);
    assert_eq!(name.get_name(), "leaf_add");
    assert!(!name.is_anon());
    assert!(!name.is_name_modified());
    assert!(name.get_namespace_path().get_parts().len() == 1, "no namespace: {}", name.get_namespace_path());
    let apply = subprograms(&prog).into_iter().find(|(n, _)| n == "apply").unwrap().1;
    let f = apply.get_function_param_list().into_iter().next().unwrap();
    // the parameter's type is a pointer to an anonymous subroutine type
    let pointer = f.get_type_ref().unwrap();
    assert_eq!(pointer.get_tag(), Some(DWARFTag::DwTagPointerType));
    let subroutine = pointer.get_type_ref().unwrap();
    assert_eq!(subroutine.get_tag(), Some(DWARFTag::DwTagSubroutineType));
    let subroutine_name = prog.get_name(&subroutine);
    assert!(subroutine_name.is_anon());
    assert_eq!(subroutine_name.get_name(), "anon_subr");
    assert_eq!(subroutine_name.get_parent_cp().get_path(), "/DWARF/_UNCATEGORIZED_");
}

#[test]
fn the_data_types_of_the_signatures_are_converted() {
    let Some((_db, prog)) = indexed("the_data_types_of_the_signatures_are_converted", FUNCS_O0_G) else { return };
    let dtm = prog.get_dwarf_dtm();
    let all = subprograms(&prog);
    let find = |name: &str| all.iter().find(|(n, _)| n == name).unwrap().1.clone();
    // int
    let leaf_add = find("leaf_add");
    let int = dtm.get_data_type_for_variable(&prog, leaf_add.get_type_ref().as_ref());
    assert_eq!(int, DWARFType::built_in("int", 4));
    // a function with no return type returns void
    let die = find("die");
    let void = dtm.get_data_type_for_variable(&prog, die.get_type_ref().as_ref());
    assert!(void.is_void());
    // char **
    let main = find("main");
    let argv = main.get_function_param_list().into_iter().nth(1).unwrap();
    let char_ptr_ptr = dtm.get_data_type_for_variable(&prog, argv.get_type_ref().as_ref());
    assert_eq!(char_ptr_ptr.display_name(), "char * *");
    assert_eq!(char_ptr_ptr.length, 8);
    // a function pointer parameter is a pointer to a function definition named for its signature
    let apply = find("apply");
    let f = apply.get_function_param_list().into_iter().next().unwrap();
    let function_pointer = dtm.get_data_type_for_variable(&prog, f.get_type_ref().as_ref());
    assert_eq!(function_pointer.display_name(), "_func_int_int *");
    assert!(matches!(
        &function_pointer.data_type,
        SignatureDataType::Pointer { target: Some(target), length: 8 } if target.display_name() == "_func_int_int"
    ));
    // converting again finds the same type
    assert_eq!(dtm.get_data_type_for_variable(&prog, f.get_type_ref().as_ref()), function_pointer);
}

#[test]
fn a_dwarf_function_is_read_with_its_parameters_and_stack_storage() {
    let Some((_db, prog)) = indexed("a_dwarf_function_is_read_with_its_parameters_and_stack_storage", FUNCS_O0_G) else {
        return;
    };
    let all = subprograms(&prog);
    let leaf_add = all.iter().find(|(n, _)| n == "leaf_add").unwrap().1.clone();
    let dfunc = DWARFFunction::read(&prog, leaf_add).unwrap().unwrap();
    assert_eq!(dfunc.address.offset(), 0x401156);
    assert_eq!(dfunc.get_entry_pc(), 0x401156);
    assert_eq!(dfunc.get_descriptive_name(), format!("leaf_add@{}", dfunc.address));
    assert!(dfunc.is_external && !dfunc.no_return && !dfunc.var_arg);
    assert_eq!(dfunc.retval.data_type.display_name(), "int");
    assert_eq!(dfunc.params.len(), 2);
    let (a, b) = (&dfunc.params[0], &dfunc.params[1]);
    assert_eq!((a.name.get_name().as_str(), b.name.get_name().as_str()), ("a", "b"));
    // fbreg -20 and -24 off a CFA that is 8 above the stack pointer on entry
    assert!(a.is_stack_storage() && b.is_stack_storage());
    assert_eq!((a.get_stack_offset(), a.get_stack_length()), (-12, Some(4)));
    assert_eq!((b.get_stack_offset(), b.get_stack_length()), (-16, Some(4)));
    assert!(dfunc.func_entry_frame_base_loc.as_ref().is_some_and(|l| l.get_resolved_value().is_some()));
    let body = dfunc.get_body(&prog);
    assert_eq!(body.num_addresses(), 0x1b);

    let die = all.iter().find(|(n, _)| n == "die").unwrap().1.clone();
    assert!(DWARFFunction::read(&prog, die).unwrap().unwrap().no_return);
    let printf = all.iter().find(|(n, _)| n == "printf").unwrap().1.clone();
    assert!(DWARFFunction::read(&prog, printf).unwrap().is_none(), "a declaration has no function");
}

#[test]
fn the_analyzer_imports_the_functions_with_their_signatures_and_names() {
    let Some(db) = imported("the_analyzer_imports_the_functions_with_their_signatures_and_names", FUNCS_O0_G) else {
        return;
    };
    assert!(DWARFAnalyzer::is_already_imported(&db));
    assert!(db.is_program_info_flag_set(DWARF_LOADED_OPTION_NAME));
    let rows: Vec<(String, String, String, String)> =
        signatures_from_program(&db).into_iter().map(|r| (r.entry, r.name, r.source, r.prototype)).collect();
    let row = |entry: &str, name: &str, prototype: &str| {
        (entry.to_string(), name.to_string(), "IMPORTED".to_string(), prototype.to_string())
    };
    assert_eq!(
        rows,
        vec![
            row("00401156", "leaf_add", "int leaf_add(int a, int b)"),
            row("00401171", "fact", "int fact(int n)"),
            row("004011a0", "triple", "int triple(int x)"),
            row("004011b6", "apply", "int apply(_func_int_int * f, int v)"),
            row("004011d6", "classify", "int classify(int n)"),
            row("00401263", "die", "noreturn void die(int code)"),
            row("00401295", "main", "int main(int argc, char * * argv)"),
        ]
    );
}

#[test]
fn the_analyzer_imports_spilled_parameters_as_named_locals_and_locals_by_name() {
    let Some(db) = imported("the_analyzer_imports_spilled_parameters_as_named_locals_and_locals_by_name", FUNCS_O0_G) else {
        return;
    };
    let rows = frames_from_store(&db);
    let frame = |entry: u64| rows.iter().find(|r| r.entry == entry).unwrap_or_else(|| panic!("{entry:x}: {rows:?}"));
    let var = |offset: i32, length: i32, name: &str| FrameVariableRow { offset, length, name: name.to_string() };
    assert_eq!(frame(0x401156).variables, vec![var(-16, 4, "b_local"), var(-12, 4, "a_local")]);
    assert_eq!(frame(0x401171).variables, vec![var(-12, 4, "n_local")]);
    assert_eq!(frame(0x4011b6).variables, vec![var(-20, 4, "v_local"), var(-16, 8, "f_local")]);
    assert_eq!(
        frame(0x401295).variables,
        vec![var(-56, 8, "argv_local"), var(-44, 4, "argc_local"), var(-28, 4, "sum")]
    );
    // the DWARF calling convention is not set (stock Ghidra's decompiler-based analysis adds one)
    assert!(rows.iter().all(|r| r.calling_convention == "unknown"));
}

#[test]
fn the_analyzer_marks_the_noreturn_function() {
    let Some(db) = imported("the_analyzer_marks_the_noreturn_function", FUNCS_O0_G) else { return };
    let functions = db.get_function_store();
    let functions = functions.read().unwrap();
    let no_return: Vec<i64> = functions.functions().filter(|f| f.is_no_return()).map(|f| f.entry().offset()).collect();
    assert_eq!(no_return, vec![0x401263]);
}

#[test]
fn the_analyzer_imports_the_optimized_build_without_frame_variables() {
    let Some(db) = imported("the_analyzer_imports_the_optimized_build_without_frame_variables", FUNCS_O2_G) else {
        return;
    };
    let rows: Vec<(String, String)> = signatures_from_program(&db).into_iter().map(|r| (r.name, r.prototype)).collect();
    let expected = [
        ("triple", "int triple(int x)"),
        ("leaf_add", "int leaf_add(int a, int b)"),
        ("fact", "int fact(int n)"),
        ("apply", "int apply(_func_int_int * f, int v)"),
        ("classify", "int classify(int n)"),
        ("die", "noreturn void die(int code)"),
        ("main", "int main(int argc, char * * argv)"),
    ];
    for (name, prototype) in expected {
        assert!(rows.iter().any(|(n, p)| n == name && p == prototype), "{name}: {rows:?}");
    }
    assert_eq!(rows.len(), expected.len());
    // parameters live in registers (and location lists), so the frames hold no variables
    assert!(frames_from_store(&db).iter().all(|r| r.variables.is_empty()), "{:?}", frames_from_store(&db));
}

#[test]
fn a_program_with_dwarf_imports_only_once_and_one_without_is_declined() {
    let Some(mut db) = imported("a_program_with_dwarf_imports_only_once_and_one_without_is_declined", FUNCS_O0_G) else {
        return;
    };
    let mut analyzer = DWARFAnalyzer::new();
    let mut log = MessageLog::new();
    assert!(!AbstractAnalyzer::added(&mut analyzer, &mut db, &AddressSet::new(), &DummyMonitor, &mut log).unwrap(), "already imported");

    let Some(text_only) = crate::app::plugin::core::analysis::test_support::x86_program(
        "a_program_with_dwarf_imports_only_once_and_one_without_is_declined",
        &[crate::app::plugin::core::analysis::test_support::Block { name: ".text", start: 0x1000, bytes: &[0xc3], execute: true }],
    ) else {
        return;
    };
    text_only.set_executable_format(crate::app::util::opinion::elf_loader::ELF_NAME);
    assert!(!Analyzer::can_analyze(&analyzer, &text_only), "no DWARF sections");
    assert!(!DWARFProgram::is_dwarf(&text_only));
}

/// The names of the symbols at an address, primary first, and the function's name.
fn names_at(db: &ProgramDB, offset: i64) -> (Option<String>, Vec<String>) {
    use crate::program::model::symbol::SymbolTable;
    let at = crate::app::plugin::core::analysis::test_support::at(db, offset);
    let symbols = db.get_symbol_table();
    let symbols = symbols.read().unwrap();
    let mut found = symbols.get_symbols(&at).unwrap();
    found.sort_by_key(|s| !s.is_primary());
    (db.function_name_at(&at), found.iter().map(|s| s.get_name().to_string()).collect())
}

#[test]
fn a_label_of_the_dwarf_name_becomes_the_function_name_and_the_old_name_stays_a_label() {
    use crate::program::model::symbol::{SourceType, SymbolTable};
    let test = "a_label_of_the_dwarf_name_becomes_the_function_name_and_the_old_name_stays_a_label";
    let Some(mut db) = fixture_program(test, FUNCS_O0_G) else { return };
    let at = crate::app::plugin::core::analysis::test_support::at(&db, 0x401156);
    // a function named for an ELF symbol, with the DWARF name as another label
    db.create_function("elf.leaf_add", &at, &AddressSet::from_address(at.clone()), SourceType::Imported).unwrap();
    db.get_symbol_table().write().unwrap().create_label(&at, "leaf_add", SourceType::Imported).unwrap();
    assert_eq!(names_at(&db, 0x401156), (Some("elf.leaf_add".to_string()), vec!["elf.leaf_add".to_string(), "leaf_add".to_string()]));
    let mut analyzer = DWARFAnalyzer::new();
    assert!(AbstractAnalyzer::added(&mut analyzer, &mut db, &AddressSet::new(), &DummyMonitor, &mut MessageLog::new()).unwrap());
    assert_eq!(names_at(&db, 0x401156), (Some("leaf_add".to_string()), vec!["leaf_add".to_string(), "elf.leaf_add".to_string()]));
    // the function keeps its address and gets its signature
    let rows = signatures_from_program(&db);
    let row = rows.iter().find(|r| r.entry == "00401156").unwrap();
    assert_eq!((row.name.as_str(), row.prototype.as_str()), ("leaf_add", "int leaf_add(int a, int b)"));
}

#[test]
fn a_function_with_another_name_is_renamed_and_its_old_name_kept_as_a_label() {
    use crate::program::model::symbol::SourceType;
    let test = "a_function_with_another_name_is_renamed_and_its_old_name_kept_as_a_label";
    let Some(mut db) = fixture_program(test, FUNCS_O0_G) else { return };
    let at = crate::app::plugin::core::analysis::test_support::at(&db, 0x401171);
    db.create_function("elf_fact", &at, &AddressSet::from_address(at.clone()), SourceType::Imported).unwrap();
    // and a function with a default name has no old name to keep
    let default_at = crate::app::plugin::core::analysis::test_support::at(&db, 0x4011a0);
    db.create_function("", &default_at, &AddressSet::from_address(default_at.clone()), SourceType::Default).unwrap();
    let mut analyzer = DWARFAnalyzer::new();
    assert!(AbstractAnalyzer::added(&mut analyzer, &mut db, &AddressSet::new(), &DummyMonitor, &mut MessageLog::new()).unwrap());
    assert_eq!(names_at(&db, 0x401171), (Some("fact".to_string()), vec!["fact".to_string(), "elf_fact".to_string()]));
    assert_eq!(names_at(&db, 0x4011a0), (Some("triple".to_string()), vec!["triple".to_string()]));
}

/// `classes-aarch64-O0`, built `zig c++ -target aarch64-linux-gnu -O0 -g0` from `tests/fixtures/elf/classes.cpp`; the
/// libc++ linked into it carries DWARF.
const CLASSES_AARCH64_O0: &[u8] = include_bytes!("../../../tests/fixtures/elf/classes-aarch64-O0");

/// `populateStubStruct` places base classes (`DW_TAG_inheritance`) as members named `super_<type>` at their
/// `DW_AT_data_member_location`, after the members.
#[test]
fn a_structure_with_base_classes_has_them_as_super_members() {
    use crate::program::model::data::function_definition_value::NamedTypeDefinition;
    let Some((_db, prog)) = indexed("a_structure_with_base_classes_has_them_as_super_members", CLASSES_AARCH64_O0) else { return };
    let dtm = prog.get_dwarf_dtm();
    let mut checked = 0;
    for diea in prog.get_die_container().all_aggregates() {
        if !matches!(diea.get_tag(), Some(DWARFTag::DwTagClassType | DWARFTag::DwTagStructureType)) {
            continue;
        }
        if diea.get_children(DWARFTag::DwTagInheritance).is_empty() || diea.get_bool(DWARFAttributeId::DwAtDeclaration, false) {
            continue;
        }
        let Some(ty) = dtm.get_data_type(&prog, Some(&diea), None) else { continue };
        let SignatureDataType::Named { category, name, .. } = &ty.data_type else { continue };
        let named = dtm.named_types();
        let Some(NamedTypeDefinition::Structure(body)) = named.get(category, name) else { continue };
        if body.components.iter().any(|c| c.field_name.as_deref().is_some_and(|n| n.starts_with("super_"))) {
            checked += 1;
        }
    }
    assert!(checked > 0, "no structure with a base class kept it as a super_ member");
}

/// `classes-O0-g`, built `g++ -O0 -g -no-pie` from `tests/fixtures/elf/classes.cpp`.
const CLASSES_O0_G: &[u8] = include_bytes!("../../../tests/fixtures/elf/classes-O0-g");

/// `getUnpaddedDataTypeLength`: `Rect`'s first member sits in the tail padding of its base class `Shape` (12 bytes of
/// members in a 16 byte class), so the base class is placed 12 bytes long and the member keeps its place at 12; a
/// base class that has room keeps its full length (`removeUneededStructMemberShrinkage`).
#[test]
fn a_member_may_sit_in_the_tail_padding_of_a_base_class() {
    use crate::program::model::data::function_definition_value::NamedTypeDefinition;
    let Some((_db, prog)) = indexed("a_member_may_sit_in_the_tail_padding_of_a_base_class", CLASSES_O0_G) else { return };
    let dtm = prog.get_dwarf_dtm();
    for diea in prog.get_die_container().all_aggregates() {
        if matches!(diea.get_tag(), Some(DWARFTag::DwTagClassType | DWARFTag::DwTagStructureType)) {
            let _ = dtm.get_data_type(&prog, Some(&diea), None);
        }
    }
    let named = dtm.named_types();
    let components = |name: &str| {
        let (category, _) = named.find_by_name(name).unwrap_or_else(|| panic!("no type {name}"));
        let Some(NamedTypeDefinition::Structure(body)) = named.get(category, name) else { panic!("{name} is not a structure") };
        body.components.iter().map(|c| (c.field_name.clone().unwrap_or_default(), c.offset, c.length)).collect::<Vec<_>>()
    };
    let rect = components("Rect");
    assert_eq!(rect[0], ("super_Shape".to_string(), 0, 12), "{rect:?}");
    assert!(rect.iter().any(|(name, offset, length)| name == "w_" && *offset == 12 && *length == 4), "{rect:?}");
    // a base class with no member in its padding keeps the length of its type
    let shape = components("Shape");
    assert_eq!(shape.last().map(|c| c.2), Some(4), "{shape:?}");
}

/// `populateStubUnion`: a union's members all sit at offset 0 and the union is as long as its longest member (libc++'s
/// `basic_string::__rep`).
#[test]
fn a_union_has_its_members_at_offset_zero() {
    use crate::program::model::data::function_definition_value::NamedTypeDefinition;
    let Some((_db, prog)) = indexed("a_union_has_its_members_at_offset_zero", CLASSES_AARCH64_O0) else { return };
    let dtm = prog.get_dwarf_dtm();
    let mut checked = 0;
    for diea in prog.get_die_container().all_aggregates() {
        if diea.get_tag() != Some(DWARFTag::DwTagUnionType) || diea.get_bool(DWARFAttributeId::DwAtDeclaration, false) {
            continue;
        }
        let Some(ty) = dtm.get_data_type(&prog, Some(&diea), None) else { continue };
        let SignatureDataType::Named { category, name, .. } = &ty.data_type else { continue };
        let named = dtm.named_types();
        let Some(NamedTypeDefinition::Union(body)) = named.get(category, name) else { continue };
        if body.components.len() < 2 {
            continue;
        }
        assert!(body.components.iter().all(|c| c.offset == 0));
        assert!(body.length >= body.components.iter().map(|c| c.length).max().unwrap());
        checked += 1;
    }
    assert!(checked > 0, "no union with members was read");
}

/// `populateStubStruct` keeps a structure with bit-fields (libc++'s `basic_string` has `__is_long_ : 1`) and gives
/// its bit-field members as bit-field components of a base integer type.
#[test]
fn a_structure_with_bit_fields_keeps_them_as_bit_field_components() {
    use crate::program::model::data::function_definition_value::NamedTypeDefinition;
    let Some((_db, prog)) = indexed("a_structure_with_bit_fields_keeps_them_as_bit_field_components", CLASSES_AARCH64_O0) else { return };
    let dtm = prog.get_dwarf_dtm();
    let mut found = Vec::new();
    for diea in prog.get_die_container().all_aggregates() {
        if !matches!(diea.get_tag(), Some(DWARFTag::DwTagClassType | DWARFTag::DwTagStructureType)) {
            continue;
        }
        let has_bit_member = diea
            .get_children(DWARFTag::DwTagMember)
            .iter()
            .any(|m| prog.get_die_container().get_aggregate_at(m.get_offset()).is_some_and(|c| c.has_attribute(DWARFAttributeId::DwAtBitSize)));
        if !has_bit_member || diea.get_bool(DWARFAttributeId::DwAtDeclaration, false) {
            continue;
        }
        let Some(ty) = dtm.get_data_type(&prog, Some(&diea), None) else { continue };
        let SignatureDataType::Named { category, name, .. } = &ty.data_type else { continue };
        let named = dtm.named_types();
        if let Some(NamedTypeDefinition::Structure(body)) = named.get(category, name) {
            found.extend(body.components.iter().filter_map(|c| c.bit_field.map(|b| (c.offset, b.bit_offset, b.bit_size))));
        }
    }
    assert!(!found.is_empty(), "no bit-field component was read");
    assert!(found.iter().all(|(_, bit_offset, bit_size)| *bit_offset < 8 && *bit_size > 0));
}

/// `BitFieldDataType.isValidBaseDataType` looks through a typedef: libc++'s `basic_string::__long` has
/// `size_type __is_long_ : 1; size_type __cap_ : 63;`, which stock keeps as bit-field components of the typedef `size_type`
/// (the decompiler then prints `ZPULL(local.__l.field_0,0,1)`), and was left out as having no valid base type.
#[test]
fn a_bit_field_of_a_typedef_of_an_integer_is_kept() {
    use crate::program::model::data::function_definition_value::{NamedTypeDefinition, NamedTypeKind};
    let Some((_db, prog)) = indexed("a_bit_field_of_a_typedef_of_an_integer_is_kept", CLASSES_AARCH64_O0) else { return };
    let dtm = prog.get_dwarf_dtm();
    let mut typedef_bases = 0;
    for diea in prog.get_die_container().all_aggregates() {
        if !matches!(diea.get_tag(), Some(DWARFTag::DwTagClassType | DWARFTag::DwTagStructureType)) || diea.get_bool(DWARFAttributeId::DwAtDeclaration, false) {
            continue;
        }
        let Some(ty) = dtm.get_data_type(&prog, Some(&diea), None) else { continue };
        let SignatureDataType::Named { category, name, .. } = &ty.data_type else { continue };
        let named = dtm.named_types();
        if let Some(NamedTypeDefinition::Structure(body)) = named.get(category, name) {
            typedef_bases += body
                .components
                .iter()
                .filter(|c| c.bit_field.is_some() && matches!(c.data_type, SignatureDataType::Named { kind: NamedTypeKind::Typedef, .. }))
                .count();
        }
    }
    assert!(typedef_bases > 0, "no bit-field of a typedef base type was read");
}

/// `importAllDataTypes` converts every type in DIE order, and `DataTypeManagerDB.resolve` with the DWARF conflict
/// handler names a typedef that differs from one already in its category `<name>.conflict`, then `.conflict1`: libc++'s
/// `value_type` is `char` (an `uchar` on AArch64; first, in `array<char, 21>`), `bool` (`integral_constant`) and `wchar_t`
/// (`basic_string<wchar_t>`), and stock Ghidra prints the `wchar_t` one as `value_type.conflict1`.
#[test]
fn same_named_typedefs_of_different_types_get_conflict_names() {
    use crate::program::model::data::function_definition_value::NamedTypeDefinition;
    let Some((_db, prog)) = indexed("same_named_typedefs_of_different_types_get_conflict_names", CLASSES_AARCH64_O0) else { return };
    let dtm = prog.get_dwarf_dtm();
    dtm.import_all_data_types(&prog, &DummyMonitor).unwrap();
    let named = dtm.named_types();
    let found = named.find_data_types("value_type");
    assert_eq!(found.len(), 1, "the one value_type: {found:?}");
    let (category, first) = &found[0];
    let target = |name: &str| match named.get(category, name) {
        Some(NamedTypeDefinition::Typedef { target, .. }) => target.display_name(),
        other => panic!("{name} is not a typedef: {other:?}"),
    };
    let NamedTypeDefinition::Typedef { target: first_target, .. } = first else { panic!("not a typedef") };
    // AArch64 `char` is unsigned (`DW_ATE_unsigned_char`)
    assert_eq!(first_target.display_name(), "uchar");
    assert_eq!(target("value_type.conflict"), "bool");
    // the 4-byte unsigned `wchar_t` base type
    assert_eq!(target("value_type.conflict1"), "uint");
    assert!(named.get(category, "value_type.conflict2").is_none());
}

/// `DWARFDataTypeManager.doGetDataType` caches every offset of a `DWARFDataType`, and a typedef of a base type that
/// `DataTypeUtilities.getTypedefReplacement` replaces with a BuiltIn (`intptr_t`, not a database object) has the *base
/// type's* offset: from the moment the typedef is converted, the DWARF base type `long` converts to `intptr_t`
/// (stock's `long stol(...)` is `intptr_t stol(...)`); a type resolved before that keeps `long`. A typedef that stays
/// a typedef (`__int64_t`, `size_t`) does not remap.
#[test]
fn a_typedef_replaced_by_a_builtin_remaps_its_base_type_from_then_on() {
    let Some((_db, prog)) = indexed("a_typedef_replaced_by_a_builtin_remaps_its_base_type_from_then_on", CLASSES_AARCH64_O0) else {
        return;
    };
    let dtm = prog.get_dwarf_dtm();
    let at = |offset: u64| prog.get_die_container().get_aggregate_at(offset).expect("DIE");
    let long = at(0x73341);
    let unsigned_long = at(0x732cf);
    // before: the base type is `long`, and `__int64_t` (a typedef that stays one) does not change that
    assert_eq!(dtm.get_data_type(&prog, Some(&long), None).unwrap().display_name(), "long");
    assert_eq!(dtm.get_data_type(&prog, Some(&at(0x82c60)), None).unwrap().display_name(), "__int64_t");
    assert_eq!(dtm.get_cached_data_type(0x73341).unwrap().display_name(), "long");
    // `intptr_t` / `uintptr_t` replaced by builtins: the base types map to them from now on
    assert_eq!(dtm.get_data_type(&prog, Some(&at(0x82da6)), None).unwrap().display_name(), "intptr_t");
    assert_eq!(dtm.get_data_type(&prog, Some(&long), None).unwrap().display_name(), "intptr_t");
    assert_eq!(dtm.get_data_type(&prog, Some(&at(0x82db1)), None).unwrap().display_name(), "uintptr_t");
    assert_eq!(dtm.get_data_type(&prog, Some(&unsigned_long), None).unwrap().display_name(), "uintptr_t");
    // `size_t` is not replaced by a builtin: `unsigned long` stays the last remapping
    assert_eq!(dtm.get_data_type(&prog, Some(&at(0x5b1a3)), None).unwrap().display_name(), "size_t");
    assert_eq!(dtm.get_data_type(&prog, Some(&unsigned_long), None).unwrap().display_name(), "uintptr_t");
}

/// The namespaces a symbol is in, outermost first, as `(name, symbol type)`.
fn namespace_chain(db: &ProgramDB, symbol: &dyn crate::program::model::symbol::Symbol) -> Vec<(String, crate::program::model::symbol::SymbolType)> {
    use crate::program::model::symbol::{SymbolTable, GLOBAL_NAMESPACE_ID};
    let symbols = db.get_symbol_table();
    let symbols = symbols.read().unwrap();
    let mut chain = Vec::new();
    let mut id = symbol.get_parent_id();
    while id != GLOBAL_NAMESPACE_ID {
        let Some(parent) = symbols.get_symbol(id).unwrap() else { break };
        chain.push((parent.get_name().to_string(), parent.get_symbol_type()));
        id = parent.get_parent_id();
    }
    chain.reverse();
    chain
}

/// `DWARFFunction.syncWithExistingGhidraFunction` creates a function in the namespace its DWARF name has: a method is in
/// its class, which is in the DWARF namespaces (`std`, the inline `__1`) around it, and those stay namespaces.
#[test]
fn imported_methods_are_in_their_class_namespace() {
    use crate::program::model::symbol::{SourceType, SymbolTable, SymbolType};
    let Some(db) = imported("imported_methods_are_in_their_class_namespace", CLASSES_AARCH64_O0) else { return };
    let all: Vec<_> = {
        let symbols = db.get_symbol_table();
        let symbols = symbols.read().unwrap();
        let mut it = symbols.get_all_symbols(false);
        let mut all = Vec::new();
        while let Some(s) = it.next_symbol() {
            all.push(s);
        }
        all
    };
    let (mut methods, mut plain) = (0, 0);
    for s in all {
        if s.get_symbol_type() != SymbolType::Function || s.get_source() != SourceType::Imported {
            continue;
        }
        let chain = namespace_chain(&db, &*s);
        if chain.is_empty() {
            continue;
        }
        for (name, kind) in &chain {
            if name == "std" || name == "__1" {
                assert_eq!(*kind, SymbolType::Namespace, "{name} in {chain:?}");
            }
        }
        if chain.last().is_some_and(|(_, kind)| *kind == SymbolType::Class) {
            methods += 1;
        } else {
            plain += 1;
        }
    }
    assert!(methods > 100, "only {methods} functions are in a class");
    assert!(plain > 5, "only {plain} functions are in a namespace");
}

/// `DWARFFunctionImporter.decorateFunctionWithDWARFInfo`: the prototype the DWARF gave a function is kept in its plate
/// comment when the fixups changed it (`push_back` of `PODSmallVector` gets its `this`), and a function the fixups left
/// alone has no such comment.
#[test]
fn the_original_prototype_is_kept_in_the_plate_comment_when_the_fixups_changed_it() {
    use crate::app::plugin::core::analysis::test_support::at;
    use crate::program::model::listing::CommentType;
    let Some(db) = imported("the_original_prototype_is_kept_in_the_plate_comment_when_the_fixups_changed_it", CLASSES_AARCH64_O0) else {
        return;
    };
    let plate = |offset: i64| db.get_comment(CommentType::Plate, &at(&db, offset));
    let comment = plate(0x1027738).expect("a plate comment at push_back");
    assert!(
        comment.starts_with("DWARF original prototype: void push_back(PODSmallVector<") && comment.ends_with("Node * * Elem)"),
        "{comment}"
    );
    // `scale`, a plain function the fixups do not change
    assert!(plate(0x1020554).map_or(true, |c| !c.contains("DWARF original prototype")));
}

/// `DWARFFunctionImporter.outputGlobal`: a file scope variable gets data of its DWARF type at its address (a character
/// array, a structure with its components, a typedef, the typedef of a pointer to a function) and its name as the primary
/// label, in the namespace of its DWARF name.
#[test]
fn global_variables_get_data_of_their_dwarf_type_and_a_primary_label() {
    use crate::app::plugin::core::analysis::test_support::at;
    use crate::program::model::symbol::SymbolTable;
    let Some(db) = imported("global_variables_get_data_of_their_dwarf_type_and_a_primary_label", CLASSES_AARCH64_O0) else { return };
    let data = |offset: i64| db.defined_data_at(&at(&db, offset)).map(|d| (d.data_type().get_name(), d.length()));
    assert_eq!(data(0x100130c), Some(("char[3]".to_string(), 3)));
    assert_eq!(data(0x1004290), Some(("size_type".to_string(), 8)));
    // an array of structures, with the structure's body
    assert_eq!(data(0x105c310), Some(("OperatorInfo[63]".to_string(), 1008)));
    let array = db.defined_data_at(&at(&db, 0x105c310)).unwrap();
    let element = array.data_type().as_array().unwrap().get_data_type();
    assert!(element.as_composite().is_some_and(|c| !c.get_defined_components().is_empty()));
    let symbols = db.get_symbol_table();
    let symbols = symbols.read().unwrap();
    let label = symbols.get_primary_symbol(&at(&db, 0x105c310)).unwrap().expect("a label at the array");
    assert_eq!(label.get_source(), crate::program::model::symbol::SourceType::Imported);
}

/// `DWARFTypeManager.getOffsetType` / `makeDataTypeForPtrToMemberType`: a pointer to member is a typedef named for the
/// containing and the member type over the untyped type of its size; a global of one gets data of that typedef (the
/// anonymous pointer to member DIE keeps the generated name).
#[test]
fn a_pointer_to_member_global_has_the_offset_typedef_as_its_data_type() {
    use crate::app::plugin::core::analysis::test_support::at;
    let Some(db) = imported("a_pointer_to_member_global_has_the_offset_typedef_as_its_data_type", CLASSES_AARCH64_O0) else { return };
    let data = |offset: i64| db.defined_data_at(&at(&db, offset)).map(|d| (d.data_type().get_name(), d.length()));
    assert_eq!(data(0x1004040), Some(("offset_in_X_to_subr".to_string(), 8)));
    assert_eq!(data(0x1004050), Some(("offset_in_X_to_int".to_string(), 8)));
    let named = db.named_type_definitions();
    assert!(named.get_by_name("offset_in_X_to_subr").is_some());
}

/// A hand-assembled DWARF 4 unit: `struct X`, `int`, an anonymous and a named `DW_TAG_ptr_to_member_type` of `int X::*`,
/// and a global of each at `0x601000` and `0x601008`.
fn pointer_to_member_unit() -> (Vec<u8>, Vec<u8>) {
    fn abbrev(code: u8, tag: u8, children: bool, attrs: &[(u8, u8)]) -> Vec<u8> {
        let mut out = vec![code, tag, children as u8];
        for (name, form) in attrs {
            out.extend([*name, *form]);
        }
        out.extend([0, 0]);
        out
    }
    const STRING: u8 = 0x08;
    const DATA1: u8 = 0x0b;
    const REF4: u8 = 0x13;
    const EXPRLOC: u8 = 0x18;
    let mut abbrevs = Vec::new();
    abbrevs.extend(abbrev(1, 0x11, true, &[(0x03, STRING)]));
    abbrevs.extend(abbrev(2, 0x24, false, &[(0x03, STRING), (0x0b, DATA1), (0x3e, DATA1)]));
    abbrevs.extend(abbrev(3, 0x13, false, &[(0x03, STRING), (0x0b, DATA1)]));
    abbrevs.extend(abbrev(5, 0x1f, false, &[(0x49, REF4), (0x1d, REF4)]));
    abbrevs.extend(abbrev(6, 0x1f, false, &[(0x03, STRING), (0x49, REF4), (0x1d, REF4)]));
    abbrevs.extend(abbrev(7, 0x34, false, &[(0x03, STRING), (0x49, REF4), (0x02, EXPRLOC)]));
    abbrevs.push(0);

    let mut body: Vec<u8> = Vec::new();
    let header = 11usize; // unit_length, version, abbrev_offset, address_size
    let offset = |body: &Vec<u8>| (header + body.len()) as u32;
    let cstr = |body: &mut Vec<u8>, text: &str| {
        body.extend(text.as_bytes());
        body.push(0);
    };
    body.push(1);
    cstr(&mut body, "t.c");
    let int_offset = offset(&body);
    body.push(2);
    cstr(&mut body, "int");
    body.extend([4, 5]);
    let x_offset = offset(&body);
    body.push(3);
    cstr(&mut body, "X");
    body.push(4);
    let anon_offset = offset(&body);
    body.push(5);
    body.extend(int_offset.to_le_bytes());
    body.extend(x_offset.to_le_bytes());
    let named_offset = offset(&body);
    body.push(6);
    cstr(&mut body, "named_ptm");
    body.extend(int_offset.to_le_bytes());
    body.extend(x_offset.to_le_bytes());
    for (name, type_offset, address) in [("anon_member", anon_offset, 0x601000u64), ("named_member", named_offset, 0x601008)] {
        body.push(7);
        cstr(&mut body, name);
        body.extend(type_offset.to_le_bytes());
        body.push(9);
        body.push(0x03); // DW_OP_addr
        body.extend(address.to_le_bytes());
    }
    body.push(0);

    let mut info = Vec::new();
    info.extend(((header - 4 + body.len()) as u32).to_le_bytes());
    info.extend(4u16.to_le_bytes());
    info.extend(0u32.to_le_bytes());
    info.push(8);
    info.extend(body);
    (info, abbrevs)
}

/// `makeDataTypeForPtrToMemberType`: an anonymous pointer to member is the typedef `offset_in_<class>_to_<type>` of the
/// untyped type of its size, a named one a second typedef of that with its own name; `outputGlobal` gives each global
/// data of its type and a label of its name, and a global with a zero address is not imported.
#[test]
fn anonymous_and_named_pointers_to_member_are_typedefs_of_the_offset_type() {
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
    use crate::app::util::opinion::elf_loader::ELF_NAME;
    use crate::program::model::symbol::SymbolTable;
    let (info, abbrevs) = pointer_to_member_unit();
    let data = [0u8; 32];
    let blocks = [
        Block { name: ".data", start: 0x601000, bytes: &data, execute: false },
        Block { name: ".debug_info", start: 0x1000_0000, bytes: &info, execute: false },
        Block { name: ".debug_abbrev", start: 0x1001_0000, bytes: &abbrevs, execute: false },
    ];
    let Some(mut db) = x86_program("anonymous_and_named_pointers_to_member_are_typedefs_of_the_offset_type", &blocks) else { return };
    db.set_executable_format(ELF_NAME);
    let mut analyzer = DWARFAnalyzer::new();
    let mut log = MessageLog::new();
    let done = AbstractAnalyzer::added(&mut analyzer, &mut db, &AddressSet::new(), &DummyMonitor, &mut log).unwrap();
    assert!(done, "{log}");
    let data_at = |offset: i64| db.defined_data_at(&at(&db, offset)).map(|d| (d.data_type().get_name(), d.length()));
    assert_eq!(data_at(0x601000), Some(("offset_in_X_to_int".to_string(), 8)));
    assert_eq!(data_at(0x601008), Some(("named_ptm".to_string(), 8)));
    let symbols = db.get_symbol_table();
    let symbols = symbols.read().unwrap();
    assert_eq!(symbols.get_primary_symbol(&at(&db, 0x601000)).unwrap().unwrap().get_name(), "anon_member");
    assert_eq!(symbols.get_primary_symbol(&at(&db, 0x601008)).unwrap().unwrap().get_name(), "named_member");
}

/// A hand-assembled DWARF 4 unit of a defined `struct E { int x; }` (4 bytes), a size-less declaration of `E`, and
/// `struct D : E { int y; }` whose base class refers to the *declaration*, as libc++'s `std::logic_error` refers to
/// `std::exception` from another unit.
fn declared_base_unit() -> (Vec<u8>, Vec<u8>) {
    fn abbrev(code: u8, tag: u8, children: bool, attrs: &[(u8, u8)]) -> Vec<u8> {
        let mut out = vec![code, tag, children as u8];
        for (name, form) in attrs {
            out.extend([*name, *form]);
        }
        out.extend([0, 0]);
        out
    }
    const STRING: u8 = 0x08;
    const DATA1: u8 = 0x0b;
    const FLAG: u8 = 0x0c;
    const REF4: u8 = 0x13;
    let mut abbrevs = Vec::new();
    abbrevs.extend(abbrev(1, 0x11, true, &[(0x03, STRING)]));
    abbrevs.extend(abbrev(2, 0x24, false, &[(0x03, STRING), (0x0b, DATA1), (0x3e, DATA1)]));
    abbrevs.extend(abbrev(3, 0x13, true, &[(0x03, STRING), (0x0b, DATA1)]));
    abbrevs.extend(abbrev(4, 0x0d, false, &[(0x03, STRING), (0x49, REF4), (0x38, DATA1)]));
    abbrevs.extend(abbrev(5, 0x13, false, &[(0x03, STRING), (0x3c, FLAG)]));
    abbrevs.extend(abbrev(6, 0x1c, false, &[(0x49, REF4), (0x38, DATA1)]));
    abbrevs.push(0);

    let mut body: Vec<u8> = Vec::new();
    let header = 11usize; // unit_length, version, abbrev_offset, address_size
    let offset = |body: &Vec<u8>| (header + body.len()) as u32;
    let cstr = |body: &mut Vec<u8>, text: &str| {
        body.extend(text.as_bytes());
        body.push(0);
    };
    body.push(1);
    cstr(&mut body, "t.cpp");
    let int_offset = offset(&body);
    body.push(2);
    cstr(&mut body, "int");
    body.extend([4, 5]);
    // struct E { int x; }
    body.push(3);
    cstr(&mut body, "E");
    body.push(4);
    body.push(4);
    cstr(&mut body, "x");
    body.extend(int_offset.to_le_bytes());
    body.push(0);
    body.push(0);
    // the declaration of E
    let declaration_offset = offset(&body);
    body.push(5);
    cstr(&mut body, "E");
    body.push(1);
    // struct D : E { int y; }
    body.push(3);
    cstr(&mut body, "D");
    body.push(8);
    body.push(6);
    body.extend(declaration_offset.to_le_bytes());
    body.push(0);
    body.push(4);
    cstr(&mut body, "y");
    body.extend(int_offset.to_le_bytes());
    body.push(4);
    body.push(0);
    body.push(0);

    let mut info = Vec::new();
    info.extend(((header - 4 + body.len()) as u32).to_le_bytes());
    info.extend(4u16.to_le_bytes());
    info.extend(0u32.to_le_bytes());
    info.push(8);
    info.extend(body);
    (info, abbrevs)
}

/// A declaration of a structure is resolved to the defined structure of its name (the DWARF conflict handler uses the
/// existing type for an empty one), so a base class that refers to the declaration has the size of the definition and
/// is kept as `super_E` (`std::length_error`'s `logic_error` had no members before, and stock prints
/// `(this->super_logic_error).super_exception._vptr_exception`).
#[test]
fn a_base_class_that_refers_to_a_declaration_keeps_the_size_of_the_definition() {
    use crate::app::plugin::core::analysis::test_support::{x86_program, Block};
    use crate::app::util::opinion::elf_loader::ELF_NAME;
    use crate::program::model::data::function_definition_value::NamedTypeDefinition;
    let (info, abbrevs) = declared_base_unit();
    let data = [0u8; 16];
    let blocks = [
        Block { name: ".data", start: 0x601000, bytes: &data, execute: false },
        Block { name: ".debug_info", start: 0x1000_0000, bytes: &info, execute: false },
        Block { name: ".debug_abbrev", start: 0x1001_0000, bytes: &abbrevs, execute: false },
    ];
    let Some(mut db) = x86_program("a_base_class_that_refers_to_a_declaration_keeps_the_size_of_the_definition", &blocks) else { return };
    db.set_executable_format(ELF_NAME);
    let mut analyzer = DWARFAnalyzer::new();
    let mut log = MessageLog::new();
    let done = AbstractAnalyzer::added(&mut analyzer, &mut db, &AddressSet::new(), &DummyMonitor, &mut log).unwrap();
    assert!(done, "{log}");
    let named = db.named_type_definitions();
    let Some(NamedTypeDefinition::Structure(d)) = named.get_by_name("D") else { panic!("D is a structure") };
    let fields: Vec<(Option<&str>, i32, i32)> = d.components.iter().map(|c| (c.field_name.as_deref(), c.offset, c.length)).collect();
    assert_eq!(fields, [(Some("super_E"), 0, 4), (Some("y"), 4, 4)]);
}

/// Two hand-assembled DWARF 4 units that both define `typedef struct S { unsigned long f; } T;`. The second also has
/// `typedef unsigned long uintptr_t`, which comes before its structure, so (as stock's `DWARFDataTypeManager` caches the
/// offset of the base type a builtin-replaced typedef is of) the structure's `f` is a `uintptr_t` there and the two
/// structures differ.
fn conflicting_struct_units() -> (Vec<u8>, Vec<u8>) {
    fn abbrev(code: u8, tag: u8, children: bool, attrs: &[(u8, u8)]) -> Vec<u8> {
        let mut out = vec![code, tag, children as u8];
        for (name, form) in attrs {
            out.extend([*name, *form]);
        }
        out.extend([0, 0]);
        out
    }
    const STRING: u8 = 0x08;
    const DATA1: u8 = 0x0b;
    const REF4: u8 = 0x13;
    let mut abbrevs = Vec::new();
    abbrevs.extend(abbrev(1, 0x11, true, &[(0x03, STRING)]));
    abbrevs.extend(abbrev(2, 0x24, false, &[(0x03, STRING), (0x0b, DATA1), (0x3e, DATA1)]));
    abbrevs.extend(abbrev(3, 0x13, true, &[(0x03, STRING), (0x0b, DATA1)]));
    abbrevs.extend(abbrev(4, 0x0d, false, &[(0x03, STRING), (0x49, REF4), (0x38, DATA1)]));
    abbrevs.extend(abbrev(5, 0x16, false, &[(0x03, STRING), (0x49, REF4)]));
    abbrevs.push(0);

    let header = 11usize; // unit_length, version, abbrev_offset, address_size
    let unit = |with_uintptr: bool| {
        let mut body: Vec<u8> = Vec::new();
        let offset = |body: &Vec<u8>| (header + body.len()) as u32;
        let cstr = |body: &mut Vec<u8>, text: &str| {
            body.extend(text.as_bytes());
            body.push(0);
        };
        body.push(1);
        cstr(&mut body, "t.c");
        let long_offset = offset(&body);
        body.push(2);
        cstr(&mut body, "long unsigned int");
        body.extend([8, 7]);
        if with_uintptr {
            body.push(5);
            cstr(&mut body, "uint64_t");
            body.extend(long_offset.to_le_bytes());
        }
        let struct_offset = offset(&body);
        body.push(3);
        cstr(&mut body, "S");
        body.push(8);
        body.push(4);
        cstr(&mut body, "f");
        body.extend(long_offset.to_le_bytes());
        body.push(0);
        body.push(0);
        body.push(5);
        cstr(&mut body, "T");
        body.extend(struct_offset.to_le_bytes());
        body.push(0);
        let mut info = Vec::new();
        info.extend(((header - 4 + body.len()) as u32).to_le_bytes());
        info.extend(4u16.to_le_bytes());
        info.extend(0u32.to_le_bytes());
        info.push(8);
        info.extend(body);
        info
    };
    let mut info = unit(false);
    info.extend(unit(true));
    (info, abbrevs)
}

/// Stock resolves the types of a DIE as a graph (`DataTypeManagerDB.resolve` with the DWARF conflict handler): a structure
/// that differs from the one of its name is `S.conflict`, and a typedef of it is a different type from the typedef of the
/// first one, `T.conflict`, so a structure and its typedef are conflicts together (musl's `FILE` and `_IO_FILE`).
#[test]
fn a_structure_that_differs_makes_its_typedef_a_conflict_too() {
    use crate::app::plugin::core::analysis::test_support::{x86_program, Block};
    use crate::app::util::opinion::elf_loader::ELF_NAME;
    use crate::program::model::data::function_definition_value::NamedTypeDefinition;
    let (info, abbrevs) = conflicting_struct_units();
    let data = [0u8; 16];
    let blocks = [
        Block { name: ".data", start: 0x601000, bytes: &data, execute: false },
        Block { name: ".debug_info", start: 0x1000_0000, bytes: &info, execute: false },
        Block { name: ".debug_abbrev", start: 0x1001_0000, bytes: &abbrevs, execute: false },
    ];
    let Some(mut db) = x86_program("a_structure_that_differs_makes_its_typedef_a_conflict_too", &blocks) else { return };
    db.set_executable_format(ELF_NAME);
    let mut analyzer = DWARFAnalyzer::new();
    let mut log = MessageLog::new();
    let done = AbstractAnalyzer::added(&mut analyzer, &mut db, &AddressSet::new(), &DummyMonitor, &mut log).unwrap();
    assert!(done, "{log}");
    let named = db.named_type_definitions();
    let member = |name: &str| match named.get_by_name(name) {
        Some(NamedTypeDefinition::Structure(body)) => body.components[0].data_type.display_name(),
        other => panic!("{name} is not a structure: {other:?}"),
    };
    let typedef_target = |name: &str| match named.get_by_name(name) {
        Some(NamedTypeDefinition::Typedef { target, .. }) => target.display_name(),
        other => panic!("{name} is not a typedef: {other:?}"),
    };
    assert_eq!(member("S"), "long unsigned int");
    assert_eq!(member("S.conflict"), "uint64_t");
    assert_eq!(typedef_target("T"), "S");
    assert_eq!(typedef_target("T.conflict"), "S.conflict");
    assert!(named.get_by_name("S.conflict1").is_none());
    assert!(named.get_by_name("T.conflict1").is_none());
}
