//! Port of `ghidra.app.util.bin.format.dwarf.DWARFFunctionImporter`: iterates through all the
//! aggregates in a [`DWARFProgram`] and creates Ghidra functions and variables.
//!
//! What it writes to the program: for each `DW_TAG_subprogram` with a body, the function (made if
//! it was not found) named as the DWARF names it, with the signature (return type, parameter names
//! and types, varargs, no-return) at the `IMPORTED` source, its stack parameters and its stack
//! local variables; and a label for each `DW_TAG_label`.
//!
//! A global variable (`DW_TAG_variable` outside a subprogram, or a static variable of a function)
//! gets a label in its DWARF namespace (made primary) and data of its DWARF type
//! (`outputGlobal`), unless other data is in the way.
//!
//! # Not ported
//!
//! * The program tree fragment a global variable's data is moved into (`moveIntoFragment`).
//! * The plate comments the options turn on (source location, DIE info, variable storage), the end-of-line comments (lexical block and inline function comments),
//!   the program tree fragments the functions are moved into, external entry points, and storing
//!   each function's definition as a data type (`createFuncSignatures`).
//!
//! The plate comments that are not options are written: the ranges of a disjoint body ("DWARF func body
//! range[n]" and the "DWARF: ... disjoint block n" at each later range), "DWARF original name",
//! "DWARF original prototype" (the prototype before the fixups, when they changed it) and
//! "DWARF alternate signature" (a second definition of a function that is already imported, when it
//! differs).

use std::collections::HashSet;
use std::sync::Arc;

use crate::app::cmd::label::set_label_primary_cmd::SetLabelPrimaryCmd;
use crate::app::util::viewer::field::address_annotated_string_handler::AddressAnnotatedStringHandler;
use crate::format::dwarf::die_aggregate::DIEAggregate;
use crate::format::dwarf::dwarf_data_instance_helper::DWARFDataInstanceHelper;
use crate::format::dwarf::dwarf_data_type_realizer::DataTypeRealizer;
use crate::format::dwarf::dwarf_function::{CommitMode, DWARFFunction};
use crate::format::dwarf::dwarf_program::DWARFProgram;
use crate::format::dwarf::dwarf_tag::DWARFTag;
use crate::format::dwarf::dwarf_variable::DWARFVariable;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::function_definition_value::FunctionDefinitionValue;
use crate::program::model::data::undefined1_data_type::Undefined1DataType;
use crate::program::model::symbol::{SourceType, SymbolTable};
use crate::util::exception::CancelledException;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

/// Creates Ghidra functions and variables from the aggregates of a DWARF program. See the module
/// docs.
pub struct DWARFFunctionImporter<'p> {
    prog: Arc<DWARFProgram>,
    current_program: &'p ProgramDB,
    processed_offsets: HashSet<u64>,
    functions_processed: HashSet<i64>,
    variables_processed: HashSet<Address>,
    realizer: DataTypeRealizer,
}

impl<'p> DWARFFunctionImporter<'p> {
    /// `DWARFFunctionImporter(DWARFProgram, TaskMonitor)`, over the Ghidra program the DWARF was
    /// read from.
    pub fn new(prog: Arc<DWARFProgram>, current_program: &'p ProgramDB) -> Self {
        let realizer = prog.get_dwarf_dtm().realizer();
        DWARFFunctionImporter {
            prog,
            current_program,
            processed_offsets: HashSet::new(),
            functions_processed: HashSet::new(),
            variables_processed: HashSet::new(),
            realizer,
        }
    }

    fn should_process(&mut self, diea: &DIEAggregate<'_>) -> bool {
        self.processed_offsets.insert(diea.get_offset())
    }

    /// `importFunctions()`: creates the functions and labels of all the aggregates.
    ///
    /// # Errors
    /// [`CancelledException`] if the monitor is cancelled.
    pub fn import_functions(&mut self, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
        let container = Arc::clone(self.prog.get_die_container());
        monitor.initialize(container.get_total_aggregate_count() as i64);
        monitor.set_message("DWARF - Create Funcs & Symbols");
        // the types already imported are in the program while the signatures are committed: the model
        // that finds a hidden return pointer needs the size of a returned structure
        for (category, name, definition) in self.prog.get_dwarf_dtm().named_types().iter() {
            self.current_program.set_named_type_definition(category, name, definition.clone());
        }
        for diea in container.all_aggregates() {
            monitor.increment_progress(1);
            monitor.check_cancelled()?;
            match diea.get_tag() {
                Some(DWARFTag::DwTagGnuCallSite) | Some(DWARFTag::DwTagCallSite) => {
                    if let Some(skipped) = DIEAggregate::create_skip_head(&diea) {
                        self.process_subprogram(Some(skipped));
                    }
                }
                Some(DWARFTag::DwTagSubprogram) => self.process_subprogram(Some(diea)),
                Some(DWARFTag::DwTagVariable) => {
                    // Only process variable definitions that are global static variables (not
                    // nested under a subprogram DIE). Static variables scoped inside a function
                    // are children of its subprogram DIE and are handled by `process_func_children`.
                    if diea.find_ancestor(DWARFTag::DwTagSubprogram).is_none() {
                        let global = DWARFVariable::read_global_variable(&self.prog, &diea);
                        self.output_global(global);
                    }
                }
                Some(DWARFTag::DwTagLabel) => self.process_label(&diea),
                _ => {}
            }
        }
        // the types the signatures name: the program's data type store keeps their bodies
        for (category, name, definition) in self.prog.get_dwarf_dtm().named_types().iter() {
            self.current_program.set_named_type_definition(category, name, definition.clone());
        }
        Ok(())
    }

    fn mark_all_children_as_processed(&mut self, die: &crate::format::dwarf::debug_info_entry::DebugInfoEntry) {
        for child in die.get_children() {
            self.processed_offsets.insert(child.get_offset());
            self.mark_all_children_as_processed(child);
        }
    }

    fn process_subprogram(&mut self, diea: Option<DIEAggregate<'_>>) {
        let Some(diea) = diea else { return };
        if !self.should_process(&diea) {
            return;
        }
        let prog = Arc::clone(&self.prog);
        let program = self.current_program;

        // read the dwarf function info (name, addr, params)
        let dfunc = match DWARFFunction::read(&prog, diea.clone()) {
            Ok(dfunc) => dfunc,
            Err(error) => {
                Msg::error("DWARFFunctionImporter", &format!("Failed to process subprog {}: {error}", diea.get_hex_offset()));
                return;
            }
        };
        let Some(mut dfunc) = dfunc else {
            self.mark_all_children_as_processed(diea.get_head_fragment());
            return;
        };

        let orig_func_def = dfunc.as_function_definition(true); // before any fixups

        if self.functions_processed.contains(&dfunc.address.offset()) {
            self.mark_all_children_as_processed(dfunc.diea.get_head_fragment());
            self.decorate_function_with_alternate_info(&dfunc, &orig_func_def);
            return;
        }
        self.functions_processed.insert(dfunc.address.offset());

        // only process the children (lexical blocks, local vars, etc) if we are going to emit a
        // new ghidra function, otherwise if 2 dwarf function defs point to same location, we
        // will get multiple side-effect output from processFuncChildren
        let diea_for_children = diea.clone();
        self.process_func_children(&diea_for_children, &mut dfunc, 0);

        if !dfunc.sync_with_existing_ghidra_function(&prog, program, true) {
            // if false, the stub ghidra function could not be found or created
            return;
        }

        dfunc.run_fixups(&prog, program);

        let default_cc = prog.get_import_options().default_cc.clone();
        if dfunc.calling_convention_name.is_none() && !default_cc.trim().is_empty() {
            dfunc.calling_convention_name = Some(default_cc);
        }

        self.decorate_function_with_dwarf_info(&dfunc, &orig_func_def);

        if dfunc.signature_commit_mode != CommitMode::Skip {
            dfunc.update_function_signature(&prog, program);
            prog.get_import_summary().increment_func_signatures_added();
        } else {
            let function_name = dfunc.name.get_name();
            prog.log_warning_at(
                program,
                &dfunc.address,
                &function_name,
                "Failed to get DWARF function signature information, leaving undefined",
            );
        }

        let local_vars: Vec<DWARFVariable> = dfunc.local_vars.clone();
        for local_var in &local_vars {
            if local_var.is_ram_storage() {
                // a static variable scoped to the function
                self.output_global(Some(local_var.clone()));
            } else {
                dfunc.commit_local_variable(&prog, program, local_var);
            }
        }
        prog.get_import_summary().increment_funcs_added();
    }

    fn process_func_children(&mut self, diea: &DIEAggregate<'_>, dfunc: &mut DWARFFunction<'_>, offset_from_func_start: i64) {
        // offsetFromFuncStart will be -1 if the containing block didn't have location info
        let prog = Arc::clone(&self.prog);
        let container = Arc::clone(prog.get_die_container());
        for child_entry in diea.get_head_fragment().get_children() {
            let child = container.get_aggregate_at(child_entry.get_offset());
            let Some(child_diea) = child else { continue };
            match child_diea.get_tag() {
                Some(DWARFTag::DwTagVariable) => {
                    if offset_from_func_start >= 0 {
                        let local_var = DWARFVariable::read_local_variable(&prog, &child_diea, dfunc, offset_from_func_start);
                        if !local_var.is_missing_storage() {
                            if prog.get_import_options().import_local_variables || local_var.is_ram_storage() {
                                // only retain the local var if option is turned on, or global/static variable
                                dfunc.local_vars.push(local_var);
                            }
                        } else {
                            let location = match local_var.comment.as_deref() {
                                Some(comment) if !comment.is_empty() => comment,
                                _ => "???",
                            };
                            let described =
                                format!("{} {}@[{}]", local_var.data_type.display_name(), local_var.name.get_name(), location);
                            if let Ok(at) = dfunc.address.add(offset_from_func_start) {
                                self.append_pre_comment(&at, "Unresolved local var: ", &described, "
");
                            }
                        }
                    }
                }
                Some(DWARFTag::DwTagLexicalBlock) => self.process_lexical_block(&child_diea, dfunc),
                Some(DWARFTag::DwTagLabel) => self.process_label(&child_diea),
                Some(DWARFTag::DwTagInlinedSubroutine) => self.process_inlined_subroutine(&child_diea, dfunc),
                Some(DWARFTag::DwTagGnuCallSite) | Some(DWARFTag::DwTagCallSite) => {
                    let part_diea = DIEAggregate::create_skip_head(diea);
                    self.process_subprogram(part_diea);
                }
                _ => {}
            }
        }
    }

    /// `decorateFunctionWithAlternateInfo`: a second DWARF definition of a function that is already
    /// imported is recorded in a plate comment when its prototype is not the function's own.
    fn decorate_function_with_alternate_info(&self, dfunc: &DWARFFunction<'_>, func_def: &FunctionDefinitionValue) {
        // don't include the calling convention as it generates excessive false positives because the
        // function was not run through any fixups yet
        let new_alternate_prototype = func_def.prototype_string(false);
        let current_prototype = {
            let functions = self.current_program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            let Some(id) = functions.function_at(&dfunc.address).map(|f| f.id()) else { return };
            let symbols = self.current_program.get_symbol_table();
            let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
            let externals = self.current_program.get_external_store();
            let externals = externals.read().unwrap_or_else(|p| p.into_inner());
            let Some(prototype) = functions.prototype_string(id, &symbols, &externals, false) else { return };
            prototype
        };
        if current_prototype != new_alternate_prototype {
            self.append_plate_comment(&dfunc.address, "DWARF alternate signature: ", &new_alternate_prototype);
        }
    }

    /// `decorateFunctionWithDWARFInfo`, the comments no option turns on: the name the DWARF gave when
    /// it was changed, and the prototype the DWARF gave when the fixups changed it.
    fn decorate_function_with_dwarf_info(&self, dfunc: &DWARFFunction<'_>, orig_func_def: &FunctionDefinitionValue) {
        if dfunc.name.is_name_modified() {
            if let Some(original) = dfunc.name.get_original_name() {
                self.append_plate_comment(&dfunc.address, "DWARF original name: ", original);
            }
        }
        let new_func_def = dfunc.as_function_definition(true);
        let orig_func_def_str = orig_func_def.prototype_string(true);
        if new_func_def.prototype_string(true) != orig_func_def_str {
            // if the prototype of the function was modified during the fixup phase, append the
            // original version (according to dwarf) to the comment
            self.append_plate_comment(&dfunc.address, "DWARF original prototype: ", &orig_func_def_str);
        }

        // a function with a disjoint body (a hot/cold split) lists each range, and marks where each of the later
        // ranges starts
        let body = dfunc.get_body(&self.prog).to_list();
        if body.len() > 1 {
            let main_func_annotate = AddressAnnotatedStringHandler::create_address_annotation_string_for_offset(
                dfunc.address.offset(),
                &dfunc.name.get_name(),
            );
            for (range_number, range) in body.iter().enumerate() {
                let range_min_annotate = AddressAnnotatedStringHandler::create_address_annotation_string_for_offset(
                    range.min_address().offset(),
                    &range.min_address().format(false, 8),
                );
                let comment = format!("{range_min_annotate} ({} bytes)", range.length());
                self.append_plate_comment(&dfunc.address, &format!("DWARF func body range[{range_number}]: "), &comment);
                if range_number != 0 {
                    self.append_plate_comment(
                        range.min_address(),
                        "DWARF: ",
                        &format!("{main_func_annotate} disjoint block {range_number}"),
                    );
                }
            }
        }
    }

    fn append_plate_comment(&self, address: &crate::program::model::address::Address, prefix: &str, comment: &str) {
        self.append_comment(crate::program::model::listing::CommentType::Plate, address, prefix, comment, "\n");
    }

    fn append_pre_comment(&self, address: &crate::program::model::address::Address, prefix: &str, comment: &str, sep: &str) {
        self.append_comment(crate::program::model::listing::CommentType::Pre, address, prefix, comment, sep);
    }

    /// `DWARFUtil.appendComment(currentProgram, address, type, prefix, comment, sep)`: the text is
    /// appended to the address's comment of the type unless that already contains it.
    fn append_comment(
        &self,
        comment_type: crate::program::model::listing::CommentType,
        address: &crate::program::model::address::Address,
        prefix: &str,
        comment: &str,
        sep: &str,
    ) {
        use crate::app::cmd::comments::SetCommentCmd;
        if comment.trim().is_empty() {
            return;
        }
        let existing = self.current_program.get_comment(comment_type, address);
        if existing.as_deref().is_some_and(|e| e.contains(comment)) {
            return; // don't add same comment twice
        }
        let text = format!("{prefix}{comment}");
        let merged = match existing {
            Some(previous) => format!("{previous}{sep}{text}"),
            None => text,
        };
        SetCommentCmd::new(address.clone(), comment_type, Some(&merged)).apply(self.current_program);
    }

    /// `outputGlobal(DWARFVariable)`: the label of a global variable in its namespace, made primary,
    /// and data of its type at the address unless existing data conflicts with it.
    fn output_global(&mut self, global_var: Option<DWARFVariable>) {
        let Some(global_var) = global_var else { return };
        let program = self.current_program;
        let namespace = match global_var.name.get_namespace_path().get_parent() {
            Some(parent) => parent.get_namespace(program),
            None => crate::program::database::symbol::namespace_ref::global_namespace(),
        };
        let name = global_var.name.get_name();
        let Some(address) = global_var.get_ram_address() else { return };
        if self.prog.is_zero_data_address(&address) {
            // skip, its probably an incomplete DIE with a zero-d out location / address
            return;
        }
        let data_type_name = global_var.data_type.display_name();

        let in_memory = program.get_memory().read().unwrap_or_else(|p| p.into_inner()).contains(&address);
        if !in_memory {
            if !global_var.is_zero_byte() {
                Msg::error(
                    "DWARFFunctionImporter",
                    &format!("Invalid location for global variable {name}:{data_type_name} @{address}"),
                );
            }
            return;
        }

        if global_var.is_zero_byte() || !self.variables_processed.contains(&address) {
            let label = program
                .get_symbol_table()
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .create_label_in_namespace(&address, &name, Arc::clone(&namespace), SourceType::Imported);
            if label.is_err() {
                Msg::error(
                    "DWARFFunctionImporter",
                    &format!("Error creating label for global variable {}/{name} at {address}", namespace.get_name()),
                );
                return;
            }
        }

        if global_var.is_zero_byte() {
            // because this is a zero-length data type (ie. array[0]), don't create a variable at the
            // location since it will prevent other elements from occupying the same offset
            self.append_comment(
                crate::program::model::listing::CommentType::Pre,
                &address,
                "",
                &format!("Zero length variable: {name}: {data_type_name}"),
                "\n",
            );
            return;
        }

        if self.variables_processed.contains(&address) {
            return;
        }

        SetLabelPrimaryCmd::new(address.clone(), name.clone(), Some(Arc::clone(&namespace))).apply(program);

        if global_var.is_external {
            let _ = program.get_symbol_table().write().unwrap_or_else(|p| p.into_inner()).add_external_entry_point(&address);
        }

        let Some(mut data_type) = self.realizer.realize(&global_var.data_type.data_type) else {
            self.append_comment(
                crate::program::model::listing::CommentType::Eol,
                &address,
                "",
                &format!("Could not place DWARF static variable {name}: {data_type_name} @{address} because its data type could not be made."),
                "\n",
            );
            return;
        };
        if data_type.as_dynamic().is_some() || data_type.as_factory().is_some() {
            self.append_comment(
                crate::program::model::listing::CommentType::Eol,
                &address,
                "",
                &format!("Unsupported dynamic data type: {}", data_type.get_name()),
                "\n",
            );
            data_type = Undefined1DataType::data_type();
        }
        let helper = DWARFDataInstanceHelper::for_program_db(program);
        if !helper.is_data_type_compatible_with_address(data_type.as_ref(), &address) {
            self.append_comment(
                crate::program::model::listing::CommentType::Eol,
                &address,
                "",
                &format!(
                    "Could not place DWARF static variable {name}: {} @{address} because existing data type conflicts.",
                    data_type.get_name()
                ),
                "\n",
            );
        } else {
            match program.create_data_clearing_conflicts_with_length(&address, data_type.clone(), -1) {
                Ok(_) => {
                    self.variables_processed.insert(address.clone());
                    self.prog.get_import_summary().increment_global_vars_added();
                }
                Err(e) => Msg::error(
                    "DWARFFunctionImporter",
                    &format!("Error creating global variable {name}:{} @{address}: {e}", data_type.get_name()),
                ),
            }
        }

        if let Some(source_info) = &global_var.source_info {
            self.append_comment(
                crate::program::model::listing::CommentType::Eol,
                &address,
                "",
                &source_info.get_description_str(),
                "\n",
            );
        }
    }

    /// Processes the lexical block entries inside of a function, and recursively their children.
    fn process_lexical_block(&mut self, diea: &DIEAggregate<'_>, dfunc: &mut DWARFFunction<'_>) {
        if !self.should_process(diea) {
            return;
        }
        let block_start = match DWARFFunction::get_func_body_ranges(diea) {
            Ok(ranges) if !ranges.is_empty() => Some(self.prog.get_code_address(ranges.get_first_address() as i64)),
            _ => None,
        };
        let offset = block_start.map_or(-1, |start| start.offset() - dfunc.address.offset());
        self.process_func_children(diea, dfunc, offset);
    }

    fn process_inlined_subroutine(&mut self, diea: &DIEAggregate<'_>, dfunc: &mut DWARFFunction<'_>) {
        if !self.should_process(diea) {
            return;
        }
        if let Ok(Some((min, _max))) = DWARFFunction::get_func_body(&self.prog, diea, true) {
            self.process_func_children(diea, dfunc, min.offset() - dfunc.address.offset());
        }
    }

    fn process_label(&mut self, diea: &DIEAggregate<'_>) {
        if !self.should_process(diea) {
            return;
        }
        let name = self.prog.get_entry_name(diea);
        let label_pc = diea.get_pc_range();
        let Some(name) = name else { return };
        if label_pc.is_empty() || label_pc.from() == 0 {
            return;
        }
        let address = self.prog.get_code_address(label_pc.from() as i64);
        let symbols = self.current_program.get_symbol_table();
        let mut symbols = symbols.write().unwrap_or_else(|p| p.into_inner());
        if let Err(error) = symbols.create_label(&address, &name, SourceType::Imported) {
            Msg::error("DWARFFunctionImporter", &format!("Problem creating label at {address} with name {name}: {error}"));
        }
    }
}
