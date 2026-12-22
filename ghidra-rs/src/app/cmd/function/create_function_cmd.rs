//! Port of `ghidra.app.cmd.function.CreateFunctionCmd`: creating functions at entry points, and
//! the helpers other code uses to find and repair function bodies
//! ([`get_function_body`], [`fixup_function_body`]).
//!
//! A command is built with the entry points (and optionally a name, a body, and whether to
//! search for the real entry point or re-create an existing function), then applied to a
//! [`ProgramDB`]. With no body it follows flow from the entry over the simple block model's
//! flows -- everything but calls and pointers -- stopping at the entry points of other
//! functions. A function that is only a jump to another function becomes a thunk
//! (see [`CreateThunkFunctionCmd`]).
//!
//! # Rust shape
//!
//! Functions are named by [`FunctionId`] in the program's
//! [`FunctionStore`](crate::program::database::function::FunctionStore) (Java hands out
//! `Function` objects). The command holds no store lock across a call that takes the
//! symbol, listing or reference locks (the program's lock order is functions, symbols, listing,
//! references).
//!
//! # Not ported
//!
//! * `getSignatureSource`: the function store keeps no signature, so a function always counts as
//!   having a DEFAULT signature in [`fixup_function_body`] (as a function nobody has given a
//!   signature does in Java).
//! * The overloads of `getFunctionBody` that only fix `includeOtherFunctions` or the monitor:
//!   [`get_function_body`] takes both.

use std::fmt;

use crate::framework::cmd::background_command::{BackgroundCommand, BackgroundCommandBase};
use crate::app::cmd::function::create_thunk_function_cmd::{
    get_thunked_addr, get_thunked_external_function_address, CreateThunkFunctionCmd, ThunkTarget,
};
use crate::program::database::function::{
    FunctionError, FunctionId, FunctionRecord, OverlappingFunctionException,
};
use crate::program::database::program_db::ProgramDB;
use crate::program::database::symbol::SymbolManagerDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::block::flow_view::ProgramHandles;
use crate::program::model::block::FollowFlow;
use crate::program::model::mem::Memory;
use crate::program::model::symbol::{RefType, Reference, SourceType, Symbol, SymbolTable, SymbolType, GLOBAL_NAMESPACE_ID};
use crate::util::exception::CancelledException;
use crate::util::task::{DummyMonitor, TaskMonitor};

/// Why creating or repairing a function failed with an exception in Java.
#[derive(Debug)]
pub enum FunctionCmdError {
    /// The user cancelled (`CancelledException`).
    Cancelled(CancelledException),
    /// The function store refused (`OverlappingFunctionException`, `InvalidInputException`,
    /// `IllegalArgumentException`).
    Function(FunctionError),
}

impl fmt::Display for FunctionCmdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FunctionCmdError::Cancelled(e) => e.fmt(f),
            FunctionCmdError::Function(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for FunctionCmdError {}

impl From<CancelledException> for FunctionCmdError {
    fn from(e: CancelledException) -> Self {
        FunctionCmdError::Cancelled(e)
    }
}

impl From<FunctionError> for FunctionCmdError {
    fn from(e: FunctionError) -> Self {
        FunctionCmdError::Function(e)
    }
}

impl FunctionCmdError {
    fn is_overlap(&self) -> bool {
        matches!(self, FunctionCmdError::Function(FunctionError::Overlap(_)))
    }
}

/// A copy of the function with this entry point, if there is one.
pub(crate) fn function_at(program: &ProgramDB, entry: &Address) -> Option<FunctionRecord> {
    program.get_function_store().read().unwrap_or_else(|p| p.into_inner()).function_at(entry).cloned()
}

/// A copy of the function whose body contains `addr`, if there is one.
pub(crate) fn function_containing(program: &ProgramDB, addr: &Address) -> Option<FunctionRecord> {
    program.get_function_store().read().unwrap_or_else(|p| p.into_inner()).function_containing(addr).cloned()
}

/// The name of a function (`Function.getName`).
pub(crate) fn function_name(program: &ProgramDB, id: FunctionId) -> Option<String> {
    let functions = program.get_function_store();
    let functions = functions.read().unwrap_or_else(|p| p.into_inner());
    let externals = program.get_external_store();
    let externals = externals.read().unwrap_or_else(|p| p.into_inner());
    let symbols = program.get_symbol_table();
    let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
    functions.function_name(id, &symbols, &externals)
}

fn instruction_at(program: &ProgramDB, addr: &Address) -> bool {
    program.get_listing_store().read().unwrap_or_else(|p| p.into_inner()).instruction_at(addr).is_some()
}

/// Command for creating functions at addresses. Port of `CreateFunctionCmd`; see the module docs.
pub struct CreateFunctionCmd {
    base: BackgroundCommandBase,
    orig_entries: AddressSet,
    orig_body: Option<AddressSet>,
    name: Option<String>,
    new_func: Option<FunctionId>,
    source: SourceType,
    find_entry_point: bool,
    recreate_function: bool,
    /// The id of the namespace the function is created in (`nameSpace` of `applyTo`).
    name_space_id: i64,
    referring_thunk_addresses: Option<Vec<Address>>,
}

impl CreateFunctionCmd {
    /// A command creating a function at each of `entries`. `name` of `None` keeps the name of the
    /// label there (or the default name); `body` of `None` computes each body by following flow.
    /// `find_entry_point` treats an entry as a place inside a function to find the entry of;
    /// `recreate_function` recomputes the body of a function that exists. Port of
    /// `CreateFunctionCmd(String, AddressSetView, AddressSetView, SourceType, boolean, boolean)`.
    pub fn new(
        name: Option<&str>,
        entries: AddressSet,
        body: Option<AddressSet>,
        source: SourceType,
        find_entry_point: bool,
        recreate_function: bool,
    ) -> Self {
        CreateFunctionCmd {
            base: BackgroundCommandBase::new("Create Function", true, true, false),
            orig_entries: entries,
            orig_body: body,
            name: name.map(str::to_string),
            new_func: None,
            source,
            find_entry_point,
            recreate_function,
            name_space_id: GLOBAL_NAMESPACE_ID,
            referring_thunk_addresses: None,
        }
    }

    /// As [`CreateFunctionCmd::new`] for the one entry point `entry`. Port of
    /// `CreateFunctionCmd(String, Address, AddressSetView, SourceType, boolean, boolean)`.
    pub fn with_entry(
        name: Option<&str>,
        entry: Address,
        body: Option<AddressSet>,
        source: SourceType,
        find_entry_point: bool,
        recreate_function: bool,
    ) -> Self {
        Self::new(name, AddressSet::from_address(entry), body, source, find_entry_point, recreate_function)
    }

    /// A command creating a function at each of `entries` with computed bodies and default
    /// names. Port of `CreateFunctionCmd(AddressSetView)`.
    pub fn for_entries(entries: AddressSet) -> Self {
        Self::new(None, entries, None, SourceType::Default, false, false)
    }

    /// A command creating a function at `entry` with a computed body and the default name. Port
    /// of `CreateFunctionCmd(Address)`.
    pub fn for_entry(entry: Address) -> Self {
        Self::with_entry(None, entry, None, SourceType::Default, false, false)
    }

    /// As [`CreateFunctionCmd::for_entry`], searching for the real entry point when
    /// `find_entry_point`. Port of `CreateFunctionCmd(Address, boolean)`.
    pub fn for_entry_finding(entry: Address, find_entry_point: bool) -> Self {
        Self::with_entry(None, entry, None, SourceType::Default, find_entry_point, false)
    }

    /// A command creating the function a thunk refers to; `referring_thunk_addresses` are the
    /// thunks that led here. Port of the package-private `CreateFunctionCmd(Address,
    /// List<Address>)`.
    pub(crate) fn for_thunk_target(entry: Address, referring_thunk_addresses: Vec<Address>) -> Self {
        let mut cmd = Self::for_entry(entry);
        cmd.referring_thunk_addresses = Some(referring_thunk_addresses);
        cmd
    }

    /// Why the last application failed. Port of `getStatusMsg`.
    pub fn status_msg(&self) -> Option<&str> {
        self.base.get_status_msg()
    }

    /// The function the last application created (the last one, when there were several entry
    /// points), `None` if none was. Port of `getFunction`.
    pub fn get_function(&self) -> Option<FunctionId> {
        self.new_func
    }

    /// Port of `applyTo(Program, TaskMonitor)` for a [`ProgramDB`]: true when a function was
    /// created, or already existed, for every entry point; otherwise the status message says why
    /// the last failure happened.
    pub fn apply(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> bool {
        let mut functions_created = 0u64;
        let mut count = 0;
        monitor.initialize(self.orig_entries.num_addresses() as i64);

        let entries: Vec<Address> = self.orig_entries.addresses(true).collect();
        for orig_entry in entries {
            if monitor.is_cancelled() {
                break;
            }
            count += 1;
            monitor.set_progress(count);

            if orig_entry.is_external_address() {
                self.create_external_function(program, &orig_entry);
                continue;
            }

            self.name_space_id = GLOBAL_NAMESPACE_ID;
            let (func_name, tmp_source) = match &self.name {
                Some(name) => (name.clone(), self.source),
                None => {
                    let old = program
                        .get_symbol_table()
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .stored_primary_symbol(&orig_entry)
                        .ok()
                        .flatten();
                    match old {
                        Some(sym) if sym.get_source() != SourceType::Default => {
                            // the function keeps the namespace of the label it replaces, unless that is a function's:
                            // a function can't have another function as its parent
                            let parent = sym.get_parent_id();
                            let parent_is_function = parent != GLOBAL_NAMESPACE_ID
                                && program
                                    .get_symbol_table()
                                    .read()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .get_symbol(parent)
                                    .ok()
                                    .flatten()
                                    .is_some_and(|p| p.get_symbol_type() == SymbolType::Function);
                            if !parent_is_function {
                                self.name_space_id = parent;
                            }
                            (sym.get_name().to_string(), sym.get_source())
                        }
                        _ => (SymbolManagerDB::default_function_name(&orig_entry), SourceType::Default),
                    }
                }
            };
            monitor.set_message(&format!("Function {func_name}"));

            let body = self.orig_body.clone();
            let mut result = self.create_function(program, monitor, &func_name, orig_entry.clone(), body.clone(), tmp_source);
            if matches!(&result, Err(e) if e.is_overlap()) {
                // try to create again: sometimes thunks can get resolved that can't be detected,
                // for example a thunk->function->thunk where the final thunk gets created
                result = self.create_function(program, monitor, &func_name, orig_entry.clone(), body, tmp_source);
            }
            match result {
                Ok(true) => functions_created += 1,
                Ok(false) => self.base.set_status_msg(format!("Unable to create function at {orig_entry}")),
                Err(FunctionCmdError::Cancelled(_)) => {}
                Err(e) => self.base.set_status_msg(e.to_string()),
            }
        }

        functions_created == self.orig_entries.num_addresses()
    }

    /// The external branch of `applyTo`: the external location at `entry` becomes a function
    /// (`ExternalLocation.createFunction`; one that already is a function stays it) and, if the
    /// command carries a name, takes that name. A location that does not exist is a bad external
    /// address and is skipped. As in Java this counts neither as a created function nor sets
    /// [`CreateFunctionCmd::get_function`], so `apply` reports `false` for such an entry.
    fn create_external_function(&mut self, program: &ProgramDB, entry: &Address) {
        let location = {
            let externals = program.get_external_store();
            let externals = externals.read().unwrap_or_else(|p| p.into_inner());
            externals.location_at(entry).ok().flatten().map(|l| l.id())
        };
        let Some(location) = location else { return };
        if let Err(e) = program.create_ext_location_function(location) {
            self.base.set_status_msg(e.to_string());
            return;
        }
        if let Some(name) = &self.name {
            let renamed = program
                .get_external_store()
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .set_label(location, name, self.source);
            if let Err(e) = renamed {
                self.base.set_status_msg(e.to_string());
            }
        }
    }

    /// `createFunction(TaskMonitor, String, Namespace, Address, AddressSetView, SourceType)`.
    fn create_function(
        &mut self,
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
        func_name: &str,
        entry: Address,
        body: Option<AddressSet>,
        name_source: SourceType,
    ) -> Result<bool, FunctionCmdError> {
        let mut entry = Some(entry);

        // if the entry point is unknown, and we just have a location in the body, try to find the
        // entry point (it must wander into an existing function)
        if self.find_entry_point {
            let mut at = entry.take().expect("entry set above");
            // if we are already in a function, there is no need to find the entry
            if let Some(containing) = function_containing(program, &at) {
                // if we are not recreating the function, there is already a function here
                if !self.recreate_function {
                    at = containing.entry().clone();
                    if containing.body().num_addresses() != 1 {
                        return Ok(true); // function already created
                    }
                }
                // if the function containing this entry does not start at this address
                if *containing.entry() != at {
                    entry = self.find_function_entry(program, &at);
                } else {
                    entry = Some(at);
                }
            } else {
                entry = Some(at);
            }
            let Some(found) = entry.clone() else { return Ok(false) };
            if let Some(orig_body) = self.orig_body.as_ref().filter(|b| !b.is_empty()) {
                let Some(func) = function_containing(program, &found) else { return Ok(false) };
                let result = program.get_function_store().write().unwrap_or_else(|p| p.into_inner()).set_body(func.id(), orig_body);
                match result {
                    Ok(()) => return Ok(true),
                    Err(FunctionError::Overlap(_)) => {} // don't care about overlapping functions
                    Err(e) => return Err(e.into()),
                }
            }
            let instruction = instruction_at(program, &found).then_some(&found);
            if fixup_function_body_containing(program, instruction, monitor)? {
                return Ok(true);
            }
        }
        let entry = entry.expect("entry kept above");

        // if there is an existing function handle the necessary changes
        if let Some(existing) = function_at(program, &entry) {
            return self.handle_existing_function(program, monitor, &entry, &existing);
        }

        // if the body is undefined, figure it out by following flow
        let body = match body {
            Some(body) => body,
            None => get_function_body(program, &entry, false, monitor),
        };
        let mut body_change_map = Vec::new();
        let body = subtract_body_from_existing(program, &entry, body, &mut body_change_map, monitor)?;
        self.create_function_with_body(program, func_name, &entry, body, name_source, monitor)
    }

    /// `createFunction(Namespace, String, Address, AddressSetView, SourceType, Map, TaskMonitor)`.
    fn create_function_with_body(
        &mut self,
        program: &ProgramDB,
        func_name: &str,
        entry: &Address,
        body: AddressSet,
        name_source: SourceType,
        monitor: &dyn TaskMonitor,
    ) -> Result<bool, FunctionCmdError> {
        // see if there is a code unit at the function entry point: no function without one
        if !self.has_code_unit_at(program, entry) {
            return Ok(false);
        }
        // check for a thunk first
        if self.resolve_thunk(program, entry, Some(&body), monitor)? {
            return Ok(true);
        }
        if let Some(referring) = &self.referring_thunk_addresses {
            for addr in referring {
                if body.contains(addr) {
                    self.base.set_status_msg(format!(
                        "Failed to create function at {entry} since its body contains referring thunk at {addr}"
                    ));
                    return Ok(false);
                }
            }
        }
        self.new_func = Some(program.create_function_in(func_name, self.name_space_id, entry, &body, name_source)?);
        Ok(true)
    }

    /// `listing.getCodeUnitAt(entry) != null`: an instruction or defined data starting at `entry`, or an
    /// undefined byte of memory. An address inside an instruction or inside defined data (a component
    /// of a structure or array) has no code unit *at* it.
    fn has_code_unit_at(&self, program: &ProgramDB, entry: &Address) -> bool {
        if instruction_at(program, entry) || program.defined_data_at(entry).is_some() {
            return true;
        }
        let inside_instruction =
            program.get_listing_store().read().unwrap_or_else(|p| p.into_inner()).instruction_containing(entry).is_some();
        if inside_instruction || program.defined_data_containing(entry).is_some() {
            return false;
        }
        program.get_memory().read().unwrap_or_else(|p| p.into_inner()).contains(entry)
    }

    /// `handleExistingFunction`.
    fn handle_existing_function(
        &mut self,
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
        entry: &Address,
        existing: &FunctionRecord,
    ) -> Result<bool, FunctionCmdError> {
        // if only a single byte function, it is most likely a place-holder function
        if existing.body().num_addresses() > 1 {
            if !self.recreate_function {
                // the function already exists and recreating it is not enabled
                return Ok(true);
            }
            // if it is a thunk, then we're done
            if self.resolve_thunk(program, entry, None, monitor)? {
                return Ok(true);
            }
        }
        // the function exists, or has size one: fix up the body; when re-creating, report success
        // even if the body didn't change
        Ok(fixup_function_body(program, Some(existing.id()), monitor)? || self.recreate_function)
    }

    /// Resolves thunks by checking for a thunk and creating it if it is one; true if `entry`
    /// resolved to a thunk.
    ///
    /// # Errors
    /// [`FunctionError::Overlap`] when a thunk would thunk itself.
    fn resolve_thunk(
        &mut self,
        program: &ProgramDB,
        entry: &Address,
        body: Option<&AddressSet>,
        monitor: &dyn TaskMonitor,
    ) -> Result<bool, FunctionCmdError> {
        let thunked = match thunked_address(program, entry) {
            None => return Ok(false),
            Some(ThunkTarget::Address(a)) if a == *entry => return Ok(false),
            Some(ThunkTarget::Address(a)) => Some(a),
            Some(ThunkTarget::Unknown) => None,
        };
        let referring = self.referring_thunk_addresses.clone().unwrap_or_default();
        if referring.contains(entry) {
            return Err(FunctionError::Overlap(OverlappingFunctionException::new(format!(
                "Invalid referenced function: circular thunk reference at {entry}"
            )))
            .into());
        }
        let mut cmd = CreateThunkFunctionCmd::new(entry.clone(), body.cloned(), thunked, &referring);
        if cmd.apply(program, monitor) {
            self.new_func = cmd.get_thunk_function();
            return Ok(true);
        }
        Ok(false)
    }

    /// `findFunctionEntry`: follows flow back from `body_addr`, trying to find an existing function
    /// or a reasonable entry point that flows to it. The search is very limited and prefers a
    /// contiguous fall-through flow.
    fn find_function_entry(&self, program: &ProgramDB, body_addr: &Address) -> Option<Address> {
        let functions = program.get_function_store();
        let functions = functions.read().unwrap_or_else(|p| p.into_inner());
        let handles = ProgramHandles::of(program);
        let view = handles.lock();

        let mut visited = AddressSet::new();
        let mut follow = view.instruction_containing(body_addr);
        while let Some(instr) = follow {
            if visited.contains(&instr.min) || !instr.min.same_address_space(body_addr) {
                break;
            }
            visited.add_range(&instr.min, &instr.max);

            // see if we have wandered backward into a function
            if let Some(func) = functions.function_containing(&instr.min) {
                return Some(func.entry().clone());
            }
            let fall_from = match view.fall_from(&instr) {
                Some(addr) => addr,
                None => {
                    // only the first reference is considered, which may not be a flow
                    let Some(reference) = view.references_to(&instr.min).into_iter().next() else { break };
                    if reference.reference_type().is_call() {
                        return Some(instr.min); // may not be in a function body
                    }
                    reference.from_address()
                }
            };
            follow = view.instruction_containing(&fall_from);
        }
        None
    }
}

impl BackgroundCommand<ProgramDB> for CreateFunctionCmd {
    fn base(&self) -> &BackgroundCommandBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut BackgroundCommandBase {
        &mut self.base
    }

    fn apply_to(&mut self, obj: &mut ProgramDB, monitor: &dyn TaskMonitor) -> bool {
        self.apply(obj, monitor)
    }
}

/// `subtractBodyFromExisting`: takes the new function's entire body away from the existing
/// functions it overlaps. The new body keeps overlapping code between its entry point and the
/// next entry point, which keeps a body contiguous when functions share code such as a return or
/// an internal branch. Changes the bodies of the other functions; the original bodies of those
/// changed are added to `body_change_map`. Returns the part of the body no other function keeps.
fn subtract_body_from_existing(
    program: &ProgramDB,
    entry: &Address,
    mut new_func_body: AddressSet,
    body_change_map: &mut Vec<(FunctionId, AddressSet)>,
    monitor: &dyn TaskMonitor,
) -> Result<AddressSet, FunctionCmdError> {
    // all functions that overlap the new function body
    let overlapping = program
        .get_function_store()
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .functions_overlapping(&new_func_body);

    for id in overlapping {
        monitor.check_cancelled()?;
        let Some(overlap_func) = program.get_function_store().read().unwrap_or_else(|p| p.into_inner()).function(id).cloned() else {
            continue;
        };
        let overlap_entry = overlap_func.entry().clone();
        if overlap_entry == *entry {
            // possibly the existing function
            continue;
        }
        let mut overlap_body = overlap_func.body().clone();
        // functions that are place-holders for a function yet to be disassembled
        if overlap_body.num_addresses() == 1 {
            overlap_body = get_function_body(program, &overlap_entry, false, monitor);
            if overlap_body.contains(entry) {
                continue;
            }
        }

        // the new body of the overlapping function carves out the addresses that belong in the
        // new function
        let overlap_end = if overlap_entry < *entry {
            // the overlapping function is before: subtract from the entry to the end of the new
            // function
            new_func_body.max_address()
        } else {
            // the overlapping function is after: subtract from the entry to its entry
            overlap_entry.previous().ok()
        };
        let Some(overlap_end) = overlap_end else { continue };
        let belongs_in_new = AddressSet::from_start_end(entry.clone(), overlap_end);
        let new_overlap_body = overlap_body.subtract(&belongs_in_new);
        if overlap_body != new_overlap_body {
            let result = program.get_function_store().write().unwrap_or_else(|p| p.into_inner()).set_body(id, &new_overlap_body);
            match result {
                Ok(()) => {
                    body_change_map.push((id, overlap_body));
                    overlap_body = new_overlap_body;
                }
                // do nothing: the entire overlapping body is subtracted from the new body
                Err(FunctionError::Overlap(_)) => {}
                Err(e) => return Err(e.into()),
            }
        } else {
            overlap_body = new_overlap_body;
        }

        // remove the overlapping function's body from the new function body
        new_func_body = new_func_body.subtract(&overlap_body);
    }
    Ok(new_func_body)
}

/// `restoreOriginalBodies`: puts the bodies in `body_change_map` back.
fn restore_original_bodies(program: &ProgramDB, body_change_map: &[(FunctionId, AddressSet)]) {
    let functions = program.get_function_store();
    let mut functions = functions.write().unwrap_or_else(|p| p.into_inner());
    for (id, body) in body_change_map {
        // the old body was valid before, so putting it back cannot overlap
        let _ = functions.set_body(*id, body);
    }
}

/// The body of the function at `entry`: everything reached by following flow other than calls and
/// pointers. A body of one address results when there is no instruction at `entry`. With
/// `include_other_functions` the flow runs on into other functions; without it, it stops at their
/// entry points. Port of `getFunctionBody(Program, Address, boolean, TaskMonitor)`.
pub fn get_function_body(
    program: &ProgramDB,
    entry: &Address,
    include_other_functions: bool,
    monitor: &dyn TaskMonitor,
) -> AddressSet {
    if !instruction_at(program, entry) {
        // a single byte body
        return AddressSet::from_start_end(entry.clone(), entry.clone());
    }
    let do_not_follow = [RefType::ComputedCall, RefType::ConditionalCall, RefType::UnconditionalCall, RefType::Indirection];
    FollowFlow::for_address(program, entry, &do_not_follow, include_other_functions, false, true).flow_address_set(monitor)
}

/// Recomputes the body of the function containing the instruction at `instruction` (`None`: no
/// instruction, so nothing to do and true). Port of `fixupFunctionBody(Program, Instruction,
/// TaskMonitor)`.
///
/// # Errors
/// [`FunctionCmdError::Cancelled`] when cancelled.
pub fn fixup_function_body_containing(
    program: &ProgramDB,
    instruction: Option<&Address>,
    monitor: &dyn TaskMonitor,
) -> Result<bool, FunctionCmdError> {
    // no instruction: nothing to do, the body is already good
    let Some(instruction) = instruction else { return Ok(true) };
    let func = function_containing(program, instruction).map(|f| f.id());
    fixup_function_body(program, func, monitor)
}

/// Recomputes the body of a function by following flow from its entry point, making it a thunk if
/// it now is one. False when there is no function, the body is unchanged or empty, or the new body
/// cannot be made to fit. Port of `fixupFunctionBody(Program, Function, TaskMonitor)`.
///
/// # Errors
/// [`FunctionCmdError::Cancelled`] when cancelled; [`FunctionCmdError::Function`] for a body the
/// store rejects other than for overlap.
pub fn fixup_function_body(
    program: &ProgramDB,
    func: Option<FunctionId>,
    monitor: &dyn TaskMonitor,
) -> Result<bool, FunctionCmdError> {
    let Some(func) = func else { return Ok(false) };
    let Some(record) = program.get_function_store().read().unwrap_or_else(|p| p.into_inner()).function(func).cloned() else {
        return Ok(false);
    };
    let entry = record.entry().clone();
    let new_body = get_function_body(program, &entry, false, monitor);

    // the function could now be a thunk, since the flow may have changed; a function whose
    // signature was set (a DWARF function) is not turned into one
    let signature_is_default = program
        .get_function_store()
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .signature_source(func)
        == SourceType::Default;
    if signature_is_default && !record.is_thunk() && resolve_thunk_at(program, &entry, &new_body, monitor) {
        // the flow might have changed, and could now be a thunk without the body changing; if
        // there is an overlapping body something strange is going on, and it should still be a thunk
        return Ok(true);
    }

    // don't set an empty body
    if new_body.is_empty() {
        return Ok(false);
    }
    // the new body equals the old one: nothing to do
    if *record.body() == new_body {
        return Ok(false);
    }

    let result = program.get_function_store().write().unwrap_or_else(|p| p.into_inner()).set_body(func, &new_body);
    match result {
        Ok(()) => Ok(true),
        Err(FunctionError::Overlap(_)) => {
            let mut body_change_map = Vec::new();
            let fitted = subtract_body_from_existing(program, &entry, new_body, &mut body_change_map, monitor).and_then(|body| {
                program
                    .get_function_store()
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .set_body(func, &body)
                    .map_err(FunctionCmdError::from)
            });
            match fitted {
                Ok(()) => Ok(true),
                // something went wrong: put things back the way they were
                Err(FunctionCmdError::Cancelled(_)) | Err(FunctionCmdError::Function(FunctionError::Overlap(_))) => {
                    restore_original_bodies(program, &body_change_map);
                    Ok(false)
                }
                Err(e) => Err(e),
            }
        }
        Err(e) => Err(e.into()),
    }
}

/// The thunked address of `entry` as `resolveThunk` finds it: the external function a lone EXTERNAL
/// block label becomes first (`getThunkedExternalFunctionAddress`), else `getThunkedAddr`.
fn thunked_address(program: &ProgramDB, entry: &Address) -> Option<ThunkTarget> {
    match get_thunked_external_function_address(program, entry) {
        Some(external) => Some(ThunkTarget::Address(external)),
        None => get_thunked_addr(program, entry, true),
    }
}

/// The static `resolveThunk(Program, Address, AddressSetView, TaskMonitor)`: creates a thunk at
/// `entry` if the code there is one. The body of a thunk to be is not known, so it is computed.
fn resolve_thunk_at(program: &ProgramDB, entry: &Address, body: &AddressSet, monitor: &dyn TaskMonitor) -> bool {
    let thunked = match thunked_address(program, entry) {
        None => return false,
        Some(ThunkTarget::Address(a)) if a == *entry => return false,
        Some(ThunkTarget::Address(a)) => Some(a),
        Some(ThunkTarget::Unknown) => None,
    };
    CreateThunkFunctionCmd::new(entry.clone(), Some(body.clone()), thunked, &[]).apply(program, monitor)
}

/// Port of `getFunctionBody(Program, Address)`: [`get_function_body`] following into other
/// functions, with no monitor.
pub fn get_function_body_including_functions(program: &ProgramDB, entry: &Address) -> AddressSet {
    get_function_body(program, entry, true, &DummyMonitor)
}

#[cfg(test)]
mod tests;
