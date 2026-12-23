//! The program's function store: the concrete half of Java's `FunctionManagerDB` that holds the
//! functions of a `ProgramDB`, on an arena of [`FunctionRecord`]s named by `Copy` [`FunctionId`]s
//! (assigned in creation order, never reused), indexed by entry point and by body range.
//!
//! A function's name lives in its `SymbolType::Function` symbol in the [`SymbolManagerDB`], as in
//! Java (`FunctionDB.getName` reads `getSymbol().getName()`): the store-level operations that
//! create, rename or remove a function take the symbol manager and keep the two in step. A
//! function with a DEFAULT-source symbol is named `FUN_<addr>`; a DEFAULT thunk is named after
//! the function it thunks (see [`FunctionStore::function_name`]).
//!
//! # What of `FunctionManagerDB` is here
//!
//! `createFunction` / `createThunkFunction` with their argument checks and messages, the
//! DEFAULT-name rules (a blank name, the default name, or a thunk named as its target), body
//! overlap detection (`OverlappingFunctionException`), `removeFunction` (`doRemoveFunction` and
//! `FunctionSymbol.delete`: the symbol is removed, a non-DEFAULT name survives as a label),
//! `setFunctionBody`, `setThunkedFunction`, `getFunctionAt`, `getFunctionContaining`,
//! `getFunctions` in both directions (from the start or from an address), and
//! `getFunctionCount`.
//!
//! # Deliberate differences from Java
//!
//! * Removing a function also removes **every** thunk of it (Java's `doRemoveFunction` removes
//!   only the first and leaves the others' records pointing at the gone key; an arena ID must
//!   not dangle).
//! * Overlap is checked against the other functions' bodies in this store. Java checks the
//!   namespace manager's whole address map, which here has no function bodies painted into it.
//! * "Function entryPoint may not be created on defined data" needs the listing, which the
//!   store does not own; `ProgramDB::create_function` makes that check.
//!
//! # External functions
//!
//! `createExternalFunction` makes a record with no symbol and no memory index entry (see
//! [`FunctionStore::create_external_function`]); its name is its [`ExternalStore`] location's.
//! As in Java an external function may not be a thunk, a thunk may target one (so `hasNoReturn`
//! follows a thunk chain into it), and an external function is never inline. No analysis change
//! is recorded for one: the change sets are of memory addresses.
//!
//! Stack: each record carries its stack purge size and its [`FunctionFrame`] (stack variables
//! and the stack references that use them); see [`FunctionStore::stack_frame`],
//! [`FunctionStore::stack_purge_size`] and [`FunctionStore::frame_mut`].
//!
//! Register (non-stack) local variables are [`StorageLocal`]s on the record
//! ([`FunctionStore::storage_locals`], [`FunctionStore::add_storage_local`]).
//!
//! Not here yet: register parameters, tags, call fixups,
//! non-global namespaces, removal of variable references and function-scoped labels when a body
//! shrinks, and the change events Java fires through the program.

use std::collections::BTreeMap;

use crate::program::database::external::{ExtLocId, ExternalStore};
use crate::program::database::function::function_frame::{FunctionFrame, StorageLocal};
use crate::program::database::function::overlapping_function_exception::OverlappingFunctionException;
use crate::program::database::symbol::{OverlappingNamespaceException, SymbolManagerDB};
use crate::program::model::address::{Address, AddressRange, AddressSet, AddressSetView};
use crate::program::model::data::function_definition_value::{
    format_prototype, FunctionDefinitionValue, NamedTypeKind, ParameterValue, SignatureDataType, UNKNOWN_CALLING_CONVENTION,
};
use crate::program::model::listing::function::UNKNOWN_STACK_DEPTH_CHANGE;
use crate::program::model::listing::AnalysisChanges;
use crate::program::model::symbol::{SetSymbolNameError, SourceType, Symbol, SymbolTable, SymbolType};
use crate::util::exception::InvalidInputException;

/// Names a function in a [`FunctionStore`]: assigned in creation order and never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FunctionId(u64);

/// The signature a function carries once one has been applied to it: its return type, its
/// formal parameters and whether it takes variable arguments (`Function.getReturn`,
/// `getParameters`, `hasVarArgs`). The calling convention and the no-return flag are the
/// record's own. A function nothing has applied a signature to has none, and reads as returning
/// `undefined` with no parameters.
///
/// Parameter *storage* is not held: parameters here are the formal types and names a prototype
/// string shows (Java's dynamic-storage parameters, whose storage the calling convention
/// assigns).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSignature {
    /// `Function.getReturnType`.
    pub return_type: SignatureDataType,
    /// `Function.getParameters`, formal (no auto-parameters).
    pub parameters: Vec<ParameterValue>,
    /// `Function.hasVarArgs`.
    pub has_var_args: bool,
}

/// One varnode of storage a parameter or return value occupies: the address space by name, the
/// offset in it (for the stack space the offset as the decompiler's address space holds it) and
/// the size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageVarnode {
    /// The name of the address space (`register`, `stack`, ...).
    pub space: String,
    /// The offset in the space.
    pub offset: u64,
    /// The size in bytes.
    pub size: u32,
}

/// The storage of the return value and of the formal parameters that a recovered prototype was
/// committed with (`HighFunctionDBUtil.commitParamsToDatabase`). Java switches the function to
/// custom storage when the calling convention would not have assigned this storage to the
/// signature's types; here the storage is kept whole and compared with the model's assignment
/// when the prototype is built (`FuncProto::set_custom_storage`), which finds the same
/// difference. A signature applied afterwards drops it ([`FunctionStore::set_signature`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedStorage {
    /// The storage of the return value; `None` for no return value.
    pub output: Option<StorageVarnode>,
    /// The storage of each formal parameter, in order.
    pub inputs: Vec<StorageVarnode>,
    /// The calling convention would have assigned other storage to the committed types, so Java's
    /// function is in custom storage mode (`Function.hasCustomVariableStorage`).
    pub custom: bool,
}

/// One stored function. It is a value: the store hands out references into its arena, and a copy
/// taken before a change does not see the change (re-query by [`FunctionRecord::id`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionRecord {
    id: FunctionId,
    entry: Address,
    body: AddressSet,
    thunk_target: Option<FunctionId>,
    no_return: bool,
    call_fixup: Option<String>,
    inline: bool,
    calling_convention: Option<String>,
    stack_purge: i32,
    signature: Option<StoredSignature>,
    signature_source: SourceType,
    committed_storage: Option<CommittedStorage>,
    hidden_return: Option<bool>,
    /// The model puts `this` before the hidden return pointer (`thisbeforeretpointer`).
    this_before_hidden: bool,
    /// Which formal parameters the model passes by pointer (`pointermax`), see
    /// [`set_indirect_parameters`](FunctionStore::set_indirect_parameters); empty when none.
    indirect_params: Vec<bool>,
    frame: FunctionFrame,
    /// The local variables stored outside the stack frame, in the order they were added.
    storage_locals: Vec<StorageLocal>,
    symbol_id: Option<i64>,
    external: Option<ExtLocId>,
}

impl FunctionRecord {
    /// The record's key in its store.
    pub fn id(&self) -> FunctionId {
        self.id
    }

    /// The entry point (`Function.getEntryPoint`).
    pub fn entry(&self) -> &Address {
        &self.entry
    }

    /// The body (`Function.getBody`); it contains the entry point.
    pub fn body(&self) -> &AddressSet {
        &self.body
    }

    /// The function this one thunks (`getThunkedFunction(false)`), if it is a thunk.
    pub fn thunk_target(&self) -> Option<FunctionId> {
        self.thunk_target
    }

    /// `Function.isThunk`.
    pub fn is_thunk(&self) -> bool {
        self.thunk_target.is_some()
    }

    /// This record's own no-return flag. `Function.hasNoReturn` reads the flag of the function a
    /// thunk ultimately thunks; that lookup needs the other records, so it is
    /// [`FunctionStore::has_no_return`].
    pub fn is_no_return(&self) -> bool {
        self.no_return
    }

    /// `Function.isInline`.
    pub fn is_inline(&self) -> bool {
        self.inline
    }

    /// The name of the function's calling convention, if one is set
    /// (`Function.getCallingConventionName` without the default convention fallback).
    pub fn calling_convention(&self) -> Option<&str> {
        self.calling_convention.as_deref()
    }

    /// The signature applied to this function itself, if any (a thunk reads its target's: see
    /// [`FunctionStore::signature`]).
    pub fn own_signature(&self) -> Option<&StoredSignature> {
        self.signature.as_ref()
    }

    /// The source of this function's own signature (`Function.getSignatureSource` of a function
    /// that is not a thunk); [`SourceType::Default`] until one is applied.
    pub fn own_signature_source(&self) -> SourceType {
        self.signature_source
    }

    /// The function's own stack purge size (`Function.getStackPurgeSize` for a function that is
    /// not a thunk; [`UNKNOWN_STACK_DEPTH_CHANGE`] until something sets it).
    /// [`FunctionStore::stack_purge_size`] follows a thunk to its target.
    pub fn stack_purge(&self) -> i32 {
        self.stack_purge
    }

    /// The function's own stack frame (see [`FunctionFrame`]); a thunk's own frame is empty, and
    /// [`FunctionStore::stack_frame`] reads the frame of the function it thunks.
    pub fn frame(&self) -> &FunctionFrame {
        &self.frame
    }

    /// The ID of the function's `SymbolType::Function` symbol in the symbol manager. `None` for
    /// an external function, whose name is its location's label in the
    /// [`ExternalStore`](crate::program::database::external::ExternalStore).
    pub fn symbol_id(&self) -> Option<i64> {
        self.symbol_id
    }

    /// The external location this function stands for (`Function.getExternalLocation`), if it is
    /// an external function.
    pub fn external(&self) -> Option<ExtLocId> {
        self.external
    }

    /// `Function.isExternal`: the entry point is in the `EXTERNAL` space.
    pub fn is_external(&self) -> bool {
        self.external.is_some()
    }
}

/// Why a function could not be created or changed.
#[derive(thiserror::Error, Debug)]
pub enum FunctionError {
    /// Java's `IllegalArgumentException`s, with Java's messages.
    #[error("{0}")]
    IllegalArgument(String),
    /// `OverlappingFunctionException`.
    #[error(transparent)]
    Overlap(#[from] OverlappingFunctionException),
    /// `InvalidInputException` from the symbol layer (an invalid name, a function already at the
    /// entry point).
    #[error(transparent)]
    InvalidInput(#[from] InvalidInputException),
}

fn illegal(msg: &str) -> FunctionError {
    FunctionError::IllegalArgument(msg.to_string())
}

/// The program's functions.
#[derive(Debug, Default)]
pub struct FunctionStore {
    next_id: u64,
    records: BTreeMap<FunctionId, FunctionRecord>,
    by_entry: BTreeMap<Address, FunctionId>,
    /// Each body range by its minimum address: `(maximum, owner)`. Ranges never overlap.
    ranges: BTreeMap<Address, (Address, FunctionId)>,
    /// The external functions by their `EXTERNAL`-space entry point. They are in no memory
    /// index: the entry-point and range indexes above, and so every memory-ordered query, never
    /// see them.
    external_by_entry: BTreeMap<Address, FunctionId>,
    /// Function changes since the last [`take_changes`](Self::take_changes), for auto-analysis.
    changes: AnalysisChanges,
    /// The call-site prototype overrides of each function (Java: the `prt_<address>_<hash>` label
    /// symbols in the function's `override` namespace and the function-definition data types
    /// they name), by call-site address. See [`FunctionStore::set_call_override`].
    call_overrides: BTreeMap<FunctionId, BTreeMap<Address, FunctionDefinitionValue>>,
}

impl FunctionStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Reports that the modifiers of the function at `entry` changed, as
    /// `AutoAnalysisManager.functionModifierChanged` is told by an analyzer that renamed it (see
    /// [`AnalysisChanges::function_modifiers_changed`]).
    pub fn record_function_modifier_changed(&mut self, entry: &Address) {
        self.changes.record_function_modifier_changed(entry);
    }

    /// Drains the function changes recorded since the last call: functions created or whose body
    /// changed (Java's `FUNCTION_ADDED` / `FUNCTION_BODY_CHANGED` events) and modifier changes
    /// (`THUNK_CHANGED`, `INLINE_CHANGED`, `NO_RETURN_CHANGED`), by entry point. Removals are not
    /// reported: the manager has no `functionRemoved` path.
    pub fn take_changes(&mut self) -> AnalysisChanges {
        std::mem::take(&mut self.changes)
    }

    /// `getFunctionCount`.
    pub fn function_count(&self) -> usize {
        self.records.len()
    }

    /// The function with this ID, if it has not been removed.
    pub fn function(&self, id: FunctionId) -> Option<&FunctionRecord> {
        self.records.get(&id)
    }

    /// `getFunctionAt`: the function whose entry point is `entry`.
    pub fn function_at(&self, entry: &Address) -> Option<&FunctionRecord> {
        let index = if entry.is_external_address() { &self.external_by_entry } else { &self.by_entry };
        index.get(entry).and_then(|id| self.records.get(id))
    }

    /// `Function.isExternal` for the function `id`; false when it is not in the store.
    pub fn is_external(&self, id: FunctionId) -> bool {
        self.records.get(&id).is_some_and(FunctionRecord::is_external)
    }

    /// `getExternalFunctions`: the external functions in creation order (which is the order of
    /// their `EXTERNAL`-space entry points).
    pub fn external_functions(&self) -> impl Iterator<Item = &FunctionRecord> + '_ {
        self.records.values().filter(|r| r.external.is_some())
    }

    /// `getFunctionContaining`: the function whose body contains `addr`.
    pub fn function_containing(&self, addr: &Address) -> Option<&FunctionRecord> {
        let (_, (max, id)) = self.ranges.range(..=addr).next_back()?;
        if max >= addr {
            self.records.get(id)
        } else {
            None
        }
    }

    /// `getFunctionsOverlapping`: the functions whose body shares an address with `set`, each
    /// once, in the order of the lowest address they share with it.
    pub fn functions_overlapping(&self, set: &dyn AddressSetView) -> Vec<FunctionId> {
        let mut found: Vec<(Address, FunctionId)> = Vec::new();
        let mut ranges = set.address_ranges();
        while let Some(range) = ranges.next() {
            let (min, max) = (range.min_address(), range.max_address());
            for (existing_min, (existing_max, owner)) in self.ranges.range(..=max).rev() {
                if existing_max < min {
                    break;
                }
                let first_shared = existing_min.clone().max(min.clone());
                match found.iter_mut().find(|(_, id)| id == owner) {
                    Some(slot) => slot.0 = slot.0.clone().min(first_shared),
                    None => found.push((first_shared, *owner)),
                }
            }
        }
        found.sort();
        found.into_iter().map(|(_, id)| id).collect()
    }

    /// `getFunctions(true)`: every function in memory entry-point order; `.rev()` is
    /// `getFunctions(false)`. External functions are not memory functions and are not yielded:
    /// see [`FunctionStore::external_functions`].
    pub fn functions(&self) -> impl DoubleEndedIterator<Item = &FunctionRecord> + '_ {
        self.by_entry.values().map(|id| &self.records[id])
    }

    /// `getFunctions(start, true)`: the functions whose entry point is at or after `start`, in
    /// entry-point order.
    pub fn functions_at_or_after<'a>(
        &'a self,
        start: &Address,
    ) -> impl DoubleEndedIterator<Item = &'a FunctionRecord> + 'a {
        self.by_entry.range(start..).map(|(_, id)| &self.records[id])
    }

    /// `getFunctions(start, false)`: the functions whose entry point is at or before `start`,
    /// from the nearest down.
    pub fn functions_at_or_before<'a>(
        &'a self,
        start: &Address,
    ) -> impl DoubleEndedIterator<Item = &'a FunctionRecord> + 'a {
        self.by_entry.range(..=start).rev().map(|(_, id)| &self.records[id])
    }

    /// `FunctionManagerDB.createFunction(name, entryPoint, body, source)` in the global
    /// namespace, with its function symbol made in `symbols`.
    ///
    /// A blank `name`, or the default name `FUN_<addr>`, makes the function DEFAULT-named
    /// whatever `source` says. The new function symbol takes over the symbol at `entry` as
    /// `createMemoryFunctionSymbol` does, so a DEFAULT function adopts the label already there.
    ///
    /// # Errors
    /// [`FunctionError::IllegalArgument`] for a non-memory entry point ("Function entryPoint must
    /// be a memory address"), a body without it ("Function body must contain the entrypoint"),
    /// a body over 0x7fffffff addresses, or one spanning address spaces ("Function body must
    /// contain single address space only"); [`FunctionError::Overlap`] when the body overlaps
    /// another function's ("Unable to create function at .. due to overlap with another
    /// namespace"); [`FunctionError::InvalidInput`] for an invalid name.
    pub fn create_function(
        &mut self,
        name: &str,
        entry: &Address,
        body: &dyn AddressSetView,
        source: SourceType,
        symbols: &mut SymbolManagerDB,
    ) -> Result<FunctionId, FunctionError> {
        self.create(name, crate::program::model::symbol::GLOBAL_NAMESPACE_ID, entry, body, None, source, symbols, &ExternalStore::new())
    }

    /// [`FunctionStore::create_function`] in the namespace `namespace_id` (`FunctionManagerDB.createFunction(name,
    /// nameSpace, entryPoint, body, source)`): the function symbol is created inside it.
    ///
    /// # Errors
    /// As [`FunctionStore::create_function`].
    pub fn create_function_in(
        &mut self,
        name: &str,
        namespace_id: i64,
        entry: &Address,
        body: &dyn AddressSetView,
        source: SourceType,
        symbols: &mut SymbolManagerDB,
    ) -> Result<FunctionId, FunctionError> {
        self.create(name, namespace_id, entry, body, None, source, symbols, &ExternalStore::new())
    }

    /// `FunctionManagerDB.createThunkFunction`: as [`FunctionStore::create_function`], for a
    /// function that thunks `thunked`. A thunk named as its target takes a DEFAULT name (and so
    /// reads `thunk_` + the target's default name, or the target's name).
    ///
    /// # Errors
    /// As [`FunctionStore::create_function`], and [`FunctionError::IllegalArgument`]
    /// "thunkedFunction not found within program" when `thunked` is not in the store.
    pub fn create_thunk_function(
        &mut self,
        name: &str,
        entry: &Address,
        body: &dyn AddressSetView,
        thunked: FunctionId,
        source: SourceType,
        symbols: &mut SymbolManagerDB,
        externals: &ExternalStore,
    ) -> Result<FunctionId, FunctionError> {
        self.create(name, crate::program::model::symbol::GLOBAL_NAMESPACE_ID, entry, body, Some(thunked), source, symbols, externals)
    }

    #[allow(clippy::too_many_arguments)]
    fn create(
        &mut self,
        name: &str,
        namespace_id: i64,
        entry: &Address,
        body: &dyn AddressSetView,
        thunked: Option<FunctionId>,
        mut source: SourceType,
        symbols: &mut SymbolManagerDB,
        externals: &ExternalStore,
    ) -> Result<FunctionId, FunctionError> {
        if !entry.is_memory_address() {
            return Err(illegal("Function entryPoint must be a memory address"));
        }
        if !body.contains(entry) {
            return Err(illegal("Function body must contain the entrypoint"));
        }
        Self::check_body(body)?;
        if self.first_overlap(body, None).is_some() {
            // Java: `new OverlappingFunctionException(entryPoint)` for a create
            return Err(OverlappingFunctionException::from_entry_point(entry.clone()).into());
        }

        let mut name = name;
        if name.trim().is_empty() || name == SymbolManagerDB::default_function_name(entry) {
            source = SourceType::Default;
            name = "";
        }
        if let Some(target) = thunked {
            let Some(target_name) = self.function_name(target, symbols, externals) else {
                return Err(illegal("thunkedFunction not found within program"));
            };
            if target_name == name {
                source = SourceType::Default;
                name = "";
            }
        }

        let symbol = symbols.create_memory_function_symbol_in(entry, name, namespace_id, source)?;
        let id = FunctionId(self.next_id);
        self.next_id += 1;
        self.insert_ranges(id, body);
        self.by_entry.insert(entry.clone(), id);
        self.records.insert(
            id,
            FunctionRecord {
                id,
                entry: entry.clone(),
                body: AddressSet::from_set(body),
                thunk_target: thunked,
                no_return: false,
                call_fixup: None,
                inline: false,
                calling_convention: None,
                stack_purge: UNKNOWN_STACK_DEPTH_CHANGE,
                signature: None,
                signature_source: SourceType::Default,
                committed_storage: None,
                hidden_return: None,
                this_before_hidden: false,
                indirect_params: Vec::new(),
                frame: FunctionFrame::new(),
                storage_locals: Vec::new(),
                symbol_id: Some(symbol.get_id()),
                external: None,
            },
        );
        self.changes.record_function_added(entry);
        Ok(id)
    }

    /// `FunctionManagerDB.createExternalFunction`: the function for the external location `loc`.
    /// Its entry point is the location's `EXTERNAL`-space address
    /// ([`ExternalStore::external_address`]) and its body that one address; it has no symbol in
    /// the symbol manager (the label is the location's) and is in neither the entry-point nor
    /// the range index, so memory-ordered queries do not yield it. The caller links the id back
    /// with the location (`ProgramDB::add_ext_function` does).
    ///
    /// # Errors
    /// [`FunctionError::IllegalArgument`] when `loc` is not in `externals` ("external location not
    /// found") or already has a function ("external location already has a function").
    pub fn create_external_function(
        &mut self,
        loc: ExtLocId,
        externals: &ExternalStore,
    ) -> Result<FunctionId, FunctionError> {
        let Some(location) = externals.location(loc) else { return Err(illegal("external location not found")) };
        if location.function().is_some() || self.records.values().any(|r| r.external == Some(loc)) {
            return Err(illegal("external location already has a function"));
        }
        let entry = ExternalStore::external_address(location.ext_addr());
        let id = FunctionId(self.next_id);
        self.next_id += 1;
        self.external_by_entry.insert(entry.clone(), id);
        self.records.insert(
            id,
            FunctionRecord {
                id,
                body: AddressSet::from_start_end(entry.clone(), entry.clone()),
                entry,
                thunk_target: None,
                no_return: false,
                call_fixup: None,
                inline: false,
                calling_convention: None,
                stack_purge: UNKNOWN_STACK_DEPTH_CHANGE,
                signature: None,
                signature_source: SourceType::Default,
                committed_storage: None,
                hidden_return: None,
                this_before_hidden: false,
                indirect_params: Vec::new(),
                frame: FunctionFrame::new(),
                storage_locals: Vec::new(),
                symbol_id: None,
                external: Some(loc),
            },
        );
        Ok(id)
    }

    /// `FunctionManagerDB.removeFunction`: removes the function at `entry`, and every thunk of
    /// it; each function's symbol goes with it, and a name that was not DEFAULT stays as a label
    /// (`FunctionSymbol.delete`). False when no function is at `entry`.
    pub fn remove_function(&mut self, entry: &Address, symbols: &mut SymbolManagerDB) -> bool {
        let index = if entry.is_external_address() { &self.external_by_entry } else { &self.by_entry };
        match index.get(entry).copied() {
            Some(id) => self.remove(id, symbols),
            None => false,
        }
    }

    fn remove(&mut self, id: FunctionId, symbols: &mut SymbolManagerDB) -> bool {
        let thunks: Vec<FunctionId> =
            self.records.values().filter(|r| r.thunk_target == Some(id)).map(|r| r.id).collect();
        for thunk in thunks {
            self.remove(thunk, symbols);
        }
        let Some(record) = self.records.remove(&id) else { return false };
        self.call_overrides.remove(&id);
        self.by_entry.remove(&record.entry);
        self.external_by_entry.remove(&record.entry);
        self.remove_ranges(&record.body);
        if let Some(symbol_id) = record.symbol_id {
            symbols.delete_function_symbol(symbol_id).unwrap_or(false);
        }
        true
    }

    /// `FunctionManagerDB.setFunctionBody`: replaces the body of `id`.
    ///
    /// # Errors
    /// [`FunctionError::IllegalArgument`] ("body must contain the entry point", the size and
    /// address-space limits of creation, or "function not found"); [`FunctionError::Overlap`]
    /// when the new body overlaps another function's ("Unable to create function at .. due to
    /// overlap with range [..,..]"). On error the body is unchanged.
    pub fn set_body(&mut self, id: FunctionId, body: &dyn AddressSetView) -> Result<(), FunctionError> {
        let Some(record) = self.records.get(&id) else { return Err(illegal("function not found")) };
        let entry = record.entry.clone();
        if !body.contains(&entry) {
            return Err(illegal("body must contain the entry point"));
        }
        Self::check_body(body)?;
        if let Some(range) = self.first_overlap(body, Some(id)) {
            let e = OverlappingNamespaceException::new(range.min_address().clone(), range.max_address().clone());
            return Err(OverlappingFunctionException::from_namespace_exception(entry, &e).into());
        }
        let old = std::mem::replace(
            &mut self.records.get_mut(&id).expect("record checked above").body,
            AddressSet::from_set(body),
        );
        self.remove_ranges(&old);
        self.insert_ranges(id, body);
        self.changes.record_function_added(&entry);
        Ok(())
    }

    /// `FunctionManagerDB.setThunkedFunction`: makes `id` a thunk of `target`, or with `None`
    /// a regular function again.
    ///
    /// # Errors
    /// [`FunctionError::IllegalArgument`] when either function is not in the store
    /// ("thunkedFunction not found within program") or the thunk chain would loop back to `id`
    /// ("Cannot create a thunk function which results in loop to itself").
    pub fn set_thunked_function(&mut self, id: FunctionId, target: Option<FunctionId>) -> Result<(), FunctionError> {
        let Some(record) = self.records.get(&id) else { return Err(illegal("function not found")) };
        if record.external.is_some() {
            // Java: UnsupportedOperationException
            return Err(illegal("External functions may not be a thunk"));
        }
        if let Some(target) = target {
            if !self.records.contains_key(&target) {
                return Err(illegal("thunkedFunction not found within program"));
            }
            let mut end = target;
            while end != id {
                match self.records[&end].thunk_target {
                    Some(next) => end = next,
                    None => break,
                }
            }
            if end == id {
                return Err(illegal("Cannot create a thunk function which results in loop to itself"));
            }
        }
        let record = self.records.get_mut(&id).expect("record checked above");
        let changed = record.thunk_target != target;
        record.thunk_target = target;
        if changed {
            let entry = record.entry.clone();
            self.changes.record_function_modifier_changed(&entry);
        }
        Ok(())
    }

    /// The function whose flags `id` reads and writes: the end of its thunk chain (`id` itself
    /// for a regular function). `FunctionDB.isFunctionFlagSet` / `setNoReturn` delegate to the
    /// thunked function this way.
    fn flag_owner(&self, id: FunctionId) -> Option<FunctionId> {
        let mut owner = id;
        // a thunk chain never loops (`set_thunked_function` refuses it)
        while let Some(next) = self.records.get(&owner)?.thunk_target {
            owner = next;
        }
        Some(owner)
    }

    /// `HighFunctionDBUtil.writeOverride`, as the store keeps it: record `signature` as the
    /// prototype of the call at `callsite` in function `id`, replacing any override already at
    /// that call site. Java writes a label `prt_<address>_<hash>` into the function's `override`
    /// namespace whose hash names a function-definition data type holding the signature (the
    /// program model here has neither function namespaces nor a data-type manager to put them
    /// in); the override *is* the signature. False if there is no such function.
    pub fn set_call_override(&mut self, id: FunctionId, callsite: Address, signature: FunctionDefinitionValue) -> bool {
        if !self.records.contains_key(&id) {
            return false;
        }
        self.call_overrides.entry(id).or_default().insert(callsite, signature);
        true
    }

    /// The call-site prototype overrides of function `id` (`HighFunction.grabOverrides` reading
    /// the `override` namespace back with `HighFunctionDBUtil.readOverride`), by call-site
    /// address.
    pub fn call_overrides(&self, id: FunctionId) -> impl Iterator<Item = (&Address, &FunctionDefinitionValue)> + '_ {
        self.call_overrides.get(&id).into_iter().flat_map(|overrides| overrides.iter())
    }

    /// `Function.hasNoReturn`: the no-return flag of the function `id` is, or ultimately thunks.
    /// False when `id` is not in the store.
    pub fn has_no_return(&self, id: FunctionId) -> bool {
        self.flag_owner(id).and_then(|owner| self.records.get(&owner)).is_some_and(|r| r.no_return)
    }

    /// `Function.setNoReturn`; on a thunk the flag is set on the function it ultimately thunks.
    /// False when `id` is not in the store.
    pub fn set_no_return(&mut self, id: FunctionId, no_return: bool) -> bool {
        let Some(owner) = self.flag_owner(id) else { return false };
        let Some(record) = self.records.get_mut(&owner) else { return false };
        if record.no_return != no_return {
            record.no_return = no_return;
            let entry = record.entry.clone();
            self.changes.record_function_modifier_changed(&entry);
        }
        true
    }

    /// `Function.getCallFixup`: the name of the call-fixup (a `<callfixup>` of the compiler
    /// spec, which replaces calls to the function with p-code) that the function `id` is, or
    /// ultimately thunks, has. `None` when it has none or `id` is not in the store.
    pub fn call_fixup(&self, id: FunctionId) -> Option<&str> {
        self.flag_owner(id).and_then(|owner| self.records.get(&owner)).and_then(|r| r.call_fixup.as_deref())
    }

    /// `Function.setCallFixup`; on a thunk the name is set on the function it ultimately thunks.
    /// `None` clears it. Java warns when the compiler spec has no such call-fixup and stores the
    /// name regardless, as this does. False when `id` is not in the store.
    pub fn set_call_fixup(&mut self, id: FunctionId, name: Option<&str>) -> bool {
        let Some(owner) = self.flag_owner(id) else { return false };
        let Some(record) = self.records.get_mut(&owner) else { return false };
        if record.call_fixup.as_deref() != name {
            record.call_fixup = name.map(str::to_string);
            let entry = record.entry.clone();
            self.changes.record_function_modifier_changed(&entry);
        }
        true
    }

    /// `Function.setInline`; an external function is never inline, so it is left as it is. False
    /// when `id` is not in the store.
    pub fn set_inline(&mut self, id: FunctionId, inline: bool) -> bool {
        let Some(record) = self.records.get_mut(&id) else { return false };
        if record.inline != inline && record.external.is_none() {
            record.inline = inline;
            let entry = record.entry.clone();
            self.changes.record_function_modifier_changed(&entry);
        }
        true
    }

    /// Sets the calling convention by name (`None` clears it). False when `id` is not in the
    /// store.
    pub fn set_calling_convention(&mut self, id: FunctionId, name: Option<&str>) -> bool {
        // `FunctionDB.setCallingConvention`: a thunk hands the change to the function it thunks
        let id = self.flag_owner(id).unwrap_or(id);
        self.records
            .get_mut(&id)
            .map(|r| {
                // the model decides whether the return goes through a hidden pointer
                // (naming a convention where there was none leaves the default model, which was asked)
                if r.calling_convention.is_some() && r.calling_convention.as_deref() != name {
                    r.hidden_return = None;
                    r.this_before_hidden = false;
                    r.indirect_params.clear();
                }
                r.calling_convention = name.map(str::to_string);
            })
            .is_some()
    }

    /// Whether the function `id` is, or ultimately thunks, returns its value through a hidden
    /// pointer, the `__return_storage_ptr__` auto-parameter `FunctionVariables.updateParametersAndReturn`
    /// gets from `PrototypeModel.getStorageLocations`. The store has no calling-convention model, so
    /// it only knows what [`set_hidden_return_pointer`](Self::set_hidden_return_pointer) was told;
    /// a signature or calling convention applied afterwards forgets it. A function with custom
    /// storage has no auto-parameters.
    pub fn has_hidden_return_pointer(&self, id: FunctionId) -> bool {
        self.flag_owner(id)
            .and_then(|owner| self.records.get(&owner))
            .is_some_and(|r| r.hidden_return == Some(true))
            && !self.has_custom_variable_storage(id)
    }

    /// Records which formal parameters of the signature of the function `id` the model passes by
    /// pointer (`ParamListStandard`'s `pointermax` / `convert_to_ptr` rules: a parameter of a data type the
    /// register entries cannot hold is forced indirect, and `Parameter.getDataType` is then a pointer to
    /// the formal type, which is what the prototype string shows). One flag per formal parameter. False
    /// when `id` is not in the store.
    pub fn set_indirect_parameters(&mut self, id: FunctionId, indirect: Vec<bool>) -> bool {
        match self.records.get_mut(&id) {
            Some(record) => {
                record.indirect_params = indirect;
                true
            }
            None => false,
        }
    }

    /// Records whether the signature of the function `id` needs the hidden return pointer (see
    /// [`has_hidden_return_pointer`](Self::has_hidden_return_pointer)). False when `id` is not in
    /// the store or is a thunk.
    pub fn set_hidden_return_pointer(&mut self, id: FunctionId, hidden: bool) -> bool {
        let id = self.flag_owner(id).unwrap_or(id);
        match self.records.get_mut(&id) {
            Some(record) if record.thunk_target.is_none() => {
                record.hidden_return = Some(hidden);
                true
            }
            _ => false,
        }
    }

    /// Records that the model of the function `id` puts `this` before the hidden return pointer in its
    /// auto-parameters (`ParamList.isThisBeforeRetPointer`), which the prototype string shows in that order.
    pub fn set_this_before_hidden_return(&mut self, id: FunctionId, this_first: bool) -> bool {
        let id = self.flag_owner(id).unwrap_or(id);
        match self.records.get_mut(&id) {
            Some(record) if record.thunk_target.is_none() => {
                record.this_before_hidden = this_first;
                true
            }
            _ => false,
        }
    }

    /// `Function.getCallingConventionName` as the store holds it: the convention named on the
    /// function `id` is, or ultimately thunks (a thunk reads its target's); `None` is Java's
    /// `unknown`. `None` too when `id` is not in the store.
    pub fn calling_convention_of(&self, id: FunctionId) -> Option<&str> {
        self.flag_owner(id).and_then(|owner| self.records.get(&owner)).and_then(|r| r.calling_convention.as_deref())
    }

    /// The signature applied to the function `id` is, or ultimately thunks (`Function.getReturn`,
    /// `getParameters`, `hasVarArgs` of a thunk read its target's); `None` when none was applied.
    pub fn signature(&self, id: FunctionId) -> Option<&StoredSignature> {
        self.flag_owner(id).and_then(|owner| self.records.get(&owner)).and_then(|r| r.signature.as_ref())
    }

    /// Records that the signature of the function at `entry` changed (the `FUNCTION_CHANGED` event
    /// of a parameters change, which makes auto-analysis run its signature analyzers there).
    pub fn record_signature_changed(&mut self, entry: &Address) {
        self.changes.function_signatures_changed.add_address(entry);
    }

    /// `Function.setSignatureSource`: changes only the source of the signature of the function
    /// `id`, leaving the signature as it is (a function with none reads as returning `undefined`
    /// with no parameters). False when `id` is not in the store. A thunk hands the change to the
    /// function it ultimately thunks (`FunctionDB` delegates), which has the signature.
    pub fn set_signature_source(&mut self, id: FunctionId, source: SourceType) -> bool {
        let id = self.flag_owner(id).unwrap_or(id);
        match self.records.get_mut(&id) {
            Some(record) if record.thunk_target.is_none() => {
                record.signature_source = source;
                true
            }
            _ => false,
        }
    }

    /// Records the storage a recovered prototype was committed with for the function `id` (see
    /// [`CommittedStorage`]); call it after [`FunctionStore::set_signature`], which clears it.
    /// False when `id` is not in the store; a thunk hands the change to the function it thunks.
    pub fn set_committed_storage(&mut self, id: FunctionId, storage: Option<CommittedStorage>) -> bool {
        let id = self.flag_owner(id).unwrap_or(id);
        match self.records.get_mut(&id) {
            Some(record) if record.thunk_target.is_none() => {
                record.committed_storage = storage;
                true
            }
            _ => false,
        }
    }

    /// The storage committed with the signature of the function `id` is, or ultimately thunks;
    /// `None` when the signature's storage is the calling convention's.
    pub fn committed_storage(&self, id: FunctionId) -> Option<&CommittedStorage> {
        self.flag_owner(id).and_then(|owner| self.records.get(&owner)).and_then(|r| r.committed_storage.as_ref())
    }

    /// `Function.hasCustomVariableStorage`: the function `id` is, or ultimately thunks, keeps
    /// custom storage ([`CommittedStorage::custom`]).
    pub fn has_custom_variable_storage(&self, id: FunctionId) -> bool {
        self.committed_storage(id).is_some_and(|storage| storage.custom)
    }

    /// `Function.getSignatureSource`: the source of the signature of the function `id` is, or
    /// ultimately thunks; [`SourceType::Default`] when none was applied or `id` is not in the
    /// store.
    pub fn signature_source(&self, id: FunctionId) -> SourceType {
        self.flag_owner(id)
            .and_then(|owner| self.records.get(&owner))
            .map_or(SourceType::Default, |r| r.signature_source)
    }

    /// Applies `signature` to the function `id` with the given source (the effect of
    /// `Function.updateFunction` followed by `setVarArgs`, with the storage left to the calling
    /// convention). False when `id` is not in the store; a thunk hands the change to the function it
    /// ultimately thunks (`FunctionDB` delegates). No analysis change is recorded: a signature is not an address-set event.
    pub fn set_signature(&mut self, id: FunctionId, signature: StoredSignature, source: SourceType) -> bool {
        let id = self.flag_owner(id).unwrap_or(id);
        match self.records.get_mut(&id) {
            Some(record) if record.thunk_target.is_none() => {
                record.signature = Some(signature);
                record.signature_source = source;
                // storage assigned to another signature's parameters is not this one's
                record.committed_storage = None;
                record.hidden_return = None;
                record.this_before_hidden = false;
                record.indirect_params.clear();
                true
            }
            _ => false,
        }
    }

    /// The class a `__thiscall` function is a method of: the names of the class's parent
    /// namespace from the global namespace down (`Namespace.getPathList`), and the class's
    /// name. `None` unless the function is `__thiscall` and its symbol's parent is a *class*.
    pub fn this_class(&self, id: FunctionId, symbols: &SymbolManagerDB) -> Option<(Vec<String>, String)> {
        let record = self.records.get(&id)?;
        if record.calling_convention.as_deref() != Some("__thiscall") {
            return None;
        }
        let class = record
            .symbol_id
            .and_then(|symbol_id| symbols.get_symbol(symbol_id).ok().flatten())
            .and_then(|symbol| symbols.get_symbol(symbol.get_parent_id()).ok().flatten())
            .filter(|parent| parent.get_symbol_type() == SymbolType::Class)?;
        let mut names = Vec::new();
        let mut parent_id = class.get_parent_id();
        while parent_id != crate::program::model::symbol::GLOBAL_NAMESPACE_ID && names.len() < 64 {
            let parent = symbols.get_symbol(parent_id).ok().flatten()?;
            names.push(parent.get_name().to_string());
            parent_id = parent.get_parent_id();
        }
        names.reverse();
        Some((names, class.get_name().to_string()))
    }

    /// The `this` auto-parameter of a function (`FunctionDB.getParameters` with an auto-parameter
    /// for `__thiscall`): the function is `__thiscall` and its symbol's parent is a *class*, which
    /// `VariableUtilities.findOrCreateClassStruct` makes a structure of, in the category of the
    /// class's namespace; the parameter is a pointer to it. `None` for any other function.
    pub fn this_parameter(&self, id: FunctionId, symbols: &SymbolManagerDB) -> Option<ParameterValue> {
        let record = self.records.get(&id)?;
        if record.calling_convention.as_deref() != Some("__thiscall") {
            return None;
        }
        let pointer_length = record.entry.space().pointer_size();
        // `VariableUtilities.getAutoDataType`: a function that is not a method of a class still
        // has the auto-parameter, a pointer to `void` (`findOrCreateClassStruct` finds no class)
        let void_this = || ParameterValue {
            name: "this".to_string(),
            data_type: SignatureDataType::Pointer {
                target: Some(Box::new(SignatureDataType::BuiltIn("void".to_string()))),
                length: pointer_length,
            },
            comment: None,
        };
        let Some((parent_namespace, class_name)) = self.this_class(id, symbols) else {
            return Some(void_this());
        };
        // the category of the class's namespace, where the demangler files the class structure
        let mut category = String::from("/Demangler");
        for name in &parent_namespace {
            category.push('/');
            category.push_str(name);
        }
        Some(ParameterValue {
            name: "this".to_string(),
            data_type: SignatureDataType::Pointer {
                target: Some(Box::new(SignatureDataType::Named {
                    kind: NamedTypeKind::Structure,
                    category,
                    name: class_name,
                })),
                length: record.entry.space().pointer_size(),
            },
            comment: None,
        })
    }

    /// The `__return_storage_ptr__` auto-parameter (`VariableUtilities.getAutoDataType`): a pointer
    /// to the return type, when the function has a hidden return pointer.
    fn hidden_return_parameter(&self, id: FunctionId) -> Option<ParameterValue> {
        if !self.has_hidden_return_pointer(id) {
            return None;
        }
        let owner = self.flag_owner(id)?;
        let signature = self.records.get(&owner)?.signature.as_ref()?;
        let pointer_length = self.records.get(&owner)?.entry.space().pointer_size();
        Some(ParameterValue {
            name: "__return_storage_ptr__".to_string(),
            data_type: SignatureDataType::Pointer { target: Some(Box::new(signature.return_type.clone())), length: pointer_length },
            comment: None,
        })
    }

    /// `Function.getSignature().getPrototypeString(includeCallingConvention)`: the function's
    /// signature as C prototype text, by the function's current name. A function with no signature
    /// applied returns `undefined` and takes no parameters; a thunk shows its target's
    /// signature under its own name. `None` when `id` is not in the store.
    pub fn prototype_string(
        &self,
        id: FunctionId,
        symbols: &SymbolManagerDB,
        externals: &ExternalStore,
        include_calling_convention: bool,
    ) -> Option<String> {
        let name = self.function_name(id, symbols, externals)?;
        let calling_convention = self.calling_convention_of(id).unwrap_or(UNKNOWN_CALLING_CONVENTION);
        // the auto-parameters come before the formal parameters: the hidden return pointer, then `this`
        let hidden = self.hidden_return_parameter(id);
        let this_first = self.flag_owner(id).and_then(|owner| self.records.get(&owner)).is_some_and(|r| r.this_before_hidden);
        let this = if this_first {
            self.this_parameter(id, symbols).into_iter().chain(hidden).collect::<Vec<_>>()
        } else {
            hidden.into_iter().chain(self.this_parameter(id, symbols)).collect::<Vec<_>>()
        }
        .into_iter();
        let indirect = self.flag_owner(id).and_then(|owner| self.records.get(&owner)).map(|r| r.indirect_params.clone()).unwrap_or_default();
        Some(match self.signature(id) {
            Some(signature) => format_prototype(
                &signature.return_type,
                calling_convention,
                &name,
                &this
                    .chain(signature.parameters.iter().enumerate().map(|(at, parameter)| {
                        if indirect.get(at).copied().unwrap_or(false) {
                            let pointer_length = self.records.get(&id).map_or(4, |r| r.entry.space().pointer_size());
                            ParameterValue {
                                data_type: SignatureDataType::Pointer { target: Some(Box::new(parameter.data_type.clone())), length: pointer_length },
                                ..parameter.clone()
                            }
                        } else {
                            parameter.clone()
                        }
                    }))
                    .enumerate()
                    // `ParameterDB.getName`: a parameter without a name is `param_<ordinal + 1>`
                    // (the auto-parameters take the first ordinals)
                    .map(|(ordinal, parameter)| {
                        if parameter.name.is_empty() {
                            ParameterValue { name: format!("param_{}", ordinal + 1), ..parameter }
                        } else {
                            parameter
                        }
                    })
                    .collect::<Vec<_>>(),
                signature.has_var_args,
                self.has_no_return(id),
                include_calling_convention,
            ),
            None => format_prototype(
                &SignatureDataType::Default,
                calling_convention,
                &name,
                &this.collect::<Vec<_>>(),
                false,
                self.has_no_return(id),
                include_calling_convention,
            ),
        })
    }

    /// `Function.getStackPurgeSize`: the number of bytes the function pops from the stack beyond
    /// its return address, [`UNKNOWN_STACK_DEPTH_CHANGE`] when not known. A thunk answers with
    /// the purge of the function it thunks. `None` when `id` is not in the store.
    pub fn stack_purge_size(&self, id: FunctionId) -> Option<i32> {
        let mut record = self.records.get(&id)?;
        // a thunk chain is finite (a thunk may not thunk itself), the bound only guards a cycle
        for _ in 0..self.records.len() {
            match record.thunk_target.and_then(|target| self.records.get(&target)) {
                Some(target) => record = target,
                None => break,
            }
        }
        Some(record.stack_purge)
    }

    /// `Function.setStackPurgeSize`: sets the purge of the function, or of the function a thunk
    /// ultimately thunks. False when `id` is not in the store. A changed purge is a modifier
    /// change (`FunctionChangeType.PURGE_CHANGED`, which `FunctionChangeRecord.isFunctionModifierChange`
    /// counts), so auto-analysis runs its function-modifier analyzers at the function.
    pub fn set_stack_purge_size(&mut self, id: FunctionId, purge: i32) -> bool {
        let Some(mut target) = self.records.get(&id).map(|r| r.id) else { return false };
        for _ in 0..self.records.len() {
            match self.records.get(&target).and_then(|r| r.thunk_target) {
                Some(next) if self.records.contains_key(&next) => target = next,
                _ => break,
            }
        }
        match self.records.get_mut(&target) {
            Some(record) => {
                if record.stack_purge != purge {
                    record.stack_purge = purge;
                    let entry = record.entry.clone();
                    self.changes.record_function_modifier_changed(&entry);
                }
                true
            }
            None => false,
        }
    }

    /// `Function.getStackFrame`: the stack frame of the function, or of the function a thunk
    /// ultimately thunks (a thunk has no variables of its own). `None` when `id` is not in the
    /// store.
    pub fn stack_frame(&self, id: FunctionId) -> Option<&FunctionFrame> {
        let mut record = self.records.get(&id)?;
        for _ in 0..self.records.len() {
            match record.thunk_target.and_then(|target| self.records.get(&target)) {
                Some(target) => record = target,
                None => break,
            }
        }
        Some(&record.frame)
    }

    /// The local variables of the function `id` that are stored outside its stack frame
    /// (`Function.getLocalVariables` with register storage), in the order they were added.
    pub fn storage_locals(&self, id: FunctionId) -> &[StorageLocal] {
        // a thunk has no variables of its own (`FunctionDB.getLocalVariables` reads the thunked function's)
        let id = self.flag_owner(id).unwrap_or(id);
        self.records.get(&id).map_or(&[], |r| r.storage_locals.as_slice())
    }

    /// `Function.addLocalVariable` for a variable with non-stack storage, after
    /// `VariableUtilities.checkVariableConflict(function, var, storage, true)`: the function's
    /// other storage locals with the same first-use offset whose storage intersects the new one
    /// are removed. No analysis change is recorded. False when `id` is not in the store. A thunk
    /// hands the variable to the function it ultimately thunks (`FunctionDB.addLocalVariable`).
    pub fn add_storage_local(&mut self, id: FunctionId, local: StorageLocal) -> bool {
        let id = self.flag_owner(id).unwrap_or(id);
        let Some(record) = self.records.get_mut(&id) else { return false };
        record.storage_locals.retain(|other| {
            other.first_use_offset != local.first_use_offset
                || !other.intersects(&local.storage.space, local.storage.offset, local.storage.size)
        });
        record.storage_locals.push(local);
        true
    }

    /// The frame of the function `id`, for changing its variables: a thunk has no variables of
    /// its own, so this is the frame of the function it ultimately thunks (`FunctionDB` hands
    /// `addLocalVariable` and the parameter changes on). No analysis change is recorded. `None`
    /// when `id` is not in the store.
    pub fn frame_mut(&mut self, id: FunctionId) -> Option<&mut FunctionFrame> {
        let id = self.flag_owner(id).unwrap_or(id);
        self.records.get_mut(&id).map(|r| &mut r.frame)
    }

    /// `Function.getName` (`FunctionSymbol.doGetName`): the function symbol's name when it is
    /// not DEFAULT; a DEFAULT thunk reads as the function it thunks -- `thunk_` + its name when
    /// that is a DEFAULT non-thunk, else its name as is; any other DEFAULT function is
    /// `FUN_<addr>`. An external function is named by its location
    /// ([`ExternalStore::display_name`]) and is never a "DEFAULT non-thunk" for a thunk's naming.
    /// `None` when `id` is not in the store.
    pub fn function_name(&self, id: FunctionId, symbols: &SymbolManagerDB, externals: &ExternalStore) -> Option<String> {
        let record = self.records.get(&id)?;
        if let Some(location) = record.external {
            return externals.display_name(location);
        }
        let symbol = symbols.get_symbol(record.symbol_id?).ok().flatten()?;
        if symbol.get_source() != SourceType::Default {
            return Some(symbol.get_name().to_string());
        }
        let Some(target_id) = record.thunk_target else { return Some(symbol.get_name().to_string()) };
        let target = self.records.get(&target_id)?;
        let target_name = self.function_name(target_id, symbols, externals)?;
        let target_default = match target.external {
            Some(location) => externals.location(location).is_some_and(|l| l.source() == SourceType::Default),
            None => symbols
                .get_symbol(target.symbol_id?)
                .ok()
                .flatten()
                .is_some_and(|s| s.get_source() == SourceType::Default),
        };
        if target_default && target.thunk_target.is_none() {
            Some(format!("thunk_{target_name}"))
        } else {
            Some(target_name)
        }
    }

    /// `Function.setName(name, source)`: renames through the function's symbol (see
    /// [`SymbolTable::set_symbol_name`]); an empty name or the default name makes it DEFAULT.
    ///
    /// # Errors
    /// The symbol layer's invalid-input and duplicate-name errors; invalid input too when `id`
    /// is not in the store.
    pub fn rename_function(
        &self,
        id: FunctionId,
        name: &str,
        source: SourceType,
        symbols: &mut SymbolManagerDB,
    ) -> Result<(), SetSymbolNameError> {
        let Some(record) = self.records.get(&id) else {
            return Err(SetSymbolNameError::InvalidInput(InvalidInputException::with_message("function not found")));
        };
        let Some(symbol_id) = record.symbol_id else {
            return Err(SetSymbolNameError::InvalidInput(InvalidInputException::with_message(
                "an external function is renamed through its external location",
            )));
        };
        symbols.set_symbol_name(symbol_id, name, source)
    }

    /// `SymbolManager.removeSymbolSpecial` applied to function `id`'s symbol: the symbol reverts
    /// to DEFAULT -- or, when another (non-primary) symbol is at the entry point, absorbs the
    /// first one, taking its name and source and deleting it. A DEFAULT function with nothing to
    /// absorb is left alone. False (as in Java) when nothing changed, including when the
    /// symbol to absorb is in a non-global namespace (function namespaces are not stored here)
    /// or `id` is not a memory function in the store.
    pub fn remove_function_symbol_special(&self, id: FunctionId, symbols: &mut SymbolManagerDB) -> bool {
        let Some(record) = self.records.get(&id) else { return false };
        let Some(symbol_id) = record.symbol_id else { return false };
        let Ok(Some(symbol)) = symbols.get_symbol(symbol_id) else { return false };
        let at_entry = symbols.get_symbols(&record.entry).unwrap_or_default();
        match at_entry.into_iter().find(|s| !s.is_primary()) {
            None => {
                if symbol.get_source() == SourceType::Default {
                    return false; // can't remove a default function symbol
                }
                self.rename_function(id, "", SourceType::Default, symbols).is_ok()
            }
            Some(next) => {
                if next.get_parent_id() != crate::program::model::symbol::GLOBAL_NAMESPACE_ID {
                    return false;
                }
                let (name, source) = (next.get_name().to_string(), next.get_source());
                if !symbols.remove_symbol_special(next.as_ref()) {
                    return false;
                }
                self.rename_function(id, &name, source, symbols).is_ok()
            }
        }
    }

    fn check_body(body: &dyn AddressSetView) -> Result<(), FunctionError> {
        if body.num_addresses() > i32::MAX as u64 {
            return Err(illegal("Function body size must be <= 0x7fffffff byte addresses"));
        }
        let Some(min) = body.min_address() else { return Err(illegal("Function body must contain the entrypoint")) };
        let mut ranges = body.address_ranges();
        while let Some(range) = ranges.next() {
            if range.min_address().space() != min.space() {
                return Err(illegal("Function body must contain single address space only"));
            }
        }
        Ok(())
    }

    /// The lowest part of another function's body (not `exclude`'s) that `set` overlaps, as
    /// the intersection with the existing range.
    fn first_overlap(&self, set: &dyn AddressSetView, exclude: Option<FunctionId>) -> Option<AddressRange> {
        let mut ranges = set.address_ranges();
        while let Some(range) = ranges.next() {
            let (min, max) = (range.min_address(), range.max_address());
            let mut found: Option<AddressRange> = None;
            for (existing_min, (existing_max, owner)) in self.ranges.range(..=max).rev() {
                if existing_max < min {
                    break;
                }
                if Some(*owner) == exclude {
                    continue;
                }
                let low = existing_min.clone().max(min.clone());
                let high = existing_max.clone().min(max.clone());
                found = Some(AddressRange::new(low, high));
            }
            if found.is_some() {
                return found;
            }
        }
        None
    }

    fn insert_ranges(&mut self, id: FunctionId, body: &dyn AddressSetView) {
        let mut ranges = body.address_ranges();
        while let Some(range) = ranges.next() {
            self.ranges.insert(range.min_address().clone(), (range.max_address().clone(), id));
        }
    }

    fn remove_ranges(&mut self, body: &AddressSet) {
        let mut ranges = body.address_ranges();
        while let Some(range) = ranges.next() {
            self.ranges.remove(range.min_address());
        }
    }
}

#[cfg(test)]
mod tests;
