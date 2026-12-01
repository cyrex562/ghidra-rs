//! Port of `ghidra.program.database.register.ProgramRegisterContextDB`.
//!
//! The program's register-context manager: composes [`AbstractStoredProgramContext`] with a
//! store per base register, adds context-write guarding (deferring to the owning program's code
//! manager) and change tracking. It is what [`Program::get_program_context`] hands out for a
//! [`ProgramDB`](crate::program::database::program_db::ProgramDB), which owns it as an
//! `Arc<RwLock<ProgramRegisterContextDB>>` beside its other stores.
//!
//! # Backing
//!
//! Java's constructor builds a [`DatabaseRangeMapAdapter`] per register over the program's
//! database. The program stores of this port are in-memory (`OWNERSHIP_MIGRATION.md`: the access
//! model is the store, the database layer is the importer for legacy projects), so a program's
//! context is built with [`ProgramRegisterContextDB::new_in_memory`], whose stores are
//! [`InMemoryRangeMapAdapter`]s -- the same adapter Java's `ProgramContextImpl` uses. The
//! database-backed constructor [`ProgramRegisterContextDB::new`] remains for a context that must
//! persist into a `DBHandle`.
//!
//! # Locking
//!
//! Java guards every method with the program's lock held beside the data. The convention here
//! is the lock around the data: whoever shares the context holds it in an `RwLock`, so `&self`
//! and `&mut self` already provide the read/write exclusion and the type carries no lock of its
//! own.
//!
//! # Context-write guarding
//!
//! A write to the *base context register* over code that already holds instructions is refused
//! with a [`ContextChangeException`] (Java's `CodeManager.checkContextWrite`), except while the
//! code manager itself is laying down an instruction -- the `creatingInstruction` window, here
//! [`ProgramRegisterContextDB::save_instruction_context`]. The program supplies the instruction
//! lookup through [`ProgramRegisterContextHost`].
//!
//! # `ManagerDB` is not literally implemented
//!
//! Java's class signature is `... implements ManagerDB`. This type exposes the same operations
//! (`invalidate_cache`, `delete_address_range`, `move_address_range`, `program_ready`,
//! `set_program`) as inherent methods; the program calls them directly.
//!
//! # Not ported
//!
//! - **Table enumeration on reopen**: this crate's [`DBHandle`] has `get_table(name)` but no
//!   enumeration, so a database-backed context cannot rediscover the per-register tables a
//!   previous session wrote, nor detect legacy `OldProgramContextDB` data (the `upgrade` path).
//!   A new context starts empty.
//! - **`setLanguage` with a translator**: only the "language instance unchanged" branch
//!   ([`ProgramRegisterContextDB::set_language_unchanged`]) is ported; re-mapping stored values
//!   to a translated language needs the same table enumeration.
//! - **Change events**: Java fires `REGISTER_VALUES_CHANGED` through the program. The ranges
//!   written are accumulated instead and handed over by
//!   [`ProgramRegisterContextDB::take_changed_addresses`], as the listing hands over its
//!   `AnalysisChanges`.

use std::sync::{Arc, RwLock};

use crate::framework::db::util::ErrorHandler;
use crate::framework::db::DBHandle;
use crate::program::database::map::AddressMapDB;
use crate::program::database::register::database_range_map_adapter::DatabaseRangeMapAdapter;
use crate::program::database::register::in_memory_range_map_adapter::InMemoryRangeMapAdapter;
use crate::program::model::address::{Address, AddressRange, AddressRangeIterator, AddressSet, AddressSetView};
use crate::program::model::lang::compiler_spec::CompilerSpec;
use crate::program::model::lang::ghidra_language_property_keys::RESET_CONTEXT_ON_UPGRADE;
use crate::program::model::lang::language::Language;
use crate::program::model::lang::register::{Register, RegisterRef};
use crate::program::model::lang::register_value::RegisterValue;
use crate::program::model::listing::context_change_exception::ContextChangeException;
use crate::program::model::listing::default_program_context::DefaultProgramContext;
use crate::program::model::listing::program_context::ProgramContext;
use crate::program::util::abstract_stored_program_context::AbstractStoredProgramContext;
use crate::program::util::RangeMapAdapter;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// What [`ProgramRegisterContextDB`] needs from its owning program: context write validation
/// (Java's `Program.getCodeManager().checkContextWrite`).
///
/// Implemented by the program over its listing; see
/// [`ProgramDB`](crate::program::database::program_db::ProgramDB).
pub trait ProgramRegisterContextHost: Send + Sync {
    /// Stands in for `CodeManager.checkContextWrite(Address, Address)`: an error if writing the
    /// context register over `[start, end]` would conflict with an instruction.
    fn check_context_write(&self, start: &Address, end: &Address) -> Result<(), ContextChangeException>;
}

fn language_flag_property(language: &dyn Language, key: &str) -> bool {
    language.get_property(key).map(|s| s.eq_ignore_ascii_case("true")).unwrap_or(false)
}

/// The database a persistent context writes into.
struct DbBacking {
    db_handle: Arc<RwLock<DBHandle>>,
    addr_map: Arc<RwLock<AddressMapDB>>,
    error_handler: Arc<dyn ErrorHandler + Send + Sync>,
}

/// The program's register-context manager.
///
/// Port of `ghidra.program.database.register.ProgramRegisterContextDB`.
pub struct ProgramRegisterContextDB {
    context: AbstractStoredProgramContext,
    backing: Option<DbBacking>,
    host: Option<Arc<dyn ProgramRegisterContextHost>>,
    changing: bool,
    /// The ranges written since the last [`take_changed_addresses`](Self::take_changed_addresses).
    changed: AddressSet,
}

impl ProgramRegisterContextDB {
    /// Constructs a context whose per-register stores are tables of `db_handle`.
    ///
    /// Unlike Java's constructor, this never triggers the legacy-upgrade path (see the module
    /// docs) and so never fails with a `VersionException`; it always succeeds.
    pub fn new(
        db_handle: Arc<RwLock<DBHandle>>,
        error_handler: Arc<dyn ErrorHandler + Send + Sync>,
        language: Arc<dyn Language>,
        compiler_spec: Option<&dyn CompilerSpec>,
        addr_map: Arc<RwLock<AddressMapDB>>,
    ) -> Self {
        let db_handle_for_closure = db_handle.clone();
        let addr_map_for_closure = addr_map.clone();
        let error_handler_for_closure = error_handler.clone();

        let context = AbstractStoredProgramContext::new(
            language,
            Box::new(move |register: &RegisterRef| {
                Box::new(
                    DatabaseRangeMapAdapter::new(
                        register,
                        db_handle_for_closure.clone(),
                        addr_map_for_closure.clone(),
                        error_handler_for_closure.clone(),
                    )
                    .expect("DatabaseRangeMapAdapter construction should succeed"),
                ) as Box<dyn RangeMapAdapter>
            }),
        );
        Self::with_context(context, Some(DbBacking { db_handle, addr_map, error_handler }), compiler_spec)
    }

    /// Constructs a context whose per-register stores are in memory, as a program's are.
    pub fn new_in_memory(language: Arc<dyn Language>, compiler_spec: Option<&dyn CompilerSpec>) -> Self {
        let context = AbstractStoredProgramContext::new(
            language,
            Box::new(|_register: &RegisterRef| Box::new(InMemoryRangeMapAdapter::new()) as Box<dyn RangeMapAdapter>),
        );
        Self::with_context(context, None, compiler_spec)
    }

    fn with_context(
        mut context: AbstractStoredProgramContext,
        backing: Option<DbBacking>,
        compiler_spec: Option<&dyn CompilerSpec>,
    ) -> Self {
        let language = context.base().language();
        Self::initialize_default_values(&mut context, language.as_ref(), compiler_spec);
        Self { context, backing, host: None, changing: false, changed: AddressSet::new() }
    }

    /// Initialize context with default values defined by the language and compiler spec. NOTE:
    /// compiler spec values take precedence.
    ///
    /// Port of `ProgramRegisterContextDB.initializeDefaultValues(Language, CompilerSpec)`.
    pub fn initialize_default_values(
        context: &mut AbstractStoredProgramContext,
        language: &dyn Language,
        compiler_spec: Option<&dyn CompilerSpec>,
    ) {
        language.apply_context_settings(context as &mut dyn DefaultProgramContext);
        if let Some(cspec) = compiler_spec {
            cspec.apply_context_settings(context as &mut dyn DefaultProgramContext);
        }
    }

    /// Applies the default context values of `compiler_spec` over what is there: for a program
    /// whose compiler spec is chosen after the context was created (a loader's choice).
    pub fn apply_compiler_spec_defaults(&mut self, compiler_spec: &dyn CompilerSpec) {
        compiler_spec.apply_context_settings(&mut self.context as &mut dyn DefaultProgramContext);
    }

    /// Clears all data caches.
    ///
    /// Port of `ProgramRegisterContextDB.invalidateCache(boolean)` (part of `ManagerDB`; see the
    /// module docs). Every mutation here keeps the read cache correct, so there is nothing stale
    /// to drop.
    pub fn invalidate_cache(&mut self, _all: bool) {
        let _ = ProgramContext::get_registers_with_values(&self.context);
    }

    /// Move all objects within an address range to a new location.
    ///
    /// # Errors
    /// Returns [`CancelledException`] if the user cancelled the operation via `monitor`.
    pub fn move_address_range(
        &mut self,
        from_addr: &Address,
        to_addr: &Address,
        length: u64,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        self.context.move_address_range(from_addr, to_addr, length, monitor)
    }

    /// Callback from program made after the program has completed initialization.
    ///
    /// Port of `ProgramRegisterContextDB.programReady`. A no-op, matching Java.
    pub fn program_ready(&mut self) {}

    /// Callback from program used to indicate all managers have been created: supplies the
    /// instruction lookup context writes are validated against.
    ///
    /// Port of `ProgramRegisterContextDB.setProgram(ProgramDB)`.
    pub fn set_program(&mut self, host: Arc<dyn ProgramRegisterContextHost>) {
        self.host = Some(host);
    }

    /// Java's `checkContextWrite(Register, Address, Address)`: only a write of the base context
    /// register, not made by the context itself, is validated.
    fn check_context_write(&self, reg: &Register, start: &Address, end: &Address) -> Result<(), ContextChangeException> {
        if self.changing || !same_register(&reg.get_base_register(), &self.context.get_base_context_register()) {
            return Ok(());
        }
        match &self.host {
            Some(host) => host.check_context_write(start, end),
            None => Ok(()),
        }
    }

    /// Java's `program.setRegisterValuesChanged(register, start, end)`: the range is recorded
    /// for [`take_changed_addresses`](Self::take_changed_addresses).
    fn notify_register_values_changed(&mut self, start: &Address, end: &Address) {
        self.changed.add_range(start, end);
    }

    /// Drains the address ranges whose register values were written (set, removed or deleted)
    /// since the last call, over every register. Java reports each as a
    /// `REGISTER_VALUES_CHANGED` program event.
    pub fn take_changed_addresses(&mut self) -> AddressSet {
        std::mem::replace(&mut self.changed, AddressSet::new())
    }

    /// Delete all objects which have been applied to the given address range.
    ///
    /// Port of `ProgramRegisterContextDB.deleteAddressRange` (part of `ManagerDB`).
    pub fn delete_address_range(&mut self, start: &Address, end: &Address, monitor: &dyn TaskMonitor) {
        assert!(start.same_address_space(end), "start and end address must be within the same address space");
        self.context.delete_address_range(start, end, monitor);
        self.notify_register_values_changed(start, end);
    }

    /// Runs `write` as a change the context initiated itself (Java's `changing` flag), so the
    /// nested writes are not validated again, then reports `[start, end]` as changed if it
    /// succeeded.
    fn change(
        &mut self,
        start: &Address,
        end: &Address,
        write: impl FnOnce(&mut AbstractStoredProgramContext) -> Result<(), ContextChangeException>,
    ) -> Result<(), ContextChangeException> {
        let restore = !self.changing; // indicates that we just initiated a change
        self.changing = true;
        let result = write(&mut self.context);
        if result.is_ok() {
            self.notify_register_values_changed(start, end);
        }
        if restore {
            self.changing = false;
        }
        result
    }

    /// Saves the context register value an instruction was decoded under over the instruction's
    /// range, as the code manager does when it lays an instruction down: a value equal to the
    /// default is removed instead, and non-flowing context is kept to the instruction's first
    /// address only. The write is not validated against existing instructions (Java's
    /// `creatingInstruction` window).
    ///
    /// Port of `CodeManager.saveInstructionContext(Address, Address, RegisterValue)`.
    pub fn save_instruction_context(&mut self, address: &Address, end_addr: &Address, context_value: &RegisterValue) {
        let register = context_value.register();
        let is_default =
            ProgramContext::get_default_value(&self.context, &register, address).as_ref() == Some(context_value);
        let result = self.change(address, end_addr, |context| {
            if is_default {
                return ProgramContext::set_value(context, &register, address, end_addr, None);
            }
            // Do not save non-flowing context beyond
            let mut ctx = context_value.clone();
            let mut start = address.clone();
            if context.has_non_flowing_context() && address != end_addr {
                ProgramContext::set_register_value(context, &start, &start, ctx.clone())?;
                ctx = context.get_flow_value(ctx);
                start = start.next().expect("an instruction's second address exists");
            }
            ProgramContext::set_register_value(context, &start, end_addr, ctx)
        });
        if let Err(e) = result {
            panic!("AssertException: {e}"); // Unexpected
        }
    }

    /// Perform context upgrade due to a language change, for the case where the language
    /// instance is unchanged (Java's `setLanguage` with a `null` translator): the stored
    /// context is cleared if the language asks for that on upgrade, and the language and compiler
    /// spec defaults are applied again.
    pub fn set_language_unchanged(&mut self, new_compiler_spec: Option<&dyn CompilerSpec>) {
        let language = self.context.base().language();
        let clear_context = language_flag_property(language.as_ref(), RESET_CONTEXT_ON_UPGRADE);
        if clear_context {
            // Java calls `store.clearAll()` directly on the base-context-register store; the
            // equivalent through the public surface removes each value range of that register.
            let base_reg = self.context.get_base_context_register();
            let ranges: Vec<AddressRange> =
                ProgramContext::get_register_value_address_ranges(&self.context, &base_reg).collect();
            for range in ranges {
                let _ = ProgramContext::remove(&mut self.context, range.min_address(), range.max_address(), &base_reg);
            }
        }
        Self::initialize_default_values(&mut self.context, language.as_ref(), new_compiler_spec);
    }

    /// Flush any cached context not yet written to the database.
    pub fn flush_processor_context_write_cache(&mut self) {
        self.context.flush_processor_context_write_cache();
    }

    /// Discard any cached context not yet written to the database.
    pub fn invalidate_processor_context_write_cache(&mut self) {
        self.context.invalidate_processor_context_write_cache();
    }

    fn resolve(&self, register: &Register) -> RegisterRef {
        self.context.base().language().get_register_by_name(register.name()).unwrap_or_else(|| register.clone())
    }

    /// The database a persistent context writes into; `None` for an in-memory context.
    pub fn db_handle(&self) -> Option<&Arc<RwLock<DBHandle>>> {
        self.backing.as_ref().map(|b| &b.db_handle)
    }

    /// The address map of a persistent context's database; `None` for an in-memory context.
    pub fn addr_map(&self) -> Option<&Arc<RwLock<AddressMapDB>>> {
        self.backing.as_ref().map(|b| &b.addr_map)
    }

    /// The error handler of a persistent context's database; `None` for an in-memory context.
    pub fn error_handler(&self) -> Option<&Arc<dyn ErrorHandler + Send + Sync>> {
        self.backing.as_ref().map(|b| &b.error_handler)
    }
}

fn same_register(a: &RegisterRef, b: &RegisterRef) -> bool {
    crate::program::model::lang::Register::same(a, b) || a.name() == b.name()
}

impl DefaultProgramContext for ProgramRegisterContextDB {
    fn set_default_value(&mut self, register_value: RegisterValue, start: &Address, end: &Address) {
        DefaultProgramContext::set_default_value(&mut self.context, register_value, start, end);
    }

    fn get_default_value(&self, register: &Register, address: &Address) -> Option<RegisterValue> {
        DefaultProgramContext::get_default_value(&self.context, register, address)
    }
}

impl ProgramContext for ProgramRegisterContextDB {
    fn has_non_flowing_context(&self) -> bool {
        self.context.has_non_flowing_context()
    }

    fn get_flow_value(&self, value: RegisterValue) -> RegisterValue {
        self.context.get_flow_value(value)
    }

    fn get_non_flow_value(&self, value: RegisterValue) -> Option<RegisterValue> {
        self.context.get_non_flow_value(value)
    }

    fn get_register(&self, name: &str) -> Option<RegisterRef> {
        ProgramContext::get_register(&self.context, name)
    }

    fn get_registers(&self) -> Vec<RegisterRef> {
        ProgramContext::get_registers(&self.context)
    }

    fn get_registers_with_values(&self) -> Vec<RegisterRef> {
        ProgramContext::get_registers_with_values(&self.context)
    }

    fn get_value(&self, register: &Register, address: &Address, signed: bool) -> Option<i128> {
        ProgramContext::get_value(&self.context, register, address, signed)
    }

    fn get_register_value(&self, register: &Register, address: &Address) -> Option<RegisterValue> {
        ProgramContext::get_register_value(&self.context, register, address)
    }

    /// Sets the register context over the given range to the given value.
    ///
    /// # Errors
    /// A [`ContextChangeException`] if the value is for the base context register and the range
    /// holds instructions.
    fn set_register_value(
        &mut self,
        start: &Address,
        end: &Address,
        value: RegisterValue,
    ) -> Result<(), ContextChangeException> {
        let reg = value.register();
        self.check_context_write(&reg, start, end)?;
        self.change(start, end, |context| ProgramContext::set_register_value(context, start, end, value))
    }

    fn get_non_default_value(&self, register: &Register, address: &Address) -> Option<RegisterValue> {
        ProgramContext::get_non_default_value(&self.context, register, address)
    }

    /// Associates a value (or, for `None`, no value) with a register over a given address range.
    ///
    /// # Errors
    /// As [`set_register_value`](ProgramContext::set_register_value).
    fn set_value(
        &mut self,
        register: &Register,
        start: &Address,
        end: &Address,
        value: Option<i128>,
    ) -> Result<(), ContextChangeException> {
        let reg = self.resolve(register);
        self.check_context_write(&reg, start, end)?;
        self.change(start, end, |context| ProgramContext::set_value(context, register, start, end, value))
    }

    fn get_register_value_address_ranges(&self, register: &Register) -> Box<dyn AddressRangeIterator> {
        ProgramContext::get_register_value_address_ranges(&self.context, register)
    }

    fn get_register_value_address_ranges_in_range(
        &self,
        register: &Register,
        start: &Address,
        end: &Address,
    ) -> Box<dyn AddressRangeIterator> {
        ProgramContext::get_register_value_address_ranges_in_range(&self.context, register, start, end)
    }

    fn get_register_value_range_containing(&self, register: &Register, addr: &Address) -> AddressRange {
        ProgramContext::get_register_value_range_containing(&self.context, register, addr)
    }

    fn get_default_register_value_address_ranges(&self, register: &Register) -> Box<dyn AddressRangeIterator> {
        ProgramContext::get_default_register_value_address_ranges(&self.context, register)
    }

    fn get_default_register_value_address_ranges_in_range(
        &self,
        register: &Register,
        start: &Address,
        end: &Address,
    ) -> Box<dyn AddressRangeIterator> {
        ProgramContext::get_default_register_value_address_ranges_in_range(&self.context, register, start, end)
    }

    fn get_context_registers(&self) -> Vec<RegisterRef> {
        ProgramContext::get_context_registers(&self.context)
    }

    /// Remove (unset) the register values for a given address range.
    ///
    /// # Errors
    /// As [`set_register_value`](ProgramContext::set_register_value).
    fn remove(&mut self, start: &Address, end: &Address, register: &Register) -> Result<(), ContextChangeException> {
        let reg = self.resolve(register);
        self.check_context_write(&reg, start, end)?;
        self.change(start, end, |context| ProgramContext::remove(context, start, end, register))
    }

    fn get_register_names(&self) -> Vec<String> {
        ProgramContext::get_register_names(&self.context)
    }

    fn has_value_over_range(&self, reg: &Register, value: i128, addr_set: &dyn AddressSetView) -> bool {
        ProgramContext::has_value_over_range(&self.context, reg, value, addr_set)
    }

    fn get_default_value(&self, register: &Register, address: &Address) -> Option<RegisterValue> {
        ProgramContext::get_default_value(&self.context, register, address)
    }

    fn get_base_context_register(&self) -> RegisterRef {
        ProgramContext::get_base_context_register(&self.context)
    }

    fn get_default_disassembly_context(&self) -> RegisterValue {
        ProgramContext::get_default_disassembly_context(&self.context)
    }

    fn set_default_disassembly_context(&mut self, value: RegisterValue) {
        ProgramContext::set_default_disassembly_context(&mut self.context, value);
    }

    fn get_disassembly_context(&self, address: &Address) -> RegisterValue {
        ProgramContext::get_disassembly_context(&self.context, address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::database::map::address_map_db::AddressMapDB;
    use crate::program::model::address::{AddressSpace, AddressSpaceType, DefaultAddressFactory};
    use crate::program::util::abstract_stored_program_context::test_support::*;
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// A host that rejects every write while `reject` is set.
    struct RejectingHost {
        reject: AtomicBool,
    }

    impl ProgramRegisterContextHost for RejectingHost {
        fn check_context_write(&self, start: &Address, end: &Address) -> Result<(), ContextChangeException> {
            if self.reject.load(Ordering::SeqCst) {
                Err(ContextChangeException::new(format!("rejected write {}..{}", start, end)))
            } else {
                Ok(())
            }
        }
    }

    fn rejecting_host() -> Arc<RejectingHost> {
        Arc::new(RejectingHost { reject: AtomicBool::new(true) })
    }

    struct PanicOnError;
    impl ErrorHandler for PanicOnError {
        fn db_error(&self, e: io::Error) {
            panic!("unexpected db error: {e}");
        }
    }

    fn ram_space() -> Arc<AddressSpace> {
        AddressSpace::new("ram", 32, 1, AddressSpaceType::Ram, 1)
    }

    fn addr(space: &Arc<AddressSpace>, offset: i64) -> Address {
        space.address(offset)
    }

    fn new_context_db(language: Arc<dyn Language>) -> ProgramRegisterContextDB {
        let handle = Arc::new(RwLock::new(DBHandle::new().unwrap()));
        let factory = DefaultAddressFactory::new(vec![ram_space()]);
        let addr_map = Arc::new(RwLock::new(AddressMapDB::new(handle.clone(), Arc::new(factory)).unwrap()));
        ProgramRegisterContextDB::new(handle, Arc::new(PanicOnError), language, None, addr_map)
    }

    fn in_memory(language: Arc<dyn Language>) -> ProgramRegisterContextDB {
        ProgramRegisterContextDB::new_in_memory(language, None)
    }

    fn ranges(ctx: &ProgramRegisterContextDB, register: &Register) -> Vec<(i64, i64)> {
        ctx.get_register_value_address_ranges(register)
            .map(|r| (r.min_address().offset(), r.max_address().offset()))
            .collect()
    }

    #[test]
    fn set_then_get_value_through_database_backed_store() {
        let mut ctx = new_context_db(Arc::new(test_language()));
        let space = ram_space();
        let r0 = ctx.context.get_register("r0").unwrap();

        ctx.set_register_value(&addr(&space, 0x1000), &addr(&space, 0x1010), RegisterValue::with_value(r0.clone(), 0xCAFE))
            .expect("set should succeed");

        let got = ProgramContext::get_register_value(&ctx.context, &r0, &addr(&space, 0x1005)).unwrap();
        assert_eq!(got.unsigned_value_ignore_mask(), 0xCAFE);
        assert!(ctx.db_handle().is_some() && ctx.addr_map().is_some() && ctx.error_handler().is_some());
    }

    #[test]
    fn an_in_memory_context_has_no_database() {
        let ctx = in_memory(Arc::new(test_language()));
        assert!(ctx.db_handle().is_none() && ctx.addr_map().is_none() && ctx.error_handler().is_none());
    }

    #[test]
    fn a_program_context_can_be_shared_between_threads() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ProgramRegisterContextDB>();
        assert_send_sync::<RwLock<ProgramRegisterContextDB>>();
    }

    #[test]
    fn overlapping_sets_split_ranges_and_equal_neighbours_merge() {
        let mut ctx = in_memory(Arc::new(test_language()));
        let space = ram_space();
        let r0 = ctx.get_register("r0").unwrap();
        let set = |ctx: &mut ProgramRegisterContextDB, from: i64, to: i64, value: u128| {
            ctx.set_register_value(&addr(&space, from), &addr(&space, to), RegisterValue::with_value(r0.clone(), value))
                .unwrap();
        };

        set(&mut ctx, 0x1000, 0x1010, 1);
        assert_eq!(ranges(&ctx, &r0), vec![(0x1000, 0x1010)]);

        // a different value in the middle splits the range in three
        set(&mut ctx, 0x1004, 0x1008, 2);
        assert_eq!(ranges(&ctx, &r0), vec![(0x1000, 0x1003), (0x1004, 0x1008), (0x1009, 0x1010)]);
        assert_eq!(ctx.get_value(&r0, &addr(&space, 0x1003), false), Some(1));
        assert_eq!(ctx.get_value(&r0, &addr(&space, 0x1004), false), Some(2));
        assert_eq!(ctx.get_value(&r0, &addr(&space, 0x1009), false), Some(1));

        // writing the surrounding value back over the middle merges all three
        set(&mut ctx, 0x1004, 0x1008, 1);
        assert_eq!(ranges(&ctx, &r0), vec![(0x1000, 0x1010)]);

        // the range containing an address, and the range at an address with no value
        let containing = ctx.get_register_value_range_containing(&r0, &addr(&space, 0x1005));
        assert_eq!((containing.min_address().offset(), containing.max_address().offset()), (0x1000, 0x1010));
        assert_eq!(ctx.get_value(&r0, &addr(&space, 0x2000), false), None);
    }

    #[test]
    fn removing_a_middle_range_leaves_two() {
        let mut ctx = in_memory(Arc::new(test_language()));
        let space = ram_space();
        let r0 = ctx.get_register("r0").unwrap();
        ctx.set_value(&r0, &addr(&space, 0x1000), &addr(&space, 0x1010), Some(7)).unwrap();
        ctx.remove(&addr(&space, 0x1004), &addr(&space, 0x1008), &r0).unwrap();
        assert_eq!(ranges(&ctx, &r0), vec![(0x1000, 0x1003), (0x1009, 0x1010)]);
        // `set_value(None)` is a removal as well
        ctx.set_value(&r0, &addr(&space, 0x1000), &addr(&space, 0x1003), None).unwrap();
        assert_eq!(ranges(&ctx, &r0), vec![(0x1009, 0x1010)]);
    }

    #[test]
    fn default_values_are_reported_apart_from_set_values() {
        let mut ctx = in_memory(Arc::new(test_language()));
        let space = ram_space();
        let r0 = ctx.get_register("r0").unwrap();

        DefaultProgramContext::set_default_value(
            &mut ctx,
            RegisterValue::with_value(r0.clone(), 5),
            &addr(&space, 0),
            &addr(&space, 0xffff),
        );
        // the default answers `get_value`, but is no "non default" value
        assert_eq!(ctx.get_value(&r0, &addr(&space, 0x1000), false), Some(5));
        assert!(ctx.get_non_default_value(&r0, &addr(&space, 0x1000)).is_none());
        assert_eq!(
            ProgramContext::get_default_value(&ctx, &r0, &addr(&space, 0x1000)).unwrap().unsigned_value(),
            Some(5)
        );
        assert!(ranges(&ctx, &r0).is_empty());

        // a set value overrides the default where it is set, and is the only non default value
        ctx.set_value(&r0, &addr(&space, 0x1000), &addr(&space, 0x1003), Some(9)).unwrap();
        assert_eq!(ctx.get_value(&r0, &addr(&space, 0x1002), false), Some(9));
        assert_eq!(ctx.get_value(&r0, &addr(&space, 0x1004), false), Some(5));
        assert_eq!(
            ctx.get_non_default_value(&r0, &addr(&space, 0x1002)).and_then(|v| v.unsigned_value()),
            Some(9)
        );
        assert!(ctx.get_non_default_value(&r0, &addr(&space, 0x1004)).is_none());
        assert_eq!(ranges(&ctx, &r0), vec![(0x1000, 0x1003)]);
        let defaults: Vec<_> = ctx.get_default_register_value_address_ranges(&r0).collect();
        assert_eq!(defaults.len(), 1);
        assert!(ctx.get_registers_with_values().iter().any(|r| r.name() == "r0"));
    }

    #[test]
    fn has_value_over_range_needs_the_whole_range() {
        let mut ctx = in_memory(Arc::new(test_language()));
        let space = ram_space();
        let r0 = ctx.get_register("r0").unwrap();
        ctx.set_value(&r0, &addr(&space, 0x1000), &addr(&space, 0x1010), Some(3)).unwrap();

        let mut whole = AddressSet::new();
        whole.add_range(&addr(&space, 0x1000), &addr(&space, 0x1010));
        assert!(ctx.has_value_over_range(&r0, 3, &whole));
        assert!(!ctx.has_value_over_range(&r0, 4, &whole));

        let mut wider = AddressSet::new();
        wider.add_range(&addr(&space, 0x1000), &addr(&space, 0x1011));
        assert!(!ctx.has_value_over_range(&r0, 3, &wider));
    }

    #[test]
    fn check_context_write_rejects_when_host_rejects() {
        // `checkContextWrite` only ever guards the *context base register* (mirrors Java's
        // `!reg.getBaseRegister().equals(getBaseContextRegister())` early return), so this needs
        // a language that actually defines one.
        let mut ctx = in_memory(Arc::new(test_language_with_context()));
        let space = ram_space();
        let context_reg = ctx.get_base_context_register();

        ctx.set_program(rejecting_host());

        let result = ctx.set_register_value(
            &addr(&space, 0x1000),
            &addr(&space, 0x1010),
            RegisterValue::with_value(context_reg.clone(), 1),
        );
        assert!(result.is_err());
        assert!(ctx.set_value(&context_reg, &addr(&space, 0x1000), &addr(&space, 0x1010), Some(1)).is_err());
        assert!(ctx.remove(&addr(&space, 0x1000), &addr(&space, 0x1010), &context_reg).is_err());
        // nothing was written, and nothing reported changed
        assert!(ctx.get_register_value(&context_reg, &addr(&space, 0x1000)).is_none());
        assert!(ctx.take_changed_addresses().is_empty());
    }

    #[test]
    fn check_context_write_is_not_enforced_for_non_context_registers() {
        // A non-context register write should bypass the host check entirely, even when the host
        // would reject everything.
        let mut ctx = in_memory(Arc::new(test_language_with_context()));
        let space = ram_space();
        let r0 = ctx.get_register("r0").unwrap();

        ctx.set_program(rejecting_host());

        let result =
            ctx.set_register_value(&addr(&space, 0x1000), &addr(&space, 0x1010), RegisterValue::with_value(r0, 1));
        assert!(result.is_ok());
    }

    #[test]
    fn a_context_register_write_is_accepted_once_the_host_accepts() {
        let mut ctx = in_memory(Arc::new(test_language_with_context()));
        let space = ram_space();
        let context_reg = ctx.get_base_context_register();
        let host = rejecting_host();
        ctx.set_program(host.clone());
        host.reject.store(false, Ordering::SeqCst);
        ctx.set_value(&context_reg, &addr(&space, 0x1000), &addr(&space, 0x1010), Some(1)).unwrap();
        assert_eq!(ctx.get_value(&context_reg, &addr(&space, 0x1008), false), Some(1));
    }

    #[test]
    fn saving_instruction_context_is_not_validated() {
        let mut ctx = in_memory(Arc::new(test_language_with_context()));
        let space = ram_space();
        let context_reg = ctx.get_base_context_register();
        ctx.set_program(rejecting_host());

        ctx.save_instruction_context(
            &addr(&space, 0x1000),
            &addr(&space, 0x1003),
            &RegisterValue::with_value(context_reg.clone(), 0x42),
        );
        assert_eq!(ctx.get_value(&context_reg, &addr(&space, 0x1002), false), Some(0x42));
        // the guard is back in force afterwards
        assert!(ctx.set_value(&context_reg, &addr(&space, 0x2000), &addr(&space, 0x2001), Some(1)).is_err());
    }

    #[test]
    fn saving_the_default_context_value_removes_the_stored_one() {
        let mut ctx = in_memory(Arc::new(test_language_with_context()));
        let space = ram_space();
        let context_reg = ctx.get_base_context_register();
        DefaultProgramContext::set_default_value(
            &mut ctx,
            RegisterValue::with_value(context_reg.clone(), 0x10),
            &addr(&space, 0),
            &addr(&space, 0xffff),
        );

        ctx.save_instruction_context(
            &addr(&space, 0x1000),
            &addr(&space, 0x1003),
            &RegisterValue::with_value(context_reg.clone(), 0x42),
        );
        assert!(ctx.get_non_default_value(&context_reg, &addr(&space, 0x1001)).is_some());

        // the instruction is decoded again under the default: nothing needs storing
        ctx.save_instruction_context(
            &addr(&space, 0x1000),
            &addr(&space, 0x1003),
            &RegisterValue::with_value(context_reg.clone(), 0x10),
        );
        assert!(ctx.get_non_default_value(&context_reg, &addr(&space, 0x1001)).is_none());
        assert_eq!(ctx.get_value(&context_reg, &addr(&space, 0x1001), false), Some(0x10));
    }

    #[test]
    fn non_flowing_context_is_saved_for_the_first_address_only() {
        let mut ctx = in_memory(Arc::new(test_language_with_context_fields()));
        let space = ram_space();
        let context_reg = ctx.get_base_context_register();
        let mode = ctx.get_register("mode").unwrap();
        let phase = ctx.get_register("phase").unwrap();

        let mut value = RegisterValue::new(context_reg.clone());
        value = value.combine_values(&RegisterValue::with_value(mode.clone(), 3));
        value = value.combine_values(&RegisterValue::with_value(phase.clone(), 5));
        ctx.save_instruction_context(&addr(&space, 0x1000), &addr(&space, 0x1003), &value);

        assert_eq!(ctx.get_value(&mode, &addr(&space, 0x1000), false), Some(3));
        assert_eq!(ctx.get_value(&phase, &addr(&space, 0x1000), false), Some(5));
        // beyond the first address only the flowing field remains
        assert_eq!(ctx.get_value(&mode, &addr(&space, 0x1002), false), Some(3));
        assert_eq!(ctx.get_value(&phase, &addr(&space, 0x1002), false), None);
    }

    #[test]
    fn changed_ranges_are_accumulated_and_drained() {
        let mut ctx = in_memory(Arc::new(test_language()));
        let space = ram_space();
        let r0 = ctx.get_register("r0").unwrap();

        ctx.set_register_value(&addr(&space, 0x1000), &addr(&space, 0x1010), RegisterValue::with_value(r0.clone(), 1))
            .unwrap();
        ctx.remove(&addr(&space, 0x1004), &addr(&space, 0x1005), &r0).unwrap();
        ctx.delete_address_range(&addr(&space, 0x3000), &addr(&space, 0x3001), &crate::util::task::DummyMonitor);

        let changed = ctx.take_changed_addresses();
        assert!(changed.contains(&addr(&space, 0x1008)));
        assert!(changed.contains(&addr(&space, 0x3001)));
        assert!(!changed.contains(&addr(&space, 0x2000)));
        assert!(ctx.take_changed_addresses().is_empty(), "draining empties it");
    }

    #[test]
    fn delete_address_range_clears_values() {
        let mut ctx = in_memory(Arc::new(test_language()));
        let space = ram_space();
        let r0 = ctx.get_register("r0").unwrap();
        ctx.set_value(&r0, &addr(&space, 0x1000), &addr(&space, 0x1010), Some(1)).unwrap();
        ctx.delete_address_range(&addr(&space, 0x1000), &addr(&space, 0x1010), &crate::util::task::DummyMonitor);
        assert!(ranges(&ctx, &r0).is_empty());
        assert!(ctx.get_registers_with_values().is_empty() || ctx.get_value(&r0, &addr(&space, 0x1000), false).is_none());
    }

    #[test]
    fn remove_clears_value_and_notifies() {
        let mut ctx = new_context_db(Arc::new(test_language()));
        let space = ram_space();
        let r0 = ctx.context.get_register("r0").unwrap();

        ctx.set_register_value(&addr(&space, 0x1000), &addr(&space, 0x1010), RegisterValue::with_value(r0.clone(), 1))
            .unwrap();
        ctx.remove(&addr(&space, 0x1000), &addr(&space, 0x1010), &r0).unwrap();

        assert!(ProgramContext::get_register_value(&ctx.context, &r0, &addr(&space, 0x1005)).is_none());
        assert!(ctx.take_changed_addresses().contains(&addr(&space, 0x1005)));
    }

    #[test]
    fn initialize_default_values_applies_language_settings() {
        // `test_language()`'s `apply_context_settings` is a no-op, so this just
        // verifies construction succeeds and default values start empty.
        let ctx = new_context_db(Arc::new(test_language()));
        let r0 = ctx.context.get_register("r0").unwrap();
        let space = ram_space();
        assert!(ProgramContext::get_default_value(&ctx.context, &r0, &addr(&space, 0x1000)).is_none());
    }
}
