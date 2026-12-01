//! A shared handle on a program's register context.
//!
//! Java passes the one `ProgramContext` object around: the disassembler, the pseudo
//! disassembler's context, the constant propagator and the analyzers all hold the very object the
//! program owns. A `ProgramDB` here owns its context as an `Arc<RwLock<ProgramRegisterContextDB>>`
//! (the store convention, `OWNERSHIP_MIGRATION.md`); this handle is that reference: a cloneable
//! [`ProgramContext`] whose every call takes the lock for the length of the call and no longer.
//!
//! Because each call locks separately, a holder must not call into the handle while it holds the
//! lock itself (the guard `Program::get_program_context` returns): a thread that does so
//! deadlocks, as it would on any non-reentrant lock.

use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::program::database::register::program_register_context_db::ProgramRegisterContextDB;
use crate::program::model::address::{Address, AddressRange, AddressRangeIterator, AddressSetView};
use crate::program::model::lang::register::{Register, RegisterRef};
use crate::program::model::lang::register_value::RegisterValue;
use crate::program::model::listing::context_change_exception::ContextChangeException;
use crate::program::model::listing::program_context::ProgramContext;

/// A cloneable reference to a program's register context.
#[derive(Clone)]
pub struct SharedProgramContext {
    context: Arc<RwLock<ProgramRegisterContextDB>>,
}

impl SharedProgramContext {
    /// A handle on `context`.
    pub fn new(context: Arc<RwLock<ProgramRegisterContextDB>>) -> Self {
        SharedProgramContext { context }
    }

    /// The shared context itself.
    pub fn context(&self) -> &Arc<RwLock<ProgramRegisterContextDB>> {
        &self.context
    }

    fn read(&self) -> RwLockReadGuard<'_, ProgramRegisterContextDB> {
        self.context.read().unwrap_or_else(|p| p.into_inner())
    }

    fn write(&self) -> RwLockWriteGuard<'_, ProgramRegisterContextDB> {
        self.context.write().unwrap_or_else(|p| p.into_inner())
    }
}

impl ProgramContext for SharedProgramContext {
    fn has_non_flowing_context(&self) -> bool {
        self.read().has_non_flowing_context()
    }

    fn get_flow_value(&self, value: RegisterValue) -> RegisterValue {
        self.read().get_flow_value(value)
    }

    fn get_non_flow_value(&self, value: RegisterValue) -> Option<RegisterValue> {
        self.read().get_non_flow_value(value)
    }

    fn get_register(&self, name: &str) -> Option<RegisterRef> {
        self.read().get_register(name)
    }

    fn get_registers(&self) -> Vec<RegisterRef> {
        self.read().get_registers()
    }

    fn get_registers_with_values(&self) -> Vec<RegisterRef> {
        self.read().get_registers_with_values()
    }

    fn get_value(&self, register: &Register, address: &Address, signed: bool) -> Option<i128> {
        self.read().get_value(register, address, signed)
    }

    fn get_register_value(&self, register: &Register, address: &Address) -> Option<RegisterValue> {
        self.read().get_register_value(register, address)
    }

    fn set_register_value(
        &mut self,
        start: &Address,
        end: &Address,
        value: RegisterValue,
    ) -> Result<(), ContextChangeException> {
        self.write().set_register_value(start, end, value)
    }

    fn get_non_default_value(&self, register: &Register, address: &Address) -> Option<RegisterValue> {
        self.read().get_non_default_value(register, address)
    }

    fn set_value(
        &mut self,
        register: &Register,
        start: &Address,
        end: &Address,
        value: Option<i128>,
    ) -> Result<(), ContextChangeException> {
        self.write().set_value(register, start, end, value)
    }

    fn get_register_value_address_ranges(&self, register: &Register) -> Box<dyn AddressRangeIterator> {
        self.read().get_register_value_address_ranges(register)
    }

    fn get_register_value_address_ranges_in_range(
        &self,
        register: &Register,
        start: &Address,
        end: &Address,
    ) -> Box<dyn AddressRangeIterator> {
        self.read().get_register_value_address_ranges_in_range(register, start, end)
    }

    fn get_register_value_range_containing(&self, register: &Register, addr: &Address) -> AddressRange {
        self.read().get_register_value_range_containing(register, addr)
    }

    fn get_default_register_value_address_ranges(&self, register: &Register) -> Box<dyn AddressRangeIterator> {
        self.read().get_default_register_value_address_ranges(register)
    }

    fn get_default_register_value_address_ranges_in_range(
        &self,
        register: &Register,
        start: &Address,
        end: &Address,
    ) -> Box<dyn AddressRangeIterator> {
        self.read().get_default_register_value_address_ranges_in_range(register, start, end)
    }

    fn get_context_registers(&self) -> Vec<RegisterRef> {
        self.read().get_context_registers()
    }

    fn remove(&mut self, start: &Address, end: &Address, register: &Register) -> Result<(), ContextChangeException> {
        self.write().remove(start, end, register)
    }

    fn get_register_names(&self) -> Vec<String> {
        self.read().get_register_names()
    }

    fn has_value_over_range(&self, reg: &Register, value: i128, addr_set: &dyn AddressSetView) -> bool {
        self.read().has_value_over_range(reg, value, addr_set)
    }

    fn get_default_value(&self, register: &Register, address: &Address) -> Option<RegisterValue> {
        ProgramContext::get_default_value(&*self.read(), register, address)
    }

    fn get_base_context_register(&self) -> RegisterRef {
        self.read().get_base_context_register()
    }

    fn get_default_disassembly_context(&self) -> RegisterValue {
        self.read().get_default_disassembly_context()
    }

    fn set_default_disassembly_context(&mut self, value: RegisterValue) {
        self.write().set_default_disassembly_context(value);
    }

    fn get_disassembly_context(&self, address: &Address) -> RegisterValue {
        self.read().get_disassembly_context(address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::address::{AddressSpace, AddressSpaceType};
    use crate::program::util::abstract_stored_program_context::test_support::test_language;

    #[test]
    fn handles_share_one_context() {
        let context = Arc::new(RwLock::new(ProgramRegisterContextDB::new_in_memory(Arc::new(test_language()), None)));
        let mut writer = SharedProgramContext::new(context.clone());
        let reader = writer.clone();
        let space = AddressSpace::new("ram", 32, 1, AddressSpaceType::Ram, 1);
        let r0 = reader.get_register("r0").unwrap();

        writer.set_value(&r0, &space.address(0x10), &space.address(0x1f), Some(6)).unwrap();

        assert_eq!(reader.get_value(&r0, &space.address(0x18), false), Some(6));
        assert_eq!(context.read().unwrap().get_value(&r0, &space.address(0x18), false), Some(6));
        assert_eq!(reader.get_register_value_address_ranges(&r0).count(), 1);
    }
}
