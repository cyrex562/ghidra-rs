//! Port of `ghidra.app.util.PseudoDisassemblerContext`.
//!
//! The context a [`PseudoDisassembler`](super::pseudo_disassembler::PseudoDisassembler) hands to
//! its checks: a [`DisassemblerContextImpl`] over a program context, wrapped so that the pseudo
//! disassembler can start and end flows on it and seed future register values without touching
//! the program.
//!
//! # Shape
//!
//! A concrete Java class that nothing extends, so a struct. It `implements DisassemblerContext`
//! by delegating every method to the [`DisassemblerContextImpl`] it owns; the three context
//! traits are implemented here the same way. The context owns the [`ProgramContextImpl`] it
//! reads from (`OWNERSHIP_MIGRATION.md`: the disassembler context owns its program context): a
//! [`SharedProgramContext`], which for [`PseudoDisassemblerContext::for_program`] is the program's
//! own register context (Java's `new PseudoDisassemblerContext(program.getProgramContext())`),
//! and for [`PseudoDisassemblerContext::for_language`] a private context holding only the
//! language's defaults.

use std::sync::{Arc, RwLock};

use crate::program::database::program_db::ProgramDB;
use crate::program::database::register::{ProgramRegisterContextDB, SharedProgramContext};
use crate::program::disassemble::disassembler_context_impl::DisassemblerContextImpl;
use crate::program::model::address::Address;
use crate::program::model::lang::disassembler_context::DisassemblerContext;
use crate::program::model::lang::language::Language;
use crate::program::model::lang::processor_context::ProcessorContext;
use crate::program::model::lang::processor_context_view::ProcessorContextView;
use crate::program::model::lang::register::{Register, RegisterRef};
use crate::program::model::lang::register_value::RegisterValue;
use crate::program::model::lang::sleigh::SleighLanguage;
use crate::program::model::listing::context_change_exception::ContextChangeException;

/// A disassembler context for pseudo disassembly.
///
/// Port of `ghidra.app.util.PseudoDisassemblerContext`.
pub struct PseudoDisassemblerContext {
    dis_context: DisassemblerContextImpl<SharedProgramContext>,
}

impl PseudoDisassemblerContext {
    /// A context over `program_context`. Port of `PseudoDisassemblerContext(ProgramContext)`.
    pub fn new(program_context: SharedProgramContext) -> Self {
        PseudoDisassemblerContext { dis_context: DisassemblerContextImpl::new(program_context) }
    }

    /// A context over `program`'s register context: its stored values and defaults seed the
    /// flows. Port of `new PseudoDisassemblerContext(program.getProgramContext())`.
    pub fn for_program(program: &ProgramDB) -> Self {
        Self::new(program.program_context_handle())
    }

    /// A context over the default context of `language`: what a program with no stored context
    /// answers.
    pub fn for_language(language: &Arc<SleighLanguage>) -> Self {
        let dyn_language: Arc<dyn Language> = language.clone();
        let program_context = ProgramRegisterContextDB::new_in_memory(dyn_language, None);
        Self::new(SharedProgramContext::new(Arc::new(RwLock::new(program_context))))
    }

    /// Sets the value of `register` to be used when the flow advances to `addr`; a `None` value
    /// is ignored. Port of `setValue(Register, Address, BigInteger)`.
    pub fn set_value_at(&mut self, register: &Register, addr: &Address, value: Option<u128>) {
        if let Some(value) = value {
            self.dis_context.set_value_at(register, addr, value);
        }
    }

    /// Starts a flow at `address`, ending the active flow first. Port of `flowStart(Address)`.
    pub fn flow_start(&mut self, address: &Address) {
        if self.dis_context.is_flow_active() {
            let current = self.dis_context.get_address().cloned();
            self.dis_context.flow_end(current.as_ref());
        }
        self.dis_context.flow_start(address);
    }

    /// The current flow address, or `None` outside a flow. Port of `getAddress()`.
    pub fn get_address(&self) -> Option<&Address> {
        self.dis_context.get_address()
    }

    /// Ends the flow at `address`. Port of `flowEnd(Address)`.
    pub fn flow_end(&mut self, address: Option<&Address>) {
        self.dis_context.flow_end(address);
    }

    /// Moves the flow to `target`. Port of `flowToAddress(Address)`.
    pub fn flow_to_address(&mut self, target: &Address) {
        self.dis_context.flow_to_address(target);
    }

    /// Saves the current state for when the flow reaches `target`. Port of
    /// `copyToFutureFlowState(Address)`.
    pub fn copy_to_future_flow_state(&mut self, target: &Address) {
        self.dis_context.copy_to_future_flow_state(target);
    }

    /// The context register's value at the current flow location, if the language has a context
    /// register. The pseudo disassembler's "entry context" for a flow it just started.
    pub fn entry_context(&self) -> Option<RegisterValue> {
        let base = ProcessorContextView::get_base_context_register(&self.dis_context)?;
        self.dis_context.get_register_value(&base)
    }
}

impl ProcessorContextView for PseudoDisassemblerContext {
    fn get_base_context_register(&self) -> Option<RegisterRef> {
        ProcessorContextView::get_base_context_register(&self.dis_context)
    }

    fn get_registers(&self) -> Vec<RegisterRef> {
        ProcessorContextView::get_registers(&self.dis_context)
    }

    fn get_register(&self, name: &str) -> Option<RegisterRef> {
        ProcessorContextView::get_register(&self.dis_context, name)
    }

    fn get_value(&self, register: &Register, signed: bool) -> Option<i128> {
        ProcessorContextView::get_value(&self.dis_context, register, signed)
    }

    fn get_register_value(&self, register: &Register) -> Option<RegisterValue> {
        ProcessorContextView::get_register_value(&self.dis_context, register)
    }

    fn has_value(&self, register: &Register) -> bool {
        ProcessorContextView::has_value(&self.dis_context, register)
    }
}

impl ProcessorContext for PseudoDisassemblerContext {
    fn set_value(&mut self, register: &Register, value: i128) -> Result<(), ContextChangeException> {
        ProcessorContext::set_value(&mut self.dis_context, register, value)
    }

    fn set_register_value(&mut self, value: RegisterValue) -> Result<(), ContextChangeException> {
        ProcessorContext::set_register_value(&mut self.dis_context, value)
    }

    fn clear_register(&mut self, register: &Register) -> Result<(), ContextChangeException> {
        ProcessorContext::clear_register(&mut self.dis_context, register)
    }
}

impl DisassemblerContext for PseudoDisassemblerContext {
    fn set_future_register_value(&mut self, address: Address, value: RegisterValue) {
        DisassemblerContext::set_future_register_value(&mut self.dis_context, address, value);
    }

    fn set_future_register_value_for_flow(&mut self, from_addr: Address, to_addr: Address, value: RegisterValue) {
        DisassemblerContext::set_future_register_value_for_flow(&mut self.dis_context, from_addr, to_addr, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program};

    /// A context over the x86-64 language's defaults, with an address factory to make addresses
    /// from; `None` (after saying why) when there is no Ghidra distribution.
    fn context(test: &str) -> Option<(PseudoDisassemblerContext, crate::program::database::program_db::ProgramDB)> {
        let program = x86_program(test, &[])?;
        let context = PseudoDisassemblerContext::for_language(program.get_language());
        Some((context, program))
    }

    #[test]
    fn a_new_context_has_no_flow() {
        let Some((context, _program)) = context("a_new_context_has_no_flow") else { return };
        assert!(context.get_address().is_none());
    }

    #[test]
    fn starting_a_flow_ends_the_active_one() {
        let Some((mut context, program)) = context("starting_a_flow_ends_the_active_one") else { return };
        let (a, b) = (at(&program, 0x1000), at(&program, 0x2000));
        context.flow_start(&a);
        assert_eq!(context.get_address(), Some(&a));
        // Java ends the active flow first rather than failing
        context.flow_start(&b);
        assert_eq!(context.get_address(), Some(&b));
        context.flow_end(Some(&b));
        assert!(context.get_address().is_none());
    }

    #[test]
    fn a_flow_advances_to_the_target() {
        let Some((mut context, program)) = context("a_flow_advances_to_the_target") else { return };
        let (a, b) = (at(&program, 0x1000), at(&program, 0x1003));
        context.flow_start(&a);
        context.flow_to_address(&b);
        assert_eq!(context.get_address(), Some(&b));
    }

    #[test]
    fn a_value_set_for_an_address_is_seen_by_a_flow_that_starts_there() {
        let Some((mut context, program)) = context("a_value_set_for_an_address_is_seen_by_a_flow") else {
            return;
        };
        let (a, b) = (at(&program, 0x1000), at(&program, 0x2000));
        let register = ProcessorContextView::get_register(&context, "addrsize").expect("a context field");
        context.set_value_at(&register, &a, Some(1));
        // a missing value is ignored
        context.set_value_at(&register, &b, None);

        context.flow_start(&a);
        assert_eq!(ProcessorContextView::get_value(&context, &register, false), Some(1));
        let entry = context.entry_context().expect("the language has a context register");
        assert!(entry.has_any_value());

        context.flow_start(&b);
        assert_ne!(ProcessorContextView::get_value(&context, &register, false), Some(1));
    }

    #[test]
    fn a_future_value_set_through_the_trait_applies_at_the_address() {
        let Some((mut context, program)) = context("a_future_value_set_through_the_trait") else { return };
        let a = at(&program, 0x1000);
        let register = ProcessorContextView::get_register(&context, "addrsize").expect("a context field");
        DisassemblerContext::set_future_register_value(&mut context, a.clone(), RegisterValue::with_value(register.clone(), 1));
        context.flow_start(&a);
        assert_eq!(ProcessorContextView::get_value(&context, &register, false), Some(1));
    }

    #[test]
    fn the_base_context_register_is_the_languages() {
        let Some((context, _program)) = context("the_base_context_register_is_the_languages") else { return };
        let base = ProcessorContextView::get_base_context_register(&context).expect("x86 has a context register");
        assert_eq!(base.name(), "contextreg");
    }
}
