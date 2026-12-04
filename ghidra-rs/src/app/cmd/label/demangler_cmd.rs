//! Port of `ghidra.app.cmd.label.DemanglerCmd` (Ghidra 12.2 release): a command that demangles
//! the symbol at an address and applies the result.
//!
//! The release asks the class searcher for every `Demangler` extension and tries each one that can
//! demangle the program, in order, until one produces a result. The class searcher has no
//! counterpart in this crate, so the demanglers are listed by hand ([`demanglers`]): the GNU
//! demangler is the one that demangles through an executable of the distribution.

use crate::demangler::demangle_exception::DemangledException;
use crate::demangler::demangled_object::DemangledObject;
use crate::demangler::demangler::Demangler;
use crate::demangler::demangler_options::DemanglerOptions;
use crate::demangler::gnu::gnu_demangler::GnuDemangler;
use crate::framework::cmd::background_command::{BackgroundCommand, BackgroundCommandBase};
use crate::program::model::address::Address;
use crate::program::model::listing::Program;
use crate::program::model::symbol::{DefaultSymbolUtilities, SymbolUtilities};
use crate::util::task::TaskMonitor;
use crate::util::Msg;

/// The demanglers a command searches (`ClassSearcher.getInstances(Demangler.class)`).
pub fn demanglers() -> Vec<Box<dyn Demangler>> {
    vec![Box::new(GnuDemangler::new())]
}

/// A command that demangles the symbol at an address and applies the result to the program.
///
/// Mirrors `DemanglerCmd`.
pub struct DemanglerCmd {
    base: BackgroundCommandBase,
    addr: Address,
    mangled: String,
    result: Option<String>,
    demangled_object: Option<Box<dyn DemangledObject>>,
    options: DemanglerOptions,
}

impl DemanglerCmd {
    /// Mirrors `DemanglerCmd(Address addr, String mangled)`.
    pub fn new(addr: Address, mangled: &str) -> Self {
        Self::with_options(addr, mangled, DemanglerOptions::new())
    }

    /// Mirrors `DemanglerCmd(Address, String, DemanglerOptions)`.
    pub fn with_options(addr: Address, mangled: &str, options: DemanglerOptions) -> Self {
        // Remove any @Address that is appended to the name.
        let mangled = DefaultSymbolUtilities.get_clean_symbol_name(mangled, &addr);
        DemanglerCmd {
            base: BackgroundCommandBase::new("Demangle Symbol", false, true, false),
            addr,
            mangled,
            result: None,
            demangled_object: None,
            options,
        }
    }

    /// The signature of the applied object, once demangled and applied. Mirrors `getResult()`.
    pub fn get_result(&self) -> Option<&str> {
        self.result.as_deref()
    }

    /// The object the symbol demangled to. Mirrors `getDemangledObject()`.
    pub fn get_demangled_object(&self) -> Option<&dyn DemangledObject> {
        self.demangled_object.as_deref()
    }

    fn do_demangle(&mut self, demangler: &dyn Demangler, program: &mut dyn Program, monitor: &dyn TaskMonitor) -> bool {
        let demangler_name = "GnuDemangler";
        let mangled_context =
            demangler.create_mangled_context(&self.mangled, Some(self.options.clone()), None, Some(self.addr.clone()));
        let demangled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| demangler.demangle(&mangled_context)));
        match demangled {
            Ok(Ok(demangled_object)) => self.demangled_object = demangled_object,
            Ok(Err(e)) => return self.demangle_failed(e),
            Err(panic) => {
                // Demangler IndexOutOfBoundsException that we're not sure how to fix
                self.base.set_status_msg(format!(
                    "Unable to demangle symbol: {} at {}. Message: {}",
                    self.mangled,
                    self.addr,
                    panic_message(&panic)
                ));
                return false;
            }
        }

        let Some(demangled_object) = &self.demangled_object else {
            return true; // no error
        };

        let applied = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            demangled_object.apply_to(program, &self.addr, &self.options, monitor)
        }));
        match applied {
            Ok(Ok(true)) => {
                self.result = Some(demangled_object.get_signature_formatted(true));
                return true;
            }
            Ok(Ok(false)) => {}
            Ok(Err(e)) => {
                self.update_status_for_unexpected_exception(&e.to_string());
                return false;
            }
            Err(panic) => {
                self.update_status_for_unexpected_exception(&panic_message(&panic));
                return false;
            }
        }

        self.base.set_status_msg(format!(
            "Failed to apply mangled symbol at {}; name:  {} ({})",
            self.addr,
            self.mangled,
            demangler_name
        ));
        false // error
    }

    fn demangle_failed(&mut self, e: DemangledException) -> bool {
        if e.is_invalid_mangled_name() {
            // ignore invalid names, consider as not an error
            self.base.set_status_msg("Invalid mangled name");
            return true; // no real error
        }

        self.base.set_status_msg(format!(
            "Unable to demangle symbol: {} at {}.  Message: {}",
            self.mangled, self.addr, e
        ));
        false // error
    }

    fn update_status_for_unexpected_exception(&mut self, message: &str) {
        let message = if message.is_empty() { "unknown error".to_string() } else { message.to_string() };
        self.base.set_status_msg(format!(
            "Unable to demangle symbol at {}; name: {}.  Message: {}",
            self.addr, self.mangled, message
        ));
        Msg::error("DemanglerCmd", &self.base.get_status_msg().unwrap_or_default().to_string());
    }
}

/// The message of a panic payload, as Java's `Throwable.getMessage()`.
pub(crate) fn panic_message(panic: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(message) = panic.downcast_ref::<&str>() {
        (*message).to_string()
    } else if let Some(message) = panic.downcast_ref::<String>() {
        message.clone()
    } else {
        "unexpected error".to_string()
    }
}

impl BackgroundCommand<dyn Program> for DemanglerCmd {
    fn base(&self) -> &BackgroundCommandBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut BackgroundCommandBase {
        &mut self.base
    }

    /// Mirrors `applyTo(Program, TaskMonitor)`: searches until a demangler that can handle the
    /// given mangled input produces a result.
    fn apply_to(&mut self, program: &mut (dyn Program + 'static), monitor: &dyn TaskMonitor) -> bool {
        for demangler in demanglers() {
            if !demangler.can_demangle(program) {
                continue;
            }

            if !self.do_demangle(demangler.as_ref(), program, monitor) {
                return false; // some kind of error
            }

            if self.result.is_some() {
                return true; // successful; don't try a different demangler
            }
        }

        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::address::{AddressSpace, AddressSpaceType};

    fn address(offset: i64) -> Address {
        Address::new(AddressSpace::new("ram", 32, 1, AddressSpaceType::Ram, 0), offset)
    }

    #[test]
    fn the_command_takes_the_clean_name_of_the_symbol() {
        let cmd = DemanglerCmd::new(address(0x1000), "_Z3foov");
        assert_eq!(cmd.mangled, "_Z3foov");
        assert!(cmd.get_result().is_none());
        assert!(cmd.get_demangled_object().is_none());
    }

    #[test]
    fn the_command_is_a_modal_free_cancellable_background_command() {
        let cmd = DemanglerCmd::new(address(0x1000), "_Z3foov");
        assert_eq!(BackgroundCommand::get_name(&cmd), "Demangle Symbol");
        assert!(!cmd.has_progress());
        assert!(cmd.can_cancel());
        assert!(!cmd.is_modal());
    }

    #[test]
    fn a_panic_message_is_the_text_of_the_payload() {
        let payload: Box<dyn std::any::Any + Send> = Box::new("Name cannot be blank");
        assert_eq!(panic_message(&payload), "Name cannot be blank");
        let payload: Box<dyn std::any::Any + Send> = Box::new(String::from("bad"));
        assert_eq!(panic_message(&payload), "bad");
    }
}
