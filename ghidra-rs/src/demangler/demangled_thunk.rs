//! Port of `ghidra.app.util.demangler.DemangledThunk` (Ghidra 12.2 release): a demangled thunk (a
//! `non-virtual thunk to ...`, `virtual thunk to ...` or `covariant return thunk to ...`), which
//! wraps the [`DemangledFunction`] it thunks.
//!
//! # Deviation
//!
//! Java lays down a pre-thunk function by walking the instructions from the address along their
//! fall-through; here [`CreateFunctionCmd`] makes the function, whose body is the flow from the
//! entry point. A thunk is a jump or a short adjustment before one, so the bodies agree.

use crate::app::cmd::disassemble::disassemble_command::DisassembleCommand;
use crate::app::cmd::function::create_function_cmd::{function_at, function_name, CreateFunctionCmd};
use crate::app::cmd::function::create_thunk_function_cmd::{get_thunked_addr, ThunkTarget};
use crate::demangler::demangle_exception::DemangledException;
use crate::demangler::demangled::Demangled;
use crate::demangler::demangled_function::{is_executable_address, DemangledFunction};
use crate::demangler::demangled_object::{impl_demangled_via_base, DemangledObject, DemangledObjectBase};
use crate::demangler::demangled_type::copy_namespace_chain;
use crate::demangler::demangler_options::DemanglerOptions;
use crate::program::database::function::function_store::FunctionRecord;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSetView};
use crate::program::model::listing::Program;
use crate::program::model::symbol::{SourceType, Symbol, SymbolTable};
use crate::util::task::TaskMonitor;
use crate::util::Msg;

/// A demangled thunk.
///
/// Mirrors `DemangledThunk`.
pub struct DemangledThunk {
    pub(crate) base: DemangledObjectBase,
    thunked_function_object: DemangledFunction,
    signature_prefix: Option<String>,
    covariant_return_thunk: bool,
}

impl DemangledThunk {
    /// Mirrors `DemangledThunk(String, String, DemangledFunction)`: the thunk takes the
    /// namespace and the name of the function it thunks.
    pub fn new(
        mangled: impl Into<String>,
        original_demangled: impl Into<String>,
        thunked_function_object: DemangledFunction,
    ) -> Self {
        let mut base = DemangledObjectBase::new(mangled, Some(original_demangled.into()));
        // the release shares the namespace object between the two; a namespace is a chain of
        // plain names, so the thunk gets a copy of the chain
        base.namespace = thunked_function_object.get_namespace().map(copy_namespace_chain);
        base.set_name(Some(&thunked_function_object.get_name()));
        DemangledThunk {
            base,
            thunked_function_object,
            signature_prefix: None,
            covariant_return_thunk: false,
        }
    }

    /// Mirrors `setCovariantReturnThunk()`.
    pub fn set_covariant_return_thunk(&mut self) {
        self.covariant_return_thunk = true;
    }

    /// Mirrors `setSignaturePrefix(String)`.
    pub fn set_signature_prefix(&mut self, prefix: impl Into<String>) {
        self.signature_prefix = Some(prefix.into());
    }

    /// The function this thunk thunks.
    pub fn thunked_function_object(&self) -> &DemangledFunction {
        &self.thunked_function_object
    }

    fn is_already_demangled_db(&self, db: &ProgramDB, program: &dyn Program, address: &Address) -> bool {
        let Some(f) = function_at(db, address) else { return false };
        let user_defined = f
            .symbol_id()
            .and_then(|id| db.get_symbol_table().read().unwrap_or_else(|p| p.into_inner()).get_symbol(id).ok().flatten())
            .is_some_and(|s| s.get_source() == SourceType::UserDefined);
        if user_defined {
            return true;
        }
        if !f.is_thunk() {
            return false;
        }
        self.base.is_already_demangled(program, address)
    }

    fn create_pre_thunk_function(
        db: &ProgramDB,
        addr: &Address,
        do_disassembly: bool,
        monitor: &dyn TaskMonitor,
    ) -> Option<FunctionRecord> {
        if let Some(func) = function_at(db, addr) {
            return Some(func);
        }

        if do_disassembly {
            // make sure it is executable!
            if is_executable_address(db, addr) {
                let mut cmd = DisassembleCommand::new(addr.clone(), None, true);
                cmd.apply(db, monitor);
            }
        }

        let mut cmd = CreateFunctionCmd::for_entry(addr.clone());
        cmd.apply(db, monitor);
        function_at(db, addr)
    }

    fn find_thunked_function(
        &self,
        program: &mut dyn Program,
        thunk_address: &Address,
        options: &DemanglerOptions,
        monitor: &dyn TaskMonitor,
    ) -> Result<Option<FunctionRecord>, DemangledException> {
        let mangled = self.base.get_mangled_string().to_string();
        let addr = {
            let Some(db) = program.as_program_db() else { return Ok(None) };
            // Safeguard: restrict to function contained within same block as thunk (may be
            // unnecessary)
            let Some(block) = Program::get_memory(db).and_then(|memory| memory.get_block(thunk_address)) else {
                return Ok(None);
            };

            let mut symbol_address = {
                let symbols = db.get_symbol_table();
                let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
                match symbols.get_label_or_function_symbols(&mangled) {
                    Ok(found) if found.len() == 1 => Some(found[0].get_address()),
                    _ => None,
                }
            };
            if symbol_address.is_none() {
                if let Some(ThunkTarget::Address(thunked_addr)) = get_thunked_addr(db, thunk_address, false) {
                    symbol_address = db
                        .get_symbol_table()
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .get_primary_symbol(&thunked_addr)
                        .ok()
                        .flatten()
                        .map(|s| s.get_address());
                }
            }

            match symbol_address.filter(|a| block.contains(a)) {
                Some(addr) => addr,
                None => {
                    Msg::warn(
                        "DemangledThunk",
                        &format!("Unable to find or create thunk for {mangled} at {thunk_address}"),
                    );
                    return Ok(None);
                }
            }
        };

        let mut sub_options = DemanglerOptions::copy_of(options);
        sub_options.set_apply_signature(true);

        self.thunked_function_object.apply_to(program, &addr, &sub_options, monitor)?;

        Ok(program.as_program_db().and_then(|db| function_at(db, &addr)))
    }
}

impl DemangledObject for DemangledThunk {
    fn base(&self) -> &DemangledObjectBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut DemangledObjectBase {
        &mut self.base
    }

    fn get_signature_formatted(&self, format: bool) -> String {
        let ref_signature = self.thunked_function_object.get_signature_formatted(format);
        format!("{}{}", self.signature_prefix.as_deref().unwrap_or("thunk "), ref_signature)
    }

    fn apply_to(
        &self,
        program: &mut dyn Program,
        thunk_address: &Address,
        options: &DemanglerOptions,
        monitor: &dyn TaskMonitor,
    ) -> Result<bool, DemangledException> {
        {
            let shared: &dyn Program = program;
            let Some(db) = shared.as_program_db() else {
                return Err(DemangledException::from_message(
                    "Unable to apply a demangled thunk to a program without a function store",
                ));
            };
            if self.is_already_demangled_db(db, shared, thunk_address) {
                return Ok(true);
            }
            if !self.apply_base_to(shared, thunk_address)? {
                return Ok(false);
            }
        }

        let thunked_function = self.find_thunked_function(program, thunk_address, options, monitor)?;

        if self.covariant_return_thunk {
            // Just lay down a function instead of a thunk so that the return type can be set
            // independent of the "thunked-function" which is called by the thunk.
            return self.thunked_function_object.apply_to(program, thunk_address, options, monitor);
        }

        let shared: &dyn Program = program;
        let Some(db) = shared.as_program_db() else { return Ok(false) };
        let Some(mut function) = Self::create_pre_thunk_function(db, thunk_address, options.do_disassembly(), monitor)
        else {
            return Ok(false); // no function whose signature we need to update
        };

        // For pre-existing default thunks - apply demangling to thunked function who owns
        // mangled name
        loop {
            let default_thunk = function.is_thunk()
                && function
                    .symbol_id()
                    .and_then(|id| {
                        db.get_symbol_table().read().unwrap_or_else(|p| p.into_inner()).get_symbol(id).ok().flatten()
                    })
                    .is_some_and(|s| s.get_source() == SourceType::Default);
            if !default_thunk {
                break;
            }
            let Some(next) = function.thunk_target().and_then(|target| {
                db.get_function_store().read().unwrap_or_else(|p| p.into_inner()).function(target).cloned()
            }) else {
                break;
            };
            function = next;
        }

        if let Some(thunked_function) = &thunked_function {
            if function_name(db, function.id()).as_deref() == Some(self.base.get_mangled_string())
                && !function.is_thunk()
            {
                let _ = db
                    .get_function_store()
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .set_thunked_function(function.id(), Some(thunked_function.id()));
            }
        }

        let function = function_at(db, function.entry()).unwrap_or(function);
        let make_primary = self.base.is_primary && function.is_thunk();
        let symbol = self
            .base
            .apply_demangled_name(None, thunk_address, make_primary, false, shared)
            .map_err(DemangledException::from_cause)?;
        Ok(symbol.is_some())
    }
}

impl_demangled_via_base!(DemangledThunk);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demangler::demangled_type::DemangledType;

    fn thunked() -> DemangledFunction {
        let mut f = DemangledFunction::new("_ZThn16_N6Widget4nameEv", "orig", Some("name"));
        f.set_namespace(Some(Box::new(DemangledType::new("m", "o", "Widget"))));
        f
    }

    #[test]
    fn a_thunk_takes_the_name_and_namespace_of_its_function() {
        let thunk = DemangledThunk::new("_ZThn16_N6Widget4nameEv", "non-virtual thunk to Widget::name()", thunked());
        assert_eq!(thunk.get_name(), "name");
        assert_eq!(thunk.get_namespace_string(), "Widget::name");
        // the thunked function keeps its own
        assert_eq!(thunk.thunked_function_object().get_namespace_string(), "Widget::name()");
    }

    #[test]
    fn the_signature_has_the_prefix_then_the_functions() {
        let mut thunk = DemangledThunk::new("m", "o", thunked());
        assert_eq!(thunk.get_signature_formatted(false), "thunk Widget::name(void)");
        thunk.set_signature_prefix("non-virtual thunk to ");
        assert_eq!(thunk.get_signature_formatted(false), "non-virtual thunk to Widget::name(void)");
    }
}
