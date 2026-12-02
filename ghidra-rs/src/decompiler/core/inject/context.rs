//! The context an injection is expanded in (`InjectContext` of `pcodeinject.hh`).

use crate::decompiler::core::address::{Address, VarnodeData};

/// Where an injection takes place and the storage its parameters stand for.
///
/// The injected p-code is a template; this resolves the placeholders in it to concrete
/// locations:
///   - `inst_start` is [`base_addr`](Self::base_addr), the address where the injection occurs;
///   - `inst_next` is [`next_addr`](Self::next_addr), the address of the following instruction;
///   - `inst_dest` and `inst_ref` are [`call_addr`](Self::call_addr), for an injection that
///     replaces a call, the address being called;
///   - each `<input>` and `<output>` of the payload is the matching varnode of
///     [`input_list`](Self::input_list) and [`output`](Self::output), in declaration order.
///
/// The caller fills it in and passes it to
/// [`PcodeInjectLibrary::inject`](super::PcodeInjectLibrary::inject).
#[derive(Clone, Debug)]
pub struct InjectContext {
    /// Address of the instruction causing the injection.
    pub base_addr: Address,
    /// Address of the following instruction.
    pub next_addr: Address,
    /// If the instruction being injected is a call, the address being called.
    pub call_addr: Address,
    /// Storage for the input parameters.
    pub input_list: Vec<VarnodeData>,
    /// Storage for the output.
    pub output: Vec<VarnodeData>,
}

impl InjectContext {
    /// A context with no addresses and no parameters (the default-constructed C++ object).
    pub fn new() -> InjectContext {
        InjectContext {
            base_addr: Address::invalid(),
            next_addr: Address::invalid(),
            call_addr: Address::invalid(),
            input_list: Vec::new(),
            output: Vec::new(),
        }
    }

    /// Release the parameters of the last injection, keeping the addresses (`clear`).
    pub fn clear(&mut self) {
        self.input_list.clear();
        self.output.clear();
    }
}

impl Default for InjectContext {
    fn default() -> InjectContext {
        InjectContext::new()
    }
}
