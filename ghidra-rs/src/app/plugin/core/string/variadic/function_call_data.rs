//! Port of `ghidra.app.plugin.core.string.variadic.FunctionCallData`.

use crate::program::model::address::Address;

/// A call to a variadic function whose format string is known: where the call is, which function
/// it calls and the format string it passes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionCallData {
    address_of_call: Address,
    call_function_name: String,
    format_string: String,
}

impl FunctionCallData {
    /// `FunctionCallData(Address addressOfCall, String callFunctionName, String formatString)`.
    pub fn new(address_of_call: Address, call_function_name: impl Into<String>, format_string: impl Into<String>) -> Self {
        FunctionCallData {
            address_of_call,
            call_function_name: call_function_name.into(),
            format_string: format_string.into(),
        }
    }

    /// `getAddressOfCall`: the address of the call.
    pub fn get_address_of_call(&self) -> &Address {
        &self.address_of_call
    }

    /// `getCallFuncName`: the name of the variadic function.
    pub fn get_call_func_name(&self) -> &str {
        &self.call_function_name
    }

    /// `getFormatString`: the format string.
    pub fn get_format_string(&self) -> &str {
        &self.format_string
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};

    #[test]
    fn it_holds_what_it_was_made_with() {
        let Some(program) = x86_program("it_holds_what_it_was_made_with", &[Block { name: ".text", start: 0x1000, bytes: &[0xc3], execute: true }]) else { return };
        let data = FunctionCallData::new(at(&program, 0x1000), "printf", "\"sum=%d\\n\"");
        assert_eq!(data.get_address_of_call(), &at(&program, 0x1000));
        assert_eq!(data.get_call_func_name(), "printf");
        assert_eq!(data.get_format_string(), "\"sum=%d\\n\"");
        assert_eq!(data.clone(), data);
    }
}
