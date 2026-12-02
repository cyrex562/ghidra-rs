//! Support for the decompiler's data tests (`testfunction.cc`): see [`function_test`].

pub mod function_test;

pub use function_test::{
    FunctionTestCollection, FunctionTestProperty, ScriptContext, ScriptFunction, TestFileError, TestResult,
};

#[cfg(test)]
mod tests;
