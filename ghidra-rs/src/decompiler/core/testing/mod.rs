//! Support for the decompiler's data tests (`testfunction.cc`): see [`function_test`] for the test file,
//! [`script`] for the console commands its `<script>` runs and [`c_parse`] for the C declarations
//! of `parse line`.

pub mod c_parse;
pub mod function_test;
pub mod script;

pub use function_test::{
    FunctionTestCollection, FunctionTestProperty, ScriptContext, ScriptFunction, TestFileError, TestResult,
};
pub use script::{
    apply_program_commands, decompile_points, decompile_steps, DecompilePoint, DecompileSteps, InstructionComment, PrintOption, ScriptError,
    ScriptFunctions, ScriptSetup,
};

#[cfg(test)]
mod script_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) mod world;
