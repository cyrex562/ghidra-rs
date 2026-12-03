//! Port of `ghidra.app.decompiler.DecompileResults`, for the in-process decompiler.
//!
//! Java's class parses the native process's XML into a `HighFunction`, a `HighParamID` and a
//! `ClangTokenGroup`. Here nothing is serialised: [`DecompInterface`](super::DecompInterface)
//! reads the finished `Funcdata` and builds [`HighFunctionResults`] directly, holding exactly the
//! data that `DecompilerSwitchAnalysisCmd` (the recovered [`JumpTable`]s) and
//! `DecompilerParameterIdCmd` (the recovered prototype, and the `in_` register inputs of
//! `hasInconsistentResults`) read from `HighFunction`. The `HighFunction` trait of
//! `program::model::pcode` stays the seam it is; see `docs/decompiler-shapes.md`, section E1.
//!
//! The C text (`getDecompiledFunction`) is here, printed by the core's `PrintC` when the interface asked for
//! it (`toggleCCode`); the C-code markup (`getCCodeMarkup`) is not.

use crate::app::decompiler::decompiled_function::DecompiledFunction;
use crate::program::model::address::Address;
use crate::program::model::pcode::JumpTable;

/// How a decompile ended (`DecompileProcess.DisposeState` and the error message of Java).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecompileStatus {
    /// The function was decompiled.
    Completed,
    /// The decompiler could not be started: no program is open, or the architecture could not be
    /// built (`failedToStart`).
    FailedToStart,
    /// The decompile ran longer than the timeout (`isTimedOut`).
    TimedOut,
    /// The monitor was cancelled (`isCancelled`).
    Cancelled,
    /// The decompiler reported an error for the function; the message says which.
    Failed,
}

/// A place where the decompiler put a variable: a register or a stack slot, and the size.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VariableStorage {
    /// The name of the address space (`register`, `stack`, `ram`, ...).
    pub space: String,
    /// The offset in the space; for the stack space it is the signed offset from the frame.
    pub offset: u64,
    /// The size in bytes.
    pub size: u32,
    /// The register that is exactly this storage, if it is register storage.
    pub register: Option<String>,
    /// The program-model address, when the program model has an address for it.
    pub address: Option<Address>,
}

impl VariableStorage {
    /// The storage as Ghidra's decompiler goldens print it: `RDI:8` for a register, `Stack[0x8]:1`
    /// for a stack slot, `space[0xoffset]:size` otherwise.
    pub fn display(&self) -> String {
        if let Some(r) = &self.register {
            return format!("{r}:{}", self.size);
        }
        if self.space == "stack" {
            let off = self.offset as i64;
            let sign = if off < 0 { "-" } else { "" };
            return format!("Stack[{sign}{:#x}]:{}", off.unsigned_abs(), self.size);
        }
        format!("{}[{:#x}]:{}", self.space, self.offset, self.size)
    }
}

/// A parameter or return value of the recovered prototype.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredVariable {
    /// The parameter's name (empty for the return value).
    pub name: String,
    /// Where it lives.
    pub storage: VariableStorage,
    /// The name of its data-type.
    pub data_type_name: String,
    /// The size of its data-type.
    pub data_type_size: i32,
}

/// Whether the calling convention would put the recovered return value and parameters where the
/// decompiler found them, were the function given the recovered types
/// (`VariableUtilities.storageMatches` after `updateFunction(..., DYNAMIC_STORAGE_ALL_PARAMS, ...)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageMatch {
    /// Every parameter is where the convention assigns it.
    pub parameters: bool,
    /// The return value is where the convention assigns it.
    pub return_value: bool,
}

impl Default for StorageMatch {
    /// Everything matches: the function keeps dynamic storage.
    fn default() -> Self {
        StorageMatch { parameters: true, return_value: true }
    }
}

/// The two storage comparisons a commit needs: with the recovered data-types, and with the
/// `undefined<size>` types a commit without data types uses (those change what the convention
/// assigns: a `double` goes in `XMM0`, an `undefined8` in `RCX`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DynamicStorage {
    /// With the recovered data-types.
    pub typed: StorageMatch,
    /// With `undefined<size>` data-types.
    pub undefined: StorageMatch,
}

/// The prototype the decompiler ended with (`FunctionPrototype` as `HighFunction` sees it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredPrototype {
    /// The calling convention's name (`getModelName`), if the prototype has a model.
    pub calling_convention: Option<String>,
    /// The input parameters in order.
    pub params: Vec<RecoveredVariable>,
    /// The return value; `None` when the function returns `void`.
    pub return_value: Option<RecoveredVariable>,
    /// The inputs were locked (their number and types came from the program's signature).
    pub input_locked: bool,
    /// The return value was locked.
    pub output_locked: bool,
    /// The calling convention was locked.
    pub model_locked: bool,
    /// The function takes variable arguments.
    pub has_var_args: bool,
    /// The function does not return.
    pub no_return: bool,
    /// The stack bytes the callee pops beyond the normal ones (`getExtraPop`).
    pub extra_pop: i32,
    /// Parameter storage could not be assigned from the types (`hasInputErrors`).
    pub input_errors: bool,
    /// Where the calling convention would assign the recovered types, against where the decompiler
    /// has them; a commit puts the function in custom storage when they differ.
    pub dynamic_storage: DynamicStorage,
}

/// What the decompile found out about one function (the part of `HighFunction` that the analysis
/// commands read).
#[derive(Clone, Debug, PartialEq)]
pub struct HighFunctionResults {
    /// The jump tables recovered in the function (`HighFunction.getJumpTables`).
    pub jump_tables: Vec<JumpTable>,
    /// The recovered prototype (`HighFunction.getFunctionPrototype`).
    pub prototype: RecoveredPrototype,
    /// The names of the local symbols that are inputs the decompiler could not match to a
    /// parameter: named `in_...` and held in registers, `in_FS_OFFSET` aside. What
    /// `DecompilerParameterIdCmd.hasInconsistentResults` looks for.
    pub unknown_register_inputs: Vec<String>,
    /// The program's global symbols that variables of the function are bound to
    /// (`HighFunction.getGlobalSymbolMap`), found through the program-backed global scope.
    pub global_symbols: Vec<GlobalSymbolUse>,
    /// The `CALL` ops of the function's final p-code, in sequence-number order: what
    /// `HighFunction.getPcodeOps` yields to `PcodeFunctionParser.parseFunctionForCallData`
    /// (the only ops of the syntax tree that analysis reads).
    pub call_ops: Vec<PcodeCallOp>,
}

/// One argument (input slot 1 and up) of a [`PcodeCallOp`]: the `Varnode.getAddress` of the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallOpInput {
    /// The input is a constant (its address is in the `const` space).
    pub is_constant: bool,
    /// The offset of the input's address (the value, for a constant).
    pub offset: u64,
}

/// A `CALL` op of the decompiled function (`PcodeOpAST` with opcode `CALL`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcodeCallOp {
    /// The address of the call instruction (`getSeqnum().getTarget()`).
    pub site: Address,
    /// The call target, input 0 (`getInput(0).getAddress()`); `None` when it is in a space the
    /// program model has no address for.
    pub target: Option<Address>,
    /// The arguments: inputs 1 and up, so `getNumInputs()` is one more than their number.
    pub arguments: Vec<CallOpInput>,
}

/// A global symbol of the program that a decompiled function uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobalSymbolUse {
    /// The symbol's name as the program gives it.
    pub name: String,
    /// The address of the symbol's storage.
    pub address: Address,
}

/// The result of decompiling one function.
#[derive(Clone, Debug)]
pub struct DecompileResults {
    status: DecompileStatus,
    error_message: Option<String>,
    function_entry: Option<Address>,
    function_name: String,
    undefined_function: bool,
    high: Option<HighFunctionResults>,
    c_code: Option<DecompiledFunction>,
}

impl DecompileResults {
    pub(crate) fn completed(
        entry: Address,
        name: String,
        undefined_function: bool,
        high: HighFunctionResults,
        message: Option<String>,
    ) -> Self {
        DecompileResults {
            status: DecompileStatus::Completed,
            error_message: message,
            function_entry: Some(entry),
            function_name: name,
            undefined_function,
            high: Some(high),
            c_code: None,
        }
    }

    /// Attach the C text of the function and its signature (what `getDecompiledFunction` answers).
    pub(crate) fn with_c_code(mut self, signature: String, c: String) -> Self {
        self.c_code = Some(DecompiledFunction::new(signature, c));
        self
    }

    pub(crate) fn failed(
        status: DecompileStatus,
        entry: Option<Address>,
        name: String,
        undefined_function: bool,
        message: String,
    ) -> Self {
        DecompileResults {
            status,
            error_message: Some(message),
            function_entry: entry,
            function_name: name,
            undefined_function,
            high: None,
            c_code: None,
        }
    }

    /// How the decompile ended.
    pub fn status(&self) -> &DecompileStatus {
        &self.status
    }

    /// `decompileCompleted`: the function was decompiled and [`high_function`](Self::high_function)
    /// has its results.
    pub fn decompile_completed(&self) -> bool {
        self.status == DecompileStatus::Completed
    }

    /// `failedToStart`.
    pub fn failed_to_start(&self) -> bool {
        self.status == DecompileStatus::FailedToStart
    }

    /// `isTimedOut`.
    pub fn is_timed_out(&self) -> bool {
        self.status == DecompileStatus::TimedOut
    }

    /// `isCancelled`.
    pub fn is_cancelled(&self) -> bool {
        self.status == DecompileStatus::Cancelled
    }

    /// `isValid`: the decompile ended with results (as Java, a decompile that completed).
    pub fn is_valid(&self) -> bool {
        self.decompile_completed()
    }

    /// `getErrorMessage`: why the decompile failed, or the warnings of a decompile that completed;
    /// `None` when there is nothing to say.
    pub fn get_error_message(&self) -> Option<&str> {
        self.error_message.as_deref()
    }

    /// The entry point of the function that was decompiled (`getFunction().getEntryPoint()`).
    pub fn function_entry(&self) -> Option<&Address> {
        self.function_entry.as_ref()
    }

    /// The name of the function (`getFunction().getName()`); `UndefinedFunction_<address>` when
    /// the program has no function there.
    pub fn function_name(&self) -> &str {
        &self.function_name
    }

    /// Was the decompiled function an `UndefinedFunction`: the address had no function in the
    /// program.
    pub fn is_undefined_function(&self) -> bool {
        self.undefined_function
    }

    /// `getHighFunction`: the recovered data, `None` unless the decompile completed.
    pub fn high_function(&self) -> Option<&HighFunctionResults> {
        self.high.as_ref()
    }

    /// `getDecompiledFunction`: the C text and the signature of the function. `None` unless the
    /// decompile completed with the `decompile` simplification style and C printing on
    /// (`DecompInterface::toggle_c_code`).
    pub fn get_decompiled_function(&self) -> Option<&DecompiledFunction> {
        self.c_code.as_ref()
    }

    /// The C text of the function (`getDecompiledFunction().getC()`), if it was printed.
    pub fn get_c_code(&self) -> Option<&str> {
        self.c_code.as_ref().map(DecompiledFunction::c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn storage(space: &str, offset: u64, size: u32, register: Option<&str>) -> VariableStorage {
        VariableStorage {
            space: space.to_string(),
            offset,
            size,
            register: register.map(str::to_string),
            address: None,
        }
    }

    #[test]
    fn storage_prints_like_the_decompiler_goldens() {
        assert_eq!(storage("register", 0x38, 8, Some("RDI")).display(), "RDI:8");
        assert_eq!(storage("stack", 8, 1, None).display(), "Stack[0x8]:1");
        assert_eq!(storage("stack", (-16i64) as u64, 4, None).display(), "Stack[-0x10]:4");
        assert_eq!(storage("ram", 0x404000, 8, None).display(), "ram[0x404000]:8");
    }

    #[test]
    fn a_failed_result_has_no_high_function() {
        let r = DecompileResults::failed(DecompileStatus::FailedToStart, None, String::new(), false, "no program".into());
        assert!(r.failed_to_start());
        assert!(!r.decompile_completed());
        assert!(!r.is_valid());
        assert!(r.high_function().is_none());
        assert_eq!(r.get_error_message(), Some("no program"));
    }
}
