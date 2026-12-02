//! The data-access seam between the decompiler and the program being analysed.

use thiserror::Error;

use crate::decompiler::core::address::{Address, RangeList};
use crate::decompiler::core::comment::ProgramComment;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::float_format::FloatFormatSet;
use crate::decompiler::core::global_context::TrackedSet;
use crate::decompiler::core::inject::{InjectContext, InjectKind};
use crate::decompiler::core::load_image::DataUnavailError;
use crate::decompiler::core::pcode_raw::PcodeOpRaw;
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::space_manager::RegisterLookup;

use super::symbol_query::{MappedSymbol, NamespaceNode, ProgramFunction, SymbolQuery};

/// The p-code of one machine instruction (the `<inst>` element of the Ghidra protocol).
#[derive(Clone, Debug)]
pub struct InstrPcode {
    /// The number of bytes the p-code flow falls through (`<inst offset=...>`): the length of the
    /// instruction *including any instructions in its delay slots*, which is why this is the
    /// fall-through offset and not simply the instruction's own length.
    pub length: u32,
    /// The ops, in execution order. Each op's sequence number is the instruction's address and
    /// the op's index within the instruction (flow generation re-numbers them).
    pub ops: Vec<PcodeOpRaw>,
}

/// Why no p-code could be produced for an instruction.
#[derive(Debug, Error)]
pub enum InstrPcodeError {
    /// No instruction could be produced at the address (`BadDataError`: "No pcode could be
    /// generated at address").
    #[error("No pcode could be generated at address: {0}")]
    BadData(String),
    /// The instruction exists but has no p-code semantics (`UnimplError`, the `<unimpl>`
    /// element). `length` is the number of bytes to fall through.
    #[error("Instruction not implemented in pcode:\n {message}")]
    Unimplemented {
        /// Number of bytes to fall through.
        length: u32,
        /// The address, printed.
        message: String,
    },
    /// Any other failure.
    #[error(transparent)]
    Core(#[from] CoreError),
}

/// Everything the decompiler asks of the program being decompiled.
///
/// This replaces the callback protocol of `ArchitectureGhidra` (see the [module docs](super)).
/// One [`Architecture`](super::Architecture) per worker thread borrows a program; since several
/// workers may share the program, implementations are `Sync` and every method takes `&self`.
///
/// # Address spaces
///
/// The [`SpaceId`] of every [`Address`] that crosses this seam is the *index* the program gives
/// the space in [`translator_spec`](Self::translator_spec). The [`Architecture`](super::Architecture)
/// decodes that document into its space table, so both sides agree on the indices; the three
/// spaces the decompiler creates itself (`fspec`, `iop`, `join`) and the `stack` space come
/// after them and the program never mentions them.
///
/// Methods for data types, p-code injection and comments belong to the later tasks that consume
/// them and are not declared yet. The symbol queries (D11b) are the `DecompileCallback` ones that
/// `ScopeGhidra` makes: [`mapped_symbols`](Self::mapped_symbols), [`external_ref`](Self::external_ref),
/// [`code_label`](Self::code_label), [`namespace_path`](Self::namespace_path),
/// [`is_name_used`](Self::is_name_used) and [`function_at`](Self::function_at).
pub trait DecompilerProgram: RegisterLookup + Sync {
    /// The `<sleigh>` document describing the translator: endianness, the first free offset of
    /// the unique space, every address space and any truncated spaces, in the packed encoding
    /// (what `SleighLanguage.encodeTranslator` sends to the decompiler).
    fn translator_spec(&self) -> CoreResult<Vec<u8>>;

    /// The `<compiler_spec>` document, in the packed encoding (`CompilerSpec.encode`).
    fn compiler_spec(&self) -> CoreResult<Vec<u8>>;

    /// The processor specification: the `<processor_spec>` document holding the elements that
    /// define user-defined ops (`<segmentop>`, `<jumpassist>`, `<volatile>`), in the packed
    /// encoding. The default is no document, for a program with no such elements.
    fn processor_spec(&self) -> CoreResult<Vec<u8>> {
        Ok(Vec::new())
    }

    /// The p-code of an injection payload, resolved in `context` (`getPcodeInject`): `name` and
    /// `kind` identify a payload the compiler or processor specification declared. The ops carry
    /// the sequence numbers `(context.base_addr, index)`.
    ///
    /// The default is a program with no injections: every request fails ("Could not retrieve
    /// injection").
    ///
    /// # Errors
    /// The program has no such payload, the payload has no p-code, or the context does not fit
    /// the payload's parameters.
    fn inject_pcode(&self, name: &str, kind: InjectKind, context: &InjectContext) -> CoreResult<Vec<PcodeOpRaw>> {
        let _ = context;
        Err(CoreError::low(format!("Could not retrieve injection: {name} (type {})", kind.code())))
    }

    /// The space holding the program's data (the `<data_space>` of the processor
    /// specification, or the default code space if the processor specification has none).
    fn default_data_space(&self) -> CoreResult<SpaceId>;

    /// The floating-point formats of the processor. The translator specification carries none,
    /// so (as `Translate::setDefaultFloatFormats` does) the default IEEE 754 single and double
    /// formats unless a program says otherwise.
    fn float_formats(&self) -> FloatFormatSet {
        FloatFormatSet::with_defaults()
    }

    /// Fill all of `buf` with the bytes of the program image at `addr` (`getBytes`).
    ///
    /// # Errors
    /// [`DataUnavailError`] if no byte of the range is in the image. A range that is only
    /// partly in the image is filled as far as it goes and the rest of `buf` is zero, as
    /// `DecompileCallback.getBytes` does.
    fn load_fill(&self, buf: &mut [u8], addr: &Address) -> Result<(), DataUnavailError>;

    /// The ranges of the image known to be read-only (`LoadImage::getReadonly`). Ghidra tells the
    /// decompiler nothing here (read-only ranges arrive in the `<readonly>` element of the
    /// compiler specification), so the default is empty.
    fn readonly_ranges(&self) -> RangeList {
        RangeList::new()
    }

    /// The p-code of the single instruction at `addr`, built with the instruction's flow and
    /// p-code overrides (`getPcode`).
    ///
    /// # Errors
    /// [`InstrPcodeError`] if there is no instruction at `addr` or it has no p-code.
    fn instruction_pcode(&self, addr: &Address) -> Result<InstrPcode, InstrPcodeError>;

    /// The registers with a known value at `addr` (`getTrackedRegisters`): every register of the
    /// program context that is not a processor-context register and has a value there.
    fn tracked_registers(&self, addr: &Address) -> TrackedSet;

    /// The value of the named register of the program context at `addr`, or `None` if it has no
    /// value there. Unlike [`tracked_registers`](Self::tracked_registers) this includes the
    /// processor-context registers such as ARM's `TMode`.
    fn context_value(&self, name: &str, addr: &Address) -> Option<u64>;

    /// The name of the user-defined op (`CALLOTHER` operand) with this index (`getUserOpName`).
    fn user_op_name(&self, index: i32) -> Option<String>;

    /// What is mapped at an address (`getMappedSymbols`): a symbol (function, global data,
    /// label, external reference), or the hole around the address. `None` when the program has
    /// nothing to say (an address in no space the program knows).
    fn mapped_symbols(&self, addr: &Address) -> CoreResult<Option<SymbolQuery>>;

    /// The external function a pointer slot at `addr` refers to (`getExternalRef`): the function
    /// symbol (with body, or a shell if the program has no body for it). `None` if `addr` is not
    /// such a slot or no function is there.
    fn external_ref(&self, addr: &Address) -> CoreResult<Option<MappedSymbol>>;

    /// The name of the primary symbol at `addr`, qualified by its namespaces the way the
    /// decompiler wants it (`getCodeLabel`), or `None` if there is no symbol there.
    /// `current_function` is the entry point of the function being decompiled
    /// (`DecompileCallback.setFunction`): its own namespace adds no prefix.
    fn code_label(&self, addr: &Address, current_function: Option<&Address>) -> Option<String>;

    /// The path of namespaces from the global one down to the namespace with the id
    /// (`getNamespacePath`): outermost first, excluding the global namespace. A library
    /// namespace is treated as the root. `None` if there is no such namespace.
    fn namespace_path(&self, id: u64) -> Option<Vec<NamespaceNode>>;

    /// Does `name` occur in a namespace between the one with id `start_id` and the one with
    /// id `stop_id` (`isNameUsed`)? Like Java this is an approximation that may report a
    /// collision that is not one, never the other way.
    fn is_name_used(&self, name: &str, start_id: u64, stop_id: u64) -> bool;

    /// The function starting at `addr` (`DecompileCallback.getFunctionAt`), following an
    /// external reference at the address to the function it refers to.
    fn function_at(&self, addr: &Address) -> Option<ProgramFunction>;

    /// The comments of the function starting at `func` (`DecompileCallback.getComments`).
    /// `filter` is the bitmask of the comment kinds wanted: 1 end-of-line (`user1`), 2 before
    /// (`user2`), 4 after (`user3`), 8 plate (`header`). The default is a program with no
    /// comments.
    ///
    /// # Errors
    /// The program cannot answer for the function.
    fn function_comments(&self, func: &Address, filter: u32) -> CoreResult<Vec<ProgramComment>> {
        let _ = (func, filter);
        Ok(Vec::new())
    }
}
