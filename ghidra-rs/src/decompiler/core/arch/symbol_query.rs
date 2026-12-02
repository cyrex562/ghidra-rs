//! What the program answers when the decompiler asks about symbols (`getMappedSymbols`,
//! `getNamespacePath`, `getExternalRef`, `getCodeLabel`, `isNameUsed`).
//!
//! `DecompileCallback` answers these with XML documents (`<doc>` holding a `<mapsym>`, `<hole>`,
//! `<parent>`) that the C++ `ScopeGhidra` parses. These are the same answers as plain values: the
//! program scope (`ScopeBacking::Program`) builds the symbols in its cache straight from them,
//! so no XML (or packed) round trip is needed.
//!
//! A data-type is carried as a name and a size, and, when the program describes it, as a
//! [`TypeDesc`] (what `PcodeDataTypeManager.encodeType` writes for it): the scope builds the
//! symbol's type from the description, else from the name if the type factory knows it, else from
//! the size.

use crate::decompiler::core::address::Address;
use crate::decompiler::core::types::TypeDesc;

/// One element of a namespace path (a `<val>` of the `<parent>` element).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamespaceNode {
    /// The unique id of the namespace (`Namespace.getID`), never 0.
    pub id: u64,
    /// The name of the namespace.
    pub name: String,
}

/// A data-type as the program describes it to the scope: enough to build a placeholder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataTypeRef {
    /// The name of the data-type (`DataType.getName`).
    pub name: String,
    /// The size in bytes of the symbol's storage.
    pub size: i32,
    /// The program's description of the data-type (`encodeType`), if it gives one.
    pub desc: Option<TypeDesc>,
}

/// What kind of symbol the program has at an address, with the facts the scope needs to build
/// the symbol (`HighSymbol.encode` and its subclasses).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SymbolBody {
    /// A function with a body (`HighFunctionSymbol`), mapped at its entry point. The prototype
    /// and the body are not described here; the function's data-flow is built later from the
    /// program's p-code.
    Function {
        /// The function's name.
        name: String,
        /// The symbol id (`Symbol.getID`).
        id: u64,
        /// The entry point.
        entry: Address,
        /// The number of bytes the symbol claims at the entry: the size of the body range
        /// holding the entry, at most `MAX_FUNCTION_OFFCUT`, at least 1.
        size: i32,
    },
    /// A function with no body, like an external function (`HighFunctionShellSymbol`).
    FunctionShell {
        /// The function's name.
        name: String,
        /// The symbol id.
        id: u64,
        /// Where the symbol is mapped.
        addr: Address,
    },
    /// A global data symbol (`HighCodeSymbol`): a defined data item.
    Data {
        /// The symbol's name.
        name: String,
        /// The symbol id, 0 for a dynamic (default-named) symbol.
        id: u64,
        /// The address of the data.
        addr: Address,
        /// The data-type.
        data_type: DataTypeRef,
        /// The memory is constant (read-only).
        read_only: bool,
        /// The memory is volatile.
        volatile: bool,
    },
    /// A label with no data-type (`HighLabelSymbol`).
    Label {
        /// The label's name.
        name: String,
        /// Where the label is.
        addr: Address,
    },
    /// An external reference (`HighExternalSymbol`): a pointer slot whose value is the address
    /// of an external function.
    ExternRef {
        /// The name of the external function (without the `_exref` suffix the symbol gets).
        name: String,
        /// Where the slot is.
        addr: Address,
        /// The address where the function is expected to be described: the same address, as
        /// `DecompileCallback.encodeExternalRef` does.
        ref_addr: Address,
    },
}

/// A symbol the program found at an address, with the namespace that holds it
/// (`DecompileCallback.encodeResult`: the `<doc>` element).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MappedSymbol {
    /// The id of the namespace the symbol belongs to; 0 for the global namespace (also for a
    /// library namespace, which the decompiler treats as global).
    pub namespace: u64,
    /// The symbol.
    pub body: SymbolBody,
}

/// A range of one address space known to have no symbol (`<hole>`), with the memory properties
/// that hold over it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hole {
    /// The first address of the range.
    pub first: Address,
    /// The offset of the last address of the range (same space as `first`).
    pub last: u64,
    /// The range is read-only.
    pub read_only: bool,
    /// The range is volatile.
    pub volatile: bool,
}

/// The program's answer to "what is mapped at this address" (`getMappedSymbols`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SymbolQuery {
    /// A symbol, perhaps in a namespace.
    Symbol(MappedSymbol),
    /// No symbol: the largest range around the address with none.
    Hole(Hole),
}

/// A function of the program (`Function` as `DecompileCallback.getFunctionAt` serves it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramFunction {
    /// The function's name (`Function.getName`).
    pub name: String,
    /// The symbol id.
    pub id: u64,
    /// The entry point.
    pub entry: Address,
    /// The body as inclusive ranges `(first, last offset)` in address order.
    pub body: Vec<(Address, u64)>,
    /// The function is a thunk.
    pub is_thunk: bool,
    /// The function is external (its body is not in the program's memory).
    pub is_external: bool,
    /// The function does not return.
    pub is_no_return: bool,
    /// The name of the calling convention, if one is set.
    pub calling_convention: Option<String>,
}
