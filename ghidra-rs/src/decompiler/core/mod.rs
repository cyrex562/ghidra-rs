//! Port of the Ghidra C++ decompiler core (`Ghidra/Features/Decompiler/src/decompile/cpp`).
//!
//! This subtree is the *analysis engine* decompiler, as opposed to the sibling
//! `decompiler::*` modules (`address`, `space`, `translate`, ...) which are the Java port of the
//! SLEIGH compiler (`ghidra.pcodeCPort`). The two share only [`crate::decompiler::opcodes::OpCode`];
//! nothing in `core` uses the compiler's `Arc<dyn AddrSpace>` types.
//!
//! # Layout
//!
//! | module | C++ source | contents |
//! |---|---|---|
//! | [`address`] | `address.hh/.cc`, `pcoderaw.hh` (`VarnodeData`) | [`Address`], [`SeqNum`], [`Range`], [`RangeList`], [`BitRange`], [`VarnodeData`], the integer helper functions (`calc_mask`, `sign_extend`, ...) |
//! | [`space`] | `space.hh/.cc`, the `SpacebaseSpace`, `FspecSpace` and `IopSpace` classes | [`SpaceId`], [`AddrSpace`], [`SpaceKind`], [`SpaceType`], the [`space_flags`] constants |
//! | [`space_manager`] | the `AddrSpaceManager`, `JoinRecord` and `TruncationTag` parts of `translate.hh/.cc` | [`AddrSpaceManager`], [`JoinRecord`], [`RegisterLookup`], [`AddressResolver`] |
//! | [`error`] | `error.hh` | [`CoreError`] |
//! | [`types`] | `type.hh/.cc` (core half) | [`TypeFactory`](types::TypeFactory), [`Datatype`](types::Datatype), [`TypeId`](types::TypeId), [`Metatype`](types::Metatype) |
//!
//! Design decisions for every ported C++ type are recorded in `docs/decompiler-shapes.md`.
//!
//! # Ownership model
//!
//! C++ `AddrSpace *` pointers become the `Copy` index [`SpaceId`]; the spaces themselves live in
//! one [`AddrSpaceManager`]. Anything that needs a property of a space (word size, endianness,
//! printing) takes the manager, or is a method on it. There is no `Rc`, `RefCell` or `dyn` on the
//! space types.

pub mod address;
pub mod error;
pub mod space;
pub mod space_manager;
pub mod types;

pub use address::{
    byte_swap, byte_swap_signed, calc_int_max, calc_int_min, calc_mask, calc_uint_max,
    count_leading_zeros, coveringmask, extend_signbit, leastsigbit_set, minimalmask,
    mostsigbit_set, pcode_left, pcode_right, popcount, sign_extend, sign_extend_sized,
    signbit_negative, uintb_negate, zero_extend, Address, BitRange, Range, RangeList,
    RangeProperties, SeqNum, VarnodeData, bit_transitions,
};
pub use error::{CoreError, CoreResult};
pub use space::{space_flags, AddrSpace, SpaceId, SpaceKind, SpaceType, SpacebaseRegister};
pub use space_manager::{
    AddrSpaceManager, AddressResolver, JoinRecord, NoRegisters, RegisterLookup, ResolvedAddress,
    TruncationTag,
};
