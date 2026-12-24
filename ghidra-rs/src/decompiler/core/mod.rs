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
//! | [`pcode_raw`] | `pcoderaw.hh/.cc` | [`PcodeOpRaw`] (the rest of `VarnodeData` is in [`address`]) |
//! | [`op_behavior`] | `opbehavior.hh/.cc` | [`OpBehavior`], [`EvaluationError`] |
//! | [`float_format`] | `float.hh/.cc` | [`FloatFormat`], [`FloatFormatSet`] |
//! | [`multiprecision`] | `multiprecision.hh/.cc` | 128-bit helpers on `[u64; 2]` |
//! | [`crc32`] | `crc32.hh/.cc` | [`crc_update`], [`CRC32_TAB`] |
//! | [`part_map`] | `partmap.hh` | [`PartMap`] |
//! | [`global_context`] | `globalcontext.hh/.cc` | [`ContextDatabase`], [`ContextInternal`], [`ContextCache`], [`TrackedContext`] |
//! | [`ir`] | `varnode.hh/.cc`, `cover.hh/.cc` | the IR id scaffolding ([`ir::VarnodeId`], [`ir::OpId`], [`ir::BlockId`]), [`ir::Varnode`], [`ir::VarnodeBank`], [`ir::Cover`] |
//! | [`range`] | `rangeutil.hh/.cc` | [`range::CircleRange`], [`range::ValueSet`], [`range::ValueSetSolver`] |
//! | [`load_image`] | `loadimage.hh/.cc` | [`LoadImage`], [`RawLoadImage`], [`DataUnavailError`] |
//! | [`types`] | `type.hh/.cc` (core half) | [`TypeFactory`](types::TypeFactory), [`Datatype`](types::Datatype), [`TypeId`](types::TypeId), [`Metatype`](types::Metatype) |
//! | [`database`] | `database.hh/.cc`, `rangemap.hh` | [`database::Database`] (the symbol table), [`database::Scope`], [`database::Symbol`], [`database::SymbolEntry`], [`database::RangeMap`] |
//! | [`fspec`] | `fspec.hh/.cc` (first half), `modelrules.hh/.cc` | [`fspec::ProtoModel`], [`fspec::ParamList`], [`fspec::ParamEntry`], [`fspec::ModelRule`] |
//! | [`emulate`] | `memstate.hh/.cc`, `emulate.hh/.cc`, `emulateutil.hh/.cc`, `EmulateFunction` of `jumptable.hh/.cc` | [`emulate::MemoryBank`], [`emulate::MemoryState`], [`emulate::Emulate`], [`emulate::EmulatePcodeOp`], [`emulate::EmulateFunction`] |
//! | [`typeop`] | `typeop.hh/.cc`, the IR half of `cast.cc` | [`TypeOp`], [`TypeOpTable`], [`TypeOpContext`] |
//! | [`load_image_xml`] | `loadimage_xml.hh/.cc` | [`load_image_xml::LoadImageXml`] |
//! | [`testing`] | `testfunction.hh/.cc` (parsing and matching) | [`testing::FunctionTestCollection`], [`testing::FunctionTestProperty`] |
//! | [`inject`] | `pcodeinject.hh/.cc`, `inject_ghidra.hh/.cc` | [`inject::PcodeInjectLibrary`], [`inject::InjectPayload`], [`inject::InjectContext`] |
//! | [`userop`] | `userop.hh/.cc` | [`userop::UserPcodeOp`], [`userop::UserOpManage`] |
//! | [`print`] | `prettyprint.hh/.cc` | [`print::Emit`], [`print::EmitNoMarkup`], [`print::EmitMarkup`], [`print::EmitPrettyPrint`] |
//! | [`comment`] | `comment.hh/.cc`, `comment_ghidra.hh/.cc` | [`comment::Comment`], [`comment::CommentDatabase`], [`comment::CommentSorter`] |
//! | [`string_manager`] | `stringmanage.hh/.cc` | [`string_manager::StringManager`] |
//! | [`action`] | `action.hh/.cc`, `buildDefaultGroups` and the structure of `universalAction` (`coreaction.cc`) | [`action::Action`], [`action::Rule`], [`action::ActionDatabase`] |
//! | [`blockaction`] | `blockaction.hh/.cc` (structuring) | [`blockaction::CollapseStructure`], [`blockaction::LoopBody`], [`blockaction::TraceDAG`] |
//! | [`jumptable`] | `jumptable.hh/.cc` (all but `EmulateFunction`/`LoadTable`) | [`jumptable::JumpTable`], [`jumptable::JumpModel`], [`jumptable::PathMeld`], [`jumptable::GuardRecord`] |
//! | [`arch`] | `architecture.hh/.cc`, `ghidra_arch`, `ghidra_translate`, `ghidra_context`, `loadimage_ghidra` | [`arch::DecompilerProgram`], [`arch::Architecture`], [`arch::ProgramDbDecompilerProgram`] |
//!
//! Design decisions for every ported C++ type are recorded in `docs/decompiler-shapes.md`.
//!
//! # Ownership model
//!
//! C++ `AddrSpace *` pointers become the `Copy` index [`SpaceId`]; the spaces themselves live in
//! one [`AddrSpaceManager`]. Anything that needs a property of a space (word size, endianness,
//! printing) takes the manager, or is a method on it. There is no `Rc`, `RefCell` or `dyn` on the
//! space types.

pub mod action;
pub mod actions;
pub mod address;
pub mod arch;
pub mod blockaction;
pub mod comment;
pub mod crc32;
pub mod database;
pub mod emulate;
pub mod error;
pub mod float_format;
pub mod flow;
pub mod fspec;
pub mod funcdata;
pub mod global_context;
pub mod heritage;
pub mod inject;
pub mod merge;
pub mod ir;
pub mod jumptable;
pub mod load_image;
pub mod load_image_xml;
pub mod stl_sort;
pub mod multiprecision;
pub mod op_behavior;
#[cfg(test)]
mod op_behavior_parity;
pub mod part_map;
pub mod pcode_raw;
pub mod print;
pub mod range;
pub mod rules;
pub mod space;
pub mod space_manager;
pub mod subflow;
pub mod string_manager;
pub mod typeop;
pub mod testing;
pub mod transform;
pub mod types;
pub mod userop;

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
    AddrSpaceManager, AddressResolver, JoinRecord, JoinState, NoRegisters, RegisterLookup, ResolvedAddress,
    TruncationTag,
};
pub use crc32::{crc_update, CRC32_TAB};
pub use database::{Database, EntryId, FuncId, Scope, ScopeId, Symbol, SymbolEntry, SymbolId};
pub use float_format::{FloatClass, FloatFormat, FloatFormatSet};
pub use global_context::{
    ContextBitRange, ContextCache, ContextDatabase, ContextInternal, TrackedContext, TrackedSet,
    tracked_value_in,
};
pub use load_image::{
    section_flags, DataUnavailError, LoadImage, LoadImageFunc, LoadImageSection, RawLoadImage,
};
pub use op_behavior::{EvalResult, EvaluationError, OpBehavior};
pub use part_map::PartMap;
pub use pcode_raw::PcodeOpRaw;
pub use typeop::{TypeOp, TypeOpContext, TypeOpTable};
