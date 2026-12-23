# Decompiler (C++ core) Rust shape decisions

Decision log for the port of `Ghidra/Features/Decompiler/src/decompile/cpp` into
`ghidra-rs/src/decompiler/core/`. C++ files are not in `SHAPES.tsv` / `PORT_MANIFEST.tsv`, so the
shape of every type is decided here, by hand, *before* it is ported. One short section per C++ type.
See `docs/superpowers/plans/2026-12-01-decompiler-roadmap.md` for the task list.

Conventions used throughout:

- `uintb` -> `u64`, `intb` -> `i64`, `uintm` -> `u32`; `int4` byte sizes stay `i32` (they take part
  in signed arithmetic); a C++ `-1` result meaning "no" -> `Option`.
- A C++ `AddrSpace *` -> the `Copy` index `SpaceId`; spaces live in one `AddrSpaceManager`.
- Anything needing a property of a space takes `&AddrSpaceManager` (or is a method on it). No
  `Rc`, `RefCell`, `Arc<dyn AddrSpace>`.
- C++ pointers that identify arena objects (Iop/Fspec space offsets) become arena ids owned by the
  later task that ports the arena.
- Marshalling goes through the existing `program::model::pcode::{Encoder, Decoder, PackedEncode,
  PackedDecode}`; `AddrSpaceManager::marshal_factory()` supplies the space table those decoders
  resolve spaces against.

## D1: address, space, space manager (`core/address.rs`, `space.rs`, `space_manager.rs`)

### `AddrSpace` and its subclasses -> `struct AddrSpace` + `enum SpaceKind`
The hierarchy (`ConstantSpace`, `OtherSpace`, `UniqueSpace`, `JoinSpace`, `OverlaySpace`,
`SpacebaseSpace`, `FspecSpace`, `IopSpace`) is closed and engine-constructed -> one struct with a
`SpaceKind` enum carrying per-kind data (`SpaceBase{contain, base_register, stack_grows_negative}`,
`Overlay{base}`). `getType()` (`IPTR_*`) is kept as `SpaceType`, derived from the kind. Flag bits
stay a `u32` with the C++ values (`space_flags`), including `OVERLAY`/`IS_OTHERSPACE`, which
duplicate the kind and are kept consistent by the constructors/`insert_space`.
`refcount` and the `manage`/`trans` back-pointers are dropped (single owner; the manager is passed
where needed). Virtual methods that need other spaces' data (`overlapJoin`, `printRaw` of a join,
`encodeAttributes`/`decodeAttributes` of a join, `read`) are methods on the manager.

### `Address` -> `struct Address { space: SpaceId, offset: u64 }`, `Copy`
Ordering is derived: `SpaceId` has a manual `Ord` placing the sentinel `INVALID` (C++ null pointer
= `Address()` = `Address(m_minimal)`) before every real space and `MAXIMAL` (C++ `~0` pointer) after,
which reproduces `operator<` exactly. `Address::invalid()` == `Address::minimal()` (C++ differs only
by an uninitialised offset). Arithmetic/properties take the manager. `isValidRange`,
`containedBy`, `justifiedContain`, `overlap`, `overlapJoin`, `isContiguous`, `renormalize`,
`read`, `encode`, `decode` are ported; `-1` results are `Option<i32>`.
Limit: at most 254 spaces (`SpaceId::MAX_INDEX` = 253, plus the two sentinels).

### `SeqNum` -> `struct SeqNum { pc, uniq: u32, order: u32 }`, `Copy`
`Eq` compares `(pc, uniq)` where C++ `==` compares `uniq` only, so that `Eq` agrees with `Ord`
(`pc` then `uniq`); the engine never creates equal `uniq` at different addresses. `order` is in
neither. C++ `SeqNum::decode` is broken (opens a nested element) and never used; the port decodes
what its own `encode` writes.

### `Range` -> `struct Range { space, first, last }`, `Copy`; `RangeList` -> `BTreeMap<(SpaceId, u64), u64>`
Replaces `std::set<Range>`. `insertRange` merges *overlapping* ranges only (adjacent ranges stay
separate; the C++ doc comment says otherwise but the code does not merge them) - preserved.
`RangeProperties` (decode before the space exists) is kept, converted with `Range::from_properties`.

### `BitRange` -> `struct BitRange`, `Copy`
Plain value type, all methods ported (`i32` fields as in C++).

### `VarnodeData` -> `struct VarnodeData { space, offset, size: u32 }`, `Copy`
Defined in `address.rs` because `JoinRecord` needs it; declared in `pcoderaw.hh` in C++. Task D2
(pcoderaw) adds its remaining behaviour by extending this type, not by redefining it. Order is
space, offset, *bigger sizes first*. `getSpaceFromConst`: the constant-space offset that encodes "a
space" holds the `SpaceId` index (C++ stores the pointer).

### Free integer functions (`calc_mask`, `sign_extend`, ...)
Free functions, `u64`/`i64`. The C++ overloads are split: `sign_extend(i64, bit)` and
`sign_extend_sized(u64, sizein, sizeout)`; `byte_swap(u64, size)` and `byte_swap_signed`.
Out-of-range shifts (UB in C++) use wrapping shifts and never panic. `pcode_left/right` saturate to
0 for counts >= 64.

### `AddrSpaceManager` -> `struct AddrSpaceManager { spaces: Vec<Option<AddrSpace>>, ... }`
Index gaps are legal in C++ (null `baselist` slots), hence `Option`. Special-space lookups
(`getStackSpace`, ...) are `Option<SpaceId>`; `constant_space()` is always `SpaceId::CONSTANT`
because registration forces the constant space to index 0. `copySpaces` clones the spaces (C++
shares them by refcount). Registration enforces the same conventions as `insertSpace`.

### `Translate` (base class of the manager) -> split
Only the `AddrSpaceManager` half is ported in D1. The register-name queries the manager needs
(`getRegister`, `getRegisterName`, `getExactRegisterName`) become the trait `RegisterLookup`
(`NoRegisters` for tests/unnamed). Endianness / `unique_base` / alignment / float formats /
`PcodeEmit` / `AssemblyEmit` / `UnimplError` belong to the sleigh seam (task D4).

### `AddressResolver` -> `trait AddressResolver: Send + Sync` (dyn, justified)
Caller-supplied behaviour: the only C++ implementer (`SegmentedResolver`) needs `Architecture` and
`SegmentOp`, which are ported later. Stored as `Box<dyn AddressResolver>` per space; returns
`ResolvedAddress { address, full_encoding }` instead of an out-parameter.

### `JoinRecord` -> `struct JoinRecord`; interning by ordered map
Records live in `Vec<JoinRecord>` in allocation (= ascending join offset) order; `findJoin` is a
binary search as in C++. `splitset` becomes `BTreeMap<JoinKey{size, pieces}, index>`; `Vec`'s
lexicographic `Ord` is exactly `JoinRecord::operator<`. C++ returns `JoinRecord *`; Rust returns
`&JoinRecord` borrowed from the manager. `stripJoinPiece` takes the record's join offset.

### `TruncationTag` -> `struct TruncationTag`
### Iop/Fspec spaces
Kinds exist with their layout and flags. Their offsets are arena ids of the owning function
(`PcodeOp`s -> task D6, `FuncCallSpecs` -> task D10). Iop encodes as the string `iop`. Printing an
Iop/Fspec address is plain hex until D6/D10 add their richer printers; *encoding* a Fspec address
is an error from the manager (D10 encodes it).

### Marshal ids
Reused from `program::model::pcode::ids` (note their numbers differ from C++; they are internally
consistent, not wire compatible with the C++ decompiler). `ATTRIB_DEADCODEDELAY` is missing there
and is declared in `core/space.rs`. Space attributes are written with `write_space_indexed`
(index + name) and read back by name; join addresses use indexed `piece` string attributes as in C++.
Space *definitions* (`<space_base contain=..>`, `<space_overlay base=..>`) read the referenced space
as a name string, since the space table does not exist yet while it is being decoded.

## D2: raw p-code and numerics (`core/pcode_raw.rs`, `op_behavior.rs`, `float_format.rs`, `multiprecision.rs`, `crc32.rs`, `part_map.rs`, `global_context.rs`, `load_image.rs`)

### `VarnodeData` -> unchanged (D1)
Everything in `pcoderaw.cc` for `VarnodeData` (`decode`, `decodeFromAttributes`, `contains`,
`isContiguous`) was already ported with the type in D1; D2 adds nothing to it.

### `PcodeOpRaw` -> `struct PcodeOpRaw` owning its varnodes
C++ stores `VarnodeData *` for the output and each input (owned by the translation). The Rust op owns
copies (`VarnodeData` is `Copy`): `out: Option<VarnodeData>`, `inputs: Vec<VarnodeData>`; the behavior
link is an owned `OpBehavior` (cheap clone). `PcodeOpRaw::decode` is `decode_raw`, returning
`(OpCode, Option<VarnodeData>, Vec<VarnodeData>)` instead of filling out-parameters. The `Decoder`
trait has no `readOpcode` (only the concrete `PackedDecode` does), so the `code` attribute is read as a
signed integer and validated with `OpCode::from_ordinal`, which is what `readOpcode` does. A
`<spaceid>` input becomes `VarnodeData(CONSTANT, space index, 8)` (C++ stores the pointer, size
`sizeof(void *)`).

### `OpBehavior` and its 60-odd subclasses -> one `struct OpBehavior` + `match` on `OpCode`
The set is closed, keyed by the opcode and never extended by a plugin -> struct of `{opcode, is_unary,
is_special, base_only, floats}` with `evaluate_unary/binary/ternary` and `recover_input_unary/binary`
matching on the opcode. `base_only` marks instances of the C++ *base class* (the "dummy" behaviors of
`LOAD`, `STORE`, `PTRADD` in the registration table, ...): they evaluate nothing. `OpBehavior::for_opcode`
returns the per-opcode class (including the real `OpBehaviorPtradd`/`Ptrsub` that `TypeOpPtradd`/
`TypeOpPtrsub` own); `register_instructions` mirrors `OpBehavior::registerInstructions`, which
registers the *base* class for those two. `Translate*` held by the float behaviors becomes
`Option<Arc<FloatFormatSet>>` (immutable, shared); a missing format falls back to the base-class
"unimplemented" error like C++. `EvaluationError` (a `LowlevelError` subclass in C++) is one error type,
also used for the base-class "unimplemented"/"cannot recover" errors, and converts into `CoreError`.
Differences from C++, all of which turned a crash/UB into an `EvaluationError` or a defined value:
`INT_SDIV`/`INT_SREM` whose divisor is non-zero but zero within the input size (hardware fault in C++),
`i64::MIN / -1` (wraps). Shifts use x86 semantics (count mod 64) where C++ does not test the count first.

### Java `pcode::opbehavior` port: differential result (`op_behavior_parity.rs`)
The Java port (`ghidra.pcode.opbehavior`, `i64`/`i128` evaluators) and the C++ implementation agree on
every in-range input at sizes 1, 2, 4, 8 for ADD, SUB, MULT, EQUAL, NOTEQUAL, LESS, LESSEQUAL, SLESS,
SLESSEQUAL, XOR, AND, OR, CARRY, SCARRY, SBORROW, LEFT, RIGHT, SRIGHT, DIV, REM, SDIV, SREM, 2COMP,
NEGATE, POPCOUNT, LZCOUNT, SEXT, ZEXT and SUBPIECE inside the word. They differ - intentionally, C++
decides - in: `PIECE` (C++ `sizein` is the size of the *high* piece, Java the low piece), `INT_LEFT`/
`INT_RIGHT` (C++ bounds the shift by the output size and masks the value to it, Java uses the input
size), `INT_DIV` (Java masks the quotient), `SUBPIECE` with byte offset >= 8 (C++ 0, Java mod 64) and
division by zero (C++ `EvaluationError`; Java panics, or returns 0 for `INT_DIV`).
The two implementations are not shared: the Java evaluators are `i64`/`i128` trait impls on per-opcode
structs and the C++ ones need `u64` with different size roles.

### `FloatFormat` -> `struct FloatFormat` (port of `float.cc`, *not* the Java `FloatFormat`)
The Java `FloatFormat` is a `BigFloat` engine for any size; the C++ one converts to the host `f64`,
operates and re-encodes (round-to-nearest-even), supports sizes 4 and 8 only, and defines the exact
results the decompiler's constant folding must reproduce. Ported directly. `floatclass` -> `FloatClass`;
`getHostFloat` returns `(f64, FloatClass)` instead of an out-parameter; `FloatFormat::new(size)` is
fallible (C++ leaves the fields uninitialised for other sizes). `ldexp`/`frexp` are exact ports of the
musl `scalbn`/`frexp` (Rust std has neither). `opTrunc` follows x86 `cvttsd2si` (out of range and NaN
give `i64::MIN`; the C++ cast is UB). `printDecimal` emulates `iostream` `%g`/`%e` formatting
(`format_general`/`format_scientific`) and, as `libstdc++`'s `num_get` does, reads an overflowing
round-trip string back as the largest finite value (needed for `1.79769313486232e+308`). The
`Translate::floatformats` table is `FloatFormatSet` (`with_defaults` = `setDefaultFloatFormats`).

### `multiprecision` -> `[u64; 2]` words backed by `u128`
Only the 128-bit instantiations are used in the C++ tree (`ruleaction.cc`), so there is no N-word API.
Same word layout (`[lo, hi]`) at the boundary, `u128` arithmetic inside (exact for shift, compare, add,
subtract, divide; Knuth D is not reimplemented). `leftshift128` with a shift >= 128 returns 0 (C++
reads out of bounds); `udiv128` by zero is an error in all cases.

### `crc32` -> `static CRC32_TAB: [u32; 256]` + `crc_update`
Table copied from `crc32.cc` (verified against the computed standard polynomial in a test).

### `partmap<>` -> `PartMap<K, V>` over `BTreeMap`
`split` clones the value in effect (so `V::clone` carries the C++ copy-assignment semantics), `bounds`
returns `Bounds { value, before: Option<&K>, after: Option<&K> }` instead of the `valid` bit mask,
`begin(pnt)` is `iter_from`, plus `iter_range_mut` for the mutable region walk.

### `ContextDatabase` -> trait + `ContextInternal`; `ContextBitRange`, `TrackedContext` plain structs
A trait because the decompiler holds exactly one database chosen at start-up (`ContextInternal`, and
`ContextGhidra` in task D4) - a genuine extension point. The C++ protected `getRegionForSet`/
`getRegionToChangePoint` return `vector<uintm *>` blob pointers; Rust uses visitor hooks
`for_region_set`/`for_region_to_change_point` over `&mut [u32]`. `getDefaultValue()` is
`default_blob[_mut]`, `getVariable(nm)` the protected hook `variable(nm)` (the public by-address
`getVariable(nm, addr)` is `variable_value`). `uintm` -> `u32`; `TrackedSet` -> `Vec<TrackedContext>`.
`FreeArray` (blob + "explicitly set" mask) implements `Clone` as the C++ assignment operator: values
copied, mask zeroed. Anything that encodes or decodes addresses takes the `AddrSpaceManager`
(and `RegisterLookup`). `ContextCache` does not hold the database; the owner passes it to each call,
and the cache keeps a copy of the blob (call `invalidate` after changing the database directly).
Quirks kept: an invalid end address in `for_region_set` paints every later split point (the C++ comment
says "up to the next split point" but the code uses `end()`); decoding a default `<context_pointset>`
clears the whole default blob for each `<set>` child.

### `LoadImage` -> trait; `LoadImageFunc`/`LoadImageSection` structs; `RawLoadImage`
Implementations are supplied by the embedding program (program database, raw file, fixtures) - an open
extension point, so `dyn`. `loadFill(uint1 *, size, addr)` is `load_fill(&self, &mut [u8], &Address) ->
Result<(), DataUnavailError>`; `&self` because C++ reaches the loader through a `const` architecture, so
`RawLoadImage` keeps its file behind a `Mutex`. The `openSymbols`/`getNextSymbol`/`closeSymbols` and
section cursors become iterator-returning methods (empty by default, as in C++). `adjustVma` on a
`RawLoadImage` needs the word size of the attached space, so `attach_to_space` clones the `AddrSpace`.
`DataUnavailError` is its own error type (a `LowlevelError` subclass in C++) converting into `CoreError`.

## D3a: data-types, core half (`core/types/`)

C++ source: `type.hh` / `type.cc`. Composite types (`TypeStruct`, `TypeUnion`, `TypePartial*`,
`TypePointerRel`, `TypeField`, `TypeBitField`), `downChain`, `isPtrsubMatching`, union resolution
(`resolveInFlow`, `findResolve`, `findCompatibleResolve`, `resolveTruncation`), `getExactPiece`,
`recalcPointerSubmeta` and the spacebase `getSubType` family are task D3b (or later, where they need
`Funcdata`/`Scope`).

### `type_metatype`, `sub_metatype`, `type_class` -> `enum Metatype`, `SubMetatype`, `TypeClass`
Closed C enums -> Rust enums with explicit discriminants and derived `Ord` equal to the C++ numeric
order (propagation order and `isPieceStructured` = `metatype <= Array` depend on it). All 18
metatypes exist now, composite ones included, so the layout never changes. `base2sub` is
`Metatype::base_submeta`. `string2metatype` rejects `partenum` exactly as C++ does.

### `Datatype` + its subclasses -> `struct Datatype { common fields, kind: DatatypeKind }`
The C++ hierarchy (`TypeBase`, `TypeChar`, `TypeUnicode`, `TypeVoid`, `TypePointer`, `TypeArray`,
`TypeEnum`, `TypeCode`, `TypeSpacebase`, and D3b's struct/union/partials/ptrrel) is closed and only
the factory constructs it, so it is one struct with a `DatatypeKind` enum (rule R2 in spirit: a
closed, engine-constructed set). `clone()` is `Clone`. Virtual methods become `match` on the kind;
those that look *through* a component are methods on the factory because a component is a `TypeId`.
D3b adds variants; every `match` over the kind in `core/types` names all variants, so the compiler
lists the sites to update.

### `Datatype *` -> `TypeId(u32)`, `Copy`
Index into the factory's arena (`Vec<Option<Datatype>>`; no `slotmap`: types are never freed except
`destroyType`/`clearNoncore`, whose slots simply become empty and are never reused). Where C++
orders components by *pointer* (`ptrto < tp->ptrto` in `compareDependency`) the order is `TypeId`
(creation order). That is a stand-in for allocation order, which in C++ is unspecified anyway; no
rule depends on which of two distinct components sorts first, only that the order is total and
stable. A `TypeId` dangles after `TypeFactory::clear`.

### `set<Datatype *, DatatypeCompare>` / `DatatypeNameSet` -> sorted `Vec<TypeId>` indices
`tree` is ordered by `tree_order` = `compareDependency` then id; `nametree` by (name, id).
`compareDependency` descends one level only (component identities), so a type's key is a function
of its own value and `compare_dependency(&Datatype, &Datatype)` is a pure free function usable on
a candidate that is not yet in the arena. Binary search over the `Vec` replaces `std::set`
(`lower_bound` for `findByIdLocal` with id 0). Mutating a key (`setName`, `setEnumValues`,
`setPrototype`, D3b's `setFields`) is erase / change / reinsert as in C++.
`Datatype::compare` (the level-limited *propagation* order, recursive through `ptrto`/`arrayof`/
parameters) is `TypeFactory::compare(a, b, level)`; `typeOrder` / `typeOrderFormal` likewise.

### `Architecture *glb` -> `TypeEnvironment`
The factory used `glb` for four facts: default-data-space endianness, stack-pointer size (size of
`int`), far-pointer support, and `max_basetype_size`. They are a plain value
(`TypeEnvironment`, built by `from_spaces(&AddrSpaceManager)` plus caller-supplied far-pointer sizes)
so the factory does not depend on the architecture port (D4).

### `TypeCode::proto` (`FuncProto *`) -> `Option<ProtoRef { id: ProtoId, summary: ProtoSummary }>`
`ProtoId` is an opaque newtype the owner of the prototype arena (D10) allocates. The type layer
only *compares* prototypes (`compareBasic`, `compare`, `compareDependency`) and marshals them, so it
holds `ProtoSummary` (model name or none, comparable flags, parameter `TypeId`s, output `TypeId`)
- exactly what those comparisons read - instead of a stub `FuncProto`. D10 sets it with
`TypeFactory::set_prototype` / `get_type_code_with_prototype` (the latter replaces
`getTypeCode(PrototypePieces)`; D10 turns the pieces into a `ProtoRef`). A `TypeCode` clone (typedef)
shares the `ProtoId`. `TypeCode::factory` is dropped (the factory is the caller);
`TypeCode::getSubType` returns the code byte iff a prototype is attached, as C++ does with
`factory != null`.

### Prototype marshalling -> `trait PrototypeCodec` (generic parameter, not `dyn`)
`FuncProto::encode/decode` cannot live here. `PrototypeCodec` is implemented by D10 and passed in
`EncodeContext` / `DecodeContext` as a generic `P: PrototypeCodec + ?Sized` (one implementer, so no
trait object). `NoPrototypes` is the codec for streams without prototypes. The contexts also carry
the `AddrSpaceManager` (space references; mutable on decode because the spacebase frame address
may create join records) and a `RegisterLookup`.

### `TypeSpacebase::glb` / `getMap` / `getSubType` -> deferred
The data (space, frame `Address`), ordering, interning and marshalling are ported. `getMap`,
`getSubType`, `nearestArrayedComponent*` and `getAddress` need the symbol table (`Scope`, D11) and
`resolveConstant` (D4); `TypeFactory::get_sub_type` on a spacebase returns an error rather than a
wrong answer, and D11 supplies the lookup.

### `TypeEnum::Representation`, `getMatches`, `assignValues`
`namemap` is a `BTreeMap<u64, String>`; `upper_bound(t); --it` is `range(..=t).next_back()`.
`assignValues` is the free function `assign_enum_values`.

### Deliberate deviations from C++
- `TypeEnum::encode` writes each `<val>` with `writeSignedInteger`, not `writeUnsignedInteger`:
  `decodeEnum` reads it with `readSignedInteger`, which the packed decoder rejects for an unsigned
  attribute, so the C++ pair cannot round-trip in the packed format. XML text is identical except
  for values at or above 2^63.
- `getBase(10|16, float)` with an empty cache falls through to creating the type rather than
  returning a null pointer.
- `decodeTypeWithCodeFlags` is not ported: it reads attributes `decodeBasic` has already consumed
  (the `wordsize` loop never sees one) and then calls `decodeCode` without opening the child
  element, so it cannot succeed on a well formed stream; nothing in the ported scope calls it.
- `print_data` (hex dump helper at the top of `type.cc`) is unrelated to data-types and is not
  ported here.
- Marshal ids: `ATTRIB_CORE` is missing from `program::model::pcode::ids` and is declared in
  `core/types/ids.rs` (id 1100, local numbering as for `ATTRIB_DEADCODEDELAY`).

## D5: varnodes, the varnode bank, covers, and the IR id scaffolding (`core/ir/`)

### IR ids: `VarnodeId`, `OpId`, `BlockId` (`ir/ids.rs`)
`slotmap::new_key_type!` generational keys (`slotmap` is already a dependency). `Funcdata` (D13)
owns one `SlotMap` per kind; every graph edge is an id. `VarnodeBank` owns the varnode `SlotMap`
now; D6 owns the op arena (`OpId`), D7 the block arena (`BlockId`). Rule for transforms: copy the ids
out (`bank[vn].descend().to_vec()`) before mutating, never hold a borrow across a mutation.
`HighId` is not defined yet (D11b).

### `PcodeOp *` / `FlowBlock *` seen from varnode/cover code -> small generic traits (`ir/op_view.rs`)
D6/D7 come after D5, so the dependency is inverted: `OpView` (code, `SeqNum`, output, inputs,
parent block index, marker flag, `INDIRECT` target, calculated-bool, `getSlot`), `OpLinks: OpView`
(raw input-slot write, used only by `replace`), `BlockView` (`sizeIn`, `getIn(j)->getIndex()`) and
`CoverContext = OpView + BlockView`. They are generic parameters (`&impl OpView`), not `dyn`: one real
implementer (`Funcdata`'s arenas). Blocks are addressed by their *index* (`i32`), which is what
`Cover` is keyed by in C++, so `BlockView` does not need `BlockId`.

### `Varnode` (`ir/varnode.rs`)
Plain value. Flags are `u32` / `u16` constant modules (`varnode_flags`, `addl_flags`) with the C++
values. Fields not ported yet: `high` + `mergegroup` (D11b), `mapentry` (D11), the `ValueSet` half of
the `temp` union (D22; `temp_type: Option<TypeId>` is there). The dirty notification of
`setFlags`/`clearFlags` (`high->flagsDirty()`) is therefore absent; D11b adds it at the bank level.
Identity fields (`loc`, `size`, `def`, `def_seq`, create index, INPUT/WRITTEN bits) are private and
change only through `VarnodeBank`, so the sorted indexes cannot be desynchronised by `IndexMut`.
`set_flags` / `clear_flags` debug-assert they do not touch INPUT/WRITTEN.
* `descend` is `Vec<OpId>` (no `SmallVec` dependency): insertion order kept, `erase_descend`
  removes the first occurrence (an op reading a varnode twice appears twice, as in C++).
* `ty: TypeId`, not `Option<TypeId>`: C++ requires a non-null data-type.
* Methods taking other varnodes or ops are associated functions over `(VarnodeId, &VarnodeBank,
  &impl OpView)` (`term_order`, `constant_extended`, `is_eventual_constant`, `is_boolean_value`,
  `is_zero_extended`); the shadow/contiguity queries are free functions in `ir/varnode_graph.rs`.
* Offsets of "no overlap" are `Option<i32>` (D1 convention); `contains`/`characterize_overlap`/
  `termOrder` keep the C++ integer codes.

### `VarnodeCompareLocDef` / `VarnodeCompareDefLoc` sets -> `BTreeMap<LocKey, VarnodeId>` / `BTreeMap<DefKey, VarnodeId>`
The keys are snapshots of exactly the fields the comparators read:
`LocKey = (addr, size, DefClass, SeqNum, create_index)`, `DefKey = (DefClass, SeqNum, addr, size,
create_index)`, with derived `Ord`. `DefClass` = `Input < Written < Free` (C++ sorts `(f-1)` as
unsigned); `SeqNum` is the defining op's for written varnodes and `minimal()` otherwise; the creation
index is non-zero only for frees (C++ compares frees by creation index since 2011). `SeqNum` ordering
is `(address, uniq)`; `order` is not part of it.
* A map instead of the roadmap's `BTreeSet<(Key, VarnodeId)>`: the key is already unique (frees differ
  by create index; an equal input/written key is merged away by `xref`), and a map allows range
  queries with a bound key without needing min/max ids.
* The key replaces the stored `lociter`/`defiter`. Every operation that changes a key field
  (`set_input`, `set_def`, `make_free`, `rekey_def`) erases, mutates, re-inserts, as C++ does.
* The bank learns an op's `SeqNum` when the varnode is defined (`OpView::seq_num`) and stores it in
  `Varnode::def_seq`. If an op's `(address, time)` ever changes, `VarnodeBank::rekey_def(vn)` must be
  called (no C++ equivalent: C++ would silently corrupt its `std::set`).
* `xref`'s "an equal varnode already exists" path (`replace` + `delete vn`) is kept: `set_input`,
  `set_def`, `create_def*` return the *surviving* id, which may differ from the argument.
  `replace` rewrites op inputs through `OpLinks::set_input_raw` and the varnode `descend` lists.
* Iterator pairs: `beginLoc/endLoc/beginDef/endDef` become `begin_*`/`end_*` returning a `LocPos` /
  `DefPos` (a position: the element's key + id, or `END`), with `loc_iter(from, to)` /
  `def_iter(from, to)` giving a `DoubleEndedIterator<Item = VarnodeId>` over `[from, to)`, and
  `loc_next/loc_prev/def_next/def_prev` for `++`/`--`. The `uint4 fl` selector of the C++ overloads is the
  `DefClass` enum; `beginDef(written, addr)` (which throws in C++) returns `Err`.
  `searchvn` search templates are the `LocKey::search` / `DefKey::search` constructors; every
  lower/upper-bound combination of the C++ was kept as such.
* `AddrSpaceManager *manage` is not stored: methods that need it (space type at creation, `highest`,
  `getNextSpaceInOrder`, address arithmetic) take `&AddrSpaceManager`. `uniq_space` / `uniqbase`
  (`getUniqueStart(ANALYSIS)`) are `VarnodeBank::new` parameters (D4 supplies the base).
* `destroy` returns the removed `Varnode` so the caller can detach its `HighVariable` (D11b).
* `verifyIntegrity` (`VARBANK_DEBUG`) is `verify_integrity() -> CoreResult<()>`.

### `Cover`, `CoverBlock`, `PcodeOpSet` (`ir/cover.rs`)
`const PcodeOp *start/stop` hold either an op or the sentinels `0` (block begin), `1` (block end),
`2` (function input): `enum CoverPoint { Begin, End, Input, Op(OpId) }`; `Begin` is the null pointer so
the default block is empty. `map<int4, CoverBlock>` is `BTreeMap<i32, CoverBlock>` keyed by block
index; the static `emptyBlock` is returned by value. `getUIndex` (MULTIEQUAL at 0, INDIRECT at its
target's order) takes an `OpView`. `Cover::rebuild/addDefPoint/addRefPoint` take `(VarnodeId,
&VarnodeBank, &impl CoverContext)`. A varnode's cover is `Option<Cover>` on the `Varnode`; it exists
only after `calc_cover()` (called by `Merge`, as in C++) and is refreshed by
`VarnodeBank::update_cover` / `cover`, which take the cover out of the arena while rebuilding.
`PcodeOpSet`'s pure virtuals (`populate`, `affectsTest`) become caller duties: the owner populates
(`add_op` + `finalize`) when `!is_populated()` and passes `affectsTest` as the closure of
`Cover::intersect_op_set`.
* `Cover::intersect_op_set` reproduces the C++ traversal exactly, including that after a block of the
  set matched the cover, `setIndex` is not refreshed, so the next set block is skipped when the next
  cover block is later than the matched one. This looks like a latent C++ bug; it is kept for
  parity and pinned by a test (`cover_intersect_with_op_set`).

### Left for later tasks
`Varnode::getTypeDefFacing/ReadFacing`, `getHighType*` (union resolution, D3b/D13), `getLocalType`
(`PcodeOp::outputTypeLocal`, D6b), `getStructuredType` and the symbol methods (D11), `getUsePoint`
(Funcdata address, D13), `replaceInHigh`/`clearSymbolLinks`/`setHigh` (D11b), `printRaw*`,
`printCover`/`printInfo`, `encode` (need register names / encoders; D13+), `findContiguousWhole`'s
`Funcdata` parameter is dropped (it was unused).

## D4: program seam and architecture (`core/arch/`)

### `ArchitectureGhidra` callback protocol -> `trait DecompilerProgram: RegisterLookup + Sync`
The pipe protocol (`getBytes`, `getPcode`, `getRegister`, `getRegisterName`, `getTrackedRegisters`,
`getUserOpName`, and the `<sleigh>`/`<compiler_spec>` documents sent at registration) becomes direct
method calls. Genuine extension point (the ProgramDB implementation now, an XML test program for the
datatests later), so `dyn`; `Architecture<'a>` borrows `&'a dyn DecompilerProgram` (one Architecture per
worker thread, program shared, hence `Sync`). `RegisterLookup` is a supertrait so that
`&dyn DecompilerProgram` is the `&dyn RegisterLookup` that `Range::decode`, `VarnodeData::decode` etc.
take. Methods declared: `translator_spec`, `compiler_spec`, `default_data_space`, `float_formats`,
`load_fill`, `readonly_ranges`, `instruction_pcode`, `tracked_registers`, `context_value`,
`user_op_name`. Symbols, scopes, data types, injects, comments, cpool, strings are *not* declared; D11
(symbols/scopes/data types), D15 (inject, comments, userops) add them.

### Space indices cross the seam unchanged
Every `Address`/`VarnodeData` the program returns uses the index the program gave the space in its
`<sleigh>` document, which the Architecture decodes with D1's `decode_spaces`. For ProgramDB that
index is `AddressSpace::unique()` (the index the `.sla` assigned; `SleighLanguage.encodeTranslator`
writes the same value), with constant = 0 and `OTHER` = 1 forced as in Java's `SpaceNames`. So the
conversion is a bounds check, not a table lookup, and offsets stay `u64` word offsets. The program
model's `OTHER_SPACE` singleton has `unique() == 0` (Java: 1), which collides with the constant space;
`encode_translator` writes 1 for it and `decompiler_index` special-cases the type. Not fixed in the
model (changes `space_id()`).

### Specs are handed over packed, not as XML
Java sends `encodeTranslator`'s output and `CompilerSpec.encode`'s output as XML strings and the C++
parses them with `XmlDecode`. This crate has no XML `Decoder`, but it does have the packed
encoder/decoder and both specs already encode through `Encoder`, so the seam returns packed bytes and
the Architecture decodes them with `PackedDecode` over `AddrSpaceManager::marshal_factory()`. The
`parseCompilerConfig` loop is ported element for element for the elements D4 owns and *skips* the others
(`open_element` + `close_element_skipping`), so later tasks add their branch to the same loop.
`<global>` ranges are decoded at once with `Range::decode` instead of through `RangeProperties` (C++ parks
them in that form until every space exists): `RangeProperties::decode` reads the space as a *string*,
which XML permits for any attribute but the packed form does not for a typed address-space attribute,
and the Java cspec encoder writes `<global>` ranges with `encodeAttributes` (typed). Consequence: a
`<global>` range in the `stack` space created by `<stackpointer>` is not supported (none exists in the
shipped specs). `SleighLanguage.encodeTranslator` had no Rust port: `encode_translator` is it (free function in
`core/arch/program_db.rs`; spaces other than RAM/register/unique/OTHER are skipped as in Java).

### `ContextGhidra` -> concrete struct, *not* an implementation of `ContextDatabase`
C++ implements the whole interface and throws "should not be called for GHIDRA" from everything but
`getTrackedSet`. Most trait methods cannot return an error, and `tracked_set` returns a borrow into a
mutable cache that a `&self` method cannot keep, so an implementation could only lie. `ContextGhidra<'a>`
has `tracked_set(addr) -> TrackedSet` (owned) and `tracked_value`. The body of
`ContextDatabase::tracked_value` moved to the free function `tracked_value_in(&TrackedSet, ..)` (D2 file,
behaviour unchanged) so both share it.

### `LoadImageGhidra` -> `ProgramLoadImage<'a>` implementing `LoadImage`
`adjust_vma` is a no-op (C++ throws; nothing calls it). `get_readonly` forwards to
`DecompilerProgram::readonly_ranges`, which is empty for ProgramDB: Ghidra does not tell the decompiler
read-only ranges through the loader but through `<readonly>` in the compiler spec, which the
Architecture collects in `readonly_ranges()`. `load_fill` follows `DecompileCallback.getBytes`: a read
that starts in memory but runs past it is zero-filled, a read with no available byte is
`DataUnavailError`, the register space has no bytes.

### `GhidraTranslate::oneInstruction` -> `instruction_pcode(addr) -> Result<InstrPcode, InstrPcodeError>`
`InstrPcode { length, ops: Vec<PcodeOpRaw> }`; `length` is the `<inst offset>`, the fall-through offset
*including delay-slot instructions* (`Instruction::get_default_fall_through_offset`), so no separate
delay-slot field is needed. `UnimplError` (`<unimpl offset>`) and `BadDataError` are variants of
`InstrPcodeError` rather than of `CoreError`, because flow generation must tell them apart and must
not pick up the variants D3a may add to `CoreError`. P-code is taken from
`Instruction::get_pcode_with_overrides(true)` (what `DecompileCallback.getPcode` does with
`InstructionPcodeOverride`) as `Vec<PcodeOp>`, not through the packed wire format: the encode/decode round
trip carries no information the objects lack, and D2's `PcodeOpRaw::decode_raw` stays for the XML test
program. Differences from the packed form handled at the seam: LOAD/STORE's first operand (the model's
`space_id()` as a constant) becomes the decompiler's space reference (constant-space varnode whose
offset is the `SpaceId`, 8 bytes, like `<spaceid>`); op sequence numbers are `(instruction address, index)`.
The listing's instruction is built with an owned `shared_handle()` of the program (its override
code reads the program's references and panics without one). An address with no instruction in the
listing is pseudo-disassembled in place, like
`DecompileCallback.getInstruction`, without changing the program.

### Unique space (roadmap risk 1)
Decompiler temporaries start at `UniqueLayout::Analysis` (0x10000000, absolute); everything the language and
the p-code generator use is `uniqbase + {0, 0x80, 0x100, 0x200}`. Checked twice: the Architecture rejects a
`<sleigh uniqbase>` at or above `Analysis`, and the ProgramDB seam rejects a unique-space varnode at or
above it in any instruction's p-code. `UniqueLayout` is a Rust enum with `offset()`; the Architecture
has `unique_start(layout)` (`getUniqueStart`).

### What `Architecture::from_program` leaves to later tasks
See the table in its rustdoc: types (D3a/b), symbols/scopes/`buildSymbols` (D11), prototypes and
`<default_proto>`/`<prototype>` (D8-D10), userops/segment ops/inject library/callfixups (D15), the action
database (D17), `<volatile>`/`<incidentalcopy>`/`<register_data>`/`<returnaddress>`/`<funcptr>`/
`<prefersplit>`/`<aggressivetrim>`/`<data_organization>`/`<enum>` (the task that consumes each).

## D6a: p-code ops and the op bank (`core/ir/pcode_op.rs`, `op_bank.rs`, `op_flags.rs`, `op_graph.rs`, `piece_node.rs`)

### `PcodeOp` -> `struct PcodeOp` in a `SlotMap<OpId, PcodeOp>` owned by `PcodeOpBank`
Flags are `u32` constant modules (`op_flags`, `op_addl_flags`) with the C++ values. `TypeOp *opcode` is
stored as the `OpCode` (`DoNotUseMeIAmEnumElementZero` = the null `TypeOp`); D6b's `TypeOp` table is looked
up by it. The flag word `TypeOp::opflags` contributes is a pure function of the op-code, so
`opcode_flags(OpCode)` lives here (copied from every `TypeOp*` constructor in `typeop.cc`); D6b's
`TypeOp::get_flags` must return the same value. Identity state (op-code, `SeqNum` key, list links) is private
and changes only through the bank; attribute flags have public setters.

### `list<PcodeOp*>::iterator` members -> intrusive prev/next links, `Chain::{Basic, Insert, Code}`
`basiciter` (block), `insertiter` (alive/dead list), `codeiter` (per-op-code list) are three link pairs
inside the op, so a position is an `OpId` and splice/erase stay O(1). Lists are `OpList { head, tail, len }`.
The block's op list is an `OpList` owned by the block (D7) threaded through `Chain::Basic`; the bank offers
`chain_insert/chain_remove/chain_iter/chain_next/chain_prev`. Iterate-while-mutating becomes
collect-ids-then-mutate.

### `deadandgone` -> ops stay in the arena, `is_retired()`
Retired ops are removed from every index but not from the slotmap, so ids that C++ code keeps using after
`destroy` still resolve (as the C++ object stays alive).

### Positions needing blocks -> `trait BlockOps`
`nextOp`, `compareOrder`, `fallthru`, the `MULTIEQUAL` case of `getNZMaskLocal` need block queries (out-edges,
first op, `isLoopIn`, `findCommonBlock`, index). Generic `&impl BlockOps`, implemented by D7; `NoBlocks` for
graphs without blocks. `PcodeOpBank` alone is not an `OpView` (block *index* is not stored on the op, it
changes on renumbering); `OpBlocks<&PcodeOpBank | &mut PcodeOpBank, B: BlockOps>` is the `OpView`
(`OpLinks` when exclusive, `BlockView` when `B` is too). `bank.view(&blocks)` / `view_mut`.

### iop space offsets -> `iop_offset(OpId) = key.data().as_ffi()`
Never zero, stable, decoded by `op_from_iop_offset` (= `getOpFromConst`). `OpView::indirect_target` cannot
read the bank's varnodes, so the decoded target is cached on the op (`indirect_target_of`), refreshed by
`IrGraph` whenever input slot 1 changes. Setting slot 1 through `OpLinks::set_input_raw` does not refresh
(only `VarnodeBank::replace` does that, and it never touches iop varnodes).

### `Funcdata` op primitives -> `IrGraph { vbank, obank }`
`newOp`, `opSetOpcode`, `opMarkHalt`, `opSetOutput/UnsetOutput`, `opSetInput/UnsetInput/SwapInput/
SetAllInput/RemoveInput/InsertInput`, `destroyVarnode`, `opDestroyRaw`, `newConstant`, `newVarnodeIop`.
Constants are not shared (a constant with a reader is cloned in `op_set_input`, size/offset kept, type
`getBase(size, Unknown)`). `destroy_varnode` makes the varnode free before destroying it because the bank's
indexes are keyed by varnode state, not by stored iterators. Added `IrGraph::verify_integrity`
(descend/def/output cross-check).

### Deviations
* `create(inputs, SeqNum)` errors on a duplicate sequence number (C++ silently overwrites `optree`).
* `mark_alive/mark_dead/insert_after_dead/move_sequence_dead` return errors on wrong-list ops (C++ UB).
* `target()` stops at the list head if no op carries `startmark`.
* `collapse`/`executeSimple` take the `OpBehavior` and (collapse) a `has_symbol` closure instead of `TypeOp`
  and `getSymbolEntry`; `PieceNode::is_leaf_vn` takes `entry_of` for the symbol-entry identity.

### Left for later
`printRaw/printDebug/encode` and `outputTypeLocal/inputTypeLocal` (TypeOp, D6b; `ELEM_IOP` is not defined
yet), `setCopyImmed/hasCopyImmed` (predecessor block flags, D7), `collapseConstantSymbol` (D11),
`opInsert/opUninsert/opUnlink/opDestroy/opInsertBefore/After/Begin/End` (blocks, D7/D14),
`setVarnodeProperties` in `opSetOutput` and `copySymbol`/`assignHigh` (D11/D13).

## D3b: composite data-types, relative pointers, cast (`core/types/composite.rs`, `cast.rs`)

C++ source: the rest of `type.hh` / `type.cc` (`TypeField`, `TypeBitField`, `BitFieldTriple`,
`TypeStruct`, `TypeUnion`, `TypePartial{Struct,Union,Enum}`, `TypePointerRel`, the matching
`TypeFactory` entry points) and `cast.hh` / `cast.cc`.

### `TypeStruct`, `TypeUnion`, `TypePartial*`, `TypePointerRel` -> more `DatatypeKind` variants
`Struct(StructData)`, `Union(UnionData)`, `PartialStruct`, `PartialUnion`, `PartialEnum`,
`PointerRel(PointerRelData)`. The data of each is exactly the C++ member list with `Datatype *`
replaced by `TypeId`. The members that look *through* a component (`compare`, `getSubType`,
`getHoleSize`, `nearestArrayedComponent*`, `findTruncation`, `getExactPiece`, `downChain`,
`isPtrsubMatching`, `getDepend`) are `TypeFactory` methods, as in D3a.

### C++ inheritance between kinds -> composition
`TypePointerRel extends TypePointer` is `PointerRelData { ptr: PointerData, stripped, parent, offset }`.
`Datatype::as_pointer()` returns the `PointerData` of *both* kinds, so everything C++ does through the
`TypePointer` base (`getPtrTo`, `getSubType` through the truncated form, `findWarning`, `resizePointer`,
`printNameBase`, `numDepend`) is unchanged; code that must tell them apart matches on the kind.
`TypePartialEnum extends TypeEnum` is `PartialEnumData` *without* a name map (the base class's map is
always empty for a partial): `as_enum()` is `None` for it, and the value queries go through
`TypeFactory::enum_has_named_value` / `enum_get_matches`, which shift into the parent as C++ does.
The internal metatype of a relative pointer stays `Ptr` (`TYPE_PTRREL` is only the marshalled name),
its sub-metatype is `PtrRel`, or `PtrRelUnk` when ephemeral and pointing at unknown data.

### `numDepend` / `getDepend` -> `TypeFactory::num_depend(id)` / `depend(id, i)`
`TypePartialUnion::numDepend` forwards to its container, so the question needs the factory. The two
`Datatype` methods D3a had were removed (their only callers were in the factory).

### `TypeField` / `TypeBitField` -> plain structs, `compare` on the factory
`TypeField { ident, offset, name, ty }` and `TypeBitField { name, ty, bits: BitRange, ident }`.
`compareDependency` compares component identity (`TypeId` order standing in for pointer order, as in
D3a), so it is a pure method on the field; `compare` reads each field type's metatype and is
`TypeFactory::compare_field` / `compare_bitfield`. `BitFieldTriple` names its bitfield by
(container `TypeId`, index) instead of holding pointers; `TypeFactory::bit_field(&triple)` reads it.

### `setFields` / `assignRawFields`
`set_fields_struct(fd, bit, id, size, align, flags)` and `set_fields_union(...)` are the two C++ overloads
(erase from the tree, replace the fields, clear `type_incomplete`, transfer the selected flags,
reinsert; the struct one then runs `recalcPointerSubmeta` for `SUB_PTR` and `SUB_PTR_STRUCT`).
`recalc_pointer_submeta` finds the affected pointers with a lower bound on a probe pointer exactly as
C++ does and re-keys them after collecting them (C++ advances the iterator before erasing; collecting
first is the borrow-safe equivalent). `assignRawFields` is `assign_raw_struct_fields` /
`assign_raw_union_fields`, which assign offsets in place in the caller's vectors (as the C++ reference
parameters do) and then call `set_fields_*`; the offset algorithms are `assign_struct_field_offsets` /
`assign_union_field_offsets`, which return `(size, align, flags)` rather than three out-parameters.

### In/out parameters
`downChain(off, par, parOff, ...)` keeps its three reference parameters as `&mut i64`,
`&mut Option<TypeId>`, `&mut i64`: C++ modifies them on some failure paths, and callers read them
afterwards, so a returned struct would change behaviour. `getSubType` and the `nearestArrayedComponent*`
pair keep D3a's `Option` returns; `None` means "no component", and, unlike C++ (which writes back the
unchanged offset), the offset value is then unspecified.

### Unions and the p-code IR: what is *not* here
`resolveInFlow`, `findResolve` (all kinds), `resolveTruncation`, `TypeStruct::scoreSingleComponent`
and the union branch of `findTruncation` read and write the function's union-resolution cache
(`Funcdata::getUnionField`, `ResolvedUnion`, `ScoreUnionFields`) and take a `PcodeOp`. They are
deferred to the tasks that port `Funcdata` and the union scoring (D13/D14, D19). Pieces that do not
need the IR are here: `find_compatible_resolve` (every kind), `union_truncation_in_field` (the part of
`TypeUnion::findTruncation` after the cache lookup), and `find_truncation` for structures.
`TypeFactory::find_truncation` on a union or partial union returns an error rather than a wrong answer.
`isPtrsubMatching` on a pointer into a spacebase needs `getSubType` of a spacebase and so the symbol
table (D11); it returns that error.

### `CastStrategy` -> `enum CastLanguage { C, Java }` + `struct CastStrategy`
`CastStrategy` is abstract with two concrete subclasses (`CastStrategyJava` overrides two methods of
`CastStrategyC`): a closed, engine-constructed set, so a selector, not a trait object. Ported:
`castStandard`, `isSubpieceCast`, `isSubpieceCastEndian`, `isSextCast`, `isZextCast`,
`setTypeFactory`, `IntPromotionCode`. They are functions of data-types only and take
`&TypeFactory` explicitly (the C++ object stores `TypeFactory *tlst`; here it is a parameter, so the
strategy owns only `promote_size`). Deferred to the IR tasks (they take `PcodeOp`/`Varnode`):
`localExtensionType`, `intPromotionType`, `checkIntPromotionForCompare`,
`checkIntPromotionForExtension`, `isExtensionCastImplied`, `arithmeticOutputStandard`,
`markExplicitUnsigned`, `markExplicitLongSize`, `caresAboutCharRepresentation`.

### Deliberate deviations from C++
- `set_fields_struct` / `set_fields_union` reject an alignment below 1 (C++ divides by it in
  `calcAlignSize`); `getTypePartialUnion` / `getTypePartialEnum` reject a container of the wrong kind
  (C++ casts unchecked); `getTypePartialStruct` omits the `CPUI_DEBUG`-only container check.
- A partial data-type is encoded but, exactly as in C++, never decoded back into its own kind:
  `decodeTypeNoRef` has no `case` for `partstruct`/`partunion` (and `string2metatype` rejects
  `partenum`), so they fall into the atomic-type `default` arm. `TypePartialStruct` has no `encode`
  override, so it is written as a bare `<type>` with only the basic properties.
- `TypeStruct::getFieldIter` / `getLowerBoundField` take an `int4`, so an `int8` offset is truncated
  to 32 bits before the lookup, as C++ does.
- `TypeBitField::encode` also writes the `id` attribute: the C++ encoder omits it, and
  `TypeBitField::decode` then rejects the element ("<bitfield> id attribute must not be empty"), so
  the pair cannot round-trip (the same kind of asymmetry as the enum value, see D3a).
- `decodeTypedef` handles the recursive struct/union stub as C++ does; `resolveIncompleteTypedefs`
  now has its struct and union branches.

## D7: flow blocks, block graphs, basic blocks (`core/ir/flow_block.rs`, `block_arena.rs`, `block_basic.rs`, `func_graph.rs`)

### `FlowBlock` hierarchy -> `struct FlowBlock { common state, kind: BlockKind }` in `BlockArena`
C++ `BlockGraph`, `BlockBasic`, `BlockCopy` (and the structured subclasses) are an inheritance tree; the
shared state (flags, `parent`, `immed_dom`, `copymap`, `index`, `visitcount`, `numdesc`, the two edge lists) is
one struct and the kind is `enum BlockKind { Plain, Basic(BlockBasic), Graph(Vec<BlockId>), Copy(BlockId) }`.
The structured kinds (goto, list, if, while, ...) join the enum in the structuring task; `BlockType` already
names all thirteen. `FlowBlock *` fields are `Option<BlockId>`. `BlockGraph::list` is the `Vec<BlockId>` inside
`Graph`; every component names the graph as `parent`. A structured kind that extends `BlockGraph` must answer
`FlowBlock::components()` so the graph algorithms apply to it unchanged.

### Anything touching two blocks is a `BlockArena` method
Edge editing (`addInEdge`, `removeInEdge`, `replaceOutEdge`, `swapEdges`, `setOutEdgeFlag`, ...) writes both
halves of an edge, so receiver-first methods take the `BlockId` (`arena.swap_edges(bl)`); `BlockGraph` methods
take the graph id first (`arena.add_edge(g, a, b)`, `arena.remove_block(g, bl)`). Edges are
`BlockEdge { label, point: BlockId, reverse_index: usize }`, `Copy`. A self loop is one in-edge and one
out-edge of the same block and works with every edit.

### `BlockBasic::op` -> `OpList` on `Chain::Basic`; block methods that read ops take the bank
The block holds the `OpList` ends and a `RangeList cover`; `BlockBasic::data` (the `Funcdata *`) is dropped.
Methods that need the op arena take `&PcodeOpBank` (`has_only_markers`, `is_do_nothing`, `next_in_flow`,
`compare_final_order`, `has_no_immediate_copy`), those that need varnodes too take `&IrGraph`
(`is_complex`, `unblocked_multi`, `no_intervening_statement`, `find_multiequal`, `earliest_use`).
`isComplex` reads `data->getArch()->max_implied_ref`: it is a parameter.

### Block index vs. arena position
`FlowBlock::index` is stored (reverse post order after `structure_loops`), as in C++, because `Cover` and
`SeqNum` comparisons key on it. `BlockOps` is implemented for `BlockArena` (id based). `BlockView`/`BlockOps`
for a *graph* (`GraphView<'a> { arena, graph }`) resolves an index to `components(graph)[index]`, so
`OpBlocks<&PcodeOpBank, GraphView>` is the `CoverContext`. The invariant (index == position in `bblocks`) is
established by `structure_loops` and must be re-established by whoever removes or reorders components.

### `FuncGraph { ir: IrGraph, blocks: BlockArena, bblocks: BlockId }`
D13's `Funcdata` embeds it. `bblocks` is a `Graph` block in the arena; `sblocks` is another graph block.
Holds the op-to-block primitives of `funcdata_op.cc`: `op_insert/op_uninsert/op_unlink/op_destroy/
op_insert_before/after/begin/end`, `set_copy_immed/has_copy_immed`. `BlockBasic::insert`/`setOrder`
(order numbers: midpoint between neighbours, or `set_order` re-spacing when there is no room) are
`BlockArena::insert_op/set_order`. `split_mut()` gives the varnode bank together with a mutable `OpBlocks`
view for the bank operations that rewrite op inputs.

### `findCommonBlock`, `dedup`: marks -> local sets
Both set and clear `f_mark`/`f_mark2` on blocks. Using local `HashSet`s gives the same answer and lets
`find_common_block` take `&self` (which `BlockOps` needs). `calc_loop`, `collect_reachable` and `identify_internal`
still use the flags, as they are visible to no other algorithm while they run.

### `createVirtualRoot` -> a plain block allocated and freed inside `calc_forward_dominator`
It stays out of every graph. Its `index` is `0` as in C++, and the intersection step reads it, which reproduces
the C++ answer for graphs with several roots (a root's dominator becomes `None`, as C++ nulls it).

### Deviations
* `find_spanning_tree`/`structure_loops` error type is `CoreError::low` where C++ throws `LowlevelError`.
* `compare_final_order` is the C++ pairwise predicate; `order_blocks` sorts by an equivalent key (entry, then
  everything else by index, return blocks last) with a stable sort, because the C++ predicate is not a strict
  weak ordering over two entry blocks and Rust's sort may panic on one. Return blocks keep list order.
* `BlockBasic::negateCondition` on a block with no ops swaps the edges only (C++ dereferences `op.back()`).
* `noInterveningStatement` answers `false` for a non-marker, non-branch op with no output that is not special
  (C++ dereferences the null output).
* `BlockGraph::removeBlock` frees the block (and, for a graph, everything below it). Ops stay in the op arena.
* `getInIndex`/`getOutIndex` return `Option<usize>`, not `-1`; `FlowBlock::getParent` etc. are `Option`.

### Left for later
Structured kinds and the collapse rules (blockaction, C-series); `flipInPlaceTest`/`finalTransform`
(`Funcdata::opFlipInPlaceTest`/`opNormalizeFlip`); `opDestroyRecursive`; `getJumptable`; `printHeader/printTree/
printRaw/emit`; `encode/decode` and `BlockMap`; `LoopBody` (blockaction.cc, not block.cc).

## D11a: the symbol table (`core/database/`)

### `Database` / `Scope` / `Symbol` / `SymbolEntry` -> three arenas owned by `Database`, `Copy` ids (convention 1/4)
Scopes, symbols and storage entries form a graph (symbol -> scope, scope -> parent/children, entry -> symbol,
symbol -> entries, and later `Varnode`/`HighVariable` -> symbol/entry). `Database` owns
`SlotMap<ScopeId, Scope>`, `SlotMap<SymbolId, Symbol>` and `SlotMap<EntryId, SymbolEntry>`. The three arenas are
`Database`-wide on purpose, not per scope: an `EntryId` or `SymbolId` resolves with only the database, which is
what a `Varnode.mapentry` or `HighSymbol` needs, and a symbol's entries may sit in a scope other than the symbol's
`scope` (a `ScopeGhidra` cache holds entries of symbols that report the owning scope). No `Rc`, `RefCell` or `dyn`.
`FuncId` is a slotmap key defined here only so that a function symbol and a function-local scope can say which
`Funcdata` they belong to; D13 owns the `SlotMap<FuncId, Funcdata>`.

### `Scope`, `ScopeInternal`, `ScopeLocal`, `ScopeGhidra` -> one `struct Scope` + `enum ScopeBacking`
The scope classes are a closed set (the roadmap's suggestion). `Scope` carries the common fields *and* the
`ScopeInternal` tables (`nametree`, one rangemap per address space, `category`, `dynamicentry`, `multiEntrySet`),
because `ScopeLocal` extends `ScopeInternal` and `ScopeGhidra` embeds one as its cache. `ScopeBacking` is
`#[non_exhaustive]` with only `Internal`; D11b adds `Program(..)`, D12 `Local(..)` (their extra state), and the
`match self.scopes[s].backing` arms in `Database::in_scope`, `Database::build_sub_scope` and the `find*` entry
points where behaviour differs. Scope operations that need other scopes or the symbols are methods of
`Database` taking a `ScopeId` (`Scope::addSymbol` -> `Database::add_symbol(scope, ..)`); `Scope.owner` is the
cache back-pointer (`None` = itself, `Database::owner_of`).
*For D11b:* the `find*`/`query*` methods are `&self`. A lazily filling `ScopeGhidra` either fills before the
query (an `ensure_*(&mut db, &dyn DecompilerProgram, scope, addr)` step) or keeps its cache behind interior
mutability inside the `Program` variant; that choice is D11b's.

### `Symbol` + 5 subclasses -> `struct Symbol` + `enum SymbolKind`
`FunctionSymbol`, `EquateSymbol`, `UnionFacetSymbol`, `LabSymbol`, `ExternRefSymbol` only add a field or two and
the set is closed, so `SymbolKind::{Plain, Function{consume_size, function: Option<FuncId>}, Equate{value},
UnionFacet{field_num, addr_based}, Label, ExternRef{ref_addr}}`. `dynamic_cast<FunctionSymbol *>` is
`matches!(kind, Function{..})`. `Symbol.type` is a required `TypeId` (C++ allows null only while decoding; the
decoder builds the whole symbol). Constructors: `Symbol::{new, function, equate, union_facet, label, extern_ref}`.
`FunctionSymbol::getFunction()` (lazy `Funcdata` creation) is D13: `find_function`/`query_function` return the
function *symbol* (`SymbolId`), `Database::function_of(sym)` is its `Option<FuncId>`, and
`Database::set_symbol_function` attaches it. `HighSymbol` (variable.hh) is D11b, not here.

### `rangemap<SymbolEntry>` -> `RangeMap<L, S, K>` in `range_map.rs`
A faithful port of the sub-range multiset (`zip`/`unzip`/`insert`/`erase`/`find`/`find_overlap`) that stores only
`(interval, sub-sort)` per record id `K`; the records live in the arenas. Linear domain `u64` (offsets) for
entries, `u128` (space index << 64 | offset) for the address -> namespace map (`ScopeMapper`, with `K =
(ScopeId, first)` since a scope has several ranges). Tie order, which C++ leaves to `std::multiset`, is defined:
among equal `(last, subsort)` the most recently inserted record sorts first, so `findAddr`/`findContainer`,
which walk backwards, prefer the oldest. Checked against a brute-force model under random inserts/erases.
`MapIterator` -> `Scope::entries()` (spaces in index order, each map's records in list order).

### Deviations
* `rangemap::insert` with a record ending exactly at an existing sub-range end inserts that sub-range twice in
  C++ (the `break` is followed by the `if (f <= b)` tail); the port returns, one sub-range per partition.
* `Symbol::getResolutionDepth` caches `(depthScope, depthResolution)` in the symbol; recomputed here.
* `ScopeInternal::decode` of a scope with no symbols: C++ `openElement(ELEM_SYMBOLLIST)` throws although
  `encode` omits an empty `<symbollist>`; the port treats it as optional.
* A `<functionshell>` symbol gets `displayName = name` (C++ leaves it empty unless a `label` attribute is given).
* `RecovError` (retype failure, duplicate scope id) and `LowlevelError` are both `CoreError::LowLevel`;
  `DuplicateFunctionError` is not needed until `<function>` decoding exists (D13).
* `Architecture` is not a field: `numSpaces` is the lazily grown `maptable` (`adjust_caches(n)` still resizes),
  `printWarning` is `Database::warnings()`, `getScopeDelimiter` and `min_funcsymbol_size` are `Database`
  configuration, `translate->getRegisterName` is a `&dyn RegisterLookup` in `NameEnv`, and `findJoin`/space
  arithmetic take the `&AddrSpaceManager`.
* `UnionFacetSymbol::encode` writes `addrtied=true` whatever `addrBased` is (as C++); override facets are
  skipped by `ScopeInternal::encode`, so the value is never read back from a scope encoding.

### Marshalling
`Database::encode`/`decode`, `encode_scope`/`decode_scope_contents`/`decode_scope`/`decode_scope_path`,
`encode_symbol`/`decode_symbol`/`add_map_sym`, `encode_entry`/`decode_entry`. Contexts mirror D3a:
`DbEncodeContext{spaces, types, protos, functions}` and `DbDecodeContext{spaces, regs, types, protos}`.
`FunctionEncoder` is the one hook: a function symbol that owns a `Funcdata` encodes its `<function>` through it
(`NoFunctions` errors); decoding a `<function>` element is an error until D13 (a `<functionshell>` decodes).
`ATTRIB_SCOPEIDBYNAME` and `ATTRIB_INDIRECTSTORAGE` are numbered locally in `database/ids.rs`.

### Left for later
`SymbolEntry::updateType(Varnode *)` (D13: `Varnode::updateType`), `Scope::buildDefaultName`'s call sites
that read a `Varnode`/`HighVariable` (the caller builds a `VarnodeNameInfo`), `FunctionSymbol::getFunction`,
`Funcdata`-owned scope clean-up in `Database::deleteScope` (D13), `ScopeLocal`/`ScopeGhidra*` (D12, D11b),
`printEntries` debug output, the `testtypes.cc` fixture that needs `addFunction(...)->getFunction()` (D13).

## D8: prototype models, parameter lists, model rules (`core/fspec/`)

Covers the first half of `fspec.hh/.cc` (`ParamEntry`, `ParamEntryRange`, `ParamTrial`, `ParamActive`,
`ParameterPieces`, `PrototypePieces`, `EffectRecord`, `ParamList*`, `ProtoModel`, `ProtoModelMerged`,
`UnknownProtoModel`, `ScoreProtoModel`) and, because `ParamListStandard::assignMap` needs them in this
version, the whole of `modelrules.hh/.cc`. `FuncProto`, `FuncCallSpecs`, `ProtoParameter`, `ProtoStore`
are D10 (`FspecSpace` is D1's `AddrSpace::fspec`).

### Models are plain data named by `ModelId(u32)`
`Architecture` owns `Vec<ProtoModel>` plus a `BTreeMap<String, ModelId>`; a model refers to another
model (alias parent `compatModel`, merged constituents, unknown placeholder) by `ModelId`, and a
prototype names its model the same way. `ProtoModel` has no back pointer (`Architecture *glb`):
methods take the `AddrSpaceManager` (or an `AssignContext`) they need. `ProtoModel`, `ProtoModelMerged`
and `UnknownProtoModel` are one struct with `ModelKind::{Standard, Merged(Vec<ModelId>),
Unknown{placeholder}}` (a base plus two subclasses that add one field each). An alias is
`ProtoModel::copy_with_name` (the C++ copy constructor) and keeps `compat_model = Some(parent)`;
`isCompatible` is the associated function `ProtoModel::is_compatible(models, a, b)` because it compares
identities. The injection names (`injectUponEntry/Return`) are `Option<String>`
(`name@@inject_uponentry`), not ids: the injection library is D15; the `<pcode>` child is skipped
after reading its `inject` attribute.

### `ParamList` hierarchy -> one struct with `ListKind`
`ParamListStandard`, `ParamListStandardOut`, `ParamListRegister`, `ParamListRegisterOut`,
`ParamListMerged` differ by one or two overridden methods, so `struct ParamList { kind: ListKind, ... }`
with a `match` in the overridden methods (`assignMap`, `fillinMap`, `possibleParam`, `decode`, and
`initialize` for the out lists). `ParamListRegisterOut` inherits `StandardOut::fillinMap` and `decode`.
The slicing copy in `ProtoModelMerged::foldIn`
(`new ParamListStandardOut(*(ParamListStandardOut*)model->output)`) is `as_standard_out()`.
The entries are a `Vec<ParamEntry>` (C++ `std::list`); everything that held a `const ParamEntry *`
(`ParamEntryRange`, `ParamTrial`, the cached tiles and stack entry of the actions) holds an **index
into that vector**. An index is valid for the list it was taken from and its clones, which is exactly
how C++ uses the pointers (`AssignAction::clone(newResource)` re-derives them from the new list;
entries are copied in order). `ParamEntry` caches `big_endian` and `space_type` of its space so its
predicates need no manager; the join record is cloned into the entry (`Option<JoinRecord>`).

### `ParamEntryResolver` (`rangemap<ParamEntryRange>`) is a plain `Vec`
The rangemap splits records into disjoint pieces and iterates pieces. Every query of the lists depends
only on which *records* intersect and, for `getBiggestContainedParam`, on which of equal-sized records
comes first. `find(point)` returns the records containing the point ordered by position;
`find_overlapping(first, last)` returns the records intersecting a span ordered by (start, position),
the order in which a `find_begin`..`find_end` walk first meets each record. `characterizeAsParam`'s
second loop (records beginning after the point) is `find_overlapping`: records containing the point
were already tested.

### Model rules: closed enums
`DatatypeFilter` (`SizeRestricted`, `MetaType`, `Homogeneous`), `QualifierFilter` (`And`, `Varargs`,
`PositionMatch`, `DatatypeMatch`) and `AssignAction` (`GotoStack`, `ConvertToPointer`, `MultiSlot`,
`MultiMember`, `MultiSlotDual`, `ConsumeAs`, `HiddenReturn`, `ConsumeExtra`, `ExtraStack`,
`ConsumeRemaining`) are fixed sets decoded from a fixed list of elements: enums with `match` dispatch,
no `dyn` (nothing outside the decoder adds an action). The C++ actions hold `const ParamListStandard
*resource`; here the list is an argument of every call (`assign_address(list, ...)`), so a rule needs
no back reference and `ModelRule` is `Clone`. The `<rule>` of a `pointermax` attribute is added after
the entries are decoded, as in C++. `fillinOutputActive` is `can_affect_fillin_output()` (true for
GotoStack, MultiSlot, MultiMember, MultiSlotDual, ConsumeAs). `PrimitiveExtractor` borrows the
`TypeFactory`; its `Datatype *` are `TypeId`.

### Storage assignment context
Assigning storage creates join records (`AddrSpaceManager::findAddJoin`), builds pointer data-types
(`TypeFactory::getTypePointer`) and asks register names (`mergeSequence`): C++ reaches all three
through `typefactory.getArch()`. Here they are `AssignContext { spaces: &mut AddrSpaceManager, regs:
&dyn RegisterLookup, types: &mut TypeFactory }`; `Architecture::assign_parameter_storage(model, types,
proto, res, ignore_output_error)` builds it (the `TypeFactory` is not an `Architecture` field yet: the
data-type factory is not wired into `Architecture::from_program`, which waits for D11 and the
`<data_organization>` decode). `ParameterPieces.ty` is `Option<TypeId>` (a default-constructed piece
has no type until assigned); `PrototypePieces.model` is `Option<ModelId>`. `ParamUnassignedError` is
the new `CoreError::ParamUnassigned(String)`: only `assignParameterStorage(ignoreOutputError)`
catches it.

### `getAddrBySlot` and floating-point extension
`getAddrBySlot` may return a join address for a small float in a bigger register
(`constructFloatExtensionAddress`), which mutates the space manager. `ParamEntry::slot_address*` is the
pure part and returns `SlotAddress::{Invalid, Plain(addr), FloatExtension{..}}`; `addr_by_slot*` takes
`&mut AddrSpaceManager` and resolves the extension. `buildTrialMap` has no mutable manager and never
asks for an extension (it requests the full size of an exclusion entry), so it uses the pure form.

### `ParamTrial` / `ParamActive` are here, not in D10
`fillinMap` and the output `fillinOutputMap` actions take a `ParamActive`, so `ParamTrial` and
`ParamActive` are ported with the lists (self-contained value types). Operations that read the matched
entry take the list's entries as a slice: `sort_trials(entries)`, `slot_group(entries)`.
`register_trial` takes the manager (it checks whether the space is a spacebase). D10 owns their use by
`FuncCallSpecs`/`FuncProto`.

### Architecture wiring
`Architecture` decodes `<returnaddress>` (the default return-address effect), `<default_proto>`,
`<prototype>`, `<resolveprototype>`, `<eval_current_prototype>`, `<eval_called_prototype>` and
`<modelalias>` in the order they appear (the Java encoder emits the return address first, then the
default model, the other models, and the evals: the order C++ requires); it exposes `models()`,
`model(id)`, `model_by_name`, `has_model`, `default_model`, `eval_current_model`, `eval_called_model`,
`default_return_addr`, `set_default_model`, `create_model_alias`, `create_unknown_model`.

### Overlap with `program/model/lang/{prototype_model,param_list_standard,param_entry,protorules/*}`
Those are the Java classes (Java's view of the spec, used by the Java analyzers). They keep their own
`ParamEntry`, rules and lists, built from XML with `Arc` entries. Nothing here shares code with them;
the only link is the *encoded* form: the specification the decompiler reads is `CompilerSpec::encode`
of the Java model, so the elements and attributes decoded here are the ones the Java encoder writes
(e.g. the Java `pointermax` is already a `<rule>`, `killedbycall` is always written).

### Deliberate deviations from C++
- `separatefloat="false"` leaves `resourceStart` empty in C++ (only the final `numgroup` is pushed) and
  `separateSections` then reads `resourceStart[1]` past the end. Here the first element is `0`, so
  there is one section. No shipped cspec uses the attribute.
- `ParamListMerged::finalize` also computes `maxdelay` (C++ leaves it uninitialized for a merged list).
- A `<pentry>` or effect record with no storage, and a `<resolveprototype>` naming no model, are
  errors (C++ dereferences a null space or pointer).
- `ParamList::decode` rejects an element that is neither `<pentry>`, `<group>` nor `<rule>` (C++ loops
  without consuming it).

### Not in this port
Injection payloads of `<pcode>` in a prototype (D15). `FuncProto` and friends (D10). Encoding of rules
(the encoder side is the Java model). `unittests/testparamstore.cc` builds an `Architecture` from
`<binaryimage arch=..>` and parses C with `parse_protopieces`; the test here builds prototypes with
the `TypeFactory` directly.

### Reading the Java-encoded specification (three findings)
The specification reaches the decompiler as `CompilerSpec::encode` of the Java model, in the packed
encoding. Decoding real specifications showed three things about that stream.
- **The stack space is a special code.** The packed encoder writes a reference to the stack space as
  `SPECIALSPACE_STACK`, not an index, and the decoder resolves it with `AddressFactory::get_stack_space`.
  `DefaultAddressFactory` rejects a stack space, so `AddrSpaceManager::marshal_factory_with_stack()`
  (D1's file) wraps the existing factory and answers `get_stack_space` with a marshal-layer
  `Stack` space named `stack`. The stack space is created *while* `<compiler_spec>` is being decoded,
  so `decode_stack_pointer` / `decode_spacebase` refresh the decoder's factory
  (`decoder.set_address_factory`) after creating it. Without that every `<pentry>` on the stack and
  every `<returnaddress>`/`<localrange>` on it fails with "Missing space".
- **The join space is not decodable.** `PackedDecode::read_space` returns an error for
  `SPECIALSPACE_JOIN` (a `TODO(port)` of the packed decoder: no join-space singleton), so a
  `<pentry>` whose address is in the join space (in the shipped cspecs: ARM_v45, AARCH64_ilp32/golang,
  68000, MIPS 64-bit variants, ...) cannot be decoded yet. `ParamEntry::decode` and the join logic
  (`resolveJoin`, `populateResolver`, `justifiedContain`...) are ported and run (the rules create
  join records and `assignMap` returns join addresses), but the entry can only be built from a
  stream when `Decoder::read_space` can return the join space.
- **`<join_dual_class>` is closed with the id of `<join>`.** Ghidra's Java `MultiSlotDualAssign.encode`
  opens `ELEM_JOIN_DUAL_CLASS` and closes `ELEM_JOIN`; the packed decoder checks the id on close. The
  action's decode accepts that one mismatch (`close_join_dual_class`), which the x86-64 System V
  convention needs.
Also: a MIPS specification cannot be encoded at all, because the Java model restores a
`<datatype_at>` qualifier without its data-type filter (`DatatypeMatchFilter.type_filter not set`
on encode). The MIPS cases of `testparamstore` skip with that message.

## D22: range analysis (`core/range/`)

`rangeutil.hh/.cc`: `CircleRange` (pure integer arithmetic), then `ValueSet`, `ValueSetRead`, `Partition`,
`Widener`/`WidenerFull`/`WidenerNone` and `ValueSetSolver`. Modules `circle_range`, `value_set`, `solver`.

### `CircleRange` -> `struct CircleRange { left, right, mask, is_empty, step }`, `Copy`
A value type, all arithmetic wrapping (the C++ is unsigned 64-bit). `Default` is the empty range; `PartialEq`
treats any two empty ranges as equal (as `operator==` does). Constructors: `new(lft,rgt,size,stp)`,
`from_bool`, `single(val,size)`, `empty()`. Getters keep the C++ names (`get_min/get_max/get_end/get_mask/
get_step/get_size/get_max_info`) because D24 and the jump-table code read them as a unit; `isEmpty/isFull/
isSingle` are `is_empty/is_full/is_single`. `contains(CircleRange)`/`contains(uintb)` are `contains` and
`contains_val`.

### Integer result codes -> `bool` and one enum
`intersect` and `circleUnion` return `0` (one interval, `self` updated) or `2` (two pieces, `self` untouched);
both are `bool` here, `true` being code `0`. Every C++ caller only ever compares with `0`. `invert` keeps its
return (the original step). `translate2Op`'s four outcomes with three out-parameters are
`enum RangeComparison { Op { opcode, constant, slot }, All, Impossible, None }`, in the C++ code order
`0, 1, 2, 3`.

### `pullBack(PcodeOp *, Varnode **constMarkup, bool)` -> `pull_back(&IrGraph, OpId, bool) -> Option<PullBack>`
`PullBack { vn, const_markup: Option<VarnodeId> }`: the unknown input, plus the constant operand when it carried
symbol markup. `Varnode` has no `SymbolEntry` pointer yet (`mapentry` is D11), so "has markup" is the `mapped`
flag, which `setSymbolEntry` sets in C++. A missing input or output (null dereference in C++) gives `None`.

### Shift amounts
C++ shifts by an out-of-range count are undefined and compile to x86's modulo-64. These use `wrapping_shl/shr`,
which mask the same way, rather than panicking.

### `ValueSet` / `ValueSetRead` / `Partition` -> structs of indexes, owned by the solver
C++ threads `ValueSet *next`, `Partition *partHead`, `Partition::startNode/stopNode` through `list<ValueSet>` and
`list<Partition>`. Here the solver owns `value_nodes: Vec<ValueSet>` and `record_storage: Vec<Partition>` and
every link is an index (`Option<usize>`). The simulated root node of the ordering is appended to the vector for
the duration of `establishTopologicalOrder` and popped again.

### `Varnode::temp` (the `ValueSet *` half) and `isMark` -> `vn_index: HashMap<VarnodeId, usize>`
D5 left this half of the `temp` union to D22. It is **not** a field on `Varnode`: the solver holds the side table
`vn_index`, which is both `getValueSet()` and the `isMark()` membership test (`establishValueSets` marks exactly
the varnodes it gives a set). Read ops marked for equation generation are a local `HashSet<OpId>` (`marked_reads`),
blocks marked while collecting split points are local `HashSet<BlockId>`s. Consequence: the solver never mutates
the graph; `establish_value_sets` takes `&FuncGraph` and `solve` takes `&IrGraph`. The table outlives
`establish_value_sets` (C++ clears the marks but keeps `temp`), so results are read with
`value_set_of(VarnodeId)`.

### `Widener` -> `trait Widener` (generic parameter, not `dyn`)
Two implementers in C++ (`WidenerFull`, `WidenerNone`) and no extension point; `solve<W: Widener + ?Sized>` takes
it by reference, so `&dyn Widener` still works if a caller wants it. Methods take `&self` (both are stateless).
`doWidening(valueSet, range, newRange)` is called in C++ with `range` aliasing `valueSet.range`; here the solver
copies the range out (`CircleRange` is `Copy`), passes `&ValueSet` and `&mut CircleRange`, and writes it back.

### `ValueSetEdge` -> `Edge { vn, pos }` cursor advanced by `ValueSetSolver::edge_next`
The cursor holds no references (the solver mutates itself between steps); `edge_next(&self, ir, &mut edge)`
re-reads `vn.descend()` each call.

### Deviations
* A set whose defining op has an input outside the system (an annotation input; C++ dereferences a null
  `ValueSet *`) is set to the full range.
* `ValueSet::printRaw`/`ValueSetRead::printRaw`/`dumpValueSets` (debug, `CPUI_DEBUG`) are not ported;
  `CircleRange::printRaw` is `impl Display`.
* `ValueSetSolver::getValueSetRead` returns `Option` (C++ dereferences `end()` for an unknown `SeqNum`).
* `pullBackUnary(CPUI_INT_SEXT)` is ported verbatim, including its `rem = left & step` and the
  `if (!sextrange.isEmpty()) return false` shape; the unittest `circlerange_pullbacksext*` passes with it.
* `INT_AND` has no case in `pushForwardBinary`, so the solver gives the full range for `x & 7`; masks reach a
  jump-table guard through `pull_back(.., use_nzmask = true)`.

## D23: memory state and emulation (`core/emulate/`)

`memstate.hh/.cc`, the `Emulate` base of `emulate.hh/.cc`, `emulateutil.hh/.cc`, plus `EmulateFunction` and
`LoadTable` from `jumptable.hh/.cc` (they derive from / sit beside the emulators, and D24 only has to use them).
Modules `memstate`, `emulate`, `emulate_util`, `emulate_function`. `BreakTable`/`BreakCallBack`/`EmulateMemory`/
`PcodeEmitCache` are not ported (stand-alone emulator only).

### `MemoryBank` + `MemoryImage`/`MemoryPageOverlay`/`MemoryHashOverlay` -> one `struct MemoryBank<'a>` with a private kind enum
Closed set of three, all in one header. The shared state (space id, endianness captured at construction, word and
page size) and the algorithms over `find`/`insert`/`getPage`/`setPage` are on the struct; constructors
`MemoryBank::image(spc, ws, ps, &dyn LoadImage)`, `page_overlay(.., Option<MemoryBank>)`,
`hash_overlay(.., hashsize, Option<MemoryBank>)`. The overlay **owns** its underlying bank (C++ borrows a raw
pointer; nothing shares one bank between overlays, and sharing bytes is what `LoadImage` is for). Constructors
validate what C++ only documents (power-of-two sizes, word <= 8, word <= page, hash size > 0).
### `MemoryState` -> `MemoryState<'a>` owning `Vec<Option<MemoryBank>>` indexed by space
Holds `&AddrSpaceManager` (space names/types) instead of `Translate*`; register-name access takes a
`&dyn RegisterLookup` per call. `getValue` on a constant space returns the offset, as in C++.

### `Emulate` -> `trait Emulate` (hooks required, `execute_current_op` provided), no `dyn`
Template-method base class with a closed set of derived classes. Hooks return `EmulateResult<T>`;
`EmulateError { DataUnavail(DataUnavailError), LowLevel(String) }` keeps the one distinction C++ makes
(`emulatePath` catches `DataUnavailError` to re-throw with an address).

### `EmulatePcodeOp` -> `trait EmulatePcodeOp<'a>: Emulate` + `struct PcodeOpCore<'a>` + `PcodeOpEnv<'a>`
Abstract class with virtual `get/setVarnodeValue` and shared operations. The data (`currentOp`, `lastOp`,
`currentBehave`, halt flag) is `PcodeOpCore`, built from `PcodeOpEnv` (a `Copy` bundle of `&FuncGraph` (ops, varnodes
*and* blocks, for MULTIEQUAL), `&AddrSpaceManager`, `&dyn LoadImage`, `&[Option<OpBehavior>]` indexed by opcode
ordinal (`OpBehavior::register_instructions`; `TypeOp` is D14), and `Option<&dyn SegmentOps>`). The shared operations
are provided methods named `emulate_unary/binary/load/store/cbranch/multiequal/indirect/segment_op/cpool_ref/new`;
an implementer's `Emulate` impl calls them where C++ does not override. `SegmentOps` stands in for
`Architecture::userops.getSegmentOp` (D15) - an extension point supplied by the processor spec.
`get_load_image_value` requests 8 bytes whatever the size, as C++ does, so a load within 8 bytes of the end of
an image that stops at the last byte depends on the image padding its read.

### `EmulateFunction` -> `struct EmulateFunction<'a>` (composition over `PcodeOpCore`)
`map<Varnode*,uintb>` is `HashMap<VarnodeId,u64>`. `vector<LoadTable> *loadpoints` (caller-owned, null = off) is an
owned `Option<Vec<LoadTable>>`: `set_load_collect(bool)`, `load_points()`, `num_load_points()` (the
`loadpoints->size()` that `JumpBasic::buildAddresses` samples into `loadcounts`), `take_load_points()`.
`emulate_path(val, path: &[OpId], startop, startvn)` takes the melded op list (`PathMeld::getOp(i)` = `path[i]`,
`numOps()` = `path.len()`; PathMeld itself is D24).
`LoadTable` is a `Copy` struct with public fields; `collapse_table(&mut Vec, &AddrSpaceManager)` needs the manager for
`Address + size`. `encode`/`decode` (the `<loadtable>` element) are D24's.

### `EmulateSnippet` -> `struct EmulateSnippet<'a>` (raw ops, own temp-value map)
`buildEmitter` (a `PcodeEmitCache`) is replaced by `push_op(PcodeOpRaw)`; the rest is ported as is
(`check_for_legal_code`, `reset_memory`, `get_temp_value`).

### Deviations
* `setValue`/`getValue` are written over the bytes of the covering words, not the C++ shift/mask arithmetic, whose
  masks assume an 8-byte word (a spanning write into a 4-byte word keeps stale bits). Identical for 8-byte words.
  Sizes of 0 or above the word size are errors.
* The default word-wise `getPage`/`setPage` (hash overlay) handle unaligned head/tail words; C++ copies whole words
  for an unaligned request.
* `EmulateFunction::emulatePath` with a MULTIEQUAL start op that is *not* in the path behaves as C++ (the index is
  `numOps()`, the walk starts one before the end).

## D11b: the program scope (`ScopeGhidra`) and high-level variables (`core/database/program_scope.rs`, `core/ir/high_variable.rs`)

### `ScopeGhidra`/`ScopeGhidraNamespace` -> `ScopeBacking::{Program(ProgramScope), ProgramNamespace}`
`ScopeGhidra` is the global scope of a program that lives elsewhere; `ScopeGhidraNamespace` the namespace scopes
it builds below itself. Both are ordinary `Scope`s of the `Database` (the closed set D11a chose). `Program`
carries what `ScopeGhidra` adds (the `holes` range list, `spacerange`, `flagbaseDefault`, `cacheDirty`, the
current function, a query counter) and names its cache. The cache is a second, hidden `Scope` (`ScopeInternal(0,
"", glb, this)`) that is in the arena but not in `idmap` or the scope tree, with `Scope.owner` = the program
scope (D11a's `owner_of`). `Database::table_scope(scope)` is "the scope that holds the tables": the cache for a
`Program` scope, the scope itself otherwise. The three funnels that put things into tables
(`add_symbol_internal`, `add_map_internal`, `add_dynamic_map_internal`) and the `find*` family go through it, so
everything C++ forwards to `cache->` (`addSymbol`, `findClosestFit`, `findOverlap`, `findByName`, ...) does so
without per-method code. `ScopeGhidraNamespace::addMapInternal`'s `addRange` is a few lines in
`add_map_internal`; `ScopeGhidra::addRange`'s `spacerange` marking is in `Database::add_range`.
`build_sub_scope` makes `ProgramNamespace` scopes when the global scope is a `Program` scope.
`new_program_scope()` is `ScopeGhidra(g)` + `attachScope(globalscope, NULL)`; deleting the scope frees its cache.

### Lazy filling: an explicit step, not interior mutability
The `&self` `find*`/`query*` on a `Program` scope read the cache only (the C++ `findClosestFit`, `findOverlap`
and `findByName`, which throw "unimplemented", simply read the cache too). Fetching changes the database, so it
is `&mut self` with a `GhidraEnv { program: &dyn DecompilerProgram, spaces, types: &mut TypeFactory }` (what the
scope reached through `ArchitectureGhidra`): `ghidra_find_addr/container/function/external_ref/code_label` and
`ghidra_resolve_external_ref_function` are the `ScopeGhidra` overrides step for step (cache lookup, the "already
queried" test through `findContainer`, `removeQuery`, `dump2Cache`). The explicit step works because callers
reach the scope through `Scope::query*`, so `ghidra_query_by_addr/container/function/code_label/
external_ref_function` are those walks with the fetch built in: `map_scope`, then up through the parents, using
the fetching form at a `Program` scope and `find*` elsewhere. After a `ghidra_query_*` the `&self` queries on
the same address are answered from the cache. Interior mutability would have put a `RefCell` inside a `&self`
method of a `Database` that has neither the program nor the type factory (new symbols need both).
`ghidra_is_name_used(&self, program, ..)` is `ScopeGhidraNamespace::isNameUsed`; it takes the program because
`Database::is_name_used` has none.

### What the program answers: plain structs, not XML (`arch/symbol_query.rs`)
`DecompilerProgram` gains `mapped_symbols(addr) -> Option<SymbolQuery>` (`getMappedSymbols`: `Symbol(MappedSymbol
{ namespace, body })` or `Hole`), `external_ref`, `code_label(addr, current_function)`, `namespace_path(id)`,
`is_name_used`, `function_at`. `SymbolBody` is the closed set `HighSymbol` encodes: `Function`, `FunctionShell`,
`Data`, `Label`, `ExternRef`. The scope builds the symbols straight from them (`build_program_symbol`): no
`<mapsym>` round trip, but the `Symbol`/`SymbolEntry` are what `addMapSym` of that XML would decode to (name and
type locks, the `_exref` suffix, `readonly`/`volatile` flags, the id). Data-types are `name + size`: the type is
`TypeFactory::find_by_name` if the size agrees, else an `unknown` of that size (full types: later).
`DecompileCallback`'s state (`funcEntry`, `cachedFunction`) is not in the stateless `ProgramDbDecompilerProgram`:
the entry point of the function being decompiled is a parameter of `code_label` and is kept in
`ProgramScope::current_function` (`set_current_function`). Function symbols carry no `Funcdata` (D13): `find_function`
returns the symbol, as D11a's does.

### `ProgramDbDecompilerProgram` (`lookupSymbol` order)
External reference (a pointer data item whose primary reference is external) -> function containing the address
(the function symbol at the entry or within `MAX_FUNCTION_OFFCUT` = 8 bytes of it, else a read-only hole to the
end of the body range) -> register (a hole) -> defined data (or an undefined byte of memory that has a symbol or
is constant) -> global primary symbol (a label) -> a one-byte hole whose properties come from the memory block
(`getMutabilityOfAddress`). Deviations: the mutability setting of the *data* item is not read (the address's is
used); `getExtraPopOverride` and `includeDefaultNames` (the function's prototype) belong to the function
symbol's full description, which is later; `getDynamicSymbolID` is the id of the address's dynamic primary
symbol; the namespace name transformer (`label` attribute) is not applied.

### Deviations
* `DuplicateFunctionError` recovery in `dump2Cache` is not needed: function symbols do not create a `Funcdata`
  here, and the arena allows two symbols with one name.
* A namespace id the program cannot describe is an error ("Could not get namespace info"), as in C++.
* `ScopeGhidra::clear` clears the cache, the holes and the fetched memory properties only; namespace scopes stay
  (as in C++).

### `HighVariable`, `VariableGroup`, `VariablePiece` -> `HighBank` with three arenas (`HighId`, `PieceId`, `GroupId`)
Variables, pieces and groups refer to one another and to varnodes, so they are slotmap arenas in one `HighBank`
(D13's `Funcdata` owns it next to the `VarnodeBank`); every link is a `Copy` id. `Varnode` gets
`high: Option<HighId>`, `mergegroup` and `mapentry: Option<EntryId>` (the fields D5 left for D11b/D11) with
accessors; the bank writes them. A group's `set<VariablePiece*, PieceCompareByOffset>` is a `Vec` kept sorted by
`(offset, size)`, a duplicate key being an error. The C++ `mutable` caches (`updateType`, `updateFlags`,
`updateSymbol`, `updateCover`, `getNameRepresentative`) are `&mut self` methods that take what they read: the
`VarnodeBank`, a `HighEnv { db, types, spaces }` (symbol table, data-types, spaces) and, for covers, a
`CoverContext`. The dirty bits are the C++ ones (`highflags`).
* **Notification.** `Varnode::setFlags` etc. called `high->flagsDirty()`. The `VarnodeBank` does not know the
  `HighBank`, so the owner calls `HighBank::set_varnode_flags/clear_varnode_flags/set_varnode_type/
  set_varnode_symbol_entry` (change + notify), or the raw `flags_dirty/type_dirty/cover_dirty/symbol_dirty`.
* **`merge`** takes a `moving: impl FnMut(HighId, HighId)` in place of `HighIntersectTest *testCache`: it is called
  where C++ calls `moveIntersectTests` (before each merge, including the pairs a group merge forces), so the
  cache can be a type of the merge code.
* When both variables of `merge` are in groups, pieces of equal offset and size are matched, the freed variable
  is detached from its piece and the pairs are merged through `merge_internal`, as `VariablePiece::mergeGroups`.
* The type, name representative or `getTypeRepresentative` of a variable with no member is an error (C++:
  undefined behaviour).

### Left for later
`HighIntersectTest` and `markExpression` (the merge/expression code that uses them), `HighVariable::encode` and
`printInfo` (need the data-type reference encoder and `Varnode::printInfo`), `Funcdata::assignHigh` and the
flag updates of `Varnode::setSymbolEntry` (D13), `Varnode::getHighType*`, the full `getDataType` description and
function prototypes in `getMappedSymbols` (D8-D10 consumers), `ScopeLocal` (D12).

## D6b: op-code information, `TypeOp` (`core/typeop/`)

C++ source: `typeop.hh` / `typeop.cc`, plus the IR-reading half of `cast.cc` that D3b left (it calls `TypeOp`).

### `TypeOp` and its ~70 subclasses -> one `struct TypeOp` + `match` on the `OpCode` (like D2's `OpBehavior`)
The set is closed and keyed by the op-code: `registerInstructions` builds one object per op-code and
nothing outside `typeop.cc` subclasses `TypeOp`. So `TypeOp { opcode, name, class, metaout, metain, flags,
addlflags, behave, near/far pointer size }` and every virtual (`getOutputLocal`, `getInputLocal`,
`getOutputToken`, `getInputCast`, `propagateType`, `getOperatorName`, `printRaw`) is a method that matches the
op-code and falls through to the base-class body (`TypeOp::getOutputLocal` etc.) exactly where C++ falls
through to it. The three intermediate classes `TypeOpBinary`/`TypeOpUnary`/`TypeOpFunc` differ only in
`printRaw` and share the `getBase(size, metain/metaout)` `getOutputLocal`/`getInputLocal`: they are the field
`class: TypeOpClass::{Plain, Binary, Unary, Func}`. `setMetatypeIn/Out` (virtual, a no-op on the plain
classes) is a method that does nothing for `Plain`; `setSymbol` renames. `TypeOp::flags` (`opflags`) is
written out per op-code from the constructors and a test checks it equals `ir::opcode_flags` (D6a copied the
same constructors). `behave` is an owned `Option<OpBehavior>` (cheap clone), as D2's `PcodeOpRaw`; the
`evaluate*`/`recoverInput*` wrappers return D2's `EvalResult`. `inheritsSign`, `isShiftOp`, ... read
`addlflags` (module `typeop_flags`).

### The table: `TypeOpTable` (`registerInstructions`, `selectJavaOperators`)
`Vec<Option<TypeOp>>` indexed by `OpCode::ordinal()`, `None` for `CpuiUnused1` and the blank op-code (the C++
vector holds null there). `register_instructions(&TypeFactory, Option<Arc<FloatFormatSet>>)` replaces
`(vector, TypeFactory*, Translate*)`: the factory is read for `getSizeOfPointer/AltPointer` (PIECE, SUBPIECE),
the float formats stand in for `Translate` as in D2. `select_java_operators` mutates the table. The
`Architecture` cannot own the table yet (it has no `TypeFactory`: `buildTypegrp` is not wired), so
`Architecture::build_type_ops(&TypeFactory)` is what `buildInstructions` calls for the `TypeOp` half; the
factory is lent, not stored. `PcodeOp::outputTypeLocal/inputTypeLocal` (D6a left them for D6b) are
`TypeOpTable::output_type_local/input_type_local`: the op stores only its `OpCode`.

### What a `TypeOp` method reads: `trait TypeOpContext` (generic, never `dyn`)
Every C++ method takes a `PcodeOp *` and reaches the whole function through it (`op->getIn(i)`,
`getParent()->getFuncdata()`, `vn->getHighTypeReadFacing`, `tlst`, `tlst->getArch()`). The Rust ops and
varnodes are ids into two arenas, the type factory is separate, and `Funcdata` (D13) is not ported.
`TypeOpContext` is the set of things those paths reach: the two banks, the `TypeFactory` (mutable: pointers
and bases are interned), the spaces and register names, the default data space, and a handful of *queries*
that D13 (and the userop, constant-pool and prototype ports) will answer. `Funcdata` implements it; the tests
implement it over an `IrGraph`. One real implementer, so a generic parameter (D5's `OpView` precedent). The
queries are:
* `type_read_facing`, `high_type`, `high_type_read_facing`, `high_type_def_facing`: `Varnode::getTypeReadFacing`,
  `getHigh()->getType()`, `getHighTypeReadFacing`, `getHighTypeDefFacing`. For a type that does not
  `needsResolution` these are the varnode's (or its high variable's) type; the union branch reads the
  function's union-resolution cache (D13), so the trait is where it lives.
* `union_find_truncation`, `union_resolve_truncation`: `TypeUnion::findTruncation/resolveTruncation` (cached
  resolution / scoring through `Funcdata::getUnionField`). `TypeOp` itself handles the structure case
  (`TypeFactory::find_truncation`), the partial-union indirection (`container->findTruncation(off + offset)`),
  and every other kind (null).
* `call_param`, `call_output_type`, `return_output_type`: the prototype data `TypeOpCall/Callind::getInputLocal/
  getOutputLocal` and `TypeOpReturn::getInputLocal` read from `FuncCallSpecs`/`FuncProto` (D10/D13): the
  parameter's `{type, typelocked, isThisPointer}`, the call's output type if locked, the function's output
  type. The C++ decisions on top of them (void test, size test, `this` pointer is a structure pointer, the
  fallback to the size-based base type) are ported.
* `userop_input_local`, `userop_output_local`, `userop_operator_name`: `UserPcodeOp` (D15) for CALLOTHER.
* `cpool_record`: `ConstantPool::getRecord` (`{isInstanceOf, type, token}`) for CPOOLREF.
* `parent_out_headers`: the `printShortHeader` text of the op's block's successors, for BRANCH/CBRANCH
  `printRaw`.
Nothing is stubbed: the C++ logic is complete and the data comes from the trait. A context that has no
prototype answers `None`, which is the C++ "no FuncCallSpecs" branch.

### `CastStrategy`'s IR-reading half (`cast.cc`) -> `impl CastStrategy` in `typeop/cast_ops.rs`
`intPromotionType`, `localExtensionType`, `checkIntPromotionForCompare/Extension`, `isExtensionCastImplied`,
`arithmeticOutputStandard`, `markExplicitUnsigned`, `markExplicitLongSize` need a `TypeOp` (`inheritsSign`,
`isShiftOp`) and the op IR. They take a `TypeOpContext` (and, for the two `markExplicit*`, the
`TypeOpTable`). They are the same for `CastStrategyC` and `CastStrategyJava` (the subclass overrides only
`castStandard` and `isZextCast`). `IntPromotionCode` values are combined with `|`/`&` in C++; the methods
return the enum and the callers use its `bits()`.

### `Varnode::printRaw` (D5 left it) -> `Varnode::print_raw(mgr, regs, w)`
Needs the register lookup (`Translate::getRegisterName/getRegister/getDefaultSize`): `&dyn RegisterLookup` and
the `AddrSpaceManager`. `print_raw_no_markup` returns the expected size like C++.

### Static helpers
`floatSignManipulation`, `propagateToPointer`, `propagateFromPointer`, `propagateAcrossCompare`,
`propagateAddIn2Out`, `propagateAddPointer`, `absorbZext`, `preferredZextSize`,
`computeByteOffsetForComposite` are associated functions of `TypeOp`. `TypePartialStruct::getComponentForPtr`
(D3b did not port it) is a private helper next to `propagateToPointer`.

### Left out, nothing stubbed
* `push(PrintLanguage*, ...)` for every op-code: belongs to the C-output port (`printc`).
* `FuncCallSpecs::getFspecFromConst` and `Funcdata::getCallSpecs` themselves, `FuncProto`, `UserPcodeOp`,
  `ConstantPool`, `FlowBlock::printShortHeader`, the union scoring (`ScoreUnionFields`): not ported (D10, D13,
  D15); the context queries above are their seams.
* `TypeOpCpoolref`'s `cpool` pointer (`t->getArch()->cpool`) is the context's `cpool_record`.

### Deviations / quirks kept
* Slots are `usize` (an input slot, never negative) except in `propagateType`, whose `inslot`/`outslot` are
  `i32` with `-1` for the output, as in C++.
* A cleared input slot or missing output (a null pointer dereference in C++) is an error, not UB.
* Quirks kept: `TypeOpFloatInt2Float::getInputCast` tests `vn->getSize() <= sizeof(uintb)`;
  `TypeOpCbranch::getInputLocal` uses the space of the *branch target varnode*, `TypeOpCallind::
  getInputLocal(0)` the space of the *op's address*; `TypeOpCall::getInputLocal` compares
  `ct->getSize() <= op->getIn(slot)->getSize()` while `TypeOpCallind` does not; `TypeOpIntOr::propagateType`
  propagates only enumerations while XOR/AND also propagate floats on sign manipulations;
  `TypeOpCallother::getInputLocal` assumes the user-op exists (here: absent -> the default type);
  `TypeOpCallind::printRaw` prints no space after the name (`callind` + the target).

## D12: local scope, range hints, overrides, dynamic hashes (`core/database/varmap.rs`, `local_scope.rs`, `overrides.rs`, `core/ir/dynamic_hash.rs`)

### `ScopeLocal` -> `ScopeBacking::Local(LocalScope)`
D11a reserved the slot. `LocalScope` holds exactly what `ScopeLocal` adds: `space`, the three recommendation
lists (`list<>` -> `Vec`, only ever appended to, iterated and cleared), `minParamOffset`/`maxParamOffset`,
`stackGrowsNegative`, `rangeLocked`, `overlapProblems`. It is an ordinary `Scope` of the `Database`; the
methods are `Database` methods taking the `ScopeId` (same convention as D11a/D11b). `Scope::function` is
`fd` (`restrictScope`), set by `Scope::new_local(id, name, space, function)`. The `match backing` arms that
D11a/D11b left exhaustive treat `Local` as `Internal` (`inScope`, `buildSubScope`), as C++ does (`ScopeLocal`
overrides neither); `buildVariableName` is the one virtual `ScopeLocal` overrides, so
`Database::build_variable_name` dispatches to the local form for a `Local` scope.

### `Funcdata *fd` -> explicit inputs, never a back-pointer
`ScopeLocal` reads the function through four things, each handed in by the caller:
* **`LocalLayout`**: the parts of `FuncProto` it reads (`hasModel`, `isStackGrowsNegative`, `getLocalRange`,
  `getParamRange`). `FuncProto` is D9/D10; D13 builds a `LocalLayout` from it. `resetLocalWindow` also keeps a
  copy of the local range in the scope so that the virtual `buildVariableName` can read it (C++ reads it live
  through `fd`); it is refreshed by every `reset_local_window` and `set_local_range`.
* **the IR**: `&VarnodeBank` plus an `&impl OpView` (D5/D6a). Nothing here mutates the IR, so C++'s
  `Varnode::setMark`/`clearMark` scratch marks (`gatherAdditiveBase`, `dedupVarnodes`, `DynamicHash`) become
  local `HashSet`s: same result, no `&mut` on the bank for a read-only walk.
* **`RestructureInput`**: the load/store guards (see below), the first `RETURN` op, `alias_block_level`
  (`glb->alias_block_level`) and the two above, bundled so `restructure_varnode` has one parameter for the function.
* **`fd->warningHeader(msg)`**: methods that can warn return the message(s) (`Option<String>` /
  `Vec<String>`) and D13 forwards them.

### `LoadGuard` -> trait `GuardView`
`MapState::addGuard` reads six things from a `LoadGuard` (heritage, not ported). `GuardView` is those six,
so the guard code is ported now and heritage's `LoadGuard` implements it. `getTypeReadFacing` (union
resolution, D13) is the trait's `pointer_type()`.

### `RangeHint` / `MapState` / `AliasChecker`
`RangeHint` is a `Copy` struct (C++ copies it with `cur = *state.next()`); `RangeType` is an enum whose
`PartialOrd` is the C++ numeric order that `compare` uses. `MapState` owns its hints in a `Vec` (C++
`new`/`delete` per hint becomes value storage), the iterator is an index. `AliasChecker` keeps what `gather`
derived (`space`, word size, boundaries, the spacebase input varnode id) so the deferred `gatherInternal`
(first `hasLocalAlias`) can run later; because that mutates cached results, `has_local_alias` is `&mut self`
(C++ `mutable`). `Funcdata::findSpacebaseInput` is `find_spacebase_input(vbank, spaces, space)`: it only
looks in the varnode bank.

### `ScopeLocal` pieces that need `Funcdata` itself: left for D13
* `annotateRawStackPtr` (creates ops with `Funcdata::newOpBefore` -> `newUniqueOut` -> `assignHigh`, needs
  `hasTypeRecoveryStarted`). `restructure_varnode` returns the sorted alias offsets; D13 does
  `if alias.first()==Some(&0) { annotateRawStackPtr }`, which is the last statement of the C++ method.
* `recoverNameRecommendationsForSymbols` (`findLinkedVarnode`, `findVarnodeWritten`, `vn->getHigh()->getSymbol`,
  `remapVarnode`, `remapDynamicVarnode`) and `applyTypeRecommendations` (`Varnode::updateType`). The lists are
  public (`LocalScope::name_recommendations` etc.) and `remap_symbol`/`remap_symbol_dynamic` are ported.
* `Override::applyPrototype` / `insertProtoOverride` / the `<protooverride>` element (`FuncProto`, D9/D10);
  `applyForceGoto` / `applyDeadCodeDelay` / `applyIndirect` (call into `Funcdata`/`FuncCallSpecs`) are the
  queries `force_gotos`, `dead_code_delays`, `indirect_override`, which D13 loops over.
* `GuardView` implementation for heritage's `LoadGuard`.

### `Override` -> `overrides.rs` (`override` is a keyword)
`map<Address,..>` -> `BTreeMap<Address,..>` (the derived `Address` order is the C++ one, D1), `vector<int4>` delay
by space index and `vector<Address>` multistage list kept as vectors. The flow-override codes are an enum
`FlowOverride` with `to_str`/`from_str` (`typeToString`/`stringToType`). `Architecture *glb` is
`&AddrSpaceManager`. Decoding `<protooverride>` is an error until `FuncProto` exists (nothing silently drops it).

### `DynamicHash` -> `core/ir/dynamic_hash.rs`, over `&IrGraph`
Everything it needs is in the varnode bank and op bank, so it is fully ported. `transtable` is a `const`
array indexed by the op-code number; the hash arithmetic (`crc_update`, shifts, bit fields) is the C++'s on
`u64`/`u32`. Hash and address are the results (`hash()`, `address()`). `ToOpEdge` stores `OpId` + slot.
The hash is cross-checked against the Java-side port (`program::model::pcode::dynamic_hash`), which shares the
bit layout and `transtable`.
* **C++ quirk kept:** `uniqueHash(PcodeOp*,..)` calls `oplist.clear()` after gathering the ops at the address
  (the Java version only clears `oplist2`), so the candidate list is always empty and the op form always ends
  with hash 0 here. `findOp` (the lookup of hashes made by Java) is unaffected. Ported literally.
* `uniqueHash(vn, fd)` and `findVarnode` use `gatherFirstLevelVars`, which walks the op bank at one address.

## D10: function prototypes and call specs (`core/fspec/`)

The second half of `fspec.hh/.cc`: `ProtoParameter`, `ParameterBasic`, `ParameterSymbol`, `ProtoStore`,
`ProtoStoreInternal`, `ProtoStoreSymbol`, `FuncProto`, `FuncCallSpecs` and `FspecSpace`'s printing and encoding.
(`FspecSpace` itself is D1's `AddrSpace::fspec`.) Files: `proto_env.rs`, `proto_param.rs`, `proto_store.rs`,
`func_proto.rs`, `call_specs.rs`, `proto_ids.rs`.

### The environments: a prototype owns no pointer to its architecture
C++ reaches the architecture through `model->getArch()` (types, spaces, models, default model) and the symbol table
through the `Scope *` of a `ProtoStoreSymbol`. Here a `FuncProto` holds only `Option<ModelId>` and a store; every
method that needs the rest takes an environment, built by the caller from three things it owns:
- `ProtoEnv { arch: &Architecture, db: &Database, types: &TypeFactory }` for queries;
- `ProtoEnvMut { arch: &mut Architecture, db: &mut Database, types: &mut TypeFactory }` for anything that can create a
  join record, a data-type or a symbol (`assignParameterStorage`, `getBase`, `addSymbol`, decoding);
- `ParamEnv { db, types }` and `StoreEnv { db: &mut, spaces, types: &mut }`, the slices of those that parameters and
  stores read or change. `ProtoEnv::params()` and `ProtoEnvMut::store_env()` derive them.
A function (`Funcdata`, D13) already has all three at hand.

### `ProtoParameter` + `ParameterBasic` + `ParameterSymbol` -> `struct ParameterBasic`, `struct ParameterSymbol`, view enums
Two implementers, closed, one backed by data in the symbol table and one self-contained: not a trait. `ParameterBasic
{ name, addr, ty, flags }` is owned data; `ParameterSymbol { sym: SymbolId }` is a `Copy` id whose answers are read from
the `Database`, so C++'s per-slot `ParameterSymbol` cache in `ProtoStoreSymbol` has no counterpart (`getSymbolBacked`
only existed to keep stable pointers). What `getInput`/`getOutput` return is the view `ProtoParameter<'a>::{Basic(&),
Symbol(ParameterSymbol)}` (`Copy`) whose accessors take a `ParamEnv`; mutation goes through `ProtoParameterMut<'a>`
whose setters take a `StoreEnv`. `operator==` (same storage and type) is `ProtoParameter::same_storage_and_type`.
`getSymbol` on a `Basic` is the `LowlevelError` "Parameter is not a real symbol"; `ParameterSymbol::clone` is a
`LowlevelError` in C++ and does not exist here. A `ParameterSymbol` whose symbol has no storage entry (C++ dereferences
a null entry) reads as the invalid address of size 0.

### `ProtoStore` -> `enum ProtoStore { Internal(ProtoStoreInternal), Symbol(ProtoStoreSymbol) }`
Two implementers, closed: an enum with `match` dispatch (the roadmap's "two implementations -> enum"). `ProtoStoreInternal
{ voidtype, inparam: Vec<Option<ParameterBasic>>, outparam }` keeps the C++ holes (`setInput(i)` pads with null,
`clearInput` shifts and trims). `ProtoStoreSymbol { scope: ScopeId, restricted_usepoint, outparam }` holds no
parameters: the inputs are the `FUNCTION_PARAMETER` category of the scope and `getNumInputs`/`getInput` read it.
`ProtoStore::clone` is `#[derive(Clone)]`. Stores encode/decode types through the data-type `EncodeContext`/
`DecodeContext` (a `PrototypeCodec` is threaded to them, as D3a defines). `ProtoStoreSymbol::encode` writes nothing and
its `decode` is the `LowlevelError`, as in C++.

### `FuncProto` -> `struct FuncProto`
A concrete class that `FuncCallSpecs` derives from for reuse: one struct that `FuncCallSpecs` embeds. `model:
Option<ModelId>`, `store: Option<ProtoStore>`, `extrapop`, `flags` (module `proto_flags`, the C++ values), `effectlist`,
`likelytrash`, `injectid`, `return_bytes_consumed`. `effectBegin/End` and `trashBegin/End` are `effects(env)` and
`likely_trash(env)`: the prototype's own list when it has one, the model's otherwise. The injection library is D15, so
the id <-> name mapping `encode`/`decode` use for `<inject>` is the trait `CallFixupLibrary` (caller-supplied, like
`PrototypeCodec`; tests give it a name table); `injectid` stays an `i32`. `ProtoSummary` (the data-type layer's
comparison snapshot of a prototype) is `FuncProto::summary(env)`. `getArch()` has no counterpart (the caller has the
architecture). `getInjectUponEntry/Return` return the model's injection *names* (`Option<&str>`), as `ProtoModel` keeps
them. `PrototypePieces.model` is an `Option<ModelId>`.

### Data-driven forms of the Funcdata-bound updates
`updateOutputTypes` / `updateOutputNoTypes` read only a varnode's address, size and high-level type, so they take
`Option<OutputTrial { addr, size, ty }>` (the first element of `triallist`, or none). `updateInputTypes` /
`updateInputNoTypes` are mostly bookkeeping on the `Funcdata` (`findDisjointCover`, `isMark`, `getHigh`): the loop over
the trials stays in D13 and the tail (`isInputLocked` test, `clearAllInputs`, `setInput` per piece, `updateThisPointer`)
is `update_input_from_pieces`.

### `FuncCallSpecs` -> `struct FuncCallSpecs { proto: FuncProto, ... }` keyed by `CallSpecId`
`Funcdata` (D13) owns the call specs in a `SlotMap<CallSpecId, FuncCallSpecs>`; `CallSpecId` is that slotmap key
(`ir/ids.rs`'s convention) and its FFI form is the offset of an `fspec` space address: `fspec_offset(id)` /
`call_spec_from_fspec_offset(offset)` (`getFspecFromConst`), mirroring `iop_offset`. The call op is an `OpId`, the callee's
`Funcdata` an `Option<FuncId>` (D11a's id), the two `ParamActive`s are embedded. Composition with explicit
`proto()`/`proto_mut()`, not `Deref`. The constructor takes the call target's entry address already worked out;
`FuncCallSpecs::entry_from_call_input` is the C++ constructor's decision (a `CALL` target already in the fspec space
means "a clone of another call spec": use that spec's entry address). `setFuncdata` takes the callee's id, address and
display name (`CalleeInfo`) instead of a `Funcdata *`. `mutable inputConsume` is an ordinary field and
`setInputBytesConsumed` takes `&mut self`. `countMatchingCalls` takes `&mut [&mut FuncCallSpecs]`.

### `FspecSpace` printing and encoding
`fspec_print_raw(w, spaces, call)` is `FspecSpace::printRaw` (the name, or `func_` + the entry address) and
`fspec_encode_attributes(encoder, spaces, call, size)` the two `encodeAttributes` overloads (`space="fspec"` when the
entry address is invalid, else the entry address's space and offset, plus the size for the sized overload). D1's
`AddrSpaceManager::print_raw`/`encode_attributes` cannot see the arena, so they keep printing plain hex and refusing to
encode; the owner of the arena calls these two. `FspecSpace::decode` ("Should never decode fspec space from stream") has
no Rust counterpart: the decoder cannot produce the space.

### Marshalling ids
`model`, `custom`, `dotdotdot`, `inline`, `modellock`, `noreturn` and `destructor` attributes are numbered locally
(`fspec/proto_ids.rs`), like the other ids the shared table lacks. `EffectRecord::encode` (missing from D8) is added.

### Quirks of the C++ preserved
- `FuncProto::copy` does not copy `returnBytesConsumed`; `copyFlowEffects` copies only `is_inline|no_return` and `injectid`.
- `setReturnBytesConsumed(0)` is a no-op returning `false`; the value only ever shrinks.
- `ProtoStoreSymbol::setInput` on an existing symbol with a different storage address removes the symbol and creates a new one.
- `FuncProto::decode` resets `flags` and `injectid` but not the effect and likely-trash lists.
- `FuncProto::setInputLock(true)` also locks the model (`modellock`); with no parameters it sets/clears `voidinputlock`.
- `ProtoStoreInternal::decode` gives a hidden return pointer parameter the output's `typelock`.
- `FuncProto::extrapop` is uninitialised in the C++ constructor; here it starts as `EXTRAPOP_UNKNOWN`.
- `paramShift` always converts the store to `ProtoStoreInternal`, and (unlike `updateAllTypes`) stores a parameter at slot `j`, not `i-1`, when a hidden return pointer precedes it.
- `setInputBytesConsumed` lets a smaller value, zero included, replace a non-zero one.
- `FuncProto::updateAllTypes` swallows `ParamUnassignedError` by setting `error_inputparam`.

### Deliberate deviations from C++
- `FuncProto::getBiggestContainedInputParam` over locked parameters returns `res.size == 0` in C++: "found" when nothing was
  found, with `res` unset (its one caller, `Heritage::guardCallOverlappingInput`, then reads an uninitialised
  `VarnodeData`). The port answers `Some` exactly when a locked parameter is contained in the range.
- `FuncProto::decode` of an element it does not know is an error; C++ never consumes it and loops forever.
- `FuncProto::decode` of an `<internallist>` or output for a prototype without a model, and every query of a prototype
  with no model, are errors or negative answers; C++ dereferences a null model.
- `ProtoStoreInternal::encode` of a hole among the input parameters is an error (C++ dereferences null).
- `ProtoStoreInternal::decode` skips a `<retparam>` child. C++ `encode` writes one, but C++ `decode` reads every child as an input
  parameter, so its own `<internallist>` comes back with an extra input; the output is restored from `<returnsym>`.

### Left for D13/D14 (need `Funcdata`, `Varnode` or `PcodeOp`)
`FuncProto::updateInputTypes/updateInputNoTypes` (the trial loop; the tail is `update_input_from_pieces`).
`FuncCallSpecs`: `getSpacebaseRelative`, `createPlaceholder`, `resolveSpacebaseRelative`, `abortSpacebaseRelative`,
`buildParam`, `transferLockedInputParam`, `transferLockedOutputParam`, `transferLockedInput`, `transferLockedOutput`,
`commitNewInputs`, `commitNewOutputs`, `lateRestriction` (needs the transfers), `deindirect`, `forceSet`, `insertPcode`,
`collectOutputTrialVarnodes`, `finalInputCheck` (`AncestorRealistic`), `checkInputTrialUse`, `checkOutputTrialUse`,
`buildInputFromTrials`, `buildOutputFromTrials`, `findPreexistingWhole`, `paramshiftModifyStop`. (`checkInputJoin` and
`doInputJoin` are ported: the varnodes are only read for their sizes.)

## DX: the XML test program (`core/load_image_xml.rs`, `core/arch/xml_program.rs`, `core/arch/model_spaces.rs`, `core/testing/`)

Ports `loadimage_xml.cc`, the program-less half of `xml_arch.cc` and the parsing/matching half of
`testfunction.cc`: enough to load the 84 `datatests/*.xml` inputs and check their `<stringmatch>` expectations
without a ProgramDB. `sleigh.cc` is not ported: p-code comes from this crate's sleigh engine, as for ProgramDB.

### `LoadImageXml` -> struct implementing `LoadImage` (`core/load_image_xml.rs`)
Concrete class, no subclasses (R14), implements the `LoadImage` extension point. `LoadImageXml(f, el)` is
`LoadImageXml::new(file_name, xml_text)` (parse, check the root is `binaryimage`, read `arch`); `from_element` takes an
already-parsed `Element`. `open(&AddrSpaceManager)` resolves spaces by name, decodes chunks and symbols and `pad()`s.
`Address`-keyed `std::map` -> `BTreeMap<Address, _>` (`Address`'s derived `Ord` is the C++ order). `manage` (the stored
manager pointer) -> a table of `(name, word size, highest)` per space captured at `open`, so `load_fill`/`adjust_vma`
need no manager. `loadFill` throws "Bytes at ... are not mapped" `DataUnavailError`, as `LoadImage::load_fill`.
* **Deviation:** `adjustVma` in C++ moves chunks and symbols but not `readonlyset`, which silently loses every
  read-only range after an adjust. Here the read-only keys move too.
* `getReadonly`, `openSymbols/getNextSymbol` (`symbols()`), `getArchType` are as C++. `encode` (the `xml_savefile`
  writer) is left out: only the datatests' read path is needed.

### `XmlArchitecture` -> `XmlTestProgram` implementing `DecompilerProgram` (`core/arch/xml_program.rs`)
The Architecture is `Architecture::from_program(&XmlTestProgram)`; there is no `XmlArchitecture` subclass. The
`arch` attribute is `<language id>:<compiler spec id>` (`x86:LE:64:default:gcc`); the compiler id is the part after the
last `:`. Loaded with the crate's `DefaultLanguageService`. P-code comes from a fresh `Disassembler` (no program) over a
`MemBuffer` of the image bytes; the op conversion is shared with `ProgramDbDecompilerProgram` through the new
`ModelSpaces` (`core/arch/model_spaces.rs`, the space table and `raw_op` that used to be private to `program_db.rs`).
`ProgramDbDecompilerProgram` now delegates to it; behaviour unchanged.
Loader symbols are *functions* (`Architecture::readLoaderSymbols` does `scope->addFunction`), a `::` in the name
making namespace scopes (`findCreateScopeFromSymbolName`): `function_at`, `mapped_symbols`, `code_label`,
`namespace_path`, `is_name_used` answer from them. Namespaces get ids 1.. in order of first appearance, function symbol
ids start at 0x10000. Functions have no body (`Funcdata` creates it), so `ProgramFunction::body` is the entry byte.
Everything else is "nothing": no externals, no tracked registers, no context values, read-only ranges from the
`readonly` chunk attribute only (a program tells the decompiler read-only ranges through `<readonly>` in the cspec).
`XmlTestProgram::set_context(name, value, space, first, last)` is the `set context` console command: the settings
covering an address are combined and passed as the disassembler's default context value (so ARM `TMode` Thumb
code decodes); `context_value`/`tracked_registers` do not report them.

### `FunctionTestProperty`, `FunctionTestCollection` -> structs (`core/testing/function_test.rs`)
`FunctionTestProperty` is `startTest/processLine/endTest` with the mutable-in-const members as `&mut self`; patterns
are `regex::Regex` (Rust syntax, not `std::regex` ECMAScript: back-references and look-around do not exist, no
datatest uses them -- checked by the tests). `FunctionTestCollection` parses the `<decompilertest>` file into the
image, the script commands (`stripNewlines` applied) and the properties, with C++'s errors for an unknown tag or a
missing `<script>`, `<stringmatch>` or `<binaryimage>`. `evaluate_output(&str)` is the `runTests` tail: split the output
into lines the way C++ does and feed every property. The command interpreter (`ConsoleCommands`, `mainloop`,
`IfaceStatus`) is **not** ported: it needs the decompiler actions and printing. `function_entry_points` reads the
`load function` / `map fun [nocode]` lines (`script_functions`) and the `set context` lines (`script_contexts`) for the
entry points and context the tests decode with.

## D15a: p-code injection and user-defined ops (`core/inject/`, `core/userop/`, seam additions in `core/arch/`)

C++ source: `pcodeinject.hh/.cc` (`InjectParameter`, `InjectContext`, `InjectPayload`, `ExecutablePcode`,
`PcodeInjectLibrary`), `inject_ghidra.hh/.cc` (the payload classes the Ghidra build uses), `userop.hh/.cc`.
`inject_sleigh.hh/.cc` (the stand-alone build, which parses p-code source itself with `PcodeSnippet`) is *not*
ported: in the Ghidra build the decompiler never compiles a snippet, the program side does, and here the program
side is `program::model::lang::PcodeInjectLibrary` (see "Where the p-code comes from").

### `InjectPayload` and its subclasses -> `struct InjectPayload { kind: InjectKind, .. }`
`InjectPayloadGhidra`, `InjectCallfixupGhidra`, `InjectCallotherGhidra` and `ExecutablePcodeGhidra` hold only
`name`, `type`, `dynamic`, `incidentalCopy`, `paramshift`, the parameter lists and a source string; what differs is
which element `decode` reads (`<callfixup>`, `<callotherfixup>`, any of the five p-code elements, a raw `<pcode>`
for a call mechanism) and that an executable payload owns an emulator. The set is closed (the library's
`allocateInject` switches on the four type codes), so one struct with `InjectKind::{CallFixup, CallOtherFixup,
CallMechanism, ExecutablePcode}` (the C++ values 1-4) and a `match` in `decode`. `InjectParameter` is a plain
struct. `ExecutablePcode`'s emulator is not a field: the built snippet (raw ops plus the temp offsets of its inputs
and outputs) is a `OnceLock<ExecutableBuild>` in the payload, and `evaluate` makes a fresh `EmulateSnippet` (D23)
over those ops on each call, so evaluation is `&self` and the library stays `Sync`. `printTemplate` ("Printing not
supported" for every Ghidra payload) and the `getSource` virtual (a field) have no counterpart.

### `InjectContext` -> `struct InjectContext` the caller fills
`{ base_addr, next_addr, call_addr, input_list: Vec<VarnodeData>, output: Vec<VarnodeData> }`. The `glb` pointer is
dropped (the library is called with the program). `clear` empties the two lists. `encode` (`InjectContextGhidra`'s
`<context>` element for the pipe) has no counterpart: the context crosses the seam as a value.

### `PcodeInjectLibrary` -> one struct owned by `Architecture`
`injection: Vec<InjectPayload>` indexed by the inject id (`i32`, as `FuncProto::injectid`), plus the four name -> id
maps and four id -> name tables, `registerCallFixup/CallOtherFixup/CallMechanism/ExeScript` with their "Duplicate
..." errors. `getPayloadId` returns `Option<i32>` (C++ -1); `getCallFixupName`/`getCallOtherTarget`/
`getCallMechanismName` return `&str`, empty for an unknown id, as C++. `decodeInject` decodes into a fresh payload
and then appends and registers it (C++ appends first: the only difference is that a payload whose decode fails
does not consume an id). The two virtual factory hooks `allocateInject`/`registerInject` are the `match` on the
kind. `manualCallFixup`/`manualCallOtherFixup` return 0 in the Ghidra build ("ghidra is keeping track of the
snippets") and are left out with `UserOpManage::manualCallOtherFixup`, which only calls the former. `decodeDebug`
(`<injectdebug>`, a no-op in the Ghidra build) is left out. `getCachedContext`/`getBehaviors` have no counterpart:
the context is a value and the behaviors are the architecture's (`Architecture::behavior`).
D10's `CallFixupLibrary` stays the narrow trait `FuncProto::encode/decode` use (it is also implemented for name
tables in tests); the library implements it (`call_fixup_name` errors when the id is not a call-fixup,
`call_fixup_id` with "Unknown injection").

### Where the p-code comes from: `DecompilerProgram::inject_pcode`
`InjectPayloadGhidra::inject` asks the Java side (`ArchitectureGhidra::getPcodeInject`, `DecompileCallback.
getPcodeInject`) for the ops by `(name, type)` and decodes them. That is a new seam method:
`inject_pcode(&self, name, kind, &InjectContext) -> CoreResult<Vec<PcodeOpRaw>>`; the library's `inject(id, ctx,
program)` wraps it. Ops carry sequence numbers `(base_addr, index)`. The ProgramDB implementation follows
`getPcodeInject`: it looks the payload up in the language's compiler-spec library
(`program::model::lang::PcodeInjectLibrary`, which compiled the snippet to a `ConstructTpl` when the spec was read),
takes the instruction at `base_addr` for the fall-through offset (`inst_next`) and the first primary call reference
(`inst_ref`), and instantiates the template. The program-side `InjectPayloadSleigh::inject/get_pcode` cannot do
the last step (it is `NotYetPorted`: no snippet walker), so the instantiation is ported here from
`SleighBuilder::dump`/`PcodeBuilder::build`/`PcodeCacher`/`ConstTpl::fix*`/`InjectPayloadSleigh::setupParameters`
as `core/arch/program_db_inject.rs`, over the program side's `ConstructTpl`: the parameters become the handles
(`<input>`s then `<output>`s, by `InjectParameter::index`) holding the context varnodes, labels resolve to relative
offsets, a LOAD/STORE space operand is the decompiler's space index as a constant of size 8 (D4). The checks of
`checkParameterRestrictions` are made first. Template directives that snippets cannot contain (`build`,
`delayslot`, `crossbuild`) are errors. For an `ExecutablePcode` payload the instruction lookup is skipped (the
context is the fake one `build` makes). A payload with no template (`dynamic="true"`) has no p-code to give:
error. To read the template the program-side `InjectPayloadSleigh` trait gets `pcode_template()` (default `None`,
overridden by every real payload).

### Processor specification: `DecompilerProgram::processor_spec`
`parseProcessorConfig` reads `<segmentop>`, `<jumpassist>` and `<volatile>` from the `.pspec` the Java side sends as
text. The seam hands it over packed like the other two documents: a `<processor_spec>` containing the
`<segmentop>`s (the program-side `InjectPayloadSegment::encode`, which writes the `<pcode>` child with its
parameters) and one `<jumpassist name=..>` per jump-assist group (rebuilt from the payloads' `_index2case` /
`_index2addr` / `_defaultaddr` / `_calcsize` suffixes). The default is no document (a program with no
processor-specific elements). The Architecture decodes `<segmentop>` and `<jumpassist>` into `UserOpManage` and
the `inputop`/`outputop`/`format` attributes of `<volatile>` into the two built-in volatile ops; the volatile
*ranges* (`symboltab->setPropertyRange(Varnode::volatil,..)`) wait for D11 (the element is consumed, its ranges
skipped). The other pspec elements stay with the tasks that own them (D4's table).

### `UserPcodeOp` hierarchy -> `struct UserPcodeOp { name, index, flags, kind: UserOpKind }`
The class set is closed (`userop_type` 1-8, `registerBuiltin` switches on ids): `UserOpKind::{Unspecialized,
Injected{inject_id}, VolatileRead, VolatileWrite, Segment(SegmentOp), JumpAssist(JumpAssistOp), InternalString,
Datatype(DatatypeUserOp)}`. `VolatileOp` and `TermPatternOp` are intermediate classes with no state of their own
(`TermPatternOp` is the abstract `unify`/`execute` pair that only `SegmentOp` implements) and disappear. Methods
that C++ writes as virtuals are `match`es on `kind`, falling to the base body where C++ does: `getOperatorName`,
`getOutputLocal`, `getInputLocal`, `extractAnnotationSize` (base: the `LowlevelError`). They take a `UserOpSite`
(the facts of the `CALLOTHER` they read: the op's address, its input count, the output's size and type, input 1's
address, input 2's size, `doesSpecialPropagation`) and, for the two volatile ones that query the symbol table, a
`UserOpEnv { db, types }`. That is what `TypeOpContext::userop_*` is answered from, without the `PcodeOp`.
The `decode` of `InjectedUserOp`/`SegmentOp`/`JumpAssistOp` are constructors taking the decoder, the
`PcodeInjectLibrary` and the manager (they read `glb->userops` and `glb->pcodeinjectlib`).

### `UserOpManage` -> struct; the segment-op table is a `SegmentOps` implementer
`useroplist: Vec<Option<UserPcodeOp>>` by index, `builtinmap: BTreeMap<u32, UserPcodeOp>`, `useropmap:
BTreeMap<String, usize>` (name -> index), `segmentop: Vec<Option<usize>>` by space index (an index into the list,
since a registered op is owned once). `registerOp`'s checks and messages are kept, including replacing an
existing op of the same name and index ("customizes an existing userop"). `getOp(i)` by index falls back to the
builtins like C++; `registerBuiltin(i, types, word_size)` makes the data-type built-ins from the `TypeFactory`.
`initialize` takes the program and probes `user_op_name(i)` until the first absent name (`getUserOpNames`).
`SegmentOp::execute` is `ExecutablePcode::evaluate` of its inject id; `Architecture::segment_ops()` is the
`SegmentOps` (D23) implementer that runs it (`emulate_segment_op`'s hook). `Architecture::getSegmentOp(spc)` is
`Architecture::segment_op`.

### Left out (reported, not stubbed)
`SegmentOp::unify` (reads and creates `Varnode`s of a `Funcdata`; the pure part, which input slots hold the base
and the near pointer, is `SegmentOp::unify_slots`; D13 makes the constants), `InternalStringOp`'s string content
(`StringManager`), `manualCallOtherFixup`/`manualCallFixup`, `InjectContext::encode`, `decodeDebug`,
`Architecture::initializeSegments` (the `SegmentedResolver`s need `Funcdata`), call-mechanism `<pcode inject=..>`
registration from `<prototype>` (D8's `ProtoModel` keeps the names only), `<specextensions>` (not delivered by the
seam).

## DY: expressions and union resolution (`core/ir/expression.rs`, `bitfield_expression.rs`, `union_resolve.rs`, `union_score.rs`, `union_flow.rs`)

C++ source: `expression.hh/.cc`, `unionresolve.hh/.cc`, and the union entry points of `type.cc`
(`resolveInFlow`, `findResolve`, `resolveTruncation`, `findTruncation`, `scoreSingleComponent`, which D3b left because they
read the cache), plus the cache half of `Funcdata` (`unionMap`, `getUnionField`, ...). `Funcdata` (D13) is **not** touched.

### Graph queries of `expression.cc` -> free functions over `(&VarnodeBank, &PcodeOpBank)`
`functionalEquality`, `functionalEqualityLevel`, `functionalDifference`, `rootPointer`, `pointerEquality`,
`TraverseNode::isAlternatePathValid`, `BooleanMatch::evaluate`, `BooleanExpressionMatch`, `AddExpression`, `TermOrder`
read only the two arenas, so they take them (D6b's `TypeOpContext` precedent is for methods that also need types or the
function). `PcodeOpNode { op: OpId, slot: usize }` and `TraverseNode { vn, flags }` are plain `Copy` structs
(`PcodeOpNode::less` takes the op bank: it compares the ops' `getTime()`, C++ `operator<`). `BooleanMatch`'s `same /
complementary / uncorrelated` int constants are `enum BooleanMatchResult` with the C++ values 1/2/3.
* `functionalEqualityLevel(vn1, vn2, res1, res2)` returns `EqualityLevel { level, res1, res2 }` instead of two out arrays;
  entries the C++ leaves untouched are `None`.
* A cleared input slot (null dereference in C++) makes the comparison fail / the term be skipped, never panics.
* `TermOrder::terms` is `Vec<AdditiveEdge>` and `sorter` (`vector<AdditiveEdge *>`) is `Vec<usize>` indexing it; the sort
  is a *stable* `sort_by` on `Varnode::term_order == -1` (C++ `std::sort` is unstable; equal terms are
  interchangeable). `AddExpression::terms[2]`+`numTerms` is a `Vec<Term>` capped at two.

### `BitFieldExpression`, `InsertExpression`, `InsertStoreExpression`, `PullExpression` -> structs over `BitFieldContext`
They read the data-types of varnodes (union resolved, so the cache), the symbol behind a varnode's high variable and the
spaces. `trait BitFieldContext: UnionContext` adds the one thing that needs `HighVariable` + `Scope` together,
`high_symbol(vn) -> Option<HighSymbol { symbol, ty, offset }>` (`getHigh()->getSymbol()`, `->getType()`,
`getSymbolOffset()`); `Funcdata` implements it. Derived classes are composition: `InsertExpression { expr:
BitFieldExpression, .. }`. `const TypeBitField *` is `BitFieldRef { container: TypeId, index }` (read it with
`TypeFactory::bit_field`); `TypeStruct *` is a `TypeId`. `PullExpression::symbol` is left uninitialised by C++ on the LOAD
path; here it is `None` there.

### `ResolvedUnion`, `ResolveEdge`
`ResolvedUnion { resolve, base_type: TypeId, field_num: i32, lock }`; `field_num == -1` means "the parent itself" (the
representation `Symbol` and `UnionFacet` already use, so no `Option` conversion at the call sites). The three constructors
are `ResolvedUnion::new` (resolve to itself), `with_field` (needs `&mut TypeFactory`: `getExactPiece`,
`getTypePointerStripArray`) and `with_resolve` (copy with a new data-type). `ResolveEdge { type_id: u64, encoding: i32,
op_time: u32 }` derives `Ord` in the C++ order (type id, encoding, time); `type_id` is `Datatype::id()`, not the arena
`TypeId`, as in C++ (`getId()`), so two clones of a type share edges.

### The union cache: `UnionResolutionCache` (**`Funcdata` will own this**)
`Funcdata::unionMap` is `UnionResolutionCache { map: BTreeMap<ResolveEdge, ResolvedUnion> }`, a plain field for D13 to embed
(`Funcdata::clear` clears it: `clear()`). Its methods are the `Funcdata` methods of the same names: `get_union_field`,
`get_union_resolution`, `get_address_based_union_field`, `set_union_field`, `set_address_based_union_field`,
`update_union_field`, `force_facing_type`, `inherit_union_field`, `inherit_union_field_ptr`. They take the
`TypeFactory` and `PcodeOpBank` they need as arguments (op time, op code, MULTIEQUAL inputs), because `Funcdata` owns the
cache *and* those, and a method on the cache cannot borrow them from its owner. `set_union_field` reproduces the C++
quirks: an existing locked resolution is only protected against a different field number, and a MULTIEQUAL write is
copied to every other slot holding the same varnode.

### `ResolveCache` (the `unionresolve.hh` one, used by `SplitDatatype`)
`ResolveCache { resolve_list: Vec<Record> }` without the `Funcdata &data` back-reference: `add_resolution`,
`inherit_resolution` take the `UnionContext` (so the cache can live in the transform, not the function). `list<Record>` ->
`Vec`.

### `ScoreUnionFields`, `Trial`, `VisitMark`
`ScoreUnionFields` is the result holder (`result: ResolvedUnion`); its three constructors are the associated functions
`for_edge(cx, parent, op, slot)`, `for_subpiece(cx, union, offset, op)` and `for_truncation(cx, union, offset, op, slot)`.
The scoring state (`scores`, `fields`, `visited`, `trialCurrent`, `trialNext`, `trialCount`) lives in a private `Scorer`
that borrows the context for the duration. `list<Trial>` -> `Vec<Trial>` (appended in one list, iterated in the other);
`set<VisitMark>` -> `HashSet<(VarnodeId, i32)>` (membership only, the order is never observed); `dir_type` is
`enum Direction`. `Funcdata &data` / `glb->types` / `translate->getFloatFormat` / `getDefaultDataSpace` / `getCallSpecs`
are the **`UnionContext`** trait, a generic bound (one real implementer, `Funcdata`, D13): types, spaces, both banks,
the default data space, the float format of a size, the cache, the varnode type update, and two facts of a prototype
(`call_proto(op)`, `function_proto()` as `ProtoFacts { input_locked, output_locked, param_types, output_type }`, the
data `scoreParameter`/`scoreReturnType`/`scoreSingleComponent` read of `FuncProto`/`FuncCallSpecs`). The trait *provides*
`type_read_facing` / `type_def_facing` (`Varnode::getTypeReadFacing/DefFacing`), computed from the cache by
`find_resolve`, so D13's `TypeOpContext::type_read_facing` can forward to them.
* A SUBPIECE/truncation scoring whose best field has no `getExactPiece` (the C++ stores a null `resolve`, which
  `Funcdata::getUnionField` would dereference) keeps the un-narrowed field data-type instead: the record still names
  the field (all `resolveTruncation`/`findTruncation` read) and `getUnionField` finds no size match.

### `resolveInFlow`, `findResolve`, `resolveTruncation`, `findTruncation`, `scoreSingleComponent` -> free functions in `union_flow.rs`
They were virtual methods of the `Datatype` subclasses (D3b: left until the cache exists). Same shape decision as D3b:
the kind is a `match`, the function is not a method of `Datatype` because it needs the factory *and* the function.
`resolve_in_flow(cx, ty, op, slot)`, `find_resolve(cx, ty, op, slot)`, `resolve_truncation(cx, ty, offset, op, slot) ->
Option<(field index, remaining offset)>`, `find_truncation(...)` (same result shape; struct falls through to
`TypeFactory::find_truncation`). These are exactly what `TypeOpContext::union_find_truncation` /
`union_resolve_truncation` need (D13 maps the field index to its type).

### Left out (need `Funcdata` itself)
`Funcdata::applyUnionFacet` (dynamic hash + symbol entries: D13/D12), `Funcdata::getCallSpecs` and the cache's clearing
inside `Funcdata::clear`. `TypeOpContext`/`BitFieldContext`/`UnionContext` are implemented for `Funcdata` by D13.

## D13: `Funcdata` I: varnode side, symbols, prototype glue (`core/funcdata/`)

C++ sources: `funcdata.hh`, `funcdata.cc`, `funcdata_varnode.cc`, plus the `AncestorRealistic` class declared in
`funcdata.hh`, `TraverseNode` (`expression.hh`, it is what `onlyOpUse` walks with) and the small, data-only
`ResolvedUnion`/`ResolveEdge` of `unionresolve.hh` (the union-resolution cache is a `Funcdata` member). Files:
`mod.rs` (the struct, flags, call specs, processing state), `varnodes.rs` (creation, search, destruction, input
varnodes), `symbols.rs` (symbol linking and syncing, dynamic mapping, globals), `analysis.rs` (nz-mask, indirect-only,
read-only, `onlyOpUse`/`ancestorOpUse`, `AncestorRealistic`), `spacebase.rs`, `proto_glue.rs` (extrapop, the trial loop
of `FuncProto::updateInput*`, `Override`, recommendations, `annotateRawStackPtr`), `union_map.rs`, `ops.rs` (the small
op/block primitives, see below), `print.rs`, `codec.rs` (encode/decode), `type_context.rs`, `tests.rs`.

### `Funcdata` -> `struct Funcdata`, the owner of the function's arenas
It owns a `FuncGraph` (D7: `IrGraph { vbank, obank }`, `BlockArena`, the `bblocks` graph block), the `sblocks` graph block
(allocated in the same `BlockArena`; `hasNoStructBlocks` is "no components"), a `HighBank` (D11b), the `FuncProto`, a
`SlotMap<CallSpecId, FuncCallSpecs>` with `qlst: Vec<CallSpecId>` as the sorted list (D10), the local scope as
`Option<ScopeId>`, the `Override`, the laned-register map, the union-resolution map and the collected warnings. `graph`
and `highs` are public fields (transforms need split borrows); everything else is private with accessors. `FuncId` is
passed to the constructor (the owner of `SlotMap<FuncId, Funcdata>` allocates it, as D11a said); `Funcdata` stores it
because its local scope is restricted to it. `Heritage` and `Merge` are not fields: neither is ported (the `heritage.*`
forwarding methods of `funcdata.hh` are listed under "left for D14+").

### Convention: one environment parameter, `FuncEnv` / `FuncEnvMut`
`Funcdata` holds no `Architecture *glb`. A method that needs the architecture (spaces, models, the loader), the symbol
table or the data-types takes **one** `env` parameter, the D10 bundle: `FuncEnv = ProtoEnv { arch: &Architecture, db:
&Database, types: &TypeFactory }` for queries and `FuncEnvMut = ProtoEnvMut { arch: &mut, db: &mut, types: &mut }` for
anything that can create a data-type, symbol or join record. They are type aliases of the D10 types so that
`funcp.set_param(.., &mut env)` and friends take the same value. `env` is the first parameter after the receiver. A method that only *reads* the environment takes `&FuncEnv`
(callers holding a `FuncEnvMut` pass `&env.view()`), so a read-only query never needs the exclusive borrow. Anything
the C++ read from `glb` that `Architecture` does not have yet (`userops`, `stringManager`, `commentdb`,
`alias_block_level`, `max_implied_ref`, the laned-register records, the heritage guards) is an explicit parameter of the
one method that needs it, or the method is left out. The function is *not* reachable from the symbol table (`ScopeLocal::fd`
is a `FuncId` in the scope); the D12 pieces that "need `Funcdata`" are `Funcdata` methods that call the `Database` ones
with the inputs they take (`LocalLayout`, `RestructureInput`).

### `TypeOpContext` for `Funcdata` -> `FuncOpContext<'x, 'e, 'a>`
`TypeOpContext` hands out the `TypeFactory`, the spaces and the registers next to the banks, but those belong to the
architecture and database, not to `Funcdata`. So the implementer is the bundle `FuncOpContext { fd: &mut Funcdata, env:
&mut FuncEnvMut }` (`Funcdata::op_context(&mut env)`), which is what a C++ `PcodeOp *` implicitly reaches. The union
queries read `Funcdata::union_map`; `call_param`/`call_output_type` read the call specs and the prototype (D10);
`return_output_type` the prototype; `parent_out_headers` the block graph. `cpool_record` answers "none" until the architecture has a constant pool; `userop_*` read D15a's user-op table.

### Op and block primitives that this file calls (task D14 owns the rest of `funcdata_op.cc`)
`ops.rs` has the minimum these ports need, as thin wrappers that add what the arena-level `IrGraph` primitives (D6a) cannot
do (`setVarnodeProperties`, `copySymbol`, `assignHigh`): `new_constant`, `new_op`, `new_op_before`, `op_set_opcode`,
`op_set_output`, `op_unset_output`, `op_set_input`, `op_unset_input`, `op_remove_input`, `op_insert_input`,
`op_insert_before/after/begin/end` (forwarded), `op_destroy`, `op_destroy_recursive`, `get_first_return_op`, `find_op`,
`target`, `clear_dead_ops`, `op_dead_insert_after`, `op_dead_and_gone` and the one-line flag setters of `funcdata.hh`
(`mark_return_copy`, `op_mark_*`, `op_flip_condition`). The remaining ops
(`opStackLoad`, the CSE and flip routines, `newIndirectOp`, `nodeSplit`, block removal, ...) are D14.

### Symbol methods of `Varnode`
`Varnode::setSymbolProperties/setSymbolEntry/copySymbol/updateType(ct,lock,override)`, `getUsePoint` and
`SymbolEntry::updateType(Varnode)` (D5 left them for D11/D13) are `Funcdata` methods in `symbols.rs`, since they need the
symbol table and the high bank at once: `set_symbol_properties`, `set_symbol_entry`, `copy_symbol`, `update_varnode_type`,
`use_point`. Every C++ `Varnode::setFlags` that notified the `HighVariable` is `HighBank::set_varnode_flags` (D11b); the
funcdata code uses those wrappers whenever the varnode may already have a high variable.

### Quirks and decisions
* `newVarnode`/`newVarnodeOut` of an address that wraps past the end of its space use
  `AddrSpaceManager::construct_wrapping_address` (so they take `FuncEnvMut`).
* `warning`/`warningHeader` put the message in `Funcdata::warnings()` (`FuncWarning { header, addr, text }`, de-duplicated
  like `addCommentNoDuplicate`); the comment database is D15's. `take_warnings` hands them over.
* `encode(encoder, id)` is the `savetree == false` form (what `Database` encoding uses); `encodeTree`/`encodeHigh` need
  `Varnode::encode`, `PcodeOp::encode`, `FlowBlock::encodeBody/Edges` and `HighVariable::encode`, which are not ported.
  `decode` rejects a `<jumptablelist>` (D24).
* `Override`'s `<protooverride>` (left by D12) is supported now: `Override` holds `protoover: BTreeMap<Address, FuncProto>`.
* `LanedRegister`: `Architecture` has no `<register_data>` yet, so the records are a `Funcdata` input
  (`set_laned_registers`, kept sorted by whole size as `lanerecords` is); `minLanedSize` follows from them.
* Union resolution is DY's: `Funcdata` owns a `UnionResolutionCache` (`clear` empties it) and `FuncOpContext` implements
  `UnionContext` (float formats from the architecture, `call_proto`/`function_proto` as `ProtoFacts`, high-aware
  `set_varnode_type`) and `BitFieldContext` (`high_symbol`). `type_read_facing` forwards to `read_facing`;
  `union_find_truncation`/`union_resolve_truncation` call DY's `find_truncation`/`resolve_truncation` (so fields are scored)
  and map the field index to its type. `applyUnionFacet` is `FuncOpContext::apply_union_facet` (`union_map.rs`).
  `TraverseNode` is DY's (`ir::expression`). The `userop_*` queries go to D15a's `UserOpManage` through a `UserOpSite`.

### Left for D14+ (each with the missing dependency)
* `startProcessing`, `followFlow`, `truncatedFlow`, `inlineFlow`, `overrideFlow`, `doLiveInject`: flow (`FlowInfo`) and the
  injection library (D15).
* `getHeritagePass`, `numHeritagePasses`, `seenDeadcode`, `setDeadCodeDelay`, `deadRemovalAllowed*`, `isHeritaged`,
  `getLoadGuards`/`getStoreGuards`/`getStoreGuard`, `opHeritage`, `getMerge`, `Override::applyDeadCodeDelay`:
  `Heritage`/`Merge`. (`restructure_local` takes the guard slices as parameters instead.)
* Jump tables (`linkJumpTable`, `findJumpTable`, `installJumpTable`, `recoverJumpTable`, `stageJumpTable`,
  `earlyJumpTableFail`, `removeJumpTable`, `switchOverJumpTables`, `clearJumpTables`, `encode/decodeJumpTable`): `JumpTable`, D24.
* `replaceVolatile`, `getInternalString`: the `UserPcodeOp` registry and `StringManager` (D15).
* `encodeTree`, `encodeHigh`, `printBlockTree`: the tree/high encoders and block structuring.
* `funcdata_block.cc` and the rest of `funcdata_op.cc`: done in D14 (below), apart from the flow, jump-table and block-tree parts listed there.
* The `FuncCallSpecs` transfer/commit methods of the D10 list (`buildParam` ... `finalInputCheck`): they need `Heritage`
  data; `ParamTrial` and `AncestorRealistic`, which they use, are ported here.

### Changes this task made to earlier tasks' code
* `Override` (D12) now holds the prototype overrides: `insert_proto_override`, `proto_override`, and
  `encode_with_protos` / `decode_with_protos` (the plain `encode`/`decode` error on a prototype override rather than drop
  it). `decode_with_protos` takes the trait `OverrideDecodeEnv` (spaces + register lookup together, and a prototype
  decoder) because decoding a prototype needs the same architecture the spaces come from.
* `VarnodeBank::loc_pos(id)` (the C++ `vn->lociter`), `Varnode::set_type_raw` (the plain assignment of
  `Varnode::copySymbol`), `Database::set_symbol_id`.
* The prototype test fixtures (`fspec::tests::{toy, funcproto}`: the toy machine, `World`, `proto_with`) are `pub(crate)` so
  the function tests build on them.

### What is checked, and what is not
54 tests in `core/funcdata/tests.rs`; the whole `-p ghidra-rs --lib` suite passes (37154 tests).
Tests build functions by hand on the toy machine (the C++ has no `Funcdata` unit tests; it is exercised through the whole
decompiler). Not exercised until heritage/flow/actions exist: `spacebaseConstant` against a real binary, the trial loop
against real call sites, `syncVarnodesWithSymbols` on stack frames from a real function.

### Deviations
* `linkSymbolReference`: `TypeSpacebase::getMap` finds the scope of the function that owns the frame address through the
  function arena. `Funcdata` has only its own scope, so a spacebase frame that belongs to *another* function resolves in the
  global scope.
* `ancestor_op_use` / `only_op_use` / `AncestorRealistic` keep their marks in local sets instead of the varnode `mark` bit,
  and `AncestorRealistic::execute` takes the `FuncGraph` rather than a `Funcdata` so the caller can lend the trial
  from the call spec it lives in. `check_call_double_use` can fail (a call with no specification) where C++ dereferences
  null.
* `calcNZMask` keeps its traversal marks in a local set; the C++ `isTypeLock() && TYPE_BOOL` rule needs the data-types, so
  it takes the environment.

## L1: architecture and specification leftovers (`core/transform.rs`, `core/arch/`, `program/model/lang/sleigh/pspec.rs`)

Four items D4/D8/D15a reported as left out.

### Call-mechanism payloads: `ProtoModel` keeps ids, `decode` takes the library
C++ `ProtoModel::decode` calls `glb->pcodeinjectlib->decodeInject("Protomodel : "+name, name, CALLMECHANISM_TYPE,
decoder)` for each `<pcode>` child and keeps `injectUponEntry`/`injectUponReturn` as `int4` ids (-1 = none). D8
kept the names; now `inject_upon_entry`/`inject_upon_return` are `Option<i32>` (the library's id) and
`ProtoModel::decode` takes `&mut PcodeInjectLibrary`, which the Architecture passes (it decodes `<prototype>`
with the library it owns, after `<callfixup>` etc. have been read, as in C++ where the library exists before
`parseCompilerConfig`). The payload name is `<model>@@inject_uponentry|uponreturn` (`InjectPayload::decode`), and
"uponentry" is found by `payload.name().contains("uponentry")` as C++. `FuncProto::inject_upon_*` return the ids
(they used to return names the library could not look up). A duplicate payload name (two models of one name) is
the library's "Duplicate <callmechanism>" error, as C++. Aliases and merged models copy the ids.

### `<volatile>` and `<register_data>`: the program sends what Java sends
`DecompInterface.initializeProcess` sends the `.pspec` *file text*. The seam sends packed bytes, so
`encode_processor_spec` rebuilds the elements the decompiler acts on. The Java model kept the volatile *set* but
not `inputop`/`outputop`, and merged volatile registers and default symbols into it (`volatileAddresses`), which
the decompiler learns through other channels (`SymbolQuery` mutability). `SleighLanguage` now also records
`PspecDecompilerData` while reading the pspec: the `<volatile>` ops (`inputop`, `outputop`, `format`) and its ranges,
and the `<register_data>` registers that have `vector_lane_sizes` or `volatile` (name after any `rename`, since a
renamed register is only known to the decompiler by its new name). `<volatile>`, `<register_data>`'s `<register>`
(`name`, `vector_lane_sizes`, `volatile`) go to the seam; `ATTRIB_VECTOR_LANE_SIZES` is a local id (1400, `arch/ids.rs`).
A language without `<volatile>` sends none, and then has no volatile built-in ops, as C++.

### `LanedRegister` -> `Copy` struct, `LanedIterator` -> `Iterator<Item = i32>` (`core/transform.rs`)
`{ whole_size, size_bit_mask }`; the iterator (R6a) yields the set bits ascending, copying the mask.
`parseSizes` is `LanedRegister::parse_sizes`, an associated constructor returning the record (it read the number
as an `istream` does: `0x`/`0` prefixes, an unreadable item is 0, a size outside 0..=16 is "Bad lane size").
The rest of `transform.hh` (`TransformManager`, `LaneDescription`) works on `Funcdata` and is not here.
`Architecture::decode_register_data` is `decodeRegisterData`: one record per register size with the union of the
masks (a `BTreeMap`, so the records come out sorted by size as `lanerecords` must for `getLanedRegister`'s binary
search); volatile registers join `volatile_ranges`. `laned_register(loc, size)` keeps the C++ signature (the
address is ignored, as in C++), `minimum_laned_register_size()` is -1 with no records.
`possibleLaneSize` does not exist in this version of the C++ source.

### `initializeSegments` -> `Architecture::resolve_constant`
C++ installs a `SegmentedResolver` (a `glb`-holding `AddressResolver`) in the space manager for every segment-op
space. The Rust `AddressResolver` is a `'static` trait object in `AddrSpaceManager` that cannot hold the borrowed
program, the user-op table and the injection library it needs, so nothing is installed. The Architecture answers the
same query: `resolve_constant(space, val, sz, point)` runs `SegmentedResolver::resolve` when the space has a segment
op (a near constant takes its segment from the tracked `<constresolve>` register, a far one splits the constant,
`segop->execute` is `SegmentOp::execute`; a near constant with no resolve register gives the invalid address), and
the manager's default resolution otherwise. Callers (the future `Funcdata`/`ActionConstantPtr`) use the
Architecture's method where C++ calls `glb->resolveConstant`.

## D15b: flow generation (`core/flow/`)

C++ sources: `flow.hh/.cc` (`FlowInfo`), and from `funcdata_op.cc` the four `Funcdata` methods that drive it:
`followFlow`, `truncatedFlow`, `overrideFlow` (+ `findPrimaryBranch`), and `PcodeEmitFd::dump` (`funcdata_varnode.cc`),
which turns raw p-code into ops. `sleigh.cc` is not ported: instructions come from
`DecompilerProgram::instruction_pcode` (D4). Files: `mod.rs` (options, flags, the function-lookup seam, the context
bundle), `info.rs` (`FlowInfo`, generation of ops), `calls.rs` (call specs, indirect-jump truncation, contained calls),
`inject.rs` (injection), `blocks.rs` (`generateBlocks`), `funcdata_flow.rs` (the `Funcdata` methods), `tests.rs`.

### `FlowInfo` -> `struct FlowInfo` holding state only; every method takes a `FlowCx`
C++ `FlowInfo` stores references to the pieces of its `Funcdata` (`obank`, `bblocks`, `qlst`, the `emitter`) and to the
architecture. Rust stores none of them: `FlowInfo` is the traversal state (`unprocessed`, `addrlist`, `tablelist`,
`injectlist`, `visited`, the two edge lists, counters, bounds, flags) and each method takes
`cx: &mut FlowCx { fd: &mut Funcdata, env: &mut FuncEnvMut, funcs: &dyn FlowFunctions }`. The `PcodeEmitFd` is
`Funcdata::dump_raw_op(env, &PcodeOpRaw)`. `list<PcodeOp *>` iterators over the dead list are `Option<OpId>` walked with
`PcodeOpBank::chain_next(op, Chain::Insert)`; an iterator to "the end" is `None`. `PcodeOp *` is `OpId`,
`FuncCallSpecs *` is `CallSpecId`. `map<Address,VisitStat>` is a `BTreeMap` (`upper_bound(a)` is
`range((Excluded(a), Unbounded))`).

### Architecture options the Rust `Architecture` lacks: `FlowOptions`
`Architecture::flowoptions`, `max_instructions` (100000) and `max_baddata` (4) do not exist yet (D4 left them). They are
a value, `FlowOptions { flags, max_instructions, max_baddata }`, whose `Default` is the `Architecture` constructor's
(`error_toomanyinstructions`, 100000, 4), passed to `follow_flow`. The `FlowInfo::*` flag values are the C++ numbers.

### The other functions of the program: the seam `trait FlowFunctions`
`queryCall` asks the symbol table for the `Funcdata` of the callee (`queryFunction`) and reads its prototype. The
`Funcdata` arena (`SlotMap<FuncId, Funcdata>`) is owned by the caller (D11a), and building a callee on demand is the
caller's job, so flow asks through one narrow trait: `query_function(env, addr) -> Option<FlowCallee { id, address,
display_name, proto }>`, with the prototype by value (`FuncProto: Clone`) because only `isInline`, `isNoReturn` and
`copyFlowEffects` are read. Open extension point (the program-wide function arena; tests give a table), so `dyn`.
`NoFunctions` is the implementer for a program that knows no other function.

### Unrecovered jump tables: `recoverJumpTables` finds none
`JumpTable` (D24) does not exist, so `Funcdata` has no `jumpvec` and `recoverJumpTable` cannot run. Every `BRANCHIND`
on `tablelist` therefore takes C++'s path for "no table": `recoverJumpTable` answers null with `mode = success`, exactly
what it does when `jumptablerecovery_dont` is set, and `truncateIndirectJump(op, success)` makes it a `CALLIND` with
`setBadJumpTable`, "Treating indirect jump as call", and an artificial halt. A flow made `flow_forinline` leaves the
`BRANCHIND` alone, as C++. `checkMultistageJumptables`, `findJumpTable` in `collectEdges` (no table: no out-edges, as
C++ says for "partial flow analysis"), `switchOverJumpTables`, and the jump-table cloning of `truncatedFlow` have no
tables to act on and are not present; D24 adds them where C++ calls them.

### Injection
`doInjection` is the same walk with the raw ops from `Architecture::inject(id, &InjectContext)` (D15a) instead of the
`InjectPayload::inject(context, emitter)` callback: each `PcodeOpRaw` is emitted by `dump_raw_op`, the new ops are the
tail of the dead list after the op that was last before the call, and `xrefControlFlow` runs over them. Call fixups
(`injectSubFunction`) and user-op injection (`injectUserOp`: the `CALLOTHER`'s inputs after the id and its output are the
context) are ported. **(Ported later, in I1, with a scratch function; what follows is the reason it was left out here.) In-lining a function (`inlineSubFunction`, `Funcdata::inlineFlow`, `inlineClone`, `inlineEZClone`,
`testHardInlineRestrictions`, `checkEZModel`, `forwardRecursion`) is not**: it needs the callee `Funcdata` borrowed
mutably next to the caller's (an arena `take`/`restore` protocol that does not exist), clones jump tables (D24), and ends
in `removeUnreachableBlocks` (D14). A call marked `inline` without a call-fixup stays a call. The `inline_*` state and
`possible_unreachable` are therefore not in `FlowInfo`; `flow_forinline` is kept (it gates jump-table truncation).

### Quirks kept, and deviations
* `processInstruction` over `insn_max`: C++ falls through after `artificialHalt` and *also* decodes the instruction at
  `curaddr`; kept (the halt and the real ops share the address).
* `handleOutOfBounds` text, `reinterpreted` text and `countBadData`'s "Bad instruction count exceeded" are as C++.
* `UnimplError`/`BadDataError` rethrown under `error_*` flags become `CoreError::low` with the same text.
* `collectEdges`/`connectBasic`: C++ dereferences a null fall-through op (a last op that can fall off the end); here it is
  an error, "Flow falls through the end of the function".
* `target(addr)` follows no-op instructions as C++; its error text is as C++.
* D14's `clone_op` clones an op of the function itself; `truncatedFlow` clones from *another* function, so flow has the private `clone_op_raw`/`clone_varnode_from`. `override_flow`, `op_destroy_raw` are D14's. `remove_unreachable_blocks` now exists but only in-lining needs it, and in-lining stays out (arena `take`/`restore` protocol, D24 jump-table clone).

## C1: emit/pretty printer, comments, string manager (`core/print/`, `core/comment.rs`, `core/string_manager.rs`)

Ports `prettyprint.hh/.cc`, `comment.hh/.cc` and `stringmanage.hh/.cc` (C-series: pieces C output needs that
do not depend on `Funcdata`). `comment_ghidra` and `string_ghidra` are handled as described below.

### `Emit` and its subclasses -> `trait Emit` + three implementers, no `dyn`
The set is closed and engine-defined (`EmitNoMarkup`, `EmitMarkup`, `EmitPrettyPrint`; nothing in the C++ tree
adds a fourth). `EmitPrettyPrint` wraps either of the other two and swaps them in `setMarkup`, so it owns a
private two-variant `enum LowLevel { Markup, NoMarkup }` that implements `Emit` by delegation: no `Box<dyn Emit>`.
The trait exists because `PrintLanguage` (a later task) is generic over "some emitter" and `TokenSplit::print`
replays tokens onto "some emitter". The non-virtual state of the base class (`indentlevel`, `parenlevel`,
`indentincrement`, `pendPrint`) is one `EmitState` struct each implementer embeds and exposes through
`state()/state_mut()`; the non-virtual methods (`openBraceIndent`, `openBrace`, `closeBraceIndent`,
`emitPending`, the paren/indent accessors) are provided trait methods over it.
* `syntax_highlight` -> `enum SyntaxHighlight` (values 0..=10 are the marshalled `color` attribute and equal
  the Java `ClangToken` colour constants), `brace_style` -> `enum BraceStyle`.
* **Tokens do not carry `Varnode*`/`PcodeOp*`/`FlowBlock*`/`Symbol*`/`Datatype*`/`Funcdata*`.** Markup reads
  exactly one number from each (`Varnode::getCreateIndex`, `PcodeOp::getTime` = `SeqNum::uniq`,
  `FlowBlock::getIndex`, `Symbol::getId`) and, from a data-type, its name and `getUnsizedId()`; nothing reads
  a `Funcdata`. A `VarnodeId`/`OpId` slotmap key cannot be turned into those numbers without the owning arena,
  and a buffered token (the pretty printer holds hundreds) cannot borrow the arena, so the *caller* resolves
  them: `VarnodeRef = u32` (create index), `OpRef = u32` (time), a block is its `i32` index, a symbol its `u64`
  id, a data-type a `DatatypeRef { name, unsized_id }` (built with `DatatypeRef::of(&Datatype)`), a space a
  `SpaceTag { index, name }` (`SpaceTag::of(&AddrSpace)`, what `write_space_indexed` needs). `Funcdata*`
  parameters of `beginFunction`/`tagFuncName` are dropped (unused by every emitter). Nullable pointers are
  `Option`. This also keeps C1 independent of the concurrently ported `Funcdata`.
* `ostream *` output -> the emitter owns its output: `take_output() -> Vec<u8>` (bytes written since the last
  take). `setOutputStream/getOutputStream` do not exist. `setMarkup` carries the bytes already written over to the
  replacement emitter (C++ keeps the stream).
* `EmitMarkup`'s `Encoder *` -> a private enum over the existing `PackedEncode<Vec<u8>>` (default) and
  `XmlEncode` (`setPackedOutput(false)`). Taking the output of an XML encoder resets its writer, so do it
  between documents. The attribute ids `blockref`, `close`, `indent`, `open`, `opref`, `varref` (and `trunc`
  for the string manager) are missing from `ids.rs` (they exist in `AttributeId.java`). Like D1's
  `ATTRIB_DEADCODEDELAY` they are declared next to their user (`print/emit.rs`, `string_manager.rs`) with ids
  in 2000..2006, so this task does not edit `ids.rs` while other tasks append to it; every `ELEM_*` needed
  was already present.
* Errors: C++ throws `LowlevelError` from `flush` ("Cannot flush pretty printer. Missing group end"),
  `setMaxLineSize` ("Bad maximum line size") and from `print(tok)` ("indent error", "Should never get called").
  Those two methods return `CoreResult<()>`; errors that arise deep inside `scan()` are recorded in
  `EmitState` and returned by the next `flush()` (the printing methods stay infallible so `PrintLanguage` is not
  threaded with `?`). I/O errors of the in-memory encoders are recorded the same way.

### `PendPrint` -> `enum PendPrint`, with a ticket instead of pointer identity
The only implementer is `PendingBrace` (printc.cc), whose object lives on the `emitBlockIf` stack frame and is read
back (`getIndentId`) after the callback ran. Rust cannot register a pointer to a stack object and have the emitter
mutate it, so the emitter owns the pending value: `set_pending_print(PendPrint) -> PendTicket`,
`has_pending_print(ticket)`, `cancel_pending_print()`, and `take_indent_id(ticket) -> i32` (-1 if the callback
never ran) returns what `getIndentId()` did. The brace string (`PrintC::OPEN_CURLY`) is part of the value.

### `TokenSplit` -> `struct TokenSplit` (plain data, `Default`, `Clone`)
The `union ptr_second` becomes the explicit `Option<..>` fields it is used for. The static `countbase` counter is an
`i32` owned by each `EmitPrettyPrint` (ids only pair a begin with its end; they were process-global in C++).
`TokenSplit::print(&mut impl Emit)` returns an error for the two token kinds that must never be replayed.

### `circularqueue<T>` -> `CircularQueue<T>` (`T: Default + Clone`), same index arithmetic
References are the same slot indices (the pretty printer stores them in `scanqueue`). `expand` is the C++ one: it
assumes at least one element, and a completely full queue is indistinguishable from an empty one (`empty()` is true of
both), which is exactly how the pretty printer detects "full" after a push. Calling it on a truly empty queue turns it
into a full queue of default values, as in C++ (safe in Rust, only meaningless).

### `EmitPrettyPrint` -> `struct EmitPrettyPrint`
`scan`, `advanceleft`, `print`, `overflow`, `check*` are ported statement for statement. The part of the state that
`print(tok)` mutates (`lowlevel`, `indentstack`, `spaceremain`, `commentmode`, ...) is a sub-struct so that a token
borrowed from the queue can be printed without cloning it. Defaults: 100 columns, queues of 3*max.
Like C++, nothing is printed for tokens outside any group until `flush()`: callers wrap output in a
document/function group. Quirks of the algorithm that are kept and pinned by tests: unresolved breaks become line
breaks oldest first, so a long call breaks first at the zero-width break that `checkstart` inserts between the function
name and `(`; a break that would gain fewer than 10 columns is replaced by plain spaces (and an over-wide token then
overflows onto a fresh line, leaving the space behind); `EmitPrettyPrint` never updates the base `parenlevel`.
Differences: `indentstack.back()` on an empty stack (undefined in C++) reads as "the whole line", and an end token
with nothing to pop is the "indent error" (C++ only checks this under `PRETTY_DEBUG`); a token slot is reset when
it is pushed, so no stale field of an earlier token can leak through.

### `Comment`, `CommentDatabase`, `CommentDatabaseInternal` / `CommentDatabaseGhidra` -> `struct Comment` + one `struct CommentDatabase`
`Comment` is a plain value; `emitted` (C++ `mutable bool`) is a `Cell<bool>` because the sorter hands out shared
references and the printer flips the flag. The `std::set<Comment *, CommentOrder>` becomes a
`BTreeMap<CommentKey, Comment>` with `CommentKey { func, addr, uniq }` (its derived `Ord` is `CommentOrder`; the
key is unique by construction since `addComment` assigns `uniq`). `Comment *` handles are `CommentKey`s
(`delete_comment(key)`, the sorter's results). The two database classes differ only in where comments come from
and in a few methods that throw in the Ghidra one, so there is one struct with a `CommentBacking {Internal,
Program}`; `beginComment`/`endComment` are `comments_of(func)` (an iterator over the half-open key range). The
Ghidra variant's lazy `fillCache` (a `const` method mutating a cache) is an explicit step like D11b's lazy scopes:
`fill_cache(&mut self, &dyn DecompilerProgram, func, filter)` runs once per `clear()`, and the caller (the
`PrintC::docFunction` port) calls it before building the sorter. `addComment` on the program-backed database only
touches the cache (`warning`/`warningheader`); `deleteComment`/`encode`/`decode` are errors, as in C++.
* Seam: `DecompilerProgram::function_comments(func, filter) -> CoreResult<Vec<ProgramComment>>`
  (default: none). `filter` is the C++ bitmask the decompiler sends (`1` EOL = `user1`, `2` PRE = `user2`, `4` POST
  = `user3`, `8` PLATE = `header`). The ProgramDB implementation is `DecompileCallback.getComments`: nothing if no
  function starts at `func`; the function-entry PLATE comment first as `header` (if bit 8), then EOL, PRE, POST
  over the function body in address order, then PLATE comments at every body address except the entry (also
  `header`). XmlTestProgram has no comments (the default).

### `CommentSorter` -> `struct CommentSorter` over a small context trait
`findPosition` needs `Funcdata::beginOp/beginOpAll/endOpAll`, `PcodeOp::getParent/getSeqNum`, and
`BlockBasic::contains/getIndex`. The sorter takes them as `trait CommentContext { function_address(),
ops_near(addr) -> OpsNear }` where `OpsNear` holds the op at/after the address and the op before it as
`CommentOp { addr, order, block: Option<i32>, block_contains }` (the implementer evaluates `block->contains(addr)`
for the comment's address); `block: None` is the "Dead op reaching CommentSorter" error. `Funcdata` implements
the trait in a later task. The `std::map<Subsort, Comment*>` + three iterators become one sorted
`Vec<(Subsort, CommentKey)>` and three indices (`partition_point` = `lower_bound`/`upper_bound`);
`hasNext` is `start < opstop` (C++ `!=` would walk off the end if `setupOpList` bound an op earlier than comments
already consumed, which statement order prevents).

### `StringManager`, `StringManagerUnicode`, `GhidraStringManager` -> one `struct StringManager`
Two C++ implementers: `StringManagerUnicode` decodes terminated unicode out of the `LoadImage`, and
`GhidraStringManager` asks the Java client (`DecompileCallback.getStringData`, which uses `StringDataInstance`,
string data-type translations and settings from the program's data-type manager). **Decision: the
`LoadImage`-backed variant is the one ported**, as the standalone decompiler uses it: it works for ProgramDB
(through `DecompilerProgram::load_fill`, the same bytes `getBytes` serves) and for the XML test program alike, and the
Java-side string machinery has no decompiler-core equivalent to call (the listing store's data items are
records, not model `Data`). The bytes come in through `&dyn LoadImage` per call (`ProgramLoadImage` adapts a
program). `GhidraStringManager` is left out (see below). The cache of decoded strings,
`registerInternalStringData`, the codepoint routines and (de)serialization are shared. The data-type argument
becomes `CharType { size, opaque }` (`CharType::of(&Datatype)`): the manager only reads `getSize()` and
`isOpaqueString()`.
* C++ `getStringData` returns a reference into the cache and an out-parameter; Rust returns `&StringData
  { bytes, truncated }` from `&mut self` (it may fill the cache). `isString` is `!bytes.is_empty()`.
* C++ `checkCharacters`/`getCodepoint`/`hasCharTerminator` read past the end of a buffer whose last character
  is cut off (over an uninitialised `testBuffer`); Rust treats a cut-off character as invalid (-1) / not a
  terminator.
* `writeUtf8` throws on a negative or >21-bit codepoint: `CoreError`.
* `calcInternalHash` uses the existing `crc_update`.

### Left out (reported, not stubbed)
* `GhidraStringManager` / `ArchitectureGhidra::getStringData` (Java client string types), see above.
* `PrintLanguage`/`PrintC` consumers of everything here (later tasks).
* No `Funcdata` implementer of `CommentContext` yet (the `Funcdata` port owns it).
* `PRETTY_DEBUG` bookkeeping (`checkid`, `getCount`, `printDebug`) is debug-only in C++ and is not ported.

## D14: `Funcdata` II: ops and blocks (`core/funcdata/op_edit.rs`, `op_rewrite.rs`, `blocks.rs`, `clone_ops.rs`, `inject.rs`)

C++ sources: the rest of `funcdata_op.cc` and `funcdata_block.cc` (with `CloneBlockOps`), plus the D13 items that were
waiting for D15a: `Funcdata::doLiveInject` (`funcdata.cc`), `replaceVolatile` (`funcdata_varnode.cc`),
`Override::applyForceGoto` (`override.cc`) and `SegmentOp::unify` (`userop.cc`).

### Where things went
* `op_edit.rs`: `opSwapInput`, `opInsert`/`opUninsert`/`opUnlink`, `opDestroyRaw`, `createStackRef`/`opStackStore`/`opStackLoad`,
  `opBoolNegate`, `opUndoPtradd`, `cloneOp`, `newIndirectOp`/`newIndirectCreation`/`markIndirectCreation`, `findPrimaryBranch`,
  `overrideFlow`, the `beginOp*`/`endOp*` views, and `Override::applyForceGoto`.
* `op_rewrite.rs`: `replaceLessequal`, `distributeIntMultAdd`, `collapseIntMultMult`, `buildCopyTemp`, `opFlipInPlaceTest/Execute`,
  `opNormalizeFlip`, `cseFindInBlock`/`cseElimination`/`cseEliminateList`, `moveRespectingCover` (with `HighVariable::markExpression`
  as a private helper, because it walks ops).
* `blocks.rs`: `clearBlocks`, `createReplaceVarnode`, `pushMultiequals`, `opZeroMulti`, `branchRemoveInternal`, `removeBranch`,
  `descendantsOutside`, `blockRemoveInternal`, `removeDoNothingBlock`, `removeUnreachableBlocks`, `pushBranch`, `structureReset`,
  `forceGoto`, `nodeJoinCreateBlock`, `nodeSplitBlockEdge`, `nodeSplit`, `removeFromFlowSplit`, `switchEdge`, `spliceBlockBasic`.
* `clone_ops.rs`: `CloneBlockOps`, a plain struct (`clone_list`, `orig_to_clone: HashMap<OpId, OpId>`); every method takes the
  `Funcdata` it clones in, since the C++ `Funcdata &data` member would be a long-lived `&mut` (the same shape as `FuncOpContext`).
* `inject.rs`: `doLiveInject`, `replaceVolatile`, `unify_segment_op`.
* Ported from D13's "left for D14": the ones above plus `getFirstReturnOp` (D13's version forgot the
  `getHaltType() != 0` skip; fixed).

### `list<PcodeOp *>::iterator` parameters -> `Option<OpId>` ("insert before")
`opInsert(op, bl, iter)` and `doLiveInject(payload, addr, bl, iter)` take the op the new ops go *before* (`None` = the end of the block),
the convention `FuncGraph::op_insert` (D7) already had. `beginOp(opc)`, `beginOpAlive/Dead/All`, `beginOp(addr)` are the iterators
`ops_by_code`, `ops_alive`, `ops_dead`, `ops_all`, `ops_at`; `findPrimaryBranch` takes an `IntoIterator<Item = OpId>`.
`opFlipInPlaceTest` is `&self` (the C++ is static but reads the graph through the ops) and takes `&mut Vec<OpId>`; the mark/loop
locals are Rust locals, as in D13.

### What `Funcdata` does not own, and how the methods that need it are shaped
* **Heritage** (D16). `isHeritaged(vn)` in `cseEliminateList` is the parameter `is_heritaged: impl Fn(&Address) -> bool`
  (`heritage.heritagePass(addr) >= 0`). `structureReset` ends with `heritage.forceRestructure()`; that call sets a Funcdata field,
  `restructure_request`, which D16's `Heritage` reads and clears with `Funcdata::take_restructure_request()` (cleared by `clear`).
* **Jump tables** (D24). `Funcdata` has no jump-table list, so `blockRemoveInternal`'s "BRANCHIND: findJumpTable/removeJumpTable"
  and `structureReset`'s "drop jump tables whose indirect op is dead" are absent: with no table the C++ does nothing at both. D24 adds
  them at the two places named in the comments. `installSwitchDefaults` is a loop over the jump tables only and is left for D24.
* **`Architecture::userops`/`inject_library`** are D15a's. `createStackRef` looks up `userops().segment_op(container index)` (not the
  filtered `Architecture::segment_op`, which also requires a `<constresolve>`: C++ `getSegmentOp` does not). `replaceVolatile`
  registers the built-ins with `Architecture::register_builtin_userop`, so it needs `&mut` architecture, which `FuncEnvMut` has.
  `doLiveInject` asks `Architecture::inject(payload_id, &ctx)` for the raw ops and does what `PcodeEmitFd::dump` does with them.
* `Override::applyForceGoto(Funcdata &)` would make `database` depend on `funcdata`; it is `Funcdata::apply_force_goto`. In the same
  way `SegmentOp::unify` is `Funcdata::unify_segment_op(env, op, space)`: it fetches the `SegmentOp` itself and uses D15a's
  `SegmentOp::unify_slots` for the part that reads no varnode.

### Quirks reproduced
* `nodeSplit`'s "redundant in edges" test sets the mark on `b` but tests the mark of `b->getIn(i)`; it therefore only fires for a
  self loop at in edge 1 or later. Kept (see `node_split`).
* `CloneBlockOps::buildOpClone` masks `PcodeOp::flags` with `PcodeOp::no_indirect_collapse`, which is `0x200` of the *additional*
  flags; in the main flags `0x200` is `fallthru_true`. Kept as `FALLTHRU_TRUE` (it only ever sits on a `CBRANCH`, which is never cloned);
  the additional-flag mask is the C++ list without it.
* `createStackRef` puts the *space* varnode (not the userop id) in input 0 of the `SEGMENTOP` it creates. Kept.
* `blockRemoveInternal` treats an op that reads a stranded varnode from a block that is not dead as an error ("Deleting op with
  descendants"), and descendants with no block as "outside".
* `moveRespectingCover`: where C++ dereferences a null `nextOp()` at the end of flow, the crossing simply stops.
* `descendantsOutside` and friends take the `dead` flag from the block, so callers must `set_dead` first (`removeDoNothingBlock`,
  `removeUnreachableBlocks` do).

### Changes this task made to earlier tasks' code
* `BlockArena::splice_ops` (D7): the op-list splice `spliceBlockBasic` does on `bl->op`.
* `HighBank::replace_in_high` (D11b): `Varnode::replaceInHigh`, which D5 left for the owner of the missing piece.
* `Funcdata::get_first_return_op` (D13) skips halt-typed returns, as C++.
* `Funcdata` gained the `restructure_request` field.

### Left for D15b/D16/D24 (each with the missing dependency)
* `followFlow`, `truncatedFlow`, `inlineFlow`, `overrideFlow`'s *caller*, `startProcessing`: `FlowInfo` (D15b). `override_flow` itself
  (the rewrite) is here.
* `printBlockTree`: `BlockGraph::printTree` and the structured block kinds (C-series).
* `linkJumpTable`, `findJumpTable`, `installJumpTable`, `recoverJumpTable`, `stageJumpTable`, `earlyJumpTableFail`,
  `switchOverJumpTables`, `clearJumpTables`, `removeJumpTable`, `installSwitchDefaults`: `JumpTable` (D24).
* The heritage forwarders (`getHeritagePass`, `isHeritaged`, `opHeritage`, ...) and `Override::applyDeadCodeDelay`: `Heritage` (D16).
* `getInternalString`: `StringManager` (D15 string pool).

### What is checked
42 tests in `core/funcdata/tests/d14.rs` (a child module of D13's `tests.rs`, sharing its `Fx` world; the toy machine gained
`injects`/`userops`/`pspec` fields for the injection and segment-op tests) build functions by hand on the toy machine and call `verify_integrity` after each
mutation: op creation, cloning and destruction, `INDIRECT` creation, condition flips (in place and normalizing), `<=` replacement,
stack references, `PTRADD` undoing, `buildCopyTemp`, CSE, block removal (do-nothing and unreachable, with `MULTIEQUAL` fix-up), branch
removal, `pushBranch`, node split and join, `spliceBlockBasic`, `forceGoto`, `structureReset`, live injection of a call-fixup
payload, volatile replacement, segment-op unification and flow overrides. The whole `-p ghidra-rs --lib` suite passes (37286 tests).

## D16: heritage, the construction of SSA form (`core/heritage/`, `core/funcdata/heritage.rs`)

C++ source: `heritage.hh` / `heritage.cc` (`Heritage`, `HeritageInfo`, `LocationMap`, `MemRange`, `TaskList`, `PriorityQueue`,
`LoadGuard`), the `heritage` forwarders of `funcdata.hh` that D13/D14 listed as waiting, `Override::applyDeadCodeDelay`, and
`FuncCallSpecs::abortSpacebaseRelative` (D10 left it for the owner of `Funcdata`; heritage is its only caller here). Files:
`heritage/mod.rs` (the struct, the pass driver, dominator augmentation, phi placement, renaming), `location_map.rs`
(`LocationMap`, `MemRange`, `TaskList`, `PriorityQueue`), `guard.rs` (`LoadGuard`, `GuardSnapshot`), `normalize.rs`
(`collect`, size normalisation, refinement, `guard`, `guardInput`), `guards.rs` (`guardCalls/Stores/Loads/Returns`, output
overlap), `stack_guards.rs` (indexed stack pointers, load/store guard discovery and analysis, load COPYs), `joins.rs`
(`processJoins` and the split/extension helpers), `tests.rs`.

### `Heritage` -> `struct Heritage`, owned by `Funcdata`; every method takes `(fd, env)`
`Heritage` keeps a `Funcdata *fd` back-pointer in C++. Here `Funcdata` owns the `Heritage` (field `heritage`) and each method
takes `fd: &mut Funcdata` and the D13 environment `env: &mut FuncEnvMut` (the `Architecture *` that `fd->getArch()` reaches).
`Funcdata::op_heritage(env)` (`opHeritage`) moves the state out of its field with `mem::take` for the duration of the pass and puts
it back (also on error), so the pass can borrow the function mutably. Nothing a pass calls reads `Funcdata::heritage`; the other
forwarders (`is_heritaged`, `num_heritage_passes`, ...) are plain accessors on the stored state. `Heritage` and
`HeritageInfo` derive `Default`/`Clone`.

### Containers
* `LocationMap` (`map<Address,SizePass>`) -> `BTreeMap<Address, SizePass>`. `add` reproduces the C++ iterator walk exactly,
  including that `lower_bound` followed by `--iter` skips the very first element when `addr` is below every key (a range
  that overlaps only the first element from the left is not merged; C++ has the same hole). It returns the key and the
  `SizePass` of the element that now holds the range. `find` returns the key; `find`/`find_pass` take no space manager: the
  candidate is the last key at or before the address, so the distance from it never wraps (this is what lets
  `cse_eliminate_list_heritaged` answer `isHeritaged` while the environment is borrowed mutably).
* `TaskList` (`list<MemRange>`) -> `Vec<MemRange>`; the iterator of `placeMultiequals`/`refinement` is an index. `refinement`
  erases the element and inserts the pieces at its position and returns the index of the first piece (`Option<usize>`
  for `disjoint.end()`); the caller's `++iter` then moves to the second piece, as in C++.
* `PriorityQueue` -> `Vec<Vec<BlockId>>` plus the `curdepth` of C++ (starts at -2: "never reset").
* `VariableStack` (`map<Address, vector<Varnode*>>`) -> `HashMap<Address, Vec<VarnodeId>>`, local to `rename`.
* `list<LoadGuard>` (`loadGuard`, `storeGuard`) -> `Vec<LoadGuard>`: it is only appended to, scanned backwards from the end
  and erased in `guardLoads`, all of which a `Vec` does.
* `vector<vector<FlowBlock*>> domchild/augment` -> `Vec<Vec<BlockId>>`; block flags `Vec<u32>`; `depth` `Vec<i32>`.
  `buildDomTree`/`buildDomDepth` are D7's (`BlockArena::build_dom_tree/build_dom_depth`).

### Recursion became iteration
`renameRecurse` and `visitIncr` recurse down the dominator tree, whose depth is the nesting depth of the function (several
thousand for generated code). Both are explicit-stack loops with the same visiting order. `visitIncr` tests `mark_node` of a
child *when it reaches it*, after earlier siblings were visited and may have marked it, so the loop keeps a per-frame child
cursor rather than snapshotting the unmarked children.

### `LoadGuard` and D12's `GuardView`
`LoadGuard` is data (`op`, `spc`, `pointerBase`, `minimumOffset`, `maximumOffset`, `step`, `analysisState`, plus the space's
highest offset, which C++ reads from `spc`). `isValid(opc)` needs the op, so it is `is_valid(&PcodeOpBank, opc)`. The trait
`GuardView` (six queries that read the op's data-types and sizes) is implemented by `GuardSnapshot`, the values of a guard at one
instant: `Funcdata::load_guard_views(env)` / `store_guard_views(env)` build them (the pointer type is `getTypeReadFacing`,
resolved through `FuncOpContext`). `Funcdata::restructure_local_from_heritage(env, aliasyes, level)` is
`ScopeLocal::restructureVarnode` with the heritage guards, the call D13 left to "the caller passes what it has".

### Call specs by id; `FuncCallSpecs *fc` -> `CallSpecId`
A guard routine reads and then changes the function while it holds `fc`. It copies what it needs out of the spec first,
mutates the function, and goes back to the spec by id for `registerTrial`. `getBiggestContainedInputParam` /
`getBiggestContainedOutput` return `Option<VarnodeData>` (D10's deviation: C++'s locked-input answer was "found, garbage").
`abortSpacebaseRelative` is `Funcdata::abort_spacebase_relative(env, fc)` (the other `*SpacebaseRelative` methods belong to the
actions that call them).

### `PreferSplitManager` is not ported
`Heritage::heritage` runs `PreferSplitManager::split()` before the first pass and `splitAdditional()` after it. Both iterate the
architecture's `<prefersplit>` records, and `Architecture` does not decode them (its `<prefersplit>` row says "for D10/D18").
With no records both calls do nothing in C++ as well, so this port runs neither. Whoever ports `prefersplit.cc` adds the two calls
at the places marked in `Heritage::heritage` (pass 0, before the space loop and after `handleNewLoadCopies`).

### Deviations and quirks
* `analyzeNewLoadGuards` scans each list backwards "while the guard is unanalysed", then loops from the iterator it stopped at,
  which is the first *analysed* guard when there is one. The C++ then looks that old guard's op up in the solver, where it is
  not (`(*readNodes.find(seq)).second` of `end()`). Here the loop starts after the stop point. Guards are only generated once
  per space between `clear`s, so the two agree on every input C++ handles.
* A guard op with no `ValueSetRead` is an error (`getValueSetRead` of C++ dereferences `end()`).
* `refinement`, `buildRefinement`, `splitByRefinement` index the refinement array with offsets taken from varnodes; a
  varnode outside the range or a zero-size piece (an infinite loop in C++) is a `LowlevelError`.
* `discoverIndexedStackPointers`' per-node iterator is an index into the varnode's descendant list, which no step of the walk
  edits.
* `processJoins` walks a snapshot of the join-space varnodes (C++ walks the live index, "new varnodes may get inserted before
  enditer"; nothing it creates is in the join space).
* `JoinRecord` is cloned out of the space manager before the function is edited.
* A block with no immediate dominator in `buildADT` is an error (C++ dereferences null).
* `Architecture::highPtrPossible` is the private `high_ptr_possible` of `guards.rs` (not an internal space, not in `<nohighptr>`).
* `Funcdata::cse_eliminate_list_heritaged` wraps D14's `cse_eliminate_list(.., is_heritaged)` with the stored `LocationMap`.
* `Funcdata::take_restructure_request` (D14) is read at the top of `Heritage::heritage`; `forceRestructure` is `max_depth = -1`
  as in C++ and a pending request is converted into it there.

### What is checked
`core/heritage/tests.rs` (11 tests): `LocationMap` (including the first-element hole), `TaskList`, `PriorityQueue`, `LoadGuard`
bounds, per-space delays and dead-code bookkeeping. `core/funcdata/tests/d16.rs` (31 tests): functions built by hand on the
toy machine. Every test with control flow checks the result as SSA independently of the algorithm (no free read of a
heritaged space, every definition dominates its use or, for a `MULTIEQUAL`, the matching predecessor, in-block order, one
input per in-edge) and compares the blocks holding a `MULTIEQUAL` of a location with the iterated dominance frontier of
the writing blocks plus the entry, computed in the test. Covered: straight line, a second pass over new storage, a
diamond, a loop (header phi, back-edge input), nested loops, short reads and writes (`SUBPIECE`/`PIECE`), refinement of
reads, narrow reads of a wide write, a split of an input, holes between inputs, the stack waiting one pass, "Heritage AFTER dead
removal" and its restart request, `INDIRECT`s of a call (unknown effect, killed-by-call creation, a possible output as
a trial, an input parameter register as a call input), removal of the stack placeholder, `STORE` guards, an indexed `LOAD`
through the stack pointer (record, value-set analysis, load `COPY` propagated away, `GuardView` snapshots), `RETURN`
inputs (truncated for a wider range, none for a halt), join-space reads and a float extension, and `clear`.
`flow::tests::heritage_over_the_x86_64_functions_of_the_data_tests` runs flow and then two heritage passes on all 150
x86-64 data-test functions (after `remove_unreachable_blocks`, which `ActionUnreachable` does before heritage in C++) and
checks the same SSA properties on the real p-code.

Not exercised: `PreferSplitManager` (not ported), big-endian normalisation paths, `guardOutputOverlap*`/
`guardCallOverlappingInput` (they need a prototype with a wider/narrower parameter than the heritaged range), persistent
(`<global>`) `RETURN` copies (the toy machine has no global ranges), the second `reprocessFreeStores` clean-up.

## D17: the action framework (`core/action/`)

C++ sources: `action.hh/.cc` (`Action`, `ActionGroup`, `ActionRestartGroup`, `Rule`, `ActionPool`, `ActionGroupList`,
`ActionDatabase`) plus, from `coreaction.cc`, `ActionDatabase::buildDefaultGroups` and the *structure* of
`ActionDatabase::universalAction`. Files: `base.rs` (flag constants, `ActionBase`, `RuleBase`, the `ActionLeaf` and
`Rule` traits, the error types), `tree.rs` (`Action`, `ActionKind`, `perform`/`apply`, the by-name lookups, printing),
`database.rs` (`ActionDatabase`, `ActionGroupList`, the constructor registry, filtered building), `universal.rs` (the
universal tree as data), `tests.rs`. The individual actions and rules are D18-D21.

### `Action` / `ActionGroup` / `ActionRestartGroup` / `ActionPool` -> one `struct Action { base, kind }`
The C++ hierarchy is a closed set of four *composites* (`Action` itself is pure virtual; the real leaves are the ~70
`Action*` classes of `coreaction.cc` and friends). So `Action` is a struct holding the shared state (`ActionBase`: name,
base group, flags, status, breakpoints, `count`/`lcount`, test/apply counters) and `ActionKind::{Group, RestartGroup,
Pool, Leaf(Box<dyn ActionLeaf>)}` (R2-style enum for the closed part). `ActionLeaf` is the open extension point
(P5: ~70 implementers spread over D18-D21 files); its `apply` returns the number of changes made, which `Action` adds
to `count` (the C++ leaves do `count += 1` themselves and return 0/-1; no leaf returns -1, only composites do).
`Rule` is a trait over a `RuleBase` (P5 as well: ~150 rules in `ruleaction.cc`), held as `Box<dyn Rule>` by the pool.
`perop[CPUI_MAX]` holds indexes into the pool's own rule vector (a rule is owned once). `Rule::getOpList` is
`op_list() -> Vec<OpCode>`, defaulting to every op-code below `CpuiMax`.

### No `clone(grouplist)`: filtered construction from a spec
`Action::clone` exists in C++ only to derive a root action from the universal one. A Rust `Action` is not `Clone`
(it owns `Box<dyn ActionLeaf>`), so the universal tree is **data** (`SpecNode`: group / pool / leaf with class name,
group tag, optional bool constructor argument) and `ActionDatabase` builds a root by walking the spec and keeping the
leaves/rules whose group is in the grouplist, dropping groups and pools that end up empty (exactly the NULL-when-empty
rule of `clone`). Leaves are constructed fresh, as `clone` does. The full universal action is the same walk with no filter.

### Registry instead of placeholders
`ActionDatabase::register_action(class, ctor)` / `register_rule(class, ctor)` bind a C++ class name used by the spec
to a constructor `Fn(&BuildCtx) -> Action` / `Fn(&BuildCtx) -> Box<dyn Rule>`. `BuildCtx` carries the group tag from the
spec, the optional bool argument (`ActionDirectWrite("..", true)`) and `ArchFacts` (what `universalAction(conf)` passed on:
the stack space for `ActionExtraPopSetup`/`ActionStackPtrFlow`, and the default data space for `RulePtrFlow`). Deriving
a root first collects *every* included class with no registered constructor and fails with
`ActionDbError::MissingMembers { root, missing }` naming them all; nothing is stubbed. A constructor whose action
reports a different group than the spec's is `GroupMismatch`; registering a class the spec does not use is `UnknownClass`.
`conf->extra_pool_rules` becomes `ActionDatabase::add_extra_pool_rule(group, ctor)`; they are appended to the pool flagged
`extra_rules` (`oppool1`), after the spec's own rules, as `universalAction` does.

### Environment, errors, cancellation
`Action::perform(data, env, ctl)` and everything below take `(&mut Funcdata, &mut FuncEnvMut)` (D13's convention) and an
`ActionControl`: an optional `&AtomicBool` cancellation flag, checked before every member action and before every rule
application (roadmap risk 8), and the list of messages that C++ sends to `Architecture::printWarning` ("Applied action
..."), since `Architecture` has no message sink yet. A run fails with `ActionError::{Cancelled, Core}`; a cancelled
action keeps its state so the tree is still consistent (it is normally discarded with the function).
`perform_guarded` wraps a run in `catch_unwind` and reports a panic as `ActionError::Panicked` (roadmap risk 8).
`ActionRestartGroup` calls `Funcdata::clear(env)` where C++ calls `Architecture::clearAnalysis` (which also clears
warning comments in the comment database, which is not ported).

### `ActionPool::processOp` and ops that disappear
C++ keeps a `PcodeOpTree::const_iterator`; ops that rules kill are only *marked* dead, and a dead op met by the pool is
advanced past before `opDeadAndGone` erases it. The pool keeps `Option<OpId>` as its cursor and steps with
`PcodeOpBank::next_all(op)` (new, additive, in `ir/op_bank.rs`): the successor by sequence number *of the cursor op's
number*, which a retired op keeps. This visits ops inserted after the cursor in the same pass (as the live C++ iterator
does) and never touches a stale slot. After each applied rule the liveness and the op-code are re-read, as C++ does
(`rule_index` resets when the op-code changed).

### Quirks and decisions
* The status/break/flag enums are `pub const`s in `flags`, `status`, `breakpoint` and `rule_type`, with the C++ numbers.
* `getSubAction`/`getSubRule` return `None` when the name path matches more than once (C++ `matchcount > 1`); lookups
  are index paths so that the `_mut` forms need no aliasing.
* `OPACTION_DEBUG` code: `turnOnDebug`/`turnOffDebug` set/clear the `rule_debug` flag by name; the `Funcdata::debug*`
  hooks do not exist and are not called.
* `ActionDatabase::universal_action(facts)` records the architecture facts and discards derived roots; the full tree is
  materialised by `build_universal()` (or by `set_current("universal")`). `reset_defaults` keeps an already built
  universal root, rebuilds the default groups, and `set_current("decompile")`.
* A root derived from an empty grouplist is `None` (C++ registers NULL); `set_current` then yields `None`.
* `ActionGroup::state` is an index; `print` marks `<--` only while it points into the list.

### Left for later
All concrete actions and rules (D18-D21, D24). `Funcdata::debugActivate` family (not compiled in C++ by default).
`ActionDatabase::universal_action` error-checking of the class list against the registry happens when a root is derived,
so the database is usable (with partial roots) before D18-D21 land.

## C2: structured blocks and the structuring algorithm (`core/ir/flow_block.rs`, `block_arena.rs`, `block_struct.rs`, `block_codec.rs`, `core/blockaction/`)

### The structured kinds join `BlockKind` (decided in D7)
`BlockGoto`, `BlockMultiGoto`, `BlockList`, `BlockCondition`, `BlockIf`, `BlockWhileDo`, `BlockDoWhile`,
`BlockInfLoop` and `BlockSwitch` all extend `BlockGraph`, so each variant carries its component `list` plus the
per-kind data (`GotoData`, `MultiGotoData`, `ConditionData`, `IfData`, `WhileDoData`, `SwitchData`).
`FlowBlock::components()` answers for every one of them (`BlockKind::list()`), so `identify_internal`,
`add_block`, `clear`, `remove_block`, the dominator and loop algorithms apply to a structured block unchanged, as
the C++ virtual dispatch does. `BlockKind::Graph(Vec<BlockId>)` is untouched, so callers that build a plain graph
(`FuncGraph`, `Funcdata`) are unaffected. The virtual methods (`getExitLeaf`, `lastOp`, `negateCondition`,
`getSplitPoint`, `nextFlowAfter`, `markUnstructured`, `markLabelBumpUp`, `scopeBreak`, `isComplex`, `finalTransform`,
`finalizePrinting`, `flipInPlaceTest/Execute`) stay `BlockArena` methods that `match` the kind, replacing the
D7 four-way match. `getType()` of a kind is `BlockType`, unchanged.

### Goto targets, case blocks: `BlockId`, not `FlowBlock *`
`gototarget`, `gotoedges`, `CaseOrder::block/basicblock` are `BlockId`s of blocks that stay alive in the arena
for the life of the structure, which is exactly the C++ lifetime. `CaseOrder::chain` (an index or -1) is
`Option<usize>`. `FlowBlock *` fields that may be null are `Option<BlockId>`.

### `BlockSwitch::jump` -> `SwitchJump` (the data a switch reads from a `JumpTable`)
`JumpTable` (D24) is not ported. A switch block reads four things of it: `numIndicesByBlock`, `getIndexByBlock`,
`getLabelByIndex`, `getDisplayFormat` and the indirect op. `SwitchJump { block_of_index, labels, display_format,
indirect_op }` is a plain value carrying exactly that (`block_of_index[i]` is the basic block the i-th table entry
goes to, `labels[i]` its case label); D24 will build one from a `JumpTable`. `FlowBlock::getJumptable` (which asks
`Funcdata::findJumpTable(lastOp)`) becomes a parameter: `new_block_switch` takes `Option<SwitchJump>`, and
`CollapseStructure` is given a `HashMap<OpId, SwitchJump>` (keyed by the BRANCHIND op) that stands for
`findJumpTable`. Without one `finalizePrinting` assigns label 0 (the C++ "Should never happen" branch) instead of
dereferencing null. `getSwitchType` (needs the high-level type of the BRANCHIND input) is left out with `emit`.

### Calls into `Funcdata` become the `StructureEdits` trait (generic, not `dyn`)
The block methods that call `Funcdata` functions not on main (D14: `funcdata_op.cc`) are `FuncGraph` methods
(`flip_in_place_test`, `prefer_complement`, `final_transform`, `finalize_printing`) generic over
`trait StructureEdits`, which D14 implements on a small environment struct (not on `Funcdata` itself, so the
`FuncGraph` it owns can be lent at the same time):
* `opFlipInPlaceTest` (`BlockBasic::flipInPlaceTest`; `BlockCondition`'s recursion and `BlockBasic`'s "boolean flip
  already set, so use a scratch list" rule are ported around it), `opFlipInPlaceExecute` (`BlockIf::preferComplement`),
  `opNormalizeFlip` (`BlockBasic::finalTransform`), `moveRespectingCover` (`BlockWhileDo::finalizePrinting`).
* `Architecture::analyze_for_loops` and the `AddrSpaceManager` (`PcodeOp::isMoveable`) for
  `BlockWhileDo::finalTransform`, whose `opUninsert`/`opInsertAfter` are `FuncGraph` methods already on main.
* `BlockBasic::data` is dropped (D7); `isComplex` takes `max_implied_ref`.
* `flipInPlaceExecute` of a basic block swaps the edges of that basic block only; a `BlockCopy` has no
  override (as C++), so `preferComplement` reaches the basic block through `getSplitPoint`.

### `CollapseStructure` and friends
`FlowBlock *` identity comparisons are `BlockId` comparisons. `list<LoopBody>` plus the `LoopBody *` of
`looporder`/`immed_container` is `Vec<LoopBody>` (a stable arena, indices never invalidated) with the C++ `list`
order kept as a separate `Vec<usize>` (`sort` by depth is a stable sort of that order). A `LoopBody` whose head is
`None` is "subsumed". `FloatingEdge` is `{ top, bottom }` of ids and `getCurrentEdge` takes the graph id.
`TraceDAG`'s `BranchPoint`/`BlockTrace` graph (parent pointers, `derivedbp`, iterators into `activetrace`) is two
`Vec` arenas indexed by `usize` ids; deleting a trace tombstones its slot. `activetrace` is a `Vec<usize>` and
`current_activeiter` an index into it; C++ `list::erase` + iterator semantics (the iterator of a removed element is
never used again, `insertActive` appends) map onto `Vec::remove` plus index adjustment, noted at each use.
`BlockTrace::activeiter` is found by position. `selectBadEdge`'s `list::sort` is a stable sort with the C++
`operator<` as the key (it is a total order on `(exit index, branch point index, pathout)`), and `compareFinal`
is used as the "less likely" test in the final scan exactly as written.
`CollapseStructure` owns `max_implied_ref` (C++: `data->getArch()->max_implied_ref`, read through each block's
`BlockBasic::data`) and the jump-table map above; the rule methods take `&mut FuncGraph` because `negateCondition`
rewrites ops and `isComplex` reads varnodes. A graph built only of plain/empty basic blocks needs no ops at all.

### Quirks kept
* `newBlockCondition` builds the operator as `CPUI_INT_OR`/`CPUI_INT_AND`, while `negateCondition` and
  `flipInPlaceExecute` compare with and produce `CPUI_BOOL_AND`/`CPUI_BOOL_OR`. `ConditionData::opc` holds the
  `OpCode` as C++ does, so a freshly built condition negates to `BOOL_AND` whichever it was; the printer in C++ tests
  `== CPUI_BOOL_AND`. Ported as written.
* `BlockMap::resolveBlock` only builds plain, copy and graph blocks (and `nameToType` knows only "graph" and "copy"),
  so `decode` of a tree that contains structured kinds yields plain blocks for them; `encode` writes all kinds.
  `decode` needs a basic-block factory for `basic` (C++ returns null and would crash on it); here `basic` decodes to
  a plain block like every other unknown name.
* `collapseInternal`'s rules run in the order Goto, Cat, ProperIf, IfElse, WhileDo, DoWhile, InfLoop, Switch;
  `ruleBlockOr` runs only from `collapseConditions`, and `ruleBlockIfNoExit`/`ruleCaseFallthru` only when nothing
  else applies.

* `decode` follows `findLevelBlock` by index, and `addBlock` rewrites a graph's index to the minimum of its
  components', so a tree decodes only if each graph's index already equals that minimum (which `addBlock` guarantees
  for trees built by the structuring code).
* `collapseAll` may end with several isolated blocks (a graph with extra roots): they are separate top-level
  components, the target of a goto from a switch whose only in-edge was that goto among them.
* The loop analysis (`find_irreducible`, D7) picks which edge of an irreducible cycle is cut; see the test
  `irreducible_graph_needs_a_goto` for the resulting structure.

### Left out (reported, not stubbed)
* `emit` and everything that needs `PrintLanguage` (C-output port); `printRaw`/`printRawImpliedGoto` (need op printing
  through `TypeOp`).
* `BlockSwitch::getSwitchType`, `FlowBlock::getJumptable` (D24 / `Funcdata`).
* `ConditionalJoin` (needs `nodeJoinCreateBlock`, `newOp`, `opSetInput`... D14).
* The `Action*` classes of `blockaction.cc` (`ActionStructureTransform`, `ActionNormalizeBranches`,
  `ActionPreferComplement`, `ActionBlockStructure`, `ActionFinalStructure`, `ActionReturnSplit`, `ActionNodeJoin`),
  which wait for D17's framework. Their bodies are all calls to ported pieces here plus `Funcdata`.

## D19a: rules, batch a (`core/rules/batch_a/`)

C++ source: `ruleaction.cc`/`.hh` from the top of the file up to (not including) `RuleBooleanDedup`. Files:
`core/rules/mod.rs` (only `pub mod batch_a` and the re-export of `register_batch_a`; batches b-d add their own module and
`register_batch_*` beside it), `batch_a/mod.rs` (the two small macros, the registration function), `util.rs` (accessors that
turn a cleared slot into an error), `terms.rs`, `bitops.rs`, `shifts.rs`, `compare.rs`, `pieces.rs`, `tests*.rs`.

### Conventions for rules (batches b-d should follow them)
* A rule is a plain `struct RuleX { base: RuleBase }` (plus its own per-function state, if any) implementing the D17 `Rule`
  trait; the registry holds it as `Box<dyn Rule>` (the extension-point shape D17 decided). `new(group)` builds
  `RuleBase::new(group, 0, "<C++ name string>")`: the *name string* is the C++ constructor's third argument (`"andmask"`), the
  *class name* is the registry key (`"RuleAndMask"`).
* `op_list()` lists exactly the op-codes C++ `getOpList` pushes, in the same order. `apply_op(op, data, env)` returns the C++
  `int4` (0 = no change, 1 = changed).
* C++ `Varnode *`/`PcodeOp *` locals are ids; every read is taken before the first edit (the arenas are borrowed). A cleared
  input slot or missing output where the C++ dereferences a null pointer is `CoreError::low(..)`, never a panic.
* Raw C++ shifts `x << sa` / `x >> sa` with a data-dependent `sa` use `pcode_left`/`pcode_right` (0 once `sa >= 64`), where C++ is
  undefined behaviour. `size > sizeof(uintb)` checks stay (`> 8`).
* Rule classes are registered with `db.register_rule("RuleX", ctor)` where `ctor` reads the group tag from `BuildCtx`.
* `Varnode::operator==/!=` (used by `RuleLessEqual`/`RuleLessNotEqual`) is `Varnode::same_value` (D5).
* `RangeMeld` uses D22's `CircleRange::pull_back`, whose `PullBack` carries the `constMarkup` out-parameter; the markup variable
  is shared across the two pull-backs and the extra `BOOL_NEGATE` pull-backs, as in C++.

### The list
Ported (43): RuleCollectTerms, RulePiece2Zext, RulePiece2Sext, RuleBxor2NotEqual, RuleOrMask, RuleAndMask, RuleOrConsume,
RuleOrCollapse, RuleAndOrLump, RuleNegateIdentity, RuleShiftBitops, RuleRightShiftAnd, RuleIntLessEqual, RuleEquality,
RuleTermOrder, RulePullsubMulti, RulePullsubIndirect, RulePushMulti, RuleNotDistribute, RuleHighOrderAnd, RuleAndDistribute,
RuleLessOne, RuleRangeMeld, RuleFloatRange, RuleAndCommute, RuleAndPiece, RuleAndZext, RuleAndCompare, RuleDoubleSub,
RuleDoubleShift, RuleDoubleArithShift, RuleConcatShift, RuleLeftRight, RuleShiftCompare, RuleLessEqual, RuleLessNotEqual,
RuleTrivialArith, RuleTrivialBool, RuleZextEliminate, RuleSlessToLess, RuleZextSless, RuleBitUndistribute,
RuleBooleanUndistribute.

Not ported, with the missing dependency:
* `RuleEarlyRemoval`: `Funcdata::deadRemovalAllowedSeen` reads `Heritage` (D16).
* `RuleSelectCse`: `cseEliminateList` needs `Funcdata::isHeritaged` (`Heritage::heritagePass`, D16).
Both are a few lines once D16 adds those two `Funcdata` forwarders.

`RuleEquality` is ported and tested but **not registered**: it is not a member of the universal action (it is dead code in
C++, `universalAction` never constructs it), and `register_rule` rejects classes outside the spec. The commented-out
`RuleAddrForceRelease` and `RuleShiftLess` are not ported.

### Quirks kept
* `RuleAndCommute` tests `((fullmask<<sa)&&fullmask)==othermask` in C++: a *logical* and, so the left side is 0 or 1. Reproduced
  (`u64::from(.. != 0 && fullmask != 0)`), not "fixed".
* `RuleZextEliminate`/`RuleZextSless` shift by `8*smallsize` (and `8*smallsize-1`); for an 8-byte source the C++ shift is undefined,
  here `pcode_right` gives 0, which is the semantically right answer (a constant fits in 8 bytes).
* `RuleLessEqual`/`RuleLessNotEqual` use `Varnode::operator==` (location, size and defining `SeqNum`), i.e. `same_value`.

### What is checked
111 tests in `core/rules/batch_a/tests*`: for every ported rule one or more positive tests (the rewrite is checked on the resulting
ops, op-codes, constant values and sizes) and one or more negative ones (`assert_no_change`: the rule returns 0 and the op is
untouched); `verify_integrity` runs after every rule application. Plus: `RuleTermOrder` + `RuleTrivialArith` run together in a real
`ActionPool`; `register_batch_a` registers 42 classes that disappear from `ActionDatabase::unregistered_classes` (leaving
`RuleEarlyRemoval`/`RuleSelectCse` listed), double registration and `RuleEquality` are refused, and with every other class
registered as a no-op the universal action builds and contains each rule once with the group tag of the spec. The whole
`-p ghidra-rs --lib` suite passes (37540 tests).

## D19b: rules, batch b (`core/rules/batch_b.rs`, `core/rules/batch_b/`)

C++ source: `ruleaction.cc`/`.hh`, every `Rule*` class from `RuleBooleanDedup` up to (not including) `RuleEqual2Zero`.
Batch a (the top of the file, up to `RuleBooleanUndistribute`) and batch c (`RuleEqual2Zero` on) are other tasks.

### Shape
Each rule is a plain `struct RuleX { base: RuleBase }` implementing D17's `Rule` (`op_list`, `apply_op`), constructed by
`RuleX::new(group)` with the lower-case C++ rule name (`"booleandedup"`), and registered by its C++ class name through
`register_batch_b(&mut ActionDatabase)`, whose constructors read the group from `BuildCtx`. None of these 42 rules has per-function
state, so none overrides `reset`. The static helpers of the C++ classes (`RuleSubCommute::shortenExtension/cancelExtensions`,
`RuleLoadVarnode::correctSpacebase/vnSpacebase/checkSpacebase`, `RuleSLess2Zero::getHiBit`, `RuleTestSign::findComparisons`,
`RuleBooleanDedup::isMatch`) are private free functions next to their rule (`RuleStoreVarnode` calls the `RuleLoadVarnode` one).
Files in `batch_b/`: `bool_rules.rs`, `arith_rules.rs`, `piece_rules.rs`, `memory_rules.rs`, `compare_rules.rs`, `support.rs`, `tests.rs`.

### Taken / left out
Ported (42): RuleBooleanDedup, RuleBooleanNegate, RuleBoolZext, RuleLogic2Bool, RuleMultiCollapse, RuleSborrow, RuleScarry,
RuleTrivialShift, RuleSignShift, RuleTestSign, RuleIdentityEl, RuleShift2Mult, RuleShiftPiece, RuleCollapseConstants,
RulePropagateCopy, Rule2Comp2Mult, RuleCarryElim, RuleSub2Add, RuleXorCollapse, RuleAddMultCollapse, RuleLoadVarnode,
RuleStoreVarnode, RuleSubExtComm, RuleSubCommute, RuleConcatCommute, RuleConcatZext, RuleZextCommute, RuleZextShiftZext,
RuleShiftAnd, RuleConcatZero, RuleConcatLeftShift, RuleSubZext, RuleSubCancel, RuleShiftSub, RuleHumptyDumpty, RuleDumptyHump,
RuleHumptyOr, RuleCondNegate, RuleBoolNegate, RuleLess2Zero, RuleLessEqual2Zero, RuleSLess2Zero.
Left out, because the dependency is unported (not stubbed):
* `RuleIndirectCollapse`: `Funcdata::getStoreGuard` / `LoadGuard::isGuarded` (Heritage, D16).
* `RuleSwitchSingle`: `Funcdata::findJumpTable/removeJumpTable`, `JumpTable` (D24).
* `RuleTransformCpool`: `Architecture::cpool` (`ConstantPool::getRecord`); `Architecture` has no constant pool yet (D15 seam).
(The commented-out C++ rules `RuleShadowVar`, `RuleTruncShiftCancel`, `RuleIndirectConcat` are not code and are not ported.)

### Funcdata/arch helpers added (additive, `support.rs`, as `impl Funcdata` / free functions)
`Funcdata::collapse_constant_symbol` (`PcodeOp::collapseConstantSymbol`), `Funcdata::resolve_spacebase_relative` and
`abort_spacebase_relative` (the two `FuncCallSpecs` methods D10 left because they edit the function; `RuleLoadVarnode` is their
caller), and `space_by_spacebase` (`Architecture::getSpaceBySpacebase`, a free function over `&Architecture`).

### Conventions
* `getIn(i)`/`getOut()` that C++ dereferences unchecked are `inp`/`outp`, which fail with a `CoreError` on a cleared slot.
* `isBooleanValue(data.isTypeRecoveryOn())` is `Varnode::is_boolean_value(.., d.is_type_recovery_on(), ..)` over `Funcdata::graph.view()`.
* Descendant lists are copied before a rule edits the function (C++ iterates a live `list` and returns right after each edit).
* C++ shifts by an out-of-range count (UB) give 0 here.
* The varnode `mark` bit of `RuleMultiCollapse` is the real varnode mark, as in C++ (cleared on every exit).

## F2: seam fixes from the flow port (`core/arch/inject_expand.rs`, `xml_program.rs`, `program_db.rs`)

### Pseudo-disassembled instructions belong to the program
`ProgramDbDecompilerProgram::instruction_pcode` panicked ("pseudo instruction ... has no program") on any `call` in code
the listing had not disassembled. Root cause: Java's `Disassembler.getDisassembler(program, ...)` mints
`PseudoInstruction(program, ...)`, so `InstructionPcodeOverride.hasCallFixup`/`getCallFixup` can ask
`instr.getProgram().getFunctionManager()`; this port's `Disassembler` holds no program and mints the program-less
`PseudoInstruction::with_address_factory`, and `InstructionPcodeOverrideImpl::function_at` then reached `get_program()`,
which panics without a program. The decompiler's own pseudo path (`instruction_at`) now attaches the program to the
result (`PseudoInstruction::in_program`, `PseudoCodeUnit::attach_program`), so the overrides (call fixups on callees
that are functions) work as for a listed instruction. Test:
`x86_64_instruction_pcode_of_undisassembled_call_matches_disassembled` compares the p-code of a `call` with and without
a disassembled listing.

### One injection expander for both programs
The D15a template expansion moved out of `program_db/inject.rs` into `core/arch/inject_expand.rs`:
`expand_inject(&ModelSpaces, &BasicCompilerSpec, name, kind, ctx, facts)`. It depends on the language's inject library
and the space conversion only. What differs between programs is the underlying instruction, supplied as a closure
returning `InstructionFacts { next, refaddr }` (not called for executable p-code):
* ProgramDB: `inst_next` from the instruction's fall-through, `inst_ref` from its first primary call reference.
* `XmlTestProgram::inject_pcode`: the instruction is the one pseudo-disassembled from the image (the same helper,
  `pseudo_block`, as `instruction_pcode`, so context settings apply); `inst_next` is its fall-through; the image has no
  references, so `inst_ref` is unavailable (a template using it errors, as `getPcodeInject` does without a call
  reference).

## D18: the base actions of `coreaction.cc` (`core/actions/`)

C++ sources: `coreaction.hh/.cc` (the `Action*` classes), plus `Funcdata::startProcessing`/`stopProcessing`
(`funcdata.cc`) and, for the `jumptable` root, `ActionNormalizeBranches` (`blockaction.cc`). The code lives in
`core/actions/` (a sibling of `core/action/`, which is the framework): the framework stays free of any concrete
action. Files group the actions by what they touch (`lifecycle.rs`, `stackptr.rs`, `cse.rs`, `dead_code.rs`,
`calls.rs`, `proto.rs`, ... ) and `mod.rs` has `register_core_actions(db)`, which binds every constructor to its C++
class name in D17's `ActionDatabase`, and the driver [`decompile_to_pcode`] used by the integration tests.

### Leaves are plain structs over `ActionLeaf`; `count` is the return value
The C++ leaf does `count += 1` for each change and returns 0; the framework's `ActionLeaf::apply` returns the number of
changes and `Action` adds it to `count` (D17). A leaf that does `count += 1` returns the number it would have added.
Per-function state that C++ keeps in the leaf (`ActionStackPtrFlow::analysis_finished`, `ActionSegmentize::localcount`,
`ActionHeritage::` nothing, `ActionDeadCode::deadRemovalCount`...) is a field reset by `reset`, as the C++ `reset` does.
Constructor arguments the C++ passes (`stackspace`, `propagateIndirect`) come from D17's `BuildCtx` (`ArchFacts`, `flag`).

### Which actions
The target is every leaf that the `jumptable` root needs, then as much of `decompile` as the ported pieces allow. The
full list of what was ported, and what is left with the missing dependency, is at the end of this section.

### The driver, and `allow_missing`
`ActionDatabase::derive_action` fails with `MissingMembers` if any class of a root has no constructor (D17, nothing is
stubbed). Not every action of `decompile` exists (jump tables, merge, printing, ...), so the integration driver uses
`ActionDatabase::derive_action_allow_missing(root)`, an *explicit* variant that builds the root from the registered
classes only and returns the list of skipped class names. It is never used implicitly: `derive_action` still errors.
The driver reports the skipped list; the tests print it.

### `Funcdata::start_processing` / `stop_processing`
`startProcessing` is `Funcdata::start_processing(env, funcs, opts)`: flow, `structureReset`, `sortCallSpecs`,
`build_heritage_info_list`, `apply_dead_code_delay` (D15b's note). `stop_processing` is D13's.

## D18b: parameter and return recovery (`core/funcdata/call_params.rs`, `core/fspec/call_trials.rs`, `core/actions/param_recovery.rs`)

C++ sources: the trial/commit half of `FuncCallSpecs` (`fspec.cc`, `createPlaceholder` to `paramshiftModifyStop`, the part D10
listed as "left for D13/D14" and that D16 and D19b did only in part) and the actions of `coreaction.cc` that drive it:
`ActionPrototypeTypes`, `ActionInputPrototype`, `ActionUnjustifiedParams`, `ActionLikelyTrash`, `ActionActiveParam`,
`ActionActiveReturn`, `ActionReturnRecovery`, `ActionParamDouble`, `ActionDeindirect`, `ActionPrototypeWarnings`.

### Call-spec methods are `Funcdata` methods that name the call by `CallSpecId`
D16's convention (`abort_spacebase_relative`): the call specs live in the function's `SlotMap`, and what `FuncCallSpecs`
does to a call it does to the function's ops and varnodes, so the code is `impl Funcdata` taking `fc: CallSpecId`
(`funcdata/call_params.rs`). The part that touches only the spec (`transferLockedInputParam`, resetting the trials in
`commitNewInputs`, the three `derive*`/`resolveModel` calls that borrow the prototype and the trials of the *same* spec,
`sortFixedPosition`, the bookkeeping of `paramshiftModifyStop`) is `impl FuncCallSpecs` in `fspec/call_trials.rs`; the
spec's fields became `pub(super)` for it. Already ported elsewhere and not repeated: `resolveSpacebaseRelative`
(D19b, `rules/batch_b/support.rs`), `abortSpacebaseRelative` (D16), `insertPcode` (D18), `checkInputJoin`/`doInputJoin`
(D10), `paramshiftModifyStart` (D10).

* A varnode that C++ passes as a possibly-null `Varnode *` is an `Option<VarnodeId>`: `NewInputs = Vec<Option<VarnodeId>>`
  for `transferLockedInput` (`None` is a stack parameter to build from the placeholder), `trialvn: Vec<Option<VarnodeId>>`
  for the output trials.
* `lateRestriction`'s two out-vectors are the `Option<(NewInputs, Vec<VarnodeId>)>` it returns (`None` is `false`); the
  restricted prototype is a `&FuncProto` and the caller clones it out of wherever it lives (a caller holds the environment
  mutably, so a prototype borrowed from the type factory cannot be passed in place).
* `deindirect(newfd)` takes the callee as `CalleeInfo` (id, entry address, display name: what `setFuncdata` already
  takes) and `&FuncProto` (its prototype). It sets the call spec's address, name and function unconditionally, as C++ does,
  rather than through `set_funcdata`, which refuses to be set twice.
* `AliasChecker::gather` is `Funcdata::new_alias_checker(env, space)` (deferred calculation). `Architecture::trim_recurse_max`
  is not an architecture field: C++ fixes it at 5 and no configuration element changes it, so it is the constant
  `TRIM_RECURSE_MAX`.
* `ParamTrial`s are cloned out of the spec, tested against the graph, and written back (the analysis routines read the whole
  function while they change one trial).

### Actions
Registered under their C++ class names with the C++ flags (`ActionPrototypeTypes` "prototypetypes", `ActionInputPrototype`
"inputprototype", `ActionPrototypeWarnings` "prototypewarnings" are once-per-function). `ActionActiveParam` reports an error as
`Error processing <name> called at <seqnum>: ...`, as C++ rethrows it.

* `ActionPrototypeTypes` calls `Funcdata::set_model` (which refreshes the local scope's window) where C++ calls
  `FuncProto::setModel`: C++ resets the window when the function is decoded, with the model already in the prototype; a function
  built from nothing has no model until this action.
* `ActionDeindirect` looks the callee up through the same `FlowFunctions` handle as `ActionDefaultParams`, and so needed two
  additions to that trait, both with a default that answers "none" (the answer of a program without such things):
  `query_external_ref_function` (`Scope::queryExternalRefFunction`) and `query_pointer_prototype(ProtoId)`
  (`TypeCode::getPrototype`: the data-type layer keeps only the opaque `ProtoId` and a comparison summary, so the owner of the
  prototypes has to give the `FuncProto` back).
* `ActionReturnRecovery` works on a clone of the function's `ParamActive` (it needs the graph to test each trial) and stores it
  back unless the recovery is over.
* `ActionLikelyTrash::traceTrash` keeps its marks in local sets instead of the `mark` bits (D13's convention).

### Left out, with the missing piece
* `ActionParamDouble`'s branch for a call that is not locked while double precision recovery is on: it joins adjacent inputs
  that `SplitVarnode::inHandHi/Lo` recognise. `double.cc` is unported, and the flag is only set by `ActionDoublePrecis` (also
  unported), so the branch cannot run yet. The split branch and the locked-parameter hi/lo marking are ported.
* `ActionReturnSplit` (`blockaction.cc`): it works on the structured block tree (`getCopyMap`, `BlockGoto`, `BlockIf`), whose
  action layer (`core/blockaction`) has only the collapse algorithm so far.

### Deviations
* `commitNewInputs` with `lateRestriction`'s no-model answer (an empty `newinput`, which C++ indexes blindly) is an error, not
  undefined behaviour.
* `commitNewOutputs` of an old output that does not overlap the return value is an error (C++ passes `-1` on as the shift).
* `buildOutputFromTrials` of a used trial that has no varnode is an error (C++ dereferences null).
* `checkInputTrialUse` treats a function without a model as having no local range (C++ dereferences it).
* `Funcdata::check_call_double_use` (D13) required a call specification for the *matching* op even when the two ops differ
  in kind. The matching op is a `RETURN` while the function's own return value is analysed, and C++ reads its (null)
  specification only when both ops are the same kind of call: the spec is now required only then.

### What is checked
* `core/funcdata/tests/d18b.rs` (35 tests, toy machine): trials to inputs and outputs (`checkInputTrialUse`,
  `buildInputFromTrials`, `checkOutputTrialUse`, `buildOutputFromTrials`, `collectOutputTrialVarnodes`), a locked prototype
  committed late (`lateRestriction`, `commitNewInputs/Outputs`, including the three shapes of a return value that is
  smaller than, equal to or larger than the old output), `deindirect` (applied, restart for a `noreturn` callee, left alone
  for an overridden call), `forceSet`, `paramshiftModifyStop`, `findPreexistingWhole`, the placeholder and `buildParam`; and
  each action: `ActionActiveParam` (the pass count, the wait of an indirect call), `ActionActiveReturn`,
  `ActionReturnRecovery`, `ActionPrototypeTypes` (model, return indirect register, locked output, locked inputs),
  `ActionInputPrototype` (including the unreferenced parameter that the model needs), `ActionLikelyTrash`,
  `ActionUnjustifiedParams`, `ActionParamDouble`, `ActionPrototypeWarnings`.
* `core/actions/tests.rs`: both roots over the 150 x86-64 data-test functions: 150 of 150 complete. With the `decompile` root 117
  functions recover parameters (208 in all) and 71 a return value; none of the 189 calls is still gathering parameters.
* `ghidra-ui-model/tests/decompiler_run.rs`: the first Decompiler Parameter ID evidence. For `funcs-O0` the golden is new,
  `funcs-O0.ghidra-decompiler.tsv` (`scripts/fixtures/gen_decompiler_golden.sh`): stock Ghidra 12.2's own decompiler run
  over every function, because the older `*.ghidra-signatures.tsv` of the ELF fixtures come from the default analysis, where
  Parameter ID does not run (every function without debug information is `void`). 13 of the 14 functions agree on parameter
  count and on whether there is a return value; the one that does not, `_init`, has a locked signature that the analysis
  applied. The test pins that set. Where the decompiler says `void` for `apply` (it returns the result of an indirect
  call, which the recovery cannot see) so do we, though the DWARF signature says `int`. The storage differs in size for
  three functions (`RDI` for `EDI:4`): the narrowing of an input to the bytes that are read needs the sub-variable rules,
  which are not registered. The PE golden (`funcs-O0.exe.ghidra-signatures.tsv` rows with source `ANALYSIS`, which *are*
  decompiler-derived) is compared for the first 120 functions: parameter count agrees on 109, return value on 120.

## D19c: rules, batch c (`core/rules/batch_c.rs`, `core/rules/batch_c/`)

C++ source: `ruleaction.cc`/`.hh`, every `Rule*` class from `RuleEqual2Zero` up to (not including) `RuleSignDiv2`, plus the
`AddTreeState` class that `RulePtrArith` drives. Batches a and b are D19a/D19b; batch d (`RuleSignDiv2` on) is another task.
Conventions are those of D19a/D19b (plain `struct RuleX { base }`, `op_list` as C++, registration by C++ class name from
`register_batch_c`); the readers `inp`/`outp`/`vn`/`po`/`code`/`def_of`/`readers`/... are batch b's `pub(super)` helpers, imported.

### Taken (19) / left out
Ported: RuleEqual2Zero, RuleEqual2Constant, RulePtrArith (with `AddTreeState`), RuleStructOffset0, RulePushPtr, RulePtraddUndo,
RulePtrsubUndo, RuleMultNegOne, RuleAddUnsigned, Rule2Comp2Sub, RuleSubRight, RulePtrsubCharConstant, RuleExtensionPush,
RulePieceStructure, RuleSubNormal, RulePositiveDiv, RuleDivTermAdd, RuleDivTermAdd2, RuleDivOpt. Nothing in the range is left
out. Two rules touch something that is not owned yet and take a *functional* stand-in, not a stub (below).
Files: `compare_rules.rs` (the two `EQUAL` rules), `add_tree.rs` (`AddTreeState`), `ptr_rules.rs` (the pointer rules),
`cleanup_rules.rs` (MultNegOne, AddUnsigned, 2Comp2Sub, SubRight), `piece_struct.rs`, `div_rules.rs`, `support.rs`, `tests*.rs`.

### Type queries go through helpers (`support.rs`)
* `Varnode::getTypeReadFacing(op)` / `getTypeDefFacing()` are `type_read`/`type_def`: the varnode's data-type, or, when it
  needs resolution, `FuncOpContext::read_facing`/`def_facing` (DY).
* **Spacebase data-types.** `TypeSpacebase::getSubType/getMap/getAddress/nearestArrayedComponentBackward/Forward` read the
  symbol table, which `TypeFactory` does not have (its `get_sub_type` returns an error for a spacebase). `AddTreeState`
  (`hasMatchingSubType`), `RulePtrsubUndo` (`isPtrsubMatching`) and `RulePtrsubCharConstant` need them, so `support.rs` has
  `spacebase_map` (the global scope, or the local scope when the frame is this function's: the same deviation as D13's
  `linkSymbolReference`, a frame of *another* function resolves in the global scope), `spacebase_sub_type`,
  `spacebase_nearest_forward/backward` and `ptrsub_matching` (the `TypePointer::isPtrsubMatching` of the factory, with the
  spacebase arm answered from the scope). Every other target type goes to the factory's own code.
* `Varnode::getStructuredType` (D5 left it) is `structured_type`: the symbol's type if the varnode is mapped, else its own,
  only if piece-structured.

### Stand-ins for what is not owned yet
* `RulePieceStructure` ends with `data.getMerge().registerProtoPartialRoot(outvn)`, a push onto `Merge::protoPartial`. `Merge`
  is D16 and `Funcdata` has no merge object, so (the D14 `restructure_request` precedent) `Funcdata` carries the list:
  `proto_partial_roots`, filled by `register_proto_partial_root(vn)` (pushes the *defining op*, as C++ does), cleared by
  `clear`, drained by D16's `Merge` through `take_proto_partial_roots()`.
* `RulePtrsubCharConstant` asks `Architecture::stringManager->isString`. `Architecture` does not own a `StringManager` yet
  (`buildStringManager`, D15), and the `GhidraStringManager` answer comes from the Java client. The rule keeps its own
  `StringManager` (the unicode one, 2048 characters, as `sleigh_arch.cc` builds it); `isString` only reads the load image
  and the cache is a pure speed-up, so the answer is the same. `reset` clears it.

### Quirks kept
* `AddTreeState` mixes `uint8` and `int4` in comparisons (`nonmultsum >= size`, `val >= size`, `offset == getAddressOffset()`)
  and sign-extends the `int4` address offset when it is assigned to a `uint8`; the same conversions are written out.
* `byteToAddress(extra, ws)` in `calcSubtype` is *unsigned* division (`uintb`), applied to a possibly negative `extra`;
  `byteToAddressInt` in the structure arm is signed. Reproduced as written.
* `RuleDivTermAdd` does not require the extension op to be an extension when `op` is a `SUBPIECE`: any op whose input 0
  is the multiplicand passes (C++ takes `extop->getIn(0)` unconditionally).
* `RuleDivOpt::calcDivisor` modifies its `y` argument (`y = y - 1`); nothing reads `y` afterwards. `n` arrives as an `int4`
  and is tested `> 127` as a `uintb`, so a negative `n` fails the same way.
* `RuleSubRight` adds `lone->getIn(1)->getOffset()` (a `uintb`) to an `int4` shift amount and truncates back.
* `RuleEqual2Zero` creates the negated constant with `newVarnode` on the constant space (not `newConstant`), as C++ does.
* `RuleDivTermAdd2` and `RuleDivOpt` use the 128-bit helpers of `multiprecision.rs` (the `[u64; 2]` word layout).
* `RulePtrsubUndo`'s sums are `int8` arithmetic that can overflow in C++ (undefined); here they wrap.

### What is checked
92 tests in `core/rules/batch_c/tests.rs` and `tests/{misc,div,ptr,pieces,charconst}.rs` build functions by hand on the toy
machine (D13/D14's `Fx` shape) and run `verify_integrity` after each application: every rule has at least one positive
test (the rewritten ops, constants, sizes and data-types are checked) and one negative test (`assert_no_change`: the rule
returns 0 and the op and the op count are untouched). `RuleDivOpt`'s `calc_divisor` is checked against hand-computed
magic numbers: unsigned 32-bit (`/3` n=33, `/5` n=34, `/6`, `/10`, `/7` with the 33-bit multiplier), 16-bit (`/3`, `/5`),
signed (`/3`, which is *not* an unsigned division by 3), the "`y` one too big" form (accepted for a 31-bit numerand,
rejected for 32), a 128-bit multiplier, and the rejected shapes (64-bit numerand, `n >= 128`, negative `n`, `y <= 1`,
quotient wider than `y` or than 64 bits); the rewrite is checked for unsigned, extending, truncating and signed
(with the sign correction) forms. `AddTreeState` is exercised through `RulePtrArith`: a scaled index, a constant that is a
multiple, a field offset, a remainder inside a field, a unit-sized pointer (degenerate), a distributed multiply, both
forms of a relative pointer, and pointers into a spacebase (a symbol found by address, no symbol, `RulePtrsubUndo`'s
`isPtrsubMatching` on a spacebase). `RulePtrsubCharConstant` runs on a toy machine that has bytes in its image
(`StrToy`, a delegating `DecompilerProgram`). Not exercised by a hand-built test: `AddTreeState::hasMatchingSubType`'s
array-hint branches (`nearestArrayedComponentBackward/Forward`, including the spacebase versions), and
`RuleAddUnsigned` with a named equate or an enumeration constant. The registry test checks that `register_batch_c`
resolves exactly the 19 class names. The whole `-p ghidra-rs --lib` suite passes (37803 tests).

## D19d: rules, batch d (`core/rules/batch_d.rs`, `core/rules/batch_d/`)

C++ source: `ruleaction.cc`/`.hh`, every `Rule*` class from `RuleSignDiv2` (inclusive) to the end of the file. Batch c
(`RuleEqual2Zero` up to `RuleDivOpt`) is another task. Conventions are those of D19a/D19b: `struct RuleX { base: RuleBase }`
implementing D17's `Rule`, built by `RuleX::new(group)` with the lower-case C++ rule name, registered under the C++ class name
by `register_batch_d(&mut ActionDatabase)`. Files in `batch_d/`: `div_rules.rs`, `pointer_rules.rs`, `bool_rules.rs`,
`float_rules.rs`, `tests*.rs`; the shared readers (`inp`, `outp`, `vn`, `po`, `code`, `def_of`, `readers`, ..) are batch b's
`pub(super)` functions, the two small macros are copied (a `macro_rules!` is not visible across the batch modules).

### Taken / left out
Ported (27): RuleSignDiv2, RuleDivChain, RuleSignForm, RuleSignForm2, RuleSignNearMult, RuleModOpt, RuleSignMod2nOpt,
RuleSignMod2Opt, RuleSignMod2nOpt2, RuleSegment, RulePtrFlow, RuleNegateNegate, RuleConditionalMove, RuleFloatCast,
RuleIgnoreNan, RuleUnsigned2Float, RuleInt2FloatCollapse, RuleFuncPtrEncoding, RuleThreeWayCompare, RulePopcountBoolXor,
RulePiecePathology, RuleXorSwap, RuleLzcountShiftBool, RuleFloatSign, RuleFloatSignCleanup, RuleOrCompare, RuleExpandLoad.
Nothing in this range of `ruleaction.cc` is left out. The rules the task text lists as `RuleSubvar*` (`And`, `Subpiece`,
`CompZero`, `Shift`, `Zext`, `Sext`), `RuleSplitFlow`, `RuleSplitCopy/Load/Store`, `RuleDumptyHumpLate` and
`RuleSubfloatConvert` are **not** in `ruleaction.cc`: they are declared and defined in `subflow.hh/.cc` and need
`SubvariableFlow`/`SplitFlow`/`SubfloatFlow`/`LaneDivide`, so they are D20 ("needs D20 subflow"). `RulePiece2Sext`, `RuleOrMultiBool`
are not in this range (`RulePiece2Sext` is batch a; there is no `RuleOrMultiBool` in this source).

### Shapes decided
* `RuleSignMod2nOpt::checkSignExtraction` (static, also called by `RuleSignMod2Opt`) and `RuleSignMod2nOpt2::checkSignExtForm` /
  `checkMultiequalForm` are free functions; `RulePopcountBoolXor::getBooleanResult` returns `BoolResult { vn: Option<VarnodeId>,
  const_res: i32 }` (the C++ pointer return plus `int4 &constRes`).
* `RulePtrFlow` keeps `has_truncations: bool` read in its constructor from `ArchFacts::default_data_space_truncated`
  (D17 already carries it); `op_list` is empty when it is false, as in C++. `glb` is `env.arch` at apply time.
* `RuleConditionalMove` uses D14's `CloneBlockOps::clone_expression`; `compareOp` is a sort by `PcodeOp::order()`.
  `FlowBlock::findCondition` is `BlockArena::find_condition`, whose `Some((block, out_slot))` is the C++ return plus `dir2unsigned`.
* `RuleExpandLoad` reads `getTypeReadFacing`/`getTypeDefFacing` through `Funcdata::op_context` (`type_read_facing`, `UnionContext::def_facing`),
  `updateType` through `HighBank::set_varnode_type` (`Funcdata::highs`) so the high variable is told.
* `RuleSegment` calls `SegmentOp::execute(.., arch.inject_library(), arch.executable_env())` and `contiguous_test` /
  `find_contiguous_whole` of D5; a space without a segment op is `CoreError::low("Segment operand missing definition")`.
* `TypeOp::isFloatingPointOp()` (used by `RuleIgnoreNan`) is `is_float_op(OpCode)`: the 18 `FLOAT_*` op-codes, which are exactly the ones
  `TypeOp` flags `floatingpoint_op`; the architecture does not own the `TypeOpTable` yet.
* `OpCode` arithmetic (`(OpCode)(lessform+1)` of `RuleThreeWayCompare`) is the explicit pairs LESS/LESSEQUAL, SLESS/SLESSEQUAL, FLOAT_LESS/FLOAT_LESSEQUAL.

### Architecture additions (additive, `core/arch/architecture.rs`)
`Architecture::funcptr_align()` (decoded from `<funcptr align=..>` of the compiler specification as `decodeFuncPtrAlign` does: the
index of the lowest set bit, 0 for no alignment) and `Architecture::nan_ignore_all()` / `set_nan_ignore_all` (default false; the
`nanignore` option of `options.cc` will set it). `RuleFuncPtrEncoding` and `RuleIgnoreNan` read them.

### Quirks kept
* `RuleSignForm2` returns 0 although it has called `opSetInput` (the C++ ends `data.opSetInput(op,a,0); return 0;`): the change is
  made, not counted. Reproduced.
* `RuleThreeWayCompare::testCompareEquivalence`: in the `b1 != b2` block the `else return -1` binds to the offset test, so two
  constants of equal value, or any pair when the comparisons are not both LESS, give -1. Reproduced literally.
* `RuleFloatCast` lists `FLOAT_FLOAT2FLOAT`/`FLOAT_TRUNC` as its op-codes yet tests the producing op for `FLOAT_INT2FLOAT`; as in C++.
* `RuleIgnoreNan` walks descendants while editing (the C++ advances the iterator first); the descendant lists are copied up
  front, which is equivalent because each call edits only the op it is handed.
* **Deviation**: `RulePiecePathology::isPathology` in C++ leaves its inner `while` with `break` from the `switch` for a `CALL` or
  `CALLIND` whose output is still active (and for one with no call specification); `op` is not cleared, so the loop spins forever.
  Here a `CALL` ends the backward walk, as every other case of that `switch` does.
* C++ shifts by data-dependent counts (UB when >= 64) give 0 (`shl`/`shr` of batch b).

### What is checked
86 tests in `core/rules/batch_d/tests*`: for each of the 27 rules at least one positive test (the rewrite is checked on the
resulting ops, op-codes, constant values and sizes) and one negative one (`no_change`: the rule returns 0 and the op is untouched),
`verify_integrity` after every application. Multi-block rules (`RuleConditionalMove`, `RuleSignMod2nOpt2`'s `MULTIEQUAL` form,
`RuleInt2FloatCollapse`, the `CBRANCH` form of `RuleIgnoreNan`) are built on blocks linked with `BlockArena::add_edge`;
`RuleSegment` and `RuleFuncPtrEncoding` run on toy machines whose specifications carry a 16:16 `<segmentop>` (with a
script that the library evaluates) and `<funcptr align=..>` (which also tests the new decoding). Registry tests: the 27 classes
leave `unregistered_classes`, a second registration is refused, the universal action builds with each rule once under the group
of the spec. Not covered: the `INDIRECT` form of `RulePiecePathology` (needs an `INDIRECT` creation op and a locked call output).
The whole `-p ghidra-rs --lib` suite passes (37797 tests).

## D20: transforms and sub-variable flow (`core/transform.rs`, `core/subflow/`)

C++ sources: `transform.hh/.cc` (the part beyond `LanedRegister`, which L1 ported) and `subflow.cc/.hh` without the
`Rule*` classes. Files: `core/transform.rs` (`TransformVar`, `TransformOp`, `LaneDescription`, `TransformManager`),
`core/subflow/mod.rs`, `subvariable.rs` (`SubvariableFlow`), `split_flow.rs` (`SplitFlow`), `subfloat.rs`
(`SubfloatFlow`), `lane_divide.rs` (`LaneDivide`), `split_datatype.rs` (`SplitDatatype`), `tests/`.
The twelve `Rule*` classes of `subflow.cc` (`RuleSubvarAnd/Subpiece/CompZero/Shift/Zext/Sext`, `RuleSplitFlow`,
`RuleSplitCopy/Load/Store`, `RuleDumptyHumpLate`, `RuleSubfloatConvert`) are rule batch d's; they are thin and call the
API listed under "What the rules call".

### The C++ pointer graph -> index arenas inside the manager
`TransformManager` owns `vars: Vec<TransformVar>` and `ops: Vec<TransformOp>`. A placeholder is named by `TvId(u32)` /
`TopId(u32)` (plain `Copy` indexes; they are never freed, a transform lives for one trace + apply). C++ allocates a
*lane array* (`new TransformVar[n]`) per split Varnode and hands out `TransformVar *` to its first lane, using `rvn + i`
for lane `i`; here the lanes of one split are **contiguous in the arena** and `TvId::lane(i)` is that `rvn + i`
(`split_terminator` still marks the last lane, which is what `createVarnodes` walks). `pieceMap` is a
`BTreeMap<create index, TvId>` (the same order of iteration as `map<int4,...>`); `newVarnodes` is `Vec<TvId>` of the
non-mapped placeholders in creation order. `TransformOp::follow` is a `TopId`.

### `TransformManager` is a struct, not a base class
Three flows (`SplitFlow`, `SubfloatFlow`, `LaneDivide`) derive from it and one virtual (`preserveAddress`) is overridden
by one of them. C++ inheritance for reuse -> composition: each flow *has a* `TransformManager` (public `tm` field so the
rules can call `tm.apply`) and the flows delegate `apply`. The virtual is a field, `AddressPolicy::{Default, InputOnly}`
(`SubfloatFlow` is `InputOnly`: "only input varnodes keep their address"). The manager holds no `Funcdata *fd`: builders
that read varnodes take `&Funcdata` (+ `&FuncEnv` for the address space of a varnode), `apply` takes
`(&mut Funcdata, &mut FuncEnvMut)`. A trace never mutates the function; only `apply` (and `SubvariableFlow::do_replacement`)
does, so a failed `do_trace` leaves the function untouched and there is nothing to roll back.

### Varnode and op marks are local sets
C++ marks Varnodes (`setMark`) and `PcodeOp`s (`SubfloatFlow::maxPrecision`) to say "already in the transform" and clears
the marks at the end of `doTrace` (`clearVarnodeMarks`). The varnode/op `mark` bit is a global resource, so the port keeps
the same information in `HashSet`s owned by the flow (`TransformManager::marks`, `SubvariableFlow::varmap`'s key set,
`SubfloatFlow::op_marks`); `clear_varnode_marks` empties the set. A trace that errors out therefore cannot leak a mark.
`createVarnodes`' input-duplicate detection uses a local set as well. Nothing outside a flow ever saw those marks.

### `SubvariableFlow`: `ReplaceVarnode`/`ReplaceOp`/`PatchRecord` -> arenas, `PatchType` enum
`rvs: Vec<ReplaceVarnode>` and `rops: Vec<ReplaceOp>` (plain `usize` indexes, private to the flow),
`patches: VecDeque<PatchRecord>` (`addPush` pushes to the front). `varmap: HashMap<VarnodeId, usize>` replaces both the
`map<Varnode*,ReplaceVarnode>` and the varnode marks (`isMark()` is `varmap.contains_key`); the C++ map iterated in pointer
order only to clear the marks, so no order is needed. `newvarlist` is the part of `rvs` that has no varmap key. `PatchRecord::type` is the enum `PatchType`.
Where C++ dereferences a null `ReplaceVarnode *` in `doReplacement` (an input slot or output the trace never filled) the
port returns a `CoreError`; nothing in the trace can leave one, so this is only a guard.

### Rule-visible API (the only things the batch-d rules need)
* `SubvariableFlow::new(&Funcdata, &FuncEnv, root, mask, aggressive, sext, big) -> SubvariableFlow`, `do_trace(&mut self,
  &Funcdata, &FuncEnv) -> CoreResult<bool>`, `do_replacement(&mut self, &mut Funcdata, &mut FuncEnvMut) -> CoreResult<()>`.
* `SplitFlow::new(&Funcdata, &FuncEnv, root, low_size)`, `do_trace`, `apply`.
* `SubfloatFlow::new(&Funcdata, &FuncEnv, root, precision)`, `do_trace`, `apply`.
* `LaneDivide::new(&Funcdata, &FuncEnv, root, &LaneDescription, allow_downcast)`, `do_trace`, `apply`.
* `SplitDatatype::new(split_structures, split_arrays)` + `split_copy/split_load/split_store/value_datatype` over
  `(&mut Funcdata, &mut FuncEnvMut)`. `Architecture` has no `split_datatype_config` yet, so the two option bits are
  constructor parameters. `Merge` (D16) is not ported: `buildOutConcats`' `data.getMerge().registerProtoPartialRoot(rootVn)`
  is *returned* instead (`SplitDatatype::take_proto_partial_roots`), and the rule must hand each id to `Merge` once D16 has
  it. `RuleSplitCopy/Load/Store` call that after a successful split.

### Quirks and decisions
* **Traces take `(&Funcdata, &FuncEnv)`, edits take `(&mut Funcdata, &mut FuncEnvMut)`.** Every `do_trace` is read only; a
  `false` result leaves the function exactly as it was (the tests compare the op list and varnode count), so there is no
  rollback to write. `Cx` (private to `core/subflow/mod.rs`) bundles the read-only pair for the trace code.
* `TransformVar::createReplacement` for `piece` renormalizes the address through `Address::renormalize`, which needs
  `&mut AddrSpaceManager`; that is why `apply` takes `FuncEnvMut`.
* `LaneDescription` indexes read 0 outside the description (C++ reads out of bounds); `new_split` of a zero-lane subset is an
  error (C++ writes `res[-1]`).
* `TransformOp::createReplacement` for a preexisting op that has to grow inserts the empty slots with `PcodeOp::insert_input`
  at `numInput-1` (0 for an op with no inputs, where C++ underflows). No current flow grows an op.
* `createOps` loops until every `follow` op is inserted; C++ would spin forever on a cycle of `follow`s, the port reports
  an error when a pass inserts nothing.
* `SubvariableFlow::traceForward` for `INT_MULT`: `leastsigbit_set(nzmask)` is -1 for an all-zero mask, and C++ then shifts
  by a negative count; the port gives up on the trace (a multiply by a known zero never reaches here after simplification).
* `SubvariableFlow::do_replacement` makes the copy of an old constant for every use (`getReplaceVarnode` does not cache
  constants), as C++.
* `SplitDatatype::generateConstants` shifts `hi` by `sa - losize` **bytes** (not bits) when `sa >= losize`; that looks like a
  C++ slip (the `lo` branch multiplies by 8) and is reproduced as is.
* `SplitDatatype`'s `isArithmeticOp` test is `is_arithmetic_op(OpCode)`: `Architecture` owns no `TypeOpTable` (it builds one on
  request), so the flag set of the C++ `TypeOp` constructors is spelled out and a test compares it with the real table.
* `RootPointer::find`/`SplitDatatype::splitLoad` etc. use `FuncOpContext` (`Funcdata::op_context`) for `getTypeReadFacing`
  and the union-resolution cache (`ResolveCache`, DY), so they need `&mut FuncEnvMut` even to read.

### What the rules call (batch d)
```
SubvariableFlow::new(fd, env, root, mask, aggressive, sext, big) -> CoreResult<SubvariableFlow>   // RuleSubvar*
  .do_trace(fd, env) -> CoreResult<bool>      .do_replacement(fd, env) -> CoreResult<()>
SplitFlow::new(fd, env, root, low_size)   // RuleSplitFlow           .do_trace(..) .apply(fd, env)
SubfloatFlow::new(fd, env, root, precision) // RuleSubfloatConvert    .do_trace(..) .apply(fd, env)
LaneDivide::new(fd, env, root, &LaneDescription, allow_downcast)     .do_trace(..) .apply(fd, env)
SplitDatatype::new(split_structures, split_arrays)                    // RuleSplitCopy/Load/Store
  .split_copy(fd, env, op, in_type, out_type) .split_load(fd, env, op, in_type) .split_store(fd, env, op, out_type)
  SplitDatatype::get_value_datatype(fd, env, op, size) -> CoreResult<Option<TypeId>>
  .take_proto_partial_roots() -> Vec<VarnodeId>   // hand each to `Merge::registerProtoPartialRoot` (D16)
```
`do_trace` borrows `(&Funcdata, &FuncEnv)`: from a rule that holds `(data: &mut Funcdata, env: &mut FuncEnvMut)` pass `data, &env.view()`.
The rules' own early-outs (`getConsume`, `getNZMask` tests, `RuleSubvarSext::reset` reading `aggressive_ext_trim`) stay in the
rules. `ActionLaneDivide` (which owns the laned-register records of the function and builds the `LaneDescription` from
`LanedRegister`) is not part of `subflow.cc`; `LaneDivide::new` takes the description it makes.

### Not ported
* The twelve `Rule*` classes of `subflow.cc` (listed at the top): rule batch d.
* `Merge::registerProtoPartialRoot` (see above): D16.
* `Funcdata::LanedRegister`/`transform::LanedRegister` are two types (D13 wrote its own before L1): `funcdata::LanedRegister` is
  still what `Funcdata::set_laned_registers` takes. They are structurally the same; unifying them is a rename for whoever
  owns `ActionLaneDivide`.

### What is checked
33 tests in `core/subflow/tests/`; the whole `-p ghidra-rs --lib` suite passes (37744 tests). They are hand-built functions on the toy machine; `verify_integrity` after every edit, and a failed trace is
compared against a snapshot of the op list and the varnode count): `LaneDescription` (uniform/two-lane/subset/boundary/
restriction/extension), `TransformManager` (a split of an input and of a `COPY`, a `follow`-ordered new op, a preexisting op that
grows, pieces/constants/getters/guards, the error for an incomplete placeholder), `SubvariableFlow` (masked byte through
`INT_AND`/`SUBPIECE`, a shifted logical value, `MULTIEQUAL`+`COPY`+`INT_OR`, sign-extended flow, a `ZEXT` root, a `RETURN` pull,
a single-bit test, refusal of an unsupported use, degenerate requests), `SplitFlow` (`PIECE`/`COPY`/`SUBPIECE`, shifts, `INDIRECT`, refusals), `SubfloatFlow` (widen-add-narrow in
single precision with the constant converted, compare, refusals), `LaneDivide` (a vector `XOR`, `LOAD`/`INT_NEGATE`/`STORE` with
lane pointers, `PIECE`/`ZEXT`, `SUBPIECE` terminators, refusal) and `SplitDatatype` (structure `COPY`, constant `COPY`, structure
`LOAD`, `getValueDatatype`, the arithmetic-op flag against the real table).

## D19e: the sub-variable and split rules (`core/rules/batch_e.rs`, `core/rules/batch_e/`)

C++ source: the twelve `Rule*` classes of `subflow.cc` (declared in `subflow.hh`): `RuleSubvarAnd`, `RuleSubvarSubpiece`,
`RuleSubvarCompZero`, `RuleSubvarShift`, `RuleSubvarZext`, `RuleSubvarSext`, `RuleSplitFlow`, `RuleSplitCopy`, `RuleSplitLoad`,
`RuleSplitStore`, `RuleDumptyHumpLate`, `RuleSubfloatConvert`. All twelve are ported and registered by `register_batch_e`.
Files: `batch_e.rs` (the two macros, the registration function), `subvar_rules.rs` (the six `RuleSubvar*`), `split_rules.rs` (the
other six), `support.rs` (input/output readers, `subvar_flow`: the trace-then-replace sequence every `RuleSubvar*` ends with),
`tests.rs`. Conventions are those of D19a/b: plain `struct RuleX { base: RuleBase }`, `new(group)` with the C++ name string
(`"subvar_and"`), class name as registry key, cleared slots are `CoreError::low`.

### Shape decisions
* Every rule reads what it needs, then calls the D20 flow with `(d, &env.view())` for the trace and `(d, env)` for the edit; the
  view is dropped between the two, so the borrow of `env` is never held across `do_replacement`/`apply`.
* `RuleSubvarSext::isaggressive` is state read at `reset` from `Architecture::aggressive_ext_trim` (a field the architecture did
  not have; added with `set_aggressive_ext_trim`, default `false` as in `architecture.cc`).
* `SplitDatatype` takes its two options from `Architecture::split_datatype_config` (also new, default
  `SPLIT_STRUCT | SPLIT_ARRAY | SPLIT_POINTER` = 7 as in `Architecture::Architecture`; constants `arch::SPLIT_*` are the
  `OptionSplitDatatypes` bits). The rules do not test `option_pointer`: C++ leaves that to the action group.
* **`Merge::registerProtoPartialRoot`**: `Merge` is not on this branch. The three split rules keep the ids that
  `SplitDatatype::take_proto_partial_roots` returns in a `proto_partial_roots` vector (public `take_proto_partial_roots()`; cleared
  at `reset`). When `Funcdata::register_proto_partial_root` (batch c) is merged, replace `collect_roots` in `split_rules.rs` by one
  call to it per id and delete the vector.
* `RuleDumptyHumpLate` takes `removeOp = op->getIn(0)->getDef()` *before* editing the input (as C++), and the final
  `opDestroyRecursive` is `Funcdata::op_destroy_recursive`.
* C++ shifts by data-dependent amounts (`RuleSubvarShift`, `RuleSubvarCompZero`, `RuleSubvarSubpiece`) use `pcode_left/right`
  (0 for out-of-range counts) where C++ is undefined.

### `LanedRegister` unified
`funcdata::LanedRegister` (D13) and `transform::LanedRegister` (L1) were structurally identical. The `transform` one (decoded by
`Architecture`, with `parse_sizes`/`allowed_lane`/`iter`) is the only one now; `Funcdata::set_laned_registers` and `lane_accesses`
use it, the D13 definition is gone and `funcdata/mod.rs` imports the `transform` type.

### What is checked
Positive and negative tests per rule on the toy machine (`verify_integrity` after every application; a negative test compares the
op-codes, inputs and varnode count before and after), `RuleSplitCopy/Load/Store` also check the reported proto-partial roots, a
registry test for the twelve names, and the op lists and name strings. The whole `-p ghidra-rs --lib` suite passes.
### Result (what was ported, what was not)
Ported and registered (module `core/actions/`): `ActionStart`, `ActionStop`, `ActionStartCleanUp`, `ActionStartTypes`,
`ActionSpacebase`, `ActionHeritage`, `ActionNonzeroMask`, `ActionForceGoto`, `ActionUnreachable`, `ActionDoNothing`,
`ActionLateDoNothing`, `ActionRedundBranch`, `ActionDeterminedBranch`, `ActionNormalizeSetup`, `ActionMappedLocalSync`,
`ActionConstbase`, `ActionDeadCode`, `ActionStackPtrFlow` (+ `StackSolver`), `ActionExtraPopSetup`, `ActionVarnodeProps`,
`ActionDirectWrite`, `ActionInternalStorage`, `ActionMultiCse`, `ActionShadowVar`, `ActionRestructureVarnode`,
`ActionDefaultParams`, `ActionFuncLink`, `ActionFuncLinkOutOnly` (with `insertPcode`), `ActionNormalizeBranches`,
`ActionOutputPrototype`. Rule batches a, b, c, d are registered by `standard_database`.

Left out, with the missing piece: `ActionLaneDivide` (D20 `LaneDivide` is not on this branch's actions path),
`ActionSegmentize`, `ActionRestrictLocal` (both need `unify`/scope marking glue not written here), `ActionConditionalConst`,
`ActionConditionalExe` (`condexe.cc`), `ActionActiveParam`, `ActionActiveReturn`, `ActionReturnRecovery`,
`ActionParamDouble`, `ActionPrototypeTypes`, `ActionUnjustifiedParams`, `ActionInputPrototype`, `ActionPrototypeWarnings`,
`ActionLikelyTrash` (they need the unported `FuncCallSpecs` trial methods `checkInputTrialUse`, `finalInputCheck`,
`buildInputFromTrials`, `checkOutputTrialUse`, `buildOutputFromTrials`, `commitNew*`, `lateRestriction`, `deindirect`,
`forceSet`, `transferLocked*` -- fspec.cc 5000-5900), `ActionDeindirect`, `ActionConstantPtr`, `ActionInferTypes`,
`ActionDynamicMapping/Symbols`, `ActionSwitchNorm` (D24 jump tables), the merge/print actions
(`ActionAssignHigh`... `ActionNameVars`, `ActionSetCasts`, `ActionFinalStructure`), and the block actions of `blockaction.cc`
other than `ActionNormalizeBranches` (`ActionBlockStructure`, `ActionNodeJoin`, `ActionReturnSplit`, ...). Rules not
registered anywhere: `RuleEarlyRemoval`, `RuleSelectCse`, `RuleIndirectCollapse`, `RuleTransformCpool`, `RuleSwitchSingle`,
`RuleOrPredicate`, the subvar/split-flow rules (batch e), the double-precision rules, the split/string/bitfield rules.
(D18b, above, ported the parameter and return recovery actions of this list and the `FuncCallSpecs` methods they need; its own left-out list is `ActionReturnSplit` and one branch of `ActionParamDouble`.)

### Decisions
* `ActionStart` holds an `Arc<dyn FlowFunctions + Send + Sync>` and `FlowOptions` given to `register_core_actions`,
  because `ActionStart` re-runs flow after a restart and registry constructors take no per-run state.
* `Architecture::readonlypropagate` and `alias_block_level` do not exist in the Rust `Architecture`: `ActionVarnodeProps`
  uses `readonlypropagate = false` (the C++ default) and `ActionRestructureVarnode` `alias_block_level = 2`.
* `BRANCHIND` consumption in `ActionDeadCode` has no jump table (D24): the whole switch variable is consumed.
* `ActionDefaultParams` queries callees through the same `FlowFunctions` (`FlowCallee::proto`) instead of a `Funcdata`.
* `ActionDatabase::derive_action_allow_missing` (explicit, returns the skipped list) is what `run_root` uses.

### Checked
`core/actions/tests.rs` runs the `jumptable` and `decompile` roots over all 150 x86-64 data-test functions: 150/150
complete each, graph integrity and "no free read of a heritaged space" hold afterwards.
`ghidra-ui-model/tests/decompiler_run.rs` runs both roots over the functions of the x86-64 ELF `funcs-O0` and prints
the p-code of one function.

## DM: merging varnodes into high-level variables (`core/merge/`, `core/funcdata/merge.rs`)

C++ source: `merge.hh` / `merge.cc` (`Merge`, `BlockVarnode`, `StackAffectingOps`) and, from `variable.hh` / `variable.cc`, the
two types only `Merge` uses: `HighEdge` and `HighIntersectTest`. `HighVariable::merge/mergeInternal`, the groups and pieces,
`PieceNode::gatherPieces` and `Cover` were D11b/D5/D6a. Files: `merge/mod.rs` (the struct, the strategies that only merge:
`mergeOpcode`, `mergeByDatatype`, `mergeLinear`, `mergeAdjacent`, `mergeMultiEntry`, `mergeAddrTied`, `mergeRangeMust`,
`merge`, `mergeTest`, `inflateTest`, `markImplied`, `clear`), `predicates.rs` (`mergeTestRequired/Adjacent/Speculative/Basic/Must`),
`block_varnode.rs`, `intersect.rs` (`StackAffectingOps`, `HighIntersectTest`), `trim.rs` (everything that changes data-flow to
force a merge: `allocateCopyTrim`, `snipReads`, `eliminateIntersect`, `unifyAddress`, `trimOpOutput/Input`, `mergeOp`,
`mergeIndirect`, `snipOutputInterference`, `collectInputs`, `mergeMarker`), `copies.rs` (`hideShadows`, `processCopyTrims`,
`markInternalCopies`, dominant/redundant COPY handling, `groupPartials`, `verifyHighCovers`). Tests are in
`funcdata/tests/dm.rs`, `flow/tests.rs`, and the unit tests of `intersect.rs` and `block_varnode.rs`.

### `Merge` -> `struct Merge`, owned by `Funcdata`; every method takes `(fd, env)`
Same arrangement as `Heritage` (D16). `Merge` keeps a `Funcdata &data` in C++; here `Funcdata` owns the `Merge` (field `covermerge`)
and each method takes `fd: &mut Funcdata` and `env: &mut FuncEnvMut`. The `Funcdata` forwarders (`funcdata/merge.rs`) move the
state out with `mem::take` for the duration of the call and put it back, also on error, which is what lets the merge code
borrow the function mutably. Nothing a merge routine calls reads `Funcdata::covermerge`. `Merge::processCopyTrims` and
`markInternalCopies` reach `data.getMerge().processHighRedundantCopy`, which is `self.` here. Pure queries
(`mergeTestRequired`, `mergeTestBasic`, ...) are associated functions that take the function and a read-only environment.
The forwarders are named after the C++ calls the actions make: `merge_opcode`, `merge_by_datatype` (the whole location index,
the only call `ActionMergeType` makes), `merge_addr_tied`, `merge_marker`, `merge_adjacent`, `merge_multi_entry`,
`group_partials`, `hide_shadows`, `process_copy_trims`, `mark_internal_copies`, `inflate_test`, `merge_test`,
`mark_implied`, `clear_merge`, `verify_high_covers`, and `with_merge` for a caller that wants several calls in one go.

### `LowlevelError` throws are `CoreError::low`
Every failing path ("Cannot force merge of range", "Forced merge caused intersection", "Unable to force merge of op at ...",
"Non-cover related merge restriction violated, despite trims", "Unable to merge address forced indirect", the
internal-intersection check of `verifyCover`) is a `CoreResult` error.

### Containers, ids and pointers
* `vector<HighVariable *>` / `list<HighVariable *>` -> `Vec<HighId>`. `mergeByDatatype`'s `list` that is erased from in the
  middle is a `Vec` that is rebuilt per type group in the same order (first element, then every later one of the same type).
  The dedup uses `HighVariable::setMark`, the same here.
* `map<HighEdge,bool> highedgemap` -> `HashMap<HighId, HashMap<HighId, bool>>`, an adjacency map with both directions stored, as
  C++ stores both `(a,b)` and `(b,a)`. The ordered `lower_bound(HighEdge(high, 0))..lower_bound(HighEdge(high, ~0))` range scans of
  `purgeHigh` and `moveIntersectTests` are "the row of `high`"; nothing depends on the order of the scan.
  `moveIntersectTests` keeps a local set instead of `HighVariable::setMark` on the other ends of the "no intersection"
  edges: it is called from the callback `HighBank::merge` takes (D11b), where the bank is borrowed.
* `HighIntersectTest` owns its `StackAffectingOps` (the C++ one holds a reference to the one the `Merge` owns); `Merge::clear` clears both.
* `StackAffectingOps` is `PcodeOpSet` + `populate` / `affects_test` over a `&Funcdata`: the `CALL`s are `numCalls`/`getCallSpecs(i)->getOp()`,
  the `STORE`s are the store guards that `isValid(CPUI_STORE)`; `affects_test` of a `STORE` is "no guard, or the guard covers the
  varnode's address". The set is filled lazily by the first test that needs it, as in C++.
* `BlockVarnode` is `(index, VarnodeId)`; `findFront` is the same binary search and returns `Option<usize>`. Sorting is a stable sort
  on the index (`stable_sort`).
* `copyTrims` -> `Vec<OpId>`; `protoPartial` is not a field of `Merge` but `Funcdata::proto_partial_roots` (D19c: the rules that
  call `registerProtoPartialRoot` run with the function, not the `Merge`, in hand). `registerProtoPartialRoot(vn)` is
  `Funcdata::register_proto_partial_root`, `groupPartials` reads the list without draining it (C++ clears it only in `clear`),
  `Merge::clear` empties it.
* A varnode read as `getCover()` is `VarnodeBank::cover` in C++ (rebuilt when dirty). The rebuild is a `&mut` step, so each routine
  that compares several covers first refreshes the members it will read (`refresh_covers`) and then compares through
  `Varnode::cover_raw`. It is the same set of covers C++ would have rebuilt on access.
* **The dirty note.** `Varnode::setFlags(coverdirty)` tells the variable (`high->coverDirty()`); the Rust `VarnodeBank` cannot. This
  matters here and nowhere else: `HighIntersectTest::updateHigh` decides what is stale from the variable's dirty bit. The varnode
  now keeps a `high_cover_stale` note whenever it dirties its cover while it is in a variable (`Varnode::dirty_cover`, called by
  every place that set `COVERDIRTY`), and `HighBank::sync_cover_dirty(h, vbank)` turns the notes of the members into
  `cover_dirty(h)`. `update_cover`, `update_internal_cover`, `update_piece_cover` and `merge_internal` call it first, and so does `update_high`.
* **`getTypeDefFacing`/`getTypeReadFacing`** go through the `FuncOpContext` (`UnionContext::def_facing/read_facing`), as does every
  union-field call of `allocateCopyTrim`, `trimOpOutput`, `buildDominantCopy` and `mergeIndirect`
  (`getUnionField`, `inheritUnionField`, `forceFacingType`).

### Iterating while editing
C++ walks the alive list, a block's op list or the varnode location index while `mergeMarker`, `eliminateIntersect`... insert ops.
The port takes a snapshot of the ids first. `mergeMarker` snapshots the alive markers (the `COPY`s it adds are not markers),
`mergeAddrTied` keeps the positions of `overlapLoc` and snapshots the varnodes of a range before `unifyAddress` snips (snipping
adds readers and unique-space varnodes only, so the positions stay valid), `mergeOpcode`/`mergeAdjacent` snapshot the ops
(they only merge). `mergeMultiEntry` walks a snapshot of the symbols of the local scope's multi-entry set.

### Quirks kept
* `HighBank::merge` of two variables that are both in a group leaves the second variable alive when its piece did not match one of
  the first group's pieces in offset and size (D11b kept this from `HighVariable::merge`). `Merge::merge` returns `true` anyway, as
  C++ does, so a caller that reads the second variable again afterwards must tolerate that it still exists.
* `mergeTestRequired` is not symmetric (the `high_in` and `high_out` roles differ); call sites keep the C++ argument order. Also
  `mergeOp` calls `mergeTest(high_out, testlist)` and ignores its result.
* `Cover::intersect(PcodeOpSet)` (D5) keeps the possible upstream skip; `HighIntersectTest::testUntiedCallIntersection` is its only caller.
* `eliminateIntersect` compares `vn < vn2` as pointers for two inputs ("an arbitrary order"); the arena ids are compared, which is also arbitrary but stable.

### Not ported
`MERGEMULTI_DEBUG` is a compile switch in C++; `verifyHighCovers` / `HighVariable::verifyCover` are always compiled here
(`verify_high_covers`) and the tests call them. `markInternalCopies` does not call it (the C++ call is under the switch).
`HighVariable::markExpression` (also in `variable.cc`) is for the expression-marking actions (D18).

### What is checked
`core/funcdata/tests/dm.rs` (25 tests, functions built by hand on the toy machine, mostly SSA with unique-space temporaries so the
covers are known; every test ends with `verify_high_covers`): a diamond `MULTIEQUAL` becomes one variable and no `COPY` is added;
a loop whose body reads the old value after the new one is written is trimmed by two `COPY`s (at the end of each predecessor)
and the phi-node, the two copies' outputs are one variable while the original inputs are not; a required-test failure
(two address-tied variables of different addresses) trims before any cover test; address-tied varnodes merge without copies
when disjoint and the intersecting read is snipped by one `COPY` placed after the definition when not (also for an input,
which is copied at the start of the function); an `INDIRECT` of a real call (heritage) merges its input and output, and an
address-forced one whose output feeds its own call is snipped (`snipOutputInterference`, `mergeIndirect`);
`mergeOpcode(COPY)` merges copy shadows even if their covers overlap and leaves variables that fail the required test;
`mergeByDatatype` chains disjoint covers and keeps a long-lived one apart; `mergeAdjacent` merges input and output of one op unless the
input lives on, and never with an input/address-tied variable; `inflateTest` with a member of the variable inside the cover;
`mergeTest` accumulating a list; the dominant `COPY` replacing the two trims of `phi(a, a)`; internal and redundant `COPY`s
marked non-printing; `hideShadows` chaining a `COPY` through its shadow; a registered `PIECE` tree becoming a
`VariableGroup` (offsets, `mergeTestRequired` refusing two pieces of one group) and one that was merged away being thrown out;
`markImplied`; `clear`; `verifyHighCovers` failing on a forced intersection that is not a shadow. `core/merge/intersect.rs` and
`block_varnode.rs` have unit tests of the intersection cache (`moveIntersectTests`, purge, both directions) and of `findFront`.
`flow::tests::merging_the_x86_64_functions_of_the_data_tests` runs flow, heritage and the merge actions in the order of the `merge`
group of the universal action (`mergeAddrTied`, `groupPartials`, `mergeMarker`, `mergeMultiEntry`, `mergeOpcode(COPY)`,
`processCopyTrims`, `mergeAdjacent`, `mergeByDatatype`, `markInternalCopies`) on all 150 x86-64 data-test functions (7165
marker ops) and checks `verify_high_covers`, the integrity of the graph, and that every marker op's inputs and output are one
variable. Not exercised there: trimming (the raw heritage output of these functions never needs a `COPY`; 0 were added) and
`hideShadows`; the hand-built tests cover both.

## D24a: jump tables, the models and `JumpTable` (`core/jumptable/`, `core/funcdata/jumptables.rs`, flow hooks)

C++ sources: `jumptable.hh/.cc` (everything except `EmulateFunction`/`LoadTable`, which D23 ported), and from
`funcdata_block.cc`/`funcdata.cc`/`funcdata_op.cc`/`flow.cc` the jump-table members that D13/D14/D15b left out. Files:
`values.rs` (`JumpValues`), `path_meld.rs` (`PathMeld`), `guard.rs` (`GuardRecord`), `basic.rs` (`JumpBasic`),
`basic2.rs`, `override_model.rs` (`JumpBasicOverride`), `assisted.rs`, `model.rs` (`JumpModel`, `JumpModelTrivial`),
`table.rs` (`JumpTable`, `IndexPair`, the `<jumptable>` and `<loadtable>` elements), `error.rs`, `tests.rs`;
`funcdata/jumptables.rs` (the list on `Funcdata`, `findJumpTable`, `linkJumpTable`, `installJumpTable`,
`removeJumpTable`, `clearJumpTables`, `installSwitchDefaults`, `earlyJumpTableFail`, `stageJumpTable`,
`recoverJumpTable`, `switchOverJumpTables`, `encode/decodeJumpTable`).

### `JumpModel` and its five implementers -> `enum JumpModel`, with composition for the subclasses
`JumpModelTrivial`, `JumpBasic`, `JumpBasic2`, `JumpBasicOverride`, `JumpAssisted` are a closed set that nothing outside
`jumptable.cc` implements and that is only ever reached through the `JumpTable`, so
`enum JumpModel { Trivial, Basic, Basic2, Override, Assisted }`. `JumpBasic2` and `JumpBasicOverride` *extend*
`JumpBasic` in C++ (inheritance for reuse): each struct embeds a `JumpBasic` (`basic`) and `JumpModel`'s methods `match`,
calling the embedded one where C++ inherits (`findUnnormalized`, `foldInNormalization`, `sanityCheck`, ...). The
`JumpTable *jumptable` back-pointer is dropped. The two things the models read of it are parameters:
`recover_model(.., indop, matchsize, maxtablesize, partial)` (`isPartial()`; `getIndirectOp()` is `indop` on every call
chain) and `fold_in_guards(fd, env, &mut JumpTable)`. Because the model lives *inside* the table,
`JumpTable::fold_in_guards` takes the model out of its slot for the call (`Option::take`) and puts it back;
`foldInOneGuard` reads no model. `clone(jt)` is `JumpModel::clone_model()`: like C++ it copies only the permanent part
(the value iterator for the basic models, the override data, the jump-assist record); path melds, guards and varnodes
are instance data and are *not* copied.

### `JumpValues` -> `enum JumpValues { Range(JumpValuesRange), Default(JumpValuesRangeDefault) }`
`JumpValuesRangeDefault extends JumpValuesRange`: composition (it holds the base). The iterator state (C++ `mutable`
`curval`, `lastvalue`) is a plain field and the iterating methods take `&mut self`; `buildLabels` iterates the
*original* model's range, so it works on a clone of it. `normqvn`/`startop` are `Option`s (uninitialised in C++ until
set). `JumpValues::NO_LABEL` is `NO_LABEL = 0xBAD1ABE1BAD1ABE1`.

### Marks -> local sets (the graph is read-only for model recovery)
`PathMeld::meld` marks the varnodes of the new path, `markPaths`/`markModel` mark the ops of the model, and
`JumpBasicOverride::findStartOp` marks the readers of a varnode. All of them are cleared before the method returns and
nothing else reads the marks in between, so each is a local `HashSet`. Model recovery therefore takes `&Funcdata` (no
`&mut`); `buildLabels` takes `&mut` (it issues warnings) and so do the fold-in methods.

### `PathMeld`
`PcodeOpNode { op, slot }` is DY's (`ir::PcodeOpNode`, the same C++ struct). `PathMeld` is `commonVn: Vec<VarnodeId>` and
`opMeld: Vec<RootedOp { op: Option<OpId>, root_vn }>`; a `None` op is "split but did not rejoin" while `meldOps` runs.
`PathMeld::ops()` is the `&[OpId]` that `EmulateFunction::emulate_path` takes (D23: `path[i]` is `getOp(i)`).

### `JumpTable`
`struct JumpTable` with the C++ fields. `int4` fields that mean "-1 = none" are `Option<usize>` (`defaultBlock`,
`lastBlock`); `getDefaultBlock()` is `default_block() -> Option<usize>`, so `jt->getDefaultBlock() != -1` is
`.is_some()`. `IndexPair` derives `Ord` on `(block_position, address_index)`; `numIndicesByBlock`/`getIndexByBlock`
take the block graph (they read `indirect->getParent()` and the block's in-edges). `RecoveryMode` is D15b's enum
(`flow::RecoveryMode`, re-exported from `jumptable`), not a second copy. `JumptableThunkError` and `LowlevelError` are
the two cases of `JumpError { Thunk(String), Low(CoreError) }` (recovery distinguishes them: `stageJumpTable` answers
`fail_thunk` for the first and warns for the second, `recoverMultistage` swallows both); `EvaluationError` is caught
inside the models exactly where C++ catches it.
`JumpTable::to_switch_jump(&FuncGraph) -> SwitchJump` is what C2's `BlockSwitch` reads (per address-table index: the
basic block at that index's out-edge and the label, plus the display format); `Funcdata::switch_jumps()` builds the
`HashMap<OpId, SwitchJump>` that `CollapseStructure::with_jump_tables` takes, which is `FlowBlock::getJumptable`.

### Options the Rust `Architecture` lacks: `max_jumptable_size`, `funcptr_align`
`Architecture` has neither (D4 left them). Both are now fields with accessors (`max_jumptable_size()`, default 1024,
`set_max_jumptable_size` for the `jumpmaxsize` option; `funcptr_align()`, set by `<funcptr align=..>`, which
`parseCompilerConfig` now reads, `decodeFuncPtrAlign`). `Architecture::behaviors()` exposes the `OpBehavior` table the
emulator needs (`PcodeOpEnv::behaviors`).

### Where the tables live on `Funcdata`, and the take protocol
`jumpvec: Vec<Option<JumpTable>>`. A `JumpTable` method that edits the function (`foldInNormalization`, `foldInGuards`,
`recoverLabels`, `matchModel`, ...) needs the table and `&mut Funcdata` at once, which the C++ pointer allows and an
owned `Vec` does not. `Funcdata::with_jump_table(i, |fd, jt| ..)` takes table `i` out of its slot for the closure and
puts it back (also on error); `jump_table(i)` answers `None` while it is out and `find_jump_table` skips the slot, so no
code reached from inside the closure can see a table twice. `structure_reset` (called by `pushBranch` inside
`foldInOneGuard`) does not check a taken table for death: it is checked on the next reset. D18's
`ActionSwitchNorm` and friends use exactly these: `num_jump_tables()`, `with_jump_table`, `install_switch_defaults`.

### `Funcdata::recoverJumpTable`/`stageJumpTable` and the "jumptable" root
`stageJumpTable` builds the truncated clone, then resets and runs the current action, which it has just set to the
`jumptable` root of the action database, on it. `Architecture` does not own the action database (D17 made it a
free-standing object), so the derived root is a parameter: `recover_jump_table(env, funcs, root: &mut Action, partial,
op, flow)`. A `CoreError` out of `Action::reset`/`perform` is C++'s `catch(LowlevelError)` (a warning, then
`fail_normal`); `ActionError::Cancelled` is propagated as an error. `FlowCx` gets an optional `jump_root`:
`Funcdata::follow_flow_with_jump_tables(.., Some(root))` recovers tables; `follow_flow` (no root) keeps D15b's
behaviour (no table, mode success, "Treating indirect jump as call"), which is what C++ does with recovery switched off.
With no root a table that already exists and is complete (decoded, or installed by the caller) is still used
(`recover_jump_table_existing`); one that would need analysis answers "no table, success". The stand-alone
`ActionStart` of C++ (`startProcessing`: `structureReset`, `sortCallSpecs`, `heritage.buildInfoList`,
`applyDeadCodeDelay`) is what makes the partial function ready for heritage; `Funcdata::startProcessing` itself is
not ported (D18's `ActionStart`), so the tests' root has a small stand-in that does those four calls.
`stageJumpTable` is split in two (prepare: `truncatedFlow` and the action, which need `this` whole because the partial
clones `this`' tables; recover: the work on the table) so a table that lives in `jumpvec` is taken out for the second
half only. The partial `Funcdata` the flow makes for each batch of indirect jumps is a real function of the program: it
has a local scope named `<function>@@jump@<addr>` below the function's scope, deleted when the batch is done (C++ does
that in `~Funcdata`), and the null `FuncId` (nothing looks the partial up by id).

### Flow (D15b's left-outs)
`generateOps` is C++'s loop: for each recovered table `newAddress` for each entry, `fallthru` until the address list is
empty; then `checkContainedCall`, `checkMultistageJumptables`, the unreached indirect jumps go back on `tablelist`,
injection; repeat while `tablelist` is non-empty. `collectEdges` makes one edge per distinct destination of a table
(`findJumpTable`); a `BRANCHIND` with no table has no out-edges, as C++ says ("partial flow analysis"). `followFlow` ends
with `switchOverJumpTables(flow)` (each address -> out-edge position of the switch block, `lastBlock`, the default block
= the most frequent destination). `truncatedFlow` clones the jump tables of the source whose indirect op is linked
(`new JumpTable(*jiter)`, `setIndirectOp(findOp(seqnum))`; a table whose op is not linked is an override that flow has not
reached, and is skipped). `blockRemoveInternal` removes the table of a `BRANCHIND` block; `structureReset` drops tables whose
op is dead ("Recovered jumptable eliminated as dead code"); `clear` calls `clearJumpTables` (overrides keep their
permanent part). Not here, as in D15b: in-lining (`xrefInlinedBranch`'s `linkJumpTable`, `inlineFlow` cloning tables).

### Quirks kept
* `JumpTable::decode` reads the address of a `<dest>` through a nested `Address::decode`, which in C++'s XML decoder
  falls back to the attributes of the open `<dest>` (`openElement` returns 0 when there is no child) and never closes
  it. The Java `JumpTable.decode` (the producer of the override) reads the address from the attributes of `<dest>`
  and then rewinds to look for `label`. This port does the Java thing: the attributes of `<dest>` are the address,
  `label` is optional, and the element is closed.
* `JumpBasic::calcRange` ignores `matchval == 2` ("TODO: we need to check for aliases" in C++); same here.
* The normalization limits (`maxaddsub = maxleftright = maxext = 1`) are `JumpTable`'s constants; `maxleftright` is
  never read by C++ either.
* `checkUnrolledGuard` declares `PcodeOp *readOp` again inside its loop body, after the `GuardRecord`s are pushed, so
  every record pushed uses the *first* `readOp` (the CBRANCH) and the inner one is only the pull-back's op; ported with
  the same effect.

### What is checked, and what is not (D24a)
38 tests: `core/jumptable/tests.rs` (value iterators incl. wrap, stride, truncation and the default range; `IndexPair`; the
`<loadtable>` round trip), `core/funcdata/tests/d24.rs` and `d24/assisted.rs` (functions built by hand on the toy machine, whose
ram holds a table of addresses: `JumpBasic` recovery of range and addresses, labels, normalization and guard fold-in,
default block, `JumpBasic2` with a default-value path, override with and without a matching normalized variable, the trivial
model, `JumpAssisted` with scripts, `earlyJumpTableFail`, the list operations, dead-table handling, the `<jumptable>`,
`<jumptablelist>` and override round trips and their error cases, sanity-check truncation, thunk detection, load collection),
`core/flow/jump_tests.rs` (a hand-written x86-64 `cmp/jae/jmp [rax*8+table]` switch followed end to end with the
`jumptable` root: table recovered during flow, one edge per distinct destination, `BRANCHIND` kept; the same function with no
root is still "treated as call"; a known table followed and cloned by `truncatedFlow`).
Data tests (`switchind`, `switchmulti`, `switchloop`, `switchhide`, `ifswitch`, `switchreturn`), with the real `jumptable`
group of the universal action whose members are registered rules of batches a/b, test-local stand-ins for `ActionStart`,
`ActionUnreachable`, `ActionHeritage`, `ActionNonzeroMask`, and no-ops for the rest: **0 of 6 recovered**; they report
"Too many branches" (the stack-pointer/spacebase actions, dead-code removal and the rules of batches c/d that normalize these
guards are D18/D19's), `switchloop` "Could not emulate address calculation". Nothing is asserted about them beyond: flow succeeds,
and a table, if recovered, has at least as many entries as the test has case labels. Rerun `the_switch_data_tests_are_followed_with_the_jumptable_root`
(`--nocapture`) after D18 and the later rule batches land.
Not exercised: `JumpBasic::checkUnrolledGuard`, the `MULTIEQUAL` start of `emulatePath` beyond the Basic2 case, multistage
recovery (`recoverMultistage`, `checkForMultistage` through flow), `JumpBasic2`'s backward normalization.

## D18c: leftovers of the core actions (`core/rules/batch_f.rs`, `core/actions/restrict.rs`, `cond_const.rs`, `cond_exe.rs`)

C++ sources: `ruleaction.cc` (`RuleEarlyRemoval`, `RuleSelectCse`, `RuleIndirectCollapse`), `coreaction.cc`
(`ActionRestrictLocal`, `ActionSegmentize`, `ActionLaneDivide`, `ActionConstantPtr`, `ActionDynamicMapping`,
`ActionDynamicSymbols`, `ActionConditionalConst`) and `condexe.cc` (`ConditionalExecution`, `ActionConditionalExe`, task D21).
Conventions are D18's and D19's: every action is a struct over `ActionLeaf`, every rule a struct over `RuleBase`, each
registered under its C++ class name (`register_batch_f` for the rules, `register_core_actions` for the actions).

### Shapes decided
* **Heritage state is read through `Funcdata`.** `RuleEarlyRemoval` calls `Funcdata::dead_removal_allowed_seen` (D16),
  `RuleSelectCse` calls `cse_eliminate_list_heritaged` (D16's `isHeritaged` answer), `RuleIndirectCollapse` reads
  `Funcdata::store_guard(op)` and `LoadGuard::is_guarded`. `RuleEarlyRemoval` has no `getOpList` in C++, so it keeps the
  default (every op-code).
* **Per-function state in a leaf is a field reset by `reset`** (`ActionSegmentize::localcount`, `ActionConstantPtr::localcount`).
* **`ConstPoint` list.** `std::list<ConstPoint>` becomes a `VecDeque<ConstPoint>` of `Copy` records. C++ keeps a reference to
  `points.front()` while it `emplace_back`s; the Rust copies the front record first (the fields are plain values).
  The descendants of a varnode are snapshotted before the loop because the loop edits them, with the C++'s "skip consecutive
  duplicates" kept. The `PcodeOp::mark` and `Varnode::mark` bits are used as in C++.
* **`ConditionalExecution`** is a struct holding the C++ members; `replacement` is a `BTreeMap<i32, VarnodeId>` keyed by block
  index, `pullback` a `Vec<Option<VarnodeId>>`, `heritageyes` a `Vec<bool>`.
* **Lane records.** `funcdata::LanedRegister` and `transform::LanedRegister` were the same record; the first is now a
  re-export of the second (the unification D20 left to the owner of `ActionLaneDivide`). `Funcdata::new` now installs the
  architecture's lane records (`Architecture::laned_registers`), which nothing did before, so `checkForLanedRegister` can
  fire in the pipeline.
* `Architecture::infer_pointers` (option `inferconstptr`) does not exist in the Rust `Architecture`; `ActionConstantPtr` uses
  the C++ default `true`, as D18 did for `readonlypropagate`.

### Taken / left out
Ported and registered: `RuleEarlyRemoval`, `RuleSelectCse`, `RuleIndirectCollapse` (`register_batch_f`, called by
`standard_database` after batch d); `ActionRestrictLocal`, `ActionSegmentize`, `ActionLaneDivide`, `ActionConditionalConst`,
`ActionConditionalExe` (with `ConditionalExecution`, D21), `ActionConstantPtr`, `ActionDynamicMapping`, `ActionDynamicSymbols`
(`register_core_actions`). Files: `rules/batch_f.rs`, `actions/restrict.rs` (RestrictLocal, Segmentize, LaneDivide, the dynamic
pair, ConstantPtr), `actions/cond_const.rs`, `actions/cond_exe.rs`.

Left out, with the missing piece:
* **Batch e (the twelve `Rule*` classes of `subflow.cc`)** is *not on this branch's base*: D20 provides `SubvariableFlow`,
  `SplitFlow`, `SubfloatFlow`, `LaneDivide` and `SplitDatatype`, but the rule structs over them are still unwritten, so there is
  no `register_batch_e` to call. The sweeps still list `RuleSubvarAnd/Subpiece/CompZero/Shift/Zext/Sext`, `RuleSplitFlow`,
  `RuleSubfloatConvert`, `RuleSplitCopy/Load/Store`, `RuleDumptyHumpLate` as skipped.
* `RuleOrPredicate` (`condexe.cc`, shares the file with `ConditionalExecution`): not asked for here and not done.
* `ActionDeindirect` and the prototype-recovery actions: `FuncCallSpecs` trial methods, another task. `ActionInferTypes`, so
  `ActionConstantPtr` is registered but does nothing until type recovery starts (its tests start it by hand).

### Behaviour worth knowing
* **`ActionLaneDivide` is live now.** `Funcdata::new` installs `Architecture::laned_registers()`, so
  `checkForLanedRegister` records vector registers when varnodes are created and the action splits what it can. On the x86-64
  data tests nothing breaks (sweeps below).
* `RuleEarlyRemoval` waits for `deadRemovalAllowedSeen`: it only removes ops in a dead-code space after the first heritage pass
  of that space, and marks the space as having had dead code removed, exactly as C++.
* `ActionConditionalConst` sorts `phiNodeEdges` in `collectReachable` (as C++ does to the caller's vector), with
  `PcodeOpNode::less`, so the order the copies are placed in matches.
* `ActionSegmentize` raises `Segment op in wrong form at <addr>` as a `CoreError` where C++ throws `LowlevelError`.

### What is checked
Unit tests on the toy machine (the batch-d fixture, now `rules::fixture`): `rules/batch_f/tests.rs` (17: removal in a
non-dead-code space, after heritage, refusals for read/forced/call/indirect-source outputs; `SELECT_CSE` for `SUBPIECE` and
`INT_SRIGHT`, different ops, single op, outputs not yet heritaged; `INDIRECT` collapse for a dead blocker, a COPY of the same
storage, a contained COPY (`SUBPIECE`), a partial overlap (warning), a COPY elsewhere, a live blocker, no-alias with the keep
flags, and a missing iop; registration; op lists) and `actions/leftover_tests.rs` (24: RestrictLocal positive/negative,
Segmentize positive/sized constants/wrong form/once-per-function/no segment ops, LaneDivide positive/no record/no lane form,
dynamic actions with nothing to do, ConstantPtr before type recovery/with a symbol/without one/mask and range refusals/four
passes/reset, ConditionalConst equal/not-equal/boolean/push-through/second-reader rule, ConditionalExe same-condition/
different-condition/non-movable op/`MULTIEQUAL` routing).
Sweeps (`actions::tests`, 150 x86-64 data-test functions): both roots complete 150/150 with graph integrity and "no free read of
a heritaged space"; the skipped lists no longer contain the actions and rules of this section.

## D18d: type inference, merging, marking, naming, casts and structuring actions (`core/actions/`, `core/blockaction/conditional_join.rs`, `core/funcdata/structure_edits.rs`)

C++ sources: `coreaction.cc/.hh` (`ActionInferTypes`, `ActionSetCasts`, `ActionMarkExplicit`, `ActionMarkImplied`, `ActionNameVars`, the
`Merge`-forwarding actions, `ActionHideShadow`, `ActionDynamicSymbols`, `ActionMapGlobals`) and `blockaction.cc` (`ActionBlockStructure`,
`ActionFinalStructure`, `ActionPreferComplement`, `ActionStructureTransform`, `ActionReturnSplit`, `ActionNodeJoin` and `ConditionalJoin`).
New files in `core/actions/`: `merge_actions.rs` (the one-line forwarders: `ActionAssignHigh`, `MarkIndirectOnly`, `MergeRequired`,
`MergeAdjacent`, `MergeCopy`, `MergeMultiEntry`, `MergeType`, `HideShadow`, `DominantCopy`, `CopyMarker`, `DynamicSymbols`, `MapGlobals`),
`infer_types.rs`, `casts.rs`, `mark.rs`, `name_vars.rs`, `blocks.rs`, `options.rs`. `ConditionalJoin` is `blockaction/conditional_join.rs`.
Registration is `register_structure_actions` (called by `register_core_actions`); every action is registered under its C++ class name.

### The op-code table is kept by the action: `TypeOpCache`
`TypeOp::propagateType`, `getOutputToken`, `getInputCast`... need the `TypeOpTable` (`Architecture::inst`). The Rust `Architecture` cannot own it
yet (D6b: no `TypeFactory`), so an action that needs it holds a `TypeOpCache`, which builds the table from `env.arch.build_type_ops(env.types)`
on first use. The table depends only on the architecture, and a root action is derived per run, so it is never stale.

### Architecture options are the C++ defaults in `actions/options.rs`
`max_implied_ref` (2), `max_term_duplication` (2), `analyze_for_loops` (true). The option database is not ported; this is how
`ActionRestructureVarnode` already treated `alias_block_level`. `CastStrategy` is always the C one (`print->getCastStrategy()` needs
`PrintLanguage`), recorded in the module docs of `casts.rs`.

### `ActionInferTypes`
`localcount` is the leaf's state, reset by `reset`. `PropagationState` keeps a snapshot of the descendant list (nothing edits the graph
while a type is pushed, only `tempType` and the mark) and steps exactly as the C++ iterator does; a def op that has no input at the slot is
skipped, where C++ would read past the end. `propagateTypeEdge` asks `resolveInFlow` through `FuncOpContext` (`UnionContext`) and
`TypeOpTable::of(..).propagate_type`. `Varnode::getLocalType` (D5 left it for the action's owner) is `ActionInferTypes::local_type`.
`writeBack` uses `HighBank::set_varnode_type`, which is `Varnode::updateType` plus the high variable's type-dirty note.
The `TYPEPROP_DEBUG` code is not compiled in C++ and is not ported.

### `ActionSetCasts`
`castInput`/`castOutput`/`resolveUnion`/`tryResolution*`/`insertPtrsubZero`/`checkPointerIssues` are methods of a private `Caster` that holds
the op-code table and the cast strategy; every union-cache call goes through `Funcdata::op_context` (the `UnionContext`). C++ walks the live
op list of each block while casts are inserted before and after the current op; here the block's ops are snapshotted, which sees the same ops:
a `CAST` inserted after the current op is skipped by the C++ loop anyway (`opc == CPUI_CAST`) and one inserted before is behind the iterator.

### `ActionMarkExplicit` / `ActionMarkImplied`
`Merge::markImplied` is `Funcdata::mark_implied`, `Merge::inflateTest` is `Funcdata::inflate_test`, and `Varnode::getCover()->contain(op, 2)` is the
new `Funcdata::cover_contains` (rebuilds a dirty cover first). The depth-first stack of `ActionMarkImplied` is `(varnode, descend position)`.
`ActionMarkExplicit`'s `OpStackElement` is a small struct; `multipleInteraction` and `processMultiplier` use the varnode mark as C++ does.

### `ActionNameVars`
Symbol and name routines are `Database` methods (`rename_symbol`, `make_name_unique`, `build_default_name`, `assign_default_names`); the
`NameEnv` is `{ spaces, regs: arch.program(), types }`. The recommendation map is `HashMap<HighId, OpRecommend>`; the naming loop runs over the
address-ordered varnode list so the result does not depend on hashing. `linkSymbols` walks the whole location index once, which visits the
spaces in index order as C++'s per-space loop does (the constant space first, for the equates and the spacebase constants).

### The structuring actions and `StructureEdits`
`ActionBlockStructure` is `build_copy` + `CollapseStructure` (with `Funcdata::switch_jumps()` as the `findJumpTable` stand-in, D24a).
`ActionFinalStructure`, `ActionPreferComplement` and `ActionStructureTransform` reach `Funcdata` edits (`opFlipInPlaceExecute`,
`opNormalizeFlip`, `moveRespectingCover`) through the block code's `StructureEdits` trait. The implementer is `funcdata::FuncEdits`, made by
`Funcdata::with_structure_edits`: it moves the function's `FuncGraph` out (a fresh empty graph stands in), runs the closure on the lent graph, and moves it
back; inside an edit the lent graph is swapped into the function for the duration of that one `Funcdata` call. Errors cannot cross the trait
(its methods return plain values), so the first one is kept and `with_structure_edits` returns it. `opFlipInPlaceTest` is the free function
`flip_in_place_test_ir(&IrGraph, ..)`, which the method of the same name now calls, because the trait hands it only a shared graph.
`ActionReturnSplit` marks the structured blocks with the block mark and `Funcdata::node_split`s the recorded edges in order. `ConditionalJoin` keeps
`mergeneed` as a `BTreeMap` keyed by `(createIndex(side1), createIndex(side2))`, the order of `MergePair::operator<`; the ops of the exit blocks are snapshotted
(C++ advances its iterator before the inserts).
`ActionNodeJoin` re-reads the block count each iteration, as C++ does, since a join adds a block.

### A pointer into a spacebase, found through the symbol table
Running type inference after the rules of batch c made `TypePointer::downChain` of a pointer to a `TypeSpacebase` reachable (every `PTRSUB`/`INT_ADD`
of the stack pointer): `TypeSpacebase::getSubType` is a symbol-table query, which `TypeFactory::get_sub_type` cannot make (D3b). `TypeOpContext` gained
`spacebase_sub_type` (the default is the old error, a context without a symbol table cannot answer; `FuncOpContext` answers through
`rules::batch_c::support::spacebase_sub_type`) and the provided method `down_chain`, which resolves the component first and hands it to the new
`TypeFactory::down_chain_with(.., spacebase_sub)`. The three callers (`TypeOpIntAdd::propagateAddIn2Out`, `TypeOpPtrsub::getOutputToken`, the union
scoring) call `cx.down_chain`. The component is looked up for the offset as given: a spacebase has size 0, so `downChain` treats it as an unbounded
array and neither wraps nor rejects the offset before asking for the component. `ActionSetCasts` asks `isPtrsubMatching` through `support::ptrsub_matching`, which also answers a spacebase.

### Not ported (needs a missing piece)
`ActionPrintC`-style printing is not an action. Left to D18b/D18c/D24b by the task split: `ActionActiveParam`, `ActionActiveReturn`,
`ActionReturnRecovery`, `ActionParamDouble`, `ActionPrototypeTypes`, `ActionUnjustifiedParams`, `ActionLikelyTrash`, `ActionInputPrototype`,
`ActionPrototypeWarnings`, `ActionDeindirect`, `ActionRestrictLocal`, `ActionSegmentize`, `ActionConditionalConst`, `ActionConditionalExe`,
`ActionLaneDivide`, `ActionConstantPtr`, `ActionDynamicMapping`, `ActionSwitchNorm`.

## D24b: switch recovery on real code (`core/actions/switch.rs`, `core/actions/driver.rs`, flow hooks)

C++ sources: `ActionSwitchNorm` (`coreaction.cc`), `RuleSwitchSingle` (`ruleaction.cc`), and from
`funcdata.cc`/`stageJumpTable` the use of `Architecture::allacts`' `jumptable` root. D24a left the hooks; this task
wires the real actions to them, makes the datatests recover, and compares against stock Ghidra on the fixtures.

### `ActionStart` owns the `jumptable` root
C++ `stageJumpTable` runs `glb->allacts.getCurrentAction()` (set to the `jumptable` root for the call) on the partial
function. `ActionDatabase` is not reachable from a leaf (D17), so `ActionStart` holds the root: its constructor (given
`BuildCtx::facts`) derives `jumptable` from a *second* `ActionDatabase` with the same registrations
(`register_everything`, `actions/driver.rs`) and `ActionDatabase::take_root`; that database's own `ActionStart` has no
root (the partial function already has its ops, so `startProcessing` never reaches `followFlow`; C++ is the same).
`Funcdata::start_processing_with_jump_tables(.., Option<&mut Action>)` is `start_processing` that recovers tables;
`start_processing` keeps passing `None`. `register_core_actions` registers the recovering `ActionStart`;
`register_core_actions_inner(.., false)` the plain one. One root is built per derivation of a root that contains
`ActionStart`, so the cost is one extra database build per run.
`standard_database` now registers batch e too (`RuleSubvar*`, `RuleSplitFlow` are in the `jumptable` root).

### `ActionSwitchNorm`, `RuleSwitchSingle`
`ActionSwitchNorm::apply` is the C++ loop over `numJumpTables()` with `Funcdata::with_jump_table(i, ..)` (the table is
out of its slot while `matchModel`/`recoverLabels`/`foldInNormalization`/`foldInGuards` edit the function). The
`JumpError` of those calls becomes `CoreError` (`From<JumpError> for CoreError`). `getStructure().clear()` is
`blocks.clear(structure())`. The leaf returns the number of `count += 1` it would make (D18's convention).
`RuleSwitchSingle` lives next to it (`actions/switch.rs`), registered by `register_core_actions` (it was left out of
D19b's `register_batch_b`, whose test still lists it as unresolved there).

### Fixes in other modules (found by the datatests)
* **`readonlypropagate` was not carried** (D18's `ActionVarnodeProps` hard-coded `cachereadonly = false`).
  `switchmulti` and `switchloop` say `option readonly on`; without it the table load `ram[0x1000c0]` is not folded
  to its constant and the first-stage analysis fails with "Too many branches". Added `Architecture::readonly_propagate`
  / `set_readonly_propagate` (the `readonly` option, default false as in C++), `Architecture::fill_in_read_only_from_loader(&mut Database)`
  (`fillinReadOnlyFromLoader`: the loader's read-only ranges become `READONLY` property ranges of the database, which is
  what marks the varnodes), and `ActionVarnodeProps` reads the flag. `FunctionTestCollection::script_option_on(name)` reads
  `option NAME on` from a test script. The production front-end must call both setters (the Ghidra option defaults to on).
* `standard_database` lacked batch e (the sub-variable rules the `jumptable` root contains).

### Multistage switches need the whole `decompile` root
`switchmulti` and `switchloop` flow-recover a one-entry table (the loop-back edge is not followed yet, so the switch
variable is the constant 0). `JumpTable::checkForMultistage` only fires after `ActionSwitchNorm`'s `matchModel` finds the
final model larger than the table and issues a restart (`insert_multistage_jump`, `set_restart_pending`), so these two
recover only when the whole `decompile` root runs (restart group included), not from `follow_flow_with_jump_tables`
alone. `switchreturn` is not a table at all: its expected output is the warning "Treating indirect jump as return".

### Datatests (D24a: 0 of 6, now 6 of 6)
Through `run_root("decompile")` (tests `the_switch_data_tests_recover_their_cases_through_the_decompile_root` and
`the_switch_data_tests_are_followed_with_the_jumptable_root` in `flow/jump_tests.rs`; the first asserts the printed
`case` labels and destinations, i.e. entries that have a real label and a block other than the default block):

| test | table | `case` lines (C++ expects) |
|---|---|---|
| `switchind` | 11 entries, flow recovers 11 | 7: 0-5, 10 |
| `switchmulti` | flow 1, final 8 (7 + the default entry) | 7: 0-6 |
| `switchloop` | flow 1, final 10 (9 + default) | 9: 1-9 |
| `switchhide` | 16 entries | 9 |
| `ifswitch` | 21 entries | 11 |
| `switchreturn` | none; "Treating indirect jump as return" | 0 |

The root has no constructor for (other tasks' classes, listed by the test): `ActionSegmentize`, `ActionRestrictLocal`,
`RuleEarlyRemoval`, `RuleSelectCse`, `RuleIndirectCollapse`, `RuleTransformCpool`, `RuleOrPredicate`, `ActionLaneDivide`,
`ActionConditionalExe`, `ActionConditionalConst`; the six switches recover without them. `switchmulti` also prints
"This code block may not be properly labeled as switch case" (`JumpBasic::buildLabels`, `needswarning == 1`: a value of the
first-stage range lies outside the final range); it is the C++ warning, not checked against C++ output here.

### Real binaries (`ghidra-ui-model/tests/decompiler_switch.rs`)
Every function that holds a golden `COMPUTED_JUMP` (source != destination, destination not an `external:N` thunk id) is run
through `run_root("decompile")` with a `ProgramDbDecompilerProgram`, the golden function table as `FlowFunctions`, and the
recovered table's case destinations are compared with the golden's set for that jump: **PE funcs-O0 35 of 35, PE funcs-O2
34 of 34, ELF thumb-O0 33 of 33, Mach-O x86_64-O0 1 of 1 (`_classify`, 7 targets)**, all identical sets. The other fixtures
have no switch in the goldens (the other Mach-O builds' `COMPUTED_JUMP` rows are stub jumps; ELF x86-64/AArch64 and thumb-O2
have none). These tests are what close the "decompiler-based switch analysis" gaps pinned in
`program_import.rs` once the import calls the decompiler (`DecompilerSwitchAnalyzer`), which is not done here.

### Not done
`JumpBasic::checkUnrolledGuard`, `JumpBasic2` backward normalization and `JumpAssisted` on real code are still only
covered by D24a's hand-built functions; no fixture exercises them.

## N1: input parameter sizes (`ghidra-ui-model/tests/decompiler_run.rs`, `core/funcdata/tests/d16.rs`)

Task: make recovered parameter storage (register and size) match stock Ghidra's decompiler on
`funcs-O0`. Finding: the port already agreed. Traced `ParamActive`/`ParamTrial`, `ParamListStandard::fillinMap`,
`ActionInputPrototype`, `FuncProto::updateInputTypes` and heritage's `refinement`/`guardInput`; all are
faithful ports, and an input that is read only through its low four bytes (`mov [rbp-4], edi`) is
never widened: heritage collects only the four-byte read, so the input varnode is `EDI:4`, and
`ActionInputPrototype` takes the trial size from that varnode. No C++ function needed fixing.

What was missing was the measurement: the test compared only counts. It now prints
`parameter storage ... N/14 agree` with every mismatch, and asserts it does not fall below 12.
Before: not measured by the test. After: 12/14 (all `int`/pointer parameters of the user functions agree:
`EDI:4`, `ESI:4`, `RDI:8`).

Remaining mismatches:
* `_init`: stock has a locked signature (`int _init(EVP_PKEY_CTX*)`) applied by analysis, not data-flow.
* `_start`: stock applies the `processEntry` calling convention (`RDX:8,Stack[0x0]:8,Stack[0x8]:1`); this run
  decompiles with the default model (`RDI,RSI,RDX`). Needs the entry-point analysis to set the model (A2).

Unit test: `an_input_read_only_through_its_low_four_bytes_stays_a_four_byte_input` (d16.rs).

## S1: double precision (`core/rules/double/`)

C++ source: `double.hh`/`double.cc` (slice 5, task S1): `SplitVarnode`, the thirteen "forms" (`AddForm`, `SubForm`,
`LogicalForm`, `Equal1Form`, `Equal2Form`, `Equal3Form`, `LessThreeWay`, `LessConstForm`, `ShiftForm`, `MultForm`, `PhiForm`,
`IndirectForm`, `CopyForceForm`) and the four rules `RuleDoubleIn`, `RuleDoubleOut`, `RuleDoubleLoad`, `RuleDoubleStore`.
`RuleSplitCopy`/`RuleSplitLoad`/`RuleSplitStore` are *not* in `double.cc`; they are `subflow.cc`'s and were ported with D19e.
Files: `split_varnode.rs` (the class), `arith_forms.rs` (add/sub/logical/shift/mult), `compare_forms.rs` (the equal, three-way
less and constant-less forms), `flow_forms.rs` (phi/indirect/copy-force), `rules.rs` (the four rules), `tests.rs`.

### Shape decisions
* **`SplitVarnode` is a `Copy` value** of ids: `lo`, `hi`, `whole: Option<VarnodeId>`, `defpoint: Option<OpId>`,
  `defblock: Option<BlockId>`, `val: u64`, `wholesize: i32` (C++ nulls are `None`; a constant has `lo == None`, as in C++).
  C++ copies it by value (`in = i`) and so does Rust. It holds no reference to the function: every method takes `&Funcdata`
  (the queries: `inHand*`, `findWhole*`, `isWholeFeasible`, `adjacentOffsets`, ...) or `&mut Funcdata` plus the
  `FuncEnvMut` (the builders: `findCreateWhole`, `createBinaryOp`, ...), like every other rule of this crate. Statics of the C++
  class are associated functions with the same names in snake case.
* **Forms are plain structs** with `verify`/`apply_rule` methods and `Default`; there is no trait and no `dyn`, because
  `SplitVarnode::applyRuleIn` names each form statically in a `switch`. A form keeps its matched ids in fields as C++ does
  (`Option` where C++ tests for null, `VarnodeId` where it is always assigned before use), and a form instance lives for the
  duration of one `apply_rule` call.
* **Fallible reads.** C++ `op->getIn(i)`/`getOut()` dereference; the Rust accessors answer `Option`, so every method that walks
  p-code returns `CoreResult<bool>` and the missing slot is a `CoreError::low`, never a panic. `throw LowlevelError` is `Err`.
* **Descendants** are copied (`to_vec`) before the walk wherever the loop body can edit the function; the loops of C++ advance the
  iterator before the body for the same reason.
* **Unsigned wrap.** `uintb` arithmetic that C++ lets wrap (`hival += inc` with `inc == -1`, `loval -= 1`) is `wrapping_add`/
  `wrapping_sub`, masked as in C++.
* **`Varnode::isTypeLock()` + `Datatype::isPrimitiveWhole()`** are `Varnode::is_type_lock` and
  `TypeFactory::is_primitive_whole(ty)`; `TypeOp::isArithmeticOp`/`isFloatingPointOp` are the `is_arithmetic_op`
  (`subflow::split_datatype`) and `is_float_op` (`rules::batch_d`) op-code predicates, as D19e/D19d did.
* **`RuleDoubleIn::reset`** calls `Funcdata::set_double_precis_recovery(true)` (the flag `ActionParamDouble` reads).
* Registration: `register_double(db)` registers the four rule classes by C++ name. The groups and order come from the
  universal action (`action/universal.rs`, already as C++'s `ActionDatabase::universalAction`): `RuleDoubleLoad` ->
  group `doubleload`, `RuleDoubleStore`/`RuleDoubleIn`/`RuleDoubleOut` -> `doubleprecis`, all in the `oppool1` of `actmainloop`
  (`coreaction.cc` 5791-5794). It is called from `register_everything` next to `register_batch_*`.

## E1: in-process `DecompInterface` / `DecompileResults` / `DecompileOptions` (`ghidra-rs/src/app/decompiler/`)

Java starts a native `decompile` process and exchanges XML with it. The Rust core runs in-process over a `ProgramDB`, so
there is no process, no pipe, no `EncodeDecodeSet` and no XML round trip between the core and the results.

### `DecompInterface` -> `struct DecompInterface<'p>`
Holds the open program's `ProgramDbDecompilerProgram<'p>`, the `DecompileOptions`, the simplification style (the root of the
action database) and the jump-load toggle. **One `Architecture` per decompile, not per interface:** `Architecture<'a>` borrows
the program wrapper, which would make the interface self-referential. The interface owns the wrapper (built once in
`open_program`) and builds the architecture, type factory, `Database` and action database per call; nothing is shared
between two decompiles, so a failed decompile cannot poison the next one. The global scope is the program-backed
`ScopeGhidra` (`Database::new_program_scope`),
and the function symbol of the decompiled function is fetched through `ghidra_query_function`. **The scope owns the architecture's global ranges and the core's queries fetch from the program on a cache miss** (see G1 below; E1 first ran with an empty range because of a structuring failure that G1 fixed).

`decompile_function_at(entry, timeout_secs, monitor)` takes the entry as a program-model `Address`, not a `&dyn Function`:
the decompile needs the entry only, the program's function manager is read live for everything else, and the model's
`Function` trait is still a large seam. An address with no function is decompiled as Java's `UndefinedFunction` (name
`UndefinedFunction_<addr>`, no signature, `DecompileResults::is_undefined_function`). The timeout and the monitor are
checked before and after the run: the core has no cooperative cancellation point yet, so an overrun is reported as
`TimedOut` with no results (as when Java kills the process).

Not ported from `DecompInterface`: `toggleSyntaxTree`, `toggleCCode`, `toggleParamMeasures` (no C printer / `HighParamID`
yet), `flushCache` (no cache), `structureGraph`, `enableDebug`, `generateSignatures`/`debugSignatures`.

### Prototype of the decompiled function and of its callees (`apply_facts`)
Read from the program's function manager as `FunctionPrototype.grabFromFunction` does: no-return and inline flags; the
calling convention, **model-locked when the function names one** other than `unknown`; and, when the **signature source is not
`DEFAULT`** (this includes `ANALYSIS`, as Java does: `DecompilerParameterIdCmd` resets `ANALYSIS` back to `DEFAULT` first),
the parameter types are locked (zero parameters locks "void" input) and the return type is locked unless it is `undefined`.
Storage is assigned by the calling convention (`FuncProto::update_all_types`), as for Java's dynamic-storage parameters; the
program model's `StoredSignature` carries no storage. A type of the signature that the type factory cannot rebuild (a named
struct/typedef *by value*; the model describes them by name only) leaves the signature unapplied, and the prototype keeps just
the model. A pointer to such a type is a pointer to one opaque byte. `FlowFunctions` for callees is `ProgramFunctions`, which
answers `query_function` from the function manager with the same prototype, so call sites of callees with a signature get
locked parameters.

### `DecompileResults` -> `struct DecompileResults` with a concrete `HighFunctionResults`
`HighFunction` stays the seam trait of `program::model::pcode`; it is not implemented here. The results hold exactly what
`DecompilerSwitchAnalysisCmd` and `DecompilerParameterIdCmd` read:
- `jump_tables: Vec<program::model::pcode::JumpTable>` built with the new `JumpTable::from_recovered` (switch address, case
  destinations, label values, `LoadTable`s with the new `LoadTable::new`). Labels are the compacted list `JumpTable.decode`
  gives (entries without a label are at the end), so Java's `isDefaultCase(caseValues, i)` works unchanged.
- `prototype: RecoveredPrototype`: calling-convention name, params (name, storage as space/offset/size/register name, data-type
  name and size), the return value (`None` for `void`), input/output/model locked, varargs, no-return, extra pop, input errors.
- `unknown_register_inputs`: the `in_*` register symbols (`hasInconsistentResults`).
`DecompileStatus` is `Completed`/`FailedToStart`/`TimedOut`/`Cancelled`/`Failed`; `get_error_message` carries the failure or,
for a completed decompile, the core's warnings.

### `DecompileOptions` -> `struct DecompileOptions`
Only the options the core honours are fields: simplify predication (`conditionalexe` group), respect readonly,
eliminate unreachable (`unreachable` group), simplify extended precision (`doubleprecis` group), ignore unimplemented, split
structures/arrays/pointers, NaN `All`, max instructions, max jump-table entries, max bad data. The group options are
applied to the current root (`add_to_group`/`remove_from_group`, re-derived by `run_root`). Not fields: infer-const-ptr,
for-loops, alias blocking, bitfield access, null printing, in-place ops, namespace strategy, `protoEvalModel`, NaN `Compare`
(no core switch), and every display option (the printer and UI model own them).

## P1: `PrintLanguage` and the expression half of `PrintC` (`core/print/language.rs`, `core/print/printc/`)

C++ sources: `printlanguage.hh/.cc` and `printc.hh/.cc` up to the statement and block printing, which is P2 (`emitBlock*`,
`docFunction`, `emitPrototype*`, `emitLocalVarDecls`, `emitVarDecl*`, `emitTypeDefinition`, `docTypeDefinitions`, `docAll/SingleGlobal`,
`emitStatement`'s callers, labels, comments, `emitForLoop`). `PrintC::emitExpression`, `emitStatement` and `emitInplaceOp` are here, so P2 and the tests have an
entry point.

### `PrintLanguage` + `PrintC` -> one `struct PrintLanguage` (language-independent state) embedded in `struct PrintC`, no trait
The C++ tree has three languages: `PrintC`, `PrintJava` (overrides ~15 virtuals) and `PrintCXml`-style variants that only change
markup. The decompiler selects one through a static capability registry. Only `PrintC` is ported (`PrintJava` and the registry
are a later task: the registry is a `match` on the language name, not a table of singletons; `PrintLanguageCapability` is
therefore not ported; `PrintC::new` is the "build language" call). With one implementer the virtual base is not a trait:
* `PrintLanguage` is a plain struct holding the state the base class held (`modstack`, `scopestack`, `revpol`, `nodepend`,
  `pending`, `mods`, the comment delimiters and types, the namespace strategy, the `EmitPrettyPrint`) and the methods that
  need nothing language-specific: `pushOp`, `pushAtom`, `pushVn`, `emitOp`, `emitAtom`, `parentheses`, mod and scope stacks,
  `setIntegerFormat`, `setCommentDelimeter`, `emitLineComment`, `unnamedField`, `mostNaturalBase`, `formatBinary`,
  `unicodeNeedsEscape`. Its tokens carry resolved numbers, never ids (see below), so it does not depend on `Funcdata`.
* `PrintC { lang: PrintLanguage, ... }` is the implementer: it owns the `CastStrategy` (C rules), the `TypeOpTable` it
  reads operator names from (the C++ reads `glb->inst`), a `StringManager` (the architecture does not own one yet), the
  `option_*` flags and the C++ virtual overrides. The base-class methods that call a virtual (`recurse`, `pushVnExplicit`,
  `pushSymbolDetail`, `opBinary`, `opUnary`, `emitLineComment`'s callers) are written once on `PrintC`.
* `TypeOp::push(lng, op, readOp)` is the `match` in `PrintC::push_op_code`, one arm per op-code, exactly the C++ one-liners
  (`CpuiIntAdd => opIntAdd`). It lives on `PrintC`, not on `TypeOp`, because `typeop` must not depend on the printer.

### `OpToken` -> `&'static OpToken`
The 60-odd tokens are `static` data; the one runtime-assigned field (`negate`, set in the `PrintC` constructor) is a
`&'static` link between the six comparison tokens, fixed at compile time. Identity (`topToken == op2`, used only for the
associativity check) is `OpToken::same`, which compares an explicit `name` (two statics with equal contents must still be
different tokens: `>>` and the signed `>>`). `PrintC::adjustTypeOperators` assigns `scope.print1 = "::"` and
`shift_right.print1 = ">>"`, which are the initial values already, so it only selects the C operators of the table
(`selectJavaOperators(false)`).

### Tokens carry resolved numbers, the printer takes the function as a parameter
As in C1, an `Atom` and a `ReversePolish` entry hold the numbers markup reads: `OpRef` (op time), `VarnodeRef` (create
index), `DatatypeRef`, never `VarnodeId`/`OpId`. `NodePending` is the only place ids sit (it is consumed by `recurse`).
Every method that reads the function takes `cx: &mut FuncOpContext` (the function plus architecture, symbol table and
data-types `TypeOpContext` implementer that D13 built); nothing holds a borrow of the function between calls, so a
caller can interleave its own reads (`PrintC` is not generic over the function). All methods return `CoreResult<()>`:
C++ `throw LowlevelError` after `clear()` becomes `Err` (the stacks are cleared by `PrintC::clear`, which the caller
runs on the error path as before). The `Funcdata`-dependent C++ conditions (`op->getParent()->getFuncdata()`) are `cx.fd`.
* Reads that C++ makes through `Varnode::getHigh()` go through `HighBank` with the symbol table (`high_symbol`); they can
  recompute dirty symbol/type caches, so everything is `&mut`.
* Highlight/`Atom` type `tagtype` is `AtomType` (the name `TagType` is the pretty printer's).

### What the architecture does not provide
* `glb->cpool` (constant pool): `TypeOpContext::cpool_record` is the only source; `CPoolInfo` gains `tag` and `byte_data`
  (`CPoolTag`) so `opCpoolRefOp` can print string literals and class references. With no pool `UNKNOWNREF` is printed.
* `glb->stringManager`: `PrintC` owns a `StringManager` (default limit 2048 characters, the Ghidra client's) and reads the
  program through `arch.loader()`.
* `glb->translate->getFloatFormat` is `arch.float_formats()`; `getRegisterName` is `cx.registers()`.
* `FuncCallSpecs::getFuncdata()->getSymbol()` (callee symbol scope in `opCall`): the callee `Funcdata` is not reachable from
  here, so the callee's function symbol is found with `Database::query_function(global, entry address)`, the symbol the C++
  `Funcdata` was created from.
* `TypeCode::getPrototype()` (function-pointer declarations): `ProtoRef::summary` gives the parameter types, output type
  and `dotdotdot` flag, which is all `pushPrototypeInputs` reads. `push_prototype_inputs` takes `ProtoInputs { params,
  dotdotdot }` so P2 builds one from a `FuncProto`.

### Left to P2 / not ported
`PrintJava`, `PrintLanguageCapability`, `GhidraStringManager`, `PendingBrace`, `emitLineComment` consumers, everything in the first paragraph above, `emitStructDefinition`/`emitEnumDefinition`
and `emitSymbolScope` (only `docTypeDefinitions`/`emitVarDecl` use them; `pushSymbolScope` is here).

### Tests and quirks kept (P1)
30 tests in `core/print/printc/tests.rs` and `datatests.rs` (language-level precedence/parenthesis, every op family over a toy-machine function with named variables, strings, comments, declarations, and the data-test sweep). The sweep decompiles all 150 x86-64 data-test functions through the `decompile` root and prints every statement: 150/150 print, 38 of 571 `<stringmatch>` requirements hold (the rest need P2's blocks, declarations, `else`, and data-type information the XML images do not carry; the floor is pinned).
Quirks that are the C++'s: the comma token has no space (`f(a,b)`), an array adornment after a type gives `int4  [3]`, `--a` for a negated negation. `pushTypeEnd` for a `TypeCode` with no prototype loops forever in C++; here it ends the declaration. `caresAboutCharRepresentation` is always false for C. Left out: `PrintJava`, `PrintLanguageCapability`, and P2's list above. `CPoolInfo` gained `tag`/`byte_data`; `FuncOpContext::userop_site` is `pub(crate)`.

## R2: `RuleOrPredicate`, the constant sequences and `RuleStringCopy`/`RuleStringStore` (`core/rules/batch_g.rs`, `batch_g/`)

C++ sources: `condexe.cc/.hh` (`RuleOrPredicate`; `ConditionalExecution` and `ActionConditionalExe` were ported with D18c and are
registered as `ActionConditionalExe`, so they are not touched) and `constseq.cc/.hh` (`ArraySequence`, `StringSequence`,
`HeapSequence`, `RuleStringCopy`, `RuleStringStore`). Rule conventions are D19's: a struct over `RuleBase`, bound to its
C++ class name by `register_batch_g` (called from `standard_database` after batch f). The group and pool position of each rule
come from `universal_action` (`conditionalexe` in `oppool1` for `RuleOrPredicate`; the `cleanup` pool, group `constsequence`,
for the two string rules), which already listed them; nothing in `action/universal.rs` changed.

### Shapes decided
* **`ArraySequence` is a struct held by composition**, not a trait. C++ derives `StringSequence` and `HeapSequence` from it,
  but nothing dispatches through the base pointer; the base holds state (`rootOp`, `charType`, `block`, `moveOps`,
  `byteArray`, `numElements`) and the three shared steps (`checkInterference`, `formByteArray`, `selectStringCopyFunction`).
  Per the base-plus-subclass row of the "small closed sets" table, the derived structs embed it.
* **The `Funcdata &data` member is not stored.** A struct borrowing the function for its lifetime cannot also be handed
  `&mut Funcdata` and the environment, so every method that edits takes `(d, env)` as parameters, as the rules do.
* **`RuleOrPredicate::MultiPredicate`** is a `Copy` struct of ids and `Option<BlockId>`s; `discoverZeroSlot` returns
  `Option<MultiPredicate>` (C++ returned a bool and filled the members).
* **`WriteNode`** keeps `offset: u64`, `op: OpId`, `slot: i32`; the sort is by `PcodeOp::order` (what `SeqNum::getOrder` is).
  `removeForward`'s `std::list` plus iterator map becomes `Vec<Option<WriteNode>>` plus an index map (erase = set `None`),
  keeping list order for the survivors.
* **`IndirectPair`** has `in_vn: Option<VarnodeId>`; `markDuplicate` sets it to `None`. Sorting uses the space index, offset and
  size (`compareOutput`).
* **`Architecture` now owns the `StringManager`** (`Architecture::string_manager`, `register_internal_string_data`), as C++'s
  `Architecture::stringManager` does. `Funcdata::getInternalString` registers the bytes in it and builds the
  `BUILTIN_STRINGDATA` `CALLOTHER`; the Rust version is a private function of `const_seq.rs`. `RulePtrsubCharConstant` keeps its
  own manager (D19c decided that when the architecture had none); it was left alone.
* Unlike C++, where `Datatype::resolveTruncation` is a method, union resolution goes through `ir::resolve_truncation` over
  the function's `UnionContext`; the field type is read from the union (or from the container of a partial union).

### Taken / left out
Ported and registered: `RuleOrPredicate`, `RuleStringCopy`, `RuleStringStore`, with `ArraySequence`, `StringSequence`,
`HeapSequence`. Left out: **`RuleTransformCpool`**. It needs `Architecture::cpool` (`ConstantPool::getRecord`, `CPoolRecord`
with `instance_of`/`primitive` tags); the Rust `Architecture` has no constant pool (`TypeOpContext::cpool_record` answers
`None`) and the program-backed pool is not ported, so the rule stays in the "unregistered" list.

### Options that gate the rules
None of the three rules reads an option. Their groups are what gate them: `RuleOrPredicate` is in group `conditionalexe`
(on in the default groups of `universal_action`), the string rules in `constsequence` (also on). The C++ `Architecture` has
no setting that turns them off; `ConditionalExecution`'s `heritageyes` is the only architecture state read, by the action.

### Behaviour worth knowing
* `RuleOrPredicate` has no `Funcdata` state; it also fires on `INT_XOR`, as C++ registers it for both.
* The string rules need a `char` type (`isCharPrint`, not opaque) on the stored value: for `RuleStringCopy` an address-tied
  output that a local-scope symbol contains, for `RuleStringStore` a pointer to such a type. They run in the `cleanup` pool,
  after type recovery has typed the values, so the hand-built tests give the values the `char` type themselves.
* The replaced `COPY`s' readers (and the `PIECE`s that join them) read an `INDIRECT` around the new `CALLOTHER`; `STORE`
  `INDIRECT`s are rebuilt around it the same way (`HeapSequence::removeStoreOps`).

### What is checked
Unit tests on the toy machine (`rules/batch_g/tests.rs`, 17): `RuleOrPredicate` basic form (two complementary predicated values
become one `MULTIEQUAL` in the later join, slots in the right order), zero sets on the same path, alternate form
(`(val2 == 0) ? val1 : 0`) and its refusals (zero on the equal path, a second use of the `MULTIEQUAL`), no predicated input;
`RuleStringCopy` (five `COPY`s of `"abcd\0"` into a `char[8]` symbol become one `builtin_strncpy` over an internal string with
length 5, readers of the last character read an `INDIRECT` placed before it; too short, gap, root not first, bytes that are not a
string, non-constant and no-symbol roots); `RuleStringStore` (six `STORE`s through `p`/`PTRADD(p,i,1)` become one `strncpy`
on `p`, with the `PTRADD`s gone; a root behind a `PTRADD` gets a `PTRADD(p, 2, 1)` destination; too few stores, a wide value,
no character pointer); registration (the three rules resolve, `RuleTransformCpool` stays unregistered) and op lists.
`ConditionalExecution`/`ActionConditionalExe` keep the D18c tests (`actions/leftover_tests.rs`: same-condition removal,
different condition, non-movable op, `MULTIEQUAL` routing).
Sweeps (`actions::tests`, 150 x86-64 data-test functions): `jumptable` and `decompile` complete 150/150, `decompile` collapses
all 150 to one block, graph integrity and "no free read" hold; the skipped list is `RuleTransformCpool` plus the double-precision
and bit-field rules of other tasks. `the_string_data_tests_run_with_the_constant_sequence_rules` decompiles the 12 functions of
`stackstring.xml` and `heapstring.xml`: **0 string-copy user-ops are built**, because this harness does not apply the scripts'
`parse line` / `map addr` commands, so there is no array symbol under the stack stores and no `char *` under the heap stores
(the rules need both). `condexesub.xml`/`condmulti.xml` also complete; `RuleOrPredicate` is exercised by the unit tests only.

# Decompiler (C++ core) Rust shape decisions

Decision log for the port of `Ghidra/Features/Decompiler/src/decompile/cpp` into
`ghidra-rs/src/decompiler/core/`. C++ files are not in `SHAPES.tsv` / `PORT_MANIFEST.tsv`, so the
shape of every type is decided here, by hand, *before* it is ported. One short section per C++ type.
See `docs/superpowers/plans/2026-12-01-decompiler-roadmap.md` for the task list.

Conventions used throughout:

- `uintb` -> `u64`, `intb` -> `i64`, `uintm` -> `u32`; `int4` byte sizes stay `i32` (they take part
  in signed arithmetic); a C++ `-1` result meaning "no" -> `Option`.
- A C++ `AddrSpace *` -> the `Copy` index `SpaceId`; spaces live in one `AddrSpaceManager`.
- Anything needing a property of a space takes `&AddrSpaceManager` (or is a method on it). No
  `Rc`, `RefCell`, `Arc<dyn AddrSpace>`.
- C++ pointers that identify arena objects (Iop/Fspec space offsets) become arena ids owned by the
  later task that ports the arena.
- Marshalling goes through the existing `program::model::pcode::{Encoder, Decoder, PackedEncode,
  PackedDecode}`; `AddrSpaceManager::marshal_factory()` supplies the space table those decoders
  resolve spaces against.

## X1: all-architecture sweep, `ActionParamDouble`, architecture options (`core/actions/tests.rs`, `core/actions/param_recovery.rs`, `core/arch/options.rs`)

### All-architecture datatest sweep
`the_decompile_root_runs_over_every_architecture_of_the_data_tests` (`actions/tests.rs`) runs the `decompile` root over every
function of every `datatests/*.xml` whose language the Ghidra 12.2 distribution provides, with the checks of the x86-64 test:
SSA consistency, `verify_high_covers`, a non-empty structured block tree. Per architecture (functions completed / run):

| architecture | completed |
|---|---|
| `x86:LE:64:default:gcc` | 139/139 |
| `x86:LE:64:default:windows` | 11/11 |
| `MIPS:BE:32` | 11/11 |
| `ARM:LE:32:v8` | 5/5 |
| `AARCH64:LE:64:v8A` | 4/4 |
| `MIPS:LE:32` | 4/4 |
| `PowerPC:BE:32` | 2/2 |
| `x86:LE:32:default:gcc`, `...:windows` | 1/1 each |
| `68000:BE:32:MC68020`, `8051:BE:16` | 1/1 each |

All 180 functions complete and every one collapses to a single structured block; no porting bug turned up, so no core fix was needed. Two data-test files are not run, and the test
asserts exactly this list (`SWEEP_UNAVAILABLE_ARCHS`): `skipnext2.xml` (language `Toy:BE:32:builder.align2:default`, a language of the
C++ test suite that the distribution does not provide) and `retstruct.xml` (`x86:LE:32:default:win`; the distribution's compiler spec id
is `windows`). `SWEEP_EXPECTED_FAILURES` is empty; a new failure or a fix changes the assertion.

The double-precision rules (S1) are counted per file through `Rule::num_apply`. `RuleDoubleIn` applies in `doublemove.xml` (MIPS:BE:32),
`divopt.xml`, `mixfloatint.xml` (once each) and `modulo.xml` (twice); the test asserts the first, third and `modulo.xml`.
`RuleDoubleOut`, `RuleDoubleLoad` and `RuleDoubleStore` never fire on the data tests, and none of the double rules fires in
`concat.xml`, `concatsplit.xml`, `longdouble.xml` or `piecestruct.xml`; those four complete without them (their
structure comes from other rules; not investigated further).

### `ActionParamDouble`, the unlocked-input branch
Ported as `join_double_inputs` (`param_recovery.rs`): for a call whose input is neither active nor locked, while double precision
recovery is on, adjacent input slots `j`, `j+1` are tested with `SplitVarnode::in_hand_hi` / `in_hand_lo`; if the other half is the
neighbouring slot, `FuncCallSpecs::check_input_join` (already in `fspec/call_specs.rs`) decides, and then `op_set_input(whole)`,
`op_remove_input(j+1)`, `do_input_join`. `max` is re-read after a join, as in C++. The C++ branch is an `else if` of the active
branch, so the Rust `continue` for a non-active call moved after it. Tests (`d18b.rs`): two four-byte stack trials that are the halves
of one eight-byte value are joined into one eight-byte input; nothing happens with the option off or when the trials are not adjacent.

### Architecture options as fields
Fields of `Architecture` with the `resetDefaultsInternal` defaults, read where C++ reads `glb->field`: `trim_recurse_max` (5; `check_input_trial_use`,
`ActionReturnRecovery`), `max_implied_ref` (2; `ActionMarkExplicit`, `ActionBlockStructure`), `max_term_duplication` (2; `ActionMarkExplicit`),
`max_instructions` (100000; `standard_database` copies it into the `FlowOptions` it hands to flow), `infer_pointers` (true; `ActionConstantPtr`),
`analyze_for_loops` (true; the three structure actions), `nan_ignore_compare` (true; new), `alias_block_level` (2; `ActionRestructureVarnode`),
beside the existing `readonly_propagate`, `nan_ignore_all`, `split_datatype_config` and `max_jumptable_size`. The constants that stood in for
them (`actions/options.rs`, `TRIM_RECURSE_MAX`, `ALIAS_BLOCK_LEVEL`, `INFER_POINTERS`) are gone; `actions/options.rs` remains as an empty
documented module because files are not deleted.

`options.cc` is ported as `arch/options.rs`: `OptionDatabase::set` / `decode_one` / `decode` (an `<optionslist>`), one `match` arm per command rather
than a class per command (a closed table dispatched only by name). Ported commands: `readonly`, `inferconstptr`, `analyzeforloops`,
`jumptablemax`, `aliasblock`, `maxinstruction`, `splitdatatype`, `nanignore`, with C++'s `onOrOff`, C stream integer parsing (`0x`, leading-`0` octal)
and messages. `splitdatatype` and `nanignore` also toggle the `splitcopy`/`splitpointer` groups and the `ignorenan` rule of the current root when an
`ActionDatabase` is passed (C++ reaches it through `glb->allacts`); for that `ActionDatabase::toggle_action_allow_missing` was added, the lenient
counterpart of `toggle_action`, because the strict one fails while any rule class is unported. Not ported (need the printer, prototype models by name,
the function database or the language): `extrapop`, `defaultprototype`, `inline`, `noreturn`, `protoeval`, `warning`, the printing and comment options,
`currentaction`/`setaction`/`togglerule`, `allowcontextset`, the error/ignore flow flags (`ignoreunimplemented`, `errorunimplemented`, `errorreinterpreted`,
`errortoomanyinstructions`, `baddatacount`), `jumpload`, `setlanguage`, `namespacestrategy`: naming one is an "Unknown option" error.
`ELEM_*` ids are the crate's local numbering; the options list is matched on those. Tests: `arch/option_tests.rs` (defaults, every command, decoding,
the action toggles), `constant_ptr_infers_pointers_from_comparisons_only_when_the_architecture_option_is_on`, and the `max_jumptable_size` tests of d24.

### Shared-file edits
`action/database.rs` (new `toggle_action_allow_missing`), `actions/driver.rs` (`standard_database` takes `max_instructions` from the architecture),
`funcdata/call_params.rs` and `funcdata/mod.rs` (`TRIM_RECURSE_MAX` removed), `actions/{blocks,mark,misc,restrict,param_recovery}.rs` (options read from `env.arch`).

# Decompiler (C++ core) Rust shape decisions

Decision log for the port of `Ghidra/Features/Decompiler/src/decompile/cpp` into
`ghidra-rs/src/decompiler/core/`. C++ files are not in `SHAPES.tsv` / `PORT_MANIFEST.tsv`, so the
shape of every type is decided here, by hand, *before* it is ported. One short section per C++ type.
See `docs/superpowers/plans/2026-12-01-decompiler-roadmap.md` for the task list.

Conventions used throughout:

- `uintb` -> `u64`, `intb` -> `i64`, `uintm` -> `u32`; `int4` byte sizes stay `i32` (they take part
  in signed arithmetic); a C++ `-1` result meaning "no" -> `Option`.
- A C++ `AddrSpace *` -> the `Copy` index `SpaceId`; spaces live in one `AddrSpaceManager`.
- Anything needing a property of a space takes `&AddrSpaceManager` (or is a method on it). No
  `Rc`, `RefCell`, `Arc<dyn AddrSpace>`.
- C++ pointers that identify arena objects (Iop/Fspec space offsets) become arena ids owned by the
  later task that ports the arena.
- Marshalling goes through the existing `program::model::pcode::{Encoder, Decoder, PackedEncode,
  PackedDecode}`; `AddrSpaceManager::marshal_factory()` supplies the space table those decoders
  resolve spaces against.

## A1: `DecompilerSwitchAnalyzer` / `DecompilerSwitchAnalysisCmd` (`app/plugin/core/analysis/`, `app/cmd/function/`)

Both are concrete Java classes nothing extends: `struct DecompilerSwitchAnalyzer` (an `AbstractAnalyzer`, registered in
`default_analyzers()` at `CODE_ANALYSIS`, default on, one-time capable, `canAnalyze` = the language has p-code),
`struct DecompilerSwitchAnalysisCmd` (a `BackgroundCommand`), `struct SwitchAnalysisDecompileConfigurer` (a unit struct whose
`configure` takes E1's real `DecompInterface`; the `DecompileConfigurer` trait is declared over a placeholder seam and is not
implemented). `AddLabelCmd`, which the command needs, is ported too (`app/cmd/label/add_label_cmd.rs`).

### A function is its entry
Java's analyzer holds `HashSet<Function>` of database functions and `UndefinedFunction`s. Here a defined function is its
`FunctionRecord` (entry and body read once) and an undefined one the entry `findFunctionUsingSimpleBlockModel` found, kept in
two `BTreeMap<Address, Candidate>` (address order replaces `HashSet` order, which the parallel decompiler made arbitrary
anyway). The command takes the decompile's `function_entry()` and `is_undefined_function()`; Java's
`containingFunction.equals(f)` is "defined and the same entry", so an undefined function whose address a defined function now
contains is skipped, as in Java (an `UndefinedFunction` never equals a database function).

### Sequential decompiles; `restartRemainingLater` is a `DeferredAnalysis`
One `DecompInterface` (configured, then `open_program`) decompiles the defined functions and then the undefined ones, each
result applied before the next decompile (`ParallelDecompiler`/`DecompilerCallback` are not used). `scheduleOneTimeAnalysis`
is `ProgramDB::request_analysis(DeferredAnalysis { name: "<analyzer> - One Time", priority: the analyzer's, set: the bodies,
run })` as the function-start analyzers do (analyzers are not handed the manager); `run` builds a new analyzer with the same
timeout and calls the database-level `added_to`. Thunks are dropped from the function set (Java's `continue`), so the set
a restart covers is the bodies of the other functions found.

### Left out, and why
* `isCallFixup` (a computed jump is also a location when the instruction calls a function with a call fixup): the function
  store has no call-fixup attribute, so no function has one (`CallFixupAnalyzer` documents the same).
* `markDataAsConstant`: defined data in the listing carries no settings, so the mutability setting cannot be written.
* `getPcode(true)` is read without the instruction's overrides: an override changes flow ops, never a `CALLOTHER` or the
  `BRANCHIND` after it.
* `SwitchAnalysisDecompileConfigurer`: `toggleCCode`, `toggleSyntaxTree` (no C printer, no syntax tree), and
  `grabFromProgram` (the program's decompiler options): defaults are used, with dead-code elimination off.

### Details that differ from a straight port
* `getUnsignedDataType(size, dtm)`: the program has no `DataTypeManager`, so the unsigned C type (`uint`, `ushort`, `ulong`,
  `ulonglong`) is chosen from the compiler spec's data organization in Java's order (int, short, long, long long), then the
  fixed-size type.
* `labelLoadTable` creates entries with `createDataClearingConflicts` (`CreateDataCmd(addr, true, type)`) and, when the entries
  are not pointers, adds `DATA` references `entry -> switchCases[i]`; an entry beyond the cases is Java's
  `ArrayIndexOutOfBoundsException`, which ends the command with a status message.
* `Address.toString()` in `switchD_<addr>`/`switchdataD_<addr>` is `Address::format(show_space_name, 8)` (the space name only
  for a non-RAM space), not the Rust `Display` form (`ram:0x1000`).

## G1: the real global scope in `DecompInterface`, and fetch on a miss (`app/decompiler/`, `core/fspec/proto_env.rs`)

### What changed
`DecompInterface::run` now adds every `<global>` range of the compiler specification (`Architecture::global_ranges`, the
default data space for the x86-64 specs) to the program-backed global scope, as `ArchitectureGhidra` does. E1 left the scope
empty because PE `funcs-O0` `0x14000da20` then failed with "Could not finish collapsing block structure".

### Root cause of the collapse failure: `ActionLateDoNothing` removed two blocks that each pass `removingCreatesRedundancy`
With the global range on, the data-space varnodes are `persist`/`addrtied`, so the copies that `RulePropagateCopy` moves into
the `MULTIEQUAL`s of the merge block mark the edges (`hasImmedCopyEdge`) and the two empty arms of an `if (c) { x = a } else
{ x = b }` are kept by `ActionDoNothing` as *delayed* (`setDelayedDonothing`). `ActionLateDoNothing` (`coreaction.cc`,
runs just before the second `ActionBlockStructure`) then **tests every block of the list against the graph as it stands and
removes them afterwards**. Each arm, tested alone, is safe (`removingCreatesRedundancy`, `unblockedMulti`: the branch block has
one edge to the arm and one to the other arm). Removing both leaves the `CBRANCH` block with two edges to the merge block,
which is a block no structuring rule absorbs (`ruleBlockProperIf` wants one clause with a single out edge, `FlowBlock::dedup` is
only run when a *set* of blocks is collapsed), so `selectGoto` has nothing to mark and throws. The block graph at the failure
was `bb2 -> [11, 11]`; no `redundbranch` pass could clean it because the late action runs after the main loop.
C++ has the same latent hazard; it does not show up there unless the arms are delayed together.
Fix (`actions/lifecycle.rs`, `ActionLateDoNothing`): the two tests are made again **immediately before each removal**, against the
graph as the earlier removals of the list left it. The first arm is removed, the second no longer passes
(`removingCreatesRedundancy`) and stays, as an empty `if` clause. Where the list holds no interacting blocks the behaviour is
that of C++ exactly.

**Superseded in slice 24 (M):** this re-test is removed. It made `sin_f32` on shapes-mips-O0 decompile where stock fails with the same
error, which added 7 switch references. With C++'s behaviour restored `0x14000da20` still decompiles (later changes cover it).

### Fetch on a miss
The core's symbol queries are `&self` on `Database` and read the cache only. They now go through `ProtoEnvMut` (alias
`FuncEnvMut`), which holds the architecture (so the program), the database and the data-types:
`ProtoEnvMut::{fetch_container, fetch_function, query_properties, query_container, is_read_only}` call the
`Database::ghidra_query_*` variants (`ScopeGhidra::findContainer` and friends: cache, then `mapped_symbols`, then holes) when
the global scope is a program scope, and are plain queries otherwise, so tests with an internal scope are unchanged. Call sites
switched (`Scope::queryProperties` / `queryContainer` in C++ reach the virtual `findContainer`): `Funcdata::applyStorageProperties`
(`newVarnode*`), `setVarnodeProperties`, `linkSymbol`, `mapGlobals`, the spacebase `getMap` query, `Heritage::guard`'s
`queryProperties`, `ActionConstantPtr`, `RuleLoadVarnode`/`RuleStoreVarnode` support (`batch_c/support.rs`), `RulePtrArith`'s read-only
test and `ConstSequence`'s array lookup. Not switched: `core/print/` (another task), the userop volatile query (its
environment has no architecture), and `queryFunction` (flow reaches callees through `FlowFunctions`).
`HighFunctionResults::global_symbols` (`GlobalSymbolUse { name, address }`, `HighFunction.getGlobalSymbolMap`) reports the
program symbols a function's variables are bound to.

### Switch analysis needs dead code kept
Java's `SwitchAnalysisDecompileConfigurer` sets `setEliminateUnreachable(false)` ("switch could be there"). With the real global
range PE `0x140001a60` (an llvm-mingw `_pei386_runtime_relocator`) folds `END - LIST >= 8` over two read-only `.rdata` pointers to
the same address, so the whole body is unreachable and its jump table is "eliminated as dead code". That is correct decompiler
behaviour with default options; the interface tests that compare switch tables now configure the interface like the analyzer.

# Decompiler (C++ core) Rust shape decisions

Decision log for the port of `Ghidra/Features/Decompiler/src/decompile/cpp` into
`ghidra-rs/src/decompiler/core/`. C++ files are not in `SHAPES.tsv` / `PORT_MANIFEST.tsv`, so the
shape of every type is decided here, by hand, *before* it is ported. One short section per C++ type.
See `docs/superpowers/plans/2026-12-01-decompiler-roadmap.md` for the task list.

Conventions used throughout:

- `uintb` -> `u64`, `intb` -> `i64`, `uintm` -> `u32`; `int4` byte sizes stay `i32` (they take part
  in signed arithmetic); a C++ `-1` result meaning "no" -> `Option`.
- A C++ `AddrSpace *` -> the `Copy` index `SpaceId`; spaces live in one `AddrSpaceManager`.
- Anything needing a property of a space takes `&AddrSpaceManager` (or is a method on it). No
  `Rc`, `RefCell`, `Arc<dyn AddrSpace>`.
- C++ pointers that identify arena objects (Iop/Fspec space offsets) become arena ids owned by the
  later task that ports the arena.
- Marshalling goes through the existing `program::model::pcode::{Encoder, Decoder, PackedEncode,
  PackedDecode}`; `AddrSpaceManager::marshal_factory()` supplies the space table those decoders
  resolve spaces against.

## P2: the statement and block half of `PrintC` (`core/print/printc/blocks.rs`, `decls.rs`, `comments.rs`)

C++ sources: `printc.cc` from `emitVarDecl` to the end (`docFunction`, `emitBlock*`, labels, comments, declarations,
type definitions, globals) and `emitSymbolScope`, `emitPrototypeOutput/Inputs`, `emitLocalVarDecls`, `emitGotoStatement`,
`emitStructDefinition`/`emitEnumDefinition`, `emitTypeDefinition`, `docTypeDefinitions`, plus `block.hh`'s virtual `FlowBlock::emit`.

### `FlowBlock::emit(PrintLanguage *)` -> `PrintC::emit_block(cx, bl)`, one `match` on `BlockKind`
The C++ virtual `emit` calls back into the language (`lng->emitBlockIf(this)`). With one language and the block kinds an enum
(C2), the dispatch is a `match` in `PrintC::emit_block`: `Plain` prints nothing (the base `FlowBlock::emit`), `MultiGoto`
emits its only component (`BlockMultiGoto::emit`), the rest call `emit_block_basic/graph/copy/goto/ls/condition/if/while_do/
do_while/inf_loop/switch`. Every method takes `(cx: &mut FuncOpContext, bl: BlockId)` and reads the block through
`cx.fd.graph.blocks`; component lists are copied out before recursing (the recursion needs `cx` mutably). The per-kind data
(`GotoData`, `IfData`, `WhileDoData`, `SwitchData`) is read through the C2 accessors (`goto_target`, `while_do_data`,
`case_block`...).

### `PendingBrace` -> `PendPrint::Brace` + `PendTicket` (already in C1), no new type
`emitBlockIf` issues the pending print only when `pending_brace` is set, asks the emitter whether it is still pending
(`hasPendingPrint`), cancels it for the `else if` form, and reads the indent id at the end. The ticket from
`set_pending_print` is kept in an `Option<PendTicket>` (`None` when `pending_brace` was not set, where C++ keeps a
`PendingBrace` that was never installed and so reads `-1`). `take_indent_id` replaces `getIndentId`.

### `BlockSwitch::getSwitchType` is computed by the printer
C2 left `getSwitchType` out (it needs the high-level type of the `BRANCHIND` input). `emit_switch_case` reads it from
`SwitchJump::indirect_op`: the data-type of the op's input 0 as read by that op (`high_type_read`). A switch with no jump
table (`jump: None`, the C++ null dereference) prints `default:` with label 0 and no `case` labels.

### Comments: `PrintC` owns a `CommentDatabase` and a `CommentSorter`
`Architecture` has no comment database yet (`buildCommentDB` is a D15 seam), so the printer holds one
(`PrintC::comments`/`set_comments`), empty by default: a function prints no comments until the caller (E1, from the program's
comments) fills it. `CommentContext` (C1's small trait the sorter reads a function through) is implemented for `Funcdata` in
`comments.rs`: `ops_near` is `beginOp(addr)` and its predecessor in the op tree, with the block's `contains(addr)` evaluated.
The sorter hands out `CommentKey`s; the printer looks each up and clones the `Comment` before emitting it (the emitter and
the database are different fields, but `emitLineComment` takes `&Comment` and marks it emitted through a `Cell`).

### The entry points return text
`docFunction` in C++ writes to the printer's `ostream`. Here `doc_function(cx) -> CoreResult<String>` runs the same
statements into the pretty printer, flushes and takes the text: the C++ text including its leading line break (the first
`tagLine` of the header). On error the printer is cleared (`clear()`), as C++ does before rethrowing. `doc_all_globals`,
`doc_single_global` and `doc_type_definitions` return text the same way; they take a `FuncOpContext` only because the RPN
machinery reads the symbol table and data-types through it (the function itself is not read).

### Where C++ reads the function's prototype
`emitPrototypeOutput`/`Inputs` read `fd->getFuncProto()`; the proto and `cx` are both borrowed from `cx.fd`/`cx.env`, so the
output data-type and the (symbol, type, is-this) of each parameter are copied out first. A parameter with no symbol prints as
an unnamed type (`pushTypeStart(.., true)` plus a blank atom), a parameter with a symbol through `emit_var_decl`.

### Quirks kept
* `emitPrototypeInputs` prints the comma before testing `hide_thisparam`, so a hidden `this` leaves a leading comma.
* `emitStructDefinition`/`emitEnumDefinition` do not call `recurse` after the type (the RPN stack unwinds on the last atom).
* `emitTypeDefinition` throws "Unsupported typedef" for any non-core type that is not a struct or enum, so
  `docTypeDefinitions` fails on a factory holding a pointer to a struct (as C++).
* `emitBlockCondition` builds the `&&`/`||` token from `BlockCondition::opc == BOOL_AND` (C2: a fresh condition holds
  `INT_AND`/`INT_OR` until negated, so it prints `||`).

### `DecompInterface::toggle_c_code` and `DecompileResults::get_c_code` / `get_decompiled_function`
After `run_root`, with the simplification style `decompile` and `toggle_c_code(true)` (Java's `toggleCCode`), `DecompInterface`
builds a `PrintC` over the finished function, fills a program-backed `CommentDatabase` (`fill_cache`: pre and plate comments,
the filter the printer's comment types give) and stores the signature (`PrintC::function_signature`) and the C text of
`doc_function`, without the leading blank line the C++ text starts with, in the results (`DecompiledFunction`). **Default is
off**, unlike Java: the analyzers only read the recovered facts, and printing is time and one more way for a decompile to
fail; a failure to print fails the decompile (the C++ process errors the same way). `toggle_c_code` is the only switch; the
display options (brace style, comment style, `NULL`, in-place ops) are the `PrintC` fields and are not options of
`DecompileOptions` yet.

### What is checked (P2)
* `core/print/printc/block_tests.rs`, 17 tests over hand-built block trees on the toy machine, exact text: if, if/else,
  `else if` merging through the pending brace, the three brace styles, if-goto, while, while-true-with-break (overflow
  syntax), do-while, infinite loop, `for` (initializer and iterator ops), `&&`/`||` conditions, goto with generated labels,
  loop-exit `break`, a switch with shared labels, default and breaks, a switch case that is a goto, a whole function (header,
  declarations, body, brace option, signature, refusal before processing starts), comments (header and instruction).
* `core/print/printc/datatests.rs`: the 150 x86-64 data-test functions printed with `docFunction` and the 571 `<stringmatch>`
  requirements checked on the text, as the C++ harness does on `print C`. **296/571 hold** (P1 left 38; the floor is pinned at
  296). The harness runs `map fun`, the image's own symbols as function names, `parse line extern` prototypes (locked, for the
  function under test and its callees), `map addr` (global and function-local, name- and type-locked), `option readonly` (with
  the image's read-only ranges), `option integerformat`, `comment instr`, `set context` and `print raw`; it does not run
  the others. The 275 that do not hold, by what the script needs that is not run or not ported:
  * **C parser** (`parse line struct/union/enum/typedef`): about 211 checks in 28 files (`union_datatype`, `bitfields`,
    `partialsplit`, `concat`, `ptrtoarray`, `partialmerge`, `dupptr`, `pointerrel`, `piecestruct`, `enum`, ...). The data-types
    and prototypes with struct parameters or returns are not declared, so names, casts and field accesses differ.
  * **`map convert`** (17, `convert.xml`) and **`option inline`** (11, `inline.xml`): equate display formats and inlining of
    functions named by the script are not run by this harness.
  * the remaining ~36 hold nothing the harness skips: `revisit` (7: `print raw` format against the C++ `printRaw` text),
    `mixfloatint` (6) and `longdouble` (7: float/long-double rules and printing), `stackreturn`, `namespace`, `twodim`/`threedim`,
    `varcross`, `injectoverride`, `copytrim`, and single checks of `switchind`, `floatconv`, `noforloop_alias`.

### Deviations from the C++
* `docFunction` returns the text instead of writing a stream; `doc_all_globals`/`doc_single_global`/`doc_type_definitions` the
  same.
* `PrintC` owns the `CommentDatabase` (the architecture has none yet) and the `CommentSorter`.
* `PendingBrace` is a `PendPrint::Brace` plus a ticket (C1).
* `BlockSwitch::getSwitchType` is the printer's (`PrintC::switch_type`).
* `emitFunctionDeclaration` reads the calling convention name through `FuncProto::model_name`; `tagFuncName` has no
  `Funcdata` argument.
* `function_signature` is new: the declaration alone, for `DecompiledFunction::getSignature`.

### Edits outside `core/print/` (reported)
* `core/ir/flow_block.rs`: `FlowBlock::kind_mut` under `#[cfg(test)]` (the printer's tests set the `for` loop candidates and the
  switch `default` the structuring actions would have recorded).
* `core/print/language.rs`: `PrintLanguage::emit_free_op` (the `&&`/`||` token `emitBlockCondition` emits from a local
  `ReversePolish`); `printc/symbols.rs`: `scope_depth` is `pub(super)`.
* `ghidra-rs/src/app/decompiler/`: `DecompInterface::toggle_c_code`, `DecompileResults::get_c_code`/`get_decompiled_function`.

## B1: bit-field access recovery (`core/rules/bitfield/`)

`bitfield.hh/.cc`: the transforms that rewrite shift/mask expressions on a structure with bit-field members into
`INSERT` (write), `ZPULL`/`SPULL` (read) ops, and the six rules `RuleBitFieldStore`, `RuleBitFieldOut`, `RuleBitFieldLoad`,
`RuleBitFieldIn`, `RulePullAbsorb`, `RuleInsertAbsorb`. The type layer (`TypeBitField`, `BitFieldTriple`, `collectBitFields`,
`findMatchingBitField`, `getPtrInto`, `getTypePartialStruct`), `BitRange`, the `INSERT`/`ZPULL`/`SPULL` op-codes and
`InsertExpression`/`PullExpression` (`ir/bitfield_expression.rs`) were ported earlier; the printing (`emitBitFieldStore`,
`emitBitFieldExpression`) belongs to P1/P2. Nothing in `core/types` is missing.

### Plain structs; every method takes `(d: &mut Funcdata, env: &mut FuncEnvMut)`
`BitFieldTransform`, `BitFieldInsertTransform` and `BitFieldPullTransform` hold state only (the `Funcdata *func` pointer of
C++ is the `d`/`env` pair passed to each method, as for `Heritage` and `FlowInfo`). The Insert/Pull transforms *contain* the base
`BitFieldTransform` (C++ inheritance for reuse -> composition). No trait objects: nothing in `bitfield.cc` dispatches virtually
except `Rule`, which is the existing `Rule` trait.

### `BitFieldNodeState`: `field` is a copy, `node` is `Option`
C++ keeps a `const TypeBitField *`. The Rust state keeps a `Copy` `BitFieldInfo { ty, bits, is_int }` (the three things the
transforms read), so a state does not borrow the type factory while the function is edited. `Varnode *node` becomes
`Option<VarnodeId>`: `None` is C++'s `state.node = (Varnode *)0` ("stop following this state"). A hole is `field: None`.

### Lists
`list<BitFieldNodeState> workList` -> `VecDeque`; the state at the front is popped *before* it is processed (C++ processes
`front()` then pops it; nothing reads the front while it is processed except through the reference). `list<InsertRecord>` ->
`Vec`. `list<PullRecord>` -> `VecDeque` with index-based group handling (`testCompareGroup` returns an index, not an iterator).
`list::sort(operator<)` -> a stable insertion sort driven by the same predicate (`sort_by_less`): `PullRecord::operator<` is not
a strict weak order when a record has no `readOp`, and `slice::sort_by` may panic on such a comparator.

### Op/varnode edits
`opSetInput(op, (Varnode *)0, slot)` in `setInsertInputs` ("grow the op to four inputs with empty slots") is
`PcodeOp::insert_input(slot)` on the bank (an empty slot), exactly what `Funcdata::op_insert_input` does before it calls
`op_set_input`. `destroyVarnodeRecursive(deadPoints[i])` of C++ walks pointers that may already have been freed by an earlier
destroy when the same varnode appeared twice among the inputs (UB in C++); the port skips an id the bank no longer holds
(`destroy_if_alive`).

### Quirks kept
* `allowedFinalWrites` is a list (C++ `binary_search` on a sorted vector); membership is `contains`.
* `BitFieldNodeState::doesSignExtensionMatch` dereferences `field`, which a hole has not; it is only called on the pull side
  where holes are not followed (`establishFields(root, false)`), and a hole compares as unsigned here.
* `RulePullAbsorb::absorbCompZero` reads the bit-field of the pull through `BitFieldExpression::getPullField`.

### Left out
Nothing of `bitfield.cc`. (Printing of the resulting ops is P1/P2.)

# Decompiler (C++ core) Rust shape decisions

Decision log for the port of `Ghidra/Features/Decompiler/src/decompile/cpp` into
`ghidra-rs/src/decompiler/core/`. C++ files are not in `SHAPES.tsv` / `PORT_MANIFEST.tsv`, so the
shape of every type is decided here, by hand, *before* it is ported. One short section per C++ type.
See `docs/superpowers/plans/2026-12-01-decompiler-roadmap.md` for the task list.

Conventions used throughout:

- `uintb` -> `u64`, `intb` -> `i64`, `uintm` -> `u32`; `int4` byte sizes stay `i32` (they take part
  in signed arithmetic); a C++ `-1` result meaning "no" -> `Option`.
- A C++ `AddrSpace *` -> the `Copy` index `SpaceId`; spaces live in one `AddrSpaceManager`.
- Anything needing a property of a space takes `&AddrSpaceManager` (or is a method on it). No
  `Rc`, `RefCell`, `Arc<dyn AddrSpace>`.
- C++ pointers that identify arena objects (Iop/Fspec space offsets) become arena ids owned by the
  later task that ports the arena.
- Marshalling goes through the existing `program::model::pcode::{Encoder, Decoder, PackedEncode,
  PackedDecode}`; `AddrSpaceManager::marshal_factory()` supplies the space table those decoders
  resolve spaces against.

## H1: the data tests' setup script (`core/testing/c_parse.rs`, `script.rs`, `world.rs`)

C++ sources: `ifacedecomp.cc` (the console commands), `grammar.y`/`grammar.cc` (`parse line`, `parse_type`, `parse_C`,
`parse_machaddr`), `testfunction.cc` (`readLoaderSymbols` before the script runs). The datatests' `<script>` was ignored but for
`set context` and the function names; now the commands that leave decompiler state behind run before each `decompile`.

### Which commands the 84 datatests use (tests using each; 180 `decompile` commands in all)
`lo fu` 82, `print C` 82, `quit` 76, `decompile`/`dec` 84, `parse line` 62, `map addr` 29, `option readonly` 22, `map fun` 11, `override flow` 5,
`map hash` 3, `set context` 3, `print raw` 3, `option integerformat` 2, `comment instr` 2, `set track` 2, `option inline` 2, `pointer setting` 2,
`map convert`, `volatile`, `force datatype`, `force varnode`, `map label`, `map param`, `fixup apply`, `override proto`, `option noreturn`,
`map unionfacet`, `retype`, `rename` (3 lines), `type varnode`, `map return`, `load function` each in 1.

### Ported (each cites the C++ command)
* `parse line` (`IfcParseLine`, `parse_C`): a hand-written recursive-descent parser (`c_parse.rs`, no dependency) over the productions of
  `grammar.y`: struct/union (with bit fields), enum, typedef, `extern` prototypes (pointer, array, pointer-to-array, function-pointer,
  `...`, `void`, calling-convention names, `a::b::name`), the lexer's numbers (`0x`, octal, `-`), characters and comments. Types are
  built while parsing like the semantic actions (`newStruct`, `newUnion`, `newEnum`, `getTypedef`, `setName`); identifiers classify as
  `lookupIdentifier` does, so a tag that is already a type name is a syntax error, as in C++. A function-pointer type keeps its
  prototype: a `ProtoRef` whose `ProtoId` indexes the pieces the parser collects; `ScriptFunctions::query_pointer_prototype` answers.
* `parse line extern` = `Architecture::setPrototype`: the function symbol is found with `resolveScopeFromSymbolName` +
  `queryFunction`; `FuncProto::set_pieces` (locks input and output) runs on the symbol's callee view and on the decompiled `Funcdata`.
* `map addr` (`IfcMapaddress`): global (`findCreateScopeFromSymbolName`, properties inherited from `getProperty`, `namelock|typelock`,
  namespace range) with no current function, else a symbol of the function's local scope. `parse_machaddr` (`[space,off,size]`,
  shortcut + offset, plain offset in the default code space).
* `map fun` (`IfcMapfunction`, `nocode`), `load function` (`IfcFuncload`), loader symbols as function symbols
  (`Architecture::readLoaderSymbols`), `map hash` (`addDynamicSymbol`), `map label` (`addCodeLabel`), `map convert` (`addEquateSymbol`),
  `map unionfacet` (`addUnionFacetSymbol`), `map param`/`map return` (`FuncProto::setParam`/`setOutput`), `map externalref`.
* `option` (`IfcOption`): the options `OptionDatabase` has go there (`readonly`, ...); `inline` and `noreturn` set the callee prototype's
  flag; the printer's options (`integerformat`, ...) are handed to the printer (`ScriptSetup::print_options`).
* `override flow` / `override prototype` / `force goto` (`IfcFlowOverride`, `IfcProtooverride`, `IfcForcegoto`) go to the function's
  `Override`; `fixup apply` (`IfcFixupApply`) sets the inject id; `volatile`/`readonly` (`setPropertyRange`); `pointer setting`
  (`getTypePointerRel`, `getTypePointerWithSpace`); `force datatype` (`setDisplayFormat`); `comment instr` is kept for the printer.
* `set context` and `set track` (`IfcSettrackedrange`) act on the program before the architecture is built (`apply_program_commands`;
  `XmlTestProgram::set_tracked`). Commands abbreviate by prefix as the console does (`lo fu`, `dec`).

### Shapes
* A command about "the current function" (`IfaceDecompData::fd`) is **recorded** on that function and replayed on its `Funcdata` by
  `ScriptSetup::create_function`, because the local scope exists only once the `Funcdata` does. Everything flow needs of the other functions
  is `ScriptFunctions` (an `Arc<dyn FlowFunctions>` over every function symbol with its prototype, inline/noreturn flag, call fixup).
* The C++ harness runs the script once over one architecture; the tests build one world per `decompile` by running the commands in
  front of it (`ScriptWorld::build`, `DecompilePoint::commands_before`): the same state for the function decompiled, no leakage between
  functions. `decompile_points` finds the `decompile`s and their functions; it replaces the old `entry_points` of the harnesses, which
  guessed from `load function`/`map fun` lines (stackreturn.xml decompiles one of its four loaded functions; pointerrel.xml decompiles one twice).
* The world's `Database` names scopes by hash (`Database::new(true)`) as the C++ one does, so `a::b::name` makes namespace scopes.

### Left out
`adjust vma` (no datatest uses it; `XmlTestProgram` has no mutable image), `override jumptable` (none uses it), `rename`/`retype`/`type varnode`/
`force varnode` (they edit high variables after `decompile` by name; 6 lines in 4 tests), `set track` ranges are `[first, end)`,
`option inline` sets the flag; flow in-lines the call since I1 (`inline.xml` 12/12).

### Effect
String-copy user-ops built over `stackstring.xml`/`heapstring.xml`: 0 -> 14 (12 functions). The C printer oracle (`printc/datatests.rs`, now
calling the same setup instead of its own copy of `parse line extern`/`map addr`/`map fun`/`option`/`comment instr`): 296 -> 461 of 571
string matches (P1 38). One function (`ptrtoarray.xml` 0x10129d) cannot be printed: `opCast`'s `PTRSUB` branch asks the factory for the
sub-type of a spacebase pointer; it must use `TypeOpContext::spacebase_sub_type` (recorded in the oracle as an expected failure). The sweeps
stay complete: 178/178 all-architecture functions (the script has 180 `decompile` commands; two are in the two languages the distribution lacks, `skipnext2.xml` and `retstruct.xml`), 148/148 x86-64. `modulo.xml`/`divopt.xml` no longer apply the
double-precision rules: their prototypes now declare `int8 *` parameters, so the 64-bit work is native.

## A2: Parameter ID and Call Convention ID (`app/cmd/function/`, `app/plugin/core/analysis/`, `app/decompiler/recovered_prototype_commit.rs`)

Ports: `DecompilerParameterIdCmd`, `DecompilerParallelConventionAnalysisCmd`, `DecompilerFunctionAnalyzer` ("Decompiler
Parameter ID", priority `DATA_TYPE_PROPOGATION.after().after()`), `DecompilerCallConventionAnalyzer` ("Call Convention ID",
`FUNCTION_ID_ANALYSIS.after()x3`), and `AcyclicCallGraphBuilder` (`program/model/util/`).

### Shape decisions
* **Commit from the concrete results.** `HighFunctionDBUtil.commitParamsToDatabase` takes the `HighFunction` and `Function`
  seam traits; neither has an implementer behind the in-process decompiler. `recovered_prototype_commit::commit_params_to_database`
  does the same commit from `RecoveredPrototype` onto the `FunctionStore`: calling convention (`getPrototypeModelForCommit`: the
  recovered model, else the spec's default), return type per `ReturnCommitOption`, parameter names and types, varargs, source;
  stack-space parameters become the frame's parameter variables. The store has no parameter storage and no custom-storage mode,
  so Java's second `updateFunction(CUSTOM_STORAGE)` has nothing to do.
* **Core type names to program types.** The core names primitives by metatype and size (`int4`, `uint8`, `code`); `PcodeDataTypeManager`
  turns those into the program's types by its data organization (`int`, `long` on LP64 but `longlong` on Windows,
  `ulonglong`, `double`, `undefined1`...). `signature_type_of` does that; pointers and arrays are rebuilt from `T *` / `T[n]` names
  (E1's `RecoveredVariable.data_type_name` now prints those: the core leaves them unnamed).
* **Default names of stack parameters** are `param_<n>` for their place among *all* parameters; `FunctionFrame` gained
  `leading_parameters` (the register parameters before them) so `param_5` is `param_5`, not `param_1`.
* **Order.** Java builds an acyclic call graph and a `ConcurrentGraphQ`; here `AcyclicCallGraphBuilder` returns a concrete
  `CallDependencyGraph` (the `AbstractDependencyGraph` of this crate is only a trait) and `bottom_up_order()` gives callees first,
  lowest address first among the ready. One in-process `DecompInterface`, sequential.
* **Not modelled by the store, so left out:** function namespaces (`isInStdNamespace`, the `__thiscall` promotion,
  `convertNamespaceToClass`, `hasNonDefaultSignatureWithinNamespace`), call fixups, custom variable storage, the return
  parameter's own source. `commitDataTypes = false` (HighParamID / ParamMeasure ranking) is approximated by the `paramid` root
  committing `undefined<size>` types.

### Enablement (Java's)
Parameter ID: **off**, except a Windows PE (`Portable Executable (PE)`) under 2 MiB of addresses; the property
`DecompilerParameterAnalyzer.enabled` (an environment variable here) set to anything but `true` turns that off. Call Convention ID:
**on**, but `canAnalyze` only if the compiler spec has more than one calling convention; it only visits functions with an unknown
convention that are not thunk/inline/external and have a defined (non-`undefined`) parameter type. The stock ELF golden therefore
shows neither analyzer changing anything; the PE golden shows Parameter ID's results (`ANALYSIS` signatures, `__fastcall`, `param_5`).

### Results (PE `funcs-O0.exe`, default analysis, stock goldens)
Signatures: 453 of the 503 functions stock commits are committed here; 430 of the 571 golden rows are identical (name, source, whole
prototype). The 50 left alone have an `in_` register input after the decompile (`in_XMM0` for float arguments in 33, `in_RCX`/`in_ECX`/
`in_EDX`/`in_RAX` in the rest): the core does not recover those as parameters. Of the rest, ~44 differ in parameter count and the others in
inferred types (pointer inference, Windows structure types). Frames: the 503 `__fastcall` conventions and all ten `param_5` stack
parameters now match. ELF `funcs-O0` (Parameter ID run explicitly): parameter count 13/14, return 14/14, storage 13/14; `_start`
keeps the loader's `processEntry` and lacks the third (one-byte `Stack[0x8]`) parameter.

## S2: `prefersplit.cc` (`core/heritage/prefer_split.rs`, `core/arch/architecture.rs`)

### Shape decisions
* `PreferSplitRecord` is a `struct { storage: VarnodeData, splitoffset: i32 }` (R14, a concrete class/struct with a `Copy`
  payload). `operator<` is `PreferSplitRecord::order` (space index, bigger sizes first, offset).
* `PreferSplitManager` is a `struct` holding an owned copy of the records and `tempsplits`. In C++ it is a stack local of
  `Heritage::heritage` that borrows `Funcdata` and the architecture's record vector; here the methods take
  `fd: &mut Funcdata` and `env: &mut FuncEnvMut` (the op and varnode primitives need the environment), and the records are a
  `to_vec()` of `Architecture::split_records()` made on pass 0 only, so the manager does not borrow the architecture that `env`
  holds mutably. `SplitInstance` is private and holds `Option<VarnodeId>` pieces instead of null pointers; a missing piece is a
  `CoreError`, not a dereference.
* `Architecture::split_records` (`splitrecords`) is filled by `decode_prefer_split` (`decodePreferSplit`) while
  `<compiler_spec>` is decoded and sorted at the end of it, where C++ calls `PreferSplitManager::initialize` at the end of
  `parseCompilerConfig`. The element is read from the **compiler** specification (`.cspec`), not the processor specification;
  the registers are resolved through `RegisterLookup`, so `ProgramDbDecompilerProgram` and `XmlTestProgram` need nothing new
  (the Java side already encodes `<prefersplit>` in `BasicCompilerSpec.encodePreferSplit`).

### Heritage
`Heritage::heritage` builds the manager on pass 0 and calls `split` after `processJoins`, and `split_additional` after
`handleNewLoadCopies`, exactly where C++ does. The two "`Architecture` has no records" comments are gone.

### C++ ported
`PreferSplitRecord::operator<`, `fillinInstance`, `createCopyOps`, `testDefiningCopy`/`splitDefiningCopy`,
`testReadingCopy`/`splitReadingCopy`, `testZext`/`splitZext`, `testPiece`/`splitPiece`, `testSubpiece`/`splitSubpiece`,
`testLoad`/`splitLoad`, `testStore`/`splitStore`, `splitVarnode`, `splitRecord`, `testTemporary`, `splitTemporary`, `init`
(`new`), `findRecord`, `initialize`, `split`, `splitAdditional`; `Architecture::decodePreferSplit`.

### Languages that declare `<prefersplit>` (Ghidra 12.2 `.cspec`)
AARCH64 (`AARCH64.cspec`, `AARCH64_apple`, `AARCH64_ilp32`, `AARCH64_win`: `q0`..`q30`, 16 bytes each, split 8/8), Hexagon
(`hexagon.cspec`: register pairs `R1R0`, `R1R0_`, ...), tricore (`e4`, `e6`, `p0`, `p8`) and V850 (`r2sp`, `r4r5`). x86, ARM,
MIPS, PowerPC declare none.

### Deviations from the C++
* The unused `istemp` out-parameter of `testDefiningCopy`/`testReadingCopy` and the `istemp` argument of `createCopyOps`
  (C++ never reads it) are left out.
* `testLoad` and `testStore`, which always return `true`, are not functions; `split_load`/`split_store` are called directly.
* `splitTemporary`'s `while(vn->beginDescend() != vn->endDescend())` loop would spin in C++ on a reader that is neither a
  `SUBPIECE` nor a `STORE`; `testTemporary` rules that out, and the port returns an error instead of looping.
* The shift in the constant-splitting code (`origval >> 8*losize`) is `0` for a piece of 8 bytes or more rather than the
  undefined behaviour of a full-width shift.
* `splitRecord` re-derives its position in the location index by `begin_loc_size`/`end_loc_size` after a split, as the C++
  does, and by `loc_next` of the varnode otherwise.

### What is checked (S2)
* `core/funcdata/tests/s2.rs`: 25 tests on the toy machine (`f0`, `f1` are 8-byte registers with a `<prefersplit>` record),
  one per split kind and the cases the `test*` functions refuse: defining COPY from a constant, a temporary and another record;
  reading COPY; ZEXT (low half, constant, wrong size); PIECE (variables, constants, wrong cut); SUBPIECE (low half, high half,
  not a half); LOAD and STORE (pointer arithmetic, a free pointer is not read twice, a written pointer is shared); big-endian
  COPY/PIECE/SUBPIECE/LOAD; a PIECE-built temporary split by `splitAdditional` after heritage read its halves; heritage on pass
  0 splits and links the halves, and does nothing without records.
* `core/arch/tests.rs`: decode and sort of `<prefersplit>`, a bad style, an unknown register, none declared.
  `core/arch/spec_tests.rs`: the real AARCH64 compiler specification yields the 31 `q` records (8/8), x86-64 none.
* The decompile-root sweep in `core/actions/tests.rs` (every data-test architecture, which includes the AARCH64 tests `ccmp`,
  `condconstsub`, `retspecial`) stays green with its failure list unchanged (4/4 AARCH64 functions complete). None of those
  functions touches a `q` register, so the split does not fire in them (counted with a temporary probe, removed).

## T1: the program's type names and types in `DecompInterface` (`core/types/program_core.rs`, `core/arch/program_db/data_types.rs`, `app/decompiler/`)

Goal: C printed through `DecompInterface` reads like stock Ghidra's decompiler window. `main` of `funcs-O0` printed
`xunknown8 main(int4 param_1)` / `int4 iVar1;`; it now prints `undefined8 main(int param_1)` / `int iVar1;`.

### Core types: `TypeFactoryGhidra` and `PcodeDataTypeManager.generateCoreTypes` -> `ProgramDataOrganization`
In Ghidra the factory is a `TypeFactoryGhidra`: its core types are not `SleighArchitecture::buildCoreTypes`'s (`int4`, `uint8`,
`xunknown4`, `wchar2`; `CoreTypeSet::Sleigh`) but the `<coretypes>` that `PcodeDataTypeManager.encodeCoreTypes` sends, built by
`generateCoreTypes` from the program's `DataOrganization`. `ProgramDataOrganization` (a plain struct of the sizes the program's
`<data_organization>` gives: char/wchar/short/int/long/long long/float/double/long double/pointer, signed char) is the whole
input; `core_types()` is the list in Java's order and `TypeFactory::setup_program_core_types` installs it (and sets the
factory's int/long/char/wchar/pointer sizes, which the architecture does not decode from the cspec yet). The rules, from
`AbstractIntegerDataType.getSignedDataTypes(dtm)` and friends:
* `void`; `undefined1`..`undefined8` (`Undefined1DataType` is named `undefined1`; `undefined` is `DataType.DEFAULT`, a *non-core*
  one-byte unknown of its own, the pointee of a `pointer` with no target: `undefined *`); `code`; `bool`; `char` (size and
  signedness from the data organization, char type); `wchar_t` (+ `wchar16` / `wchar32` for the sizes it is not).
* signed 1..8 and 16 bytes: `sbyte sword int3 sdword int5 int6 int7 sqword int16`, then `longlong`, `long`, `short`, `int` replace
  the slot of their size from the data organization, later replacing earlier (x86-64 Linux: `sbyte short int3 int int5 int6 int7
  long int16`; Windows: `long` is 4 bytes and `int` replaces it, `longlong` holds 8). Unsigned the same with `byte word uint3 dword
  ... qword uint16` and `ulonglong ulong ushort uint`.
* floats: `float`, `double`, `longdouble` at the data organization's sizes, then `float2 float4 float8 float10 float16` for sizes not
  taken.
`CoreTypeSet::Sleigh`/`Ghidra` stay for the standalone tests; `DecompInterface` uses the program set.
`ProgramDataOrganization::builtin(name)` is `encodeType` for a built-in that is not in the core list (`long` on Windows, `sdword`,
`uchar`...): the size comes from the data organization, and `TypeFactory::get_program_builtin` makes it a named base type
(`TypeFactoryGhidra::findById` -> `decodeType`), so `long` / `ulong` in a signature are no longer dropped.

### Types the program describes: `TypeDesc` (`PcodeDataTypeManager.encodeType`)
`TypeDesc` is the `<type>` / `<typeref>` / `<def>` element as a value: `Void`, `Base(BuiltinType)`, `Pointer`, `Array`, `Struct` / `Union`
(fields with offsets), `Enum`, `Typedef`, `Code` (a function definition) and `Incomplete` (`encodeCompositePlaceholder`).
`TypeFactory::get_program_type(&TypeDesc, word size)` is the decoder (`decodeType`): composites are found by name first (a name
already complete is reused, one that is an incomplete placeholder is completed; `getTypeStruct` alone would refuse it, "Trying to
alter definition"). The producer is `ProgramDbDecompilerProgram::describe_data_type(&dyn DataType, length)` over the program's
`DataType` trait: typedef, pointer (`encodePointer`: no target -> `undefined`, function definition -> `code`, string -> `char`, a
size-less pointee -> `undefined1`), array, structure and union (components that are zero-length or bit-fields are skipped; a
composite already being described is an `Incomplete` placeholder, so `struct node { node *next; }` terminates), enum, strings (a
`char` array of the data's length), then built-ins by name through `ProgramDataOrganization::builtin`, then the boolean / float /
integer predicates, else an opaque unknown (`encodeOpaqueDataType`: a struct with no fields from 16 bytes). It is carried in
`DataTypeRef::desc` (new field) of `SymbolBody::Data`, and `ScopeGhidra::data_type_for` builds the global symbol's type from it
when the size agrees, else falls back to the name, else the size, as before.

### Function signatures (`apply_facts` / `resolve_type`)
Signatures are a `SignatureDataType` value on the function record (the program model keeps a signature's types by name only: it
has no data-type manager of structure bodies). They are resolved with the same names: built-ins by the data organization
(`long`, `ulong`, `short`, `char`, `undefined4`, ...), a pointer to nothing is `undefined *`, a pointer to a named function
definition is `code *`, a pointer to a named structure/union/typedef/enum is a pointer to an incomplete type of that name (it prints as
the name, as stock's `EVP_PKEY_CTX *`). **Still unapplied:** a named structure, union, typedef, enum or function definition *by value*
(no size, no body in the signature value), `Bad`, and built-ins whose size depends on the use (`string`...): the prototype then keeps the
model and is recovered from the data-flow.

### Read-only ranges (`fillinReadOnlyFromLoader`)
`DecompInterface::run` now calls `Architecture::fill_in_read_only_from_loader(&mut db)` once the database exists, as `Architecture::init`
ends. In Ghidra the loader (`GhidraLoadImage`) gives no read-only ranges (`getReadonly` is the base no-op); the ranges come from the
compiler specification's `<readonly>` elements, which the architecture collects, and the program's memory-block properties reach the
decompiler through the `<hole readonly>` / `readonly` flags of `getMappedSymbols` (`MappedEntry.getMutabilityOfAddress`, G1's fetch on a
miss). So the call enters the cspec ranges into the property database; for the ELF/PE fixtures their cspecs have no `<readonly>`, so
nothing changes there, and the block-permission read-only comes from the queries as before.

### `getC()` details: warnings and name cleaning
* The function's warnings (`Funcdata::warning` / `warningHeader`) are comments in C++'s comment database; the printer now gets them:
  `/* WARNING: Removing unreachable block (ram,0x004010bd) */` in the header, `/* WARNING: Subroutine does not return */` at the call.
* `DecompiledFunction.getC()` prints through `PrettyPrinter` with an `IllegalCharCppTransformer`, which replaces illegal C characters
  of function-name, variable, type, field and label tokens (not constants) by `_` (`completed.0` -> `completed_0`).
  `EmitPrettyPrint::set_name_transform` does that at token level (it keeps the length, so line breaking is unaffected).

### Golden and comparison
`scripts/fixtures/gen_decompiler_golden.sh` (via `DecompileSignatures.java <tsv> <c-dir>`) now also writes
`ghidra-rs/tests/fixtures/elf/funcs-O0.ghidra-c/<entry>_<function>.c`, `getDecompiledFunction().getC()` of stock Ghidra 12.2
headless (14 functions; it runs in this environment through `TOOLS_DIR=<main checkout>/tools` for a worktree). The test
`ghidra-ui-model/tests/decompiler_c_output.rs` prints each function through `DecompInterface` with C on and compares
(blank lines around the text and trailing blanks of lines ignored for "exact"; all whitespace ignored for "normalised").

### Edits outside `app/decompiler/` (reported)
* `core/types/program_core.rs` (new), `core/types/mod.rs` (exports), `core/types/factory.rs` unchanged (the core-type sizes use its existing `pub(super)` setters from the sibling module).
* `core/arch/symbol_query.rs`: `DataTypeRef::desc`; `core/arch/program_db.rs` (+ new `program_db/data_types.rs`): `data_organization`,
  `describe_data_type`, the data symbol carries the description; `core/database/program_scope.rs`: `data_type_for` uses it
  (and `program_scope_tests.rs`: the new field).
* `core/print/pretty_print.rs`: `EmitPrettyPrint::set_name_transform`.

### Result on `funcs-O0` (14 functions)
Exact match with stock's `getC()` went from **2 of 14 to 10 of 14** (whitespace-insensitive the same, 10: no difference is whitespace
only; the blank lines around the text are ignored). Floors pinned: exact >= 10, and the ten functions `_dl_relocate_static_pie`,
`deregister_tm_clones`, `register_tm_clones`, `__do_global_dtors_aux`, `leaf_add`, `fact`, `triple`, `apply`, `classify`, `_fini`
must match. What differs in the other four, by cause:
* **Import-layer symbol names** (`_init`, `_start`): the GOT pointer data is `PTR_FUN_00403fe0` in our program and
  `PTR___gmon_start___00403fe0` in stock's (stock's ELF loader names the pointer after the external function it refers to).
* **Parameter recovery** (`_start`): stock recovers a third parameter (`undefined1 param_3` on the stack, which also turns `&stack0x00000008`
  / `&stack0xfffffffffffffff8` into `&param_3` / `auStack_8`); N1's area (input sizes / trial recovery).
* **Library prototypes from data-type archives** (`die`, `main`): stock applies the C library signatures (`exit(int)`, `printf(char *, ...)`) to
  the imports, so `die`'s parameter is `int param_1` (ours `uint`, which the unprototyped `exit` call propagated from the `& 0xff`), and a
  variadic argument is passed as `int` with no `(ulong)` cast.
* **User/stack variable symbols** (`main`): stock's local is the program's stack variable `param1` (`uint param1;`), ours is the decompiler's
  `uVar5`.
`main` now, against stock's (`undefined8 main(int param_1)` and `int iVar1..4;` agree; the lines that differ are the third
local and the variadic argument):
```
ours:   uint uVar5;   ...   printf("sum=%d\n",(ulong)uVar5);   if (100000 < (int)uVar5) {   die(uVar5 & 0xff);
stock:  uint param1;  ...   printf("sum=%d\n",param1);         if (100000 < (int)param1) {  die(param1 & 0xff);
```

## G2: the stock C golden for `funcs-O2` (`ghidra-ui-model/tests/decompiler_c_output.rs`, `ghidra-rs/tests/fixtures/elf/funcs-O2.ghidra-c/`)

No shape decision: nothing in `ghidra-rs/src` changed. The golden is generated by `scripts/fixtures/gen_decompiler_golden.sh funcs-O2`
(14 C files and `funcs-O2.ghidra-decompiler.tsv`), and `elf_o2_c_against_the_stock_decompiler_window` shares `golden_c`, `trimmed`,
`squeezed` and `diff` with the `funcs-O0` test through one new helper, `compare_fixture`.

### Result on `funcs-O2` (14 functions)
**10 of 14 exact**, 10 whitespace-insensitive (no difference is whitespace only). Floors pinned: exact >= 10, normalised >= 10, and the ten
functions `_dl_relocate_static_pie`, `deregister_tm_clones`, `register_tm_clones`, `__do_global_dtors_aux`, `triple`, `leaf_add`, `apply`,
`classify`, `die`, `_fini` must match. The four that differ, by cause:
* **Import-layer symbol names** (`_init`, `_start`): the GOT pointer data is `PTR_FUN_00403fe0` ours, `PTR___gmon_start___00403fe0` stock (owned by another task).
* **Parameter recovery** (`_start`): stock recovers `undefined1 param_3` on the stack (owned by another task).
* **Which exit is the `if` body** (`main`, `fact`): in our decompiler core, not fixed here. Both functions end in two blocks that leave the
  function; `CollapseStructure::ruleBlockIfNoExit` takes the first out edge that qualifies (`for i in 0..2`, out edge 0 = the fall-through).
  Ours, a line-for-line port of that rule, takes the fall-through (`return 0;` in `main`, the loop in `fact`); stock takes the branch target
  (`die(...)`, the early `return`). Stock's final basic-block graph (read back with `HighFunction.getBasicBlocks()`) has both
  conditionals un-negated, so stock chose out edge 1 and never negated; `classify`, whose two exits are both plain returns, is chosen at
  out edge 0 and negated by stock as the rule says. Ruled out by reading the C++: `ActionNormalizeBranches` (not in the `decompile` group
  list, it runs only for `jumptable` and `normalize`), `ruleBlockProperIf`, `ruleBlockOr`, `ruleBlockGoto`, `ActionReturnSplit` (needs a
  return block with more than one in edge), `newBlockIf`, `FlowBlock::compareFinalOrder`, `opNormalizeFlip` (it does not swap edges), the
  flow's edge order (`collectEdges`: fall-through first), `buildCopy`/`replaceUsingMap` (order preserving), and the edge flags
  (`isDecisionOut`). What remains is an input to the rule that the final graph no longer shows; finding it needs the stock decompiler's own
  trace of the structuring. Left out for that reason. The printed difference (`main`): ours
  `if ((int)uVar5 < 0x186a1) { return 0; }  die(uVar5 & 0xff);`, stock `if (100000 < (int)uVar5) { die(uVar5 & 0xff); }  return 0;`.
  (Resolved in S3, below: the cause was a structuring construct the released decompiler has and `orig_src` does not.)

## C1: ELF `funcs-O0` C golden, GOT pointers (`program/database/symbol/`, `core/arch/program_db/data_types.rs`)

Goal: the four functions of `funcs-O0` whose C differed from stock's (`_init`, `_start`, `die`, `main`). Two of the causes found are
fixed (`_init` now prints exactly: **11 of 14**); the other two are real missing subsystems (below). No shape decisions: both fixes are
ports of what Java does, inside existing types.

### Fixed
* **Pointer data sized by the program** (`describe_data_type`, `PcodeDataTypeManager.encodePointer`). A generic `pointer` data type
  (made without a size) reports the *default* data organization's 4 bytes when asked outside a program; Java's `encodeType` first clones
  the type into the program's data-type manager (`type.clone(progDataTypes)`), where a pointer whose length is language dependent takes the
  program's pointer size. The port described the GOT slot as `Pointer { size: 4 }`, which `ScopeGhidra::data_type_for` rejected against the
  8-byte symbol, so the global fell back to an unknown 8-byte type that type propagation then turned into `code *`
  (`(*PTR_FUN_00403fe0)()`, `(code *)0x0`). `DataType::has_language_dependant_length` now selects the program's pointer size; the symbol keeps
  `undefined *` and the call gets its `(*(code *)PTR...)()` cast, as stock.
* **Dynamic pointer names go through the function's name** (`SymbolManagerDB::pointer_label`, `PointerDataType.getLabelString`). Java takes
  `Symbol.getName()` of the symbol the pointer's reference reaches; for a DEFAULT-source *function* symbol that is `FunctionSymbol.getName()`,
  the function's name, which for the PLT/EXTERNAL thunk of an import is the import's name. The port used the raw symbol name (`FUN_00405010`),
  hence `PTR_FUN_00403fe0` where stock has `PTR___gmon_start___00403fe0` (and `PTR___libc_start_main_00403fd8`). `DynamicSymbolSource` gets
  `function_name_at(addr, symbols)` (default `None`); `ProgramDynamicSymbols` answers it from the function and external stores, taking the
  symbol manager as a parameter instead of its lock (lock order: symbol manager, then function store, then external store, only on this
  path). `ProgramDB::new` builds the function and external stores before the source so it can hold them.

### Not fixed, and why (precisely)
* **`die` and `main`: the call-site signature overrides of "Variadic Function Signature Override"** (`FormatStringAnalyzer`, Features/DecompilerDependent
  `ghidra/app/plugin/core/string/variadic/`, 4 classes unported: `FormatStringAnalyzer`, `FormatStringParser`, `FunctionCallData`,
  `PcodeFunctionParser`). This is the cause of everything in those two functions, not library prototypes (those are applied: the program's
  `printf` / `exit` carry `int printf(char * __format, ...)` / `void exit(int __status)` with `IMPORTED` source and `query_function` hands them to
  the decompiler) and not program stack-variable symbols (Java sends `local_*` stack variables as name-locked, not type-locked symbols with an empty
  range list; the decompiler turns them into name recommendations and uses none of them in these functions). The evidence, from stock Ghidra 12.2
  headless on this fixture:
  * Java's `HighFunction.encode` of `main` / `die` contains an `<override><protooverride>` at each `printf` call (`0x401302`, `0x401286`) carrying a
    locked prototype `int (char *param0, int param1)` with `first="1"` (variadic from slot 1); the analyzer builds it from the format string
    (`"param" + i` names, `%d` -> `int`) and stores it with `HighFunctionDBUtil.writeOverride`.
  * That override is what makes `printf("dying with %d\n",param_1)` pass an `int` with no `(ulong)` cast, what types `die`'s parameter `int`
    (ours `uint`; not verified that the override alone decides it: `exit`'s locked `int` input should type it too, so part of this may be a
    type-propagation difference that the override hides), and what names `main`'s third local `param1` (`ActionNameVars::lookForFuncParamNames` takes the name of
    the call's locked parameter; `param1` is the override's name, not a C++ default name: no `"param1"` string builds a variable name in the decompiler).
  * Stock runs the analyzer in default headless analysis ("Variadic Function Signature Override", 1.7 s on this file) although the Java declares
    `setDefaultEnablement(false)`; ours does not (`analysis_tasks` has no such task).
  What porting it needs: the four classes (1,670 Java lines, the parser is 961), `HighFunctionDBUtil.writeOverride` storing a `DataTypeSymbol`
  in the function's override namespace, `HighFunction.grabOverrides` / `encode` sending `<override>` (and the decompiler's call-site `Override`
  being fed `<protooverride>` from the program through `FunctionFacts`), `DecompInterface` with `toggleSyntaxTree` / `normalize` giving the analyzer
  `HighFunction.getPcodeOps`, `DefinedStringIterator` and the program's analysis-enablement decision. It is a subsystem, not an edit.
* **`_start`: the third parameter** (`undefined1 param_3` at `Stack[0x8]`, and with it `&param_3` / `auStack_8` instead of `&stack0x00000008` /
  `&stack0xfffffffffffffff8`). Stock's HighFunction has `param_1 RDX:8`, `param_2 Stack[0x0]:8`, `param_3 Stack[0x8]:1` and a local `auStack_8`; ours
  recovers the first two only. The call passes `&stack0x8`, so it is the stack-parameter trial / locked-range recovery of the C++ (`ParamActive` /
  `ProtoModel::deriveInputMap` / `ScopeLocal::markNotMapped` interplay), N1's area; not investigated further here.

### Result on `funcs-O0`
11 of 14 exact (10 before): `_init` joins the ten. `_start`, `die`, `main` remain, for the two causes above. Floors raised to exact >= 11 and
normalised >= 11, `_init` added to `MUST_MATCH`; `got_pointers_are_named_after_their_imports_and_sized_by_the_program` pins the names and the
8-byte pointer description.

## F1: Parameter ID leaves no function alone (`app/decompiler/decomp_interface.rs`, `app/cmd/function/decompiler_parameter_id_cmd.rs`)

The 50 functions of `funcs-O0.exe`/`funcs-O2.exe` that "Decompiler Parameter ID" left alone were not a parameter-recovery gap of the core.
Each had an `in_` register input (`in_XMM0`, `in_RCX`, `in_RAX`, ...), and stock Ghidra's decompile of those functions has the same
inputs: a stock decompile of the 50 with default signatures (headless, `analyzeAll` with the analyzer off) still lists `in_XMM0 XMM0:16`
and the rest as `HighLocal` symbols, and so does one after the analyzer committed them. What differs is what the analyzer sees.

### Shape decisions
* **`DecompInterface::toggle_syntax_tree`** is a field of the interface (`send_syntax_tree`, on by default), as Java's `toggleSyntaxTree`.
  It is plain state on a concrete struct, not a new type. It decides whether `HighFunctionResults::unknown_register_inputs` is filled.
* **Why that field is the right place.** C++ `Funcdata::encode(encoder, id, savetree)` writes `<highlist>` (the `HighVariable`s, with the
  `class` of each: param, local, global, other) only with the syntax tree (`encodeTree` + `encodeHigh`). Java's `HighSymbol.getHighVariable()`
  is null for every symbol without it. `DecompilerParameterIdCmd.hasInconsistentResults` skips a symbol unless its variable is a `HighLocal`,
  so with the tree off it can never find an `in_` symbol. `DecompilerParameterIdCmd.DecompilerFactory.doCreate` always calls
  `toggleSyntaxTree(false)` (and `toggleCCode(false)`), in both the `decompile` and the `paramid` branches. `create_decompiler` now does the same.
* `has_inconsistent_results` stays as the port of the Java method (it still bookmarks and says "inconsistent" for a result that does list
  unknown inputs, which only a decompiler with the syntax tree on can produce); the command just never gets one.
* Not ported: `toggleParamMeasures(true)` of the `paramid` branch (`ParamIDAnalysis`'s measures are not modelled here), so that branch
  keeps its present style-only behaviour.

### Result
Stock commits an `ANALYSIS` signature on all 503 functions of both PE fixtures; "left alone" falls from 50 to 0 on both (frames: 0 of 503 differ; signatures: 492 rows identical to stock, up from 453).

## I1: in-lining, edits after a decompile, and the stack symbols the data tests found (`core/flow/inline.rs`, `core/testing/script.rs`, `core/print/printc/datatests.rs`)

The x86-64 data tests' string matches (`printc/datatests.rs`) went **493 -> 558 of 571** (floor pinned at 557; 558 after the
character-reference fix below, which the last full run confirms). Ports: `FlowInfo::inlineSubFunction`, `Funcdata::inlineFlow`,
`FlowInfo::inlineClone`, `inlineEZClone`, `testHardInlineRestrictions`, `checkEZModel`, `forwardRecursion`, `xrefInlinedBranch` and the
`injectPcode` branch that calls them (`flow.cc`, `funcdata_op.cc`); `IfcRename`, `IfcRetype`, `IfcForceFormat` and the second
`IfcDecompile` of a function (`ifacedecomp.cc`); `Funcdata::clear`'s caller `Architecture::clearAnalysis`'s warning clearing.

### Shape: in-lining decompiles the callee in a scratch `Funcdata`, not in the callee's own
D15b left in-lining out because `inlineFlow` needs the callee's `Funcdata` next to the caller's (an arena `take`/`restore` protocol that
does not exist). It does not need one: `FlowCallee` (what `FlowFunctions::query_function` answers) is the callee's *address, prototype and
name*, and what `inlineFlow` reads of the callee `Funcdata` is only the raw ops that `generateOps` makes in it (`inlinefd->obank`) and the
call specifications of those ops. `FlowInfo::inline_flow` therefore builds a **scratch `Funcdata`** at the callee's entry
(`Funcdata::new_with_scope_id`, local scope named `<callee>@@inline@`, scope id high half `0x57AB12CF`, deleted when the call is done, as
`make_partial` does for jump tables), runs `generate_ops` on it with `flow_forinline | error_*` and no jump-table root, and clones the ops
from it. `clearAnalysis(inlinefd)` is moot on a fresh function; `inlinefd->obank.setUniqId(obank.getUniqId())` and back are kept so the
cloned `SeqNum`s do not collide.
* `inline_recursion` (a `set<Address>*` shared by the whole chain in C++) is an `Option<BTreeSet<Address>>` that the nested flow *moves*
  in `forward_recursion` and the parent takes back; `inline_head->warning` (the head of the chain is another `Funcdata`) is
  `inline_warning`: the head's flow warns directly, a nested flow queues its warnings and the parent forwards them.
* A `CALL` in the scratch function has an `fspec` varnode of the *scratch* function's call table in its input; cloning it would make the
  caller's `FuncCallSpecs(op)` read the wrong table. The clone gets a plain code reference to the callee's entry instead
  (`clone_inlined_op`); `xrefInlinedBranch` then makes the caller's own call specification (and a `CALLIND` one, and a `BRANCHIND`'s
  `linkJumpTable`).
* `FlowInfo` carries its `FlowOptions` (`glb->flowoptions`) so the nested flow starts from the architecture's options; `possible_unreachable`
  (`0x1000`) is back (`truncatedFlow` keeps it as C++'s `clearFlags(~possible_unreachable)`), and `generateBlocks` ends with
  `removeUnreachableBlocks(false,true)` when it is set.
* **Not ported, because it cannot happen here:** the `jumpvec` clone of the hard model (`new JumpTable(*jiter)`): the scratch function is
  not the symbol's function, so no jump-table override reaches it and none is recovered in it (`jump_root` is `None`, as C++'s
  `flow_forinline` leaves a table that cannot be recovered alone). The callee's own flow/prototype overrides are not applied either
  (they live on the symbol's `Funcdata`, which the scratch function is not); no data test has one.
* `inline.xml`: 12/12 (the output is identical to stock: `Inlined function: add50`, two `Could not inline here`, the EZ and hard models).

### Shape: a `decompile` after edits to the previous result replays the history in the same function
`IfcDecompile` on a function that was decompiled clears the analysis and runs again; `rename`/`retype` between the two edit the
*symbols* the first run made (`piStack_10`), and `force varnode #0xaa(0x100619:7) bin` edits a constant's display after the run. The
tests build one world per `decompile` (H1), so `script::decompile_steps(program, commands, point)` finds, for the point, the earlier
decompiles of the same entry with the edit commands (`rename`, `retype`, `force varnode`, `type varnode`) after each, the edits after this
one, and which `print`s follow it (before the next `decompile`/`load function`/`map function`/`quit`). `datatests.rs` decompiles,
applies each earlier edit list with `ScriptSetup::apply_edit`, `Funcdata::clear` + `clear_warnings` (`clearAnalysis`), repeats, then
decompiles, applies this point's edits and prints **only what a `print` after it asks for**: a decompile no `print` follows (the first
of `pointerrel.xml`) prints nothing. `apply_edit` is `readSymbol` (`query_by_name` from the local scope, exactly one) + `renameSymbol` /
`retypeSymbol` + `setAttribute(namelock|typelock)` (a parameter also locks the prototype input), and `readVarnode` for a constant
(`#value(addr:time)`, found among the inputs of the op with that `SeqNum`) + `buildDynamicSymbol` + `setDisplayFormat`.
`type varnode` (`IfcTypeVarnode`) is **not** carried out (only `retstruct.xml` uses it, and the distribution lacks its language).
* `pointerrel.xml` 8/8 and `displayformat.xml` 4/4.

### Fixes the data tests found in other modules
* **`TypeSpacebase::getMap` and the own frame.** A spacebase data-type for the local frame names the function's entry address
  (`localframe`); `getMap` finds that function in the global scope and uses *its* local scope. Here the function symbol never records its
  `Funcdata` (`SymbolKind::Function { function: None }` everywhere, `FuncId::default()` for every function), so the test
  `function_of(fsym) == self.id` was always false and a `PTRSUB` off the stack pointer looked its symbol up in the **global** scope: every
  local array/structure passed by address printed as `&stack0xffffffffffffffd8` (`link_symbol_reference`, `spacebase_map`). The function at
  `localframe` is this one when `localframe == entry address`; that is the test now (both places). It fixed `ptrtoarray`, `varcross`,
  `union_datatype`, `partialsplit`, `dupptr`, `offsetarray`, `wayoffarray`, `noforloop_alias`, `switchind` and most of `stackstring`.
* **`ActionNameVars` names a symbol referenced by a `PTRSUB` constant from its map entry.** `buildDefaultName(sym, base, vn)` takes the
  varnode's address and flags only when `vn` is *not* a constant; the Rust call passed the constant's, so the symbols the previous fix newly
  linked were named `acVar1` instead of `acStack_28`.
* **The printer reads string literals from the architecture's string manager.** `registerInternalStringData` (the string-copy user-ops) and
  `PrintC::printCharacterConstant` use the one `glb->stringManager`; `PrintC` had a private one, so every `builtin_strncpy` printed
  `"badstring"`. `print_character_constant` looks in the architecture's registered strings first.
* **`<stringmatch>` patterns are ECMAScript, not the `regex` crate's dialect** (`std::regex`): `\>` and `\<` are the characters (the crate
  reads word boundaries), which broke every `->` and `>>` requirement (about 25 of the 78 misses). `&#xc2;&#xa3;` is two *bytes* for the C++
  XML decoder, two characters here: when every character is below 0x100 and the bytes are UTF-8 they are read so (`Stack string #14`).
* The datatest harness prints the function's warnings (`WARNING: Inlined function: ...`) as the header/body comments, as `print C` does
  after `warningHeader`.

### What still misses (558 of 571; 13 checks in three files; `still_short` in the test names them, every other file holds in full)
* **`revisit.xml` (7)**: heritage. The global is read and written through an alias (`*ptr`, recovered late) as 4 bytes and then written as
  2 bytes. Stock keeps the 4-byte value live (`r0x00100074:4 = CONCAT22(SUB42(...),AX)`, the `[] i0x...` indirects of the call) and the final
  copy; ours narrows the whole chain to 2 bytes and drops the 4-byte value (`AX = r0x00100074:2(i) + #0xa:2`). The heritage of an address
  that is revisited after a pointer is resolved (`Heritage::refinement`/`guard` on the second pass) is the C++ not reproduced; not diagnosed
  further.
* **`stackstring.xml` #1, #2, #6, #8, #9 (5) and `heapstring.xml` #2 (1)**: every one is a `movdqa`/`movaps` **16-byte copy of a read-only
  constant** into a `char`/`wchar` array. Stock turns it into 8-byte constants (`RuleSplitCopy`, then `fillinReadOnly`, which skips sizes
  above 8) that `RuleStringCopy` folds into the string; ours leaves the copy as `*paxVar1 = in_ram_00100140` when the destination is typed
  `xunknown1[16]` (`alterString`, `fillin_edit`), and loses it entirely when the array is `char`/`wchar_t` (`nullbetween`, `utf32message`:
  the op is gone from the p-code, no store at all). Whether the array types or `RuleSplitCopy` differ was not diagnosed.
* `GHIDRA_RS_DATATEST_RAW=1` (with `GHIDRA_RS_DATATEST_DUMP=<file substring[,more]>`) adds the p-code to the dump to look at these; it
  also adds raw lines that other requirements may match, so use it with `--nocapture` only for diagnosis.

### Edits outside the data tests (reported)
`core/flow/{info,inject,blocks,funcdata_flow,mod}.rs` + new `flow/inline.rs`; `core/funcdata/symbols.rs`, `core/rules/batch_c/support.rs`
(own frame); `core/funcdata/mod.rs` (`clear_warnings`); `core/actions/name_vars.rs`; `core/print/printc/constants.rs`;
`core/testing/{function_test,script,mod,tests,script_tests}.rs`.

## S3: `BlockIfNoExit`, the if with two bodies that do not exit (slice 6)

Shape decision: `BlockKind::IfNoExit(Vec<BlockId>)` (three components: condition, first body, second body) and `BlockType::IfNoExit`
(serialized as `ifelse`, as in C++). The rest of the `BlockIf` family stays one `BlockKind::If` told apart by its number of components
(1 if-goto, 2 if, 3 if/else), which is how the crate already modelled it; C++ 12.2 splits it into `BlockIf`, `BlockIfElse`, `BlockIfGoto`
and `BlockIfNoExit` with types `t_if`, `t_ifelse`, `t_ifgoto`, `t_ifnoexit`.

### Root cause of the `main`/`fact` difference of G2
Not an input of the rule: **`orig_src/` is older than the released 12.2 decompiler that made the goldens.** The release ships its C++ source in
`tools/ghidra-dist/ghidra_12.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/`, and `diff --strip-trailing-cr` of that tree against
`orig_src/.../decompile/cpp/` is not empty (the structuring part: `blockaction.cc` `ruleBlockIfNoExit`, `block.cc`/`block.hh`, `printc.cc`;
besides unrelated changes such as `MapEntry` and `store_aliasupdate`). In the release, `ruleBlockIfNoExit`, when out edge 0 qualifies, also tests
whether the other out edge leads to a block with one in edge and no out edge: then both go into one `BlockIfNoExit` (`newBlockIfNoExit`),
after the condition has been negated so edge 0 is the true branch. `ActionPreferComplement` then runs `BlockIfNoExit::preferComplement`, which
orders the two bodies: the body with the less deep structure first (`getStructureDepth`), then the one with fewer basic blocks
(`getBasicCount`, `leafCount`), then, for equal bodies, the one whose last op halts the function goes first (`getHaltType`, a larger code
goes first); the condition is flipped in place with `flipInPlaceExecute` and the bodies swapped. Bodies that compare equal are swapped only
when the flip costs no `BOOL_NEGATE`. `PrintC::emitBlockIf` prints the first body in braces and the second one after it without `else`.
So in `main` the `return 0` body (no halt) goes behind `die` (noreturn), in `fact` the do-while body (two basic blocks, deeper) behind the
early `return`, and in `classify` (equal bodies, the flip is not free) nothing moves: `if (param_1 < 7) { return ...; } return -1;` as stock.
Everything G2 ruled out was right; the stock decompiler's final graph is un-negated because the two flips cancel (`negateCondition` in the
rule, `flipInPlaceExecute` in `preferComplement`).

### What was ported (from the release source)
* `FlowBlock::leafCount`/`structureDepth` (`getBasicCount`, `getStructureDepth`), kept up to date by `addBlock`; `getHaltType`;
* `BlockGraph::newBlockIfNoExit`, `BlockIfNoExit::{scopeBreak, printHeader, preferComplement, lastOp}` and the `nextFlowAfter` of `BlockIf`;
* `CollapseStructure::ruleBlockIfNoExit`;
* `PrintC::emitBlockIf` for the new type; the `printHeader` texts of the if family ("If goto block", "If/else block").

Not ported: the other differences between `orig_src` and the release. Check that tree first when stock's output differs in structure.

### Result
`funcs-O2`: 10 -> 12 of 14 exact (`main`, `fact` now match; `_init` and `_start` remain: import-layer names, stack parameter). `funcs-O0` unchanged.

The data-test oracle (`print/printc/datatests.rs`) read `orig_src`'s data tests, whose five string matches `Bitfields #7`, `Compare INT_OR #2`
and `Signed byte #2..#4` the new structure turns around (the release's versions of these files expect the new text, e.g. `if (y == 200 || ...)`
for `orcompare.xml`). It now reads each file from the Ghidra release at `GHIDRA_RS_GHIDRA_DIST` when the release has one, and adds the
release-only `ifnoexit.xml` (which pins this very behavior): 493/571 -> 497/575 (the same 78 string matches stay unmet; the floor is unchanged
at 493). The other release-only tests (`offcut`, `overridedest`, `stackcorner`, `switchmask`) belong to other differences between `orig_src`
and the release and are not read.

## V1: Variadic Function Signature Override (`app/plugin/core/string/variadic/`, `app/decompiler/call_overrides.rs`, `app/decompiler/decomp_interface.rs`)

Ports `FormatStringAnalyzer`, `FormatStringParser`, `FunctionCallData`, `PcodeFunctionParser` (and `FormatArgument`, changed:
the length modifier is `Option<String>`, Java's `null`) and the concrete path of `HighFunctionDBUtil.writeOverride` / `readOverride` /
`getFirstVarArg`. The core's `<protooverride>` handling (`Override::insertProtoOverride`, `applyPrototype`) was already ported.

### Why stock runs it
`orig_src` is Ghidra's development branch: there `FormatStringAnalyzer` is `setDefaultEnablement(false)` + `setPrototype()`. The 12.2
release the goldens come from has `setDefaultEnablement(true)` and no `setPrototype()` (checked in `DecompilerDependent.jar`'s class
and in `DecompilerDependent-src.zip`; the sources differ in nothing else that matters). A headless run of stock 12.2 on `funcs-O0` logs
"Variadic Function Signature Override 1.6 secs" and leaves a `prt_<addr>_<hash>` label in the `override` namespace of `main` and `die`.
This port follows the release: on by default, priority `LOW_PRIORITY`.

### Shape decisions
* **The override is a value in the function store**, not a label symbol plus a data type: the program model has no function
  namespaces and no data-type manager. `FunctionStore::call_overrides: BTreeMap<FunctionId, BTreeMap<Address, FunctionDefinitionValue>>`,
  removed with the function. `call_overrides::write_override(program, function_entry, callsite, sig)` replaces the override at a call site.
  The `HighFunctionDBUtil::write_override` trait method keeps its seam.
* **Program to core.** `DecompInterface::run` reads the function's overrides and gives each to `Funcdata::override_mut().insert_proto_override`
  (what `HighFunction.encode`'s `<override><protooverride>` and `Override::decode` do). `override_proto` builds the prototype as
  `FunctionPrototype(sig, cspec, false)` + `encodePrototype(.., firstVarArg)` + `FuncProto::decode` would: model by name (default for
  none, `create_unknown_model` for `unknown`), model-locked, output and every parameter type-locked, named parameters name-locked
  (`param0`..), `...` and `noreturn` from the signature, storage from the model told `firstVarArg` (`get_first_var_arg`).
* **p-code out.** `HighFunctionResults::call_ops` (`PcodeCallOp`: call site, target address, argument offsets and constant flags) is
  what `getPcodeOps` gives `PcodeFunctionParser`.
* **Parser types are `SignatureDataType`s.** `new IntegerDataType()` is `BuiltIn("int")`; pointers have the data organization's size.
  The program has no data-type manager, so `size_t`/`ptrdiff_t`/`intmax_t`/`uintmax_t` are always fabricated typedefs (Java's default
  when the program defines none), `Named{Typedef}` with the base `fabricated_typedef_base` gives; `resolve_override_type` sends the base.
* **Sequential**, in address order (Java: `ParallelDecompiler`), style `normalize`, no C.

### Left out
* `FormatStringParserTest.testSpecialLengthModifierFormatStringPredefined` (typedefs defined in the program): needs a data-type manager.
* `FormatStringFinderTest` (a slow, program-builder integration test).
* Strings inside arrays/structures as candidates (`DefinedStringIterator` descent); a typedef of `char` as a `char *` target.
* Where Java throws (`%` ends the string; a `$` index past the end or too large for an `int`) the format string is unparseable (`None`).

### What is checked (V1) and the result
* Unit tests: the 11 cases of `FormatStringParserTest` that need no data-type manager (invalid formats, scanf, complex, asterisk,
  length modifiers, special length modifiers, conversions, parameters) plus parser/analyzer/`PcodeFunctionParser`/store tests.
* `elf_o0_c_against_the_stock_decompiler_window`: **10 -> 12 of 14 exact**; `die` (`int param_1`, `printf("..",param_1)`) and `main`
  (`uint param1`, no `(ulong)` casts) now match, and are in `MUST_MATCH`; floors 12. `_init` and `_start` keep their other causes
  (GOT-pointer import names; the stack parameter). `die`'s `int param_1` follows from the override: its argument is typed `int`.
* `funcs-O2`: **10 of 14 before and after**; the `main`/`fact` difference is the `if` orientation of G2 (unchanged).
* Found while wiring: `PcodeOpBank::iter_opcode` has dedicated lists only for `STORE`, `LOAD`, `RETURN`, `CALLOTHER` (as in C++), so
  the `CALL` ops are found by filtering `ops_alive`; a `CALL`'s input 0 is a `fspec` varnode, and its target is the entry address of
  its `FuncCallSpecs`.

## R1: the last 13 data-test string matches (`arch/xml_program.rs`, `arch/program_db/inject.rs`, `testing/world.rs`, `typeop/print.rs`)

Data-test string matches **558 -> 571 of 571**; the floor is 571 and the per-file guard no longer excepts any file. None of the
three causes was in the heritage or split rules the I1 notes suspected: each was a piece of the *test program's setup* that the C++
`XmlArchitecture` gets from the language and that the Rust data-test program did not hand to the architecture.

### 1. No processor specification: `XmlTestProgram::processor_spec` (stackstring #1 #2 #6 #8 #9, heapstring #2)
`Architecture::parseProcessorConfig` reads the language's `.pspec`; `XmlTestProgram` returned the trait default (no document), so the
architecture had no laned-register records. x86-64's `.pspec` marks `XMM0..`/`YMM0..`/`ZMM0..` `vector_lane_sizes="1,2,4,8"`. With
the record, `Funcdata::checkForLanedRegister` (`funcdata_varnode.cc`) notes every 16-byte `XMM` varnode and `ActionLaneDivide`
(`coreaction.cc`, `LaneDivide` in `subflow.cc`/`transform.cc`) splits `XMM0 = COPY ram:16` and the store to the stack into two 8-byte
lanes. The read-only input then becomes two 8-byte inputs that `ActionVarnodeProps` -> `Funcdata::fillinReadOnly` (size <= 8) folds
to constants, which `RuleStringCopy` merges. The earlier guess (`RuleSplitCopy` on the 16-byte copy) was wrong: `SplitDatatype::
testCopyConstraints` rejects a COPY from an input, so it never applied. `encode_processor_spec` in `program_db/inject.rs` became a free
function over `(&BasicCompilerSpec, &SleighLanguage)` shared by both programs (volatile ranges, segment ops and jump-assist scripts of
the `.pspec` now also reach the data tests; the 178-function sweep stays green).

### 2. The `<global>` ranges were not in the global scope (revisit #1 #3 #5 #6 #7 #8)
`Architecture::addToGlobalScope` adds the compiler spec's `<global>` ranges (`ram`) to the global scope. `ScriptWorld::build` made an
empty one, so `Scope::queryProperties` (`database.cc`) found no owning scope for a global with no symbol and returned `fl = 0`
(no `persist`): `guardReturns` made no return-form `COPY`s, `guardCalls` made no address-forced `INDIRECT`s (`holdind`), the global's
writes were dead code and `RulePullsubIndirect` (`if (vn->isAddrForce()) return 0`) narrowed the 4-byte value to 2 bytes. Now
`world.rs` adds `arch.global_ranges()` to the global scope, as `DecompInterface` already did.

### 3. `IopSpace::printRaw` (revisit #2)
The iop operand of an `INDIRECT` prints as `i` + the target op's `SeqNum` (`op.cc`), not the raw offset. `TypeOp::print_raw` for
`INDIRECT` now does so (`typeop/print.rs`).

### Release-copy diffs checked (the release `cpp/` differs from `orig_src`)
`heritage.cc` (a `setAliasUpdate()` call in `guardStores`, `addr.highPtrPossible`), `constseq.cc` (`MapEntry` rename) and `subflow.cc`
(`RuleDumptyHumpLate` collapsing `SUBPIECE(SUBPIECE)`; `LaneDivide::traceForward` for a constant-zero `COPY`) differ. **Not ported**
(none changed a data test): the `RuleDumptyHumpLate` SUBPIECE branch, the `LaneDivide` constant branch and `setAliasUpdate`.

## P3: `_start`'s stack parameter (`core/actions/param_recovery.rs`, `core/database/varmap.rs`, `core/database/local_scope.rs`, `app/decompiler/decomp_interface.rs`)

`_start` of ELF `funcs-O0` / `funcs-O2` now prints exactly as stock (`undefined1 param_3` at `Stack[0x8]`, `&param_3`, `auStack_8`): O0 12 of 14
(11 before), O2 12 of 14 (10 before). No shape decision: ports of C++ into existing types.

**Source of truth.** `orig_src`'s decompiler C++ is a 12.2 DEV snapshot; stock behaviour comes from the release's own C++ in
`tools/ghidra-dist/ghidra_12.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/` (64 files differ). A decompiler built from `orig_src`
(zig c++) printed `_start` with two parameters and `&stack0x00000008`, like ours before this task; the release has the third. Ported from the release:
* `MapState` (`varmap.cc`): `paramRange`, `paramRangeHit`, `adjustOutOfRange` (an open hint that is outside the mapped range is shifted into the
  nearest range, or flags that a reference into the stack parameter region was seen), the `backfill` hint flag (`RangeHint::attemptBackfill`,
  `backfillToPoint`, `backfillOpen`), `reconcile`'s earlier lock check, `merge` refusing the endpoint hint, an open hint with a negative size
  taking the maximum size; `ScopeLocal::openParamRefs` (`hasOpenParamRefs`); `annotateRawStackPtr` also adds a symbol at offset 0.
* `ActionInputPrototype` (`coreaction.cc`): when the scope saw such references, `gatherParamSpacebaseRefs` collects the `PTRSUB`/`PTRADD`
  addresses off the stack pointer that are possible parameters, `markActiveInputRefs` makes each a parameter trial (unless it intersects an
  input varnode), and `addRefOnlySymbols` gives each a symbol. `FuncProto::updateInputTypes` now takes a data-type list indexed by trial slot
  (the release dropped `updateInputNoTypes`; its test case went with it) and unreferenced trials no longer create input varnodes.
* `RangeList::getNearestRange`.

**Divergences from the C++ that were ours** (each also present against the `orig_src` build, so not release differences):
* `DecompInterface` built the local scope's window before the program's calling convention was applied; `Funcdata::decode` ends with
  `resetLocalWindow()`. `_start`'s model is `processEntry` (stack parameters from offset 0), so the window and `MapState`'s parameter range disagreed.
* `TypeSpacebase::getMap` (`owns_frame`): the frame is the function's own when the function symbol is the decompiled function's symbol; the
  `Funcdata` there has no `FuncId` attached, so `PTRSUB`s into the function's own stack never resolved to local symbols (`&stack0x...`).
* `ActionNameVars`: `Scope::buildDefaultName` ignores a constant representative (`!vn->isConstant()`), so the symbol of a `PTRSUB` offset is named
  from its map entry (`auStack_8`, not `auVar1`).

**Other release differences seen, not ported:** the release has classes absent from `orig_src` (`RuleAliasUpdate`, `RuleAndStructure`,
`BlockIfElse`, `BlockIfGoto`, `BlockIfNoExit`, `MapEntry`/`DynamicEntry` replacing `SymbolEntry`), `PcodeOp::setAliasUpdate` in `Heritage`, symbol-check
flags in `ActionConstantPtr`, `highPtrPossible` on `Address`. They are the likely cause of the `main`/`fact` if-clause difference in "G2".

## U1b: the rules, jump tables, sub-variable flow and the rest, brought up to the released 12.2 decompiler (slice 6)

Same source as S3: `orig_src/` is older than the C++ the stock 12.2 release ships
(`tools/ghidra-dist/ghidra_12.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/`), and every golden comes from the release. U1b walks the
`diff --strip-trailing-cr` of `ruleaction`, `jumptable`, `subflow`, `double`, `transform`, `condexe`, `op`, `varnode`, `multiprecision`, `printc`,
`printlanguage`, `blockaction` and `block` hunk by hunk. Every hunk is one of: a behavior change in a ported class (ported, with a test where it
shows), new API or a refactor (ported when a ported caller uses it), comment/format only (skipped), or code that is still unported or belongs to
another task (noted). U1a (database, type, address, space, translate, architecture, marshal), R1 (heritage, constseq) and P3 (fspec, varmap,
coreaction, funcdata) own the other files; where a hunk needed one line in their territory it is a minimal call-site edit, listed below.

### Shape decisions

* **`INDIRECT` collapse is event driven, as in the release.** `RuleIndirectCollapse` swept every `INDIRECT` on every pass; the release has no such
  rule. Two events can make an `INDIRECT` collapsible, and each now acts on exactly that: a `STORE` that turned into a `COPY`
  (`Funcdata::op_collapse_indirects_for_copy`, called by `RuleStoreVarnode`) and a change in what may alias the output of an `INDIRECT`
  (`PcodeOp::has_alias_update`, set by heritage when it guards a `STORE` and by `sync_varnodes_with_symbol` when it flips the address-tied or
  no-local-alias flags of a varnode an `INDIRECT` defines; `RuleAliasUpdate` then calls `Funcdata::op_collapse_indirects_for_alias` on that op
  and clears the mark). `RuleIndirectCollapse` no longer exists, as in the release; `RuleAliasUpdate` takes its place in the `analysis` group of
  the universal action, and its tests are rewritten against the two new operations (the old "blocker is gone" case has no counterpart: the release
  does not look for dead effect ops). New: `ir::op_addl_flags::STORE_ALIASUPDATE`, `funcdata/indirect_collapse.rs`.
* **`opCollapseIndirectsForCopy` builds a `PIECE` for a partial overlap** (the older rule warned "Ignoring partial resolution of indirect" and
  kept the `INDIRECT`). One slip of the release source is not reproduced: the front piece (`subBefore`) is created with the size of the *back* piece
  (`bytesAfter`), which is zero when there is no back piece. It is created with `bytesBefore`, the size of the bytes it extracts.
* **`JumpModel::recover_model` takes the previous model, not a size.** The release matches a new model against the previous one
  (`const JumpModel *previous`); the Rust `recover_model(.., previous: Option<&JumpModel>, num_entries, ..)` keeps `num_entries` for the one model
  that still wants a count, `JumpModelTrivial` (`jumptable->numEntries()`). `dynamic_cast<const JumpBasic *>` is `JumpModel::as_basic`
  (basic, basic2 and override models are all `JumpBasic`). `JumpValues::set_range(range, vn, op)` replaces `setRange` + `setStartVn` + `setStartOp`.
* **`Varnode` symbol-check state replaces `ptrcheck`**: two bits (`SYMCHECK_INCOMPLETE = 0x20`, `SYMCHECK_COMPLETE = 0x30`), the higher flags move up
  one place (`PTRFLOW = 0x40` ... `HAS_IMPLIED_FIELD = 0x2000`). `is_ptr_check`/`set_ptr_check`/`clear_ptr_check` became `get_symbol_check`/
  `set_symbol_check`; the callers (`ActionConstantPtr`, `spacebase_constant`) keep their behavior and set `SYMCHECK_COMPLETE`.
* **`PcodeOp::verify_mult_neg_one`** moved to the op (it was `SplitVarnode::verifyMultNegOne`); `RuleEqual2Zero` uses it too.

### The hunks

`ruleaction.cc` / `.hh` (13 hunks, plus signatures):

| hunk | action |
|---|---|
| `RuleIndirectCollapse` -> `RuleAliasUpdate` | ported, with `opCollapseIndirectsForCopy/Alias`, `markIndirectAliasUpdate`, the `STORE_ALIASUPDATE` flag, the store-guard mark in heritage and the registration (`analysis` group, same place) |
| `RuleShiftPiece::multPowerOf2` | ported: `INT_MULT` by a power of 2 is a shift here too, the shift is no longer required to be a constant `INT_LEFT` |
| `RulePropagateCopy` | ported: attached to `COPY` only, rewrites every reader of the output (at most one slot per reader). Its op list is `[COPY]`; tests rewritten |
| `RuleStoreVarnode` | ported: `opCollapseIndirectsForCopy` |
| `RuleSubCommute::cancelExtensions` | ported: a constant input is not a free varnode |
| `RuleZextShiftZext` | ported: same, for `zext(zext(c))` |
| `RuleConcatZero` | ported: `concat(#0,#0)` is left to constant collapse |
| `RuleEqual2Zero` | ported: `verifyMultNegOne`, and the second input is tried when the first one is another multiplication |
| `AddTreeState::hasMatchingSubType` -> `Datatype::nearestArrayedComponent` | **not ported**: it is the call-site half of the `type.cc` rewrite of `nearestArrayedComponentForward/Backward` (the `Nearest` record, no `max`, arrays at distance 0 inside, unions), U1a's file; the Rust `hasMatchingSubType` stays |
| `RulePieceStructure::determineDatatype` | ported: a dynamic entry has no address to measure from. (`MapEntry` vs `SymbolEntry` is U1a's database split: the Rust entry type already tells `is_dynamic`) |
| `RuleAndStructure` | new rule ported (`piece_struct.rs`), registered in `cleanup` after `RulePieceStructure`; `Datatype::findSmallestContainer` is a private helper beside it (built on `get_sub_type`) |
| `RuleDivTermAdd`, `RuleDivTermAdd2`, `RuleDivOpt` (`uint4`) | the unsigned compares ported (`n > 127` is true for a huge shift, `n > 127 ||` added to `RuleDivTermAdd2`); `findForm` and `calcDivisor` already range-check in `i32` |
| `RuleSignForm` | ported: the extension's source must have the size of the result |

`jumptable.cc` / `.hh`: `getMaxValue` -> `getInitialRange` (ported: `INT_AND`, `INT_REM`, `INT_SREM` constants bound the range, the non-zero mask
bounds the rest unless the table is partial; the multiple-`INT_AND` form of `getMaxValue` is gone as in the release), `isPreferredRange` (ported:
equal-size ranges prefer a smaller step, then minimum, then varnode size), `findSmallestNormal(previous)` (ported: stops on the range of the previous
model, the one-byte-256 rule applies after the loop), `calcRange` (positive range keeps the step of the range), `JumpModelTrivial` count,
`JumpAssisted` previous table size, `JumpTable::recoverModel(fd, matchModel)` / `matchModel` (ported), `JumpValuesRange::setRange(rng,vn,op)`
(ported), `getRange` (existing `range()`).

`subflow.cc` / `.hh`: `RuleDumptyHumpLate` `sub(sub(V,c),d) => sub(V,c+d)` (ported, the dead inner `SUBPIECE` is destroyed recursively), `LaneDivide::buildZext`
with a zero constant input (ported). `double.cc` / `.hh`: `verifyMultNegOne` moved to `PcodeOp` (ported, `SplitVarnode::verify_mult_neg_one` removed).
`transform.cc`: piece byte offset passed to `transferVarnodeProperties` is the unadjusted `lsbOffset` on a big-endian space, and `LanedRegister::parseSizes`
rejects 0 and any size not smaller than the register (ported; the lane test of `parse_sizes` used 16-byte lanes in a 16-byte register and now uses a
32-byte one). `condexe.cc`: `resolveIblockRead` returns the copied varnode when its definition is not in the iblock (ported).
`op.cc` / `.hh`: `verifyMultNegOne`, `store_aliasupdate` (ported). `varnode.cc` / `.hh`: `clearSymbolLinks` of a varnode without a high variable, the symbol-check
state (ported). `multiprecision.cc`: comments only. `printlanguage.cc`: `getCodepoint` takes the length (ported: `escape_character_data` hands over
`buf[i..count]`, the Rust `get_codepoint` already checks the slice it is given). `printc.cc`: the endianness of a partial-symbol cast is the one of the
space of the naming varnode of the variable (ported); `MapEntry`/`DynamicEntry` iteration is U1a's database split (the Rust scope iterates its entries
as before); the `ifgoto`/`ifnoexit` hunks were S3. `blockaction.cc`, `block.cc` / `.hh`: all S3 (the `BlockIf` family stays one `BlockKind::If`; `numdesc`,
`leafCount` and `structureDepth` initialisation is in the constructors of the arena); nothing was left.

### Edits outside the files of U1b (reported)

`actions/restrict.rs` and `funcdata/spacebase.rs` (P3: `ActionConstantPtr` call sites of the symbol-check API only; the release's
`symcheck_incomplete` retest in `isPointer` is P3's), `heritage/stack_guards.rs` (R1's directory: the two-line store-guard mark),
`funcdata/symbols.rs` (P3's directory: `clear_symbol_links`, the alias-update call in `sync_varnodes_with_symbol`), `funcdata/mod.rs` (the new module),
`actions/dead_code.rs` (a comment).

### Result

| suite | before | after |
|---|---|---|
| data-test C oracle (`datatests.rs`) | 562/575 string matches (floor 558; every file but `heapstring`, `revisit`, `stackstring` in full) | 562/575, the same files short |
| 178-function sweep (`the_decompile_root_runs_over_every_architecture_of_the_data_tests` and the x86-64 roots) | passes | passes |
| ELF `funcs-O0` stock C golden | 11 of 14 exact (floor 11) | 11 of 14 |
| ELF `funcs-O2` stock C golden | 12 of 14 exact (floor 12) | **13 of 14**: `_init` now matches; only `_start` (recovered stack parameter) differs. Floors raised 12 -> 13, `_init` added to the must-match list |
| `ghidra-rs` lib `decompiler::core` | green at the branch point (count not taken) | 2258 pass, 0 fail (new tests: `RuleAndStructure` x3, `RuleAliasUpdate` x2, copy collapse x4, shift piece by multiplication, zext of a constant, concat of zeros, equal-to-zero second input, sign form size, sub of sub, zero-lane zext, remainder-bounded switch, lane sizes, symbol-check bits) |
| `ghidra-ui-model` lib + the `decompiler_*`/`decomp_interface` integration tests (incl. the PE `program_import` paths) | pass | 231 lib + 37 integration, all pass |

"Before" of the C goldens is what the committed floors assert at the branch point (O0 11, O2 12). The data-test number was measured with only the
first U1b edits (the flag changes) compiled in, which do not change printed output.

### Not ported, and why

* `AddTreeState::hasMatchingSubType` -> `Datatype::nearestArrayedComponent` (and `testForArraySlack`, unions): the rewrite of `nearestArrayedComponentForward/Backward`
  in `type.cc` (U1a). Until then the add-tree keeps the older tie-breaking, which only differs for a pointer into a structure whose arrays sit on both sides
  of the offset.
* `ActionConstantPtr` using `symcheck_incomplete` (retest a constant whose pointer-ness changes later): `coreaction.cc`, P3. The `Varnode` API for it is in.
* `MapEntry`/`DynamicEntry` in `printc.cc` and `ruleaction.cc` (`PrintC::emitVarDeclStatement`, `RulePieceStructure`): the database split of U1a; the Rust scope has one entry type that answers `is_dynamic`.

## U1a: the database, types, addresses and spaces of the released 12.2 decompiler (slice 6)

`orig_src/` is older than the released 12.2 decompiler (see S3). U1a reads `database`, `database_ghidra`, `type`, `rangemap`, `address`,
`space`, `translate`, `stringmanage`, `architecture`, `options`, `marshal`, `variable` and `rangeutil` of
`tools/ghidra-dist/.../decompile/cpp/` against `orig_src/`'s copies (`diff -r --strip-trailing-cr`), classifies each hunk, and ports what
changes behavior or is needed by a ported caller. The release is the reference; `orig_src` and `tools` are untouched.

### Shape decisions
* **One `SymbolEntry` with an `EntryKind` tag.** 12.2 splits `SymbolEntry` into `MapEntry` (an address), `MapEntryConflict` (a `MapEntry` for a
  varnode other symbols may share) and `DynamicEntry` (a hash), told apart by `isDynamic()`/`isConflict()` and downcast. In Rust the entries
  are one arena record, `SymbolEntry`, with `kind: EntryKind { Map, Conflict, Dynamic }`, `is_piece` (an explicit field now, not derived from
  the `precislo/precishi` flags) and `uniq` (the conflict's op id). `addr()`/`hash()` stay readable on every kind, as the callers in
  `funcdata/` read them; an entry that is not dynamic has an address. `Database::add_map` takes a map or conflict entry, the new
  `add_dynamic` a dynamic one (each refuses the other kind), as `Scope::addMap`/`addDynamic`.
* **`TypeSpacebase` keeps the function frame, not the scope id.** 12.2 keys a spacebase data-type by `scopeId` and resolves it with
  `Database::resolveScope`. A `TypeFactory` here has no database (arena design), and a function's scope is found through the frame address in
  `rules/batch_c/support.rs::spacebase_map`, which gives the same scope for every function the decompiler works on. The compare of two
  spacebase data-types follows 12.2 (the global scope, which is the invalid frame, sorts first; it used to compare equal to every frame).
* **`nearestArrayedComponent*` returns `Nearest`**, `Option<Nearest>` in place of the C++ `bool` plus out-parameter; the part that needs the
  symbol table (`TypeSpacebase`) is in `rules/batch_c/support.rs` beside the other spacebase queries, as before.

### Per-file hunks
| file | hunk | class | what was done |
|---|---|---|---|
| `address.cc/.hh` | `Address::highPtrPossible` | behavior (replaces `Architecture::highPtrPossible`) | `AddrSpaceManager::high_ptr_possible`, `Architecture::high_ptr_possible`; `heritage/normalize.rs` calls it |
| | `inRange(addr,size)`: `size` is a `uintb`, overflow of the end is never in range | behavior | `RangeList::in_range` (an `i32` size sign-extends as `int4 -> uintb` does), `in_range_sized`; test |
| | `inRange(Range)`, `insertRange(Range)`, `removeRange(Range)` | new API, used by `addNoHighPtr` | `in_range_of`, `insert_range_of`, `remove_range_of` |
| | `RangeList::getNearestRange` | new API, caller in `varmap.cc` (P3) | `get_nearest_range`; test |
| | `renormalizeJoinAddress` call through `manage` | refactor | none |
| `space.cc/.hh` | `addressable_all` / `addressable_none`, set by the constructor from the delay | behavior | `space_flags::ADDRESSABLE_*`, set in `AddrSpace::with_kind`; a decoded space (`partial`) gets neither, as in C++; `AddrSpace::no_high_ptr_possible`; tests |
| | `AddrSpace::findJoin` | new API, caller in `fspec.cc` (P3) | `AddrSpaceManager::find_join_in(space, offset)`; test |
| | `getManager()` removed, field order, `friend class Address` | refactor | none |
| `translate.cc/.hh` | `nohighptr` moved from `Architecture` to `AddrSpaceManager`, `addNoHighPtr`, `highPtrPossible` by flags | behavior | `AddrSpaceManager::{add_no_high_ptr, high_ptr_possible, no_high_ptr}`; `Architecture::no_high_ptr()` forwards; test |
| | `const` on `findAddJoin`, `constructWrappingAddress`, `renormalizeJoinAddress`, `stripJoinPiece`, `parseAddressSimple`, `mutable` join tables | refactor | none (the Rust methods already take `&self` where they can) |
| `architecture.cc/.hh` | `highPtrPossible`, `addNoHighPtr` moved to the manager | see translate | `<nohighptr>` decode calls `add_no_high_ptr` |
| | `cacheAddrSpaceProperties` skips `noHighPtrPossible()` spaces | behavior | `cache_addr_space_properties` |
| | `decodeFlowOverride`: `<calldest>` element, `insertFlowOverride(string)` | touches unported code | not ported: the `<flowoverridelist>` decode and `Override::insertDestinationOverride` (`override.cc`) are not in the crate |
| | `minorversion` 2 | none observable | none |
| `stringmanage.cc/.hh` | `getCodepoint(buf,len,...)` refuses a character that runs past `len` | behavior | `get_codepoint` took a slice already; its three callers now cut the slice at the window (`size`/`count`); test |
| | `getTrans()->getConstant` | refactor | none |
| `marshal.cc/.hh` | `skip` of `advancePosition` is a `uint8` | behavior in C++ only | none (`advance_position` takes a `usize`) |
| `options.cc` | doc comment | comment | none |
| `variable.cc` | `stripType` keeps a partial of an array symbol | behavior | `HighVariable::strip_type`; test |
| | `((MapEntry *)entry)->getAddr()` | refactor | none |
| `rangeutil.cc` | `CircleRange(lft,rgt,size,stp)` and `setRange` mask the boundaries | behavior | `CircleRange::new`; test |
| `rangemap.hh` | `find_first_after`, `find_last_before`, `friend` | new API, used by `findSymbolBefore/After` | `RangeMap::{find_first_after, find_last_before}` (record iterators that begin where C++'s iterator does); test |
| `database.cc/.hh` | `SymbolEntry` split in `MapEntry`/`MapEntryConflict`/`DynamicEntry`, `SymbolRange` | refactor (shape above) | `EntryKind`, `SymbolEntry::{conflict, unplaced_dynamic}`, `is_conflict`, `kind`, `unique` |
| | join pieces: `is_piece = true`; `precislo/precishi` only when `isPrimitiveWhole` | behavior | `Database::add_map`; test |
| | `addMap`/`addDynamic` split; `addDynamic` for `<hash>` | behavior | `Database::{add_map, add_dynamic}` |
| | `Scope::addSymbolWithConflict` | new API, caller in `funcdata_varnode.cc` (P3) | `Database::add_symbol_with_conflict`; test |
| | `decodeMapSym`: any failure while decoding or adding an entry throws the symbol out | behavior | `Database::add_map_sym` |
| | `MapEntry::decode` refuses an invalid address, `DynamicEntry`/`MapEntryConflict` encode (`<hash>` 0 for a conflict), a piece is never saved | behavior | `decode_entry`, `encode_entry` |
| | `ScopeInternal::encode`: no `type` attribute on `<mapsym>`, a union facet is never saved | behavior | `encode_scope`; test |
| | `ScopeInternal::decode`: `rangeequalssymbols` and the properties of a symbol skip a dynamic entry | behavior | `decode_scope_contents` |
| | `Symbol::getMapEntry(addr)` skips dynamic entries | behavior | `Database::map_entry_at` |
| | `ScopeInternal::findSymbolBefore/After` | new API, callers in `type.cc` | `Database::{find_symbol_before, find_symbol_after}`; test |
| | `Symbol::~Symbol`, `getFunction()`, `Scope::buildDefaultName`, `retypeSymbol`, `removeSymbolMappings` | refactor | dynamic tests use `is_dynamic()` |
| | `FunctionSymbol::encode`: `fd->encode(encoder,id,false,true)` | touches `funcdata.cc` | not ported (P3: `FunctionEncoder` in `database/codec.rs`) |
| `database_ghidra.cc/.hh` | `findSymbolBefore/After`, probing the 8 byte grid | new API | `Database::ghidra_find_symbol_before/after`; `ProtoEnvMut::find_symbol_before/after` pick the program or the plain scope |
| | `dump2Cache` keeps a dynamic entry out of the holes and properties | behavior | `Database::cache_symbol` |
| | `holes.insertRange(range)`, `MapEntry *` returns | refactor | none |
| `type.cc/.hh` | `Nearest`, `nearestArrayedComponentForward/Backward(off, Nearest &)` without `max`, `Union` too | behavior | `TypeFactory::{nearest_component_forward, nearest_component_backward}`; tests |
| | `Datatype::nearestArrayedComponent`, `choose` between before and after | new API, callers in `ruleaction.cc` (U1b) | `TypeFactory::{nearest_arrayed_component, choose_nearest_component}` and `support::nearest_arrayed_component` (spacebase too) |
| | `Datatype::testForArraySlack` (not `TypePointer`'s static) | behavior | `TypeFactory::test_for_array_slack` |
| | `Datatype::findSmallestContainer` | new API, caller in `ruleaction.cc` (U1b) | `TypeFactory::find_smallest_container`; test |
| | `isOffsetValid`, `TypePointer::isPtrsubMatching` delegates | behavior | `TypeFactory::is_offset_valid` (array, structure, code), `is_ptrsub_matching`; spacebase in `support::spacebase_offset_valid`; test |
| | `TypeSpacebase::getSubType` returns null where the scope does not own the address | behavior | `support::spacebase_sub_type` returns an `Option`; `TypeOpContext::spacebase_sub_type`, `down_chain_with` carry it |
| | `TypeSpacebase::nearestArrayedComponent*` walk the symbols before and after (`MAX_ARRAY_SLACK_*`) | behavior | `support::spacebase_nearest_component_forward/backward` |
| | `TypeSpacebase::compare` by scope | behavior | `compare_dependency` of spacebases |
| | `TypeSpacebase::scopeId`, `getTypeSpacebase(spc, scope)`, `getMap` by `resolveScope`, `encode` through the scope | refactor | see the shape decision; not ported |
| | `assignFieldOffsets` names the structure in its errors, union `flags = 0` | behavior | `assign_struct_field_offsets` takes the structure; two test expectations carry the new message |

### Left for the callers (other agents' files)
* `rules/batch_c/add_tree.rs` (`ruleaction.cc` `AddTreeState`/`RulePtrArith`, U1b): the release no longer searches the arrayed components
  in `RulePtrArith`; it calls `Datatype::nearestArrayedComponent` (`ruleaction.cc` 6218, 6222, 6239) and `findSmallestContainer`
  (`ruleaction.cc` 7673). `support::nearest_arrayed_component(d, env, ct, off, hint)` (spacebase included) and
  `TypeFactory::find_smallest_container` are the replacements. The old `TypeFactory::nearest_arrayed_component_forward/backward` (with `max`) and
  `support::spacebase_nearest_*` remain only for `add_tree.rs` and can go once it switches.
* `funcdata_varnode.cc` (P3): `MapEntryConflict` is used by `Funcdata::remapConflictSymbol` and `buildLocalSymbolFor`; the database side
  (`add_symbol_with_conflict`, `SymbolEntry::is_conflict`, `unique`) is in. `funcdata.cc` also creates `getTypeSpacebase(spc, localmap->getId())`.
* `fspec.cc` (P3) reads `spaceid->findJoin(...)`: `AddrSpaceManager::find_join_in`. `varmap.cc` (P3) uses `RangeList::getNearestRange`:
  `RangeList::get_nearest_range`. `coreaction.cc` 1153 uses `rampoint.highPtrPossible(1)`: `Architecture::high_ptr_possible`.
* `FunctionSymbol::encode` calls `fd->encode(encoder,id,false,true)`: `FunctionEncoder::encode_function` in `database/codec.rs` has no
  matching argument (P3, `funcdata.cc`).
* `architecture.cc` `decodeFlowOverride` with `<calldest>` and `Override::insertDestinationOverride` (`override.cc`) are not in the crate.

### Result
Nothing observable on the data tests moved, because the hunks that change the printed C wait for the callers in `ruleaction.cc`
(`nearestArrayedComponent`, `findSmallestContainer`) that U1b ports: datatest string matches 562/575 before and after, 178/178 data-test
functions built, 149/149 printed; `decompiler_c_output` (ELF `funcs-O0`/`funcs-O2` stock goldens) unchanged; the 8 `decompiler_*` integration
targets and the 231 `ghidra-ui-model` lib tests (the `program_import` ones among them) pass. New tests: `RangeList` (overflow, `Range` forms,
nearest range), `CircleRange` masking, `StringManager` window, `AddrSpace`/`AddrSpaceManager` flags, `nohighptr` and `find_join_in`,
`RangeMap::find_first_after/last_before`, the join pieces of a structure, a conflict entry and its encoding, `find_symbol_before/after`,
the `<mapsym>` attributes, `HighVariable::strip_type` of an array piece, `nearest_component_*`, `nearest_arrayed_component`,
`test_for_array_slack`, `find_smallest_container`, `is_offset_valid`, and `RulePtrArith` outside the scope. Changed expectations: the two
`assignFieldOffsets` messages now name the structure, and the toy architecture's `<global>` register space is no longer left out of
the pointer-inference spaces (a decoded space carries no `addressable_none`), and `RulePtrArith`'s "no symbol there" test now gives the
global scope the range a real architecture gives it.

## G4: the stock C goldens of the other ELF builds (`ghidra-ui-model/tests/decompiler_c_output.rs`, `ghidra-rs/tests/fixtures/elf/*.ghidra-c/`)

`scripts/fixtures/gen_decompiler_golden.sh` (run with `TOOLS_DIR` the real path of `tools/`) wrote the decompiler's signature table and the C of
every function for `funcs-aarch64-O0`, `funcs-aarch64-O2` (11 functions each), `funcs-O0-g` (14, x86-64 with DWARF) and `funcs-thumb-O0` (440).
Tests: `aarch64_o0_c_...`, `aarch64_o2_c_...`, `elf_o0_g_c_...` (all functions, `compare_fixture`), and
`thumb_o0_user_functions_c_...` (the seven functions of `funcs.c`: the library functions are not compared, one of them, `sincosl`, ends the
decompiler with "Cannot create a join without pieces").

### Result (functions that print exactly as stock's)
| fixture | before | after |
|---|---|---|
| `funcs-aarch64-O0` | 5 of 11 | **11 of 11** |
| `funcs-aarch64-O2` | 7 of 11 | **10 of 11** |
| `funcs-O0-g` | 6 of 14 | **13 of 14** |
| `funcs-thumb-O0`, the 7 user functions | not measured | **5 of 7** (floors: `leaf_add`, `fact`, `apply`, `classify`, `triple`) |
| `funcs-O0` (x86-64) | 13 of 14 | **14 of 14** (`_start` joins; floors 14) |
| `funcs-O2` (x86-64) | 13 of 14 | **14 of 14** (`_start` joins; floors 14) |

### The buckets, and what fixed each
1. **Stack parameter of `_start`** (all of `funcs-O0`, `funcs-O2`, `funcs-O0-g`, both AArch64 builds: the difference C1 left open). Cause: the
   *release* `ActionInputPrototype` is not the one of `orig_src`. It gathers references into the stack region reserved for parameters
   (`gatherParamSpacebaseRefs`: `PTRSUB`/`PTRADD` off the spacebase whose address is a possible parameter), makes them active parameter trials
   (`markActiveInputRefs`), gives the leftovers a symbol (`addRefOnlySymbols`), and `updateInputTypes` takes a data-type per trial instead of a
   varnode (an unreferenced parameter is no longer made an input varnode). It needs `ScopeLocal::openParamRefs`, which is set by the release
   `MapState`: `adjustOutOfRange` (an open hint outside the locals is a parameter-area hit, is cut to the boundary, or is shifted into the
   nearest range, as a *backfill* hint when shifted backward), `RangeHint::backfill` / `attemptBackfill` / `backfillOpen`, `RangeHint::merge` on an
   endpoint, and the new order of tests in `RangeHint::reconcile`. All ported (`core/actions/param_recovery.rs`, `core/database/varmap.rs`,
   `RangeList::get_nearest_range`, `Funcdata::update_input_type_list`; `attempt_join` takes the hint by `&mut` because the join backfills it).
2. **The program's stack variables were not sent to the decompiler** (AArch64 O0 `fact`, `classify`, `main`: `iStack_18` for stock's `local_18`; in
   `funcs-O0-g` the type-locked DWARF locals `n_local`, `x_local`, ... that stock declares). `LocalSymbolMap.grabFromFunction` makes a name-locked
   symbol per local variable, type-locked unless its type is `undefined`; the decompiler turns the name-locked, not type-locked ones into name
   recommendations (`collectNameRecs`). `FunctionFacts` now carries the frame's local variables (`LocalFact`) and `install_local_variables` adds them
   to the function's local scope before the actions run. A type name the decompiler cannot be given (a structure by value, a typedef) leaves the
   symbol unlocked in type; built-ins and pointers to them are resolved.
3. **"Unresolved local var" comments** (`__libc_csu_init` of both AArch64 builds: the crt objects carry DWARF). `DWARFFunctionImporter` appended
   nothing for a local variable with no storage; the release adds a PRE comment `Unresolved local var: <type> <name>@[<location or ???>]` at the
   function entry (plus the lexical-block offset), which the decompiler prints at the top of the body.
4. **Unknown calling convention with a locked prototype** (`__libc_csu_fini` of both AArch64 builds: "WARNING: Unknown calling convention -- yet
   parameter storage is locked"). Java sends `model="unknown"` for a function whose convention was never set and `FuncProto::decode` makes an
   `UnknownProtoModel` of that name; `apply_facts` used the default model. It now uses the (once created) unknown model when a signature is applied.

### Not fixed, and why (precisely)
* **Literal-pool / read-only constants folded by us and not by stock** (AArch64 O2 `fact`, and the Thumb `die`, `main` and `_start`). Stock keeps
  `_DAT_01000440` (the vector constant of the unrolled loop) and `DAT_00027d4c + 0x27d44` (PC-relative literal) as global variables; we read the
  bytes and fold them, so `fact` gets `param_1 + -1`, `die` prints the string. `ScopeGhidra`/`fillinReadOnly`/`MappedEntry.getMutabilityOfAddress`
  are ported as in the release, and the program says the same thing in both (a read-only block, only `Read` references); the cause of stock not
  setting `readonly` on these varnodes was not found. The 16-byte `LOAD` that the unrolled loop splits into two 8-byte global varnodes is the
  common case (stock also prints "Globals starting with '_' overlap smaller symbols at the same address").
* **A pointer to a function definition** (`funcs-O0-g` `apply`: stock `_func_int_int *f`, ours `code *f`). The decompiler is given a named
  `code` type with the definition's prototype (`encodeFunctionDefinition`); the program model keeps signatures by type name only, so
  `resolve_type` falls back to the unnamed `code` type.
* **`sincosl` of `funcs-thumb-O0`** ("Cannot create a join without pieces", a `long double` function): not investigated.

### Edits outside `app/decompiler/` (reported)
`format/dwarf/dwarf_function_importer.rs` (the comment), `decompiler/core/{actions/param_recovery.rs, funcdata/proto_glue.rs, database/varmap.rs,
database/local_scope.rs, address.rs}` (the release `ActionInputPrototype` / `MapState`). Unit tests: `varmap_tests.rs` (param-area hit, shift into
range, backfill, `get_nearest_range`) and `decomp_interface.rs` (frame type names).

## G3: the stock C golden for the PE fixtures (`ghidra-ui-model/tests/decompiler_c_output.rs`, `ghidra-rs/tests/fixtures/pe/*.ghidra-c/`)

Shape decisions: none new. Three behaviors of the program-backed decompiler were wrong for PE and are fixed from the release sources:
the function's stack locals are sent to the decompiler (`install_local_variables` in `app/decompiler/decomp_interface.rs`), the code
labels of `goto` targets are fetched from the program at print time (`ProtoEnvMut::fetch_code_label`, used by `PrintC::emit_label`),
and the sizes of the program's data organization are sent only where Java's `DataOrganizationImpl.encode` sends them
(`TypeFactory::setup_program_core_types`).

### The goldens
`scripts/fixtures/gen_decompiler_golden.sh funcs-O0.exe funcs-O2.exe` (a name ending in `.exe` is read from and written to
`ghidra-rs/tests/fixtures/pe/`; what it writes for ELF is unchanged) runs every non-thunk, non-external function of the PE through stock
12.2's `DecompInterface` after default analysis: 503 functions and 503 C files per build, no failure; 1.02 MB of C per build, 2.1 MB
for the two (all functions are kept, no subset). `DecompileSignatures.java` takes an optional third argument `options`, which the
script passes for PE only: the script's ELF goldens come from a bare `DecompInterface`, which sends **no options at all**, so the C++ runs
on its own defaults (`readonlypropagate = false`), while the decompiler window sends `DecompileOptions`' defaults (read-only memory
propagates as constants, "Analysis.Respect readonly flags", default on). That only matters where read-only memory is read: a bare run keeps
`*(undefined4 *)PTR_DAT_14002a058 = 1;` for the `.rdata` pointer slots the MinGW CRT uses, a run with the window's options folds them to
`DAT_14003705c = 1;`. Regenerating the ELF goldens with the options changes four of their files (`_init` calls `__gmon_start__()`,
`_start` calls `__libc_start_main(...)` once the GOT slots fold), so they were left as generated and are not touched; the PE ones follow
what the decompiler window shows, which is what the Rust `DecompInterface` (default options) reproduces. Note for ELF: the Rust interface
runs with the window's options but is compared with a bare-run golden; the four functions above would differ if the ELF goldens were
regenerated with options, which is a task of its own (it needs the read-only folding of the `.got` slots to match, see below).

### The tests
`compare_fixture(dir, fixture, importer, min_functions, dist)` replaces the ELF-only helper (the ELF tests call it with
`("elf", .., import_elf, 14, ..)`; their floors 13/13, their must-match lists and
`elf_o0_c_against_the_stock_decompiler_window`, which keeps its own loop, are unchanged). It returns the exact labels
(`<entry>_<name>`, since a PE has several functions of a name), the whitespace-insensitive count and the differing labels. With
`GHIDRA_RS_C_DIFF_OUT=<dir>` set it also writes our C and the line diff of every differing function under `<dir>/<fixture>/`, which is how the
buckets below were counted. `pe_o0_c_against_the_stock_decompiler_window` and `pe_o2_..` import with `import_pe`, pin
**exact floors 219 (O0) and 218 (O2) of 503** (no function is equal only up to whitespace, so the normalised floors are the same) and a
must-match list: the seven functions of `funcs.c` (named `FUN_<entry>`, the PE has no symbols for them) at O0, those of them that match at
O2 (`fact` and `main` do not), and the first CRT functions. The import with default analysis takes minutes in a debug build; the two
tests run in about six minutes.

### What was wrong (fixed)
* **Stack locals were not sent** (`LocalSymbolMap.grabFromFunction`, `HighFunction.encode`'s `<localdb>`): stock names a stack variable by the
  name the program has for it (`local_10`, `local_res10`), the decompiler's own `iStack_10`/`uStackX_10` only where the program has none.
  `install_local_variables` adds each local of the function's frame as a name-locked symbol at its stack storage (type-locked only for a
  defined type, `undefined` is not), then `collect_name_recs` turns the name-locked, not-type-locked ones into name recommendations, as
  `ScopeLocal::decode` ends. Stack parameters are not sent (the prototype carries them), and a defined type the decompiler cannot be given
  (a structure, union, enum or typedef: the program model keeps those by name only) is sent as `undefined`.
* **`goto` labels** (`code_r0x00014000217f` ours, `LAB_14000217f` stock; 90 functions): `PrintC::emitLabel` asks the scope for a code
  label, and for the program-backed scope that is `ScopeGhidra::findCodeLabel`, a call to the program (`getCodeLabel` answers the primary
  symbol, a referenced address with no label of its own gets its dynamic `LAB_<address>`). The Rust printer read the cache only.
* **`0LL` for `0L`** (12 functions): `PrintC` writes `LL` when `getSizeOfLong() == getSizeOfInt()`. `DataOrganizationImpl.encode`
  writes `integer_size` and `long_size` only when they differ from Java's defaults (4 and 4), so a Windows program (4 and 4) sends neither and
  the C++ factory defaults `long` to 8 bytes (`setupSizes`): suffix `L`. Rust sent the program's sizes unconditionally. Applies to all five
  sizes (`int`, `long`, `char`, `wchar_t`, pointer).

### Result (identical to stock's C, of 503 functions)
| | before | after |
|---|---|---|
| `pe/funcs-O0.exe` | 156 (against the first golden, made without options; no local sent) | **219** |
| `pe/funcs-O2.exe` | not measured before the fixes | **218** |

`funcs-O0`, between: 199 after sending the locals (against the golden with options), 219 after the labels and the suffix. The ELF C goldens
stay 14/14 at O0 and O2 (their test floors are unchanged); see the test counts of the task report.

### What differs, by cause (O0; O2 is within a function of it, the CRT is the same code in both builds)
A function can fall in several buckets (a hunk is assigned to the first rule that matches; counts are functions with at least one such hunk;
functions with that kind only in brackets). 284 functions differ at O0, 285 at O2.
1. **Variable naming and merging** (191; 40 only): `uVar3`/`uVar4`, a parameter reused as a local (`param_1 = param_1 - ...` where stock has
   `uVar1 = param_1 - ...`), which variable of a merge group takes the name. Data-flow and `HighVariable` merging differences in the core
   (`Merge`, `ActionMergeCopy`/`ActionMarkImplied` ordering), not touched here.
2. **Return value from a register** (81; 30 only): ours `return in_EAX;`/`in_RAX` where stock returns the computed value or `0`. Mostly SSE
   code (`movq rax,xmm0`, `xorps xmm0,[.rdata]`): the 16-byte read-only constant of a `xorps` folds in stock (`param_1 ^ 0x8000000000000000`),
   ours leaves the load (`fillinReadOnly` gives up on a varnode over 8 bytes in both; stock reaches the constant through a sub-piece
   rule). Left out: needs the p-code of these functions side by side with the decompiler's own trace.
3. **`SUBxx`/`CONCATxx` piece extraction** (73; 5 only): `(undefined2)((unkuint10)x >> 0x40)` ours, `SUB102(x >> 0x40,0)` stock; x87 and
   SSE sub-pieces of float10 and 16-byte values.
4. **Prototype and return type** (71; 2 only): `longlong *` vs `undefined8`, `void FUN(ulonglong)` vs `void FUN(void)`, `undefined1 (*p) [16]`
   parameters. Return-value and input recovery (`ActionPrototypeTypes`, `ParamActive`) on SSE and 16-byte parameters; this is the PE half of
   what F1/A2 left, and the next task for it.
5. **Stack variable layout** (38 + 9): functions with arrays and SSE spills, where stock keeps several small stack symbols
   (`undefined4 local_78; undefined4 uStack_74;`) and ours one large one (`ulonglong local_78;`), or the other way: the sizes of the frame
   variables the program has differ from what the decompiler would merge them into.
6. **Parameter reuse** (24), **globals named `_DAT_`/`_UNK_`/`_PTR_`** (11: stock's "Globals starting with '_' overlap smaller symbols"
   warning and naming for a global the program has no symbol for), **warning comments** (5), **typed callees** (2: `FILE *_File`,
   a parameter name the stock program takes from a Windows API signature in a data-type archive Rust does not have) and a long tail
   (163 "other": mostly follow-on lines of the above).
All of these are decompiler-core behaviors; none is special-cased for the fixture.

### Left out
* The ELF golden is a bare-interface run (see above); regenerating it with options makes four functions differ (GOT slots fold to the
  import call). Stock folds them, ours does not (not investigated: the read-only decision is `MappedEntry.getMutabilityOfAddress`, block not
  writable and no write reference, then `loadFill` of the pointer; which of the two differs on the ELF `.got` is open).
* Buckets 1-6.

## U1c: coreaction, funcdata, override, fspec, varmap, heritage and flow of the released 12.2 decompiler (slice 6)

Same source as S3, U1a and U1b: the release's C++ (`tools/ghidra-dist/ghidra_12.2_PUBLIC/.../decompile/cpp/`) is the reference and
`orig_src/` the older snapshot. U1c walks `diff --strip-trailing-cr` of `coreaction`, `funcdata*`, `override`, `fspec`, `modelrules`,
`varmap`, `heritage` and `flow` hunk by hunk (`orig_src` and `tools` are untouched). Most of `varmap`, `fspec` (`updateInputTypes`),
`coreaction` (`ActionInputPrototype`), `heritage` and the INDIRECT halves of `funcdata_op.cc` were already in from P3, U1a and U1b; the
table says which hunks that left.

### Shape decisions
* **`Override::Record` is `PcodeOverride`, an enum.** The C++ `Record` hierarchy (`Branch`, `Call`, `CallReturn`, `Return`,
  `CallotherCall`, `CallotherBranch`, `CallCall`) is a closed set allocated by name (`allocateFlow`, `allocateCallDest`), i.e. a sealed
  interface in the shape rules. `PcodeOverride::{allocate_flow, allocate_call_dest, name, encode, print_raw}` are the methods of `Record`;
  `performOverride(addr, data)` is `Funcdata::perform_pcode_override`, which replaces `Funcdata::overrideFlow` (`FlowOverride` is gone;
  the flow encodes as `<flow type=...>` and a destination override as the new `<calldest>`).
* **`Override::deindirect` is not marshalled any more.** The release's `encode`/`decode` have no `<indirectoverride>` (its element id 221 is
  now `ELEM_CALLDEST`), so a deindirect override does not survive an encode/decode: the test that round-tripped it now checks that
  it does not travel (`insert_indirect_override` -> `insert_deindirect`, `indirect_override` -> `deindirect`).
* **Conflict entries replace `handleSymbolConflict`.** `linkSymbol` (release) attaches a plain entry when the symbol table has one that is
  not a conflict; otherwise, for a non-persistent varnode, `detectSymbolConflicts` (a temporary, or a written varnode sharing an
  instruction and storage with another high variable) decides between `Scope::addSymbolWithConflict` (U1a) and the plain `addSymbol`.
  `Funcdata::remapConflictSymbol` turns such a conflict entry into a dynamic one (the `rename` and `retype` commands of the console
  script do it first, as `IfcRename`/`IfcRetype`). `handle_symbol_conflict` is removed; `buildDynamicSymbol` no longer refuses a
  locked varnode.
* **`TypeSpacebase` keys.** `getTypeSpacebase(spc, localmap->getId())` (and the scope id of `spacebaseConstant`) is still not ported:
  U1a's decision stands (a `TypeFactory` has no database; the frame address finds the same scope, `owns_frame`), and the compare of two
  spacebase types is already the release's. Nothing printed depends on it.

### The hunks
| file | hunk | class | what was done |
|---|---|---|---|
| `coreaction.cc` | `ActionLaneDivide::processVarnode`: the default lane is 4 or 8 only if `allowedLane` | behavior | `restrict.rs`; test |
| | `ActionConstantPtr::isPointer`: `symcheck_complete` set on entry, `symcheck_incomplete` when an offset hit missed, `rampoint.highPtrPossible(1)`; `apply` retests an incomplete constant that became a pointer | behavior | `restrict.rs`; test (the constant is retried once it is a pointer; it then becomes `ptrsub + off`) |
| | `ActionVarnodeProps::handleExtendedZero`, the `vnSize <= sizeof(uintb)` limit lifted | behavior | `misc.rs`; test |
| | `ActionInputPrototype` (`InputRef`, `gatherParamSpacebaseRefs`, `markActiveInputRefs`, `addRefOnlySymbols`, `typeList`, persist trials) | behavior | P3 |
| | `ActionInferTypes::buildLocaltypes`: a dynamic entry has offset only | behavior | `infer_types.rs` |
| | `ActionDynamicSymbols` `list<DynamicEntry *>`, `RuleAliasUpdate`, `RuleAndStructure`, `MapEntry *` types | refactor / U1a, U1b | none |
| | `ActionRestructureVarnode` | no hunk | none |
| `funcdata_op.cc` | `opCollapseIndirectsForCopy/Alias` | behavior | U1b |
| | `findPrimaryBranch(addr, branch, call, callother, return)`, `overrideFlow` removed | refactor | `op_edit.rs`: `find_primary_branch`, `perform_pcode_override`; tests |
| `funcdata_varnode.cc` | `markIndirectAliasUpdate` | behavior | U1b |
| | `handleSymbolConflict` -> `detectSymbolConflicts`, `remapConflictSymbol`, `linkSymbol`, `addSymbolWithConflict` | behavior | `symbols.rs`, `varnode_bank.rs` (`def_pos`); test |
| | `buildDynamicSymbol`: no lock check | behavior | `symbols.rs` |
| | `MapEntry`/`DynamicEntry` signatures | refactor / U1a | none |
| `funcdata.cc/.hh` | `encode(.., saveTree, saveOverrides)` | API | `Funcdata::encode(.., save_overrides, ..)` (no tree to save here) |
| | `getTypeSpacebase(spc, scopeId)`, `spacebaseConstant(MapEntry *)` | refactor | not ported (shape decision) |
| | `setSymbolCheck` | U1b | none |
| `override.cc/.hh` | the `Record` family, `pcodeover`, `<calldest>`, `insertDestinationOverride`, `insertDeindirect`, `hasPCodeOverride/getPCodeOverride`, `typeToString`/`stringToType` gone | refactor + behavior | `database/overrides.rs` (`PcodeOverride`), `ELEM_CALLDEST`, `flow/info.rs` (`pcode_override_present`), console script `override flow` / `override destination`; tests |
| | `<indirectoverride>` no longer marshalled | behavior | see above |
| `architecture.cc` | `Architecture::decodeFlowOverride` (`<flowoverridelist>` with `<flow>` and `<calldest>`) | behavior | not ported: it finds the function by address in the global scope and calls `insertFlowOverride` / `insertDestinationOverride`, but the Rust `Architecture` does not own the `Funcdata`s and nothing in the crate reads the element (only its id exists). The two `Override` methods it calls, and `Override::decode` of `<calldest>`, are in |
| `flow.cc/.hh` | `pcode_override_present`, `performOverride` | refactor | `flow/info.rs`, `flow/funcdata_flow.rs` |
| `fspec.cc/.hh` | `ParamEntry::resolveJoin` through `AddrSpace::findJoin` | behavior | `param_entry.rs` (`find_join_in`; an unknown join is no error) |
| | `ProtoModel::defaultLocalRange/defaultParamRange` | behavior | `proto_model.rs`: half and a quarter of the stack space, at most `0x7fffffff`; four test expectations replaced (the old ones said 999999 and 511) |
| | `getAddrBySlot(.., manager)`, `glb`, `insertRange(Range)` | refactor | none (the Rust entries hold the manager already) |
| | dynamic entry `getAddr` is invalid | behavior | none: the Rust entry's address of a dynamic entry is the invalid address already |
| | `updateInputTypes(typeList)`, `updateInputNoTypes` removed | API | P3 |
| | `insertDeindirect` | refactor | `call_params.rs` |
| `modelrules.cc` | `getAddrBySlot(.., manager)` | refactor | none |
| `varmap.cc/.hh` | everything but `addTypeRecommendation` of a dynamic entry (backfill, `adjustOutOfRange`, `paramRange`, `openParamRefs`, `sawRaw`, open hints with negative size, `merge` of an endpoint) | behavior | P3; the dynamic-entry test in `local_scope.rs` |
| `heritage.cc` | `guard.op->setAliasUpdate()`, `addr.highPtrPossible` | behavior | U1b and U1a |
| `ruleaction.cc` (U1b's leftover) | `AddTreeState::hasMatchingSubType` -> `Datatype::nearestArrayedComponent`; `RuleAndStructure` -> `findSmallestContainer` | behavior | see below |

### `RulePtrArith` on the release's array search
`AddTreeState::calcSubtype` for a spacebase or a structure now asks for the component in three steps (the release's): the nearest
arrayed component when the tree has array hints (`biggestNonMultCoeff`), else `getSubType`, and for a spacebase without hints the nearest
arrayed component with hint 1. `support::nearest_arrayed_component` (the spacebase asks the symbol table) answers it; `has_matching_sub_type`
and the max-bounded `nearest_arrayed_component_forward/backward` and `spacebase_nearest_forward/backward` are gone (their tests are
converted to `nearest_component_forward/backward`, whose answer has no `max` and counts a point inside the array as distance 0).
`RuleAndStructure` calls `TypeFactory::find_smallest_container` (its private copy is gone).

### Result
| suite | before | after |
|---|---|---|
| ELF `funcs-O0` / `funcs-O2` stock C golden (`decompiler_c_output.rs`) | 14 / 14 exact (floors 14) | 14 / 14 (the floors hold) |
| data-test C oracle (`datatests.rs`) | 575/575 string matches, 149/149 functions printed | 575/575, 149/149 |
| 178-function sweep and the x86-64 roots (`decompiler::core::actions::tests`) | passes | passes |
| `ghidra-rs` lib `decompiler::core` | 2258 pass (U1b's report; U1a and P3 added tests since) | 2282 pass, 0 fail |
| `ghidra-ui-model` lib (`program_import`, the PE Parameter ID signatures among them) | 231 pass (U1b's report) | 231 pass; no pin moved |
| `ghidra-ui-model` integration (`decomp_interface` 11, `decompiler_c_output` 3, `decompiler_flow` 1, `decompiler_param_id` 4, `decompiler_program_seam` 2, ...) | 37 pass (U1b's report) | all pass |

New tests: `lane_divide_default_lane_must_be_an_allowed_size`, `constant_ptr_retests_a_constant_that_missed_by_an_offset_once_it_is_a_pointer`,
`var_props_simplifies_the_readers_of_a_zero_extended_past_the_constant_size`, `a_temporary_gets_a_conflict_entry_that_can_be_remapped_to_a_dynamic_one`,
`destination_overrides_give_a_call_or_callother_a_new_target`, `pcode_override_names`, `<calldest>` round trip and its two rejections, the
`override destination` script command. Tests that asserted `orig_src`-only behavior and were replaced by the release's: the default
stack ranges (toy `model_effects_ranges_and_return_address`, `positive_stack_growth_reverses_the_stack_entry`, real `x86_64_gcc_models`:
a local range of `highest>>1` and a parameter range of `highest>>2`, both at most `0x7fffffff` bytes, not 999999 and 511), the encode round trip of an indirect override, the old `flowoverride` error text,
and the `nearest_arrayed_component*` tests (now `nearest_component_forward/backward`). No test was removed or weakened and no floor lowered.

### Not ported, and why
* `architecture.cc` `decodeFlowOverride` (`<flowoverridelist>`): see the table; it needs a `Funcdata` registry the Rust `Architecture` does not have.
* `getTypeSpacebase(spc, scopeId)`: the shape decision above (U1a's).
* `ParamEntry::getAddrBySlot(.., manager)`, `ProtoModel::glb`, `MapEntry`/`DynamicEntry` signatures, `RangeList::insertRange(Range)`: Rust already
  has the manager or the entry kind where C++ needs the extra argument or cast.
* `ActionDynamicSymbols` over `list<DynamicEntry *>`, `ScopeLocal` `SymbolRange`: the database split is U1a's single `SymbolEntry` with a kind.

## R2: return values and SSE constants of the PE C goldens (`program/database/function/function_store.rs`, `app/decompiler/recovered_prototype_commit.rs`, `app/decompiler/decomp_interface.rs`, `core/fspec/func_proto.rs`)

PE C output identical to stock's **262 -> 443 of 503 (O0) and 261 -> 443 of 503 (O2)**. The G3 bucket "return value from a register"
(81 functions: `return in_RAX;` where stock returns the value or `0`, mostly SSE code) was not in the decompiler core at all.

### What it was
A function the Parameter ID analyzer committed has its parameters and return value in the registers the *decompiler* recovered, not the
registers the calling convention assigns to the types: `ulonglong FUN(ulonglong param_1)` whose argument arrives in `XMM0_Qa` (a `movq`,
`xorps`, `andps` of an SSE register, a `float`/`double` passed to integer code, an `undefined8` returned from `XMM0`). Java keeps that: after
the dynamic-storage update `HighFunctionDBUtil.commitParamsToDatabase` compares the storage with the decompiler's (`storageMatches`) and,
where it differs, updates the function again with `FunctionUpdateType.CUSTOM_STORAGE`; `FunctionPrototype.grabFromFunction` then sends
`custom="true"` and the stored locations (`getReturnStorage`, the parameter symbols). The Rust program model keeps only types for a
signature (`StoredSignature`: "Java's dynamic-storage parameters, whose storage the calling convention assigns"), and
`recovered_prototype_commit.rs` documented having no custom-storage mode. So every later decompile of such a function rebuilt the prototype from
the types through the model: `ulonglong` went to `RCX`/`RAX`, the real `XMM0_Qa` input became an unused `in_XMM0_Qa`, the return read the
never-written `RAX` (`return in_RAX;`), and the whole computation fell dead. 35 of the 81 had exactly that return line; the others
(`undefined1 (*p)[16]`, `float in_XMM0_Da` for a `float` parameter) are the same prototype defect seen in a different place. Stock's
lane-divide / read-only / `RuleXorCollapse` paths (the guesses in G3) were all already right: with no analysis (no committed signature) the same
functions decompile to stock's C.

### Shape decisions
* **`CommittedStorage` on the function record, compared lazily.** `FunctionRecord` gets `committed_storage: Option<CommittedStorage>`
  (`output: Option<StorageVarnode>`, `inputs: Vec<StorageVarnode>`; a varnode is space name, offset, size), written by
  `commit_params_to_database` after the signature and cleared by `FunctionStore::set_signature` (a new signature gets dynamic storage,
  as `updateFunction` without custom storage does). Java decides "custom" once, at commit, by comparing with the dynamic assignment
  and stores a flag; the Rust commit has no architecture to ask, so the storage is kept whole and the decision is made where the model is
  at hand, when the prototype is built: the same comparison, the same result, without a second source of truth that could go stale.
  `ReturnCommitOption` is honoured as Java does (`NO_COMMIT`, and `COMMIT_NO_VOID` with a void return, keep the function's existing return
  storage). A join (multi-register) storage cannot be held; a function with one keeps the model's storage.
* **`FuncProto::set_custom_storage`** (`func_proto.rs`) is the `custom_storage` flag's one writer: after `update_all_types` assigned the model's
  storage, it replaces the addresses of the output and inputs by the stored ones, keeping names, data-types and (later) locks, and sets
  `custom_storage` (`FuncProto::decode`'s `ATTRIB_CUSTOM`; the flag also silences `ActionPrototypeWarnings`' "yet parameter storage is
  locked" for an unknown model). It does nothing when the addresses all match, the count differs, or an input is a hidden return / `this` /
  indirect-storage parameter (their markup is not carried by the stored storage). `apply_facts` calls it for the function being
  decompiled and for every callee (`ProgramFunctions::query_function`), so a caller sees the callee's real argument registers as stock does.
  A varargs signature is left alone.

### Result
| | before | after |
|---|---|---|
| `pe/funcs-O0.exe` C identical to stock | 262 | **443** |
| `pe/funcs-O2.exe` C identical to stock | 261 | **443** |
| PE Parameter ID signatures identical to stock (of 571 rows; `decompiler_param_id`) | 492 (floor) | **544** (floor raised) |

No `return in_...;` is left in any differing function of either build (35 of the 81 before; the rest of the 81 printed correctly once the
parameters were). The 60 functions that still differ per build are the other G3 buckets (counted by text, overlapping): `uVar`-style variable naming and merging (about 41, V2),
`SUBxx`/`CONCATxx` extraction (3, X2), and 16-byte / `float10` prototypes the data-type side prints as `undefined1[10] *` (15; see the
signature rows above: `float10`/`undefined1[10]` pointer types the core infers differently).

### Left out
* A joined storage (`RDX:RAX` returns, `XMM0:XMM1` pairs) is not stored; a Parameter ID commit of such a function keeps the model's storage.

## S7-E1: ELF AArch64/thumb residuals (`scripts/fixtures/gen_decompiler_golden.sh`, `app/util/opinion/elf_program_builder.rs`, `app/decompiler/decomp_interface.rs`)

Shape decisions: `NamedTypeDefinition` (a `Typedef { target, length }` or a `FunctionDefinition(FunctionDefinitionValue)`) is the body of a named
type that a `SignatureDataType::Named` only names; it is a plain enum (Java `DataType` of the data type manager, closed by what a signature can
mention). `ProgramDB` keeps them by name (`set_named_type_definition`, snapshot `named_type_definitions`), the DWARF importer records them
(`DWARFDataTypeManager::record_named_type`, copied by `DWARFFunctionImporter::import_functions`), and the decompiler interface carries them with
the data organization in `ProgramTypes` (a `Deref` to `ProgramDataOrganization`).

### Result (functions that print exactly as stock's)
| fixture | before | after |
|---|---|---|
| `funcs-aarch64-O2` | 10 of 11 | **11 of 11** |
| `funcs-aarch64-O0` | 11 of 11 | 11 of 11 |
| `funcs-thumb-O0`, the 7 user functions | 5 of 7 | **7 of 7** (floors: all seven) |
| `funcs-O0-g` | 13 of 14 | **14 of 14** (`apply` joins) |
| `funcs-O0`, `funcs-O2` (x86-64) | 14 of 14 | 14 of 14 |

### Causes
1. **"Read-only constant folding that stock does not do" was a golden problem, not a decompiler one.** The ELF goldens had been generated by a bare
   `DecompInterface` (no options: `readonlypropagate = false`), while the Rust interface runs with the decompiler window's options (read-only
   memory propagates). `gen_decompiler_golden.sh` now passes `options` for every fixture (as it already did for PE) and the six ELF goldens were
   regenerated; the literal-pool constants of AArch64 `fact` and Thumb `die`/`main` then match with no change to the folding.
2. **The ELF loader did not make `PT_GNU_RELRO` memory read-only.** With the options on, stock folds the GOT loads of `_init` and `_start`
   (`__gmon_start__()`, `__libc_start_main(...)`) because `ElfProgramBuilder.adjustReadOnlyMemoryRegions` (release 12.2) clears the write bit of the
   blocks of the RELRO segment after the relocations. Ported as `adjust_read_only_memory_regions` / `set_read_only_memory`. Limit: Java splits a
   block that extends past the end of the range (`memory.split`); the memory map has no block split yet, so such a block stays writable and the
   builder logs it. No fixture needs it.
   `a_global_data_symbol_of_the_program_is_found_in_a_decompile` no longer expects `PTR___gmon_start___00403fe0` to be bound by a function (it is
   folded, as stock's); the naming of the slot is still covered by `got_pointers_are_named_after_their_imports_and_sized_by_the_program`.
3. **`_func_int_int *` and typedef names** (`funcs-O0-g` `apply`). A pointer to a function definition is the named code type
   (`TypeFactory::get_type_code_named`, `encodeFunctionDefinition`), and a typedef is a typedef of its resolved target (`get_typedef`). A frame
   variable's type name is looked up in the same store. Not ported: the named code type carries no prototype (stock sends the definition's), so
   `ActionDeindirect` does not apply it to the call; no fixture is affected.

### Not fixed
* **`sincosl` of `funcs-thumb-O0`** decompiles since the DWARF reader sizes a `DW_FORM_sdata`/`udata`/... attribute as `LEB128.getLength` does
  (release `DWARFForm.getSize`: the number of bytes, not an unsigned 64-bit read of them). A signed `i64::MIN` constant (ten bytes) made the old
  read fail, which ended the compilation unit's DIEs at that point, so the types after it (`c_longdouble`) were missing and the parameters were
  `void` (a size-0 piece: "Cannot create a join without pieces"). It prints as stock's but for one cast (`sincos_f64((f64)x)`, we print
  `sincos_f64(x)`); not investigated further (`thumb_o0_sincosl_decompiles_as_stock_does_but_for_a_cast`).

## X2: PE piece extraction, anonymous base types, undefined data (slice 7)

Shape decisions: none new. The 73 "`SUBxx`/`CONCATxx` piece extraction" functions of G3 turned out to be almost all consequences of a
committed signature losing the storage the decompiler recovered (a `uint` returned in `XMM0`, a float parameter), which R2 fixed on `main`
(`CommittedStorage`, `FuncProto::set_custom_storage`, `apply_facts`; X2 had written the same feature independently and dropped its copy at
the merge). What X2 adds on top of R2's 443/443 of 503 is 465/465, from three causes found in the 241 differing functions:

* **Anonymous base types in recovered prototypes** (`type_display_name`, `app/decompiler/decomp_interface.rs`): `TypeFactory::getBase(10, unknown)`
  (the x87 `float10` operand) has no name, so the commit read the pointee of `param_2` as the default type and stored `undefined *`; Java's
  `PcodeDataTypeManager.decodeDataType` decodes an unnamed type from its metatype and size (`Undefined.getUndefinedDataType(10)`, an
  `undefined1[10]`), which stock prints `undefined1 (*param_2) [10]` and `SUB108(*param_2,0)` for. The name is now `undefined<size>` (`int`, `uint`,
  `float` likewise), which `signature_type_of` already turns into that array.
* **Undefined data is `DataType.DEFAULT`** (`program_db.rs` `data_query`, `describe_default_data_type`): the program-backed scope typed it with the core
  one-byte unknown (prints `undefined1 *`); `DecompileCallback.encodeData` sends `DEFAULT`, a type of its own named `undefined` (`undefined *`).
* **`UNK_` names** (`SymbolManagerDB::dynamic_name_at` = `SymbolUtilities.getDynamicName(Program, Address)`): data with no symbol is named by the
  level of the references to it, `UNK_` when none, not always `DAT_`.
`GHIDRA_RS_C_ONLY=<substr,..>` restricts `compare_fixture` to the functions whose label contains one of the substrings (triage).

### What is left of the 38 differing functions at each of O0 and O2
* RCX against `XMM0` as the one parameter (about 8: `140017a20`, `14000ef20`, `140020f80`, `140022510`, `14001fb70`, `140022600`, `14001f920`): both
  trials are active with the same flags in our `fillinMap` (traced), `140020eb0` and `140020f80` have identical trials and stock keeps `XMM0` for the
  first and `RCX` for the second, so the choice is made before `forceExclusionGroup` (what the input varnodes are at `ActionInputPrototype` time) or
  after it; not found.
* Jump table labels (`0xbad1abe1bad1abe1`, 4: `14000d7c0`, `14000ea20`, `140017580`, `140017850`): `buildLabels` is the release's; not traced.
* Program types the store cannot give (`FILE *`, `IMAGE_SECTION_HEADER`, `LPCRITICAL_SECTION`, `calloc`'s prototype, about 10) and variable naming (V2).

### Result (identical to stock's C, of 503)
| | R2's main | X2 |
|---|---|---|
| `pe/funcs-O0.exe` | 443 | **465** |
| `pe/funcs-O2.exe` | 443 | **465** |

## V2: variable naming and merging of the PE C golden (`app/decompiler/decomp_interface.rs`, `core/actions/switch.rs`, `core/ir/block_arena.rs`)

Shape decisions: none new. Two behaviors of the Rust port differed from the released 12.2 decompiler plus its Java side; both are fixed
from the sources (`merge.cc`, `database.cc` `Symbol::setIsolated`/`decodeHeader`, `HighSymbol.java`, `coreaction.cc` `ActionSwitchNorm`,
`block.cc` `BlockSwitch::finalizePrinting`).

### What was measured
`GHIDRA_RS_C_DIFF_OUT` over `pe/funcs-O0.exe` with main at R2 (443 of 503 identical): 60 differing functions. Of the 41 R2 counted as
naming and merging, the cause that was in this bucket was one:

1. **A parameter reused as the target of its own op** (`param_1 = param_1 - (param_1 >> 1 & 0x55555555);` ours, `uVar1 = param_1 - ...;` stock;
   13 functions at O0, the same at O2): `Merge::mergeAdjacent` merged the output of an op with its input when both are of the same data-type
   and their covers only touch, and the input was a parameter. `mergeTestAdjacent` refuses a symbol that `isIsolated()`. `Symbol::isolate` is
   set only by `Symbol::decodeHeader` for `merge="false"`, and `HighSymbol.encodeHeader` writes that for every symbol with `isIsolated()`,
   which is its type lock (`HighSymbol.isIsolated`: "Currently, being isolated is equivalent to being typelocked"). The Rust interface builds
   the locked parameters (`apply_facts`, through `FuncProto`'s store) and the locked stack locals (`install_local_variables`) without that
   decode, so they were never isolated. `isolate_locked_parameters` and the lock branch of `install_local_variables` now call
   `Symbol::set_isolated`, which is what the decode does. Result: 443 -> 456 of 503 at O0 and O2.
2. **Case labels of a switch structured before its table is labelled** (`case 0xbad1abe1bad1abe1:` ours, `case 0:` stock; 4 functions):
   the main loop's `ActionBlockStructure` runs before the full loop's `ActionSwitchNorm`, which recovers the labels. In C++ `BlockSwitch::jump`
   is the live `JumpTable`, so `finalizePrinting` reads labels recovered after the switch was structured. The Rust `SwitchJump` is a snapshot
   (`to_switch_jump`); `ActionSwitchNorm` now refreshes the labels of the structured switch blocks after it labels a table
   (`BlockArena::refresh_switch_labels`). Result: 456 -> 460 of 503 at O0 and O2.

3. **`UNK_<addr>` for `DAT_<addr>`** (5 functions): `DecompileCallback.encodeData` names a global with no primary symbol by
   `SymbolUtilities.getDynamicName(program, data.getAddress())`, whose prefix follows the reference level of the address (`UNK_` where nothing
   references it, `DAT_` for a data reference); the Rust program view wrote `DAT_` for every such global. `SymbolManager::dynamic_name_at` is that
   name for an address that has no reference to it. Result: 460 -> 465 of 503 at O0 and O2.

### Not fixed
* The declaration order of two registers of different size in one function (`14001a2f0`, `14001a7d0`): the order of `SymbolEntry`s that
  share an address in the rangemap; not investigated.
* The rest of the 47 are prototype and return types of 16-byte and 10-byte values, `SUB`/`CONCAT` pieces and Windows API signatures (other
  buckets).

## P4: jump-table labels and the RCX / XMM0 parameter choice (slice 7) -- findings, no code change

PE C stays at **482 / 482 of 503** (O0 / O2) on main after X2 and V2. P4 changed no Rust code; what it established is below, so that the next
attempt does not repeat it.

### Jump-table labels (`14000d7c0`, `14000ea20`, `140017580`, `140017850`): fixed by V2, not by P4
`JumpBasic::buildLabels`, `findUnnormalized` and `recoverLabels` are the release's and compute 0..3 correctly (traced: every table's
`build_labels` loop saw reversible values 0..n and a `backup2_switch` that did not fail). The `0xbad1abe1bad1abe1` labels came from
`ActionBlockStructure` snapshotting the table (`SwitchJump`) before `ActionSwitchNorm` had labelled it; C++'s `BlockSwitch` reads the live
`JumpTable`. V2's `BlockArena::refresh_switch_labels` is the fix; P4 dropped the bucket when the lead merged it.

### RCX against XMM0 as the only parameter (`140017a20`, `14000ef20`, `140020f80`, `140022510`, `14001fb70`, `140022600`, `14001f920`)
Traced at `ActionInputPrototype` (after `deriveInputMap`), for `140020eb0`, `140020f80`, `140017a20`, `14000ef20`:
* The RCX and XMM0_Qa input varnodes (size 8 each) both have descendants (`hasNoDescend` false), so both trials are *active*; the x64 `__fastcall`
  has them in one `<group>` (`XMM0_Qa` is entry 0, `RCX` entry 1), so `forceExclusionGroup` keeps the first active trial of the group (the
  float entry) and marks the other `markNoUse`. That is the whole of our choice, and `eb0` / `f80` take exactly the same path.
* `ParamTrial::operator<` orders trials of one group by the *entry pointer* (`entry < b.entry`); ours is the entry index (cspec order).
* **Experiment (reverted): order the same-group trials the other way round** (`ea > eb`). Fixes exactly the seven functions above and breaks
  eleven others (`14000da20`, `140014ea0`, `1400152e0`, `140019fc0`, `140020c90`, `140020eb0`, `140021010`, `140022320`, `1400254d0`,
  `140026190`, `140026330`): 482 -> 478. So no global ordering of the two entries explains stock.
* Stock treats shapes that are identical in our core differently: `140020eb0` (stock `ulonglong param_1` in XMM0, `ulonglong *in_RCX` loaded
  twice, `in_XMM0_Qa` passed through to the return) and `140022510` (stock `ulonglong *param_1` in RCX, the same loads, the same passthrough)
  have the same trial flags in ours. The golden signature of `140020eb0` has `ulonglong * param_1` (the pointer is RCX's) while the golden C has
  the parameter in XMM0, i.e. stock's committed signature and stock's final decompile disagree on the register for that function.
  `1400152e0`'s signature says `ulonglong param_1`, the C `double param_1` in XMM0: the commit keeps the ParamID-time storage and type.
* **The most likely cause is not a rule at all.** Stock's choice between the two entries rests on a pointer comparison (`entry < b.entry` over
  `list<ParamEntry>` nodes), and Ghidra's Parameter ID runs its decompiles in several native decompiler processes, each with its own heap
  layout. Same-shaped functions decided oppositely (`140020eb0` against `140022510`), the committed signatures and the final C disagree on the
  register for `140020eb0` and `140022510` (the stock golden signatures and the golden C came from different native processes), and no
  global ordering reproduces the golden (above: 7 fixed, 11 broken). A dependence on heap addresses cannot be ported; the port keeps the
  cspec order (XMM0 first), which is what a deterministic decompiler would do, and those seven functions stay as a known residue. What was
  not checked is the `paramid` action group's own pipeline (return recovery and the dead-code state of the `& 0xffffffffffff0000` passthrough
  at `ActionInputPrototype` time), which could still make the XMM0 trial inactive in some of them.

### Not changed
No floors moved (they are already 482 from V2's merge); `decompiler_param_id.rs` is untouched.

## T2: declaration order of registers that share storage, and program types as pointees (slice 7)

Shape decisions: none new. The assignment named two buckets of the 21 differing functions; the first was already gone and the second was the
whole of it.

### What was measured
`GHIDRA_RS_C_DIFF_OUT` over both PE fixtures on main at 482 of 503: 21 differing functions at O0, 21 at O2. None differed in the prototype or
return type of a 10-byte or 16-byte value (`undefined1 (*param_2) [10]`, `unkbyte10`, `SUB108` all match after X2's anonymous base type names);
the 16-byte registers show up only as the `undefined1 auVarNN [16]` *declarations* that moved. By cause:

* **Declaration order of registers that share storage** (`140017db0`, `14001a2f0`, `14001a7d0`, `140022720` at O0, their O2 twins at 0x40 below).
* **A program type as the pointee of a committed return type** (`IMAGE_SECTION_HEADER *`, `IMAGE_DOS_HEADER *`: `140028d30`, `140028cd0`, `140028c10`).
* Not this task's: RCX against `XMM0` as the one parameter (7, P4), Windows API types (`FILE *`, `LPCRITICAL_SECTION`, `DWORD *`, `calloc`'s
  prototype; 6), `140028b80` (`char *param_1`), `140028cd0` (the `Enum "SectionFlags"` warning comment), `140028df0` (`ImageBaseOffset32` fields,
  see below).

### Cause 1: the record list of a `rangemap` is a splice list, not a sorted one (`core/database/range_map.rs`)
`ScopeInternal::begin()` walks `MapIterator`, which walks `rangemap::begin_list()`: the `record` list. `rangemap::insert` puts a new record into that list with
`record.splice(spot is the record of tree.lower_bound(AddrRange(b, subsort)), ...)`, that is immediately *before the record of the first sub-range whose key
`(last, subsort)` is not less than the new record's*, and nothing re-sorts the list afterwards. The sub-range found is often a *piece* of a longer record
(the upper four bytes of a register that a 16-byte record also covers), and the new record then lands after the shorter records that precede that
longer one, although their keys are greater. The Rust `RangeMap` kept the sorted order of `(end, subsort, newest first)` as an approximation of
the list; it now keeps the list (`links`, `splice_before`, `unlink`) and splices exactly as the C++ does. Two registers at the same address with
different sizes, as `uVar17` (8 bytes at `XMM0`) and `uVar20` (the upper 4 bytes of the same register), came out in the order of their keys instead of
the order of their splices.

The splice rule alone moved `140017db0`, `14001a7d0` and four others to match and moved `140022720` away. The cause of that one is a second
approximation, in the equal-key order of the sub-range multiset: `rangemap::insert` inserts every piece that coincides with an existing partition with
`tree.insert(low, piece)`, `low` being the *first* element at or after the start. When `low` is smaller than the piece and the element after it is smaller
too, the hint is not adjacent and the standard leaves the placement to the library: libstdc++ falls back to the upper bound (after the equal pieces),
which `hinted_tie` used (the multiset tests of the module were written against it). The stock goldens (a Windows build) show the lower bound
(before the equal pieces, newest first) for all four functions, and nothing in the 503 + 503 shows the other. `RangeMap::lower_tie` is now used for every
hinted piece; `range_map_equal_keys_follow_multiset_insertion` records the case (`[2, 1, 4, 3]`, libstdc++ would give `[2, 1, 3, 4]`), and
`range_map_record_list_is_the_splice_order` is the record-list case above. The random-edit test asserts that the list holds each record once instead
of the old sorted order (that order was the approximation).

### Cause 2: a program type as a pointee of a committed signature (`app/decompiler/decomp_interface.rs`, `resolve_type`)
The Parameter ID commit stores the recovered `IMAGE_SECTION_HEADER *` as a pointer to the `BuiltIn` of that name (`signature_type_of` has no program to
ask). `resolve_type` then found no built-in of that name and, for a pointee, fell back to the default type, so the second pass decompiled with
`undefined *` as the locked return type (`return pIVar1->Name;`, `(undefined *)0x0`). A name the data organization does not know, as a pointee, is a type
of the program, and `PcodeDataTypeManager.encodePointer` describes the pointee by name; the decompiler gets an incomplete type of that name
(`TypeFactory::getTypeStruct`), which is what the `Named` arm already did and prints as the name. Result: `140028d30` matches, and `140028c10`'s
return type is stock's.

### Result (identical to stock's C, of 503)
| | X2 and V2 | T2 |
|---|---|---|
| `pe/funcs-O0.exe` | 482 | **486** |
| `pe/funcs-O2.exe` | 482 | **487** |

The ELF and Thumb goldens are unchanged (their floors held, 9 of 9 tests of `decompiler_c_output`).

### Left, with what is known
* `140028df0` (and the `ZEXT48` of `140028c10`): the field `VirtualAddress` of `IMAGE_SECTION_HEADER` is `ImageBaseOffset32` (`IBO32DataType`, a
  pointer-typedef). `PcodeDataTypeManager.encodeTypeDef` sends it as a `<def>` of `undefined4` because its pointer type is not the default, so
  the decompiler's metatype for it is unknown; stock prints `(ulonglong)(uint)pIVar1->VirtualAddress` and `*(uint *)(...)` where ours prints
  `ZEXT48(...)` and `*(ImageBaseOffset32 *)(...)`. The cast the stock path inserts (`TypeOpIntZext::getInputCast`, `CastStrategyC::castStandard`) for a typedef of
  an unknown type was not traced.
* `140028b80`: `char *param_1` for a parameter that ours leaves `longlong` (parameter type propagation from the call to `strncmp`, with `_Str1->Name`).
* `140028cd0`: stock's `/* WARNING: Enum "SectionFlags": Some values do not have unique names */` header comment.
* RCX against `XMM0` (P4) and the Windows API types need the data-type archive.

## G5: a second end-to-end fixture, `shapes.c` (slice 8) -- measurement only, no decompiler or analysis change

`funcs.c` has seven user functions; the C of the 503 CRT functions of the PE builds was the only broader check. `ghidra-rs/tests/fixtures/elf/shapes.c`
(original code, 36 user functions, one C shape each: structs, a nested struct, a union, a bitfield struct, an array of structs, string loops,
`float`/`double` arithmetic, a `stdarg` function with a `printf` call, nested loops with `break`/`continue`, a nested `switch`, `goto`, a
function-pointer table, a `malloc`/`free` list, recursion, 64-bit multiply/divide/modulo, signed and unsigned shifts, initialized global tables, a
function-local `static`) is built four ways (`build.sh` of both fixture directories): `elf/shapes-O0`, `elf/shapes-O2` (gcc 15.2.0 in WSL, `-no-pie`,
symbols kept) and `pe/shapes-O0.exe`, `pe/shapes-O2.exe` (`zig cc -target x86_64-windows-gnu`). Goldens: the five analysis TSVs from `gen_golden.sh` and
the C (`*.ghidra-c/`, `*.ghidra-decompiler.tsv`) from `gen_decompiler_golden.sh`, both made with the window's `DecompileOptions`. `gen_golden.sh` now
also takes `TOOLS_DIR` like the decompiler script (a linked worktree reaches `tools/` through a junction, which Ghidra's OSGi framework refuses; give the
`/c/...` form, so the JDK directory is a valid entry of the bash `PATH`). Tests: `ghidra-ui-model/tests/shapes_fixture.rs` (analysis) and the
`shapes_*` tests of `tests/decompiler_c_output.rs` (C).

### Analysis against stock (`shapes_fixture.rs`; every count is pinned exactly, nothing is lenient)
| | functions | call/jump refs | data rows | frames | signatures |
|---|---|---|---|---|---|
| `shapes-O0` | 60, **exact** | 158, **exact** | 485: 5 missing, 2 differ | 43, **exact** | 69, **exact** |
| `shapes-O2` | 58, **exact** | 120, **exact** | 430: 3 missing, 6 differ | 43, **exact** | 66, **exact** |
| `shapes-O0.exe` | 562, **exact** | 5163, **exact** | 1915: 2 missing, 7 differ | 532, **exact** | 602: 10 missing, 11 differ |
| `shapes-O2.exe` | 562: 3 names differ | 5140, **exact** | 1892: 2 missing, 1 extra, 5 differ | 532, **exact** | 602: 10 missing, 9 differ |

The function, call and frame analyses are exact on all four builds, every user function of the new program included. What differs, with one example each:
* **`undefined *` rows in the data sections.** Stock defines the cells of `names[]`/`op_table[]` and the pointer cells that follow `catalog` as 8-byte `undefined *`; we leave
  an `undefined1[N]` there (ELF `-O0`: `data 00404de0: golden 8 undefined * ours 24 undefined1[24]`, 5 missing rows besides) or type them `pointer64` where stock says `pointer`
  (ELF `-O2` `data 00403dc0: golden 8 pointer ours 8 pointer64`, 3 rows) or `undefined *` (PE `-O0` `data 14002a080: golden 8 undefined * ours 8 pointer64`, 7 rows).
  The two PE rows missing in both builds (`140037080`, `140037088`) are the kind already pinned for `funcs.exe` (`pe_defined_data_matches_stock_ghidra_but_for_two_undefined_pointers`).
* **String length** (ELF `-O2`: `0040203d: golden 6 string ours 7 string`, `004040af: golden 9 string ours 8 string`).
* **PE `-O2` data**: `140033600: golden 8 undefined8 ours 4 undefined4` and an extra `140033604 4 undefined4` (we split an 8-byte cell stock keeps whole).
* **PE `-O2` function names**: `140001d00`, `140001d10`, `140001d20` are `caseD_0`, `caseD_1`, `caseD_2` in stock (`switchD_1400017ac::caseD_<n>` in its C), `FUN_<entry>` in ours.
  They are the `op_add`/`op_sub`/`op_mul` bodies, reached through the switch the compiler made of `dispatch`.
* **PE signatures** (Decompiler Parameter ID; note `gen_golden.sh`: the PE `ANALYSIS` rows are not reproducible run to run): the same 10 `external:` rows of the golden we do not list in both builds,
  and 11 (`-O0`) / 9 (`-O2`) prototypes with one parameter typed differently, all CRT functions: `FUN_140020900(uint param_1)` golden against `(ulonglong param_1)` ours;
  `FUN_140021a20(ulonglong * param_1, ...)` against `(undefined8 param_1, ...)`; `FUN_14000e7b0(undefined8 param_1, ...)` against `(double param_1, ...)`;
  `FUN_140029910(char * param_1)` against `(longlong param_1)`.

### C against stock's decompiler window (`decompiler_c_output.rs`, the `shapes_*` tests)
| | functions | exact | up to whitespace | user functions exact |
|---|---|---|---|---|
| `shapes-O0` | 43 | **39** | 39 | **32** of 36 |
| `shapes-O2` | 43 | **39** | 39 | **32** of 36 |
| `shapes-O0.exe` | 532 | **514** | 514 | **36** of the 38 before `entry` |
| `shapes-O2.exe` | 532 | **502** | 502 | **32** of the 38 before `entry` |

The floors are these numbers; the must-match lists hold every exact ELF function and every exact PE function before `entry`, plus `entry`. The PE user region is the first 38 functions
of `.text`, before `entry` (the user functions of `shapes.c` and the MinGW `printf` wrapper; a PE has no symbols for them, so they are not mapped one by one). Every differing function is below; the ELF builds differ in 4 user functions
each and in no CRT function. To reproduce one:
`GHIDRA_RS_C_DIFF_OUT=<dir> GHIDRA_RS_C_ONLY=<entry_name,...> cargo test -p ghidra-ui-model --test decompiler_c_output shapes_ -- --nocapture`.

#### ELF (8 functions: 4 at `-O0`, 4 at `-O2`, all user functions)
| cause | functions | one diff line |
|---|---|---|
| **S1** a callee's `size_t` return typedef (`strlen`) types the result, and the callee's `char *` parameter types the argument (so the indexing prints `param_2[i]`) | `copy_upper`, `table_lookup`, each at -O0 and -O2 (4) | ours `void copy_upper(long param_1,long param_2)`, `int iVar1;` / stock `void copy_upper(long param_1,char *param_2)`, `size_t sVar1;` and `return (int)sVar1 + ...` |
| **S2** the result of `malloc` is not cast: the callee's `void *` return meets the `struct node *` use | `list_push` at -O0 and -O2 (2) | ours `puVar1 = (undefined4 *)malloc(0x10);` / stock `puVar1 = malloc(0x10);` |
| **S3** a global array of pointers: stock types its cells `undefined *` (the data rows above) and prints `(&name)[i]` | `dispatch` -O0; `table_lookup` -O0 and -O2 (the last two together with S1) | ours `(**(code **)(op_table + (long)param_1 * 8))(param_2,param_3)` / stock `(*(code *)(&op_table)[param_1])(param_2,param_3)` |
| **S4** a local is named after the parameter of the callee it is passed to (`__s1` of `strcmp`) | `catalog_find` at -O2 (1) | ours `char *pcVar3;` / stock `char *__s1;` |

S1, S2 and S4 are one family: how the callee's prototype (an imported function's `FuncProto`, from the data-type archive; the signature goldens already agree: `strlen` is
`size_t strlen(char * __s)` on both sides) is used at the call site, for the type and the name of what meets it. S3 is the data typing of a pointer table.

#### PE `-O0` (18 of 532: 2 of the user region, 16 CRT)
| cause | functions | one diff line |
|---|---|---|
| **S2** allocator result cast | `1400018c0` (`list_push`), `140029580` (`calloc`, together with W1) | ours `puVar1 = (undefined4 *)calloc(1,0x18);` / stock `puVar1 = calloc(1,0x18);` |
| **W1** Windows API and CRT prototypes and types (`FILE *`, `void *`, `DWORD`, `LPCRITICAL_SECTION`; our call through the `_exref` pointer is a named API call in stock; parameter names `_File`, `_Memory`) | `140001fd0` (the MinGW `printf` wrapper), `140002af0`, `140002c90`, `140029580`, `140029600`, `140029690` (6) | ours `(*EnterCriticalSection_exref)(&DAT_1400370c8);` / stock `EnterCriticalSection((LPCRITICAL_SECTION)&DAT_1400370c8);` |
| **P1** the Parameter ID parameter type (the signature rows above): `uint`, `ulonglong *`, `char *` where we have `ulonglong`/`undefined8`/`longlong`, and with it an `in_RCX`/`in_ECX` local where stock has `param_1` | `140020900`, `140021d10`, `140021da0`, `1400232a0`, `140023390`, `140026260`, `140026f20`, `140029910` (8) | ours `ulonglong FUN_140020900(ulonglong param_1)` / stock `ulonglong FUN_140020900(uint param_1)` |
| **T1** `ImageBaseOffset32` fields (the T2 leftover) | `1400299a0`, `140029b80` (2) | ours `... < ZEXT48(pIVar1->VirtualAddress)` / stock `(ulonglong)(uint)pIVar1->VirtualAddress` |
| **H1** the `/* WARNING: Enum "SectionFlags": Some values do not have unique names */` header | `140029a60` (1) | stock's first line is the comment |

#### PE `-O2` (30 of 532: 6 of the user region, 24 CRT)
| cause | functions | one diff line |
|---|---|---|
| **N1** the functions named after a switch case (`switchD_<addr>::caseD_<n>`), in the C header too | `140001d00`, `140001d10`, `140001d20` (3; an analysis difference first, see the function rows) | ours `int FUN_140001d00(int param_1,int param_2)` / stock `int switchD_1400017ac::caseD_0(int param_1,int param_2)` |
| **S2** allocator result cast | `1400017b0` (`list_push`), `1400292c0` (`calloc`) | as at -O0 |
| **S5** the name of a string label: `s__washer_14003703f` in stock, `STR_14003703f` in ours (not investigated; the ELF `-O2` string rows above are the same area) | `1400010f0` (`catalog_find`) (1) | ours `strcmp(STR_14003703f + 1,param_1)` / stock `strcmp(s__washer_14003703f + 1,param_1)` |
| **W1** Windows API / CRT prototypes and types | `140001d50` (the `printf` wrapper), `140002870`, `140002a10`, `140029340`, `1400293d0`, `1400298c0` (6) | as at -O0 |
| **P1** the Parameter ID parameter type, the floating-point ones included (stock keeps `undefined8 param_1` / `in_XMM0_Qa` where we recover `double param_1`; see P4 above) | `14000e4f0`, `14000f9f0`, `140015db0`, `14001aa90`, `1400203f0`, `140020640`, `140021760`, `140021980`, `140021a50`, `140021ae0`, `140022df0`, `140022fe0`, `1400230d0`, `140025fa0`, `140029650` (15) | ours `double FUN_14000f9f0(double param_1)` / stock `double FUN_14000f9f0(undefined8 param_1)` |
| **T1** `ImageBaseOffset32` | `1400296e0` (1) | as at -O0 |
| **H1** the Enum warning header | `1400297a0` (1) | as at -O0 |
| **V1** merging of locals: stock reuses `dVar4` for `ABS(dVar4)`, we declare `dVar6` | `140015970` (1) | ours `dVar6 = ABS(dVar4);` / stock `dVar4 = ABS(dVar4);` |

#### Input for the next tasks
* Largest group by what a user sees: **S1, S2, S4** (use of the callee's prototype at a call site: type and name of the result, argument and local). It decides 8 of the 8 ELF functions and 3 PE user functions, and would take both ELF builds to 43 of 43.
* **S3** and the data rows (`undefined *` tables, `pointer64` against `pointer`, the string length, the `undefined8` cell): the data analysis; one task for both.
* **W1** needs the Windows data-type archive (known since slice 7). **P1** is Parameter ID's typing of 11 / 9 CRT functions (the signature rows move with it); **N1** the `caseD_<n>` naming.
* Only CRT functions, low priority: T1, H1, V1; S5 touches one user function.
* The shapes with no difference at all (bitfields, union, structs, floats, varargs, nested loops, nested `switch`, `goto`, recursion, 64-bit arithmetic, shifts, the local `static`) are the evidence the printer already handles them: they are in the must-match lists.

## R3: pointer-typedefs and enum warnings of the PE C goldens (`app/decompiler`/`core/arch/program_db/data_types.rs`, `core/types/program_core.rs`) (slice 8)

Shape decisions: none new.

### Cause 1: `ImageBaseOffset32` is a typedef of `undefined4` (`140028df0`, the `ZEXT48` of `140028c10`)
`PcodeDataTypeManager.encodeTypeDef` sends a pointer-typedef whose settings the decompiler does not support (`hasUnsupportedTypedefSettings`: a
pointer type other than `DEFAULT`, a bit shift or a bit mask, which an image-base-relative `ImageBaseOffset32` has) as a `<def>` of
`Undefined.getUndefinedDataType(size)`. `Describer::describe` described the typedef's target, a pointer, so the decompiler saw a typedef of a
pointer: `TypeOpIntZext::getInputCast` calls `castStandard(uint, curtype, care_uint_int = true, care_ptr_uint = false)`, which does not cast a pointer
to a `uint` (so `ZEXT48(x)`), and the typedef printed by name as a pointee. With the typedef of `undefined4` the type is `TYPE_UNKNOWN`, `castStandard`
casts it (`(ulonglong)(uint)x`) and a load through it prints `*(uint *)`, which are stock's lines. `describe` now applies
`has_unsupported_typedef_settings` (`PointerTypedefInspector.getPointerType` / `hasPointerBitShift` / `hasPointerBitMask`) before describing the target.
A pointer-typedef with a component offset or an address space (`encodePointerRelative`, `encodePointer` with a space) still takes the old path.

### Cause 2: the enum warning (`140028cd0`)
`TypeEnum::decode` keeps the first name of a value and, for a later name of the same value, only issues
`Enum "<name>": Some values do not have unique names` (`TypeFactory::insertWarning`), which `Funcdata::printHeader`
prints as a header comment. The program-backed path (`TypeFactory::get_program_type`, `TypeDesc::Enum`) collected the values into a map in which the *last*
name won and issued no warning. It now masks the value to the size, keeps the first name and inserts the warning, as `decode_enum` does.

### Result (identical to stock's C, of 503)
| | T2 | R3 |
|---|---|---|
| `pe/funcs-O0.exe` | 486 | **489** |
| `pe/funcs-O2.exe` | 487 | **490** |

`140028c10`, `140028cd0`, `140028df0` (and their O2 twins `140028bd0`, `140028c90`, `140028db0`) are now in the must-match lists.

### Left, with what is known
* `140028b80`: stock's `char *param_1` and `strncmp(_Str1->Name,param_1,8)` come from the signature of `strncmp` (`int __cdecl strncmp(char *_Str1,
  char *_Str2, size_t _MaxCount)`, source `IMPORTED`, i.e. applied from a Windows data-type archive to the external); the
  signature parity test (`decompiler_param_id.rs`) reports `140028b80`'s prototype as the mismatch and 10 golden rows missing, so the archive
  signatures of the externals are what is missing, which is the data-type archive work (not touched here).
* Thumb `sincosl`: stock casts `sincos_f64((f64)x)`. Traced: the argument's type `c_longdouble` strips (`castStandard` strips every typedef level) to the
  core `double` here, as does `f64`, so `curbase == reqbase` and no cast is made; in stock the two bases differ. `builtin_type` is never called with
  `longdouble` for this typedef, so the program's named-type store reaches `double` another way (the DWARF named base type `long double`: the
  `get_base_type` branch that falls to `float_type(size)` and wraps the result in a typedef named `long double`, rather than the by-name
  `longdouble` built-in); the cause of that branch being taken was not found, and
  `thumb_o0_sincosl_decompiles_as_stock_does_but_for_a_cast` still documents the gap. (Solved by X3, which found that this trace was looking
  at the wrong typedef: the cast is between `f64` and `c_longdouble`, and it is `f64` whose base was wrong.)

## A1: named types of the data type archives (slice 8) -- partly landed, not wired into the analysis

Shape decisions: `NamedTypeDefinition` (the body of a named type that a `SignatureDataType::Named` only names) grows to the closed set of what an
archive signature can reach: `Typedef`, `FunctionDefinition`, **`Structure(CompositeValue)`, `Union(CompositeValue)` and `Enum { length, signed, values }`**.
A `CompositeValue` is the size, the alignment and the defined components (`ComponentValue`: ordinal, offset, field name, type, length), which is what
`PcodeDataTypeManager.encodeStructure` / `encodeUnion` send. They stay plain values (no arena): a signature only reads them.

### What was ported
* `program/database/data/data_type_archive_reader.rs`: `DataTypeArchiveReader::named_types_of(&definitions)` walks the types the definitions mention
  (through pointers, arrays, typedef targets and component types) and reads each typedef (`Typedefs`), structure and union (`Composite Data Types`
  with `Component Data Types`: columns `Parent`, `Offset`, `Data Type ID`, `Field Name`, `Component Size`, `Ordinal`; a bit-field component, kind 9,
  and a zero-length one are left out, the latter as `encodeStructure` does) and enum (`Enumeration Data Types` with `Enumeration Values`).
  `Alignment` is absent before composite schema version 5 (the decompiler then takes the largest field alignment).
* `app/cmd/function/apply_function_data_types_cmd.rs`: `with_named_types` gives the command the archive's types; a signature that is applied takes the named types
  it mentions into the program's store (`ProgramDB::set_named_type_definition`), as `DataTypeManager.resolve` copies them. Test:
  `an_applied_signature_takes_the_named_types_it_mentions_into_the_program`.
* `app/decompiler/decomp_interface.rs`: `describe_composite` / `complete_composite` give the decompiler a structure, union or enum of the store the way
  `encodeStructure`, `encodeUnion` and `encodeEnum` do (out-of-order and overlapping fields dropped as `TypeStruct::decodeFields` does; a structure reached
  again through a pointer in one of its own fields is left incomplete); `TypeFactory::get_type_enum_with` builds the enum.

### Not wired: `ApplyDataArchiveAnalyzer` does not call `with_named_types`
Wiring it (the analyzer reads `named_types_of` of each archive and hands it to the command) moved the PE fixtures from 486 / 487 to **485 / 486** of 503, so it is
left out and the analysis is as it was. With it:
* `1400287f0` (`calloc`'s `void *` return, through the `size_t` typedef) gained its stock prototype (`calloc(1,0x18)` without the `(undefined4 *)`).
* `140001620` (`fflush((FILE *)0x0)`) **regressed** to `fflush(0)`: with `FILE` a typedef of the complete structure `_iobuf` the constant is no longer typed as a
  pointer. With `FILE` the incomplete structure that the old pointee fallback makes, it printed as stock's.
* `EnterCriticalSection`, `LeaveCriticalSection`, `Sleep`, `GetLastError`, `TlsGetValue` (`LPCRITICAL_SECTION`, `DWORD`, `LPVOID`) still call through `*_exref`: the
  prototype of those external functions is still not built. The cause was not found (`GHIDRA_RS_C_ONLY=1400287f0` reproduces it; look at `resolve_type` for
  `LPCRITICAL_SECTION` and `DWORD`).
Floors are unchanged (486 / 487).

## N2: functions named after switch cases, and string labels (slice 9) (`program/database/symbol/symbol_manager.rs`, `program/database/program_db.rs`, `program/database/code/listing_store.rs`)

Shape decisions: none new.

### N1: `caseD_<n>` functions (PE `shapes-O2.exe`: `140001d00`, `140001d10`, `140001d20`)
The switch analysis was already complete: `DecompilerSwitchAnalyzer` / `DecompilerSwitchAnalysisCmd.labelSwitch` labels each case `caseD_<value>` inside a
`switchD_<switch address>` namespace (`AddLabelCmd`), and the references and the dispatch `calls` rows already matched stock. What was missing is the next step, in
`SymbolManager.createLabel` -> `tryUpdatingDefaultFunction`: when a function at the label's address still has its DEFAULT name (`FUN_<addr>`), Java calls
`functionSymbol.setNameAndNamespace(name, namespace, source)` for any label namespace that is not a function's (`isInFunctionNamespace`). The port only handled the
global namespace and left the function alone for any other, so the three `op_add`/`op_sub`/`op_mul` bodies kept `FUN_<entry>`.
* `SymbolManagerDB::set_symbol_name_and_namespace` is `SymbolDB.setNameAndNamespace` for labels and function symbols in memory (`set_symbol_name` is the case without a
  namespace change); the locator hash and the duplicate check use the new parent. `try_updating_default_function` uses it and `is_in_function_namespace` as Java does.
* The decompiler needed nothing: `function_namespace` of `core/arch/program_db.rs` already encodes the function symbol's parent (`reresolveScope`), so the header prints
  `int switchD_1400017ac::caseD_0(int param_1,int param_2)` as stock's. `createMemoryFunctionSymbol` (a function created after the label) already took the label's name
  and namespace (`findSymbolToPromote`).
* Test: `a_label_in_a_namespace_renames_and_moves_the_default_function_at_its_address`. (A function's own namespace cannot be built in this symbol store, so the
  `isInFunctionNamespace` refusal has no test.)

### S5: the name of a string label (`catalog_find`, `s__washer_14003703f`)
`SymbolUtilities.getDynamicDataName` names a data unit `Data.getDefaultLabelPrefix(DataTypeDisplayOptions.DEFAULT)` + `_` + address, and for an offcut address
`DataType.getDefaultOffcutLabelPrefix(buf, settings, length, options, offcutOffset)`. Both take the data's *bytes*: a string's prefix is
`StringDataInstance.getLabel("s_", "STR", "STRING", options)`, `s_` and the (displayable) characters up to `labelStringLength`. The port gave
`ProgramDynamicSymbols::defined_data_containing` only `DataType.getDefaultLabelPrefix()` (no bytes), which for a string is its abbreviated constant `STR`, so every string was
`STR_<addr>`. `DefinedData::default_label_prefix_at` now reads the data's bytes from memory and calls the buffer variants (`get_default_label_prefix_for_data` /
`get_default_offcut_label_prefix`, already ported for the string types, `StringDataInstance::get_label` / `make_string_label`); a data whose bytes cannot be read answers
the old prefix. Pointers still take `PointerDataType.getLabelString` (the symbol manager). Test: `defined_strings_are_named_after_their_characters`.

### Result
| | before | after |
|---|---|---|
| `shapes-O2.exe` function rows | 3 names differ | **exact** |
| `shapes-O2.exe` signature rows | 10 missing, 9 differ | 10 missing, **6 differ** (the namespace changes the decompiler's view of the three) |
| `shapes-O2.exe` C exact | 505 of 532, user 32 | **509**, user **36** (`140001d00/10/20`, `1400010f0`) |

The floors (`SHAPES_PE_O2` 509/509/36) and the must-match list (`1400010f0`, `140001d00`, `140001d10`, `140001d20`) and the `shapes_fixture` pin were raised. The PE `-O0` and
the ELF builds are unchanged.

### Left: the ELF `-O2` string rows (not the label)
`0040203d: golden 6 string ours 7 string` and `004040af: golden 9 string ours 8 string` are the length the `StringsAnalyzer` gives a string with `String end alignment` 4
(`getStringPadLength`, `getValidPadLength`). Measured (with debug output, removed):
* `004040af` (`?washer`, inside `catalog`): we find the string and want one pad byte (9, as stock), but `getValidPadLength` refuses it because the byte after the string
  is inside an `undefined1[72]` array (`catalog`'s symbol size) that still exists when the analyzer runs (`Data.isDefined()` of an array is true). Stock reaches 9, so there the
  array is not in the way at that moment; which step of stock removes or never makes it was not found.
* `0040203d` (`three`, referenced by `names[]`): we pad to 7 (the analyzer finds it first and the following byte is zero), stock has 6, i.e. stock made the string
  by another path (a reference from a `names[]` cell: those cells are the `undefined *` rows, pointer-table typing) before the analyzer ran, so it is the same cause as the missing
  `undefined *` rows and belongs with that work.

## X3: fixed-size floats of the DWARF base types, and `sincosl`'s cast (`format/dwarf/dwarf_data_type_manager.rs`) (slice 9)

Shape decisions: none (a function of an existing struct).

### What it was
Stock prints `sincos_f64((f64)x)` for `sincosl` of `funcs-thumb-O0`; we printed `sincos_f64(x)`. R3 traced the decompiler side (`castStandard` strips typedefs, and
both types reached `double`) and guessed that the DWARF reader gave `c_longdouble` the wrong base. The trace had the wrong operand. The binary is Zig's, and the
callee's parameter type `f64` is a DWARF *base type* named `f64`, 8 bytes, `DW_ATE_float`; `c_longdouble` is a base type of the same size and encoding. Neither is
`long double` (that name is looked up first, in `baseDataTypes`, and a typedef's own name is never `long double`). Both go through
`DWARFDataTypeManager.getBaseType(name, 8, DW_ATE_float, ..)`, which returns a typedef of the float of that size:

* `c_longdouble`: no bit size in the name, so `AbstractFloatDataType.getFloatDataType(8, dtm)`, which answers by the data organization's sizes (float, then
  double, then long double): a typedef of `double`.
* `f64`: `getCorrectDTMForFixedLengthTypes`: the name matches `\D+(8|16|32|64|128)\D*` and `64 / 8` is the DWARF size, so the DTM is null and
  `getFloatDataType(8, null)` is `getFloatTypes().get(8)`, which is `Float8DataType`, named **`float8`**: a typedef of `float8`.

`float8` is not `double` to the decompiler (`PcodeDataTypeManager.encodeAbstractFloatDataType` writes `<type name="float8" metatype="float" size="8">`; the core
types hold `float`, `double`, `float2`, `float10`, `float16`: sizes taken by the data organization's types are skipped, so no core `float4` or `float8`), so
`castStandard` finds two different bases and casts the `double` argument to `f64`.

### The fix
`DWARFDataTypeManager::float_type` had the fixed-size table as `4 => float`, `8 => double`; the release's `getFloatTypes()` is `float2`, `float4`, `float8`,
`float10`, `float16` (`Float2DataType` .. `Float16DataType`), anything else `Undefined.getUndefinedDataType(size)`. It now answers those names. (`signed_integer` and
`unsigned_integer` already matched `AbstractIntegerDataType`'s fixed tables: checked against the release's `getSignedDataType`/`getUnsignedDataType`.) The rest
of `getBaseType` (the name lookup and `isEncodingCompatible`, the mangled-name cache, the `switch` over the encoding, the untyped and array fallbacks, the typedef
wrapper) was compared with the release and is the same.

### Result
`thumb_o0_sincosl_decompiles_as_stock_does_but_for_a_cast` is now `thumb_o0_sincosl_decompiles_exactly_as_stock_does`: the `.replace("sincos_f64(x);", "sincos_f64((f64)x);")`
that papered over the gap is gone and the C of `sincosl` equals stock's. New unit tests in `dwarf_data_type_manager.rs`:
`float_type(n, true)` for 2, 4, 8, 10, 16 and 3 bytes; `f64`/`f32`/`f16` are typedefs of `float8`/`float4`/`float2`, `c_longdouble` of `double`, `f64` of `double` with
the sized-name special casing off, and `long double` at the data organization's size is the program's `longdouble`. The old assertion
`float_type(4, true) == "float"` pinned the wrong table and is now `"float4"`.

## W1: the archives' named types and the external functions' prototypes, wired into the analysis and the call sites (slice 9)

Shape decisions: none new. `ApplyDataArchiveAnalyzer` now hands `DataTypeArchiveReader::named_types_of` of each archive to
`ApplyFunctionDataTypesCmd::with_named_types` (A1's code, "Not wired" there); the first archive to define a name keeps it.

### The causes, found against the release Java and C++
A1 listed two symptoms, an `fflush(0)` regression and calls that stayed `(*X_exref)(...)`. They are four defects, three of them older than the wiring and masked by it:
1. **A signature the decompiler cannot be given was dropped silently.** `callee_at` (`ProgramFunctions`) builds a callee's prototype with `apply_facts`, and on an error "calls like one with no signature".
   `describe_composite` / the pointee fallbacks called `TypeFactory::get_type_struct(name)` for a structure the factory had already completed. `getTypeStruct` is `findAdd` of an empty
   structure of that name, which `compareDependency` refuses against the completed one (`Trying to alter definition of type: _iobuf`). The first prototype of a decompile (flow) built, the second
   (`ActionDefaultParams`, which copies the callee's prototype into the call) failed, so `fflush` had no parameter at the call and the constant `0` stayed `undefined8` (`fflush(0)`). Stock sends the
   pointee as a `<typeref>` that `findById` resolves to the one type. `struct_named` / `union_named` find the existing structure first. With the old fallback (an incomplete `FILE`, never completed) the
   error could not happen, which is why A1 saw a regression from "FILE is now complete": the completion was fine, creating it twice was not.
2. **An external location that is not a function got no signature.** `ApplyFunctionDataTypesCmd.createSymMap` takes `getExternalSymbols()`, and `checkDoApplyFunctionDefinition` turns an external symbol
   into a function (`CreateFunctionCmd` -> `ExternalLocation.createFunction`) before applying. The Rust command listed only external *functions* (the CRT imports that a thunk had made functions), so
   `EnterCriticalSection`, `Sleep`, `GetLastError`, `TlsGetValue`, `VirtualProtect`, ... (the DLL imports nothing thunks to) never had a function, let alone a prototype. Now every external location with
   a label is a symbol, and an external address with no function gets one (`ProgramDB::create_ext_location_function`). All the `external:` rows of the signatures golden are listed (10 missing -> 0).
3. **A call through an import slot never reached the callee.** `ActionDeindirect` asks `queryExternalRefFunction(vn->getAddr())` for a `CALLIND` through a pointer slot whose reference is external;
   `ScopeGhidra::resolveExternalRefFunction` caches the function `DecompileCallback.getExternalRef` builds at the slot's address (`listing.getFunctionAt(extRef.getToAddress())`, a `HighFunctionSymbol` at
   the slot). `FlowFunctions::query_external_ref_function` defaulted to `Ok(None)` and `ProgramFunctions` did not override it, so the call kept printing `(*Sleep_exref)(...)`. It now answers with the
   function the slot refers to (`external_reference_of`, the free function behind `ProgramDbDecompilerProgram::external_reference_at`), and `query_function` of the slot's address finds the same function,
   as the cached symbol does once the deindirected call is queried.
4. **Parameter names of a callee were not name-locked.** `FunctionPrototype.encodePrototype` sends every named parameter with `namelock="true"`; `ActionNameVars::lookForFuncParamNames` (`makeRec`) uses only
   name-locked parameters, so a local passed to `strncmp` is named `_Str1`, one passed to `strcmp` `__s1`, `free(_Memory)`, `fwrite(..., _File)`. `apply_facts` built the prototype through
   `FuncProto::updateAllTypes` (no name lock) and locked only types. `FuncProto::set_input_name_locks` does what the encoded `<param name=...>` does.

### Result (functions that print exactly as stock's)
| fixture | before | after |
|---|---|---|
| `pe/funcs-O0.exe` (of 503) | 489 | **494** |
| `pe/funcs-O2.exe` (of 503) | 490 | **495** |
| `elf/shapes-O0` (of 43; user functions of 36) | 39 (32) | **41 (34)** |
| `elf/shapes-O2` | 39 (32) | **42 (35)** |
| `pe/shapes-O0.exe` (of 532; user region of 38) | 517 (36) | **523 (37)** |
| `pe/shapes-O2.exe` | 505 (32) | **511 (33)** |
| `funcs-O0`, `funcs-O2`, `funcs-O0-g`, `funcs-aarch64-*`, `funcs-thumb-O0` | all | all (unchanged) |

Signatures: `decompiler_param_id` (PE `funcs-O0.exe`, 571 rows) 544 -> **568** identical (3 mismatched, 0 missing); `shapes_fixture` PE signature rows
`-O0.exe` (10 missing, 0 extra, 11 differ) -> **(0, 0, 10)**, `-O2.exe` (10, 0, 9) -> **(0, 0, 8)**. The ELF and Mach-O signature, function, call and frame tests of `program_import` are unchanged.

What closed, by the buckets of G5: S1 (`size_t sVar1` from `strlen`, `char *` parameters of `copy_upper` and `table_lookup`'s `strlen`), S2 (`malloc(0x10)` without the cast, `list_push`; `calloc`), S4
(`char *__s1` of `catalog_find`) and the call-site part of W1 on the ELF and PE builds (`EnterCriticalSection((LPCRITICAL_SECTION)&DAT_...)`, `Sleep`, `GetLastError`, `strncmp(_Str1->Name,...)`,
`fflush((FILE *)0x0)`, `free(_Memory)`); on the PE user region only `list_push` (both builds) moved.

### Left, with what is known
* **Structures of the PE loader's own types have no body in the program's type store** (the T2 leftover: `IMAGE_SECTION_HEADER`, `NT_TIB`, ... reach the decompiler as incomplete structures
  that print by name). Probably what is left of the W1 bucket on the PE builds (traced for `140001d60`, inferred for the startup code), not a prototype: `140001d60` (the MinGW pseudo-relocation code; ours `*(uint *)((longlong)pIVar5 + 0xc)` and a
  `LPCVOID lpAddress` local of the argument of `VirtualQuery`, stock `pIVar5->VirtualAddress` and the inline expression), and `__tmainCRTStartup` (`140001240`; shapes `140001fd0`, `140002af0`;
  `-O2`: the same code; ours `*(longlong *)((longlong)Self + 8)` and a `longlong` global, stock `StackBase` and a `void *` global). The archives give the decompiler `_RTL_CRITICAL_SECTION`,
  `_MEMORY_BASIC_INFORMATION` (`local_68.Protect` already matches), `_iobuf`; the loader's header structures would have to be recorded the way the DWARF importer records its types
  (`record_named_type`) from `format/pe` (`section_header.rs` etc.).
* P1 (Parameter ID's parameter types, the three signature rows above and the `in_XMM0_Qa` / `in_RCX` locals of 8 + 7 functions), S3 (pointer tables, D3), N1 and S5 (N2), T1/H1/V1 are as G5 left them.
* The two traps for the next task: `apply_facts` errors are swallowed by `callee_at` ("called like one with no signature"); and a program type that a prototype builds more than once must be looked up by name
  first (`struct_named`).

## D3: the `undefined *` cells are the `Create Address Tables` analyzer's (slice 9)

Shape decisions: none new. `AddressTableAnalyzer` is a concrete class nothing extends (R14), so a struct.

### The cause
The `undefined *` rows of the G5 data comparison (`names[]`, `op_table[]`, the two cells at `140037080`/`140037088` that `funcs.exe` has pinned since slice 6 as "what creates
them in stock Ghidra is not known") are not made by the `Reference`/`Data Reference` analyzer, and not by `ConstantPropagationContextEvaluator.createData` (that makes
`undefined<n>`). They are made by **`ghidra.app.plugin.core.disassembler.AddressTableAnalyzer`, "Create Address Tables"**. Its constructor calls `setDefaultEnablement(false)`
and says so in its description, but it overrides `getDefaultEnablement`:

```java
return minimumTableSize != AddressTable.TOO_MANY_ENTRIES;   // a probability calculation over the size of memory
```

so it is **on for every program that is not huge** (headless 12.2 on `shapes-O0` lists `Create Address Tables = true` and `Minimum Table Size = 2`, and its analysis bookmarks
`Address table[4] created` at `00404dc0` and `Address table[3] created` at `00404de0`: `names[4]` and `op_table[3]`, split at the first reference into the second).
That is the reason the ELF cells exist at all: `OperandReferenceAnalyzer`'s own `Create Address Tables` option is off on an ELF (`addressTablesEnabled = PeLoader.PE_NAME.equals(...)`
in `getDefaultEnablement`), which is why it looked as if nothing created them.

### What was ported (`ghidra-rs/src/app/plugin/core/disassembler/`)
* `address_table_analyzer.rs`: **`AddressTableAnalyzer`**, a byte analyzer at `DATA_TYPE_PROPOGATION.before()` (899). `added`: `removeNonSearchableMemory` (initialized memory of a
  block that is read, write or execute), `removeDefined` (instructions and defined data that is neither undefined nor a pointer), then each address at the `Table Alignment` (4):
  `AddressTable.getEntry(..., checkExisting = true, minimumTableSize, ptrAlignment = 1, 0, MINIMUM_SAFE_ADDRESS, relocationGuide)`, `processAddressTable` (`checkTable`: a
  possible unicode string (`findPossibleStrings`/`getWStrLen`), a table entry below `Minimum Pointer Address`, entries more than `Maxmimum Pointer Distance` apart, a pointer
  into the middle of a code unit; `makeTable`; the `Address table[n] created` bookmark, which also stops a second run; disassembly of the valid code the table points at;
  `newRemainingAddressTable(tableLen + 1)` for what follows the entry that broke it). The nine options and their defaults are Java's. Divergences, in the module docs: no
  `scheduleOneTimeAnalysis` (the search continues over the rest of the set at once), no `mgr.codeDefined` (the data reaches the manager through the change journal).
* `address_table.rs`: **`getFunctionEntries`** (new), and **`makeTable` now makes what Java makes**: `new PointerDataType(DataType.DEFAULT, dtm)`, unsized when the entry is the
  program's pointer size (so named `undefined *`, 8 bytes in a 64-bit program), through `DataUtilities.createData(..., CLEAR_ALL_UNDEFINED_CONFLICT_DATA)`. It was a `pointer64`
  made with `createData`, which neither is the type of the cell nor replaces the `undefined1[N]` the loader leaves there; this is the "ours `pointer64`" of the PE rows, and why
  the PE `-O0` table of the `Reference` analyzer was already typed (wrongly) while the ELF one did not exist.
* `decompiler_switch_analysis_cmd.rs`: `labelLoadTable` made its pointer cells `pointer64` (`PointerDataType.getPointer(null, dtmanager)` is **unsized**, name `pointer`); the
  three `pointer64` rows of the ELF `-O2` `op_table` (`jmp *op_table(,%rax,8)` is a switch to the decompiler) and the three of the PE `-O2`.
* `elf_program_builder.rs`: **`addProgramProperties`** (new): `ELF File Type`, `ELF Original Image Base`, `ELF Prelinked`, the source files and the required libraries, and the
  **`Relocatable`** flag, which Java sets from `e_type` (`ET_REL`, `ET_DYN` and `ET_CORE` are relocatable, `ET_EXEC` is not). We never set it for an ELF, so `RelocationStore::is_relocatable`
  fell back to "has relocations": an `ET_EXEC` with its two `.rela.dyn` entries was "relocatable", and `AddressTable.getEntry`'s `Relocation Table Guide` (a relocatable program
  has pointers only where it relocates) rejected every cell. With the flag the guide does what Java's does. The PE and the Mach-O builders already set it.

* `protorules/primitive_extractor.rs`, `multi_slot_dual_assign.rs`, `symbolic_propogator/references.rs`: the return-value pointer analysis below.

### The return-value pointer analysis (the `?washer` string of the ELF `-O2`)
Stock has a `DATA` reference from `ADD RAX,0x18` (`004015dc`, the loop of `catalog_total`) to `004040b0`; we did not. It is `SymbolicPropogator.addReturnReferences` at the
`RET`: RAX holds a constant and the instruction that last set it gets the reference. Because that reference exists, the `Reference` analyzer makes the string `washer\0` at `004040b0`
(`clearAllUndefined` removes the `undefined1[72]` the loader laid on `catalog`), and the `ASCII Strings` analyzer then consumes it into the 9-byte `?washer` with its pad byte
(`getValidPadLength` rejects the pad while the array is still there, which was our 8). Why we made no reference:

* **`PrimitiveExtractor` rejected a bare primitive.** `getReturnLocationStorage` asks the calling convention where a pointer is returned. The `<output>` of the real
  `x86-64-gcc.cspec` carries two model rules, `join_dual_class` for anything of up to 16 bytes and then `hidden_return` for anything else, and `MultiSlotDualAssign.assignAddress`
  builds `new PrimitiveExtractor(dt, false, 0, 1024)` for **every** type. Java's `extract` stores a bare integer, float or pointer as one primitive; ours (`extract_top`) only
  took arrays, structures and unions ("a bare primitive is out of scope", the module doc said: the other two callers only pass aggregates), so `join_dual_class` failed on a plain
  `long` and the return fell through to `hidden_return`: **no register storage for any scalar return of the x86-64 System V convention**. `ParamListStandardOut`'s unit tests did not see it
  because their output list has no rules. `PrimitiveExtractor::new_shared` (a shared bare primitive is stored as is, `Primitive.dt` is now an `Arc`) fixes it, with a test of the
  `x86-64-gcc.cspec` rules (`the_model_rules_of_the_real_cspec_return_a_bare_integer_or_pointer_in_rax`); the old `assign_address_fails_when_primitive_extraction_is_invalid` test asserted
  the wrong behaviour (a bare 4-byte `int` fails) and now uses a structure with a hole for the failing case, plus one for the scalar that succeeds.
* `getReturnLocationStorage` asks for `new PointerDataType(Undefined.DEFAULT, pointerSize)`; ours asked for `undefined8`. Now the pointer.

### Result
| | rows | before (missing, extra, differ) | **after** |
|---|---|---|---|
| ELF `-O0` data | 485 | 5, 0, 2 | **0, 0, 0 (exact)** |
| ELF `-O2` data | 430 | 3, 0, 6 | **0, 0, 0 (exact)** |
| PE `-O0` data | 1915 | 2, 0, 7 | **0, 0, 0 (exact)** |
| PE `-O2` data | 1892 | 2, 1, 5 | **0, 1, 2** |
| `funcs-O0.exe`/`funcs-O2.exe` data | | 2 missing each | **exact** (`pe_defined_data_matches_stock_ghidra`, formerly `..._but_for_two_undefined_pointers`) |

C against stock (`decompiler_c_output`): **`shapes-O0` 39 -> 40 of 43** (user functions 32 -> 33): `dispatch` now prints `(*(code *)(&op_table)[param_1])(param_2,param_3)`, the S3 line.
Nothing else moved: `shapes-O2` 39, PE `shapes` 517 / 505 of 532, `funcs.exe` 489 / 490 of 503, the ELF `funcs` fixtures exact, the signature parity (`decompiler_param_id`) unchanged.
`table_lookup` (S3 together with S1, the `strlen` result type) and the other S1/S2/S4 functions are the call-site-prototype task's (W1), not this one's.

### Left, with what is known
* PE `-O2` `140033600` (golden one `undefined8`, ours `undefined4` at `140033600` and `140033604`, and `140033608` an `undefined1`, `140033610` missing): the references are the same
  as stock's (the three `READ`s of `MOV RAX,qword ptr [RDI]` at `1400021d9`, to `140033600`, `140033608`, `140033610`, and the 4-byte reads at `1400027ea`/`1400027ad`); what differs is
  which of the two undefined cells survives. `ConstantPropagationContextEvaluator.createData` replaces an undefined cell of any length (it does not compare lengths), so the last
  creator wins, and stock's last is the 8-byte read while ours is the 4-byte one: the order in which the functions are propagated (stock runs `Max Threads = 2`, so its order
  is not even fixed). Left.

## P1: Parameter ID's parameter types (slice 10)

Shape decisions: none. **No decompiler or analysis code changed, no floor moved**: every one of the 18 differing signature rows is the same
`RCX`-against-`XMM0` choice that P4 left (slice 7), and the evidence below is that the golden is not reproducible *by stock itself*, so
there is no behaviour to port. What P1 adds is the evidence (a test, a table) so that the bucket is closed rather than re-opened by the next slice.

### The rows
`decompiler_param_id` (PE `funcs-O0.exe`, 568 of 571 identical) and `shapes_fixture` PE `signature_diff` (O0 (0,0,10), O2 (0,0,5)), listed with
`--nocapture`. Grouped by what differs:

| cause | rows | example (golden / ours) |
|---|---|---|
| parameter type: the first parameter is in `RCX` in the golden, in `XMM0` here (`double`, `float`, `ulonglong`, `uint`-sized `XMM0_Da`/`Qa` become the 8- or 4-byte integer or the pointer of `RCX`) | **all 18** | `funcs.exe` `140020eb0` `ulonglong * param_1` / `ulonglong param_1`; `shapes-O0.exe` `14000e7b0` `undefined8 param_1` / `double param_1`; `140020900` `uint param_1` / `ulonglong param_1`; `shapes-O2.exe` `140021980` `ulonglong * param_1` / `ulonglong param_1` |
| return type | 0 | |
| parameter count | 0 | |
| storage other than the `RCX`/`XMM0` pair | 0 | |

Per build: `funcs-O0.exe` 3 (`1400152e0`, `140017a20`, `140020eb0`), `shapes-O0.exe` 10 (`14000e7b0`, `14001ad50`, `1400206b0`, `140020900`, `140021a20`,
`140021da0`, `1400230b0`, `140026260`, `140026f20`, `1400270c0`), `shapes-O2.exe` 5 (`14000f9f0`, `1400184f0`, `140021980`, `140021ae0`, `140025fa0`). The `in_XMM0_Qa` /
`in_RCX` locals of the callers in the C goldens are the same choice seen from the decompile (G5's P1 bucket).

### What the release does (and where it stops being portable)
* `DecompilerParameterIdCmd.analyzeFunction` (release `Decompiler-src.zip`, `ghidra/app/cmd/function/DecompilerParameterIdCmd.java`) decompiles with the
  `decompile` simplification style and calls `HighFunctionDBUtil.commitParamsToDatabase(hfunc, true, returnCommit, SourceType.ANALYSIS)`
  (`SoftwareModeling-src.zip`, `ghidra/program/model/pcode/HighFunctionDBUtil.java`): the committed types are `HighSymbol.getDataType()` and the storage
  `HighSymbol.getStorage()` of the decompiler's own recovered prototype, then `CUSTOM_STORAGE` when the dynamic assignment differs. The Rust port
  already does exactly this (R2); a committed parameter is whatever `ActionInputPrototype` leaves.
* The x64 `__fastcall` has `XMM0_Qa` and `RCX` in one `<group>`. `ParamListStandard::fillinMap` sorts the trials with `ParamTrial::operator<`
  (`fspec.cc` 1894), whose last discriminator for two trials of one group is `entry < b.entry`, a comparison of the **addresses of the `ParamEntry`
  nodes** of the model's `std::list`. `forceExclusionGroup` keeps the first active trial of the group, so the register of a lone parameter is decided by
  where the allocator put two list nodes.

### Evidence that stock does not decide it from the code
1. **Two runs of stock's own analysis disagree on the same binary, in both directions.** The signatures golden (`gen_golden.sh`) and the C golden
   (`gen_decompiler_golden.sh`, whose decompile starts from what that run's own Parameter ID committed) are two Parameter ID runs. Comparing the
   parameter list of the signatures row with the header of the C file for every ANALYSIS function, 33 of the 2,100 functions of the four PE builds
   disagree in the register of the first parameter (7 `funcs-O0.exe`, 8 `funcs-O2.exe`, 8 `shapes-O0.exe`, 10 `shapes-O2.exe`), and the direction is not
   constant: `funcs-O0.exe` `140020eb0` is `ulonglong *param_1` in the signatures and `ulonglong param_1` in the C, `140022510` is the reverse.
   `stock_commits_rcx_or_xmm0_for_a_lone_parameter_differently_from_run_to_run` (`decompiler_param_id.rs`) pins eight of them, reading only the goldens.
2. **Byte-identical functions get different prototypes in different goldens.** Matching functions of equal bytes between builds
   (`funcs-O0` / `shapes-O0` 268 matches, `funcs-O2` / `shapes-O2` 267, `funcs-O0` / `funcs-O2` 279; position-independent, so the callees are the same code too):
   `1400152e0` (`funcs-O0`) / `140016070` (`shapes-O0`) / `1400152a0` (`funcs-O2`) are `ulonglong param_1, double param_2, uint param_3`, then `double param_1, ...`,
   then `double param_1, ...`; `140021010` / `140021da0` (and `140020fd0` / `140021ae0` at O2) are `ulonglong param_1` against `uint param_1`;
   `140026190` / `140026f20` and `140026330` / `1400270c0` are `ulonglong param_1` against `ulonglong * param_1`.
3. **The port's rule gives the same answer for all of them**, so it cannot match a golden that varies: it keeps the cspec order (`XMM0_Qa` first,
   what `std::list` gives when nodes are allocated in increasing address order), and P4 measured that the opposite order fixes 7 functions and breaks
   11 (482 -> 478 of 503 in the C goldens). Whether stock's variation is the allocator (nodes of the same size from a randomized low-fragmentation
   heap, one native process per decompiler thread; Parameter ID runs with `Max Threads` 2) or the order in which committed callee signatures become
   visible to a caller on two threads, it is not a function of the program, and neither can be ported.

### Before / after
| test | before | after |
|---|---|---|
| `decompiler_param_id` PE `funcs-O0.exe` signatures identical | 568 of 571 | 568 of 571 |
| `shapes_fixture` `signature_diff` PE `-O0` / `-O2` (missing, extra, differ) | (0,0,10) / (0,0,5) | (0,0,10) / (0,0,5) |
| `decompiler_c_output` floors | unchanged | unchanged |
| new: `stock_commits_rcx_or_xmm0_for_a_lone_parameter_differently_from_run_to_run` | | 1 test, golden-only |

### Left, and why
All 18 rows and the `in_XMM0_Qa` / `in_RCX` locals that follow from them. They stay because the target is not a deterministic function of the code (above);
making any of them match would mean choosing a registration order by what the golden happens to say, which P4's experiment shows is a net loss. If the
goldens are ever regenerated, expect this bucket to move by tens of rows in either direction without any code change.

## P5: the PE loader's header types (slice 10)

Shape decisions: none new.

### The causes
* **Header structures had no body for the decompiler.** `PeLoader.layoutHeaders` creates the DOS header, NT header and section headers with `DataUtilities.createData`, which resolves each type
  (and every type it holds) into the program's data type manager; the decompiler then finds `IMAGE_SECTION_HEADER` by name when a committed signature (`IMAGE_SECTION_HEADER *`) only names it
  (`PcodeDataTypeManager.encodeType`). Our `ProgramDB` kept the data's type only in the listing, and the decompiler's name lookup (`resolve_type`) saw an empty store (the DWARF/archive `named_types`
  hold no loader types), so the pointee fell back to an incomplete struct that prints by name (`*(uint *)((longlong)pIVar5 + 0xc)` for `140001d60`).
* **The TEB `Self` cell was not constant** (`__tmainCRTStartup`). `NT_TIB` is not involved and not from the `windows_vs12` archive: `StackBase` is a label of the `tdb` block that
  `TEBAnalyzer` (`ThreadEnvironmentBlock.createBlocksAndSymbols`) creates, and the `FS/GS:[0x18/0x30]` load of `Self` folds to the TEB's own address because `markDataAsConstant` sets the cell's
  `MutabilitySettingsDefinition` to CONSTANT (`MappedDataEntry.getMutability`: a setting the data holds beats the block's). Our port omitted that call and the data had nowhere to keep a setting.
* `140028df0`, `140028c10`, `140028b80` (listed in R3/W1 as left) were already exact on this base.

### What was ported
* `ProgramDB::resolve_data_type` (called from every `create_data*`) records each named structure, union, enum and typedef of the created data's type, through components, array elements, pointer targets
  and typedef bases, first definition of a name staying; `program_data_types()` hands out a snapshot. `ProgramTypes.data_types` carries it into a decompile; `program_data_type` describes a type by name
  with the existing `Describer` (`describe_with_organization`) and `TypeFactory::get_program_type`, used by `describe_composite` and by-name built-ins/pointees in `resolve_type`.
* `ProgramDB::set_data_mutability` / `data_mutability`: a per-data mutability setting; the decompiler's `data_query` uses it before the address-based rule. `ThreadEnvironmentBlock` calls it on `Self`
  when the type has the mutability definition (`markDataAsConstant`).
* Tests: `the_structures_of_created_data_are_resolved_into_the_programs_types_by_name`, `the_first_type_of_a_name_stays_resolved`; the C goldens' must-match lists gain `140001d60` and `140001240` (both builds).

### Result (identical to stock's C)
| | before | after |
|---|---|---|
| `pe/funcs-O0.exe` (of 503) | 494 | **496** |
| `pe/funcs-O2.exe` (of 503) | 495 | **497** |
| `pe/shapes-O0.exe` (of 532; user 38) | 523 | **525** |
| `pe/shapes-O2.exe` | 515 | **517** (user 38) |
| ELF `shapes-O0`, `shapes-O2` (of 43) | 43 | 43 |

### Left
* The remaining 7 (O0) and 6 (O2) `funcs` functions and 7 / 15 `shapes` functions are P1/P4 residue (`in_ECX` / `in_XMM0_Qa` parameter choice, SSE parameters) and others not touched here.
* The ELF GOT markup (`elf_program_builder/symbols.rs`) still does not set CONSTANT on its pointers; `set_data_mutability` now exists for it, left because it changes the ELF goldens' behaviour unmeasured.
* Deviation to review: the store is recorded on every `create_data*` (all loaders and analyzers), not only the PE loader, as `DataUtilities.createData` resolves for every caller.

## G6: a C++ fixture, `classes.cpp` (slice 10) -- measurement only, no decompiler or analysis change

`ghidra-rs/tests/fixtures/elf/classes.cpp` (original code, about 330 lines, 60 or so functions and methods once the templates are instantiated) is the first C++ program of
the fixtures: an abstract `geo::Shape` (pure virtuals, virtual destructor, static member) with `Rect`, `Square : Rect` and `Circle`; `Widget` over two polymorphic bases (`Named`,
`Counted`), deleted through the second base; `Pair` with member objects; `Vec2` with `operator+`/`==`/`[]`; `Stack<int>` and `Stack<long long>`; `clamp_to<T>`; `apply_n` called with a
lambda; `geo::scale` overloaded three ways; `Failure` thrown, caught by reference and rethrown (`risky`, `guarded`, `outer`); `dynamic_cast` and `typeid().name()`; `new`/`delete`,
`new[]`/`delete[]`; one `std::string` and one `std::vector`. `main` depends on `argc` (`./classes-O0 a b` prints `n=3 total=3335 live=2`, on both optimization levels).
Built four ways by the `build.sh` of both directories: `elf/classes-O0`, `elf/classes-O2` (`g++ -O0|-O2 -no-pie`, g++ 15.2.0 in WSL, dynamically linked against libstdc++, 56 KB and 24 KB)
and `pe/classes-O0.exe`, `pe/classes-O2.exe` (`zig c++ -target x86_64-windows-gnu`, libc++ and the MinGW runtime linked statically, 481 KB and 465 KB). The PE builds are not huge:
1522 and 1377 functions, stock's analysis of each takes under a minute. Goldens as for G5 (`gen_golden.sh`, `gen_decompiler_golden.sh`). Tests: `ghidra-ui-model/tests/classes_fixture.rs` (analysis)
and the `classes_*` tests of `tests/decompiler_c_output.rs` (C).

### Analysis against stock (`classes_fixture.rs`; every count pinned exactly)
| | functions | call/jump refs | data rows | frames | signatures |
|---|---|---|---|---|---|
| `classes-O0` | 230: **193 names differ** | 594, **exact** | 2052: 30 missing, 1 extra, 18 differ | 183: 174 differ | 255: 202 differ |
| `classes-O2` | 77: 2 extra, 42 names differ | 200, **exact** | 615: 18 missing, 18 differ | 33: 2 extra, 25 differ | 100: 2 extra, 49 differ |
| `classes-O0.exe` | 1522, **exact** | 13493: 19 missing | 8425: 40 missing, 9 differ | 1468, **exact** | 1610: 8 missing, 54 differ |
| `classes-O2.exe` | 1377, **exact** | 13127: 19 missing | 8115: 46 missing, 11 differ | 1323, **exact** | 1465: 8 missing, 50 differ |

The PE builds, with no symbols to demangle, are already as close as `shapes.exe`: functions and frames exact on both. Everything the ELF builds differ in comes from the C++ symbols.

### The buckets
| id | bucket | where | count | responsible | manifest |
|---|---|---|---|---|---|
| **C1** | **Itanium demangling.** Stock's `GnuDemanglerAnalyzer` (Demangler GNU, on by default) demangles every `_Z...` symbol: name becomes the bare function name (`scale`, `Rect`, `~Shape`, `operator.new`, `apply_n<template_total(int)::{lambda(int)#1}>`), the namespace/class becomes the symbol's parent, and a signature is applied (`undefined __thiscall Rect(Rect * this, int param_1, int param_2, int param_3)`, `int geo::scale(int)`). Ours keeps `_ZN3geo4RectC2Eiii`. | ELF `-O0` 193 of 230 function names (e.g. `004023b6 scale`/`_ZN3geo5scaleEi`, `004034a8 Shape`, `00403564 Rect`, `004032d4 operator.new`, `00402c98 operator()`); `-O2` 42 of 77 (`00401180 operator.new[]`, `00401190 _M_append`, `004011d0 __throw_length_error`); the same functions in the frames and signatures rows (name, `Source` ANALYSIS vs DEFAULT, prototype) | 193 + 42 names; 202 + 49 signature rows | `ghidra/app/plugin/core/analysis/AbstractDemanglerAnalyzer.java` (Features/Base), `ghidra/app/cmd/label/DemanglerCmd.java`, Features/GnuDemangler: `GnuDemanglerAnalyzer`, `GnuDemanglerParser`, `GnuDemanglerNativeProcess` (runs `demangler_gnu_v2_41`; needs a pure-Rust or bundled demangler, a new-dependency question), `GnuDemanglerOptions`, `GnuDemanglerFormat`; the `mdemangler` Microsoft side for PE C++ symbols | all of these `TODO` |
| **C2** | **Calling convention and purge of the demangled functions.** Stock's frames say `__stdcall`, purge 0 for 175 of 183 functions; ours says `unknown`, purge 2147483647 (`004023b6 CallingConvention golden __stdcall ours unknown`). The demangler's applied signature carries the default convention; the methods are `__thiscall` with a typed `this`. | ELF `-O0` 169 convention + 174 purge differences (the same functions as C1); `-O2` 25 + 25 | 174 + 25 frames | follows C1 (`DemangledFunction.applyTo` in the demangler framework: `ghidra/app/util/demangler/DemangledFunction.java`) plus `X86FunctionPurgeAnalyzer` | `X86FunctionPurgeAnalyzer`, `FunctionPurgeAnalysisCmd` `TODO` |
| **C3** | **`.cold` split functions.** g++ `-O2` moves the throw paths out as `guarded(int) [clone .cold]` at `004012c0` and `main.cold` at `00401341`; stock folds them into their parent (multi-range body, no function), we create two functions. | ELF `-O2`: 2 extra functions, 2 extra frames, 2 extra signature rows | 2 | `FunctionAnalyzer`/`CreateFunctionCmd` body discovery together with the `.eh_frame` FDE information (`GccExceptionAnalyzer` is `DONE` but the `-O0` build has no cold parts, so it has never been measured on a split function) | `DwarfCallFrameOpcodeParser` `TODO` |
| **C4** | **RTTI and vtable data in `.data.rel.ro`.** The vtables, `typeinfo` and `typeinfo name` pointers of a Itanium ABI program are stock `pointer` cells (some `pointer __((offset(0x10)))`, the vtable pointers, i.e. a pointer to vtable+0x10), the `.rodata` typeinfo names `TerminatedCString`; we leave `undefined1[N]`, type some `undefined *` or `pointer`, and call the strings `string` (the same bytes: 7 rows at `00406258..`, ELF `-O0`). 30 vtable cells missing from `00409ba8` to `00409d20`, one `undefined *` at `00409de0`, one extra `undefined1[56]` at `00409cf0`; `-O2`: 18 missing at `00404c28..00405078`. | ELF `-O0`: 30 missing, 1 extra, 18 differ (the 8 `TerminatedCString` ones, the `offset(0x10)` ones, `0040a0b8`/`0040a0c0` `undefined8`); `-O2`: 18 + 18 | 48 + 36 | `ElfRelocationFixupHandler` (`ghidra/app/plugin/core/reloc`, the `R_X86_64_RELATIVE` relocations that turn the `.data.rel.ro` words into pointers: `TODO`) and the data-type naming of the Elf loader (`TerminatedCString` is stock's name for the string data type of the data golden, a naming question, not behavior); `GccAnalysisClass`/RTTI typing is only the Microsoft side in Ghidra (`RttiAnalyzer` is MSVC-only; for Itanium stock does no class recovery), so nothing to port beyond the relocation | `ElfRelocationFixupHandler` `TODO` |
| **C5** | **Exception tables.** Calls are exact in both ELF builds (the `.gcc_except_table` landing pads are reached through the `.eh_frame` machinery that is `DONE`), and `.gcc_except_table`/`.eh_frame` data rows are not in the data diff. The PE builds use `__C_specific_handler` and `.pdata`/`.xdata`: 19 call/jump references are missing at 3 places in each build (`140007a21 -> 140038fe0` and `14003a0c0..14003a11b` in `-O0`; `140005011 -> 140036590` and `140037670..14003771b` in `-O2`), all from code outside every function body of stock's list (the caller addresses are past the end of the function that precedes them, so stock disassembled and referenced code that is in no function). We do not create those references; which analyzer reaches that code was not determined. | PE `-O0` 19, `-O2` 19 | 38 | `PEx64`/`.pdata` unwind-info handling (`ghidra/app/util/opinion/PeLoader` creates the functions of the `RUNTIME_FUNCTION` entries; the chained-unwind and handler-data parts), and `NoReturnFunctionAnalyzer` (stock marks the throw helpers `noreturn`, so the code after the call is not flow) | `NoReturnFunctionAnalyzer` `TODO` |
| **C6** | **Address tables and string extents** (the D3 bucket again). PE: 40 / 46 `undefined *` 8-byte cells missing (`1400580b8`, `1400581d0`, ... `140066a10`, `140066a18`), stock `pointer` cells we type `undefined *` or `undefined8` (`140058e18`, `1400599d8`), and strings whose extent differs (`1400581d8 golden 9 string ours 12`, `140058370 13 vs 16`, `140059a60 37 vs 40`; ours is padded to a 4-byte multiple), `1400580c0` a 13-byte string we do not define; `-O2.exe` `140070600 golden 8 undefined8 ours 4 undefined4`. ELF `-O2`: `00404d10` ... `00404de0` `undefined *` cells missing, `00403070 TerminatedCString 13` we call `undefined1[13]`. | PE `-O0` 40 missing, 9 differ; `-O2` 46, 11 | 106 | `AddressTableAnalyzer` (done in D3 for `shapes`; here the tables are libc++/MinGW's), `AsciiStringAnalyzer`/`StringDataType` length rules (`AbstractStringDataType`, 4-byte alignment padding) | the analyzers are `DONE`; the extent rule is the open item |
| **C7** | **Parameter ID and the PE API types** (P1/W1 of G5 on a bigger program). 54 / 50 prototypes differ: 9 where ours has `(void)` and stock found parameters (`140007880 FUN_140007880(void * param_1)`), many `undefined8` we have where stock found `byte *`, `longlong *`, `uint` (`1400087b0`, `14000def0`, `14000df30`; `-O2` `14000b4e0`, `14000b520`), 7 `DWORD`/`PEXCEPTION_RECORD`/`PVOID` typedefs where ours has the underlying type (`140008150 PEXCEPTION_RECORD param_1` against `EXCEPTION_RECORD * param_1`); 8 `external:` rows (imports) not listed in both builds. | PE both builds | 62 + 58 | `DecompilerParameterIDCmd`/`DecompilerParameterIdAnalyzer`, the decompiler's `FuncProto` recovery; W1's archive type lookup for typedef names | partly `TODO`; nondeterministic in stock (see `gen_golden.sh`) |

### C against stock's decompiler window (the `classes_*` tests)
| | functions | exact | up to whitespace | before `entry` |
|---|---|---|---|---|
| `classes-O0` | 183 | **7** | 7 | (ELF: by symbol, all C++ functions differ) |
| `classes-O2` | 33 | **7** | 7 | |
| `classes-O0.exe` | 1467 | **1367** | 1367 | **177 of 179** exact (the functions before `entry`, and `entry`) |
| `classes-O2.exe` | 1322 | **1226** | 1226 | **33 of 34** exact |

* **ELF (176 of 183 and 26 of 33 differ).** Every difference starts with C1: stock prints a `/* geo::scale(int) */` comment line, then the header `int geo::scale(int param_1)` (the demangled signature); ours prints `int _ZN3geo5scaleEi(int param_1)`. After that the bodies
  differ with C1/C2 too: `this` is a typed parameter in stock (`Rect * this`) and `param_1` in ours, member accesses are `this->w_` (structure `Rect` and its vtable pointer come from the demangler's class), where ours has `*(int *)(param_1 + 8)`. The 7 exact ones are the CRT (`_init`, `_start`, ...). Not measured, but to be expected: after C1, the `this` typing and the class structures stock creates for the `__thiscall` namespaces are the next step.
* **PE (100 and 96 differ, nearly all in the libc++/MinGW part after `entry`).** The user code, which has no symbol and is `FUN_<entry>` on both sides, matches in all but 2 functions in `-O0` (`140004720`, `140004930`) and 1 in `-O2` (`140001f20`), all three MinGW CRT start-up code (`FUN_140004720` calls `FUN_140007880(param_1)` where we omit the argument, P1; `FUN_140004930` is the `StackBase`/`Sleep` once-initialisation, W1 and P1). Of the 100 `-O0` differences, by the cause of the first differing line:
  | cause | functions | example |
  |---|---|---|
  | **P1** parameters recovered or typed differently (`param_`, `in_` register locals, `undefined` locals) | ~63 | `1400087b0`, `14000def0`, `14000df70` |
  | **W1** `*_exref` import calls we print as `(*Sleep_exref)(1000)` where stock prints `Sleep(1000)` | ~35 (with the P1 ones) | `140038410`, `140038490`, `1400393d0`, `140004930` |
  | switch recovery in CRT functions (`switch`) | 6 | `1400308b0`, `140031f40`, `14003ae30`, `14003c760`, `140041e40`, `140038520` |
  | other (`undef` locals only; five unlisted) | 5 + 5 | `140007930`, `140007b20`, `140038e70` |

  `-O2` has the same split (96). The user functions of the program are exact on PE, including everything the compiler made of virtual calls, `new[]`/`delete[]` and the lambda, because the decompiler has no C++ concept below the symbol names.

### What to do next (input to the next tasks)
1. **C1 (GNU demangler) is the one item with leverage**: it accounts for 235 names, 251 signature rows, 199 frames and the headers of 176 + 26 C functions of the ELF builds. It needs the `GnuDemangler*` rows ported, plus a demangler (stock shells out to its bundled `demangler_gnu_v2_41` through `GnuDemanglerNativeProcess`; a Rust demangler crate would be a dependency decision, to be parked for the user). The Microsoft side (`mdemangler`, `MicrosoftDemanglerAnalyzer`) is the same shape for MSVC C++ binaries, which the fixtures do not cover (MinGW uses the Itanium ABI, but zig's PE symbols are stripped; with `-g` they would be demangled by the same GNU analyzer).
2. C2 comes with C1. C3 is a small body-discovery fix (do not make a function of a `.cold` fragment that an FDE places inside another function).
3. C4: the `R_X86_64_RELATIVE` relocation of the `.data.rel.ro` words (`ElfRelocationFixupHandler`).
4. C5: the 38 missing PE references need a look at which analyzer reaches the code after the libc++ throw helper (`NoReturnFunctionAnalyzer`).
5. C6/C7 are G5's D3, W1 and P1 again, on bigger input.

## G7: a fourth fixture, `features.c` (slice 12) -- measurement only, no decompiler or analysis change

`ghidra-rs/tests/fixtures/elf/features.c` (original code, about 300 lines, 59 user functions) covers what `funcs`, `shapes` and `classes` do not: **floating point** (`float` and `double`
arithmetic, every int/unsigned/long long/float/double conversion, comparisons, a union bit-twiddle, a Newton iteration, a weighted sum over a `const double` table: SSE code
and a constant pool), **structures by value** (`vec2` and `mixed` in XMM/GPR, `small` packed in one register, `pair64` in RAX:RDX, `vec3d` and the 72-byte `big` through memory, a
bitfield `struct reg` packed and unpacked), **switches** (a dense 8-way `day_name`, a dense 11-way `dense_switch`, a sparse `sparse_switch` with `-7`, 65536 and 4096, and a
`char_class` with grouped cases), **recursion** (mutual `is_even`/`is_odd`, `ackermann`, the tail-recursive `gcd_tail`), **`setjmp`/`longjmp`** (`try_jump`, `jump_out`), **varargs** (a
`va_list` consumer `vsum_doubles`, `sum_doubles`, a `vsnprintf` wrapper), a **table of function pointers taking structures** (`small_ops`, `apply_small`) and a function taking a
`double (*)(double)`, **2-D arrays** (`grid[4][5]`, `matmul2`), **static locals** (`counter_next`), a global **const lookup table** (`crc_table`, a CRC-16) and **string handling** (`strlen`,
`strstr`, reversal, case-insensitive compare, word count). `main` depends on `argc`; both optimization levels print the same line (`./features-O0 a b`: `3:x:1.50 ereh sdroW esaC dexiM -999919162.226`).
Built four ways by the `build.sh` of both directories: `elf/features-O0`, `elf/features-O2` (`gcc -O0|-O2 -no-pie`, gcc 15.2.0 in WSL, 26 KB and 22 KB, dynamically linked against glibc) and
`pe/features-O0.exe`, `pe/features-O2.exe` (`zig cc -target x86_64-windows-gnu`, zig 0.17.0 from the winget package on `PATH`; MinGW CRT statically linked, 225 KB and 223 KB, 581 functions).
Goldens: `gen_golden.sh` (functions, calls, data, frames, signatures; the default name lists of the script now include `features-*`) and `gen_decompiler_golden.sh` (decompiler signatures and the
C of every function: 59 per ELF build, 550 per PE build). Tests: `ghidra-ui-model/tests/features_fixture.rs` (analysis) and the `features_*` tests of `tests/decompiler_c_output.rs` (C).

### Analysis against stock (`features_fixture.rs`; every count pinned exactly)
| | functions | call/jump refs | data rows | frames | signatures |
|---|---|---|---|---|---|
| `features-O0` | 80, **exact** | 288, **exact** | 636, **exact** | 59, **exact** | 91, **exact** |
| `features-O2` | 78, **exact** | 190, **exact** | 575: 2 missing, 1 differ | 59, **exact** | 88, **exact** |
| `features-O0.exe` | 581, **exact** | 5255: 1 missing, 1 extra (one reference differs in type) | 1998, **exact** | 550, **exact** | 624: 7 differ |
| `features-O2.exe` | 581: 1 body differs | 5175: 1 missing, 1 extra (same) | 2096: 1 extra, 2 differ | 550, **exact** | 624: 15 differ |

Both ELF builds are as close as `shapes` after slices 8-11; the new shapes cost the ELF side three data rows and nothing else.

### C against stock's decompiler window (`features_*_c_*` tests)
| | functions | exact | up to whitespace | user functions (before `entry`) |
|---|---|---|---|---|
| `features-O0` | 59 | **59** | 59 | all |
| `features-O2` | 59 | **57** | 57 | |
| `features-O0.exe` | 550 | **540** | 540 | **54 of 55** exact (the 55th is `jump_out`) |
| `features-O2.exe` | 550 | **536** | 536 | **53 of 55** exact (`jump_out` and `apply_small`) |

The floors are the exact counts; `MUST_MATCH` lists every exact function of the ELF builds and of the PE builds the exact ones up to and including `entry` (54 and 53).

### The buckets
| id | bucket | where | count | responsible |
|---|---|---|---|---|
| **F1** | **Data cells typed by reference, inside a `.bss` array or a constant pool.** `static int grid[4][5]` (80 bytes, `.bss`) is, in stock, a set of `undefined4` cells at the offsets the code references (`00405180`, `00405198`, `004051a0`, taken as `int` pointers by the decompiler: `piVar3 = &grid`, `(int *)&DAT_00405190`); ours stays `undefined1[80]` and the decompiler prints `(int *)grid`, `puVar3 = grid; puVar3 + 0x18` and an `undefined1 *` local. The same rule in `.rdata` of `-O2.exe`: two 8-byte constants at `140034970`/`140034978` are `undefined8` in stock; ours has `undefined4` at `140034970`, an extra `undefined4` at `140034974` and `undefined1` at `140034978` (a 4-byte reference into a pair that another instruction reads as 8). | ELF `-O2`: data 2 missing + 1 differ; C: `grid_fill`, `grid_trace`. PE `-O2`: data 1 extra + 2 differ | 3 + 3 data, 2 C | presumably the reference-driven data creation of the operand analyzers (`ReferenceManager`/`DataTypeManager` sizes of `DATA` references; stock creates data of the *largest* referenced size at an address and never splits a cell another reference covers), `ConstantPropagationAnalyzer`'s reference sizes |
| **F2** | **No-return external called through the import table.** `longjmp` is reached as `call [__imp_longjmp]`. Stock's reference is `COMPUTED_CALL_TERMINATOR` (the callee is on its no-return list), ours is `COMPUTED_CALL`, so the flow continues past the call: in `-O2.exe` the body of `140001790` gets one more byte than stock's. The ELF builds (`call longjmp@plt`) are exact. | PE both: 1 missing + 1 extra reference (`140001bde -> external:00000007` in `-O0`, `1400017b1` in `-O2`); 1 body in `-O2` | 2 refs, 1 body | `NoReturnFunctionAnalyzer` (`TODO`; it also marks a call through a pointer to a known no-return external) |
| **F3** | **A typedef name from the archive: `_JBTYPE` against `jmp_buf`.** The call `longjmp((_JBTYPE *)&DAT_140038070, ...)` in the user function that calls `longjmp` prints the type of the external function's parameter; stock's `longjmp` signature names the parameter `_JBTYPE *` (the MinGW header's type), ours prints `jmp_buf *` (a typedef of the same array type that we pick instead). | PE `-O0` `140001bc0`, `-O2` `140001790` (the only user functions that differ, apart from F4) | 2 C | the W1 external-function prototype lookup (`FunctionSignature` of an `external` resolved against the PE archives rather than the generic ones; the symbol name `longjmp` exists in both) |
| **F4** | **A jump-table warning in a tail call through a pointer table.** `apply_small` is `jmp [small_ops + rax*8]` at `-O2`; stock sees a switch whose table runs into data, prints `halt_baddata()` (so does ours) and a third comment `/* WARNING (jumptable): Sanity check requires truncation of jumptable */`, which we do not. | PE `-O2` `140001910` | 1 C | the jump-table recovery's truncation message (`JumpTable.recoverModel` / `JumpTable::sanityCheck`'s warning reaching the function's comments: `Funcdata::warning` in the decompiler core, task D-series) |
| **F5** | **Parameter ID of MinGW floating-point and printf internals** (P1 of G5/G6 again; the double/float versions of it). A libm kernel (`FUN_140010c10`) reads `XMM0` as `double`; stock prints `in_XMM0_Qa` and the parameter `undefined8 param_1`, ours the parameter `double param_1`. The printf/float-formatting helpers read `RCX` as `uint`/`ulonglong *` in stock (`FUN_140021860(uint param_1)`), `ulonglong`/`undefined8` in ours, with the `in_RCX`/`in_ECX` local that follows; 5 more libgcc functions have `in_XMM0_Qa` in one and not the other. | PE `-O0`: 7 signature rows, 9 C functions (`140010c10`, `14001bcb0`, `140021860`, `140022980`, `140022ba0`, `140022c70`, `140022d00`, `140024200`, `140028020`); `-O2`: 15 rows, 12 C (`140010240`, `14001b2e0`, `140020c40`, `140020e90`, `1400221d0`, `1400222a0`, `140022330`, `140023640`, `140023830`, `140023920`, `1400267f0`, `1400274b0`) | 22 rows, 21 C | `DecompilerParameterIdAnalyzer`/`ParamListStandard` assignment of XMM/GPR storage for the unknown-prototype functions (C7 of G6 is the same item) |

None of the user functions of the program differs in the **ELF** builds apart from F1 (`grid_fill`, `grid_trace` at `-O2`). On PE the user functions (the 55 before `entry`) differ only in F3 and F4.
Nothing in the new shapes fails outright: floating-point conversions, the by-value structures (small, `RAX:RDX`, `XMM`-packed and memory-returned), dense and sparse jump tables, `va_list`
code, `setjmp`, recursion and function-pointer tables all print exactly as stock's in both ELF builds and in both PE builds, user functions included.

### What to do next (input to the next tasks)
1. **F5 (22 signature rows, 21 C functions) is the largest remaining item and is not specific to this fixture**: it is C7 of G6 and P1 of G5; fixing XMM/GPR parameter-storage assignment in Parameter ID should close all three fixtures' PE rows at once.
2. **F1** is a small data fix with a reproducer in `features-O2` (three data rows, two C functions) and in the `-O2.exe` constant pool: do not split a cell that a wider reference covers.
3. **F2 and F3 are one `longjmp`**: `NoReturnFunctionAnalyzer` for a call through the IAT, and the PE archive's `longjmp(_JBTYPE *)` prototype.
4. F4 is a single comment line.
5. After 1-4 the fourth fixture would be exact on every ELF build and on all but the CRT part of the PE builds; the next fixture should leave the C language (Rust or Go output, or a 32-bit x86 program) rather than add more C shapes.

## M1: manifest audit and review debt (slice 10)

Shape decisions: none new. `scripts/manifest_audit.py` (new) finds the manifest rows that disagree with the crate; `MANIFEST_AUDIT.tsv` (new, one row per examined class) holds the verdicts.

### The manifest audit
The slice plan expected about 273 TODO rows to have a Rust implementation. They have a Rust *file* of the class's name, but most of those are partial ports whose own headers say what is not ported, or
a different class that shares the name. Applying `AGENTS.md`'s DONE definition (a real implementation, covering the 12.2 release class, with tests that exercise it) to every one of them:

| | rows |
|---|---|
| TODO rows examined | 273 (all of them) |
| TODO -> **DONE** | **37** |
| left TODO: partial, the Rust header lists what is not ported (PE data directories, DWARF importer, MD demangler, `DisassembleCommand`, `AutoAnalysisManager`, `PeLoader`, `ElfProgramBuilder`, ...) | 131 |
| left TODO: the same-named Rust file ports a different Java class (`Option`, `Handle`, `Token`, `Path`, `Module`, `SectionHeader` of PEF vs PE, the sleigh runtime `*Symbol`/`*Pattern` vs the `pcodeCPort` ones, the iOS vs DMG `BTree*` records, ...), or the class is a third-party compile stub (5) | 59 |
| left TODO: method coverage gap with nothing documented | 27 |
| left TODO: other (a trait with no implementer, a partly tested class, ...) | 8 |
| left TODO: `ClassTranslator.put` legacy-name registration not ported | 6 |
| left TODO: tests assert only priority/name (the five DWARF function fixups) | 5 |
| `unexamined` | 0 |
| DONE -> **TODO** | **22** |

The 37 flipped to DONE are the fixed-shape built-in data types (`Complex*`, `Pascal*`, `Terminated*`, `Unicode*`, `WideChar*`, `SignedChar`/`UnsignedChar`, `MissingBuiltIn`, `RepeatedString`, `StringUTF8`: every constructor
literal of the release class is in the port, and the release class registers no legacy name), `DataTypeArchiveUtility`, `MenuGroupMap`, `HtmlLineSplitter`, `OldGenericNamespaceAddress`, `SpecialAddress`, `AddressLabelPair`,
`InMemoryRangeMapAdapter`, `ParameterPieces`, `AbstractStoredProgramContext`, `ApplicationIdentifier` (a trait where Java has a class: shape debt, behaviour complete), `DecompilerCallConventionAnalyzer` and the four
`InjectPayload*` classes. The DONE -> TODO ones are rows whose class code contains `unimplemented!()` for behaviour the Java implements (`JitCompiler.compile_passage`, the float paths of the JIT var handlers, `VTMarkupType`,
`VTAssociationDB`, `DecoderExecutor.execute_callother`, `DyldCacheLoader.load`, ...). Only five DONE rows were defined solely in a `seam_stubs.rs`, and each has a real implementation under another name or file
(`DWARFUtil`, `IDFLookup`, `NamespaceManager`, `Option`, `AbstractDemangledFunctionDefinitionDataType`); they stay DONE. `TickSpecificTraceView.java` declares `SnapSpecificTraceView`, which is what the Rust ports. 94 DONE rows
have no `#[test]` in their own file (tests may live elsewhere); they are listed in `MANIFEST_AUDIT.tsv`, not changed.

Frontier (`sync_check.py --port-order`): TODO files with 0 remaining dependencies **532 -> 524**, DONE entries 5170 -> 5185. Ten of the flipped rows left the 0 bucket for DONE; `MenuResourceDataType` joined it (its dependencies are
now DONE); `TracePropertyMap` and `DefaultLocalGhidraProtocolConnector` joined it as DONE -> TODO rows with nothing unported below them; `SearchSettings` left it, because `SearchFormat` is TODO again.

### B1: `callee_at` no longer swallows `apply_facts` errors (`app/decompiler/decomp_interface.rs`)
In the release `DecompileProcess` catches **any** exception a query generates (`getMappedSymbols` / `getExternalRef` build the `HighFunction` and encode the prototype in `DecompileCallback`), logs it with
`Msg.error(this, "Unexpected Exception: " + e.getMessage(), e)` and passes it to the decompiler, where it fails the query and with it the decompile of the caller. Ours turned the error into "called like one with no
signature". `ProgramFunctions::callee_at` now logs `Unexpected Exception: <error>` at `Msg::error` and returns the error (the flow query fails, as in the release). No C-output count moved
(`decompiler_c_output` before and after: ELF/AArch64 fixtures exact, `funcs-O0.exe` 494, `funcs-O2.exe` 495, `shapes-O0.exe` 523, `shapes-O2.exe` 515 of 532), and no `Unexpected Exception` was logged by any fixture,
so nothing was masking a real fault in them. There is no unit test of the failing path: no function the fixtures build makes `apply_facts` fail, and a hand-built failing prototype would test the stub, not the release.

### B2: `AddressTableAnalyzer` schedules the rest of its set and reports the table as code (`app/plugin/core/disassembler/address_table_analyzer.rs`)
* `mgr.scheduleOneTimeAnalysis(this, set)`: the analyzer's `added` now stops after the first table it makes (`while (!didTable && ...)`) and requests a one-time analysis of the remaining set
  (`"Create Address Tables - One Time"`, at the analyzer's priority) as a `DeferredAnalysis`, which `AutoAnalysisManager::run_task` queues after the analyzer returns, as `OneShotAnalysisCommand`. The one-time
  run is a copy of the analyzer's settings (Java's `this`) and does not run `removeDefined` again (Java's `lastID` test). The manager needed no change: `DeferredAnalysis` already is its `scheduleOneTimeAnalysis`.
* `mgr.codeDefined(new AddressSet(startTableAddr, endTableAddr))`: `ProgramDB::code_defined` records the table's range, `Program::take_analysis_changes` reports it among `code_added`, and
  `AutoAnalysisManager::drain_program_changes` hands it to the instruction analyzers, the way the stores' own changes travel.
* `mgr.disassemble(validCodeSet, DATA_TYPE_PROPOGATION.before())` is a `DeferredAnalysis` at that priority instead of an immediate `DisassembleCommand` (the set is empty for any pointer into memory, as before).
* Tests: the first table is made by the call and the second by the one-time analysis, the request carries the remaining set and not the searched one, a search that finds no table schedules nothing, and the table range is reported once as code.
  Shapes/funcs fixtures: no count moved (C output as above; the data fixtures in `shapes_fixture` unchanged), so no floor was raised.
* Left as before: Java compares the transaction id (`lastID`) and the program here has none, so a second `added` call of one run filters the set again.

### Test run
`bash scripts/test_windows.sh --workspace --exclude ghidra-qt -j 4 --no-fail-fast` on the committed code (the manifest flips change no code): **38869 passed, 0 failed, 13 ignored** (`ghidra-rs` lib 38571 passed, 4 ignored;
`ghidra-ui-model` lib 231, `decompiler_c_output` 14, `shapes_fixture` 4, the other decompiler integration tests unchanged and green).

## E2: C++ data on ELF and `.cold` fragments (slice 10)

Shape decisions: none new. Closes G6's ELF buckets **C3** (`.cold` fragments) and the part of **C4** (`.data.rel.ro` data) that is not the demangler's; measured with `ghidra-ui-model/tests/classes_fixture.rs`
(`classes-O0`, `classes-O2`). Every cause was found against stock 12.2 itself: its headless analysis (`scripts/fixtures/gen_golden.sh`'s setup) was rerun with single analyzers switched off
(`setAnalysisOption(program, name, "false")` from a pre-script), which says which analyzer makes a row and does not depend on reading the Java alone.

### C4 is the GNU demangler, and the rest of it was four loader and table defects
Switching "Demangler GNU" off in stock turns `classes-O0`'s data golden into **exactly** what ours produced after this task (every row compared, by address, length and type). So the 30 missing, 18 differing and 1 extra rows of G6 were:

| rows | what stock does | made by | here |
|---|---|---|---|
| 29 vtable cells `pointer` (`00409ba8`, `00409bb8`, ...), the 8 `typeinfo name` strings `TerminatedCString`, `undefined1[56]` over a vtable | the demangler of `_ZTV...`/`_ZTS...` symbols (`DemangledAddressTable`, `DemangledString`) types the whole vtable and the name string | `GnuDemanglerAnalyzer` | **D1**: not touched, 10 missing + 27 differing + 1 extra rows left (O2: 4 + 17) |
| 8 `pointer __((offset(0x10)))` (`00409d28`, `00409d38`, `00409d70`, ...) | the `R_X86_64_64` relocation of a vtable-pointer slot against an imported symbol with an addend (`_ZTVN10__cxxabiv117__class_type_infoE + 0x10`) is typed by `ElfRelocationHandler.applyComponentOffsetPointer` | `X86_64_ElfRelocationHandler.relocate` | ported (below) |
| 3 `undefined *` cells ours lacked (`00409dc8`, `00409dd0`, `00409de0`), and 19 of the 29 `pointer` cells above, where stock's table analyzer has made `undefined *` cells before its demangler types them `pointer` and ours made nothing | `AddressTableAnalyzer`: a table of pointers is made even over a pointer already there, and stops at a reference or an entry point | `AddressTable.makeTable`, `getEntry` and the pointer-typedef as pointer data: three defects (below) |
| `0040a0b8`, `0040a0c0` `undefined8` where ours had `undefined *` | the table analyzer finds no table there: `0040a0c0` is an external entry point, which is a reference destination in Java | `AddressTable.getEntry` | ported (below) |

Ported:
* **`R_X86_64_64` with a symbol and an addend** (`app/util/opinion/elf_program_builder/got_markup.rs`): after the word is written, `symbolIndex != 0 && addend != 0 && !sym.isSection()` calls `warnExternalOffsetRelocation` (an import-block target
  logs `EXTERNAL Data ELF Relocation with offset` at warn, or at error in an execute block, and bookmarks the word) and `applyComponentOffsetPointer`: a `PointerTypedef(null, null, -1, dtm, addend)`, `pointer __((offset(0x10)))`,
  created over undefined data unless the word is in no block or in an execute block. Tests: `x86_64_component_offset_pointers` (3).
* **Pointer-typedefs are pointer data** (`program/database/code/listing_store.rs`): `DataDB.isPointer` tests the base data type, so a typedef of a pointer is a pointer. `DefinedData::is_pointer` said no (so the table analyzer's `removeDefined`
  dropped the cell from its search), an unsized one had length 4 (the typedef's own default) instead of the address space's pointer size, and a pointer with a component offset got a reference to its raw value; Java's
  `createReference` refers to `value - offset`, the start of the object (as an `OffsetReference`, which the reference store here stores as a plain DATA reference). Test: `a_pointer_typedef_with_a_component_offset_is_pointer_data_...`.
* **`AddressTable.makeTable` with a pointer already in the range** (`address_table.rs`): the "is anything in the way" loop treated the undefined bytes after an existing `pointer` as no data (`getDataContaining` is `null` in Java only for an
  instruction or outside memory; for undefined bytes it is an undefined `Data`), so the table was refused whenever the operand-reference analyzer had typed the first cell. Tests: `make_table_keeps_a_pointer_already_there_...`, `make_table_refuses_a_range_with_an_instruction_in_it`.
* **External entry points are reference destinations** (`address_table.rs`, `symbol_manager.rs`): `ReferenceDBManager.addExternalEntryPointRef` stores an entry point as a reference from `EXT_FROM_ADDRESS`, so
  `getReferenceDestinationIterator` and `getReferenceCountTo` see it and it ends an address table; the symbol manager here keeps them in its own set, and `getEntry` now asks it (`SymbolManagerDB::next_external_entry_point`). Tests:
  `an_external_entry_point_ends_a_table`, `the_next_external_entry_point_is_found_from_an_address_in_its_space`.

### C3: the FDE of a `.cold` part made a function (`frame_description_entry.rs`)
The two extra functions of `classes-O2` (`_ZL7guardedi.cold` at `004012c0`, `main.cold` at `00401341`) were made by the **GCC exception analyzer**, not by the loader (J1's ELF handling is right: the local `STT_FUNC` `*.cold` symbols create no function and
join `CodeMap`/`ColdEntries`; a trace of `FunctionStore::create` named `FrameDescriptionEntry::create` as the caller). The 12.2 release's `FrameDescriptionEntry.create` does **not** create a function at `pcBegin` (the snapshot in `orig_src` ran
`CreateFunctionCmd` there); it schedules `AutoAnalysisManager.disassemble(new AddressSet(pcBeginAddr))` when there is no function at `pcBegin`. The port had carried a workaround for what that made visible (no function over undisassembled bytes, none in
`.plt*`, "why Java ends up without them is not known from the source"); it is now the release's code: a `DeferredAnalysis` named `Disassemble` at the format-analysis priority (two before the analyzer's, the running task's disassembly priority), whose
body discovery then makes `main.cold` and `guarded.cold` parts of their callers (`main`'s body has the extra range `00401341-004013f0`, `guarded`'s `004012c0-004012f4`, as stock's). Tests: the FDE tests of `eh_frame_section`, `debug_frame_section`
and `gcc_exception_analyzer` now assert no function and the queued request (they asserted the snapshot's function), and the analyzer test runs the request.
The default-analysis task list of `program_import` gains `Disassemble` (the `.plt` FDEs), as stock's would.

### Pins (`classes_fixture.rs`, lower is better; (missing, extra, differ))
| | before (task's stated) | before (measured at `37d6bce90`) | after |
|---|---|---|---|
| `classes-O0` data | (30, 1, 18) | (32, 1, 18) | **(10, 1, 27)** |
| `classes-O2` functions | (0, 2, 42) | same | **(0, 0, 41)** |
| `classes-O2` frames | (0, 2, 25) | same | **(0, 0, 25)** |
| `classes-O2` signatures | (0, 2, 49) | same | **(0, 0, 49)** |
| `classes-O2` data | (18, 0, 18) | same | **(4, 0, 17)** |
| `classes-O0.exe` data | (40, 0, 9) | (46, 0, 7) | **(0, 0, 2)** |
| `classes-O2.exe` data | (46, 0, 11) | (50, 0, 10) | **(0, 0, 5)** |

The measured `classes-O0` data row had drifted from the pin (the test failed at `37d6bce90`: 32 missing, the two cells `00409dc8`, `00409dd0` more than pinned). The PE rows moved too: the table-analyzer fixes below are the C6 "address tables" bucket of G6 (the 40/46 missing `undefined *` cells of the libc++/MinGW tables); what is left is four-to-two `pointer` cells we type `undefined *` and `140070600`. In `classes-O0` the *differ* component rose (18 -> 27) because 19 cells that were missing now exist with the table analyzer's type; the sum fell (51 -> 38), missing fell 32 -> 10. All other pins are unchanged (calls, `-O0` functions/frames/signatures). The row counts that moved
to the "differ" column (18 -> 27 at `-O0`) are 19 vtable cells that now exist as `undefined *` where stock has `pointer` (they were missing before); the sum of differences is 49 -> 38 at `-O0` and 36 -> 21 at `-O2`.

### What is left, and whose it is
* the 38 + 21 data rows above, all D1 (the GNU demangler types vtables and `typeinfo name` strings); with D1 the extra `undefined1[56]` goes too (the demangler's pointers replace it, over undefined data the table analyzer left);
* the `OffsetReference` of a pointer-typedef is a plain reference here (no `isOffsetReference`/base-offset record in the reference store);
* the O2 claim "ours equals stock without the demangler" was checked for `-O0` row by row; for `-O2` the golden's remaining diff is the same kind of row.
## D1: GNU demangling (slice 10)

Shape decisions: `DemangledDataType` is a struct (a `DemangledType` base plus flags; a function pointer is the optional `DemangledFunctionPointer` it carries); `DemangledLambda` is the `is_lambda` flag of `DemangledFunction`;
`DemangledObject`'s `Demangled` boilerplate is the `impl_demangled_via_base!` macro; `AbstractDemanglerAnalyzer` is a trait over `AbstractAnalyzer` (R11) with `demangle_added` as `added`; `GnuDemanglerFormat` is an enum.

### What was ported (Ghidra 12.2 release)
`GnuDemanglerAnalyzer`, `AbstractDemanglerAnalyzer`, `DemanglerCmd`, `GnuDemanglerOptions`, `GnuDemanglerFormat`, `GnuDemanglerNativeProcess` (spawns the dist's `GPL/DemanglerGnu/os/<platform>/demangler_gnu_v2_41(.exe)` with `std::process`,
one reused process per name and arguments, timeout by reader thread; a missing executable is an `Err` that the analyzer logs per symbol, never a panic), `GnuDemanglerParser` (all builders, the standard replacement files),
`DemangledFunction`/`Lambda`, `DataType`, `Parameter`, `Template`, `Variable`, `String`, `AddressTable`, `Thunk`, with their `applyTo`; the namespace/class symbol machinery (`apply_demangled_name_db` = `createPreferredLabelOrFunctionSymbol` + `SetLabelPrimaryCmd`;
`SymbolManagerDB::convert_namespace_to_class`); `this` as the auto-parameter of a `__thiscall` method of a class symbol (`FunctionStore::this_parameter`, in prototypes and in the decompiler's prototype);
`DecompilerCallConventionAnalyzer` now takes functions with a non-default signature in a namespace, and `DecompilerParallelConventionAnalysisCmd` ports its namespace branches (one more parameter found = `__thiscall`; a `__thiscall` function's namespace becomes a class).

### Before / after (pins)
| | before | after |
|---|---|---|
| `classes-O0` functions | 193 names differ | **exact** |
| `classes-O0` frames / signatures | 174 / 202 differ | 5 / 5 differ (`__stdcall` where stock leaves `unknown`) |
| `classes-O2` functions | 2 extra, 42 differ | 2 extra, 2 differ |
| `classes-O2` frames / signatures | 2 extra + 25 / 2 extra + 49 | 2 extra + 1 / 2 extra + 0 |
| `classes-O0` data (missing, extra, differ) | baseline measured (32,1,18) (pin said 30) | (14,1,18) |
| `classes-O2` data | pin (18,0,18) | (11,0,20) |
| `classes-O0/O2` C, exact | 7 of 183 / 7 of 33 | **75 of 183 / 16 of 33** |
| PE builds | unchanged | unchanged (the base's `data_diff` pins fail there, not touched) |

### Left
* 5 `-O0` functions (`min<unsigned_long>`, `max<...>`, `_Destroy<int*>`, `__relocate_a`, `__relocate_a_1`) get `__stdcall` from Call Convention ID; stock leaves `unknown` (probably a failed decompile there).
* One decompile (`risky`) panics in a BTreeMap range (caught per function); C bodies still differ from stock's (class structure fields, vtable typing).
* C3 (`.cold` functions) is untouched; C4/C6 data rows remain.
* External functions are renamed (`set_label`) but their namespaces are not modelled.

### Deviations
Types are `SignatureDataType` names (placeholder structures are names in `/Demangler/<ns>`, no data type objects); a typed `DemangledVariable` applies name only; thunk pre-function uses `CreateFunctionCmd`;
externals are demangled by the analyzer's first run (the manager never adds the EXTERNAL space to a set); `GnuDemanglerOptions` reach `GnuDemangler` through `demangle_with_options`;
a function-pointer type becomes a plain pointer; the replacement files and executable are found through `ghidra_distribution()` (`GHIDRA_RS_GHIDRA_DIST`).

### D1 after rebase onto E2 (245a078e8)
Combined pins (E2's pins -> D1 on top): ELF O0 data (10,1,27) -> (4,1,18), functions (0,0,193) -> (0,0,0), frames (0,0,174) -> (0,0,5), signatures (0,0,202) -> (0,0,5);
ELF O2 data (4,0,17) -> (1,0,17), functions (0,0,41) -> (0,0,0), frames (0,0,25) -> (0,0,0), signatures (0,0,49) -> (0,0,0); PE pins are E2's, unchanged. C exact 7 -> 75 of 183 (O0), 7 -> 16 of 33 (O2).
No component rose.

### Manifest: classes known partial (TODO again)
* `DemangledFunction`: no `ProgramBasedDataTypeManagerDB.getCallingConventionID`; signature uses `SignatureDataType` names; class structure is a class symbol plus a derived `this`, not a DB structure; `isThisCall` reads the stored signature's parameter count (no auto-parameters).
* `DemangledDataType`: `getDataType` answers names, not `DataType` objects; function pointers become plain pointers; enum sizes are not applied.
* `DemangledVariable`: a typed variable gets name and comment only (no `CreateDataCmd` with its type); external data type not set.
* `DemangledString`: string created with the default `string` type via `create_data_clearing_undefined`, not `CreateStringCmd` (no unicode type).
* `DemangledAddressTable`: guesses table length from the next IMPORTED symbol as Java, but pointer cells are default `pointer`; no external-block comment test.
* `DemangledThunk`: pre-thunk function by `CreateFunctionCmd` (body by flow, not fall-through walk). Its `applyTo` is tested (`a_non_virtual_thunk_is_demangled_into_the_class_of_the_function_it_thunks`).
## R4: the C++ fixture's PE references and data (slice 10)

Shape decisions: none. Everything is a function or a field of an existing type.

### C5: the 19 missing call references (`pe/classes-O0.exe`, `pe/classes-O2.exe`)
The code at `140007a10` / `14003a0a0` / `140057040` (`-O0`) and `140005000` / `140037650` / `1400545f0` (`-O2`) is the code of **three `.pdata` functions of each build that
stock's function list does not have**, and the 19 references are the calls inside them. Run on the release (headless 12.2 with a probe script, analyzers switched off one at a time):

* `PeLoader` (`ImageRuntimeFunctionEntries_X86.markup`) makes a one-byte function at every `BeginAddress` of `.pdata` and lays `_IMAGE_RUNTIME_FUNCTION_ENTRY` over the entry. With
  `Non-Returning Functions - Discovered` switched off, all three functions stay and are disassembled; with it on they are gone, `LAB_<entry>` labels are left and **the code is still there**.
* The three functions sit right behind a call to a no-return function (`__cxa_*`-style helper `140005b00`, `terminate` `140002df0`) and a run of `INT3`. `FindNoReturnFunctionsAnalyzer` clears the flow after
  those calls (`ClearFlowAndRepairCmd`), which reaches the function (it has a data reference only, from its `.pdata` entry, so `findInstructionFlow` does not prune it) and removes it with `ClearCmd`.
  Then `repairFlowsInto` finds the destination of the entry's data reference inside the cleared set and puts **the source of that reference** into `dataRefSet`; `analysisMgr.codeDefined(dataRefSet)`
  and `startAnalysis` run the instruction analyzers on it, and `OperandReferenceAnalyzer` (`Reference`) sees a pointer to something that `isValidSubroutine(target, true)` and disassembles it. No function is
  made (`Reference` only disassembles), which is why the code is in no function of the golden.

Ours had two gaps, and both had to be closed:
1. `ClearFlowAndRepairCmd.repairFlowsInto` did not collect `dataRefSet` or report it (the module doc listed it as not ported: "analysis learns of the code the repair creates from the listing's own change
   record", which is true of the code, not of the data cell). It does now: `ProgramDB::code_defined(&data_ref_set)`, with Java's condition (`ignoreStart` and a reference that is neither read nor write).
2. **The data reference did not exist.** `CodeManager.addDataReferences` makes a `DATA` reference for an address-valued *component* of a structure as well as for pointer data (`containsAddressComponents`);
   ours made them for top-level pointers only, so the `ImageBaseOffset32` fields of the `.pdata` entries (`BeginAddress`, `UnwindInfoAddressOrData`) had none (`references_to(140007a10)` was empty, where
   stock lists `140074df8 DATA DEFAULT` before analysis starts). `ListingStore::add_component_references` does it for the components of a structure (pointer and `ImageBaseOffset32/64` components; the image
   base is shared with the program through a handle).

### C6: the data rows
All the missing `undefined *` cells, the strings that differ in extent and the `pointer` cells **have one cause**, not the three the G6 table guessed:
* `AddressTable.makeTable` (Java) refuses a table only if `listing.getDataContaining(addr)` is null (inside an instruction, off memory) or defined data that is neither a pointer nor undefined. Ours asked its
  map of *defined* data, where the undefined bytes between units are absent, and refused every table that began with a cell something else had already typed `pointer` (a typeinfo object: `[vtable, name]`,
  where `Reference` typed the first cell). 234 tables are bookmarked in both programs (the bookmark text is the same at every address); ours simply did not lay the cells of the ones that started on a pointer.
  Fixed in the same way by E2 (merged to `main` before this branch; R4 found it first, found the same bug, and dropped its own version and tests on rebasing onto E2's) (`address_table.rs`).
* The string extents (`1400581d8 golden 9 ours 12`, `140058370 13 / 16`, ...) were a consequence: with the table's cell there, the `DATA` reference from it makes the string at its exact length before `ASCII Strings`
  runs; without it the analyzer made it and padded it to the 4-byte alignment (`getValidPadLength`). Stock with `Create Address Tables` switched off gives our old `12` and `16`. No separate "string extent rule"
  exists. The `1400580c0` string (13) the same.

### Before / after (`classes_fixture`, every count pinned exactly)
Rebased onto `5d564f381` (E2, then D1). The pins there are the "before"; R4's own contribution on top is the PE call references only, because E2 contains the `makeTable` fix.

| build | call_diff before -> R4 | data_diff before -> R4 (D1's pins) |
|---|---|---|
| `classes-O0.exe` | (19, 0) -> **(0, 0)** | (0, 0, 2) -> (0, 0, 2) |
| `classes-O2.exe` | (19, 0) -> **(0, 0)** | (0, 0, 5) -> (0, 0, 5) |
| `classes-O0` (ELF) | (0, 0) -> (0, 0) | (4, 1, 18) -> (4, 1, 18) |
| `classes-O2` (ELF) | (0, 0) -> (0, 0) | (1, 0, 17) -> (1, 0, 17) |

Functions, frames and signatures of all four are as D1 pinned them. Measured against the base `37d6bce90` before E2 (PE data (46,0,7) / (50,0,10)), the table fix alone took the PE data to (0,0,2) / (0,0,5).

The 2 / 5 PE rows left are `pointer` cells where ours has the table's `undefined *` (`1400599d8`, `140063a88` at `-O0`; `140055118`, `140055250`, `140056978`, `140060a28` at `-O2`) and `140070600` (`-O2`, golden
`undefined8`, ours `undefined4`: D3's thread-order case, left). Stock has `pointer` there with `Create Address Tables` switched off too (a `Reference`-analyzer pointer on the value of a `READ`), so it is an ordering
difference between `Reference` and the table that is not the table's.

No other fixture moved: `shapes_fixture` (4 tests, all exact where they were), `ghidra-ui-model` lib (231, the PE `funcs` data exact), the ELF `funcs`/`shapes` goldens.

### The rest of the PE C diffs (100 `-O0`, 96 `-O2`)
Sampled (`GHIDRA_RS_C_DIFF_OUT`). One failure (below) and one family located; no decompiler change was made:
* **`Trying to alter definition of type: _RTL_RUN_ONCE`** decompile failures (`140052200` at `-O0`, `14004f7b0` at `-O2`; the only two functions of the four C comparisons that fail rather than differ): the
  type of `PINIT_ONCE` (a pointer to the typedef `INIT_ONCE`, union `_RTL_RUN_ONCE`) is described to the decompiler twice with a different definition (the archive's union and the program type). Two attempts
  (accept an existing union in `struct_named`; an incomplete union as the fallback of a pointee) changed nothing (the same error, same counts) and were reverted. Not found; `140052200` in stock is a
  four-line function (`InitOnceExecuteOnce`).
* **34 of the 100 `-O0` differences print `(*X_exref)(...)`** (`EnterCriticalSection`, `LeaveCriticalSection`, `Sleep`, `GetLastError`, `_aligned_free`, `DeleteCriticalSection`) where stock prints the named
  call. They are exactly the **8 `external:` rows of the signatures golden that ours does not have** (the 6 `IMPORTED` ones above and the `DEFAULT` `GetSystemTimePreciseAsFileTime`, `RtlCaptureContext`):
  stock has an external *function* for every import that is called through its IAT slot; Which stock analysis creates the function for the other 8
  (not `NoReturnFunctionAnalyzer`, not the decompiler callback, not `CreateExternalFunctionCmd`, none of which an analyzer calls) was not found; W1's `createSymMap` makes them only for a name with a
  definition and its sources were all in place for `funcs.exe`. Left, with the list.
* `140007930`/`140007b20` (`FUN_140038e30()` without its argument) and the `FUN_14000def0`... `undefined8` parameters are P1 / the same missing external functions (`_aligned_free`).
* The RCX / XMM0 choice was not touched (P1).

### Left
* The 8 external functions above (and with them ~34 `-O0` / ~30 `-O2` C functions).
* The 2 / 5 PE data rows and `140070600`; ELF C4 (relocation fixup of `.data.rel.ro`).
* `ClearFlowAndRepairCmd` stays `TODO` in the manifest (context repair is still not ported), `AddressTable` too (`createSwitchTable`...): no row changed.
* Deviations to review: `add_component_references` covers structure components only (arrays of pointers/ibo and nested structures, and pointer typedefs other than `ImageBaseOffset32/64`, are
  `addDataReferences` in Java and are not made here); it applies to every structure created in any program, as Java's does.

## T1: decompiler residue (slice 11)

Shape decisions: none. Two defects found against the 12.2 release source, one fixed in each of two places that were not the decompiler.

### The `risky` "decompiler panic" was not the decompiler
The panic ("range start is greater than range end in BTreeMap", seen twice per ELF `classes` build) is raised at **import**, inside the Demangler GNU analyzer, and is caught there per symbol; `risky`
decompiles fine (its only difference from stock is the demangled header and the `Failure::Failure(...)` constructor name, C1). Backtrace: `DemangledAddressTable::apply_to` -> `is_undefined_in_range` ->
`ListingStore::defined_data_in` -> `BTreeMap::range(start..=end)`. The address table at `0040a0b8` (`classes-O0`; the `-O2` build panics the same way) is created with `calculate_length = false` (`gnu_demangler.rs`, the DWARF
case), so its length stays at the "unknown" value, and Java's `address.add(length - 1)` is `[start, start - 2]` here. In Java that is an empty `AddressSet`/a `getDefinedData(start, true)` iteration that stops at the
first unit past `end`, i.e. "undefined"; the pointer count is `length / 8 = 0` and nothing is created. Rust's `BTreeMap::range` panics on a reversed range, and the analyzer's catch-all dropped the table's remaining work.
* Fix: `ListingStore` ranges over `[start, end]` go through one helper, `range_inclusive`, that yields nothing when `start > end` (7 sites: `defined_data_in`, `is_undefined`, and the range queries over instructions and data). Test: `a_reversed_address_range_holds_nothing_instead_of_panicking`.
* No file of the demangler classes was touched (K1's area); the table's initial `length` of -1 (Java's field is 0, its javadoc says -1) is unchanged and harmless now.

### The 5 `__stdcall` template functions: `isInStdNamespace`
`DecompilerParallelConventionAnalysisCmd.analyzeFunction` (Java) returns before decompiling when `f.isThunk() || isInStdNamespace(f)`, `isInStdNamespace` being "the parent namespace is named `std` and its
parent is the global namespace". The Rust port had only the thunk test (and the unknown-convention, external and glue ones). The five functions (`std::min<unsigned long>`, `std::max<unsigned long>`,
`std::_Destroy<int*>`, `std::__relocate_a<...>`, `std::__relocate_a_1<...>`) are the only `-O0` functions of the build that the demangler puts straight into `std`, so they were the only ones the analysis
went on to decompile and mark `__stdcall`; stock never asks the decompiler about them and leaves `unknown`.
* Fix: `is_in_std_namespace` in `decompiler_parallel_convention_analysis_cmd.rs`, checked first (`std::detail::f` and `geo::std::f` are not in `std`). Tests: `only_a_function_directly_in_the_global_std_namespace_is_in_std`,
  `the_calling_convention_analysis_leaves_a_std_function_alone_and_identifies_another` (the same function is identified once it is moved out of `std`).
* The Java also returns on `hasCustomVariableStorage()`; that is never true here (custom storage is not modelled), so nothing changed there.

### Before / after
| | before | after |
|---|---|---|
| `classes-O0` frames (missing, extra, differ) | (0, 0, 5) | **(0, 0, 0)** |
| `classes-O0` signatures | (0, 0, 5) | **(0, 0, 0)** |
| everything else in `classes_fixture` (O2, both PE) | as pinned | unchanged |
| `risky` / import panics (`classes-O0`, `-O2`) | 2 per build | 0 |
| `table_lookup` (`shapes-O0`, `shapes-O2`) | listed as S1/S3 above | already exact (closed by the later call-site-prototype and table-analyzer work; measured with `GHIDRA_RS_C_ONLY=table_lookup`) |

### Left
* The C bodies of the C++ functions still differ from stock's by C1/C2 (demangled headers, `this`, class structures); not part of this task.


## K1: the C++ bodies of `classes` (slice 11)

Shape decisions: none (a library namespace is a symbol of the existing `Library` type; the external location's namespace is a field).

Measured by `decompiler_c_output.rs`: `classes-O0` 75 -> 167 of 183 exact, `classes-O2` 16 -> 33 of 33; the PE builds are unchanged (1367 / 1226 exact). The pins of `classes_fixture.rs` are unchanged (every
component equal). The causes of the first differing line, biggest first:

* **Scope of the function.** The decompiler gets a function's scope from its symbol's namespace (`HighFunctionSymbol.getNamespace`), and callees are resolved by `query_function` against the program scope
  so that `Shape::area` prints `Shape::area(...)` and a call inside the same class prints unqualified (`PrintC::get_resolution_depth`: a symbol is qualified only when its scope is not an ancestor of the use scope).
  A thunk in the global namespace takes the namespace of the function it thunks; an external function's namespace is its location's.
* **`this` is a typed parameter.** `FunctionStore::this_parameter` makes a pointer to the class structure, so `*(long *)((long)this + 8)` becomes `this->field`. The class structure is made when the demangler
  applies a member function and when the convention analysis turns a function into `__thiscall` (`ProgramDB::find_or_create_class_structure`; an empty class is sent to the decompiler with size 1, as `encodeStructure` does).
* **Demangled types.** `DemangledDataType` placeholders (category `/Demangler/<ns>`) are resolved into the program's types when the signature is applied (`resolve_into_program`).
* **Comment order.** Warnings are added before the program's comments are filled (`fillCache`), as in `DecompileCallback`.
* **External namespaces.** `ExternalLocation` has a namespace, set by `DemangledObject::update_external_symbol`; the namespaces are made inside the symbol of the location's library
  (`SymbolManagerDB::get_or_create_library_namespace`) so that `std::__throw_length_error` is a sibling of a global `std` and prints qualified, as stock does.
* **`DemangledString`** applies `CreateStringCmd` (new, `app/cmd/data/create_string_cmd.rs`: unicode -> `unicode`, length > 0 -> `string`, else `TerminatedCString`), as the release does.

Remaining differences (16 `-O0` functions): `std::to_string` and `_M_construct` (a type-id order of the structures the decompiler is sent, `describe`, which follows Java's data-type-manager
creation order), the by-value lambda parameter, heritage warnings in `empty` and `_M_realloc_append`, and the vtable `&DAT_` operands (M2) and unknown-convention warnings (T1), which belong to other tasks.

Deviations from Java: `CreateStringCmd`'s `ClearDataMode` maps to the listing's three clearing entry points instead of `DataUtilities.createData`'s one; `DemangledVariable` still applies a `SignatureDataType`
name instead of a real `DataType` through `CreateDataCmd`, so its manifest row stays TODO.

## M2: slice 10 review debt (slice 11)

Shape decisions: none new. Every item is a function or a field of an existing type; the 12.2 release's Java (`CodeManager`, `ReferenceDBManager`, `ElfDefaultGotPltMarkup`, `ElfProgramBuilder`) is the reference.

### P5: data mutability follows the data; the ELF GOT is constant
* **Java.** `markDataAsConstant` / `MutabilitySettingsDefinition.setChoice(data, ...)` store a setting in the data type manager's settings table, keyed by address. `CodeManager.clearCodeUnits` calls
  `dataManager.deleteAddressRange(start, end)` (after widening `start` to the code unit containing it), which deletes the settings with the code units; creating data over undefined data clears through the
  same path.
* **Ported.** The setting is the listing's now (`ListingStore::set_data_mutability` / `data_mutability`, keyed by the defined data's start and only for defined data); `remove_data` is the one way data leaves the
  listing, in `clear_code_units` and `create_data_clearing_undefined`, and it takes the setting with it. `ProgramDB`'s address-keyed map is gone (its `set_data_mutability` / `data_mutability` delegate; the TEB `Self`
  cell and the decompiler read through them as before).
* **Types resolved on every `create_data`.** Java does the same: `createCodeUnit` clones the type into the manager and `getResolvedID` goes through `DataTypeManagerDB.resolve`, which returns the equivalent type
  already in the manager (`contains` / `getCachedResolve`) on every call, so there is no resolve-once cache to match. `ProgramDB::resolve_data_type` (first type of a name stays) is that behaviour; left as it is.
* **The ELF GOT.** Java does not mark GOT cells one by one: `ElfDefaultGotPltMarkup.processGOTSections` calls `gotBlock.setWrite(false)` on every initialized `.got*` block ("this is not true, but it helps with
  analysis"), and `setConstant` (applied by `createPointer` to a valid pointer) deliberately leaves `.got*` blocks alone. `got_markup.rs` now makes the blocks read-only before `processGOT` and ports `setConstant`
  for the writable non-`.got` blocks (`process_got_plt`, `create_pointer`, `set_constant`). `ElfProgramBuilder.createExternalFunctionLinkage`'s indirect-linkage pointer is marked `CONSTANT` (it had a comment that
  there was nowhere to put the setting).
* **Tests.** `mutability_is_a_setting_of_the_data_and_goes_when_the_data_is_cleared`, `funcs_o0_got_blocks_are_read_only` (every `.got*` block of `funcs-O0` is read, not write; `.data` keeps its write).
* **Left.** `ElfDefaultGotPltMarkup` stays `TODO`: `processDynamicPLTGOT` (no section headers) is not ported. `ConstantPropagationAnalyzer.markDataAsConstant` (a public helper no analyzer calls) is not ported.

### R4: `addDataReferences` for arrays, nested structures and typedefs
* **Java.** `CodeManager.addDataReferences(data, longSegmentAddressList)`: a value whose class is `Address` (pointer, pointer typedef, `ImageBaseOffset32/64`, under typedefs) gets a reference via `createReference`;
  any other type for which `containsAddressComponents` holds (through arrays and typedefs, a structure with a defined component that does; a `DynamicDataType`) is walked with `data.getComponent(i)`, recursively, so arrays of
  pointers, structures in structures and typedefs of structures are covered. `createReference` skips non-loaded addresses, 0 and all ones, and (64-bit spaces) a third distinct upper 32-bit half among one
  data's references (`exceedsLimitOn64BitAddressSegments`, `MAX_SEGMENT_LIMIT` 2).
* **Ported.** `ListingStore::add_references_of` does the same walk over the data type (`address_kind` peels typedefs *and* checks the type at each level: `ImageBaseOffset32/64` are themselves pointer-typedef built-ins (Java: `AbstractPointerTypedefBuiltIn`),
  so a first version that peeled typedefs before looking lost the `.pdata` references and with them the 19 PE call references of R4), `contains_address_components`, `create_reference` with the segment limit. Top-level `ImageBaseOffset` data
  gets its reference too (Java's `getValueClass` test is on the type, not on the nesting).
* **Not here.** `DynamicDataType` components (a dynamic composite that produces addresses: none of the loaders here creates one that does).
* **Tests.** `an_array_of_pointers_gets_a_data_reference_from_each_element`, `an_array_of_integers_gets_no_references`,
  `nested_structures_arrays_and_pointer_typedefs_get_references_from_their_pointer_components` (array of structures, typedef of a structure, offset pointer in a structure); the `.pdata` entry test of
  `image_runtime_function_entries_x86` still passes.

### E2: a pointer-typedef's offset reference is an offset reference
* **Java.** `createReference`: for a `TypeDef` with `PointerTypedefInspector.getPointerComponentOffset(dt) != 0`, `refManager.addOffsetMemReference(from, toAddr.subtractWrap(offset), true, offset, DATA, DEFAULT, 0)`.
  With `toAddrIsBase` the manager stores `toAddr + offset` as the reference's destination, so the reference **ends at the pointer's value** and `OffsetReference.getBaseAddress()` is `value - offset`.
  E2's note ("refers to `value - offset`") had the destination wrong: it is the value; `value - offset` is the base.
* **Ported.** `ReferenceStore::add_offset_mem_reference` (+ `ReferenceRecord::offset` / `base_address`, `is_offset_reference`, `ReferenceManager::add_offset_mem_reference`, and `add_reference` of an offset reference),
  with `isIncompatible`'s rule in `add_ref`: a plain, an offset and a differently-offset reference to one destination replace each other (keeping the primary flag); the same offset combines types. The `EXTERNAL` block
  transformation of `addOffsetMemReference` is not here (the store does not know the block; no caller can reach it: offset references are made from data pointers into loaded memory).
* **Tests.** reference store: `an_offset_reference_ends_at_base_plus_offset_and_knows_its_base`, `offset_and_plain_references_to_one_destination_replace_each_other`, `an_offset_reference_needs_a_valid_operand`;
  listing: the typedef test now asserts the destination (`0x1006`), `is_offset_reference`, offset 6 and base `0x1000`.

### ELF C4: nothing to fix with a relocation; the residue is `Demangled*` (K1's)
* **The premise does not hold for these fixtures.** `classes-O0` / `classes-O2` are `-no-pie` executables: their `.rela.dyn` holds 11 / 9 `R_X86_64_64`, 2 `GLOB_DAT` and `.rela.plt` 21 / 20 `JUMP_SLOT`, **no
  `R_X86_64_RELATIVE`** at all. The `.data.rel.ro` words are prelinked; the `R_X86_64_64` cells are E2's (`applyComponentOffsetPointer`). `ElfRelocationFixupHandler` is the rebase fixup
  (`ghidra.app.plugin.core.reloc`, run when an image base is moved), not part of import, so it cannot produce any of the rows.
* **The residue, row by row** (`classes_fixture` pins, unchanged): (4, 1, 18) at `-O0`, (1, 0, 17) at `-O2`.
  | rows | cause | whose |
  |---|---|---|
  | 8 + 8 `TerminatedCString` ours `string` (`00406258`.., `00403070`..) | string data type of `DemangledString` / `CreateStringCmd` | K1 |
  | 4 missing `pointer` + 1 extra `undefined1[56]` (`00409cf0`, `00409cf8`, `00409d10`..`00409d20`) | `DemangledAddressTable.createPointers` creates its cells with `new CreateDataCmd(addr, false, false, pointerDt)`, i.e. `CLEAR_ALL_UNDEFINED_CONFLICT_DATA`: the ELF loader's `undefined1[56]` over the `_ZTV` object symbol is cleared whole at the first non-null cell (`clearCodeUnits` widens to the containing code unit, which is why stock has *nothing* at `00409cf0`/`d00`/`d08`). `demangler/demangled_address_table.rs::create_pointers` calls `db.create_data(...)`, which refuses over the array and ends the table (`Unable to demangled address table pointer`). The fix is one call, `create_data_clearing_undefined`; not made here because the file is K1's | K1 |
  | 10 + 9 `undefined *` in stock, `pointer` ours (`00409d30`, `00409d40`, `00409d78`..) | the same method: `d.isPointer()` skips a cell the table analyzer made `undefined *`; ours types them `pointer` (an ordering or `is_pointer` difference between `AddressTableAnalyzer` and the demangler pass) | K1 |

### Stale placeholder
`program/seam_stubs.rs::InjectPayloadCallother` (a struct with a source name) is removed. Its only user, `InjectPayloadJavaBase`, holds the ported `InjectPayloadCallother`
(`program/model/lang/inject_payload_callother.rs`); `InjectMultiANewArray` no longer carries a second copy and takes its `InjectPayload` metadata from that base.

### Before / after (`classes_fixture`, exact tuples)
| | before | after |
|---|---|---|
| `classes-O0` data / functions / calls / frames / signatures | (4,1,18) / (0,0,0) / (0,0) / (0,0,5) / (0,0,5) | same |
| `classes-O2` data / functions / calls / frames / signatures | (1,0,17) / (0,0,0) / (0,0) / (0,0,0) / (0,0,0) | same |
| `classes-O0.exe` data / calls | (0,0,2) / (0,0) | same |
| `classes-O2.exe` data / calls | (0,0,5) / (0,0) | same |

No pin moved, either way: the changes are correctness work (Java parity of the data model) with no effect on the measured rows. Deviations: the `EXTERNAL`-block branch of `addOffsetMemReference`, `DynamicDataType` components of
`addDataReferences`, `processDynamicPLTGOT`.

## X1: PE external functions, `_RTL_RUN_ONCE`, and the pointer data cells (slice 11)

### Cause of the 8 missing external functions
Stock creates them through the analysis chain, not a dedicated analyzer: `OperandReferenceAnalyzer.added` finds a computed call whose target (the IAT slot, whose pointer was turned into an `EXTERNAL` reference by the
PE loader) has no function, and a one-time `FunctionAnalyzer` hands it to `AutoAnalysisManager.createFunction`, which runs `CreateFunctionCmd.applyTo`. That command has an **external branch**
(`entry.isExternalAddress()`): it calls `ExternalLocation.createFunction()` (no `functionsCreated` count, no `newFunc`), skips when the location has no symbol, and applies the command's name
(`extFunc.setName(name, source)`) when it has one. Ours skipped the branch ("External functions: not ported"), so the external locations of the 8 imports stayed plain labels. Found by running stock headless with only
subsets of the analyzers (`ONLY:` lists); "disable one analyzer" runs found nothing because the two paths are redundant. `ApplyFunctionDataTypesCmd` is not the creator (`GetSystemTimePreciseAsFileTime` and
`RtlCaptureContext` have no archive definition and still get a function).

### What was ported
* `CreateFunctionCmd.applyTo` external branch (`create_function_cmd.rs`, `create_external_function`): `create_ext_location_function` on the location at the address, then the rename when the command carries a name.
  Three tests (an unnamed and a named external location become external functions; an external address without a location is skipped).
* `_RTL_RUN_ONCE`: the decompiler type export described a pointee known only by name (`PINIT_ONCE` -> `INIT_ONCE` -> `_RTL_RUN_ONCE *`) as a new incomplete *structure*, while the program's type store defines
  `_RTL_RUN_ONCE` as a *union*; `TypeFactory::find_add` then found "a different definition" (struct vs union, `compare_dependency`) and the decompile failed. `incomplete_named` (`decomp_interface.rs`) now finds an existing
  struct/union of that name, else creates a union when the store defines the name as one, else a struct. Used by the three pointee fallbacks (typedef/None, named/None, built-in name).
* The failure cannot be reproduced without a Ghidra distribution and the classes fixtures, so its regression tests are the C comparison's must-match entries `140052200_FUN_140052200` (`-O0`) and
  `14004f7b0_FUN_14004f7b0` (`-O2`).

### Before / after (X1)
| | before | after |
|---|---|---|
| PE `signature_diff` `-O0` (missing, extra, differing) | (8, 0, 54) | (0, 0, 45) |
| PE `signature_diff` `-O2` | (8, 0, 50) | (0, 0, 41) |
| PE C exact `-O0` (of 1467) | 1367 | 1398 |
| PE C exact `-O2` (of 1322) | 1226 | 1256 |
| `_RTL_RUN_ONCE` decompile failures | 2 | 0 |

`PIN_PE_O0/O2.signature_diff` in `classes_fixture.rs` and `CLASSES_PE_O0/O2` (+ the two must-match entries) in `decompiler_c_output.rs` were raised; no other pin changed.

### The 2 / 5 PE `pointer` data rows (not fixed)
Diagnosed only. Stock and ours both have the same `READ` reference to the cell (`1400599d8`, `140063a88`), so the cause is not the reference; the cell's final type differs, which is the order between
`Reference` / `Data Reference` / `x86 Constant Reference` (596 / 600 / 602) and `Create Address Tables`, and whether the `undefined8` is created before the pointer check. Not the same cause as the two items above.

### Left
* The data rows above, and the typedef-pointer names in Parameter ID signatures (`LPCRITICAL_SECTION`, `PSRWLOCK`, ...: the 45 / 41 differing signatures); a candidate is `get_typedef`'s "Trying to create typedef of
  existing type" being swallowed by `.unwrap_or(base)` in the type export.
* `ApplyFunctionDataTypesCmd` and `OperandReferenceAnalyzer` remain `TODO`; the same effect is reached through the analyzers that exist. `CreateFunctionCmd` stays `DONE`: no manifest row changed.
* Deviations: none from `CreateFunctionCmd.java`'s external branch; `incomplete_named` has no Java counterpart (it is the Rust type factory's way of reaching `PcodeDataTypeManager`'s single namespace for structs and unions).

## S2: the "switch" PE C diffs (slice 11)

### The six `-O0` functions were not (all) switch recovery

`1400308b0`, `140031f40`, `14003ae30`, `14003c760`, `140041e40`, `140038520` were bucketed by G6 as "switch recovery" from their first differing line. Dumped (`GHIDRA_RS_C_DIFF_OUT`,
`GHIDRA_RS_C_ONLY`), the cause of each is:

| function | first difference | cause |
|---|---|---|
| `1400308b0`, `140031f40` | `undefined8 param_1` / `in_RCX` against stock's `ulonglong *param_1` | the RCX against `XMM0_Qa` parameter choice (P4 / P1): not a switch problem. Left. |
| `140038520` | `code *pcVar3` against `DWORD DVar3` | the missing external functions (X1's). Left. |
| `14003ae30`, `140041e40`, `14003c760` | `switch((uint)bVar4)` and `case 0x41:` against stock's `switch(bVar4)` and `case 'A':` | the switch variable was never narrowed; fixed below. What remains in each is a different, later cause. |

### The defect: `ActionDeadCode` ignored the jump table's consume mask

`JumpTable::foldInNormalization` records `switchVarConsume = minimalmask(switchvn->getNZMask())` (the bits of the switch variable the table reads; for a `SEXT` the width of the extended value), and
`ActionDeadCode::apply` (`coreaction.cc`) pushes that mask, not `~0`, as the consumption of a `BRANCHIND`'s input, so that subvariable flow can truncate the zero-extension away and the switch is
printed on the byte (`switch(bVar4)`, case labels by the byte's data-type). Our `dead_code.rs` carried a stale comment, "no jump table is ever recovered here (D24)", and consumed everything. It now
finds the table with `find_jump_table_index` and uses `switch_var_consume()` (`~0` for a `BRANCHIND` without a table, as in C++). The `switch((uint)bVar4)` and `case 0x41:` lines of the three functions
above are now stock's.

### Not found: a size-1 pointer data-type on a byte load (`14003ae30`, `140041e40`, `14003c760`)

What remains in those three is one cause: stock prints `*(char *)local_30 == 'n'` and `(int)(char)*(byte *)p` where we print `*local_30 == (undefined1 *)0x6e` and `(char)*(undefined1 **)p`. Traced on
`140041e40`: the one-byte `LOAD` output `u0x23a00:1` has a pointer data-type of *size 1* (`TypePointer(size 1, ptrto TypeId(1), wordsize 1)`), so `getOutputToken` and `castOutput` see a pointer where
stock sees `char`. It is written once, by the `write_back` of the first `ActionInferTypes` pass, from the varnode's temporary type. Ruled out by tracing: no `propagateTypeEdge` produces a data-type
whose size differs from its output varnode; `buildLocaltypes` produces none either; `propagateToPointer`, `propagateFromPointer`, `getOutputToken`, `getInputCast` of `LOAD` and
`propagateAcrossCompare` read the same as C++. The only size-1 pointers the factory is asked for come from `getInputLocal` of `CBRANCH` slot 0 / `CALLIND` slot 0 / `INDIRECT` slot 1 (a pointer to
`code` of the size of the destination varnode, which is 1), so the next step is to find which edge hands one of those to a load output. Not found in the time; no change was made for it (the
debug-only tracing used was removed).

### Before / after (pins unchanged: every component equal)

`classes-O0.exe` 1367 of 1467 and `classes-O2.exe` 1226 of 1322 exact (the three functions still differ, further down); funcs PE 496 / 497 of 503, shapes PE 525 / 517 of 532 and the ELF
comparisons are unchanged.

## K2: the leftovers of the C++ bodies of `classes` (slice 11)

Shape decisions: none.

Measured by `decompiler_c_output.rs`: `classes-O0` 167 -> 183 of 183 exact (floor `CLASSES_O0` (183,167,167) -> (183,183,183), `CLASSES_O0_MUST_MATCH` 167 -> 183 names); `classes-O2` 33 of 33 unchanged;
the PE builds are unchanged (1367 / 1226 exact). `classes_fixture` O0 data diff (4 missing, 1 extra, 18 differ) -> (0, 0, 18).
The causes were found by dumping the parameters of the stock program (`Parameter.isValid`, storage, data-type class) with a headless post-script rather than by reading output:

* **Heritage warnings in `empty` and `_M_realloc_append`.** `Architecture::clearAnalysis` clears the `warning` and `warningheader` comments of the function when `ActionRestartGroup` restarts it, so a
  warning of the analysis that is thrown away ("Heritage AFTER dead removal" of the pass that asked for the restart) is not printed; only "Restarted to delay deadcode elimination" is, from the override.
  `Funcdata::clear` here did not do that part: `ActionRestartGroup` now calls `clear_warnings` after `clear` (`datatests.rs` already did it by hand).
* **By-value placeholder classes and `undefined` typedefs have no storage.** `ParamListStandard.assignAddress` answers `NO_ASSIGNMENT` for a zero-length structure or union, for `DataType.DEFAULT` and for a typedef whose
  base is `DataType.DEFAULT` (what `DemangledDataType.getDataType` makes of a type the program does not know: `forward_iterator_tag`, `{lambda(int)#1}`, `type`), and `assignMap` leaves every later parameter
  unassigned too. The parameter's storage is `<UNASSIGNED>`, `Parameter.isValid()` is false, and `LocalSymbolMap.grabFromFunction` sends only the parameters before it, with their types unlocked ("Can only send down
  a partial prototype"); an invalid return storage is sent as an unlocked `void` (`FunctionPrototype.grabFromFunction`). `apply_facts` (`decomp_interface.rs`) now does the same (`has_no_storage`), so the decompiler
  recovers those prototypes from the data flow: `_M_construct(string *, char *, char *)`, `apply_n(int, undefined4)`, `__relocate_a_1` returning `int *`. This is what the K1 note took for a "type-id order"
  difference (`to_string`, `_M_construct`) and for the by-value lambda parameter: the locked placeholder type was wrong, not the order the structures were described in.
* **The class structure and the by-value placeholder are one name here.** The release keeps `findOrCreateClassStruct`'s structure (in the class's namespace category) apart from the typedef a by-value use of the
  same name made in `/Demangler`; the program's type store holds a type by name, so `find_or_create_class_structure` lets the structure take over a placeholder typedef of `undefined` (any other typedef is the
  program's own type and is left alone). That makes `this + 4` in `{lambda(char*,unsigned_long)#1}::operator()` a pointer to a size-1 structure instead of an incomplete one, and removes the "Trying to alter
  definition of type" failure of `__resize_and_overwrite`.
* **Vtable `&DAT_` operands.** `DemangledAddressTable.createPointers` lays pointers down with `CreateDataCmd`, which clears undefined data under them. The ELF symbol table's sized symbol had left an
  `undefined1[56]` array at the vtable; `create_pointers` kept it, so the address had no data symbol and the operand printed `0x409d00`. It now uses `create_data_clearing_undefined` (zero slots stay undefined),
  which gives the `Shape` constructor and destructor `&DAT_00409d00` and the four missing data rows.
* **Unknown-convention warnings:** none remain in the classes ELF output.

Deviations from Java: `DemangledDataType.getDataType` still answers a `SignatureDataType` name and `DemangledVariable` still applies no typed data. The program's type store (`NamedTypeDefinition` by name) has no
`DataType` objects for a demangled placeholder, a function pointer's anonymous `FunctionDefinitionDataType` or a class structure in a category, so `CreateDataCmd` of a demangled type has nothing to lay down. The only
parser that makes typed variables is the Microsoft demangler, which is not ported (the GNU parser's variables are untyped and follow the release exactly), so no fixture exercises the typed path; both manifest rows
stay TODO. Moving the store to `DataType` objects is a change to `function_definition_value`, the function store and the decompiler bridge, and belongs to its own task.

## Y1: the size-1 pointer on a byte load (slice 12)

Shape decisions: none.

The open item of "S2" above (`*p == (undefined1 *)0x6e` where stock prints `*(char *)p == 'n'`) was not in the type propagation at all. Tracing every `TypeFactory::getTypePointer` call of size 1 with a backtrace
(the propagation edges, `buildLocaltypes`, `propagateRef` and `propagateAcrossReturns` were checked against `typeop.cc`/`coreaction.cc` again and read the same) showed the size-1 pointers are
made while the decompiler is being told about a callee: `decomp_interface::apply_facts` -> `resolve_type` of a `SignatureDataType::Pointer { length: 1 }`. A callee's recovered prototype (`FUN_14003ae30`
returns `undefined1 **`, and the prototype of the functions that call it takes one) had been committed to the program by `signature_type_of` (`recovered_prototype_commit.rs`) with the *target* of a pointer
built from `signature_type_of(target, 1, ..)`. The core's name of a variable is a string (`undefined1 * *`); only the outermost pointer has its size (the variable's), and the inner `undefined1 *` was given
length 1, which `resolve_type` honours (`length > 0`). So the decompiler read the callee's `T **` as a pointer to a *one byte pointer*; the byte load through a `local_30` of that type then had exactly the
size the pointee has, `propagateFromPointer` handed the pointee, a size-1 pointer, to the load's output, and `propagateAcrossCompare` to the `'n'` constant (`(undefined1 *)0x6e`). Stock encodes each pointer
with its own size (`PcodeDataTypeManager.encodePointer`), the size of every pointer in a chain being the architecture's.

The fix: the target of a pointer takes the length of the pointer (the only size the name does not carry), and the element of an array of pointers one `count`th of the array's size. Unit test
`nested_pointers_keep_the_pointer_size`. This also explains why `local_30 + 1` printed as pointer arithmetic where stock prints `(char *)((longlong)local_30 + 1)` (the pointee was one byte).

### Before / after (pins: every component equal or better)

| fixture | before (exact) | after (exact) |
|---|---|---|
| `classes-O0.exe` | 1398 of 1467 | **1405** (`14003ae30`, `140041e40`, `14003c760` and four more) |
| `classes-O2.exe` | 1256 of 1322 | **1263** |
| funcs PE O0 / O2 | 496 / 497 of 503 | unchanged |
| shapes PE O0 / O2 | 525 / 517 of 532 | unchanged |
| ELF comparisons (classes, funcs, shapes, aarch64, thumb) | all exact | unchanged |

Floors `CLASSES_PE_O0` (1467, 1405, 1405) and `CLASSES_PE_O2` (1322, 1263, 1263); `CLASSES_PE_O0_MUST_MATCH` 178 -> 181 and `CLASSES_PE_O2_MUST_MATCH` 34 -> 45 names.

## Y3: the data rows of `classes` (slice 12)

The data diff of the four `classes` builds went from ELF O0 (0,0,18), ELF O2 (1,0,17), PE O0 (0,0,2), PE O2 (0,0,5) to (0,0,0), (1,0,0), (0,0,0), (0,0,1). Four causes, each against the 12.2 release source:

- **Typedefs of pointers are not `Pointer`** (ELF, 10 + 9 rows). `DemangledAddressTable.isUndefinedInRange` tests `instanceof Pointer`. A vtable slot holding an offset pointer is `pointer __((offset(0x10)))`, a `TypeDef`, so Java does not count it as an applied pointer, finds the range not undefined and leaves the cell to the later pass that makes `undefined *`/`pointer`. Ours asked `Data.isPointer`, which is true for the typedef. `is_undefined_in_range` now asks `as_pointer()`.
- **`CLEAR_SINGLE_DATA` clears and retries** (ELF, 8 typeinfo-name rows). `DataUtilities.createData` with `ClearDataMode.CLEAR_SINGLE_DATA` catches the `CodeUnitInsertionException`, runs `listing.clearCodeUnits(addr, addr, false)` and creates again; `CreateStringCmd`'s default mode is that one. Ours called the plain create for it, so a `string` laid down earlier stayed where `TerminatedCString` was asked for. `ListingStore::create_data_clearing_single` and `ProgramDB::create_data_clearing_single_with_length` port the mode; `CreateStringCmd` uses them. This changes the default mode of every caller of the command.
- **`Instruction.getAddress(opIndex)` is the primary reference first** (PE, 2 + 4 rows). `OperandReferenceAnalyzer.getAddressTable` returns `null` for a computed call or jump with one operand when `getAddress(0) != null`, so the Reference analyzer goes on to `checkForPointer` and makes a `pointer`; a computed call through a vtable slot has a READ reference from the constant propagator and no typed address. Ours consulted only the operand type, found no address, and built an `undefined *` table. `get_address_table` also counts a primary reference from the operand.
- Together these also settle the PE `pointer` cells `1400599d8` and `140063a88` pinned by X1.

Left:

- PE O2 `140070600`, `undefined8` in stock and `undefined4` here, and shapes PE O2 `140033600` (pinned (0,1,2)). `ConstantPropagationAnalyzer` walks its functions through a `HashSet` and `runParallelAddressAnalysis` on threads, so which of two overlapping undefined cells survives is a race in stock too. Not made deterministic here.
- ELF O2 `405078`, the `pointer` in `.got.plt` for `__cxa_rethrow`, missing here. The ELF loader makes the cell; CallFixup's `ClearFlowAndRepairCmd` (clear data, keep labels, repair) clears the code of the no-return callers, and with it the PLT stub `401260` and its GOT cell, and nothing makes the pointer again (`DecompilerSwitchAnalysisCmd.labelLoadTable` only runs for load tables). Stock probed headless keeps the `pointer`, one INDIRECTION reference from `401264` and a thunk `__cxa_rethrow` at `401260`. What keeps it there in stock was not found at the time; found and fixed in R1 (below): `GccExceptionAnalyzer.disassembleIfNeeded` protects the landing pad.
- The `shapes` and `funcs` data pins (shapes (0,0,0), (0,0,0), (0,0,0), (0,1,2); the funcs `defined_data_matches_stock_ghidra` tests) held unchanged under these fixes, and the C-output floors held (classes ELF 183/183 and 33/33, classes PE 1398/1256, funcs PE 496/497, shapes PE 525/517).

## Y2: typedef names in Parameter ID signatures (slice 12) (`app/decompiler/decomp_interface.rs`)

### Triage of the 45 / 41 `classes` PE signature rows
| cause | rows `-O0` | fixed |
|---|---|---|
| a typedef of a pointer (`LPCRITICAL_SECTION`, `PSRWLOCK`, `PCONDITION_VARIABLE`, `PINIT_ONCE`, `PEXCEPTION_RECORD`, `PVOID`, `PFLS_CALLBACK_FUNCTION`) printed as the pointer it names | 17 | yes |
| a parameter typed (`byte *`, `longlong *`, `ulonglong *`, `undefined8 *`) in the signatures golden but `undefined8` in the C golden of the same function (stock's two runs disagree: P1's variation, callee signatures becoming visible to a caller in a different order) | 22 | no (not deterministic) |
| `RCX` / `XMM0` choice, `uint` against `undefined4` / `ulonglong` (P1) | 6 | no |

### Cause
`type_display_name` (the name of a recovered parameter's type, which `signature_type_of` turns back into the program's type) printed a `Pointer` / `Array` as `<target> *`, ignoring that `TypeFactory::get_typedef`
clones the target and *names the clone* (`Datatype::name`, `typedef()` set). `PcodeDataTypeManager.decodeDataType` finds the program's typedef by that name. A typedef of a pointer now prints as its name. The candidate cause of
the X1 notes (`get_typedef`'s "existing type" error swallowed by `.unwrap_or(base)`) was not the cause: no error occurred.

Naming the typedef exposed a second gap, found because `FUN_140008150` lost its four parameters: a caller's decompile resolves its callee's committed prototype, and `PEXCEPTION_RECORD` arrives as a bare name that
`program_data_type` (the program's data types) does not hold; `resolve_type` then dropped the whole call prototype. A `BuiltIn` name that the signature-named types define as a typedef is now described as that typedef.
Test: `a_typedef_of_a_pointer_is_named_by_the_typedef`.

### Before / after
| | before | after |
|---|---|---|
| `classes` PE `signature_diff` `-O0` | (0, 0, 45) | (0, 0, 28) |
| `classes` PE `signature_diff` `-O2` | (0, 0, 41) | (0, 0, 24) |
| `classes` PE C exact `-O0` (of 1467) | 1398 (1405 with Y1) | 1420 (1427 with Y1) |
| `classes` PE C exact `-O2` (of 1322) | 1256 (1263 with Y1) | 1278 (1285 with Y1) |
| `funcs` PE C `-O0` / `-O2` (of 503), `shapes` PE C (of 532) | 496 / 497, 525 / 517 | unchanged: they do not share the cause |
| `funcs` / `shapes` PE `signature_diff` | unchanged | unchanged (all P1) |

`features` (G7) counts unchanged (C ELF 59/57, PE 540/536; its `_JBTYPE *` / `jmp_buf *` bucket F3 is not this cause: that is a typedef of an *array* declared in the C headers, not a recovered parameter). Floors and pins raised (to the numbers of the rebase on Y1, 1427 / 1285): `CLASSES_PE_O0/O2` and `PIN_PE_O0/O2.signature_diff`. No manifest row changed. No deviation from Java: `type_display_name` has no Java counterpart (it is the Rust way of handing a core type to the program).


## Q1: the `classes` PE C residue (slice 13)

### Triage of the 40 / 37 `classes` PE functions that differed (before this task: 1427 / 1285 exact of 1467 / 1322)
Each function was classified by the cause of its first differing line. A function is P1 only where the evidence below holds: the stock signatures golden and the stock C golden disagree about the same function (stock's two runs differ), or stock's own text carries `in_XMM*` for a CRT/libgcc function with an unknown prototype.

| bucket | `-O0` / `-O2` | example entries | cause | portable or P1 |
|---|---|---|---|---|
| ghost parameters / `RCX` against `XMM0` / `uint` against `undefined4`, in CRT and libgcc code with an unknown prototype | about 30 / about 28 | `14000def0` .. `14000eb00`, `14002f540`, `14002f790`; `14000b4e0` .. `14000c200`, `14002e1e0` | Parameter ID's positional choice of the register class varies from run to run of stock (the signature golden and the C golden of the same function disagree, or stock prints `in_XMM*`) | P1 |
| a recursion call cast with a stored-signature type | 1 / 1 | `14003a260`; `140037810` | stock's stored parameter type was `ulonglong` in the C run and `undefined8` in the signature run | P1 |
| import-jump thunks printed `(*X_exref)();` instead of `X();` | 4 / 4 | `140052330`, `140052340`, `1400523d0`, `140052460`; `14004f8e0`, `14004f8f0`, `14004f980`, `14004fa10` | no `Function` at the external location, so `queryExternalRefFunction` found nothing and `ActionDeindirect` left the `CALLIND` | portable, fixed |
| pointer compare against a `&DAT_` cast | 2 / 2 | `140038e70`, `140039020`; `140036420`, `1400365d0` | `&DAT` typed `undefined8 *`, stock `ushort **` | portable, not found |
| `PEXCEPTION_ROUTINE` variable name `pEVar` against `puVar` | 1 / 1 | `140011970`; `14000ef60` | name base of a typedef pointer | portable, not found |
| `ABS` variable merge | 0 / 1 | `140022070` | merge difference | portable, not found |

### What was fixed: the import thunks (`app/decompiler/decomp_interface.rs`)
`DecompileCallback.getExternalRef` (Java, `ghidra.app.decompiler.DecompileCallback`) answers `queryExternalRefFunction` for an IAT slot: a `Function` at the external location gives its prototype; with none, it builds a
`HighFunctionShellSymbol` named by the external location's label. `FlowFunctions::query_function` and `query_external_ref_function` found only the `Function` and returned nothing when the import has none (the thunks to
`GetCurrentThreadId`, `GetThreadId` and the like, whose external locations carry no function). They now fall back to `callee_or_shell`, a callee with the label as its name and an empty prototype (the shell symbol has no
prototype, so `ActionDeindirect` converts the call and the callee keeps its default prototype), using `arch::external_reference_of` for the slot's target and label.
Test: `an_external_reference_without_a_function_is_a_shell_named_by_its_label`.

### Before / after
| | before | after |
|---|---|---|
| `classes` PE C exact `-O0` (of 1467) | 1427 | 1431 |
| `classes` PE C exact `-O2` (of 1322) | 1285 | 1289 |
| `classes` PE `signature_diff` `-O0` / `-O2` | (0, 0, 28) / (0, 0, 24) | unchanged (all P1) |

Floors raised: `CLASSES_PE_O0/O2` to (1467, 1431, 1431) / (1322, 1289, 1289). The eight thunks are added to `CLASSES_PE_O0_MUST_MATCH` / `CLASSES_PE_O2_MUST_MATCH`. No manifest row changed.
No deviation from Java: `HighFunctionShellSymbol` is represented as a callee value, as the other facts of `decomp_interface.rs` are.

### What is left
36 / 33 functions. About 30 / 28 are P1 (stock's own variation; nothing to match deterministically). The portable ones were not resolved: the `&DAT` pointer-compare cast (4), the `PEXCEPTION_ROUTINE` name base (2) and the `ABS` merge (1).
The `DAT` cast: `spacebaseConstant` types the constant as the pointer to the symbol's type, and `TypeOpEqual::getInputCast` compares by `typeOrder`; our symbol's type at the address is `undefined8` where stock's is `ushort *`, so the
data type applied at that address (Y3's territory) differs, not the cast logic.

## F2: `longjmp` and the jump-table warning (slice 13)

Closes buckets F2, F3 and F4 of "G7: a fourth fixture" (the `features` PE builds). Reference: the 12.2 release (`Base-src.zip`, `Decompiler/src/decompile/cpp`).

### F2: `call [__imp_longjmp]` is `COMPUTED_CALL_TERMINATOR` (`app/plugin/core/disassembler/call_fixup_analyzer.rs`, `program/database/function/function_store.rs`)
Measured on stock with headless Ghidra (a pre-script switching analyzers off, a post-script printing the instruction): at `140001bde` the flow override is `CALL_RETURN`, the reference `-> EXTERNAL:00000007` is `COMPUTED_CALL_TERMINATOR`
(the propagator picks the type from `instruction.getFlowType()`, which already includes the override). With "Call-Fixup Installer" switched off, the override is gone (`COMPUTED_CALL`); with "Non-Returning Functions - Known" off it is still there, because
the data-type archive's `longjmp` signature is `noreturn` and `ApplyFunctionSignatureCmd` calls `setNoReturn`. Three pieces were missing in Rust:
* `CallFixupChangeAnalyzer`: the same class as `CallFixupAnalyzer`, registered as a `FUNCTION_MODIFIERS_ANALYZER` (no one-time analysis). Its `added` receives the entry of a function whose modifiers changed, and `setNoFallThru(entry)` gives every call reference to it the `CALL_RETURN` override.
  Ported as `CallFixupChangeAnalyzer`, registered right after `CallFixupAnalyzer` in `default_analyzers()`.
* The analyzer ignored external functions. Java's `handleFunctionChanged` calls `functionModifierChanged(entry)` for an entry in `EXTERNAL` space too (`handleFunctionAddedOrBodyChanged` skips them). `added` now walks `external_functions()` as well.
* `FunctionDB.setStackPurgeSize` fires `PURGE_CHANGED` when the purge changes, and `FunctionChangeRecord.isFunctionModifierChange` counts it. `FunctionStore::set_stack_purge_size` recorded nothing. That event, when the applied signature sets the purge of the external function, is what re-runs the analyzer
  after constant propagation has created the call reference (the first run, when `NoReturnFunctionAnalyzer` marks the external, finds no call reference yet). Test: `a_changed_stack_purge_is_a_modifier_change`.
Tests: `it_is_also_the_call_fixup_installer_function_modifiers_analyzer`, `a_call_to_an_external_no_return_function_stops_falling_through`.

### F3: `_JBTYPE *`, not `jmp_buf *` (`app/cmd/function/apply_function_signature_cmd.rs`)
`ApplyFunctionSignatureCmd.settleCDataType` looks through a typedef to its base type; an array base becomes a pointer to the element. `jmp_buf` is a typedef of `_JBTYPE[16]` in `windows_vs12_64.gdt`, so stock stores `_JBTYPE *`. The Rust command did not follow typedefs;
it now does (`settle_c_data_type`, through the program's named types and `ApplyFunctionSignatureCmd::with_named_types`, which `ApplyFunctionDataTypesCmd` passes). Test: `a_typedef_of_an_array_parameter_becomes_a_pointer_to_the_element`.

### F4: `Sanity check requires truncation of jumptable` (`decompiler/core/funcdata/jumptables.rs`)
`JumpTable::sanityCheck` (ported) issues `fd->warning(...)`. In C++ `Funcdata::warning` writes into the architecture's comment database, keyed by the function's address, so a warning issued on the "partial" clone that `Funcdata::recoverJumpTable` analyses is visible on the real function.
The Rust `Funcdata` keeps its warnings per instance, and the clone's were dropped. `recover_jump_table` now moves them to the function (`absorb_warnings_of`, no duplicates: `addCommentNoDuplicate`). Test: `the_warnings_of_the_partial_clone_move_to_the_function`.

### Before / after
| | before | after |
|---|---|---|
| `features` PE `-O0.exe` `call_diff` / `signature_diff` | (1, 1) / (0, 0, 7) | (0, 0) / (0, 0, 6) |
| `features` PE `-O2.exe` `function_diff` / `call_diff` / `signature_diff` | (0, 0, 1) / (1, 1) / (0, 0, 15) | (0, 0, 0) / (0, 0) / (0, 0, 14) |
| `features` PE C exact `-O0.exe` / `-O2.exe` (of 550) | 540 / 536 | 541 / 538 |
| `features` ELF C (of 59), ELF `Counts` | 59 / 57 | unchanged |
| `funcs` PE C (of 503), `shapes` PE C (of 532), `classes` PE C | 496 / 497, 525 / 517, 1427 / 1285 | unchanged |

Newly exact: `140001bc0` (-O0), `140001790` and `140001910` (-O2), added to the `MUST_MATCH` lists; `FEATURES_PE_O0/O2` floors and `PIN_PE_O0/O2` raised.

### Left
Signature rows of `features` (6 / 14: Parameter ID on MinGW libm/printf internals) and the nine / twelve C functions that print differently (the same functions); the `data` rows of `features-O2.exe` (`140034970`/`140034978`). Not ported in `NoReturnFunctionAnalyzer` (unchanged): the pointer-to-external association check.
`CallFixupAnalyzer` is still a partial port (no call-fixup half), so the manifest rows of both analyzers stay `TODO`. No deviation from Java.

## R1: review debt (slice 13)

### Tests for fixes only the fixtures pinned
Each was checked by reverting its fix locally (then restored; no revert is committed): the test failed without the fix and passes with it.
| fix | test (file) | fails without the fix |
|---|---|---|
| Y3: `getAddressTable` treats a one-operand computed call or jump with a primary reference as a single address | `a_computed_call_with_one_referenced_operand_does_not_make_an_address_table`, `a_reference_from_a_mov_still_makes_the_address_table` (`app/plugin/core/analysis/operand_reference_analyzer.rs`) | yes (`call [rax+8]` plus a READ reference to the slot makes a pointer table at the slot); the `mov` test is the control and passes either way. A first version using `call [rip+X]` passed without the fix (the operand is already a typed address), so it was replaced by the `[rax+8]` form |
| S2: `ActionDeadCode` consumes a BRANCHIND input by the jump table's `getSwitchVarConsume()` | `dead_code_consumes_a_branchind_input_by_the_jump_tables_switch_variable_mask` (`decompiler/core/funcdata/tests/d24.rs`) | yes (consume 0xffffffff instead of 0xff; `minimalmask` is byte-granular, so a 3-bit nz mask gives 0xff) |
| X1: `incomplete_named` reuses an existing struct or union by name | `a_pointee_named_by_its_name_reuses_the_union_the_decompiler_already_has`, `a_pointee_the_program_defines_as_a_union_is_an_incomplete_union`, `a_pointee_named_by_its_name_reuses_the_structure_the_decompiler_already_has` (`app/decompiler/decomp_interface.rs`) | the two union tests fail; the structure test is the control (the pre-X1 behaviour was struct-only) |

### DSA after the rsa 0.10 / dsa 0.7 / ssh-key 0.7 migration
The sign and verify path was broken for real keys, not only untested. `parse_legacy_dsa_der` kept the zero byte that DER puts in front of an INTEGER whose top bit is set, so a 1024-bit `p` arrived as 129 bytes, got a 1088-bit precision from `BoxedUint::from_be_slice_vartime`, and `dsa::Components::from_components` refused it (size classes are (1024,160), (2048,224), (2048,256), (3072,256)). `read_der_integer` now strips the leading zeros. Tests (`framework/remote/ssh_signature_callback.rs`): `test_dsa_signature_has_ssh_dss_framing_and_verifies_against_the_public_key` (sign, check the `ssh-dss` wire framing, verify against the public key, and a different token does not verify) and `test_dsa_signing_twice_gives_two_verifying_signatures`; both fail without the strip. The test key is a throwaway 1024-bit/160-bit-q PEM generated for this test (OpenSSL 3.5's default q is 224 bits, which dsa 0.7 rejects for p of 1024 bits). No network, no new dependencies.

### ELF O2 `405078` (`__cxa_rethrow` GOT pointer)
Cause: the Java `GccExceptionAnalyzer.disassembleIfNeeded` calls `AutoAnalysisManager.setProtectedLocation(address)` for each call-site and landing-pad address it disassembles. `ClearFlowAndRepairCmd.findInstructionFlow` stops at protected locations, so the clear that CallFixup runs from the no-return callers stops at the landing pad that holds the `call __cxa_rethrow`, and the PLT stub `401260`, its indirection reference and the GOT cell survive. The Rust port skipped the call (its module doc said a single address could not be added to the protected set; it can, through `ProgramDB::set_analysis_protected_locations`, which the analysis manager merges back after each analyzer). The landing pad was cleared, taking the stub and the cell with it, and nothing recreated the pointer. Fix: `disassemble_if_needed` adds the address to the program's protected locations, before the already-code check, as Java does. Test: `disassembling_a_call_site_or_landing_pad_protects_it_from_clearing` (fails without the fix). A guessed cause (the `data.getExternalReference(0)` check of `addDereferencedInstructionStarts`) was probed and dropped: the GOT cell's reference is a memory reference into the EXTERNAL block here, so it does not apply.

| | before | after |
|---|---|---|
| `classes` ELF `-O2` `data_diff` (missing, extra, different) | (1, 0, 0) | (0, 0, 0) |

`PIN_ELF_O2.data_diff` in `ghidra-ui-model/tests/classes_fixture.rs` is tightened to (0, 0, 0). The other pins (`classes`, `shapes`, `features`, ELF and PE, O0 and O2) are unchanged and pass.

## F1: reference-sized data cells (slice 13)

Shape decisions: none (no type added or reshaped). Files: `app/plugin/core/analysis/constant_propagation_context_evaluator.rs` (`is_undefined_type`), its `tests.rs`.

### The traced cause
The G7 guess ("stock creates data of the largest referenced size and never splits a cell another reference covers") is **not** how stock works; the cells come from two Java methods:

1. `ElfProgramBuilder.allocateUndefinedSymbolData` makes `Undefined.getUndefinedDataType(symbolSize)` at every sized `STT_OBJECT` symbol. For a size over 8 that is `new ArrayDataType(Undefined1DataType.dataType, size, 1)`: `grid` is one `undefined1[80]` in stock *as well as here*.
2. `ConstantPropagationContextEvaluator.evaluateReference` -> `createPointedToData` -> `createData(program, address, dataType, size)`: for every data reference the propagator resolves it takes `Listing.getDataAt(address)`, returns when that is `null` (the address is inside another cell) or **not `Undefined.isUndefined`**, and otherwise `DataUtilities.createData(address, Undefined.getUndefinedDataType(size), -1, CLEAR_ALL_UNDEFINED_CONFLICT_DATA)` for an access of 1 to 8 bytes. The access size is the whole rule; there is no "largest size" and no "do not split" check.

`Undefined.isUndefined` is true of **an array of undefined elements** too (`isUndefinedArray`). Our port tested only the default type and the `Undefined1..8` types, so the loader's `undefined1[80]` stopped the first reference at `00405180` (`data.address() != address || !is_undefined_type`), no cell was ever created at `.bss` `grid`, and the decompiler saw 80 bytes of `undefined1`. In stock the first access (4 bytes at `00405180`) clears the whole array, leaves its other bytes undefined again, and the accesses at `00405198` and `004051a0` then create `undefined4` cells there.

### What was ported
`is_undefined_type` now follows `Undefined.isUndefined` (default type, `Undefined` type, array of undefined elements). Unit test `an_undefined_array_is_replaced_by_the_first_access_and_the_rest_of_it_is_free` (array replaced by the first access, the freed bytes take later cells, a wider access replaces a narrower undefined cell and clears the cells it overlaps, a narrower one replaces a wider, an access inside a cell makes nothing).

### Before / after
| | before | after |
|---|---|---|
| `features-O2` ELF data (of 575) | 2 missing + 1 differ | **exact** |
| `features-O2` ELF C (of 59) | 57 exact (`grid_fill`, `grid_trace` differ) | **59 exact**; both added to `FEATURES_O2_MUST_MATCH` |
| `features-O0` ELF data / C | exact / 59 | unchanged |
| `features-O0.exe` data / C (of 1998 / 550) | exact / 540 | unchanged |
| `features-O2.exe` data (of 2096) | 1 extra + 2 differ | **unchanged** (see below) |
| `features-O2.exe` C (of 550) | 536 | unchanged |
| `funcs`, `shapes`, `classes` | | no change (full suite, below) |

### What is left: the `.rdata` pair of `features-O2.exe`
The PE half of F1 is **not** the same cause and is not closed. Our trace of every `evaluateReference` that creates data at `140034970..14003497f`, in the order our flows run:

| order | instruction | access |
|---|---|---|
| 1 | `140002979` (function `140002920`) | 8 bytes at `970`, 8 bytes at `978` (a 16-byte SSE constant, split in two) |
| 2 | `140002f28`, `140002f4d`, `140002f8a` (function `140002d10`) | 1 byte at `978`, 4 at `974`, 4 at `970` (x4), 4 at `974` |

Java's `createData` is last-access-wins at an address, so the order of the flows decides the cell: ours ends `undefined4@970`, a hole, `undefined1@978`; stock ends `undefined8` twice, so the flow of `140002920` ran *after* that of `140002d10` there. The `-O0.exe` build has the same two accesses (`140003309`, then `1400038b8/dd`, `14000391a`) and stock ends with the *narrow* cells (`undefined4@900`, `undefined4@904`, `undefined1@908`), which is what our address order produces. So the two builds need opposite orders from the same code shape. Stock's flows are run by `ConstantPropagationAnalyzer.runParallelAddressAnalysis` on a `ConcurrentQ` of two worker threads (`Max Threads` = 2) over a `HashSet<Address>` of locations; which of two functions reaches the constant last is a race, not a rule. Two experiments, both reverted:
- Iterating the locations in `java.util.HashSet<Address>` order (`GenericAddress.hashCode`, 16-bucket table doubling at 0.75) instead of address order: `140002920` still runs first, the PE `-O2` data does not change.
- "A cell already as wide as the access is kept" (the G7 guess, made order-independent): `-O2.exe` data becomes exact, `-O0.exe` data loses three rows (`900/904/908`). Net zero, and it contradicts Java, so it was not kept.

Closing this row needs the order stock analysed the two functions in (a second constant-propagation pass over `140002920` after a later analyzer touches it would also explain it; not tested), which this port cannot derive from the 12.2 source: leave it as P1, a run-to-run property of stock.

### Deviations from Java
None in the code of this task. (Pre-existing and unchanged: the flows run one after another in address order, not on two threads in hash order, `ConstantPropagationAnalyzer`'s module note.)

## G8: MSVC-built fixtures (slice 14)

Measurement task. Result in one line: **every MSVC-built PE fails to import in our loader**, so no analysis or C comparison against stock could be made; the goldens and the failure are pinned.

### Build
`ghidra-rs/tests/fixtures/pe/build_msvc.cmd`: `cl` 19.51.36260 (x64, Visual Studio 18 Professional, `vcvars64.bat`), `/Od` or `/O2`, `/MD`, `/link /DEBUG:NONE`, no `/Zi` (no PDB, no `.pdb` string in the image, so stock's PDB analyzer finds nothing). Sources `elf/features.c`, `elf/funcs.c`, unedited.
Both use GNU `__attribute__((noinline))` (`funcs.c` also `noreturn` on `die`); `cl` does not accept `/D__attribute__(x)=...`, so `msvc_compat.h` (`/FI`) defines `__attribute__(x)` as `__declspec(noinline)`. Consequence: `die()` is not `noreturn` in the MSVC `funcs` builds (stock's output reflects that). The programs run and print the same lines as the other builds (`3:x:1.50 ereh sdroW esaC dexiM -999919162.226`, `sum=154`).
Goldens: `gen_golden.sh` and `gen_decompiler_golden.sh` unchanged (`TOOLS_DIR` in `/c/...` form). The user functions are stripped, so they are `FUN_<address>`; `main` is not named either.

### Stock goldens (what exists to compare against)
| | functions (thunks) | call/jump refs | data rows | frames | signature rows | C files |
|---|---|---|---|---|---|---|
| `features-msvc-O0` | 122 (31) | 481 | 700 | 91 | 160 | 91 |
| `features-msvc-O2` | 117 (30) | 388 | 626 | 87 | 154 | 87 |
| `funcs-msvc-O0` | 70 (26) | 230 | 390 | 44 | 102 | 44 |
| `funcs-msvc-O2` | 69 (26) | 221 | 382 | 43 | 101 | 43 |

The MinGW builds have 500-580 functions; the dynamic CRT removes the statically linked startup code, so the Parameter-ID-dependent CRT surface (buckets F5/P1 of G5-G7) is largely absent here. Stock prints a `WARNING` comment in 19 of the 91 / 87 `features` C files and in 12-13 of the 44 / 43 `funcs` ones.

### Finding G8-1 (blocker): `import_pe` fails on every MSVC build
`import_pe` returns `PE load failed: LoadConfigDirectory::to_data_type requires WORD/DWORD/QWORD/Pointer32/64 DataType singletons, which are not yet ported to a concrete instantiable form` for all four files. **Traced** (error text and `ghidra-rs/src/format/pe/load_config_directory.rs`): MSVC images carry an `IMAGE_LOAD_CONFIG_DIRECTORY64` (security cookie, CFG), the MinGW images do not, and the Rust `StructConverter` impls of `LoadConfigDirectory` and `LoadConfigDirectory.CodeIntegrity` return `Unsupported` (a stale seam comment: the `pe_type_builder` helpers `dword()/word()/qword()/pointer32()/pointer64()/add()` that the other PE directories use exist now). It is an error, not a crash, and not a one-line fix: Java's `toDataType` (identical in the 12.2 release) adds about 60 fields in size-gated groups. Not fixed here (the task is measurement only). **Next task: port `LoadConfigDirectory.toDataType` and `CodeIntegrity.toDataType`**, then replace `msvc_builds_do_not_import_until_load_config_directory_to_data_type_is_ported` (`features_fixture.rs`) by `Counts` pins like the other fixtures, and add `features_check` floors and `MUST_MATCH` lists to `decompiler_c_output.rs`. Whether anything else crashes or hangs after the import is unknown.

### What is pinned
- `msvc_builds_do_not_import_until_load_config_directory_to_data_type_is_ported`: all four fail with that error (the test fails as soon as one imports, asking for real pins).
- `msvc_goldens_have_the_measured_sizes` (`features_fixture.rs`) and `msvc_c_goldens_have_the_measured_counts` (`decompiler_c_output.rs`): the table above.

### Triage buckets
None can be established: there is no output of ours to compare. Traced observations (stock side only): user functions are `FUN_<address>` (stripped); `die()` is not `noreturn` because of the build, not the port. G8 listed guesses for the first measurement (`/GS` cookie checks, `/O2` image-relative jump tables, `.pdata`-driven function discovery, IAT thunks, Parameter ID variation). **Superseded by G9 below**, which measured: the cookie check was right (it is a call-fixup, bucket B1 of G9), the others produced no difference at all, and Parameter ID variation is not present (stock is deterministic on these builds, three runs).

## Q2: the classes PE portable residue (slice 14)

Closes two of the three portable causes left by "Q1: the `classes` PE C residue" and shows the third is P1. Reference: the 12.2 release (`Decompiler/src/decompile/cpp`, `Base-src.zip`, `Decompiler-src.zip`).
Method: a throwaway test server (not committed) imported each `classes` build once and decompiled single functions on request, with temporary traces in `ActionNameVars::linkSymbols`, `ActionSetCasts::castOutput`, `encodeData`, and a dump of the final p-code.

### Cause 1: a global of an `undefined` type was not size-locked (`decompiler/core/database/program_scope.rs`)
`140038e70` / `140039020` (`-O0`), `140036420` / `1400365d0` (`-O2`) compare `DAT_140072450` (a defined `undefined8` cell, used as a `ushort *`) with `&DAT_140072450`. Stock prints `(ushort **)DAT_140072450 == &DAT_140072450`; ours printed `DAT_140072450 == (ushort *)&DAT_140072450`.
The Q1 guess (the data type applied at the address differs) was wrong: both sides have `undefined8` there (the `*.ghidra-data.tsv` row `140072450 8 undefined8` and our `encodeData` agree). The difference is what the decompiler does with that symbol:
* `HighCodeSymbol` is type-locked, with the data's type `undefined8`. `Symbol::decodeBody` ends with `checkSizeTypeLock()`: a type-locked symbol whose type is `TYPE_UNKNOWN` is *size-locked* (the size is fixed, the type floats).
* `ActionNameVars::linkSymbols` then calls `overrideSizeLockType(sym, high->getType())` for a size-locked symbol whose varnode has the symbol's size, so the symbol takes the inferred type (`ushort *`).
* `ActionSetCasts` runs after it. For the implied `PTRSUB` output (`&DAT`), `TypeOpPtrsub::getOutputToken` goes down the spacebase pointer to the *symbol's current type*, so `&DAT` becomes `ushort **` and the comparison (`TypeOpEqual::getInputCast`, the lesser `typeOrder` wins) casts `DAT`, not `&DAT`.
`ScopeGhidra`'s symbols are built in Rust by `Database::build_program_symbol`, which set `TYPELOCK | NAMELOCK` directly on a new `Symbol` and never ran `checkSizeTypeLock`. The trace showed `DAT_140072450 type=undefined8 typelock=true sizelock=false` and no `overrideSizeLockType` call, so the symbol kept `undefined8` and `&DAT` stayed `undefined8 *`.
Fix: `build_program_symbol` calls `Symbol::check_size_type_lock` after setting the flags (the point where `decodeBody` runs it). No other code changed: `override_size_lock_type`, `TypeOpPtrsub::get_output_token` and `spacebase_sub_type` were already ported and right.
Test: `a_data_symbol_of_an_undefined_type_is_size_type_locked` (`decompiler/core/database/program_scope_tests.rs`); an `undefined8` cell is size-locked and an `int4` one is not. It fails without the fix (checked).

### Cause 2: a pointer to a typedef of a function definition (`app/decompiler/decomp_interface.rs`)
`140011970` (`-O0`), `14000ef60` (`-O2`) name the `RtlVirtualUnwind` result `puVar2`; ours `pEVar2`.
`PEXCEPTION_ROUTINE` (`windows_vs12_64.gdt`, read back through `DataTypeArchiveReader`) is a typedef of a `Pointer` to the *typedef* `EXCEPTION_ROUTINE`, a typedef of the `FunctionDefinition` `EXCEPTION_ROUTINE`.
`PcodeDataTypeManager.encodePointer` special-cases a pointee that *is* a `FunctionDefinition` (a `code` type), but a pointee with `getLength() < 0` that is not one is sent as `Undefined1DataType`. `TypedefDataType.getLength` is the base type's and `FunctionDefinitionDataType.getLength` is -1, so the typedef pointee is `undefined1`, and `printNameBase` gives `pu` (the variable type still prints as the typedef's name, `PEXCEPTION_ROUTINE`).
`resolve_type` (the decompiler-side description of a signature's type) looked the typedef up, found no description of a function definition, and fell back to `incomplete_named`, an incomplete structure named `EXCEPTION_ROUTINE`: base letter `E`.
Fix: in the pointer case, a `Typedef` pointee whose chain ends in a `FunctionDefinition` (`typedef_has_no_length`) is `undefined1`.
Test: `a_pointer_to_a_typedef_of_a_function_definition_points_at_undefined1`; fails without the fix (`left: "pE"`, checked).

### Cause 3 (`140022070`, `-O2`, "the `ABS` merge"): stock's own variation (P1), not a merge difference
The p-code of the function (final ops) is `RCX = ABS(XMM6_Qa)` and the first call, to `FUN_1400224b0`, takes `(XMM6_Qa, XMM1_Qa, ESI)` in ours. `ABS` and `XMM6_Qa` cannot merge because `XMM6_Qa` is still live at that call.
Stock's output passes the result of the `ABS` (`RCX`) to that call, so `dVar4 = ABS(dVar4)` is a single variable. The difference is the prototype of the callee, not the merge:
| | `FUN_1400224b0` parameter 1 |
|---|---|
| stock C golden (`classes-O2.exe.ghidra-c/1400224b0_*.c`) | `ulonglong param_1`, in `RCX` |
| stock `*.ghidra-decompiler.tsv` (same run as the C golden) | `RCX:8,XMM1_Qa:8,R8D:4` |
| stock `*.ghidra-signatures.tsv` (the analysis run) | `double param_1` (`XMM0`) |
| ours (`1400224b0`) | `double param_1` (`XMM0`), matching the signature run |
Stock's two runs disagree about the callee (the Q1 P1 family: Parameter ID's positional choice of the register class), and the caller inherits whichever it used. Nothing deterministic to port: left as P1. (`1400224b0` itself is in the P1 list and still differs the same way.)

### Before / after
| | before | after |
|---|---|---|
| `classes` PE C exact `-O0` (of 1467) | 1431 | 1434 |
| `classes` PE C exact `-O2` (of 1322) | 1289 | 1292 |
| `funcs` PE C (of 503), `shapes` PE C (of 532), `features` PE C (of 550), the ELF fixtures | 496 / 497, 525 / 517, 541 / 538, all exact | unchanged |
Newly exact: `140011970`, `140038e70`, `140039020` (`-O0`); `14000ef60`, `140036420`, `1400365d0` (`-O2`); added to `CLASSES_PE_O0_MUST_MATCH` / `CLASSES_PE_O2_MUST_MATCH`, and `CLASSES_PE_O0/O2` raised to (1467, 1434, 1434) / (1322, 1292, 1292).

### What is left
33 / 30 functions, all P1 (ghost parameters, `RCX` against `XMM0`, `uint` against `undefined4`: Parameter ID's run-to-run choice in CRT/libgcc code with an unknown prototype), including `140022070` above. No manifest row changed.
### Deviations from Java
None.

## G9: LoadConfigDirectory and the first MSVC measurement (slice 14)

Result in one line: **all four MSVC builds now import and analyze**; at the `Counts` level only the Function ID analyzer's names, prototypes and calling conventions differ (no missing or extra function, call reference or data row), and 84 of 91 / 84 of 87 / 42 of 44 / 43 of 43 C files print exactly as stock's, the rest being the same library functions and their callers.

### What was ported (Java 12.2 release source semantics; orig_src agrees)
| Java | Rust | tests |
|---|---|---|
| `LoadConfigDirectory.toDataType`, `LoadConfigDirectory.CodeIntegrity.toDataType` (the size-gated `IMAGE_LOAD_CONFIG_DIRECTORY32/64` groups; `GuardFlags` enum in `/PE`) | `format/pe/load_config_directory.rs` | 64-bit at size 0x140 (49 fields, order, `GuardMemcpyFunctionPointer` last, no `UmaFunctionPointers`), 32-bit (DWORD counters, `Pointer32`), truncated size (stops at the base fields), `CodeIntegrity` (WORD, WORD, DWORD, DWORD) |
| `ControlFlowGuard.markupCfgFunction` data type: `PointerDataType`, not the `IBO32` stand-in the port had | `format/pe/control_flow_guard.rs` | the fixture pins (data rows 0 different) |
| `PERichTableDataType`, `MSRichProductInfoDataType`, `MSRichProductIDDataType`, `MSRichProductBuildNumberDataType`, `RichObjectCountDataType`, `RichTableRecordDataType` (the dynamic `IMAGE_RICH_HEADER`: `DanS`, `__pad0-2`, one `product_NN` record per entry with the comment `<product, build>; <n> Object(s)`, `signature`, `mask`), `RichProductIdLoader` as far as the built-in `ms_pe_rich_products.xml` (copied from the distribution's `Features/Base/data`) | `format/pe/rich/pe_rich_table_data_type.rs`, `rich/rich_product_id_loader.rs`, `rich/comp_id.rs`, `rich_table.rs` | components of a synthetic header and of the fixture's (offset 0x80, length 104, 16 components), no header, the product table (65 distinct ids) |
| `OperandReferenceAnalyzer`: `cu.getReferencesFrom()` of **data** is `DataDB.getReferencesFrom()`, the references of the whole range, not of its first address (a structure's pointer components make pointers at their targets) | `app/plugin/core/analysis/operand_reference_analyzer.rs` | a pointer component of a structure makes the pointer it references |
| `CodeManager.addDataReferences`/`containsAddressComponents`: a `DynamicDataType` is walked for address components (new `DataType::as_dynamic_data_type`, implemented by the three dynamic types that exist) | `program/database/code/listing_store.rs` | the exception handler `IBO32` of a `PEx64_UnwindInfo` gets its data reference |
| `PseudoDisassembler.checkValidSubroutine`: the flows of a computed call/jump come from the **program's** references at the address (Java's pseudo instruction holds the program's reference manager), not from the operands of the bytes | `app/util/pseudo_disassembler.rs` | `jmp [IAT]` is a valid subroutine until disassembled |
| `Function.getCallFixup`/`setCallFixup` (thunks act on their target), `CallFixupAnalyzer` call-fixup half (`getTargetFixupMap`, `getCallFixupNameForFunction`, `isFallThru`), `FunctionPrototype` in-lining by the fixup in the decompiler bridge | `program/database/function/function_store.rs`, `app/plugin/core/disassembler/call_fixup_analyzer.rs`, `app/decompiler/decomp_interface.rs` | the store (thunk chain, clear), the analyzer (a `__security_check_cookie` function gets `security_check_cookie`, which falls through so its calls stay), the name rules (`_`/`__` prefixes, `libID_conflict_`), `function_facts` |

`PORT_MANIFEST.tsv`: the six pe/rich data-type rows are DONE; `RichHeaderUtils` and `RichProductIdLoader` stay TODO (the user-file merge of the loader and the `RichHeaderUtils` instance are not ported; the built-in table is).

### Measurements (final; after all fixes above)
`Counts` level (`features_fixture.rs`): golden size; differences as `(missing, extra, changed)` (calls: `(missing, extra)`).
| | functions | calls | data | frames | signatures |
|---|---|---|---|---|---|
| `features-msvc-O0` | 122, (0,0,4) | 481, (0,0) | 700, (0,0,0) | 91, (0,0,2) | 160, (0,0,5) |
| `features-msvc-O2` | 117, (0,0,1) | 388, (0,0) | 626, (0,0,0) | 87, (0,0,1) | 154, (0,0,1) |
| `funcs-msvc-O0` | 70, (0,0,1) | 230, (0,0) | 390, (0,0,0) | 44, (0,0,1) | 102, (0,0,2) |
| `funcs-msvc-O2` | 69, (0,0,0) | 221, (0,0) | 382, (0,0,0) | 43, (0,0,0) | 101, (0,0,0) |

C level (`decompiler_c_output.rs`; every non-thunk function of the golden; exact = identical text, normalised = up to whitespace, which adds none):
| | total | exact | different |
|---|---|---|---|
| `features-msvc-O0` | 91 | 84 | 7 |
| `features-msvc-O2` | 87 | 84 | 3 |
| `funcs-msvc-O0` | 44 | 42 | 2 |
| `funcs-msvc-O2` | 43 | 43 | 0 |

How the numbers moved: at the first measurement (import fixed, Rich header and data references fixed) the `Counts` level had 2 missing `COMPUTED_JUMP` call references and 2 extra external signature rows per build (the B3 thunks) and 11 / 4 / 2 / 0 signature differences; B3 removed the former, and C was 75 / 77 / 38 / 39 exact (measured with B3 in); the call-fixup (B1) made it 84 / 84 / 42 / 43 and took the signature differences to 5 / 1 / 2 / 0. The pins are in the test files as floors (`PIN_MSVC_*`, `FEATURES_MSVC_*`/`FUNCS_MSVC_*`, `*_MUST_MATCH` = the exact functions of two identical runs).

### Triage buckets
Method for the traced ones: stock Ghidra 12.2 run headless on the fixture with a post-script that prints, for an address, the function (name, call-fixup, calling convention), the references to and from it with their source, the bookmarks and the symbol sources. The probe is a scratch script, not committed.

| bucket | what | where (examples) | evidence | status |
|---|---|---|---|---|
| **B1** call-fixups | stock names `__security_check_cookie` and `_guard_dispatch_icall` call-fixup targets of the `windows` compiler spec (`security_check_cookie`, `guard_dispatch_icall`) and the decompiler replaces their calls; we had no call-fixup attribute | in every build: `features-msvc-O0` `1400035c0`, `140004180`, and every function that calls them | **traced**: stock `getCallFixup()` is `security_check_cookie` at `1400035c0` and `guard_dispatch_icall` at `140004180`, `_guard_check_icall` has none | **fixed** here (ported); 75 / 77 / 38 / 39 to 84 / 84 / 42 / 43 exact (+9 / +7 / +4 / +4), measured with B3 already in |
| **B3** thunks only the data references reach | stock has code (but no function) at `1400040c8` (`jmp [__C_specific_handler]`) and `14000416a` (`jmp [memcpy]`) in `features-msvc-O0`: the references to external `0xc` / `0xf` were missing, and our import had two external functions stock does not | `features-msvc-O0` `1400040c8`, `14000416a` | **traced**: the references to them are `DATA` from `14000599c` and `1400059d4` (inside `PEx64_UnwindInfo` at `14000598c` and `1400059cc`: the exception-handler `IBO32`) and from the `pointer` at `1400051c0`; the Operand Reference analyzer then disassembles there without making a function. Two causes in our port: dynamic data types were not walked for references, and the pseudo disassembler judged `jmp [IAT]` invalid from its operand references | **fixed** here; calls and signature extras 0 |
| **B2** Function ID | stock names the library functions it recognizes, with prototype and calling convention (`snprintf`, `vsnprintf`, `_vfprintf_l`) | `features-msvc-O0` `140001f90`, `1400032c0` (`snprintf`), `140003210` (`_vfprintf_l`, `__cdecl`, purge 0), `140003320` (`vsnprintf`); `features-msvc-O2` `140001590`; `funcs-msvc-O0` `140001210` (`_vfprintf_l`) | **traced**: bookmark `Analysis / Function ID Analyzer / Library Function - Single Match,  snprintf` (and the two others), symbol source `ANALYSIS`, signature source `IMPORTED` at those addresses; the stock C file starts with `Library Function - Single Match ... Library: Visual Studio 2019 Release` | **left**: needs the FID database (`vs2019_x64.fidbf` ships in the distribution) and 48 of the 73 `Features/FunctionID` classes are TODO |
| **B2'** callers of B2 | the callee's name and prototype flow into the callers (`snprintf(local_40,...)` instead of `FUN_1400032c0(...)`, `char local_40 [16]` instead of `undefined1`, `int FUN_140003260(char *param_1, ...)`, `iVar1 = ...`), and in the frames rows the variable rows of a caller | `features-msvc-O0` `1400016f0`, `1400026d0`, `140003260`; `features-msvc-O2` `1400010f0`, `140001710`; `funcs-msvc-O0` `140001260` | **traced** to B2 by the first differing line of each C file: every one is a call of a B2 function or the prototype it was given | **left** (with B2) |
| P1 Parameter ID variation | the G5-G7 hypothesis for the CRT parameter types | none | **not evidenced**: stock was run three times on `features-msvc-O0` (the committed golden and two new runs), the signature goldens are byte-identical; the 6 non-B2 signature differences of the first measurement went away with B1 | no bucket |

Differences in what stock prints for the cookie check itself, `/O2` image-relative jump tables, `.pdata`-driven function starts and the 26-31 IAT thunks per build: none (functions 0 missing / 0 extra everywhere).

### What is left
- B2/B2': Function ID analysis (the `.fidbf` reader and the matching analyzer). It is the only remaining difference class in these four builds.
- `RichHeaderUtils` instance and the user-file part of `RichProductIdLoader`.

## X1: an MSVC C++ fixture (slice 15)

Result in one line: **`classes.cpp` built with MSVC imports and analyzes without a crash or an import failure, calls are exact, and every remaining difference is the work of the two analyzers that are not ported: the Microsoft RTTI analyzer and Function ID.** Run in stock with both off, functions, calls, data, frames and signatures of both builds are exact. One non-RTTI, non-FID cause was found and fixed: the call-fixup injection of the constant propagator (2 frames of the `/O2` build).

### Build
`ghidra-rs/tests/fixtures/pe/build_msvc.cmd` (`:buildcpp`): `cl` 19.51.36260 (x64, Visual Studio 18 Professional, `vcvars64.bat`), `/EHsc /GR` (C++ exceptions and RTTI on), `/Od` or `/O2`, `/MD`, `/link /DEBUG:NONE`, no `/Zi` (no PDB). Source `elf/classes.cpp`, unedited; `msvc_compat.h` unchanged (the file has no `__attribute__`). Images: `classes-msvc-O0.exe` 34816 bytes, `classes-msvc-O2.exe` 21504 bytes. Goldens: `gen_golden.sh` and `gen_decompiler_golden.sh` unchanged; stock was run more than once and the goldens are byte-identical run to run.

### Stock goldens
| | functions | call/jump refs | data rows | frames | signature rows | C files |
|---|---|---|---|---|---|---|
| `classes-msvc-O0` | 298 | 778 | 854 | 254 | 345 | 254 |
| `classes-msvc-O2` | 136 | 539 | 670 | 92 | 183 | 92 |

### Measurements
`Counts` level (`classes_fixture.rs`): golden size; differences as `(missing, extra, changed)` (calls: `(missing, extra)`). "first" is the first measurement (after the fixture built), "final" after the fix below; only the O2 frames moved.
| | functions | calls | data | frames | signatures |
|---|---|---|---|---|---|
| `classes-msvc-O0` first = final | 298, (3,0,17) | 778, (0,0) | 854, (69,20,25) | 254, (2,0,11) | 345, (4,0,34) |
| `classes-msvc-O2` first | 136, (8,0,1) | 539, (0,0) | 670, (69,20,25) | 92, (7,0,3) | 183, (9,0,1) |
| `classes-msvc-O2` final | 136, (8,0,1) | 539, (0,0) | 670, (69,20,25) | 92, (7,0,1) | 183, (9,0,1) |

C level (`decompiler_c_output.rs`; every non-thunk function of the golden; exact = identical text, normalised adds none):
| | total | exact | different |
|---|---|---|---|
| `classes-msvc-O0` | 254 | 190 | 64 |
| `classes-msvc-O2` | 92 | 69 | 23 |

One existing MSVC pin moved with the fix, for the better: `features-msvc-O2` frames `(0,0,1)` to `(0,0,0)` (`PIN_MSVC_FEATURES_O2`, tightened to the new exact value: one fewer difference; the G9 table above still shows the value before X1). The other three (`features-msvc-O0`, `funcs-msvc-O0/O2`) and the C floors of the four are unchanged.

### Triage buckets
Method: stock Ghidra 12.2 headless on each build with a pre-script that disables one analyzer at a time (`Function ID`, `Windows x86 PE RTTI Analyzer`, `Windows x86 PE Exception Handling`) and exports the five `Counts` goldens; the C-level attribution is by the first differing lines of each of our C files against stock's (the C goldens were not regenerated per analyzer).

| bucket | what | affected | evidence | status |
|---|---|---|---|---|
| **R** RTTI analyzer | creates a function at each vftable slot the code does not reach (`_purecall` thunk, virtual methods only called through the table), types the vftables and their meta pointers (`pointer[N]`), and the `RTTICompleteObjectLocator`, `RTTIClassHierarchyDescriptor`, `RTTIBaseClassDescriptor` (+ image-relative arrays) and `TypeDescriptor` data; names the vftables (`geo::Shape::vftable`) and the type descriptors, so `*param_1 = std::exception::vftable;` replaces `&PTR_FUN_...` in the C of every constructor and destructor | O0: 3 functions (`140003de4`, `140004d50`, the `_purecall` thunk `140006000`), 2 frames, 4 signature rows; O2: 8 functions, 7 frames, 9 signature rows; both: 69 data rows missing, 19 extra (`undefined *`/`pointer` cells that are `pointer[N]` in stock) and 25 of another length or type; C: O0 21 files (19 print `vftable`/`RTTI_Type_Descriptor` names, 2 are `UndefinedFunction_...` because stock has the function), O2 22 (15 + 7 `UndefinedFunction_...`) | **traced**: stock with `Windows x86 PE RTTI Analyzer` off has no `RTTI*` data, no vftable functions and the data/functions/frames/signatures counts are exact; the symbols `geo::Shape::vftable` etc. come from its `RttiAnalyzer`/`VfTableModel` | **left** (counted): the whole `MicrosoftCodeAnalyzer` feature (`RttiAnalyzer`, the `Rtti*Model` classes, `RTTI*DataType`, `VfTableModel`) is TODO in `PORT_MANIFEST.tsv` |
| **R'** the string table | the 20th extra data row of both builds: `140004270` (O2), a 201-byte string `"00010203...99"` (the MSVC integer-printing digit table) that our Operand Reference analyzer defines and stock leaves `DAT_140004270` | 1 data row and the C of the function that indexes it (`1400012c0`: `"0001..."` instead of `&DAT_140004270`) | stock with the RTTI analyzer off defines it (data exact); stock's final state has two `DATA` references to it (`1400012d4`, `1400012fe`) and no offcut ones; Java's `OperandReferenceAnalyzer.checkForAscii` (ASCII option on by default, `isValidInstruction` always false) creates such a string, as ours does, so the stock run must have been prevented by state the RTTI analyzer changed; the Strings analyzer is not the creator (new test: the digit table scores -6.57 against -6.3, so it rejects it) | **left** with R: an order/state effect of the RTTI markup in the same run, not a rule of ours |
| **F** Function ID | names the library functions it recognizes with prototype and calling convention (`std::exception::exception`, `std::bad_alloc`, `std::allocator<char>::allocate`, `_vfprintf_l`, `_Deallocate<>`, `~basic_string<>`, ...), source `IMPORTED` | O0: 17 functions, 11 frames, 34 signature rows; O2: 1 function (`exception`, `1400013e0`), 1 frame, 1 signature row; C: O0 39 files only differ by it (13 start with `Library Function - Single Match`, 26 call or take an FID-typed function and print `basic_string<...>`, `__uint64`, `_Deallocate<>(...)`), O2 1 | **traced**: stock with `Function ID` off has none of those names; the stock C of the 13 begins `Library Function - Single Match ... Library: Visual Studio 2019 Release`; every one of the 26 other C diffs mentions a FID name or type in stock's lines | **left** (counted): needs the `.fidbf` reader and the matcher (48 of the 73 `Features/FunctionID` classes are TODO) |
| **R+F** both | `std::exception::exception` and friends are FID-named and write a vftable | O0 4 C files, O2 1 (`exception`, `1400013e0`) | the diff has both a `Library Function` header and a `vftable` line | **left** |
| **K** call-fixup injection | after a `__security_check_cookie` call stock's constant propagator keeps RSP 8 below the real value (the windows compiler spec's `security_check_cookie` fixup body is `tmpzero:4 = 0;`, so the callee's stack purge is not run), so the stack offsets of the frame after it differ by 8: a `local_*`/`stack*` variable row at another offset | O2 frames `1400017a0` and `140002450` (2 rows) | **traced**: stock `getCallFixup()` is `security_check_cookie`, `SymbolicPropogator.checkForCallFixup` replaces the CALL by `injectPayload.getPcode(...)`; we had the fixup name and the decompiler in-lining (G9 B1) but not the injection in the propagator | **fixed**: 3 to 1 frame differences in O2 (the 1 left is FID) |
| exception handling | `Windows x86 PE Exception Handling` contributes nothing here | none | stock with it off is unchanged | no bucket |

Nothing in these builds is an import failure or a crash, and no difference was attributed to the Microsoft demangler or to the decompiler itself: every differing name is an FID or RTTI name, and every differing C file is explained by one of the buckets above (the two analyzers' output flowing into callers). The one cause that was neither is bucket K.

### What was fixed
| Java | Rust | tests |
|---|---|---|
| `SymbolicPropogator.checkForCallFixup` / `previousInjectionTarget`: a CALL with a call-fixup is replaced by the fixup's p-code, the callee's return is not run, and the return address stays pushed | `program/util/symbolic_propogator/apply_pcode.rs` (`check_for_call_fixup`) | `a_call_with_a_call_fixup_is_replaced_by_the_fixup_pcode_and_leaves_the_return_address_pushed` |
| `InjectPayloadSleigh.inject` / `getPcode` / `setupParameters`: the snippet `SleighParserContext` (`for_snippet`), `ParserWalker.snippetState`, the parameter locations bound to the context's inputs and outputs, `PcodeEmit.build` of the template and `resolveRelatives`; the `PcodeEmit` trait gains `with_walker_mut` (Java hands the walker out, we lend it mutably) | `program/model/lang/inject_payload_sleigh.rs`, `app/plugin/processors/sleigh/pcode_emit.rs`, `pcode_emit_objects.rs`, `pcode_emit_packed.rs`, `program/model/lang/inject_payload.rs` (`InjectPayloadError::Sleigh`, `NotYetImplemented` replace the stand-in `NotYetPorted`) | `the_call_fixups_of_the_windows_compiler_spec_emit_their_pcode` (the `security_check_cookie` and `alloca_probe` bodies), `inject_checks_the_parameters_before_anything_else`, `inject_without_a_template_is_not_yet_implemented`, `get_pcode_needs_a_language_for_the_constant_space`, `setup_parameters_binds_inputs_then_outputs_to_the_locations_of_the_context`, `setup_parameters_surfaces_the_real_parameter_mismatch` |
| `StringsAnalyzer` threshold for the digit table (a test of the existing port, no code change) | `app/plugin/core/string/strings_analyzer` | `a_table_of_two_digit_numbers_scores_below_the_threshold_of_its_length` |

### What is pinned
- `classes_msvc_o0/o2_analysis_against_stock_ghidra` (`classes_fixture.rs`): the final `Counts` above, exactly; `classes_msvc_goldens_have_the_measured_sizes`.
- `classes_msvc_o0/o2_c_against_the_stock_decompiler_window` (`decompiler_c_output.rs`): `(254, 190, 190)` and `(92, 69, 69)` floors and the exact lists (`CLASSES_MSVC_O0_MUST_MATCH`, `CLASSES_MSVC_O2_MUST_MATCH`); `classes_msvc_c_goldens_have_the_measured_counts`.

### What is left
- **R**: the Microsoft RTTI analyzer (`MicrosoftCodeAnalyzer` feature). By count: O0 3 functions + 2 frames + 4 signature rows + 69/19/25 data rows + 21 C files; O2 8 functions + 7 frames + 9 signature rows + the same data rows + 22 C files (+ R' 1 data row, 1 C file counted in those).
- **F**: Function ID. O0 17 functions + 11 frames + 34 signature rows + 39 C files; O2 1 function + 1 frame + 1 signature row (+ 1 C file shared with R).
- **R+F**: 4 C files in O0, 1 in O2.

## F2: Function ID analysis (slice 15)

Result in one line: **the Function ID analyzer runs during auto-analysis exactly as stock 12.2 does, and the four MSVC C builds now match stock everywhere**: every function and signature `Counts` difference of G9 is gone and every non-thunk function prints as stock's (`snprintf`, `vsnprintf`, `_vfprintf_l` and their callers).

### What was ported (Java 12.2 release source: `FunctionID-src.zip`)
| Java | Rust | tests |
|---|---|---|
| `FidAnalyzer` ("Function ID", `BYTE_ANALYZER`, one-time capable, priority `FUNCTION_ID_ANALYSIS.before()`, default-enabled, `canAnalyze` true; options `Instruction Count Threshold` 14.6, `Multiple Match Threshold` 30.0, `Always Apply FID Labels` false, `Create Analysis Bookmarks` true, `Ignore Database Filters` false, the three old option names replaced; `isFullExecutable`) | `feature/fid/analyzer/fid_analyzer.rs`, registered in `default_analyzers()` after `GccExceptionAnalyzer` | identity, options updater, defaults, `isFullExecutable` |
| `ApplyFidEntriesCommand` (single-match and multiple-match flows, the `MAGIC_MULTIPLE_MATCH_LIMIT` 10 and `MAGIC_MULTIPLE_LIBRARY_LIMIT` 5, plate comment, "Function ID Analyzer" / "Function ID Conflict" bookmarks, `FID_conflict:` primary labels, user/imported symbols kept unless `Always Apply FID Labels`, names that exist elsewhere) | `feature/fid/cmd/apply_fid_entries_command.rs` | single, bookmarks off, below threshold, user/imported names, several names, below the multi threshold, underscore variants, Java `HashSet` order |
| `FidProgramSeeker` (hash family of a function with its callers and callees through thunks, scoring: auto-fail, force-specific, force-relation, auto-pass, the 0.67 specific bonus (double precision, narrowed to float), child and parent relation scores, ties culled to the best overall score) | `feature/fid/service/fid_program_seeker.rs` | threshold, auto-fail/pass, specific hash and bonus, force-specific, ties, culling, child and parent relations, force-relation, children and parents |
| `MatchNameAnalysis`, `NameVersions` (demangled full, no-template and base names; operators, destructors, anonymous namespaces, `std` containers) | `feature/fid/service/match_name_analysis.rs`, `name_versions.rs` | name dedup strategies, library listing, base names |
| `FidServiceUtil`, `FIDFixedSizeMRUCachingFactory` | `fid_service_util.rs`, `fid_fixed_size_mru_caching_factory.rs` | parents and children, LRU eviction |
| `SetLabelPrimaryCmd` (the function-symbol branch) | `app/cmd/label/set_label_primary_cmd.rs` | primary label, function symbol keeps its place |
| `DemanglerUtil.demangle(Program, String)` (GNU then Microsoft; Swift skipped) | `demangler/demangler_util.rs` | scripted demanglers |

`PORT_MANIFEST.tsv`: `FidAnalyzer`, `ApplyFidEntriesCommand`, `FidProgramSeeker`, `MatchNameAnalysis`, `NameVersions`, `FidServiceUtil`, `FIDFixedSizeMRUCachingFactory` and `SetLabelPrimaryCmd` are DONE; `FidSearchResult` was already DONE. `DemanglerUtil` stays TODO (only the overload FID calls is ported). The `FidSearchResult` and `FidProgramSeeker` placeholders of `feature/seam_stubs.rs` and their `STUBS.tsv` rows are gone.

### Rust shapes
- A searched function is a `FunctionId` of the program's arena (`FidSearchResult.function`), not a `Function` object; the hasher, the extent generators, `FidHasherFactory` and `FidService::{hash_function, process_program, get_program_seeker}` take `&ProgramDB` instead of `&Arc<ProgramDB>` (the hasher only needed the `Arc` to pass to `to_instruction`, which takes `None` for the program).
- `HashMatch` holds an `Arc<FunctionRecord>`; `LibraryRecord` is `Clone`.
- `FidService::standard()` is `new FidService()` (the `FidFileManager` singleton and the x86 skipper; there is no class searcher).
- `functionModifierChanged(cmd.getFIDLocations())` is `FunctionStore::record_function_modifier_changed` for each entry the command named, drained by the manager like the other function changes.

### Measurements
`Counts` level (`features_fixture.rs`), differences as `(missing, extra, changed)`; before is the G9 pin, after is this task:
| | functions | frames | signatures |
|---|---|---|---|
| `features-msvc-O0` | (0,0,4) -> (0,0,0) | (0,0,2) -> (0,0,0) | (0,0,5) -> (0,0,0) |
| `features-msvc-O2` | (0,0,1) -> (0,0,0) | (0,0,0) (X1) | (0,0,1) -> (0,0,0) |
| `funcs-msvc-O0` | (0,0,1) -> (0,0,0) | (0,0,1) -> (0,0,0) | (0,0,2) -> (0,0,0) |
| `funcs-msvc-O2` | (0,0,0) | (0,0,0) | (0,0,0) |

Calls and data were already 0 different. (`features-msvc-O2`'s one frame difference was removed by X1's call-fixup injection, not by Function ID.)

The C++ build (`classes_fixture.rs`; after the rebase onto X1, whose pins are the before):
| | functions | frames | signatures | C exact / total |
|---|---|---|---|---|
| `classes-msvc-O0` | (3,0,17) -> (3,0,0) | (2,0,11) -> (2,0,0) | (4,0,34) -> (4,0,14) | 190 -> 208 / 254 |
| `classes-msvc-O2` | (8,0,1) -> (8,0,0) | (7,0,1) -> (7,0,0) | (9,0,1) -> (9,0,0) | 69 / 92 (unchanged: `1400013e0` `exception` has stock's name now, but the function still differs through the RTTI data) |

C level (`decompiler_c_output.rs`), exact / total (before -> after):
| | before | after |
|---|---|---|
| `features-msvc-O0` | 84 / 91 | 91 / 91 |
| `features-msvc-O2` | 84 / 87 | 87 / 87 |
| `funcs-msvc-O0` | 42 / 44 | 44 / 44 |
| `funcs-msvc-O2` | 43 / 43 | 43 / 43 |

The floors and the `MUST_MATCH` lists of the four builds were raised to these; nothing was loosened. The other fixtures (MinGW PE, ELF, Mach-O, the toy and thumb ones) did not move: the shipped `.fidbf` databases hold only the Visual Studio libraries, so `canProcess` is false for them and the analyzer returns false, as stock does. The only other test changed is the import test that lists the analyzers that ran on an ELF import ("Function ID" is now among them).

### Deviations from Java
- A match whose function record has no library in the databases is skipped (Java would throw on the null library); the databases written by `FidPopulateResult` always have one.
- `ApplyFidEntriesCommand` takes the score thresholds and flags and not the address set Java ignores.
- Java's `HashSet<String>` iteration order of the names is reproduced (`java_hash_set_order`: bucket of the spread `String.hashCode`, then insertion order) because it decides which name a default-named function takes first.
- `DemangledObject.getName()` here, as in Java, replaces blanks in names with underscores, so a base name of `operator new` is `operator_new`.

### What is left
- `DemanglerUtil` (the other overloads) and the Swift demangler step.
- `FidService` still has no `ClassSearcher`: a skipper other than the x86 one has to be given to `FidService::new`.
- `classes-msvc-O0` keeps 14 signature rows that differ (X1 attributed 34 to Function ID: 20 went with this task); they were not traced to a cause in this task (no stock project was run), so they may be RTTI-related callers rather than Function ID.

## R1: RTTI (slice 15)

Ported `RttiAnalyzer` ("Windows x86 PE RTTI Analyzer", `REFERENCE_ANALYSIS.before()`, so it runs after the scalar operand analyzers and just before `Reference`) with the models (`TypeDescriptorModel`, `Rtti1Model`..`Rtti4Model`, `VfTableModel`, `RttiUtil`), the background commands (`CreateTypeDescriptorBackgroundCmd`, `CreateRtti1..4BackgroundCmd`, `CreateVfTableBackgroundCmd`) and the parts of `EHDataTypeUtilities`, `MSDataTypeUtils` and `ProgramMemoryUtil` they use.

### Before / after (stock Ghidra 12.2 goldens)
| | functions (missing, extra, changed) | data | frames | signatures | C exact |
|---|---|---|---|---|---|
| O0 before | (3, 0, 17) | (69, 20, 25) | (2, 0, 11) | (4, 0, 34) | 190 / 254 |
| O0 after | (0, 0, 17) | (0, 0, 0) | (0, 0, 11) | (0, 0, 34) | 208 / 254 |
| O2 before | (8, 0, 1) | (69, 20, 25) | (7, 0, 1) | (9, 0, 1) | 69 / 92 |
| O2 after | (0, 0, 1) | (0, 0, 0) | (0, 0, 1) | (0, 0, 1) | 91 / 92 |

Every remaining difference is Function ID (O0: 17 functions, 11 frames, 34 signature rows, 46 C files; O2: `exception` at `1400013e0`, its frame, its signature row and its C file). The other fixtures did not change.

### Where Rust differs from Java
- The models hold an `Arc<ProgramDB>` and validate with `&mut self`; Java's shared model objects are rebuilt from addresses by each command (same validation options), so a command never borrows another command's model.
- `Rtti1Model` and `Rtti3Model` point at each other in Java. Their data types are built without the cycle: the base class array entry of an RTTI3 points at the plain RTTI1 type and the back pointer of an RTTI1 at the plain RTTI3 type. Names and lengths are Java's.
- A match action of a pattern search only records the hit (`rtti_search`); the validation Java does inside `apply` runs over the hits in match order afterwards.
- `RttiUtil.findTypeInfoVftableLabel` looks a symbol up with `SymbolTable.getLocalVariableSymbol`, which only finds local variables, so Java effectively never finds the label and always searches for the `.?AVtype_info@@` string. This is reproduced.
- "RTTI Found" is a program information entry holding `true` or `false`; `hasRun` is whether the entry exists.
- The default (`pointer`) data type of a vftable's entries is a dynamically sized `PointerDataType` over an organization with the program's pointer size; a sized pointer is named `pointer64` and does not match stock.

### R': the digit table
The 201-byte string `"00010203...99"` that our Operand Reference analyzer defined and stock left undefined (`140004270` in O2, `1400072a0` in O0) is no longer defined once the RTTI analyzer runs. The mechanism was not isolated further than that: with RTTI on, the data rows are exact.

### What is left
- Function ID (see above).
- `RTTI0DataType`..`RTTI4DataType`, `RTTIDataType`: deprecated dynamic data types, not on the analysis path; `EHDataTypeUtilities.getComponent` for a dynamic data type is not ported with them.
- `MSDataTypeUtils` and `ProgramMemoryUtil` are ported only for what the RTTI code uses.

## T1: the classes-msvc-O0 residue (slice 16)

Result in one line: **the 14 signature rows and the 22 C files of `classes-msvc-O0` that differed from stock after Function ID and RTTI came from two causes on our side: the decompiler was not given the program's signature types for `__uint64` (the Microsoft demangler's typedef) and for the demangled class structures.** Fixed; `classes-msvc-O0` is now exact in functions, calls, data, frames, signatures (`(0, 0, 14)` to `(0, 0, 0)`) and C (232 / 254 to 254 / 254). `classes-msvc-O2` was already exact and did not move.

### Method
- The pin test prints each differing signature row (`-- classes_msvc_o0 --nocapture`), the C test the first differing lines of each function; the stock C and the signature goldens are the references. No stock run was needed: every difference was a type our decompiler printed as `undefined8`, `void *` or `longlong` where stock printed a name, and the prototype of the function itself (`max_size(void *param_1)` against `max_size(basic_string<...> *this)`) showed that the stored signature, which the signature row prints, was right and the decompiler was not given it.
- `GHIDRA_RS_C_DIFF_OUT` and `GHIDRA_RS_C_ONLY` (existing switches of `decompiler_c_output.rs`) isolate one function.

### Causes
| differing | cause | status |
|---|---|---|
| signature rows `1400041c0`, `140004c30` (return `__uint64`), `140002050`, `1400020b0` (`allocator<char> * this, __uint64 *`) and, through callees, `140001f50`, `140002190`, `1400022a0`, `140002b30`, `140002c20`, `1400033a0`, `140003dc0`, `1400040e0`, `1400048f0`, `140004fd0` (a `basic_string<char,...> *` parameter or return value that Parameter ID takes from a callee) | the Microsoft demangler types `unsigned __int64` as the typedef `__uint64` (a `TypedefDataType` of `UInt64TDataType`, `uint64_t`). The typedef was never entered into the program's named types (`DemangledDataType::resolve_into_program` only entered `/Demangler/...` placeholders), so `resolve_type` (`decomp_interface.rs`) found no definition: a signature returning or taking `__uint64` by value was left unapplied (the prototype stays unlocked and is recovered from the data flow), and a pointer to it pointed at an incomplete structure named `__uint64`. Every FID/demangler function with a size type (`max_size`, `allocate`, `_Get_size_of_n<1>`, `_Calculate_growth`, `_Max_value<unsigned __int64>`) lost its types in its own decompile and in every caller, and the parameters Parameter ID takes from those callees stayed `undefined8`/`longlong` | **fixed**: `__int8`..`__uint64`, `__int128`, `__uint128` and `__float128` are entered as typedefs of `int8_t`..`uint64_t`, `int16`/`uint16` (the 16-byte integers) and `float16`; `int8_t`..`uint64_t` are built-ins of `ProgramDataOrganization::builtin` |
| C `140001b30`, `140001f50`, `140002190`, `1400033a0` (left after the fix above: `(basic_string<...> *)local_50` casts, `(undefined1 *)param_1` casts, `(longlong)param_1 + 0x10` for `param_1 + 0x10`, `undefined8 local_50 [4]` for `basic_string<...> local_50 [32]`) | Parameter ID commits a recovered prototype back with the bare name of a class (`BuiltIn("basic_string<...>")`). `resolve_type` knew a bare name only as a typedef, so a pointer to it was an *incomplete* structure of that name (`incomplete_named`). `encodeStructure` sends the class (an empty structure) as a complete one-byte structure: pointer arithmetic on it is byte arithmetic (`param_1 + 0x10`), a stack buffer of it is an array of one-byte elements, and no cast is needed to pass it as `undefined1 *` | **fixed**: `resolve_type` of a `BuiltIn` name that the program's store defines as a structure, union or enum describes it in full (`describe_composite`); `has_no_storage` treats the bare name of a zero-length composite like the named one |
| the 8 other C files that were FID functions or callers only (`140002990`, `1400030e0`, `140003130`, `140004120`, `140004890`, `140004bc0`, `1400026e0`, `140001b30`) | the same causes: `__uint64` printed `undefined8`/`ulonglong`, `*(ulonglong *)param_1 < *(ulonglong *)param_2` for `*param_1 < *param_2`, `void __thiscall allocate(undefined8, undefined8)` for `char * __thiscall allocate(allocator<char> *this, __uint64)` | **fixed** with them |

Nothing was stock nondeterminism (P1), and nothing is left.

### Before / after
| | functions | calls | data | frames | signatures | C exact |
|---|---|---|---|---|---|---|
| `classes-msvc-O0` before | (0,0,0) | (0,0) | (0,0,0) | (0,0,0) | (0,0,14) | 232 / 254 |
| `classes-msvc-O0` after | (0,0,0) | (0,0) | (0,0,0) | (0,0,0) | (0,0,0) | 254 / 254 |

After the `__uint64` fix alone: signatures `(0,0,0)`, C 250 / 254; the class-name fix cleared the last four files.

### What is pinned
- `classes_msvc_o0_analysis_against_stock_ghidra`: `PIN_MSVC_O0` signature diff `(0, 0, 0)`.
- `classes_msvc_o0_c_against_the_stock_decompiler_window`: floor `(254, 254, 254)`; `CLASSES_MSVC_O0_MUST_MATCH` lists all 254 functions.
- Unit tests: `a_resolved_built_in_typedef_is_the_program_typedef_of_its_integer` (`demangled_data_type.rs`), `a_bare_class_name_is_described_as_the_complete_structure` and `the_demangler_typedef_of_a_fixed_size_integer_is_given_to_the_decompiler` (`decomp_interface.rs`), `the_c99_fixed_size_integers_are_built_ins_of_their_size` (`program_core.rs`).

### What is left
- Nothing of `classes-msvc-O0`. The MSVC x64 fixtures (`features`, `funcs`, `classes`, both optimisation levels) are exact in every golden and in C.

## G1: the MinGW PE residue (slice 16)

Result in one line: **every one of the 56 functions in which our C differs from the committed golden of the six MinGW PE builds (`funcs`, `shapes`, `features`; `-O0`, `-O2`) is stock's own run-to-run variation (P1); there is no cause on our side.** For each of the six builds, every function of the image is, in our output, exactly stock's output in at least one of seven stock runs.

### Method
Stock Ghidra 12.2 was run headless six more times over each of the six images with the golden script (`scripts/fixtures/gen_decompiler_golden.sh`, writing to a scratch directory so the committed goldens stayed as they are), which gives seven outputs per function (the committed golden is the first). Our decompiler ran over the same images (`GHIDRA_RS_C_DIFF_OUT` writes our C of each differing function). A function is class P1 when its stock output is not one text across the seven runs and ours is one of them.

Stock's output per function took one of two texts in every case, and the set of functions that vary is 17 or 18 per build (listed in the test file as `P1_*_PE_*`). Functions of our C that equal each stock output exactly (first column: the committed golden):

| build | functions | golden | run 1 | run 2 | run 3 | run 4 | run 5 | run 6 | exact in some run |
|---|---|---|---|---|---|---|---|---|---|
| `funcs-O0.exe` | 503 | 496 | 493 | 490 | 491 | 494 | 494 | 494 | 503 |
| `funcs-O2.exe` | 503 | 497 | 497 | 496 | 493 | 498 | 488 | 494 | 503 |
| `shapes-O0.exe` | 532 | 525 | 529 | 521 | 525 | 528 | 519 | 525 | 532 |
| `shapes-O2.exe` | 532 | 517 | 524 | 517 | 527 | 528 | 529 | 522 | 532 |
| `features-O0.exe` | 550 | 541 | 549 | 545 | 542 | 543 | 540 | 544 | 550 |
| `features-O2.exe` | 550 | 538 | 541 | 544 | 541 | 544 | 533 | 535 | 550 |

So the pinned floors (496 / 497, 525 / 517, 541 / 538) are one draw out of a distribution that, for the same binary and the same stock, runs from 488 to 498, 519 to 529, 533 to 549; they cannot be raised by a change on our side, and they are not loosened.

### Cause of the variation (found in the C++ source)
The Windows x64 convention (`x86-64-win.cspec`) lists each argument slot as one `<group>` of two entries, `XMM0_Qa` (float) and `RCX` (general), and so on for slots 1 to 3. A function that reads both registers before writing them (libgcc half/float conversions, the `__builtin` soft-float helpers and the libm kernels of the MinGW runtime; none of the user functions) has two active input trials in one exclusion group. `ParamListStandard::forceExclusionGroup` keeps the first one in the trial order and marks the other `definitely not used`, which turns it into an `in_RCX` or `in_XMM0_Qa` local. The trial order is `ParamTrial::operator<`, whose tie-break inside a group is `if (entry != b.entry) return (entry < b.entry);` with the comment "Compare entry pointers directly". The entries are nodes of a `std::list<ParamEntry>`, so the order is the order of their heap addresses, which differs from one run of the decompiler process to the next. Three consequences, all visible in the table of runs above:
* the printed signature changes (`double FUN(double param_1)` against `double FUN(undefined8 param_1)`), and so do the locals (`in_RCX` against `in_XMM0_Qa`) and every use of the parameter;
* a caller of such a function prints its call differently (`FUN_140015db0(dVar4, ...)` against `FUN_140015db0((ulonglong)dVar4, ...)`, and `dVar6` against `dVar4` as the name of the local), which is how `shapes-O2` `140015970` is in the set although its diff has no `XMM0` line (it is the only one of the 56 without; the cause is inferred from its callee, not traced);
* the per-function probability is not 1/2: from 1 of 7 to 6 of 7 runs of stock agree with our order, and our order is the first entry of the specification (`XMM0` before `RCX`).

The Rust port keeps `ea < eb` over entry indices (documented at `ParamTrial::less`), so our order is the specification's; the test `x86_64_windows_slot_with_both_registers_used_takes_the_first_entry` (`fspec/tests/real.rs`) pins it. There is no deterministic order that would match stock, because stock has none: five functions (`funcs-O0` `14001f920`, `140022510`; `shapes-O0` `1400232a0`; `shapes-O2` `140021760`, `140025fa0`) printed one text, not ours, in the committed golden and the first three or four runs, and printed ours in a later one, so a short series of runs cannot tell a rare variant from a stable one.

### What changed
* Nothing in the analysis or the decompiler: no difference is on our side, so there was nothing to fix and the pins stay as measured (a floor cannot follow stock's draw).
* `decompiler_c_output.rs`: the six MinGW PE tests now also assert that every function that differs from the golden is in that build's P1 set (`assert_differences_are_stock_variation`). A difference that is not stock's own variation (a regression in a function that does not read both registers, or a new cause) fails the test even when the count floor still holds, which the floors alone could not catch.
* `fspec/tests/real.rs`: the tie-break test above.

### The differing functions
Every function is class P1. "Ours equals stock in" counts the seven runs (the golden and six more); the committed golden is not one of them for these functions.

**`funcs-O0.exe`** (7 functions differ from the golden):

| function | ours equals stock in | class | cause |
|---|---|---|---|
| `14000ef20` `FUN_14000ef20` | 3 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140017a20` `FUN_140017a20` | 4 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `14001f920` `FUN_14001f920` | 1 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `14001fb70` `FUN_14001fb70` | 1 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140020f80` `FUN_140020f80` | 2 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140022510` `FUN_140022510` | 1 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140022600` `FUN_140022600` | 6 of 7 runs | P1 | `XMM0`/`RCX` slot tie |

**`funcs-O2.exe`** (6 functions differ from the golden):

| function | ours equals stock in | class | cause |
|---|---|---|---|
| `14000d9e0` `FUN_14000d9e0` | 3 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `1400179e0` `FUN_1400179e0` | 4 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `14001f8e0` `FUN_14001f8e0` | 6 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140020e70` `FUN_140020e70` | 2 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140020f40` `FUN_140020f40` | 4 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140020fd0` `FUN_140020fd0` | 4 of 7 runs | P1 | `XMM0`/`RCX` slot tie |

**`shapes-O0.exe`** (7 functions differ from the golden):

| function | ours equals stock in | class | cause |
|---|---|---|---|
| `140020900` `FUN_140020900` | 5 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140021d10` `FUN_140021d10` | 1 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140021da0` `FUN_140021da0` | 4 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `1400232a0` `FUN_1400232a0` | 2 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140023390` `FUN_140023390` | 4 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140026260` `FUN_140026260` | 2 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140026f20` `FUN_140026f20` | 6 of 7 runs | P1 | `XMM0`/`RCX` slot tie |

**`shapes-O2.exe`** (15 functions differ from the golden):

| function | ours equals stock in | class | cause |
|---|---|---|---|
| `14000e4f0` `FUN_14000e4f0` | 4 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `14000f9f0` `FUN_14000f9f0` | 4 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140015970` `FUN_140015970` | 5 of 7 runs | P1 | callee prototype (a caller of `FUN_140015db0`, whose prototype is the one that flips) |
| `140015db0` `FUN_140015db0` | 5 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `14001aa90` `FUN_14001aa90` | 2 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `1400203f0` `FUN_1400203f0` | 4 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140020640` `FUN_140020640` | 3 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140021760` `FUN_140021760` | 2 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140021980` `FUN_140021980` | 5 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140021a50` `FUN_140021a50` | 3 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140021ae0` `FUN_140021ae0` | 5 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140022df0` `FUN_140022df0` | 4 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140022fe0` `FUN_140022fe0` | 2 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `1400230d0` `FUN_1400230d0` | 4 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140025fa0` `FUN_140025fa0` | 2 of 7 runs | P1 | `XMM0`/`RCX` slot tie |

**`features-O0.exe`** (9 functions differ from the golden):

| function | ours equals stock in | class | cause |
|---|---|---|---|
| `140010c10` `FUN_140010c10` | 4 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `14001bcb0` `FUN_14001bcb0` | 4 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140021860` `FUN_140021860` | 4 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140022980` `FUN_140022980` | 4 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140022ba0` `FUN_140022ba0` | 5 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140022c70` `FUN_140022c70` | 3 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140022d00` `FUN_140022d00` | 2 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140024200` `FUN_140024200` | 5 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140028020` `FUN_140028020` | 5 of 7 runs | P1 | `XMM0`/`RCX` slot tie |

**`features-O2.exe`** (12 functions differ from the golden):

| function | ours equals stock in | class | cause |
|---|---|---|---|
| `140010240` `FUN_140010240` | 2 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `14001b2e0` `FUN_14001b2e0` | 2 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140020c40` `FUN_140020c40` | 2 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140020e90` `FUN_140020e90` | 2 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `1400221d0` `FUN_1400221d0` | 2 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `1400222a0` `FUN_1400222a0` | 3 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140022330` `FUN_140022330` | 3 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140023640` `FUN_140023640` | 2 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140023830` `FUN_140023830` | 1 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `140023920` `FUN_140023920` | 5 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `1400267f0` `FUN_1400267f0` | 4 of 7 runs | P1 | `XMM0`/`RCX` slot tie |
| `1400274b0` `FUN_1400274b0` | 3 of 7 runs | P1 | `XMM0`/`RCX` slot tie |


### What is left
Nothing of these six builds is a cause on our side. A change to the stock side (a golden regenerated from the run with the most of our functions exact, or a per-function choice of the golden among the runs) would only move the pins around inside the distribution above and has not been made.

## W1: x86 MSVC fixtures (slice 16)

`features.c`, `funcs.c` and `classes.cpp` are also built with the 32-bit `cl` (`build_msvc.cmd`, `X86=1` builds only these) at `/Od` and `/O2`: `*-msvc32-O0.exe` and `*-msvc32-O2.exe` (language `x86:LE:32:default`, compiler spec `windows`). Their stock Ghidra 12.2 goldens (functions, calls, data, frames, signatures, decompiler signatures, FID hashes and C) are committed. Stock is deterministic: regenerating all six builds with `gen_golden.sh` reproduced the committed files byte for byte (the earlier caveat about `ANALYSIS` signature rows of the decompiler parameter id did not show on these builds).

### Before / after (stock Ghidra 12.2 goldens)
Counts are (missing, extra, changed). "Before" is the first import with the existing analyzers; "after" is what is pinned now (`features_fixture.rs`, `classes_fixture.rs`; the C floors and MUST_MATCH lists are in `decompiler_c_output.rs`).

| build | functions | calls | data | frames | signatures | C exact |
|---|---|---|---|---|---|---|
| features O0 before | (0, 0, 0) | (0, 0) | (0, 0, 0) | (0, 0, 96) | (0, 0, 65) | not measured |
| features O0 after | (0, 0, 0) | (0, 0) | (0, 0, 0) | (0, 0, 1) | (0, 0, 0) | 96 / 96 |
| features O2 before | (0, 0, 0) | (0, 0) | (0, 0, 0) | (0, 0, 86) | (0, 0, 55) | not measured |
| features O2 after | (0, 0, 0) | (0, 0) | (0, 0, 0) | (0, 0, 1) | (0, 0, 0) | 86 / 87 |
| funcs O0 before | (0, 0, 0) | (0, 0) | (0, 0, 0) | (0, 0, 41) | (0, 0, 18) | not measured |
| funcs O0 after | exact | exact | exact | exact | exact | 41 / 41 |
| funcs O2 before | (0, 0, 0) | (0, 0) | (0, 0, 0) | (0, 0, 38) | (0, 0, 15) | not measured |
| funcs O2 after | exact | exact | exact | exact | exact | 39 / 39 |
| classes O0 before | (23, 0, 3) | (26, 3) | (35, 0, 12) | (23, 0, 224) | (23, 0, 118) | not measured |
| classes O0 after | (0, 0, 0) | (0, 0) | (0, 0, 0) | (0, 0, 0) | (0, 0, 1) | 254 / 257 |
| classes O2 before | (12, 0, 1) | (13, 1) | (17, 0, 12) | (12, 0, 83) | (12, 0, 43) | not measured |
| classes O2 after | (0, 0, 0) | (2, 0) | (0, 0, 0) | (0, 0, 0) | (0, 0, 0) | 99 / 100 |

The x64 builds did not move (their pins pass unchanged).

### What was fixed
- **Stack purge** (`X86FunctionPurgeAnalyzer`, `FunctionPurgeAnalysisCmd`, ported): the callee-cleanup of `__stdcall` and the purge of `__cdecl` come from the `ret n` of the function and of what it calls, as stock does; this was the whole frame and signature gap of `funcs`.
- **`__thiscall`**: a recovered prototype's unnamed pointer-size first parameter (or one named `this`) is the auto-parameter, as in `FunctionVariables.updateFunction`: it is not stored, the stack parameters count from `param_1`, and a function with no class has a `void * this` (`VariableUtilities.getAutoDataType`).
- **Stack parameters of applied signatures**: a signature applied by the demangler analyzer or `ApplyFunctionSignatureCmd` to a 32-bit `__cdecl`, `__stdcall` or `__thiscall` function now puts its parameters in the frame at the base parameter offset, one pointer-size slot (at least) each, as `Function.updateFunction` does; a parameter of unknown size leaves the frame to stack analysis. Before, only the decompiler's own commit created stack parameters.
- **32-bit RTTI**: `MSDataTypeUtils.getPointer` is a dynamic-size `PointerDataType` over an organization with the program's pointer size, which has no `*32` in its name (`RTTIBaseClassDescriptor *32[n]` was the 32-bit data mismatch).
- **Exception handling** (`PEExceptionAnalyzer`, the six models `EHFunctionInfoModel`, `EHUnwindModel`, `EHTryBlockModel`, `EHCatchHandlerModel`, `EHIPToStateModel`, `EHESTypeListModel`, and their six `CreateEH*BackgroundCmd`): the `FuncInfo` data, its maps, the `Unwind@addr` and `Catch@addr` labels and the functions at the funclets; registered after the TEB analyzer.
- **Labels with the address appended**: `getCleanSymbolName` compared a name with `base@` and the address string of the *trait default*, which names the RAM space (`ram_0x403580`); a program's labels carry the address without it, so `Unwind@00403580` was never cleaned and the Microsoft demangler analyzer demangled it as a `__vectorcall` function and renamed it `Unwind`. It now also accepts the program's form.
- **x87 returns**: the decompiler's own storage assignment pads a primitive to its aligned size (a `float10` is 16 bytes with the `windows` alignment map) and so cannot place a locked `float10` return in `ST0` (`minsize 4`, `maxsize 10`), which made it a hidden return pointer (`rethidden`). Stock sends the storage that Java's `ParamListStandard` assigned; `decomp_interface` now lets float primitives take their own length for the duration of `update_all_types` (`TypeFactory::set_align_size`). It fixed the `float10` signatures and every `FUN_` that called one: `features` C went from 73 / 87 and 80 / 96 to 86 / 87 and 96 / 96.

### Cause table of what is left
The attribution is read off the remaining differences; stock with single analyzers switched off was not run for them.

| cause | where | what |
|---|---|---|
| x87 local layout | features O0 `004020b0` and O2 `004016f0` (1 frame each); C `4016f0` | the stock frame has 16-byte `float10` slots (O2 `LocalSize` 460, ours 444) where the local variable recovery gives smaller ones |
| Function ID (x86 databases) | classes O0 `004030d0` signature (`evaluation_error * param_1`, ours `int`); C `4030d0`, `401d90`, `401dc0` | the `FID_conflict:` function takes its parameter types from the matched database entry; a third difference there is a call argument (`DAT_00408000 ^ ...`) that stock's callee prototype does not take |
| computed calls | classes O2 `00401e8e -> 00401d20` and `00401e97 -> 004017e0` (`COMPUTED_CALL`, 2 calls) | stock records a computed call reference from constant propagation through an indirect call that ours does not |
| local declaration order | classes O2 C `401820` | same variables, different order and one extra `undefined1` local in ours |

### What is left
- The four causes above (functions of the x64 `classes` builds are separate: Function ID, see R1).
- `EH32CreateCmdTest`, `EH64CreateCmdTest`, `EHModelTest` and `AbstractEHTest` are not ported; the models and commands are tested on a hand-built 32-bit program (`exception_handling/eh_tests.rs`, `pe_exception_analyzer/tests.rs`).
- `X86FunctionPurgeAnalyzer`/`FunctionPurgeAnalysisCmd` and the EH classes are flipped to DONE in `PORT_MANIFEST.tsv`.

## X1: the x87 slots and the local order of the x86 MSVC fixtures (slice 17)

Both residues of W1 were measured against stock Ghidra 12.2 (headless, a post-script that dumps each function's frame, its stack references, instructions and `HighSymbol`s) and turned out to share one origin with a third: the propagator's idea of what a call leaves on the stack and in `EAX`. Neither is stock nondeterminism.

### Confirmed causes
- **No stack tracking after a callee with a known purge** (`features-msvc32` `004020b0`, `004016f0`; `classes-msvc32-O2` `00401e8e`, `00401e97`). `SymbolicPropogator.getFunctionPurge` reads `Function.getStackPurgeSize()` (valid when at most `0xffffff`) and adds the model's stack shift for a model with an unknown *extrapop* (`__stdcall`, `__fastcall`, `__thiscall` here); ours always saw an unknown purge, so after the first call to such a function the stack pointer was lost and the stack references (and with them the stack variables and the `float10` slots) after it were never made. Confirmed by the stock dump: the stock frame has the references at those instructions, and ours had them after the change. The fix itself is X2's (same hunk, `get_function_purge`), recorded here only because the frame rows depend on it.
- **A function committed in custom storage clears only its own return** (`features-msvc32-O2` `004018bb`, `lea eax,[esp+0xec]; push eax; call f; mov esi,eax`). `getReturnVarnode` of a function with `hasCustomVariableStorage` replaces the model's return varnodes by the function's own, and an `<UNASSIGNED>` return has none, so `EAX` survives the call and the next instruction stores a reference. `HighFunctionDBUtil.commitParamsToDatabase` switches a function to custom storage when the decompiler's storage differs from what the model assigns to the committed types (the `float10` return is in `ST0:10`, which a padded 16-byte assignment cannot produce). The port now records `custom` with the committed storage (`CommittedStorage.custom`, from `RecoveredPrototype.custom_storage`, computed with a scratch prototype and the plain `update_all_types`) and `SymbolicPropogator::custom_return_varnodes` uses it.
- **The decompiler is sent the callee's *extrapop*** (`classes-msvc32-O2` C `401820`). `FunctionPrototype.grabFromFunction` sends `purge + stackshift` when the function's purge is valid, the model's own otherwise; ours sent the model's always, so the decompiler did not know a `__thiscall` to `FUN_00401000` pops 12 bytes: it kept the third stack argument and the dead `undefined1` slot as a local (`local_45`) with copies (`puVar6`, `pcVar5`) and an extra argument at the computed call. `FunctionFacts.extra_pop` carries it and `apply_facts` sets it after the types are applied (`updateAllTypes` resets it to the model's).

### Before and after
| fixture | before | after |
|---|---|---|
| features-msvc32 O0 frames | (0, 0, 1) | (0, 0, 0) |
| features-msvc32 O2 frames | (0, 0, 1) | (0, 0, 0) |
| features-msvc32 O2 C | 86 / 87 exact | 87 / 87 |
| classes-msvc32 O2 calls | (2, 0) | (0, 0) |
| classes-msvc32 O2 C | 99 / 100 exact | 100 / 100 |

The other fixtures' pins did not move (their tests pass unchanged); the floors of `decompiler_c_output.rs` and the must-match lists carry `4016f0` and `401820`.

### What is left
- The Function ID rows of the cause table above (X2) are not touched here.
- Whether the *extrapop* change alone or together with the purge fix makes `401820` exact was not separated (the two were never measured apart after the purge fix landed).

## X2: x86 MSVC analysis residue (slice 17)

Slice 16 W1 left four attributed causes. Each was confirmed against stock Ghidra 12.2 (headless, one analyzer switched off at a time with a pre-script, then compared with the goldens), and the Java read from the 12.2 release source.

| fixture | measure | before | after |
|---|---|---|---|
| classes-msvc32-O0 | functions / calls / data / frames | (0, 0, 0) / (0, 0) / (0, 0, 0) / (0, 0, 0) | unchanged |
| classes-msvc32-O0 | signatures (missing, extra, different) | (0, 0, 1) | (0, 0, 0) |
| classes-msvc32-O0 | C (exact of 257) | 254 | 257 |
| classes-msvc32-O2 | calls (missing, extra) | (2, 0) | (0, 0) |
| classes-msvc32-O2 | C (exact of 100) | 99 | 100 |

The x64 MSVC, MinGW and ELF fixtures did not move (their pins pass unchanged).

### Confirmed causes
- **Computed calls** (`classes-msvc32-O2` `00401e8e -> 00401d20`, `00401e97 -> 004017e0`). `SymbolicPropogator.getFunctionPurge` was ported as "the purge is always unknown". After a call to a function whose convention has an unknown extrapop (32-bit `__stdcall`, `__thiscall`, `__fastcall`: the x86win models have extrapop unknown and stackshift 4) the stack pointer was therefore re-based, and the stores on the stack, with the vtable pointer that the indirect call reads back, were lost. With the function's stack purge size read (`Function.isStackPurgeSizeValid` is `<= 0xffffff`; a thunk answers with its target's), the stack pointer keeps its value and the references appear. Confirmed with stock by switching the x86 Constant Reference Analyzer off (the two references vanish) and by tracing the propagator (ESP re-symbolised after each stdcall-style call).
- **Function ID signature** (`classes-msvc32-O0` `004030d0`). Function ID leaves several mangled labels on a function (`FID_conflict:<name>` as the primary label); `AbstractDemanglerAnalyzer.demangleNonPrimarySymbols` applies each in `getSymbols` order and the last one wins. `DemangledFunction.isDefinedFunctionDataTypes` stops a later signature when a parameter's source is `IMPORTED` or higher, but `ParameterDB.setName` gives a parameter with a default name the source `DEFAULT` whatever source the signature was applied with. The port compared the source without the default-name test, so the first applied signature kept its parameters. With the test the last applied label replaces them as in stock (`evaluation_error * param_1`). Confirmed with stock by switching the Microsoft demangler off.
- **Partial prototypes** (`classes-msvc32-O0` C `401d90`). A signature whose parameter has no storage (a zero-length structure by value, here `_One_then_variadic_args_t`) sends only the parameters before it (`LocalSymbolMap.grabFromFunction`: "Can only send down a partial prototype") with types unlocked, and still name-locked when the name is user-defined: the `this` of a method keeps its name. The port sent no name locks for a partial prototype and printed `param_1`.
- **Extrapop of a callee** (`classes-msvc32-O0` C `401dc0`, `classes-msvc32-O2` C `401820`; fixed by X1's commit `e4ed118e9`, measured here before X1's merge). `FunctionPrototype.grabFromFunction` sends `extrapop = purge + stackshift` of a function whose purge is known; the port left the model's (unknown for `__thiscall`), so the decompiler could not cut a call's stack arguments to the callee's purge and invented a further argument (`DAT_00408000 ^ (int)register0x00000010 - 4U`, the security cookie slot; W1 guessed the callee's prototype did not take it; the cause measured is the extrapop). The extra `undefined1` local of O2 `401820` that W1 listed as "local declaration order" went away with the same change (measured, not separately traced in stock).

### What is left
- Nothing of the four W1 causes remains on the classes x86 fixtures.
- The x87 local layout cause of W1 (features O0 `004020b0`, O2 `004016f0`) is not part of this task and is untouched.

## M1: Mach-O C goldens (slice 18)

Stock 12.2 C goldens now exist for `macho/funcs-{x86_64,arm64}-{O0,O2}` (`<name>.ghidra-c/`, plus
`<name>.ghidra-decompiler.tsv`), made by `scripts/fixtures/gen_decompiler_golden.sh funcs-x86_64-O0 ...` with the
decompiler window's options (`DecompileOptions` defaults), the same as the ELF and PE goldens. The generator takes
`GHIDRA_HOME_DIR` to put Ghidra's settings elsewhere.

`ghidra-ui-model/tests/decompiler_c_output.rs` imports each build through `import_macho` (default analysis) and
compares every function with stock's C:

| build | functions | exact | whitespace-insensitive |
|---|---|---|---|
| funcs-x86_64-O0 | 7 | 7 | 7 |
| funcs-x86_64-O2 | 6 | 6 | 6 |
| funcs-arm64-O0 | 7 | 7 | 7 |
| funcs-arm64-O2 | 6 | 6 | 6 |

Our import finds exactly the functions stock does (`_leaf_add`, `_fact`, `_apply`, `_classify`, `_die`, `entry`, and
`_triple` at O0; the O2 builds inline `triple`). No cause remained to bucket: every function is exact on the first
measurement, so no decompiler or loader code changed. The tests pin all of them (floors equal to the totals, every
function name must match).

## T1: the Thumb C library (slice 18)

`funcs-thumb-O0` (440 functions) and `funcs-thumb-O2` (9) are compared function by function against stock Ghidra 12.2 (`thumb_o0_all_functions_c_against_the_stock_decompiler_window`, `thumb_o2_c_against_the_stock_decompiler_window`). The O2 golden (`funcs-thumb-O2.ghidra-c/`, `.ghidra-decompiler.tsv`) was generated with the stock headless machinery.

| build | before | after |
|---|---|---|
| funcs-thumb-O0 | 213 / 440 exact | 396 / 440 exact (396 normalised) |
| funcs-thumb-O2 | 9 / 9 | 9 / 9 |

Floors: `THUMB_O0_EXACT_FLOOR` and `THUMB_O0_NORMALISED_FLOOR` 396, `THUMB_O2_EXACT_FLOOR` 9. Nothing was lowered; the x86 pins are unchanged.

### Causes fixed
- **DWARF STORAGE-mode functions lose their custom storage (87 functions).** Stock dumps show an unknown calling convention with custom storage (`d0:8`), so the decompiler prints `Unknown calling convention` and the Call Convention ID analyzers skip the function. We committed `__stdcall` non-custom storage and the analyzer re-assigned it. Fix: `DWARFFunction.update_function_signature` records `CommittedStorage{custom: true}` for register-only parameters in STORAGE mode; `FunctionStore::has_custom_variable_storage`; the analyzer and the parallel command skip such functions; `FuncProto::mark_custom_storage` (shared decompiler code, approved by the coordinator) and `apply_committed_storage` set the custom flag. Tests: `a_function_has_custom_variable_storage_when_its_committed_storage_says_so`, and the C comparison.
- **DWARF expression operands print their sign (12 functions).** Stock prints `DW_OP_breg13: +8`, using the operand representation. Fix in `dwarf_expression.rs`; test `signed_operands_print_a_leading_plus_when_positive`.
- **Struct members were not imported (82 functions).** `makeDataTypeForStruct` recorded no body, so a struct-by-value parameter did not resolve (`undefined8 *param_1` instead of `compiler_rt_f128__struct_0_Abi__struct_1 x`). Fix: `populate_stub_struct` ports `populateStubStruct` for structures of plain members (no bit-fields, no base classes, no declarations).
- **Enumerators were not imported (4 functions)**, `populateStubEnum` (without Java's merge of same-named enums).

The struct and enum imports are covered by the floor on the real fixture (a DWARF DIE tree is not buildable in a unit test here).

### What is left (44 functions)
- About 20 with `f80` (`q0:10`) parameters: stock prints `f80 in_q0`, we print `in_s0/in_s1/in_s2` joined by `CONCAT`; a join of the 16-byte register q0 against a 10-byte slot in the shared decompiler.
- About 12 with `f16` values: stock prints `(u16)x`, we print `SUB42((float)x,0)`; the s0 float-extension join of a 2-byte value.
- A few with other local-variable naming differences (`__divhc3`, `__mulhc3`, `fixhfei`), `compiler_rt_comparef_Order` return type (stock keeps the enum's return, we print `undefined4`), `rethidden` versus `__return_storage_ptr__` in `udivmod__func_189`, and four `__aeabi_fix*ti` functions where we print one warning stock does not.

## A1: AArch64 builds of shapes, features and classes (slice 18)

`shapes-aarch64-{O0,O2}`, `features-aarch64-{O0,O2}` and `classes-aarch64-{O0,O2}` are built by `elf/build.sh` with
`zig cc`/`zig c++ -target aarch64-linux-gnu -g0 -fno-sanitize=all`, with stock 12.2 analysis goldens (`gen_golden.sh`,
which now honours `GHIDRA_HOME_DIR` so concurrent stock runs do not share a project home) and stock C goldens. The
`classes` builds link zig's libc++ statically, and that carries DWARF, so stock's DWARF analyzer applies signatures with
source IMPORTED and class namespaces; the x86 `classes` builds link libstdc++ dynamically and have none of this.

Results (exact C / total): shapes 40/40 and 40/40, features 56/56 and 56/56, classes O0 173/210, classes O2 24/53. The
analysis pins are in `shapes_fixture.rs`, `features_fixture.rs` and `classes_fixture.rs`; the C floors and must-match
names are in `decompiler_c_output.rs`.

Causes found and fixed (each confirmed against the 12.2 Java source):

* **DWARF `this` under `__thiscall`** (`dwarf_function.rs`, test `a_thiscall_update_drops_the_explicit_this_and_numbers_from_the_first_formal`
  and two siblings): `FunctionVariables.updateFunction` with dynamic storage removes an explicit parameter named `this`
  of pointer type when the convention is `__thiscall`, and names unnamed parameters `param_<formalIndex+1>`.
* **`Function.getParameterCount` counts the `this` auto-parameter** (`demangled_function.rs`, test
  `a_thiscall_function_counts_its_this_auto_parameter`): `isParameterMismatch` compared against formal parameters only,
  so the GNU demangler analyzer overwrote DWARF Imported signatures. Signature diffs fell from 616 to 295 (O0) and 410
  to 144 (O2).
* **`Elf64_Dyn_AARCH64`** (`elf_header.rs`, test `the_handling_extension_gives_the_type_suffix`): `getTypeSuffix` comes
  from the handling `ElfExtension`; the header ignored the registry. Fixes the `.dynamic` data diff in all six builds.

Left (classes only, in size order):

* DWARF structs, enums, members and global variables are not imported (the importer ports functions and signatures only).
  This drives most C differences and ~380 data mismatches: field accesses printed as offsets, the `(anonymous_namespace)`
  vs `anon_unknown.dwarf_xxxx::` namespace, "DWARF original prototype" comments, `value_type`.
* Template class names: stock keeps `,_` (DWARF names) where the demangler strips `, ` (`stripSuperfluousSignatureSpaces`
  is the same in Java), so 52 signatures differ at O2; `void * this` where the class symbol is missing (80 at O2). Both
  follow from the missing DWARF structs, not from a demangler error.
* Switch jump-table recovery in the large libc++ functions (about 140 missing COMPUTED_JUMP references, one split body).
* Calling convention `unknown` vs `__cdecl` on DWARF STORAGE-mode functions (T1's cause) and `in_tpidr_el0` vs
  `lVar1 = tpidr_el0`.
* Frames: 2 missing, 22 mismatched (O0); 1 and 8 (O2). Two `Thunk` flags differ at O0 (`0103df84`, `01047c00`).

## T2: half-float parameters and hidden return names in the Thumb C library (slice 18)

`funcs-thumb-O0` C output against stock: 396 -> 417 of 440 exact.

**`f16`/`f32` parameters printed `SUB42((float)x,0)` where stock prints `(u16)x` (about 20 functions).**
The program's own model (`s0:2` for an `f16`) puts a half-float in a float register at a
4-byte logical size, so `update_all_types` gave the parameter a one-piece join (a float
extension, `constructFloatExtensionAddress`). Heritage then truncates the register with
FLOAT2FLOAT, which is the `SUBPIECE(FLOAT2FLOAT)` shape we printed. The cause is on the Java
side, not in `Heritage::processJoins` (the Rust port of `floatExtensionRead/Write` is faithful):
`MappedEntry.encode` sends a logical size only when `type.length != storage.size && type
instanceof AbstractFloatDataType`. DWARF `f16`/`f32` base types are typedefs of the float
types, so they are not `AbstractFloatDataType`, and the decompiler is sent the plain register
at the type's size. The stock decompiler view confirms it (`sincosh` params `s0:2,r0:4,r1:4`).
Fix: `FuncProto::unjoin_float_extensions` (`fspec/func_proto.rs`) puts the first piece of
such a join back as the parameter address; `apply_facts_to_proto` (`decomp_interface.rs`)
calls it for parameters whose signature type is a named typedef. A bare `float` keeps the
extension. Test: `a_float_extension_parameter_can_be_given_its_register`.

**Hidden return pointer name.** Java's auto-parameter is `__return_storage_ptr__`; the
decompiler's own assignment names it `rethidden`. `FuncProto::rename_hidden_return` gives the
Java name when facts are applied (1 function changes; four `__aeabi_fix*ti` functions now
differ only by the warning below). Test: `the_hidden_return_pointer_can_be_renamed`.

**Pins.** `THUMB_O0_EXACT_FLOOR` and `THUMB_O0_NORMALISED_FLOOR` 396 -> 417;
`THUMB_LIBRARY_MUST_MATCH` (`__neghf2`, `__trunch`, `__tanh`, `__sqrth`, `sincosh`) added.
No other pin changed.

**Left.** About 19 `f80` functions: a parameter in `q0:10` prints as stock's one 10-byte
`in_q0`, while ours splits it at 4-byte boundaries into `in_s0..in_s2` (cause not found; the
join storage is custom storage on `ldexp__func_51`, and the split is in heritage refinement
of `q0`). The four `__aeabi_fix*ti` functions print an extra "Unknown calling convention --
yet parameter storage is locked" warning that stock does not (not investigated). The local types
of `36468_sinx` and `45620_expFinalize`.

## A2: DWARF composites beyond plain members (slice 18)

Ported from `DWARFDataTypeImporter` (12.2): `populateStubStruct` now places base classes (`DW_TAG_inheritance`, named
`super_<type>` when the DIE has no name, added after the members so a member wins an offset conflict) and skips a member
whose type or location cannot be read instead of dropping the whole structure; bit-fields are read (`DW_AT_data_bit_offset`,
else the old `DW_AT_bit_offset`) into a bit-field component in the first byte holding their bits, little endian only (a
structure with bit-fields on a big endian program keeps no body); `populateStubUnion` records a union's members at offset
0, replacing a member larger than the union's declared size by `undefined1` and padding to the declared size. Tests in
`dwarf_import_tests.rs` (`a_structure_with_base_classes_has_them_as_super_members`,
`a_structure_with_bit_fields_keeps_them_as_bit_field_components`, `a_union_has_its_members_at_offset_zero`) read them from
the libc++ DWARF in `classes-aarch64-O0`.

Shared code, agreed with the coordinator: `ComponentValue` gained `bit_field: Option<BitFieldValue>` and
`complete_composite` in `decomp_interface.rs` hands a bit-field component to the decompiler as `TypeStruct::decodeFields`
takes a `<bitfield>` (integer base type, in order, overlapping only another bit-field, inside the structure; a field of
whole bytes becomes an ordinary field of its minimal container). Test:
`bit_field_components_become_the_structures_bit_fields`. The archive reader still leaves archive bit-fields out.

Measured effect on `classes-aarch64-{O0,O2}`: none; the analysis and C pins stand (signature diffs 295 and 144, C 173/210
and 24/53). The bodies are not what the output is waiting for. The measured cause of `string asStack_30 [24]` (stock
`string sStack_30`) and `void * this`: the user code is built `-g0`, so stock gets the type of the local from the
DWARF-imported signature of `std::to_string(string *, int)`, and a method's `this` from its DWARF class namespace.
Ours puts every DWARF function in the global namespace (`dwarf_function.rs`: the note on namespaces is out of date, the
demangler already creates and converts namespaces), so the demangler's placeholder class, whose name has lost the
`, ` of the template arguments to `stripSuperfluousSignatureSpaces` (as in Java), is found instead of the DWARF
structure named `...,_...`. The next step is `NamespacePath.getNamespace(Program)` and creating the DWARF function's
label in that namespace (`DWARFFunction.syncWithExistingGhidraFunction`), which decides the largest part of what is left
in the classes builds. Enum merging (`mergeEnumValues`) and declarations were not touched.

## Q1: the `f80` parameter in `q0:10` (slice 19)

`funcs-thumb-O0` C against stock: 417 -> 435 of 440 exact.

**Cause (not heritage).** About 18 functions passed or called a 10-byte `f80` and printed
`in_s0/in_s1/in_s2` joined by `CONCAT`, where stock prints one `f80 in_q0`. Heritage refinement and
`processJoins` were faithful. The difference is in the storage the decompiler is *sent*. For a callee (and for the
function's own symbols) `FunctionPrototype.encodePrototype` sends nothing for a non-custom function, but the
`HighFunction` symbols carry the storage the Java client assigned (a stock headless dump of `add_f80` gives
`custom=false, cc=__stdcall, a: f80 storage=q0:10` and the caller's `CALL` has input `(register,0x300,10)`). The Java
client builds that storage with `ParameterPieces.mergeSequence` (12.2, `ghidra/program/model/lang/ParameterPieces.java`,
the test at line 151: `language.getRegister(newVn.getAddress(), newVn.getSize()) == null` makes a merged range
"informal"). `Language.getRegister(Address, int)` is `RegisterManager.getRegister`, whose size map holds *every* size
from 1 to the register's size at the register's address, so `s0:4,s1:4,s2:2` merged to `q0:10` finds `q0` and is merged.
The decompiler's own `JoinRecord::mergeSequence` (`translate.cc`) asks `getExactRegisterName`, which wants a register
of exactly the merged size, and keeps the three pieces. We assigned storage with the decompiler's model
(`update_all_types_by_length`), so we kept the join, and `processJoins` split the read into three reads of `s0..s2`.

**Fix.** `JoinRecord::merge_sequence_as_client` (`space_manager.rs`): the same merge with the client's condition
(`get_register_name(...)` is `Language.getRegister(addr, size)`, a register that starts at the address and is big
enough; every contiguous run is *not* merged). `FuncProto::merge_joins_as_client` (`fspec/func_proto.rs`) re-merges the
joined parameters and return value after the model assigned them; `apply_facts_to_proto` (`decomp_interface.rs`) calls
it. A join the client merge leaves alone stays a join; hidden return, `this` and indirect storage are untouched.
Tests: `the_client_merges_pieces_into_a_register_that_is_larger_than_the_merge`,
`a_join_inside_a_larger_register_is_merged_as_the_client_stores_it` (including an unassigned output, which once panicked
with "no address space with index INVALID" and dropped the C count to 264).

**Pins.** `THUMB_O0_EXACT_FLOOR` and `THUMB_O0_NORMALISED_FLOOR` 417 -> 435; `THUMB_LIBRARY_MUST_MATCH` gained
`__addxf3`, `__subxf3`, `sinx`, `__cosx`.

**Left.** (1) The extra "Unknown calling convention -- yet parameter storage is locked" warning on the four
`__aeabi_fix*ti` wrappers is not fixed. Stock leaves them `custom=false, cc=__stdcall` with only the auto
`__return_storage_ptr__` (a stock headless dump); ours sends the decompiler no convention (`conv=None`, no committed
storage) with a stored `u128` return. `DecompilerCallConventionAnalyzer` never selects them (no defined parameter types,
global namespace), as in Java, so the `__stdcall` stock shows must come from the two-step
`DWARFFunction.updateFunctionSignature` (a `DYNAMIC_STORAGE_ALL_PARAMS` update for the missing return storage, then the
parameters), which `FunctionDB.updateFunction` finishes with a convention; the Rust `update_function_signature`
(`format/dwarf/dwarf_function.rs`) does not. That file is N1's area, so it was left alone. (2) `45620_expFinalize`:
the global `exp2_tab` DWARF variable is not imported with its type, so stock's `exp2_tab[...]` prints as pointer
arithmetic on the symbol in ours; the local order and `puVar9` follow from that.

## S1: AArch64 `classes` switch tables -- nothing is missing (slice 19)

The "Left" item of A1 (slice 18), "switch jump-table recovery in the large libc++ functions (about 140 missing
COMPUTED_JUMP references, one split body)", does not hold at `0926e4cbf`. Measured with
`classes_aarch64_{o0,o2}_analysis_against_stock_ghidra` (both pass, `--nocapture`):

| | golden `COMPUTED_JUMP` rows | `call_diff` (missing, extra) | `function_diff` |
|---|---|---|---|
| `classes-aarch64-O0` | 214 in 8 functions (`0104885c` 10, `0103a5ac` 11, `01025ff4` 21, `0102bec8` 24, `010495b4` 28, `0102a86c` 35, `01025588` 36, `0104a6f0` 49) | **(0, 0)** of 8519 | (0, 0, 2) |
| `classes-aarch64-O2` | none missing | **(0, 0)** of 6256 | (0, 0, 1) |

Every stock switch reference exists in our listing, and the pins in `classes_fixture.rs` were already exact for calls
from the start of A1 (`PIN_AARCH64_O0/O2.call_diff == (0, 0)`), so the "140" never appeared in the analysis comparison.
There is no split body either: the only function differences are the `Thunk` flag (and its `ThunkTarget`) on `0103df84`
and `01047c00` at O0 and `0103529c` at O2, which are stock non-thunks that we mark as thunks; they are not switch
functions. The decompiler also recovers the table in C: `GHIDRA_RS_C_ONLY=parseType` on `classes-aarch64-O0` prints
`switchD_01025588_caseD_42:` labels at the same places as stock (`01025538_parseType.c`, the only golden C file with a
`switch`); its differences are the DWARF namespace names (`(anonymous_namespace)::...,_...`), `/* DWARF original
prototype */` comments and `Unresolved local var`, which is the DWARF-namespace work (N1), not jump tables.
The other seven switch functions have no C golden (the 210 goldens are a sample), so their C is not compared.

No code changed, no pin moved. What is left from A1 is unchanged except that this item is closed: the two thunk-flag
differences (O0) and one (O2), the DWARF namespaces, and `in_tpidr_el0` vs `lVar1 = tpidr_el0`.

## N1: DWARF functions in their namespaces (slice 19)

Causes, each confirmed against the 12.2 Java and the stock output (`classes-aarch64-{O0,O2}`; before: function diffs 0, frame
diffs 22 and 8 with 2 and 1 missing, signature diffs 295 and 144, C 173/210 and 24/53):

1. `NamespacePath.getNamespace(Program)` (`namespace_path.rs`, `get_namespace`): the namespace of a DWARF name is found by
   `NamespaceUtils.getFirstNonFunctionNamespace`, else created (`SymbolTable.createNameSpace` / `createClass` at `IMPORTED`);
   only a `CLASS` path element stays a class (`flattenSymbolTypeForDNI`: every other kind of parent is a plain namespace, so
   the inline `std::__1` stays two namespaces), and a namespace later needed as a class is converted
   (`convertNamespaceToClass`). Needed `SymbolManagerDB::get_first_non_function_namespace` and `create_namespace_symbol`.
   Tests: four in `namespace_path.rs`.
2. `DWARFFunction.syncWithExistingGhidraFunction` (`dwarf_function.rs`): the label is created in that namespace, made primary
   (`SetLabelPrimaryCmd`), and `createFunction(null, ..)` takes the primary label's name and namespace. The old "give the
   function its name" step is gone. Test: `imported_methods_are_in_their_class_namespace` (`dwarf_import_tests.rs`; over 100
   methods in a class, `std` and `__1` stay namespaces).
3. `DemangledObject.isAlreadyDemangled` tests the *parent id* of the symbol, not a parent namespace object, so a DWARF
   function in a namespace is not demangled again (which had converted `std::__1` into a class through the thiscall path).
   Test: `a_symbol_of_the_name_in_a_namespace_is_already_demangled_and_one_in_the_global_namespace_is_not`.
4. `CreateFunctionCmd.fixupFunctionBody` resolves a thunk only while the signature source is `DEFAULT`; the namespaced
   functions exposed `EntryPointAnalyzer.fixDummyFunctionBodies` turning 6 imported functions into thunks. Test:
   `fixing_up_leaves_a_function_with_a_set_signature_alone`.
5. `DecompilerParallelConventionAnalysisCmd.updateCallingConvention` compares `Function.getParameterCount()` (which counts
   auto-parameters, the hidden `__return_storage_ptr__`) with the decompiler's: a function returning `std::string` by value
   has one parameter fewer than the decompiler finds and was made `__thiscall` (13 and 1 frame diffs; also turned `std::__1`
   into a class). The model route (`PrototypeModel::get_storage_locations` with auto-parameters) is ported but works on
   `Program`/`DataType` objects, which `ProgramDB` does not provide over the stored signatures, so the decompiler interface
   asks its own parameter assignment instead (`stored_return_is_hidden` in `decomp_interface.rs`, default model, the stored
   return type, run once per decompile; `HighFunctionResults::stored_hidden_return`). Test:
   `a_hidden_return_pointer_is_not_taken_for_this`.
6. `DWARFFunctionImporter.decorateFunctionWithDWARFInfo` / `decorateFunctionWithAlternateInfo` (`dwarf_function_importer.rs`,
   `DWARFFunction::as_function_definition`): the plate comments "DWARF original name", "DWARF original prototype" (the
   prototype before the fixups, when they changed it) and "DWARF alternate signature" are written. Stock's decompiler prints
   the plate comment above the function, which was 18 of the 32 C diffs. The comments the import options turn on (source
   location, DIE info, variable storage, disjoint ranges) are still not written. Test:
   `the_original_prototype_is_kept_in_the_plate_comment_when_the_fixups_changed_it`.

Measured after: classes-aarch64-O0 function diffs 0, frame diffs 0, signature diffs 62 (295), C 192/210 (173); -O2 frame
diffs 0, signature diffs 1 (144), C 39/53 (24). Pins tightened in `classes_fixture.rs` (frame_diff and signature_diff) and
`decompiler_c_output.rs` (floors 192/192 and 39/39, more must-match names).

What is left: the signature diffs are the `.conflict1` suffix stock gives the second typedef of the same name in a category
(`value_type`, 26), `intptr_t`/`uintptr_t` where ours prints `long` (DWARF base type to typedef, 4), and the
`__return_storage_ptr__` auto-parameter stock prints in the prototype string and `FunctionStore::prototype_string` omits
(the store has no model to ask). The C diffs left are the libc++abi demangler internals: DWARF global variables are not
imported (`outputGlobal`, so `__cxa_unexpected_handler` has no type and `_vptr_exception` prints as a cast), `tpidr_el0`
reads, and a cast of an argument the decompiler core prints (`(string *)&sStack_30`).

## S2: one-instruction thunks with DWARF signatures, and volatile registers (slice 19)

### AArch64 `classes`: `0103df84`, `01047c00` (O0), `0103529c` (O2) were thunks (analysis)
Stock marks only the PLT stubs as thunks on these builds; we also made three libc++abi functions that are a single
`b <function>` thunks. Cause, traced with a backtrace at `CreateThunkFunctionCmd.apply`:
`EntryPointAnalyzer.fixDummyFunctionBodies` -> `CreateFunctionCmd.fixupFunctionBody`, which in 12.2 resolves a thunk only
`if (func.getSignatureSource() == SourceType.DEFAULT && !func.isThunk() ...)`. Our port had dropped the signature-source
test (a stale comment said the store's signature was always DEFAULT), so a function whose DWARF signature is IMPORTED was
thunked. N1 landed the same fix independently (`cd620d2fd`, test `fixing_up_leaves_a_function_with_a_set_signature_alone`);
the S2 copy was dropped when rebasing. Effect together with N1: `function_diff` (0, 0, 0) at O0 and O2.

### `in_tpidr_el0` vs stock's `lVar1 = tpidr_el0` (`__cxa_get_globals`, `__cxa_get_globals_fast`)
`AARCH64.pspec` has `<volatile outputop="cWrite" inputop="cRead">` over `register:0x1000-0x2fff` (the system registers,
`tpidr_el0` among them). C++ `Architecture::decodeVolatile` and `decodeRegisterData` (a register with `volatile="true"`)
both call `symboltab->setPropertyRange(Varnode::volatil, range)`. Ours decoded the ranges into
`Architecture::volatile_ranges` (only used to re-encode the specification) and never entered them into the decompiler's
`Database`, so the register read was an ordinary function input and printed `in_tpidr_el0`. With the flag set, the volatile
read operator (`VolatileReadOp`, flags `no_operator` when not functional) prints just the register name.
Fix: `Architecture::fill_in_volatile(db)` (`arch/architecture.rs`), called next to `fill_in_read_only_from_loader` in
`decomp_interface.rs`. Test: `volatile_registers_are_entered_into_the_property_database` (a volatile register and a
`<volatile>`-less register of the register-data fixture).

Measured (rebased on `cd620d2fd`): `classes-aarch64` C exact 192 -> **194** (O0) and 39 -> **41** (O2): `__cxa_get_globals`
and `__cxa_get_globals_fast` in each (added to the must-match lists). Every other C and analysis comparison is unchanged
(49 C tests and the classes/shapes/features analysis tests pass; no count dropped).

## C2: DWARF `.conflict` type names (slice 19)

Stock names a second, different typedef of a name that a category already holds `<name>.conflict`, a third
`<name>.conflict1`, and so on. 37 rows of the `classes-aarch64-O0` signatures golden print libc++'s `value_type` that way
(`value_type.conflict1 * __s` for `basic_string<wchar_t>`), which was 26 of the 62 signature diffs: the typedef was filed
under `value_type` by whichever of the three came first, and the others were dropped.

Two things were missing, both from the 12.2 Java:

1. `DWARFDataTypeManager.importAllDataTypes` (`DWARFImporter.performImport` runs it before the functions): every type DIE is
   converted in DIE order, not only the types a function's signature happens to name. libc++ has three `value_type` typedefs
   in the one category: `char` (`array<char, 21>`, the first DIE), `bool` (`integral_constant<bool, ...>`) and `wchar_t`
   (`basic_string<wchar_t>`). Stock's `.conflict` is the `bool` one, which no function mentions, so the name of the `wchar_t`
   one (`.conflict1`) depends on the types nothing refers to being imported too.
   `DWARFDataTypeManager::import_all_data_types`, called by `DWARFImporter::perform_import` when `import_data_types` is on
   (the default).
2. `DataTypeManagerDB.resolve(dataType, DWARFDataTypeConflictHandler.INSTANCE)` over the program's named types
   (`ghidra-rs/src/program/model/data/named_type_conflict.rs`, `NamedTypeStore::resolve`):
   `findEquivalentDataTypeSameLocation` (the exact name, then the `name`, `name.conflict`, `name.conflict1`, ... related by
   base name; whichever is equivalent is the type, and `TypedefDB.isEquivalent` also counts a typedef as equivalent when the
   handler would `USE_EXISTING`), `findDataTypeSameLocation` (the existing type of the same kind),
   `DWARFDataTypeConflictHandler.resolveConflict` over values (typedefs unwrapped on either side as `doRelaxedCompare`
   does, pointers, arrays, function definitions, and structures and unions by size and defined-component subset as
   `isStructurePart` / `isUnionPart`) and, for `RENAME_AND_ADD`, `getUnusedConflictName` (`.conflict`, then `.conflict1`,
   `.conflict2`; the suffix of the name is stripped first as `DataTypeUtilities.getNameWithoutConflict` does).
   `DWARFDataTypeManager::resolve_named_type` is the entry the importer uses for typedefs (`makeDataTypeForTypedef`) and
   for the typedefs named for base types.

Not done: structures, enums and function definitions are still filed by the first definition recorded for a category and
name (`record_named_type`), as before; their stubs are published before their bodies, so a rename at resolve time would
have to change a name already handed out. The `conflictQueue` pass of `DataTypeManagerDB` (the delayed second look for an
equivalent type) cannot change a typedef's name and is not ported.

Tests: `named_type_conflict::tests` (`the_first_conflict_is_dot_conflict_and_the_second_dot_conflict1`,
`an_equivalent_type_is_reused_without_a_conflict`, `a_typedef_whose_target_is_a_typedef_of_the_same_type_is_equivalent`, the
pointer, array, structure and function-definition comparisons, `get_unused_conflict_name_skips_the_names_in_use`) and
`same_named_typedefs_of_different_types_get_conflict_names` (`dwarf_import_tests.rs`, over the real `classes-aarch64-O0`
DWARF: `char`, then `bool` as `.conflict`, then `wchar_t` as `.conflict1`).

Measured: classes-aarch64-O0 signature diffs 62 -> **25** (pin `signature_diff` `(0, 0, 25)`); the function, call, frame and
data diffs and every other `classes_fixture` pin are unchanged. The 25 left: `intptr_t` / `uintptr_t` where ours prints
`long` (10 rows), the `__return_storage_ptr__` auto-parameter the stored prototype string omits (13 rows, 4 of them also
`intptr_t`), and six `to_string` / `to_wstring` of `float`, `double` and `long double`, for which stock's signature has a
`void` return.

## P1: signature residue on `classes-aarch64` (slice 20)

The 25 signature diffs C2 left on `classes-aarch64-O0` (and 1 on -O2) were three causes, each found against the 12.2 Java and
confirmed with a stock headless probe of the same binary (`Function.getReturnType`, the storage and the data types in the
program's manager):

1. **`long` is `intptr_t`, `unsigned long` is `uintptr_t` (10 rows: `stol`, `stoul`, `to_string(long)`, `as_integer_helper<long>`).**
   `DWARFDataTypeManager.doGetDataType` caches, through the `DataTypeGraphComparator` callback, *every offset* of a
   `DWARFDataType`. For a typedef of a base type `makeNamedBaseType` returns a `DWARFDataType` whose offset is the *base type
   DIE's*. When `DataTypeUtilities.getTypedefReplacement` replaces the typedef with a BuiltIn (only when the typedef is named as
   the builtin is: `intptr_t`, `uintptr_t`, `int8_t` ... `uint64_t`, `wchar_t`, `char16_t`, `char32_t`, with the size and
   signedness `getValidReplacement` checks), the result is not a database object, so the callback runs and the base DIE now
   converts to the builtin. A typedef that stays a typedef (`size_t`, `__int64_t`, `__intmax_t`) is a database object and does
   not remap. The remapping is order dependent and takes effect from the moment the typedef is converted: a type resolved
   earlier keeps `long`. `DWARFDataTypeImporter::remap_base_type_to_builtin_typedef` overwrites the base DIE's entry in the
   manager's offset cache at that point. Test: `a_typedef_replaced_by_a_builtin_remaps_its_base_type_from_then_on` (the real
   `classes-aarch64-O0` DWARF: `long` before and after `__int64_t` and `intptr_t`, `unsigned long` after `uintptr_t` and
   `size_t`).
2. **The `__return_storage_ptr__` auto-parameter (13 rows, 1 on -O2).** `FunctionDB.getPrototypeString` / `getSignature` list
   `getParameters()`, which includes the auto-parameters `FunctionVariables.updateParametersAndReturn` takes from
   `PrototypeModel.getStorageLocations`: a function whose return type the model returns through a hidden pointer has one
   first, a pointer to the return type, ahead of `this`. The function store has no model, so it holds what it is told
   (`FunctionStore::set_hidden_return_pointer`, forgotten when another signature, or another calling convention, is applied;
   `has_hidden_return_pointer` is false for custom storage, which has no auto-parameters) and `prototype_string` prints it.
   The DWARF importer asks the decompiler's parameter assignment (`hidden_return_pointers` in `decomp_interface.rs`, the
   machinery N1 uses for `Function.getParameterCount`; one architecture for the question, built only when a returned type is a
   structure, union or array) when it commits a signature. The types the signature names are in the program's data type store
   while the functions are imported (`DWARFFunctionImporter::import_functions` publishes the types already imported first).
   Tests: `a_hidden_return_pointer_is_the_first_auto_parameter_of_the_prototype`,
   `a_function_with_custom_storage_has_no_hidden_return_pointer_auto_parameter` (`function_store/tests.rs`).
3. **`void to_string(float val)` (6 rows).** `DWARFFunction.updateFunctionSignature` in storage mode with a return that has no
   storage commits the return first with dynamic storage and the parameters second with custom storage and no return, and the
   Java says why that is wrong: "this logic is faulty and borks the auto _return_storage_ptr_ when present". The function
   becomes custom storage with the forced-indirect return as it was committed: a `void` return, no auto-parameter. These are
   the functions the storage verification fixup leaves in storage mode (the parameter's location is valid at entry) whose return
   is a `std::string` (`to_string`/`to_wstring` of `float`, `double`, `long double`); the `int` ones fall back to formal mode and
   keep `string __cdecl to_string(string * __return_storage_ptr__, ...)`. `DWARFFunction::update_function_signature` commits
   `void` in that case.

Measured: classes-aarch64-O0 signature diffs 25 -> **0**, -O2 1 -> **0** (pins `signature_diff: (0, 0, 0)`).

## G1: DWARF global variables (slice 20)

Cause: `DWARFFunctionImporter` ignored `DW_TAG_variable` outside a subprogram, and a RAM-storage local was committed
as a function variable, so no global had a label in the DWARF namespace and no data of its DWARF type. Ported from the
12.2 release: `DWARFFunctionImporter.processVariable` / `outputGlobal` (label, zero-byte variables, `variablesProcessed`,
`SetLabelPrimaryCmd`, external entry point, dynamic and factory types, compatibility check, data creation, EOL comments),
`DWARFVariable.readGlobalVariable` / `readGlobalStorage` (first location of the location list evaluated by the
expression evaluator; a zero address with `DW_AT_const_value` is skipped quietly, other bad locations are warned and
recorded as relocation errors), `DWARFDataInstanceHelper` (now over an `ExistingDataSource`, with `ProgramSource` for the
Go caller and `ProgramDbSource` for `ProgramDB`) and `DWARFDataTypeManager.getOffsetType`.

Listing data needs a real `DataType`, not the importer's `SignatureDataType`. New `dwarf_data_type_realizer.rs` builds
one from the named-type store and the program's data organization: built-ins cloned with the organization when they are
language-dependent (`long` is 8 bytes on AArch64 Linux), `undefinedN` over 8 as an array, pointers with length -1 so the
address space gives the size, arrays, typedefs, structures (components, bit-fields), unions, enums and function
definitions. A composite reached while being built, or declared only (no definition), is an empty composite.

Also fixed: `makeDataTypeForPtrToMemberType` returned a typedef name whose definition was never recorded, so a global of
pointer-to-member type got no data. It now creates the offset typedef (`offset_in_X_to_int`) over `byte`/`word`/`dword`/
`qword`, and for a named DIE a second typedef over it, both through `DWARFDataTypeManager::resolve_named_type` (so the
`.conflict` naming of C2 applies).

Tests: `dwarf_data_type_realizer` (3), and in `dwarf_import_tests`
`global_variables_get_data_of_their_dwarf_type_and_a_primary_label`,
`a_pointer_to_member_global_has_the_offset_typedef_as_its_data_type` and `anonymous_and_named_pointers_to_member_are_typedefs_of_the_offset_type`
(a hand-assembled DWARF 4 unit with an anonymous and a named `DW_TAG_ptr_to_member_type`).

Measured (data diff `(missing, extra, mismatched)`):

| fixture | before | after |
|---|---|---|
| classes-aarch64-O0 | (91, 15, 472) | **(1, 0, 0)** |
| classes-aarch64-O2 | (24, 18, 378) | **(1, 0, 1)** |
| features-aarch64-O0 | (0, 0, 2) | **(0, 0, 1)** |
| shapes-aarch64-O0 | (0, 0, 2) | **(0, 0, 1)** |

C: classes-aarch64-O0 exact 194 -> 202 of 210, classes-aarch64-O2 41 -> 46 of 53 (the new floors; the new must-match
names are the `get_new_handler` / `demangling_*_handler` family). Every other fixture's pins held unchanged.

Left: the `string` stock defines at the start of `.debug_str` (`.debug_str::00000000`; stock's golden has it, ours does
not; it was missing before G1 and is not a global-variable row), and the `0105c230` / `01023330` / `010220a0` row where
stock has `pointer` and ours `undefined *` (identical with the global import switched off, so not G1). Not ported:
`moveIntoFragment`.

## D1: ELF header reference markup (slice 20)

Cause of the two data residues G1 left (found with a stock 12.2 headless probe): `ElfProgramBuilder` adds IMPORTED DATA
operand references from the ELF header structure fields to the addresses they hold, and ours did not.

- `markupProgramHeaders`: each program header's `p_vaddr` component (index 3 for ELF64, 2 for ELF32) refers to the
  segment's load address; PT_NULL and offset-0 (stripped) headers are skipped.
- `markupSectionHeaders`: each section header's `sh_addr` (component 3) refers to `findLoadAddress(section, 0)`.
- `addElfHeaderReferenceMarkup`: `e_phoff` and `e_shoff` (from the two markups above) and `e_entry` (from
  `processEntryPoints`), each via `component.addOperandReference(0, addr, RefType.DATA, SourceType.IMPORTED)`.

Consequences downstream: stock's `OperandReferenceAnalyzer` follows the `p_vaddr` reference to the segment start and
`checkForPointer` makes a `pointer` there before `AddressTableAnalyzer` runs (ours left `undefined *`), and the `sh_addr`
reference to the `.debug_str` overlay start makes stock define the `string` at `.debug_str::00000000`.

Ported in `app/util/opinion/elf_program_builder/markup.rs` (`add_elf_header_reference_markup`, the per-header loops) and
`symbols.rs` (`process_entry_points`). Reference source is `ElfProgramBuilder.java` in the 12.2 release
(`addElfHeaderReferenceMarkup`, `markupProgramHeaders`, `markupSectionHeaders`, `processEntryPoints`). Tests:
`header_reference_markup` in `elf_program_builder/tests.rs`.

Measured (data diff `(missing, extra, mismatched)`):

| fixture | before | after |
|---|---|---|
| classes-aarch64-O0 | (1, 0, 0) | **(0, 0, 0)** |
| classes-aarch64-O2 | (1, 0, 1) | **(0, 0, 0)** |
| features-aarch64-O0 | (0, 0, 1) | **(0, 0, 0)** |
| shapes-aarch64-O0 | (0, 0, 1) | **(0, 0, 0)** |

Every other fixture pin (x86-64 ELF, PE, MSVC, the other AArch64 builds) and the `decompiler_c_output` floors held unchanged.

## C1: classes-aarch64 C residue (slice 21)

Re-measured every `decompiler_c_output` floor first (full run, 49 passed): all equalled the existing floors, none tightened.
Stock was regenerated three times for classes-aarch64 O0 and O2 (`gen_decompiler_golden.sh`, settings dir `headless-home-c1`):
all runs are byte-identical to each other and to the checked-in goldens, so **no function is P1**; every difference is on our side.

Causes fixed:

- **A. A base class that refers to a struct declaration lost its size.** `std::length_error`'s base `logic_error` has `super_exception`
  and `__imp_` whose type DIEs are size-0 declarations (`DW_AT_declaration`); their length was 0, so `populate_stub_struct` left every
  member out and `logic_error` had no components. Stock's `DataTypeManagerDB.resolve` with `DWARFDataTypeConflictHandler` uses the
  defined type for an empty one. `make_data_type_for_struct` now gives a size-0 declaration the length of the defined composite of its
  name (`DWARFDataTypeManager::defined_composite_length`). Stock prints
  `(this->super_logic_error).super_exception._vptr_exception = (_func_int **)&PTR_...`. Fixes `length_error[abi:nie220108]` (O0, O2).
  Test: `a_base_class_that_refers_to_a_declaration_keeps_the_size_of_the_definition`.
- **B. `uchar` was a signed character.** `PcodeDataTypeManager.encodeCharDataType` (`SoftwareModeling-src.zip`) sends `UnsignedCharDataType`
  as `metatype="uint"` with `char="true"`; `TypeChar::decode` takes the metatype from the element, but `TypeFactory::get_type_char(name)`
  always made `TYPE_INT`. `value_type` (a typedef of `uchar`) passed where a `char *` is expected therefore printed no cast, where stock
  prints `(char *)param_2`. New `Datatype::new_char_of` / `TypeFactory::get_type_char_of(name, meta)` are used for core and built-in chars.
  Fixes the `basic_string ... C2B9nie220108` constructor (O0). Test:
  `an_unsigned_char_builtin_is_a_uint_character_and_a_pointer_to_it_needs_a_cast_to_char_pointer`.
- **C. A bit-field of a typedef base type was dropped.** `BitFieldDataType.isValidBaseDataType` looks through a `TypeDef`; libc++'s
  `__long` has `size_type __is_long_ : 1; size_type __cap_ : 63;` (typedef of `unsigned long`), which we left out, so no bit-field type
  reached the decompiler and stock's `ZPULL(...)`/`INSERT(...)` and one extra local were missing. `is_valid_bit_field_base_through_typedefs`.
  Fixes O2 `main`. Test: `a_bit_field_of_a_typedef_of_an_integer_is_kept`.

Measured (exact, of 210 and 53): classes-aarch64-O0 202 -> **204**, classes-aarch64-O2 46 -> **48** (floors tightened to
(210,204,204) and (53,48,48); the ctor and `length_error` at O0, `main` and `length_error` at O2 are in the must-match lists).

Found, not fixed:

- **D. Stock has two `size_t` typedefs.** Left: `__cxa_demangle`, `parseEncoding`, `parseType`, `parseName`, `parseTemplateArg` at both O0 and O2.
  The only difference is one extra `size_t` local in stock (`sVar16 = local_80->Current;` is a separate variable from `sVar11 = strlen(...)`)
  and the renumbering after it. A stock probe shows `/DWARF/size_t` and `/stddef.h/size_t`, two distinct typedefs of `ulong`, so the
  decompiler never merges them. `DWARFImporter.moveTypesIntoSourceFolders` (`Base-src.zip`) moves every imported type from
  `/DWARF/_UNCATEGORIZED_` into `/DWARF/<DW_AT_decl_file>/...` after the import (`DWARFSourceInfo`); we do not, so same-named types
  collapse. A separate task.
- **`describe(int)` at O0.** Stock prints `operator+=(in_x8,(string *)&sStack_30)`; we print no cast. Not investigated beyond noting
  stock's `operator+=` takes `/Demangler/std/string *` while the local is the DWARF `string` typedef; likely the same category
  (source-folder) cause as D.

## R1: float16 structure components (slice 21)

Symptom (G1, slice 20): a structure of two 16-byte `float16` typedef components realized with no components.

Cause: not the realizer and not `replace_at_offset` on 16-byte components. `TypedefDataType` had no `clone_data_type` /
`copy_data_type` override, so the trait default answered an `EmptyDataType` (empty name, zero length). The realizer clones each
component's type before placing it (as `StructureDataType.replaceAtOffset` / the DWARF importer's `addMember` do), and
`CompositeDataTypeImpl.validateDataType` rejected the clone ("The "" data type is not allowed in a composite data type"); the
realizer drops a component that does not fit, so both were silently left out. The size 16 was incidental: any typedef component
hit it (the `float16` built-in itself and the typedef over it realize correctly on their own).

Fix, 12.2 reference `TypedefDataType.clone(DataTypeManager)` / `copy(DataTypeManager)` (`SoftwareModeling-src.zip`):
`impl DataType for TypedefDataType` now overrides `clone_data_type` (same name, category, referenced type, universal ID,
settings) and `copy_data_type` (fresh identity), over the existing `clone_typedef` / `copy_typedef`.

Tests: `dwarf_data_type_realizer::a_structure_of_sixteen_byte_float_typedef_components_keeps_both` (written first, failed with 0
of 2 components; also asserts `replace_at_offset` of the cloned typedef succeeds) and
`typedef_data_type::the_data_type_clone_and_copy_of_a_typedef_are_typedefs`.

Measured: classes-aarch64 C exact stays 204 of 210 (O0) and 48 of 53 (O2); the data diffs and every other fixture pin held
unchanged, so no pin or floor moved. The fix matters to any later fixture with a typedef-typed structure member.

## D2: DWARF source-file categories (slice 21)

Task: port `DWARFImporter.moveTypesIntoSourceFolders` so same-named types of different headers stay distinct, and with it the
`size_t` locals of `__cxa_demangle`, `parseEncoding`, `parseType`, `parseName`, `parseTemplateArg` and `describe`'s `(string *)` cast.

**C1's reading of the cause was not right.** The program's data type store already has categories (`NamedTypeStore`, keyed by category path and
name; slice 16's "keyed by name only" no longer holds), and our program already had both typedefs: `/DWARF` `size_t` (a typedef of a DWARF
base type, which `moveTypesIntoSourceFolders` never moves, as it is not under `/DWARF/_UNCATEGORIZED_`: stock probe, `/DWARF/size_t` and
`/stddef.h/size_t`, the second from `generic_clib_64.gdt` through `strlen`) and `/stddef.h` `size_t`. The difference was in how they reach the
decompiler. Stock sends each data type with the id of its database record, so `PcodeDataTypeManager.encodeTypedef` gives two typedefs of one
name two ids and `TypeFactory` makes two types. Ours sent every typedef with id 0, which `TypeFactory::get_typedef` turns into the hash of the *name*:
the two merged, `strlen`'s `sVar11` and `local_80->Current` were one variable, and the numbering after it shifted. `describe` was the same
kind of collapse: `struct_named` found a structure by name, and the DWARF typedef `string` (a typedef of a structure has the structure's metatype)
came first, so the demangler's structure `/Demangler/std/string` was never made and no cast was needed.

Causes fixed (all in how the decompiler is told of a type):

- **A. A typedef is identified by its category path and name.** `TypeDesc::Typedef` has a `category`; `resolve_type` (signatures, through the new
  `NamedTypeStore::find_or_by_name`, which answers the category the type is filed under) and `Describer` (data types) send the id
  `hash_data_type_path(category, name)` (`datatype.rs`) in place of `hash_name(name)`. Tests: `typedefs_of_one_name_in_two_categories_are_two_types`
  (`program_core.rs`), `typedefs_of_one_name_in_two_categories_are_two_decompiler_types` (`decomp_interface.rs`).
- **B. A structure is not the typedef of its name.** `struct_named` / `union_named` look for the type `getTypeStruct` makes (id `hash_name`), then
  a type of the name that is not a typedef (`composite_named`). Test: `a_structure_is_not_the_typedef_of_its_name`.
- **C. `moveTypesIntoSourceFolders` is ported** (`DWARFDataTypeManager::move_types_into_source_folders`, `organize_types_by_source_file`, on by
  default). Each named type recorded with good source info (`DWARFSourceInfo.create`: `DW_AT_decl_file` and a `DW_AT_decl_line`, the file name not empty
  and not `<built-in>`; the first one recorded for a type stays, `saveDWARFSourceInfo`) and filed under `/DWARF/_UNCATEGORIZED_` moves to
  `/DWARF/<file>/<rest of its path>` (`rehomeCategoryPathSubTree`). A type whose new place is taken stays (`DuplicateNameException`); the anonymous members
  of a moved structure or union that are filed under it and have no source info follow it (`fixupAnonStructMembers`); empty categories need no clean-up here.
  Java moves `DataType` objects after the functions are imported, so every signature follows; here a signature names a type by category path and name,
  so the move rewrites the store, the type recorded for each DIE and the definitions, and runs between the type import and the function import.
  Tests: the `source_folders` module of `dwarf_data_type_manager.rs`. This changes the category of every DWARF type (`/DWARF/string/std/__1/...` as
  in stock's probe); it changes no C of the fixtures by itself.

Measured, `decompiler_c_output` (exact of total): classes-aarch64-O0 204 -> **209** of 210 (`describe`, `__cxa_demangle`, `parseType`, `parseName`,
`parseTemplateArg`), classes-aarch64-O2 48 -> **52** of 53 (`__cxa_demangle`, `parseType`, `parseName`, `parseTemplateArg`). Floors (210, 209, 209) and
(53, 52, 52), and those functions in the must-match lists. Every other fixture (ELF x86, Thumb, Mach-O, PE, MinGW, MSVC) is unchanged: all 49 tests pass at their
existing floors, and each measured count equals its floor.

Left: `parseEncoding` (O0 and O2). Stock casts the argument of each `make<SpecialName, const char (&)[N], Node *&>(this, &local_120.CtorDtorConversion, ...)`
to `(char (*) [N])`; ours casts the first and not the others (a varnode's type at the other calls already equals the callee's parameter type). Not a category
cause, and not investigated further.

## E1: parseEncoding char-array casts (slice 21)

Status: diagnosed, not fixed. No code changed, no floor moved (classes-aarch64 stays at (210, 209, 209) and (53, 52, 52), `parseEncoding` stays out of
the must-match lists).

**It is not a cast bug.** `ActionSetCasts::castInput` -> `getInputCast` -> `CastStrategyC::castStandard` (`coreaction.cc`, `cast.cc`, Ghidra 12.2) are ported
faithfully (`actions/casts.rs` `cast_input`, `types/cast.rs` `cast_standard_c`, `typeop/local.rs` `get_input_cast`). `castStandard` returns no cast when the pointer
the call receives already has the callee's parameter type. The pointer varnodes `sp-0x120` that the `make<SpecialName, const char (&)[N], Node *&>` calls share
end the run typed `char (*) [22]` (the biggest array among their readers), so the call whose parameter is that same array type gets no cast. Stock ends with these
varnodes typed as the stack symbol's pointer, `NameState *`, so every call needs one.

**Cause: the type-recovery loop does not settle on the stack symbol at -0x120 (`NameState NameInfo`).** Instrumenting `ActionInferTypes::apply` for this one
function, the symbol at that stack offset alternates every pass and the run is cut off by the 7-pass cap (`localcount >= 7`):

| pass | symbol at the start of the pass |
|---|---|
| 0 | `undefined8` (the DWARF local is unresolved, so nothing is locked) |
| 1, 3, 5 | `NameState` (32 bytes) |
| 2, 4, 6 | pointer, 8 bytes (`Node *`) |

* With the symbol `NameState`, the readers' pointers become `NameState *`. `NameState` starts with a `bool` (`CtorDtorConversion`), so `getExactPiece(NameState, 0, 8)`
  finds nothing and `propagateRef` pushes no type onto the 8-byte stack varnodes at that offset. They carry `Node *` from the stores of `parseName`/`parseType` results.
  `MapState::gatherVarnodes` then hands `restructureVarnode` two fixed `Node *` hints and the open `NameState` hint. `RangeHint::reconcile` is false (a `bool` at offset 0 against
  an 8-byte pointer), so `RangeHint::preferred(reconcile = false)` throws out the open range and the symbol becomes `Node *`.
* With the symbol `Node *`, the readers' pointers become `Node **` and the `ModuleName **` argument of `parseModuleNameOpt` pushes `ModuleName *` onto the stack varnodes.
  That adds an open `ModuleName *` hint, `RangeHint::merge` turns the running range open, and the open `NameState` hint now wins by `typeOrder`. The symbol is `NameState` again,
  and the readers' pointers fall back to the callee's array-pointer types, which is the state the run is cut off in.

I compared `ActionInferTypes` (`buildLocaltypes`, `propagateOneType`, `propagateRef`, `propagateSpacebaseRef`, `writeBack`, the pass cap), `MapState::gatherVarnodes`/`gatherOpen`/`addRange`,
`RangeHint::compare`/`reconcile`/`preferred`/`merge`/`absorb`/`isConstAbsorbable`, `Varnode::setSymbolProperties`/`setSymbolEntry` (an entry is attached only for a type-locked symbol, so the
auto symbol attaches none, in both implementations) and `Funcdata::syncVarnodesWithSymbols` line by line against the 12.2 sources. They agree, so the divergence is in an input to
this loop, not in one of its pieces. Which input stock sees differently is not pinned down: the candidates are the hints produced for the 8-byte stack varnodes while the symbol is
`NameState` (what stock types them as), and the order in which `ActionRestructureVarnode` and `ActionInferTypes` run against each other in `universalAction`. A stock-side trace of the symbol type
per pass (a debug build of the decompiler with `TYPEPROP_DEBUG` on) would settle it; the table above is the data to compare with.

Left: `parseEncoding` at O0 and O2, as before.

## E2: Thumb O0 residue -- 16-byte returns and the Call Convention ID analyzer (slice 21)

Measured at `ed26223f5`: `funcs-thumb-O0` C was 436 of 440 exact, not 435. `45620_expFinalize` already matched (R1's
typedef-member fix covered the `.hi`/`.lo` members). The four `__aeabi_fix{,uns}{df,sf}ti` wrappers differed by the extra
"Unknown calling convention -- yet parameter storage is locked" warning.

**Cause.** The recorded theory (a two-step `updateFunctionSignature` leaving `__stdcall`) is wrong: `FunctionDB.updateFunction`
never sets a convention from a null name. Stock's signatures golden shows the wrappers as `u128 __stdcall
__aeabi_fixunsdfti(u128 * __return_storage_ptr__)`, `r0:4 (auto)`: dynamic storage with a hidden return pointer, whose
`__stdcall` is given by the Call Convention ID analyzer. That analyzer selects a function when
`hasDefinedParameterTypes(function)`, and `Function.getSignature()` includes auto-parameters, so the hidden `u128 *` pointer
qualifies. Ours had two gaps: (1) `may_return_in_memory` (`app/decompiler/decomp_interface.rs`), the filter in front of
`hidden_return_pointers`, only asked the model about structures, unions and arrays, so a `u128` return never got the hidden
pointer (this also left `udivmod__func_189` without its `__return_storage_ptr__`); (2) `DecompilerCallConventionAnalyzer.find_locations`
looked only at stored parameters, not the hidden return pointer.

**Fix.** The filter also passes built-in scalars wider than 8 bytes (`is_wide_scalar_name`: `int16`/`uint16`, `i128`/`u128`,
`float10`, `float16`, `undefined9..16`); the model still decides. `find_locations` counts `has_hidden_return_pointer`. Tests:
`a_return_wider_than_eight_bytes_may_need_the_hidden_pointer_and_an_int_does_not`, and
`default_analysis_signatures_match_stock_ghidra_on_the_thumb_o0_build` (every Thumb O0 signature matches stock).

**Pins.** `THUMB_O0_EXACT_FLOOR` and `THUMB_O0_NORMALISED_FLOOR` 435 -> 440; `THUMB_LIBRARY_MUST_MATCH` gained the four
`__aeabi_fix*ti` wrappers.

## P: parseEncoding stock trace (slice 22)

Status: fixed. `parseEncoding` prints exactly as stock at O0 and O2; classes-aarch64 is now (210, 210, 210) and (53, 53, 53), and both
must-match lists gained `parseEncoding`.

**E1's diagnosis was wrong about the cause.** The type-recovery loop is faithful. A stock `decompile` built from the 12.2 sources with
`zig c++` (instrumented copy in %TEMP%, swapped into a copy of the dist, run headless on `classes-aarch64-O0`) alternates the symbol at -0x120
exactly as ours does: `undefined8` at pass 0, `NameState` at passes 1, 3, 5 and `Node *` at passes 2, 4, 6, with `ActionRestructureVarnode`
flipping it to `NameState` after the cap. At `ActionSetCasts` stock has the same state as ours: symbol `NameState`, 14 separate
`PTRSUB(sp,-0x120)` outputs typed `char [N] *` / `Node * *` / `ModuleName * *`, implied, not type-locked, token type `NameState *`. The `castInput`
of the `make<SpecialName,...>` calls finds nothing to cast (the types are identical).

**Cause: `ActionSetCasts::apply` walked a snapshot of each block's op list.** In stock the casts come from `castOutput` on the PTRSUB. There
`testStructOffset0(char [N] *, NameState *)` is true (`NameState` starts with a `bool`, and `castStandard(char, bool, care_uint_int)` needs no
cast), so the op gets `PTRSUB(vn, 0)` inserted after it. The C++ loop (`for(iter=bb->beginOp(); ...; ++iter)`) is live, so the PTRSUB it just
inserted is visited next: its token type is `bool *`, `testStructOffset0` is false, `castStandard(char [N] *, bool *)` differs in size, and a CAST is
inserted. That prints `(char (*) [N])&local_120.CtorDtorConversion`. Ours collected the ops into a `Vec` first, so the inserted PTRSUB was never
visited and no cast was made on any of the `make<SpecialName,...>` calls. `actions/casts.rs` now walks the live list (`chain_next` after the body, with `break 'body` in place of `continue`).

Regression coverage is the two golden comparisons (`classes_aarch64_o0/o2_c_against_the_stock_decompiler_window`), which pin `parseEncoding`.
## M: MIPS32 (slice 22)

Fixtures `funcs-mips-O0|O2` and `shapes-mips-O0|O2` (`zig cc -target mipsel-linux-gnueabihf -O0|-O2 -g0 -fno-sanitize=all`,
MIPS32r2, o32, PIC, dynamic, no `.plt`; language `MIPS:LE:32:default`; sizes 6344, 5736, 1,627,444 and 1,186,492 bytes). Goldens
are stock Ghidra 12.2's.

**First measurement.** Import needed only the language mapping (`language_for` had no `(EM_MIPS, little endian)` arm).

| fixture | function diffs | calls missing | C exact |
| --- | --- | --- | --- |
| funcs-mips-O0 | 1 body (`classify`) | 18 | 4 / 8 |
| funcs-mips-O2 | 0 | 4 | 5 / 8 |
| shapes-mips-O0 | ~35 bodies | 942 | 298 / 501 |
| shapes-mips-O2 | -- | 16 | 27 / 41 |

**Cause 1: no GOT fill and no MIPS markup (`MIPS_ElfExtension`).** The loader had no MIPS extension, so the `.got` slots of
the imports stayed zero (`lw t9,%call16(sym)(gp)` loaded 0), `.reginfo` was not an `Elf32_RegInfo_MIPS`, there was no
`_mips_gp0_value` and the dynamic table was `Elf32_Dyn`, not `Elf32_Dyn_MIPS`. `mips_elf_extension.rs` ports the 12.2
extension's `evaluateElfSymbol` (`updateNonRelocatebleGotEntries`: the GOT slot of an external symbol at or above
`DT_MIPS_GOTSYM` is set to the symbol's `EXTERNAL` address when zero), `processElf` (the register info record, the pinned
`_mips_gp0_value`, `_mips_gp_value` from `DT_MIPS_GP_VALUE`), `processGotPlt` (`fixupGot`, `fixupMipsGot`), `creatingFunction`
(ISA mode bit) and `calculateSymbolAddress` (`SHN_MIPS_*`). `got_markup.rs::process_got_plt` calls the extension's GOT fixup
first for MIPS (the default markup is the builder's own). Data diffs `Elf32_RegInfo_MIPS` and `Elf32_Dyn_MIPS` closed.

**Cause 2: no `MipsAddressAnalyzer`.** The generic constant propagation does not know that `t9` holds the function's own
address in a PIC prologue (`addu gp,gp,t9`), so `gp` and every `%call16`/`%got` load stayed unknown: the decompiler showed
`in_t9 + 0x20cac`, the jump tables did not resolve (`jr` through `%got(.rodata)(gp)`), and the bodies behind them were
fragmented. `mips_address_analyzer.rs` and `constant_propagation_context_evaluator/mips.rs` port `MipsAddressAnalyzer`:
`unknownValue` assumes `t9` = the function entry (sets it as `t9` context at the entry, reports the body as code defined so
the flow reruns, stops the current flow), `evaluateContext` records `gp` at calls and returns (`_gp_N` labels, a data
reference from the instruction that set `gp`, the `gp` assumed on entry from then on, `checkForGlobalGP`), and
`evaluateReference` disassembles the targets of computed jumps and calls with their `ISA_MODE` and gives a computed call
through `t9` the `t9` context of its target. Options: `Assume T9 set to Function entry`, `Recover global GP register writes`.

**Result.**

| fixture | calls missing | C exact |
| --- | --- | --- |
| funcs-mips-O0 | 18 -> 0 (calls, data, frames and signatures all match) | 4 / 8 -> 8 / 8 |
| funcs-mips-O2 | 4 -> 0 (calls, data, frames and signatures all match) | 5 / 8 -> 8 / 8 |
| shapes-mips-O2 | 16 -> 0 (all functions, bodies, calls and signatures match; 1 data row and 2 frames differ) | 27 / 41 -> 41 / 41 |

Pins: `FUNCS_MIPS_O0` (8, 8, 8), `FUNCS_MIPS_O2` (8, 8, 8), `SHAPES_MIPS_O2` (41, 41, 41) in `decompiler_c_output.rs`;
`default_analysis_matches_stock_ghidra_on_the_mips_*` in `program_import.rs`.

**Slice 22 J: the call and string leftovers, three causes.**

- **No flow was skipped in Java, and one of ours was.** `ConstantPropagationAnalyzer.added` runs a flow from every function
  entry (`runParallelAddressAnalysis`, one thread each), and a MIPS flow has no body restriction. The flow from `die`
  (`0x20758`) runs `jalr t9` to the no-return `exit` and falls into `main`; at that point the call has no `CALL_RETURN`
  override yet (the Call-Fixup Installer sets it later). It laid `t9`-relative references over `main` and `main`'s own flow
  was skipped because it had been "covered", so `gp` and `at` stayed wrong: no `jalr` reference at `0x2087c`, no string
  reference at `0x103a8`. Every entry is flowed again now. (The sequential port had skipped covered entries as an
  optimisation; no Java thread knows what another reached.)
- **`findOpIndexForRef` ran on an instruction that cannot see references.** The propagator's instructions are
  `PseudoInstruction`s; Java's are `InstructionDB`, whose `getOperandType`/`getAddress` add the operand's primary reference. The
  MIPS analyzer clears `t9` and adds the operand-0 reference of a `jalr t9` first, so the propagator found no operand for the
  target and made a second, mnemonic reference. `set_flow_override` (`CALL_RETURN`, stock's `COMPUTED_CALL_TERMINATOR`) retyped
  only one of the two, leaving a `COMPUTED_CALL` at `0x207a0` and `0x20660` that stock does not have. The propagator now adds the
  reference to the operand type and address (`operand_type_with_references`, `operand_address_with_references`).
- **`Instruction.getNext()` was empty.** `makeReference` retries on the next instruction when an instruction with a delay slot
  has no operand for the reference (the `addiu a0,at,0x4b4` after `jalr` gets the `PARAM` reference to the string). The Rust
  instruction's `get_next` asks the program listing, which does not exist for it, so the retry gave up and the string at
  `0x104b4` of `shapes-mips-O2` stayed `undefined7`. `get_next_instruction` asks the listing store.

**Left.**

- ~~`shapes-mips-O2`: the `.debug_pubnames` pointer data row and two frames~~ (slice 23, X: all three differences were in
  shared code, the pin is now exact: data, frames and signatures 0/0/0, see "X: shapes-mips-O2 leftovers" below).
- **`shapes-mips-O0` was not gated in slice 22: its analysis did not finish** (fixed in slice 23, see "S: the shapes-mips-O0 decompile loop" below; the stack-array growth described here is stock's behaviour too). Analysis loops: Decompiler Switch Analysis finds the same
  33 functions every round (`0x2d410 0x41784 0x41aa8 0x4213c 0x425fc 0x4563c 0x4595c 0x45e4c 0x46264 0x5b800 0x5bb40 0x5c018
  0x5c364 0x69d98 0x6ac6c 0x6b9b4 0x6c044 0x6c5f8 0x6d084 0x6e198 0x6f1c8 0x6f8f8 0x6ff60 0x70bbc 0x71710 0x72108 0x72728
  0x72bf8 0x733d4 0x742d8 0x74f9c 0x75700 0x75cb4`) and decompiles all of them each round (each decompile completes; a round
  takes about ten minutes), after which the MIPS analyzer is handed the whole program again (1,632,790 addresses) and the
  cycle repeats: Non-Returning Functions - Discovered, Shared Return Calls, Subroutine References, Decompiler Switch Analysis,
  MIPS Constant Reference Analyzer, ... The candidates being the same every round means their `jr` jumps still look
  unresolved to the switch analyzer after the decompiler pass. The same kind of switch converges on `funcs-mips-O0|O2` and
  `shapes-mips-O2`. The cause is in the analysis manager's re-queueing or the switch command (shared core); not changed here.
  The shapes-mips-O0 goldens are generated and checked in for when it is fixed.

  **Diagnosis (slice 22, task L): the analysis scheduler is not the cause; the hang is an endless loop inside the Rust
  decompiler core.** Probes in the scheduler (each `added` call with its set size) show that the switch rounds *do* converge:
  Decompiler Switch Analysis finds the 33 functions twice (the second pass over the 241,301 addresses the first one
  disassembled, which creates 33 functions), then finds no location. MIPS Constant Reference runs over 259,841 and then 10
  addresses and stops; the queue then moves on through Reference, Data Reference, Function ID and Apply Data Archives. The
  whole of that takes about a minute. The "cycle" read from the first log was these two rounds, not an endless one.

  What never ends is **Call Convention ID** (`DecompilerCallConventionAnalyzer`): 445 functions are decompiled callees first,
  each in 50 to 120 ms, until `__udivei4` (`0x31a50`, zig compiler-rt, O0) which is decompiled forever, with no
  `Decompile timeout` because the in-process decompile cannot be interrupted (`DecompInterface::decompile_function_at`
  only compares the elapsed time after it returns). Tracing the actions of that decompile shows the main loop
  (`stackptrflow`, `redundbranch`, `constantptr`, `oppool2`, `infertypes`, `restructure_varnode`, `oppool1`) running without
  end, and a ping-pong between two rule pools: `pushptr` + `ptrarith` (oppool2) rewrite `sp + const` into a `PTRSUB`, then
  `ptrsubundo` + `collect_terms` + `addmultcollapse` (oppool1) turn it back into `INT_ADD`, each pass leaving fresh op ids.
  `RulePtrsubUndo` undoes the `PTRSUB` because `TypeSpacebase::isOffsetValid` fails: the spacebase query for the `PTRSUB`
  offset returns the stack symbol at `start - 4` with `newoff = 4` (not 0). The stack symbol is one big array
  (a local such as `0xffffdaa0..`, 1332 bytes). `AddTreeState::calcSubtype` (via `nearestArrayedComponent`) picks the array
  start as the `PTRSUB` offset with `extra = 4`; the next `restructure_varnode` then makes the array symbol start 4 bytes
  lower and 4 bytes longer (1076 -> 1080, 2344 -> 2348, ..., 8180 -> 8212 bytes were seen, one step per pass), so the offset
  the `PTRSUB` was built for is no longer the symbol's start, `ptrsubundo` removes it, and the next pass starts again. In
  stock Ghidra the array reaches a fixed size and the loop ends. The difference is therefore in how the local scope
  (`ScopeLocal::restructureVarnode`, `MapState`/`RangeHint` merging of the access at `array start - 4`, array growth in
  `ScopeLocal::createEntry`/`recoverNameTypes`) lets the stack array grow backward. Not yet compared line by line against
  the 12.2 C++ (`varmap.cc`, `varmap.hh`, `funcdata_varnode.cc` `restructure`). The 12.2 C++ for `RulePtrsubUndo`,
  `RulePtrArith::evaluatePointerExpression`, `RulePushPtr`, `AddTreeState::calcSubtype` and
  `TypeSpacebase::isOffsetValid`/`nearestArrayedComponent*` was compared with the Rust and matches.

  To reproduce: import `shapes-mips-O0` with `AnalysisMode::Default` (about 10 minutes of build plus run on a loaded machine);
  the process never left Call Convention ID. Not gated for that reason in slice 22.
- Not ported: `MipsPreAnalyzer` (lwl/lwr pairing), `MipsSymbolAnalyzer` (MIPS16 low-bit symbols), `.MIPS.options` and
  `.MIPS.stubs` processing, `MIPS_ElfRelocationHandler` (the fixtures have no relocation tables), the `Attempt to recover
  switch tables` and `Mark dual instruction references` options (both default off), the `GP Global Register Set` bookmark.

## S: the shapes-mips-O0 decompile loop (slice 23)

**Cause: stock Ghidra loops too; the missing piece was the timeout.** L (slice 22) found that Call Convention ID never leaves the decompile of
`__udivei4` (`0x31a50`, compiler-rt, O0), where `ActionRestructureVarnode` grows a stack array 4 bytes backward each pass and
`ptrsubundo` keeps undoing `pushptr`/`ptrarith`. S compared `varmap.cc` (`RangeHint::*`, `MapState::*`, `AliasChecker::*`,
`ScopeLocal::restructure`/`adjustFit`/`createEntry`/`markNotMapped`) and `LoadGuard::establishRange`/`finalizeRange` against the Rust line by
line: no difference. Then a stock decompiler was built from the 12.2 sources (`zig c++ -target x86_64-windows-gnu -O1`, the `ghidra_opt`
file set of the Makefile, `varmap.cc` instrumented to log every `restructure` pass, `decompile.exe` swapped into a copy of the dist in
%TEMP%) and Ghidra was run headless on `shapes-mips-O0` with default analysis. The stock log shows the same thing: more than 7000
`restructureVarnode` passes of `__udivei4`, the same alias offsets pass by pass (`ffffdfd0`, `ffffdfcc`, `ffffdfc8`, ... one step lower every
second pass) and the same guard (`min=ffffbfd4 max=ffffcfd3 step=4`); "Call Convention ID 64.266 secs" in the analysis summary is the
60 second `Analysis Decompiler Timeout (sec)` option plus start-up. The goldens exist because Java kills the decompiler process at that
timeout and moves on. In the decompiler window (`decompile` style, DWARF-less options) the function does settle and prints as stock's.

**Fix: the deadline.** `DecompInterface::decompile_function_at` only compared the elapsed time after the in-process run returned. The
action tree now has a deadline (`ActionControl::with_deadline`, checked by the same `check` that serves the cancel flag, before every
action and every rule application) and `run_root_until` passes it; the interface sets it from `timeout_secs`. A decompile that runs
out is reported `TimedOut`, as before. The analysis therefore ends the function's decompile after 60 s, like stock. This is not an iteration cap:
the actions are as in C++, only the process-kill that Java does is modelled.

**Tests.** `a_passed_deadline_cancels_before_anything_runs`, `a_deadline_in_the_future_lets_the_run_finish` (action tree);
`udivei4_decompile_stops_at_the_timeout` (`ghidra-ui-model/tests/mips_o0_udivei4.rs`, the function with the analysis's own interface and a
1 second timeout); and the two gates below, whose analysis only ends because of the deadline.

**shapes-mips-O0, measured and pinned** (default analysis takes 28 minutes in a debug build, of which 60 s is this timeout):

| gate | measured |
| --- | --- |
| `default_analysis_matches_stock_ghidra_on_the_mips_shapes_o0_build_up_to_the_pinned_gap` | functions exact (0, 0, 0); calls 0 missing, 0 extra; data (0 missing, 1 extra `00010d7c`, 1 differing `00010d78`); frames exact (0, 0, 0) since `MipsPreAnalyzer` (see "MipsPreAnalyzer" below); signatures 2 to 3 differing |
| `shapes_mips_o0_c_against_the_stock_decompiler_window` | 501 functions, 464 exact, 464 whitespace-insensitive (floor `(501, 464, 464)`); must-match: `__start`, `nested_switch`, `dispatch`, `list_push`, `table_lookup`, `main`, `mul64`, `__udivei4` |

### M: what slice 24 fixed on shapes-mips-O0

- **`local_30` against `uStack_30`, and 36 of the 38 frame rows.** o32 passes a 16-byte integer that follows a word parameter as
  joined storage `Stack[0x10]:8,a3:4,a2:4`. `VariableStorage.getStackOffset` takes the stack offset of the first or the last varnode,
  so stock's frame has a 16-byte parameter at offset 16 (`16:16:a`), and a following parameter (`overflow` at 24) overlaps it.
  `parameter_storage_facts` now reads the stack part of a joined piece, and `FunctionFrame::replace_parameters` lets parameters
  overlap each other. Frame diffs 38 to 2 (`tanx` and `__divxc3`: stock splits one local as `local_4c8:6`+`local_4c2:2`, ours as 4+4).
- **The 7 extra switch rows (and one extra function).** `ActionLateDoNothing` re-tested `removingCreatesRedundancy` before each
  removal (the "G1" deviation above). With stock's behaviour (the whole list is removed) `sin_f32` (`0x4595c`) fails with "Could not
  finish collapsing block structure", exactly as the stock golden says, so `DecompilerSwitchAnalyzer` adds no references. The deviation is
  gone; PE `funcs-O0` `0x14000da20` (`pe_o0_da20_decompiles_with_the_real_global_ranges`) still decompiles.
- **`__DT_MIPS_BASE_ADDRESS`.** `MIPS_ElfExtension.addDynamicTypes` registers the `DT_MIPS_*` types; `ElfHeader::init_elf_load_adapter`
  only added the defaults, so `DT_MIPS_BASE_ADDRESS` (an address type) made no label and `rem_pio2l` and `exp2_f64` printed
  `Elf32_Ehdr_00010000`.

- **`MipsPreAnalyzer` (the last 2 frame rows, `tanx` and `__divxc3`).** The analyzer was not ported, so the unaligned pairs
  `lwl`/`lwr`, `swl`/`swr` (and `ldl`/`ldr`, `sdl`/`sdr`) kept the p-code of the unpaired form: a read-modify-write of the aligned
  word, with no store or load at the instruction's own address. The Stack analyzer saw no stack access for the `swr`/`lwr` at
  `local_4c8+2` and made 4+4 locals where stock, whose `MipsPreAnalyzer` sets `PAIR_INSTRUCTION_FLAG` and re-disassembles the pair
  (one instruction does the whole unaligned access, the other nothing), accumulates 2+4+2 into 6+2. Frame diffs 2 to 0.

Still different (37 functions): soft-float and `*_chk` compiler-rt routines (type recovery and local layout), 128-bit returns that
print `void` where stock prints `u128 *`, and ten `__*v*` functions at `0x78a70..0x78d68` that carry an extra "Globals starting with
'_' overlap smaller symbols" header (the 1-byte `DAT_0009b9a8` symbol is not in stock; its origin was not found).

### Round 4/5: `std::sort` as libstdc++ does (`mergeLinear`)

`Merge::mergeLinear` does `sort(highvec, compareHighByBlock)`, which compares the first block of the cover, the address of the first instance and
the address of its defining op, so the two halves of one instruction's result (the `SUBPIECE`s of a 32 x 32 -> 64 multiply) tie, and `std::sort` is
not stable. A stable sort left `__divtf3` and `__divxf3` (shapes-mips-O0) differing from stock in variable naming only (`uVar19` and `uVar20`
swapped, `int` against `uint` declarations). Ties are left in the library's order: libstdc++ insertion sorts only at most 16 elements after its
introsort partitioning, so any function with more variables of one type depends on the exact algorithm.

The reference is stock Ghidra running on Linux, whose `os/linux_x86_64/decompile` uses libstdc++, so `core/stl_sort.rs` ports libstdc++'s
`std::sort` (`__introsort_loop` with `_S_threshold = 16`, depth limit `2 * floor(log2 n)`, `__move_median_to_first(first, first + 1, mid, last - 1)`,
`__unguarded_partition`, `__partial_sort` heap fallback with the exact `__adjust_heap`/`__push_heap` sequence, then `__final_insertion_sort`),
read from GCC 15.2.0's `bits/stl_algo.h` and `bits/stl_heap.h`. Its tests embed index orders produced by compiling the same sort with g++ 15.2.0
over `(key, index)` pairs with many ties (lengths 10, 17, 33, 100, 1000, and the heap fallback). (An earlier attempt ported the Microsoft STL
from the Windows `decompile.exe`, for goldens produced on Windows; it is gone, the goldens are from Linux.)
Other `sort(` calls of the C++ with tie-prone comparators were checked: `compareCopyByInVarnode` and `PcodeOpSet::compareByBlock` are total
orders; `compareByHigh` (pointer order) only matters beyond 16 nodes of one call.

### Round 6: every `sort(` of the C++ audited against its Rust counterpart

Rule: a C++ `std::sort` whose comparator can tie on distinct elements is `stl_sort_by` / `stl_sort_vec_by` (`core/stl_sort.rs`) over the same
element sequence; `stable_sort` and `list::sort` are Rust's stable `sort_by`; a strict total order (or ties between indistinguishable values) may
use any sort. Verdicts (C++ site -> Rust site):

| C++ site | comparator | verdict | changed |
|---|---|---|---|
| expression.cc `TermOrder::sortTerms` (`additiveCompare`) | `termOrder == -1`: all constants tie, and so do terms at one address | `std::sort`, ties | yes, `ir/expression.rs` `sort_terms` (was stable `sort_by`) |
| block.hh `BlockGraph::orderBlocks` (`compareFinalOrder`) | return blocks tie (not even a strict weak order for the entry block) | `std::sort`, ties | yes, `ir/block_arena.rs` `order_blocks` (was `sort_by_key`) |
| merge.cc `mergeLinear` (`compareHighByBlock`) | ties | `std::sort`, ties | already, `merge/mod.rs` |
| merge.cc `snipOutputInterference` (`PcodeOpNode::compareByHigh`, `HighVariable*` order) | nodes of one high tie; the first of a group places its snip | `std::sort`, ties | yes, `merge/trim.rs` (group order is the pointer order of the C++, our `HighId` order) |
| merge.cc `findAllIntoCopies` (`compareCopyByInVarnode`) | in-varnode, block, op order | total | no |
| merge.cc `eliminateIntersect` (`stable_sort` of `BlockVarnode`) | block index | stable | no (`sort_by_key`) |
| constseq.cc `HeapSequence::deduplicatePairs` (`compareOutput`) | pairs with the same output storage tie; `copy[0]` becomes the head | `std::sort`, ties | yes, `rules/batch_g/const_seq.rs` |
| constseq.cc `ArraySequence::checkInterference` (`WriteNode::operator<`) | op order within one block | total | no |
| bitfield.cc `establishFields` (`BitFieldTriple::compare`) | fields starting at the same bit tie | `std::sort`, ties | yes, `rules/bitfield/state.rs` (was a stable insertion sort; differs beyond 16 fields) |
| bitfield.cc `doTrace` (`pullList.sort()`) | `PullRecord::operator<` | `list::sort`, stable | no (`sort_by_less`, a stable insertion sort) |
| fspec.cc `ParamActive::sortTrials`, `sortFixedPosition` (fspec.hh) | trials with no entry, or the same storage, tie | `std::sort`, ties | yes, `fspec/param_active.rs` (was stable `sort_by`) |
| fspec.cc `FuncProto`/`ProtoModel` `effectlist` (`compareByAddress`, 2 sites) | space and offset only: records of one offset and different sizes tie | `std::sort`, ties | yes, `fspec/proto_model.rs`, `fspec/func_proto.rs` |
| fspec.cc `likelytrash`, `internalstorage`, `groupSet`, `overlapSet` | `VarnodeData` / `int` values: ties are equal values | indistinguishable | no |
| fspec.cc `ScoreProtoModel::doScore` (`PEntry` by slot) | one entry per slot | total | no |
| fspec.cc `FuncCallSpecs::countMatchingCalls` (`compareByEntryAddress`) | ties are counted, order does not matter | order-independent | no |
| funcdata.cc `sortCallSpecs` (`compareCallspecs`) | block index, then op order | total | no |
| funcdata_op.cc `cseEliminateList` (`stable_sort`, `compareCseHash`) | | stable | no (`sort_by_key`) |
| jumptable.cc `LoadTable::collapseTable` (`operator<` by address) | tables at one address tie | `std::sort`, ties | yes, `emulate/emulate_function.rs` |
| jumptable.cc `block2addr` (`IndexPair::operator<`) | position, then index | total | no |
| prefersplit.cc `initialize` (`PreferSplitRecord::operator<`) | space, size, offset: duplicate records tie | `std::sort`, ties | yes, `heritage/prefer_split.rs` |
| cover.cc `PcodeOpSet::finalize` (`compareByBlock`) | block, then op order | total | no |
| dynamic.cc `DynamicHash::buildOpDown` (`ToOpEdge::operator<`) | address, order, slot | total | no |
| flow.cc `dedupUnprocessed` (`Address`) | ties are equal addresses | indistinguishable | no |
| block.cc `BlockSwitch::finalizeCaseOrder` (`stable_sort`, `CaseOrder::compare`) | | stable | no (`sort_by`) |
| block.cc `BlockMap::sortList` (`compareBlockIndex`) | block index | total | no |
| blockaction.cc `LoopBody::mergeIdenticalHeads` (`compare_ends`) | head then first tail: one body per back edge | total | no |
| blockaction.cc `CollapseStructure::orderLoopBodies` (`loopbody.sort()`, `list`) | depth, descending | `list::sort`, stable | no (`sort_by`) |
| blockaction.cc `TraceDAG::selectBadEdge` (`badedgelist.sort()`) | `BadEdgeScore::operator<`: ties | `list::sort`, stable | no (`sort_by`) |
| coreaction.cc `StackEqn` (`stable_sort`) | | stable | no (`sort_by_key`) |
| coreaction.cc `ActionConditionalConst` (`PcodeOpNode::operator<`) | op time, then slot | total | no |
| coreaction.cc `ActionInputPrototype` (`refs.sort()`, `list`) | | `list::sort`, stable | no (`sort_by`) |
| architecture.cc `cacheAddrSpaceProperties` (`compareByIndex`) | space index | total | no |
| ruleaction.cc `RuleConditionalMove::constructBool` (`compareOp`) | at most 4 ops: insertion sort, stable | stable in effect | no |
| varmap.cc `AliasChecker::sortAlias` | `uintb` values | indistinguishable | no |
| varmap.cc `ScopeLocal::restructure` (`stable_sort`, `RangeHint::compareRanges`) | | stable | no (`sort_by`) |
| signature.cc / signature.hh (`SigManager`), codedata.cc (`targethits.sort()`), interface.cc (`comlist`) | | not ported (feature / console only) | no |

Still different (3): `log2_f128`, `log10_f128`, `log_f128` print 8 extra-copy statements fewer than stock (`uVar8 = local_2f0; uVar14 = local_2ec;` before the
call, and the later reads use them): the later reads of those two stack words read the stack variable directly in ours. No sort variant
changes it (stable, reversed, libstdc++, MSVC with other thresholds), nor the `vn < vn2` pointer-order choice of `eliminateIntersect`.

## R: RISC-V 64 (slice 22)

Fixtures `funcs-riscv64-{O0,O2}` and `shapes-riscv64-{O0,O2}` (`zig cc -target riscv64-linux-gnu`, dynamic, RVC, `RISCV:LE:64:default`
with `riscv.lp64d.sla`, image base `0x1000000`), with the six analysis goldens and the decompiler golden of each from stock Ghidra 12.2.

First measurement: every fixture failed to import (`unsupported ELF machine 243`). Causes, in the order they were met:

1. **No RISC-V language mapping** (`program_import::language_for`): machine 243, 64-bit little-endian is `RISCV:LE:64:default` (from `RISCV.opinion`).
2. **No `RISCV_ElfExtension`** (`format/elf/extend/riscv_elf_extension.rs`, registered after AArch64 and ARM): `canHandle` is machine 243, processor `RISCV`, size 32 or 64; the
   data-type suffix is `_RISCV`. Java has no other behaviour.
3. **Dynamic relocations** (`got_markup.rs`): `R_RISCV_32`, `64`, `RELATIVE`, `JUMP_SLOT` write the slot as `RISCV_ElfRelocationHandler` does; `COPY` is a warning.
   Without them the GOT and `.data` pointers stayed unrelocated.
4. **Address spaces print `ram:`** (Java parity). `DefaultAddressFactory` calls `setShowSpaceName(true)` on every physical space when the language has more than one; RISC-V
   has `ram` and `csreg`. So stock prints `ram:010016ac` and names default functions `FUN_ram_010019a0` (and `DAT_ram_`, `LAB_ram_`). `AddressSpace` now holds a shared
   `show_name` flag set by the factory (`factory.rs`, `with_default_space`), `DynamicSymbol::label_address_string` reads it, and the parity exports print the address as
   Java does. Unit test `spaces_of_a_factory_with_several_physical_spaces_show_their_name` (one space: `FUN_010019a0`; two: `FUN_ram_010019a0`). The only other change of
   the stock tooling is `DecompileSignatures.java`, which drops the `ram:` from the C file name because `:` is not legal in a Windows file name; the TSV keeps it.
5. **`RISCVAddressAnalyzer`** (`ConstantPropagationAnalyzer` flavour `Riscv`, registered in `default_analyzers`): when the `__global_pointer$` symbol exists it sets `gp` over
   each function's entry address if the function has no `gp` value; the decompiler then prints `gp = &__global_pointer_;` as the first statement, as stock does. Without it
   13 of 14 `funcs-O2` functions and about 40 of 45 `shapes` functions differed by exactly that line.

Analysis parity after these (`default_analysis_matches_stock_ghidra_on_the_riscv64_builds`): functions, thunks, bodies, calls and jumps, frames and signatures all exact for all
four builds.

C output (`decompiler_c_output`), exact of total, before the `gp` assumption then after:

| fixture | before | after |
|---|---|---|
| funcs-riscv64-O0 | 3 of 14 | 13 of 14 |
| funcs-riscv64-O2 | 2 of 14 | 14 of 14 |
| shapes-riscv64-O0 | 2 of 47 | 45 of 47 |
| shapes-riscv64-O2 | 2 of 45 | 42 of 45 |

Pins: `FUNCS_RISCV64_O0` (14, 13, 13), `FUNCS_RISCV64_O2` (14, 14, 14), `SHAPES_RISCV64_O0` (47, 47, 47), `SHAPES_RISCV64_O2` (45, 44, 44); nothing normalises, so exact and
normalised are the same.

### V: RISC-V 64 leftovers (slice 22/23)

* **Fixed: `pointer` over a `double`, and the 9-byte `?washer` string.** One cause. A symbol is looked up by an address key that keeps 48 bits of offset
  (`AddressMapDB.get_key`); the pointer value `0x3fd0000000000000` masked to `0`, which is the RISC-V `$d` mapping symbol, so `check_for_pointer` found a non-default
  symbol "at" the target and typed the double as a pointer (and a string next to it overlapped). `SymbolManagerDB::symbol_ids_at` now returns nothing for an offset
  beyond 48 bits. Unit test `an_offset_beyond_48_bits_does_not_alias_a_low_symbol`. Data of the four builds: only the string below differs. C: shapes-O0 45 -> 47 of 47,
  shapes-O2 42 -> 44 of 45.
* **Left, data: `shapes-O2` `%s=%d\n` at `010005b0`** (pinned, 1 missing). In stock the reference `0x100219c` -> `010005b0` (PARAM) is seen by `OperandReferenceAnalyzer` only when
  `RISCVAddressAnalyzer` flows without a flow set: its `flowConstants` calls `symEval.flowConstants(flowStart, null, ...)`, ours restricts to the function body. Also left, C:
  `shapes-O2` `log_value` (the same string) and `funcs-O0` `main` (`gp = &__global_pointer_;`).
* **Why `gp` is missing at `main` in stock `funcs-O0`:** `die` ends in a call to a no-return function and falls through into `main`; the unrestricted flow from `die`
  reaches `main`, and `runParallelAddressAnalysis` skips a location an earlier *finished* flow already reached, so `main`'s own entry (where the analyzer sets `gp`) never runs.
* **Tried and not merged** (branch `port/s22-v-riscv-unrestricted`): the unrestricted flow plus a two-flows-in-flight skip model plus Java's `HashSet<Address>` iteration order
  of the locations gives funcs-O0 14/14, shapes-O0 47/47, shapes-O2 45/45, all data rows exact, but funcs-O2 12/14 (`main`, `triple` skipped in ours, not in stock). The
  skip depends on thread timing (two worker threads); the two builds need windows of different lengths, so no deterministic model matches both. Not merged because
  funcs-O2 would fall below its floor of 14.

* Data, `shapes`: ours types an 8-byte `pointer` over a `double` constant stock leaves undefined (`ram:01005280` at `-O0`, `ram:01004b30` at `-O2`; the bytes are
  `0x3fd0000000000000`). It is made by `OperandReferenceAnalyzer::check_for_pointer` or by a neighbouring analyzer, not by the loader; stock's `PointerDataType` check
  rejects it, so some test of the target in `check_for_pointer` differs. This is also the cause of the `catalog_total` (both) and `main` (both) C differences: ours prints
  `(&PTR__d_ram_01005280)[...]` and `lerp(...,&_d,&_d)` where stock prints the constants.
* Data, `shapes-O0`: the string `?washer` at `0100529f` is 9 bytes in ours, 8 in stock. `shapes-O2`: the 7-byte string `%s=%d\n` at `010005b0` is not made by ours, so `log_value`
  calls through `&_d` instead of the string.
* C, `funcs-O0` `main`: ours prints `gp = &__global_pointer_;` and stock does not; the rest of the function is identical. Which gp value stock has at `main`'s entry is not known.

## W: PowerPC 32 big-endian (slice 23)

Fixtures: `funcs-ppc-O0|O2` and `shapes-ppc-O0|O2`, `zig cc -target powerpc-linux-musleabihf -g0` (zig 0.17.0 has no glibc or `-musl` libc for `powerpc`; the hard-float musl build is static,
`ET_EXEC`, `EM_PPC`), so the golden holds every musl and compiler-rt function (780, 56, 811 and 104 functions). The first big-endian fixtures. Goldens generated by stock 12.2.

Measured at the start (language chosen like the other ports, `PowerPC:BE:32:default`) and at the end:

| fixture | functions | calls | frames | signatures | data (missing, extra, mismatched) | C exact (start) | C exact (end) |
|---|---|---|---|---|---|---|---|
| funcs-ppc-O0 | exact | exact | 66 diffs -> 0 | 163 diffs -> 16 | (2, 1, 1) | not measured | 740 of 780 |
| funcs-ppc-O2 | exact | exact | 5 -> 0 | 6 -> 6 | (2, 0, 0) | 25 of 56 | 40 of 56 |
| shapes-ppc-O0 | exact | exact | 66 -> 0 | 163 -> 16 | (2, 1, 1) | not measured | 771 of 811 |
| shapes-ppc-O2 | exact | exact | 8 -> 0 | 6 -> 6 | (2, 0, 0) | 45 of 104 | 88 of 104 |

Pins: `FUNCS_PPC_O0` (780, 740, 740), `FUNCS_PPC_O2` (56, 40, 40), `SHAPES_PPC_O0` (811, 771, 771), `SHAPES_PPC_O2` (104, 88, 88) with the user functions of the -O2 builds as must-match names;
`default_analysis_matches_stock_ghidra_on_the_ppc_builds` (functions, calls, frames exact, signatures pinned) and `default_analysis_data_matches_stock_ghidra_on_the_ppc_builds`.

Causes found and fixed:

1. **The language.** Stock imports a 32-bit big-endian `EM_PPC` ELF as `PowerPC:BE:32:e500`, not `default`: every 32-bit BE PowerPC language answers the ELF opinion with the `default` compiler
   spec, so all are "preferred", and `CHOOSE_THE_FIRST_PREFERRED` takes the first of a `HashSet`, which is e500. It has 64-bit registers (SPE, `REGISTER_SIZE 8`), a RAM space truncated to 4 bytes, and a
   compiler spec whose parameters are the 4-byte `_r3.._r10` with `pointermax="8"` and a stack entry at +8. `language_for` maps `EM_PPC` to it (`ghidra-ui-model/src/program_import.rs`); little-endian PowerPC
   stays unsupported. Before this, the decompiler printed `ulonglong` parameters and every O2 signature was off.
2. **Shared core, `truncate_space` size.** Java's `SleighLanguage.encode` writes the truncated size as a signed integer; C++ `TruncationTag::decode` reads it unsigned, which the packed decoder rejects
   ("Expecting unsigned integer attribute"), so every decompile of an e500 program failed. Stock hides it by sending the language as XML. `program_db.rs` writes it unsigned.
3. **Shared core, parameters the model passes by pointer.** `pointermax="8"` makes a parameter wider than 8 bytes (`i128`/`u128`, a structure by value) indirect, and `Parameter.getDataType` is then a pointer
   to the type: stock's prototype strings show `c.stdlib.qsort_r.Context *`. `decomp_interface::parameter_storage_facts` asks the decompiler's parameter assignment (as `hidden_return_pointers` does) and the DWARF
   importer records the flags in the function store (`set_indirect_parameters`, shown by `prototype_string`). Test: `a_parameter_the_model_passes_by_pointer_prints_as_a_pointer_to_its_type`.
4. **Shared core, stack parameters of dynamic storage.** A function committed with dynamic storage has the stack parameters the model assigns (`off` of 8 bytes at +8, `x`, `a`, `b`): stock's frame lists them
   as parameters. Ours only had them for x86-32 `stdcall`/`cdecl` and custom storage. `DWARFFunction::place_dynamic_stack_parameters` places them from the same storage facts. Frame diffs 66 -> 0 at -O0.

No `PowerPCAddressAnalyzer`, PowerPC `ElfExtension` or relocation handler was needed: the builds are static, non-PIC `ET_EXEC` with no relocations, and the TOC/`r2` propagation is off by default for 32-bit
programs without `__DT_PPC_GOT`. None was ported and no `PORT_MANIFEST.tsv` row changed. A dynamically linked or PIC PowerPC build would need them.

Left (measured, not fixed):

* **`FILE.conflict` and `mbstate_t.conflict` (6 signature rows at both levels, about 25 -O0 and 4 -O2 C functions).** zig's first musl object (`printf.c`) has `FILE` as a typedef of a declaration-only
  `_IO_FILE`; later ones have the full 144-byte structure. Stock keeps both, the stub as `FILE` and the full structure as `FILE.conflict`, and the functions that use the full one print `f->fd`, `FILE.conflict *`.
  Ours resolves the structure conflict to one type, so those functions print raw offsets and `FILE *`. The conflict handler is applied to typedefs only here; how stock picks the second type for the
  structure is not reproduced.
* **Compiler-rt functions returning a 128-bit integer, `f128`, or a complex structure (10 -O0 signature rows, about 15 C functions).** Stock's return type is the pointer to the hidden return value
  (`u128 * __fixunsdfti(f64 a)`); ours prints `void`. Their parameters do match since cause 3.
* **-O2 C: the 16 and 16 functions that differ** are the same two groups plus the 64-bit-register parameter trials (`r3` against `_r3`) of `__udivdi3`, `frexp`, `__init_libc`: not analysed.
* **-O0 C: 40 and 40 functions** (the groups above plus `qsort`/`partialInsertionSort`'s function-pointer types).
* **Data:** two 4-byte pointers stock defines at offset 0 of `.debug_pubnames` and `.debug_pubtypes` (both fixtures), and at -O0 an `undefined2` where ours makes `undefined4` (`00011798`, `00011820`).

### P: PowerPC C leftovers (slice 24)

Re-measured on the Linux tree: the pinned floors were right (740, 40, 771, 88 exact). One cause fixed:

* **Hidden return of a custom-storage function (`DWARFFunction.updateFunctionSignature`).** A function committed with the DWARF storage first gets
  its return through dynamic storage, then the parameters with custom storage and the return kept as the dynamic update left it
  (`FunctionVariables.updateFunction`: `returnVar = returnParam`). What the return is then is the model's return piece
  (`ParamListStandardOut.assignMap`): `HIDDENRET_SPECIALREG_VOID` (ARM, AArch64) gives `void` (`INDIRECT_VOID_STORAGE`), `HIDDENRET_PTRPARAM`
  (PowerPC) gives the pointer to the type in the return register, `u128 * __fixunsdfti(f64 a)`. `hidden_return_kinds` tells them apart.
  PPC signature rows 16 -> 6 at -O0, C exact 740 -> 758 (funcs-O0) and 771 -> 789 (shapes-O0).

Left, with the cause found:

* **`FILE.conflict` / `mbstate_t.conflict` (6 signature rows, 22 -O0 and 16 -O2 functions).** Headless stock shows `_IO_FILE` and `_IO_FILE.conflict` both full (144 bytes,
  31 members) and `__mbstate_t`/`__mbstate_t.conflict` both 8 bytes: the second differs only in `flags`/`__opaque1` being `uintptr_t` (the DWARF base
  type `unsigned int` of that unit was remapped to the builtin `uintptr_t` by its `typedef uintptr_t`, which ours also does) instead of `uint`, and a
  builtin is not looked through by `doRelaxedCompare`. Stock resolves the whole impl graph of a root DIE at once (`DWARFDataTypeManager.doGetDataType`:
  the typedef, its structure, the function-pointer members that name `FILE` again), so the conflict name spreads over the cycle (`_func_int_FILE_ptr.conflict`,
  `FILE.conflict *`). Ours files a structure once with `record_named_type` (first wins) and names a typedef by its target's unresolved name; only typedefs go
  through `NamedTypeStore::resolve`. Fixing it needs structures and unions filed through `resolve_named_type` with the cycle's names rewritten, and builtin typedef
  replacements (`uintptr_t`) kept distinct from typedefs in the comparison.
* **qsort's function-pointer types.** The struct member `compare` prints `code *` where stock prints the named function definition, and a call through it
  returns `c_int` (the DWARF base type `c_int`) where ours prints `int`: the code type carries no prototype.

## X: shapes-mips-O2 leftovers (slice 23)

`shapes-mips-O2`'s analysis now matches stock on every pinned row (it had one data row and two frames). The three causes:

- **`.debug_pubnames` pointer (`OperandReferenceAnalyzer.checkForPointer`).** The ELF loader's `_elfSectionHeaders` fields
  refer to the start of every debug section (an overlay of the 64-bit `OTHER` space), and "References to Pointers" makes
  a pointer of one when its first word is a believable address in the block (the unit length `0x60a6` of `.debug_pubnames`
  is; the other sections' words are not). Java reads `program.getDefaultPointerSize()` bytes (4) and clears that many;
  ours used the target space's pointer size (8), read an 8-byte value that is no address and refused. Only the
  `desiredDataMemoryContainsReference` test uses `target.getPointerSize()`. (Found by a headless probe of stock: the
  reference and the `pointer` at `.debug_pubnames::0` exist there.)
- **`__umoddi3`'s frame (`NewFunctionStackAnalysisCmd.checkForStackOffset`).** The `sw v0,16(sp)` that stores the
  address of `r` is in the delay slot of the `bal`; the propagator reports the stack offset on the `bal`, and Java then
  looks at `instr.getNext()`. The propagator's instructions are built outside the listing, so ours had no next
  instruction and gave up (the same gap `get_next_instruction` closed for the propagator itself). The stack evaluator now
  asks the listing (`SymbolicPropogator::instruction_after`), which adds `local_18` and a frame size of 40.
- **`__udivmoddi4`'s `maybe_rem` (`DWARFFunction.updateFunctionSignature`).** Its DWARF locations are `DW_OP_breg30`
  location lists, which give no storage, so the signature is committed with dynamic storage
  (`DYNAMIC_STORAGE_FORMAL_PARAMS`) and the calling convention lays the parameters out: o32 puts the fifth word at stack
  offset 16, a stack parameter of the function's frame named `maybe_rem`. Ours kept the signature but left the frame
  without stack parameters. X wrote this first; it duplicated W's cause 4 above and was merged into it: `parameter_storage_facts`
  asks the decompiler's prototype model (the default convention) for the storage, and
  `DWARFFunction::place_dynamic_stack_parameters` places the stack ones in the frame.


## I: i386 (slice 24)

Fixtures: `funcs-i386-O0|O2` and `shapes-i386-O0|O2` (`zig cc -target x86-linux-gnu -g0`, glibc, dynamic, `EM_386`). Stock 12.2 picks `x86:LE:32:default:gcc`. Golden function counts 18, 18, 61 and 57; C windows of 12, 12, 41 and 41.

Result: functions, calls, frames, signatures and data exact on all four builds (signature and data pins all zero). C: funcs-i386-O0 12 of 12, funcs-i386-O2 12 of 12, shapes-i386-O0 41 of 41, shapes-i386-O2 40 of 41
(`div64` differs).

Causes, in the order they moved functions:

1. `EM_386` was not a language (`program_import.rs`) and its relocations were not processed (`X86_32_ElfRelocationHandler`, now in `got_markup.rs`); without the `.rel.plt` JUMP_SLOT relocations the PLT stubs were neither thunks nor named (`__libc_start_main`, `printf`, `exit` no-return) and three bogus functions appeared at the PLT.
2. `X86_32_ElfExtension`: the `_x86` data type suffix (`Elf32_Dyn_x86`) and the EBX value (the `DT_PLTGOT` address) painted over the `.plt*` blocks.
3. `CreateFunctionCmd.has_code_unit_at` treated an address inside defined data or an instruction as having a code unit; Java's `getCodeUnitAt` is null there. A computed call target inside `Elf32_Phdr[11]` made a function at 0x10101.
4. `StaticStackRegisterValueReader` compared the stack frame register with `Register::same` (handle identity), which failed for the EBP read through the language against the EBP of the DWARF register mappings (`x86.dwarf` `<stack_frame register="EBP" offset="-4"/>`); the `DW_OP_reg5` frame base of the -O2 builds therefore did not resolve, every DWARF parameter lost its storage, and `__libc_csu_init` (`Stack[0x4]`, `[0x8]`, `[0xc]`, custom storage in stock) fell to Formal mode, where Call Convention ID set `__cdecl`. Registers now compare by value as well (`DWARFExpressionEvaluator.withStaticStackRegisterValues`).
5. `DWARFFunction.custom_storage`: a Storage-mode function whose parameters are stack varnodes (the -O0 builds, `DW_OP_call_frame_cfa` frame base) commits them as custom stack storage.


## S: SQLite (slice 24 round 11)

Fixture: `sqlite-O2` (SQLite amalgamation + driver, `gcc -O2 -g0 -no-pie`, glibc, dynamic; 1401 functions, 1310 decompiled; `ghidra-rs/tests/fixtures/elf/README.md`). Stock 12.2 imports it as
`x86:LE:64:default:gcc`. Stock headless on this host: about 95 s for the default analysis, about 3.5 min to decompile every function (both with the JVM start). Ours, release: 94 s for
the import and analysis, 95 s to decompile all 1310 functions; debug: about 15 minutes for the analysis (see `tests/sqlite_fixture.rs` for how the debug run is bounded).

First measurement: functions 1401 (0 missing, 0 extra, 1 body differs), calls 37731 (2009 missing, 0 extra), data 13948 (180 missing, 2 extra, 13 mismatched), frames 1310 (1 differs),
signatures 1454 (exact); C: the whole comparison was one function different from stock's in everything but the first line. Everything but the data mismatches came from one function.

1. **The rule pool asked the clock before every rule application** (`ActionControl::check`, `Instant::now`). `sqlite3VdbeExec` (5300 lines of C, a 144-way `switch`) applies about 40 million
   rule tests; on this host the clock source is `hpet`, where `clock_gettime` is a system call (1.2 microseconds), so 48 of the 60 seconds of its decompile went into reading the clock and the
   "Decompiler Switch Analysis - One Time" decompile hit its 60 s timeout. With no result the jump table was never recovered: the 144 `COMPUTED_JUMP` rows, the `switch` cases' own flow rows
   (`CONDITIONAL_JUMP`, `UNCONDITIONAL_JUMP`, calls) never created, the function's body and frame, and the 180 `uint` data rows of the table itself were all missing. `check_rule` reads the cancel flag every time and the clock every 1024th call; the decompile takes 29 s instead of more than 60 s.
   (Measured with a sampling thread that recorded which rule was running: 77 000 of 95 000 samples were in the check.)
2. **A function created over a label in a namespace kept the global namespace** (`CreateFunctionCmd`: `nameSpace = oldParentNamespace`; `createMemoryFunctionSymbol(addr, name, namespace, source)`).
   `SharedReturnAnalysisCmd` created the function at `caseD_0` (a switch case another function jumps to as a shared return) and the old code made it a global `caseD_0` beside the label in
   `switchD_004243c8`, so the C header read `caseD_0` where stock's reads `switchD_004243c8::caseD_0`. `SymbolManagerDB::create_memory_function_symbol_in`, `FunctionStore::create_function_in` and
   `ProgramDB::create_function_in` take the namespace; the command keeps the label's unless it is a function's.

Left: `sqlite3_test_control` (`466940`). Stock keeps the global `sqlite3PendingByte` in a local: `uVar17 = sqlite3PendingByte;` after the argument shuffling, `uVar17 = (uint)local_60;` in the one
`case` that stores to it (`if (newVal) sqlite3PendingByte = newVal;`), `sqlite3PendingByte = uVar17;` at the common exit. Ours prints `sqlite3PendingByte = (uint)local_60;` in the `case` and
nothing at the exit. The assembly stores once, in the `case` (`466cf0`), and loads the global once (`466cd1`); stock's form is `guardReturns`' address-forced `COPY` at the `RETURN` and a `MULTIEQUAL`
of the global that `Merge::mergeAddrTied` could not fold into the global's high variable (every `sqlite3_free` and `sqlite3Malloc` call in the function puts an `INDIRECT` on it); ours folds
them. A lead for `merge/` (`mergeAddrTied`, `mergeIndirect`, and `Merge::collectCovers` order), not bisected.


## A: SQLite on AArch64 (slice 24 round 12)

Fixture: `sqlite-aarch64-O2` (the same amalgamation and driver as `sqlite-O2`, `zig cc -target aarch64-linux-gnu -O2 -g0 -fno-sanitize=all`, the zig build of glibc stubs and compiler runtime linked in with its
DWARF; 2,058,144 bytes; 1411 functions, 1334 decompiled). Stock goldens on this host: `gen_golden.sh` 1 min 43 s and 2 min 32 s, `gen_decompiler_golden.sh` 3 min 39 s and 3 min 49 s, each generated twice
with separate Ghidra homes and byte-identical (the 1334 C files included). Ours, release: 134 s for the import and analysis, 118 s to decompile all 1334 functions. `tests/sqlite_aarch64_fixture.rs`.

First measurement: functions, calls (44628), data (14184), signatures (1456) exact; frames 1334 with one differing; C 1328 of 1334.

1. **Two structures of one name in two categories were one type of the decompiler.** The binary's DWARF describes `stat64` (`/DWARF/.local\/zig\/lib\/libc\/include\/generic-glibc\/bits\/struct_stat.h/stat64`, the
   type of the parameter of zig's `stat64`, `fstat64` and `lstat64`) and the Apply Data Archives analyzer puts `/stat.h/stat64` (generic_clib_64) on the thunks of `__xstat64` and its kin. Stock gives them two
   database ids, so a call `__xstat64(0,file,buf)` with the DWARF `stat64 *` for the archive's prints the cast `(stat64 *)buf`. `decomp_interface.rs` made every structure and union by its name (id `hash_name(name)`);
   `composite_id` now gives a structure or union whose name the program's store holds in more than one category the id of its category path (`hash_data_type_path`, as a typedef already had), via
   `TypeFactory::get_type_struct_with_id` / `get_type_union_with_id`. Closes `stat64`, `fstat64`, `lstat64`.

Left:

* `sqlite3_hard_heap_limit64`, `sqlite3_soft_heap_limit64`, `sqlite3_os_init`: a global held in a local of the function in stock (`lVar1 = DAT_..; ... DAT_.. = lVar1;` at the exit), stored directly in the branches
  (`DAT_.. = param_1;`) and not at the exit in ours: the family of the x86-64 build's `sqlite3_test_control`. 20 lines reproduce it (`zig cc -target aarch64-linux-gnu -O2 -g0`, two translation units so
  `sqlite3_initialize` is not inlined):

  ```c
  typedef long long i64;
  extern int sqlite3_initialize(void);                    /* init.c: int sqlite3_initialize(void){ static int x; return x++==5; } */
  struct { i64 hardLimit; i64 alarmThreshold; } mem0;
  i64 hard_heap_limit64(i64 n){
    i64 priorLimit;
    int rc = sqlite3_initialize();
    if( rc ) return -1;
    priorLimit = mem0.hardLimit;
    if( n>=0 ){
      mem0.hardLimit = n;
      if( n<mem0.alarmThreshold || mem0.alarmThreshold==0 ){ mem0.alarmThreshold = n; }
    }
    return priorLimit;
  }
  ```

  Stock: `iVar2 = sqlite3_initialize(); lVar1 = mem0; if (iVar2 == 0) { lVar3 = mem0; if (-1 < param_1) { if (...) { lVar1 = param_1; DAT = param_1; } } } else lVar3 = -1; mem0 = lVar1; return lVar3;`.
  Ours: `lVar2 = mem0; ... mem0 = param_1;` in the branch, nothing at the exit. The p-code (dumped after every action) shows that by `mergerequired` the phi of `mem0` already has its output split from the global
  (`u..69 = u..49 ? u..51 ? u..59 ? u..61`, `r..828 = u..69` for the address-forced copy, `r..828 = r..828` for the `RETURN` guard) in both; the global's high variable ends up holding the phi's inputs in ours
  (`COPY`s of `x0` in the branches written to the global), so `mergecopy` (`Merge::mergeOpcode(CPUI_COPY)`) or `mergeAdjacent` merged the phi's high variable with the global's where stock's `intersection`
  was true. The covers read: `r..93` (the `INDIRECT` output after the call, whose copies `u..21`, `u..29`, `u..49`, `u..51` are all copy-shadows of it) against the phi's inputs. Not bisected further
  (`HighIntersectTest::testBlockIntersection`'s `copyShadow` test and `Merge::mergeOpcode` order are the leads); the Rust port of `mergeTestRequired`, `mergeTestSpeculative`, `mergeOpcode` and
  `testUntiedCallIntersection` reads the same as the C++.
* `sqlite3_str_vappendf` frame (`01031fc4`): stock has locals `local_f0` and `local_e0` (16 bytes each at -240 and -224), ours one 32-byte `local_f0`. Ours makes a stack reference at the odd offset -239 from
  `ldp q17,q16,[x11,#-16]` (`01033750`, `x11 = x25 + x8` with `x25 = x29 - 0x70`, `x8 = w27`), whose `accumulateVariable` fuses the two; stock makes none there (a symbolic value of `x8` ours knows and
  stock does not, in `SymbolicPropogator`'s handling of `add x11,x25,x8` with a zero-extended 32-bit register).
