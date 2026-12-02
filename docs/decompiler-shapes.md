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
context) are ported. **In-lining a function (`inlineSubFunction`, `Funcdata::inlineFlow`, `inlineClone`, `inlineEZClone`,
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
and the function symbol of the decompiled function is fetched through `ghidra_query_function`. **No global range is added to it**: with the default data space (or `<global>` ranges) in the global scope, the core fails with "Could not finish collapsing block structure" on PE funcs-O0 `0x14000da20` (one of the 35 switch functions; it recovers with an empty global range). That is a core bug exposed by a populated global scope, left for whoever ports the global-symbol path. The core's own symbol queries
(`find_addr`/`query_by_addr` ...) do not go through the `ghidra_*` fetch variants yet, so global *data* symbols are not
pulled from the program during a decompile; wiring that into the core's queries is separate work.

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
`RuleStringCopy` (five `COPY`s of `"abcd "` into a `char[8]` symbol become one `builtin_strncpy` over an internal string with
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
context) are ported. **In-lining a function (`inlineSubFunction`, `Funcdata::inlineFlow`, `inlineClone`, `inlineEZClone`,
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
context) are ported. **In-lining a function (`inlineSubFunction`, `Funcdata::inlineFlow`, `inlineClone`, `inlineEZClone`,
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
and the function symbol of the decompiled function is fetched through `ghidra_query_function`. **No global range is added to it**: with the default data space (or `<global>` ranges) in the global scope, the core fails with "Could not finish collapsing block structure" on PE funcs-O0 `0x14000da20` (one of the 35 switch functions; it recovers with an empty global range). That is a core bug exposed by a populated global scope, left for whoever ports the global-symbol path. The core's own symbol queries
(`find_addr`/`query_by_addr` ...) do not go through the `ghidra_*` fetch variants yet, so global *data* symbols are not
pulled from the program during a decompile; wiring that into the core's queries is separate work.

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
