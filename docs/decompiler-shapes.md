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
