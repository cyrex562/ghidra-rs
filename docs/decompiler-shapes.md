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
