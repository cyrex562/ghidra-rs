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
