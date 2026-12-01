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
