# Release Java sync (slice 7, J1)

`orig_src` is a Ghidra checkout from 2026-07-01, a pre-release snapshot. The stock 12.2 release, which every golden
under `tests/fixtures` comes from, ships its Java source as `*-src.zip` under
`tools/ghidra-dist/ghidra_12.2_PUBLIC/Ghidra/**/lib/` (81 zips here). Slice 6 found one difference that changed stock
analysis (`FormatStringAnalyzer` is default-off in `orig_src` and default-on in the release; see V1 in
`decompiler-shapes.md`). This document records the sweep that looked for the rest, what was ported, and what was not.
`orig_src` is not updated (the user's decision); the release source is the reference for behaviour.

## The inventory

`scripts/release_java_diff.py` (Python stdlib only) is re-runnable:

```
python scripts/release_java_diff.py --dist tools/ghidra-dist/ghidra_12.2_PUBLIC
python scripts/release_java_diff.py --dist ... --rust-src ghidra-rs/src --out /tmp/all.tsv   # also TODO rows that have a .rs file
```

It extracts the zips into a temporary directory, finds each `PORT_MANIFEST.tsv` row's release copy (zip entries are
package-relative: `ghidra/app/...`), and writes `RELEASE_JAVA_DIFF.tsv` (`java_path  diff_lines  package`) with one row
per class whose release copy differs. `diff_lines` counts added plus removed lines with whitespace runs collapsed and
blank lines dropped (`diff -w -B`); `-1` means the release has no file of that name.

Result for the 5167 DONE rows: **308 differ, 183 have no release copy** (75 are `src/test` files, which the zips do not
carry; 37 Lisa, 30 SymbolicSummaryZ3, 24 DMG and a few more are extension or GPL modules that are not zipped).

| area | differing DONE classes | diff lines | what they are |
|---|---|---|---|
| auto-analysis (`app/plugin/core/{analysis,function,disassembler,string}`, `app/cmd/analysis`) | 4 | 58 | `SharedReturnAnalysisCmd` (`.cold` and conditional-target rules), `SharedReturnAnalyzer` (formatting), `EntryPointAnalyzer`, `FormatStringAnalyzer` (already ported in V1) |
| loaders and binary formats (`app/util/bin/format/*`, `app/util/opinion`) | 42 | 1027 | PE (`FileHeader`, `SectionHeader`, `PeLoader` reworked: aligned sections), ELF (`ElfSymbol`, `ElfHeader`, `ElfProgramBuilder`), DWARF (indirect tables), Mach-O hardening, `Writeable` removal |
| decompiler Java side (`app/decompiler`, `program/model/pcode`, `program/model/lang`) and `pcode/opbehavior`, `pcode/exec` | 77 | 1922 | almost all `OpBehavior*` (class to `enum` refactor, no behaviour change), `PcodeUseropLibrary`/`PcodeArithmetic` API reshaping, `HighSymbol.resolveStorage`, `ElementId` |
| program model and database (`program/model`, `program/database`, `app/services`) | 32 | 296 | deprecation annotations, `VoidDataType.dataType`, `ProgramDB` metadata locking, `FunctionDB.getTags` copy |
| emulation, debugger, trace (`pcode/emu`, `app/plugin/core/debug`, `trace`) | 56 | 2380 | JIT emulator work; nothing in the import/analysis/decompile path |
| framework, utilities, file systems, UI (`framework`, `docking`, `generic`, `ghidra/util`, `ghidra/file`, ...) | 69 | 2823 | server, `Conv`, `Platform`, file system factories; none feeds a pin |
| other | 28 | 272 | misc. |

The full list is `RELEASE_JAVA_DIFF.tsv`. The manifest lags the crate (many analyzers and loaders exist in Rust while
their rows are TODO, e.g. `AutoAnalysisManager`, `PeLoader`, `ElfProgramBuilder`), so the DONE inventory misses the
classes the stock path actually runs. The `--rust-src` form adds the 273 TODO rows that have a matching `.rs` file; the
triage below covers both.

Not a difference: **no analyzer's default enablement, priority or option default differs** between the snapshot and the
release, other than `FormatStringAnalyzer` (found in slice 6). Checked by diffing every `*Analyzer*.java` in `orig_src`
against the release, not only the manifest rows (differences: `MingwRelocationAnalyzer`, `DecompilerSwitchAnalyzer`,
`SharedReturnAnalyzer`, `DWARFAnalyzer`, `EntryPointAnalyzer`, `FidAnalyzer`, `SwiftDemanglerAnalyzer`, none of them an
enablement or priority).

## Ported

Each item names the Java class, what the release does, and the Rust change. The tests that pinned the snapshot's
behaviour were changed to pin the release's (pins that move toward stock); none was loosened.

### Auto-analysis
* **`ConstantPropagationContextEvaluator.setMinStoreLoadOffset`** stored into `maxSpeculativeOffset` in the snapshot (a
  copy/paste slip the Rust docs called out); the release stores into `minStoreLoadOffset`. `ConstantPropagationAnalyzer`
  chains `setMaxSpeculativeOffset(..).setMinStoreLoadOffset(..)`, so the snapshot clobbered the maximum speculative
  offset with the store/load minimum for every constant-propagation run. Fixed; the test that asserted the slip now
  asserts the release.
* **`SymbolicPropogator`** (`program/util/symbolic_propogator/apply_pcode.rs`): the snapshot had `INT_RIGHT` as `>>` and
  `INT_SRIGHT` as `>>>` (swapped), and `INT_DIV`/`INT_REM` as signed. The release has `INT_RIGHT` logical, `INT_SRIGHT`
  arithmetic, `INT_DIV` and `INT_REM` through `Long.divideUnsigned`/`remainderUnsigned`. New test: `shr`/`sar` of -16.
* **`DecompilerSwitchAnalyzer.resolveComputableFlow`'s evaluator** stops at an instruction with an internal `CBRANCH`
  (`evaluateContextBefore`) and no longer follows false conditional branches (`followFalseConditionalBranches`).
* **`SharedReturnAnalysisCmd`**: a jump destination in the `ColdEntries` address-set property (written by the ELF loader,
  below) is skipped; with `considerConditionalBranches` off, a destination that any flow reference reaches
  conditionally is skipped (cached per destination). `Program.COLD_ENTRY_MAP_NAME` (`"ColdEntries"`) and
  `Program.CODE_MAP_NAME` are constants of `program/model/listing/program.rs`. Two new tests.
* **`Undefined.isUndefined`**: `AddressTableAnalyzer`, `OperandReferenceAnalyzer` and `AddressTable` ask the full
  predicate (default type, `undefinedN`, or an array of them) instead of `instanceof Undefined`. Test added.

### ELF loader
* **`ElfSymbol`**: `isExternal()` is now "global or weak, and section index `SHN_UNDEF`" (the snapshot also required
  value, size and type to be zero). `isFunction(entryPointsOnly)` and `isColdSymbolName` (`.+\.cold(\.[0-9]+)?`) added.
  This changes which undefined symbols become externals.
* **`ElfProgramBuilder`**:
  * a section inside a `PT_LOAD` segment takes the segment's read/write/execute permissions (otherwise read, plus the
    section's write/execute); the snapshot used the section's flags and `alloc` as read;
  * program headers keep their execute bit whether or not sections exist (the snapshot cleared it when sections
    existed and appended " (disabled execute bit)" to the block comment);
  * a local `STT_FUNC` symbol named `*.cold` creates no function; its address joins `CodeMap` and `ColdEntries`
    (`AbstractProgramLoader.markProperty`), and `ElfLoadHelper.markAsCode` is now that same call.
* **`ElfHeader`**: no dynamic symbol table when the hash tables give zero symbols; the loaded-region lookup falls
  through to the program headers when sections exist but none contains the range.

### PE loader (`format/pe`, `app/util/opinion/pe_loader.rs`)
The release rewrote how sections are laid out. The snapshot patched `SectionHeader` fields while parsing
(`FileHeader.processSections` truncated `SizeOfRawData`, widened `VirtualSize`, `getVirtualSize` answered
`SizeOfRawData` for a zero size, `getPointerToRawData` answered 0 below 0x200). The release leaves the fields as read and
the loader asks for aligned values.
* `SectionHeader`: `getVirtualSize`/`getPointerToRawData` are the fields; `getAlignedVirtualAddress/VirtualSize/
  PointerToRawData/SizeOfRawData(optionalHeader, log)` (cached; notes go to the import log); a blank name reads
  `SECTION.<n>`. The release computes `alignDown(pointerToRawData, 0x200)` and discards it; the port keeps that (no-op).
* `FileHeader.getSectionHeaderContaining(va, optionalHeader)` uses the aligned start; `getDefaultPageSize`.
* `NTHeader.checkRVA` is `rva < SizeOfImage`; `getSectionAlignment/getFileAlignment`.
* `PeUtils.alignUp/alignDown` (`Math.ceilDiv/floorDiv`).
* **A deviation from the release**: with a zero `VirtualSize`, `getAlignedVirtualSize` calls
  `getAlignedSizeOfRawData`, which calls `getAlignedVirtualSize` before the value is cached, so the Java recurses until
  the stack overflows (a section with no virtual size imports as a crash in 12.2). Here the aligned virtual size is the
  aligned raw size (truncated to the file) and the bound `min(raw, virtual)` is skipped. Test:
  `a_zero_virtual_size_takes_the_aligned_raw_size_and_a_short_file_truncates_it`.
* `PeLoader`: the headers block is `getHeaderSize` (DOS stub + signature + file header + the larger of
  `SizeOfOptionalHeader` and the structure + section table, at least `SizeOfHeaders`, rounded up to the file alignment);
  each section block is the aligned raw size from the file plus zero padding to the aligned virtual size (joined);
  a block that cannot be created is an `IOException`; header-layout failures are logged and the layout continues;
  `reportAnomalies` (alignment notes); the entry-point and size-zero messages go to the import log; `markAsCode` uses
  `CODE_MAP_NAME`.
* `ExportDataDirectory`: name ordinals are read unsigned. `PEx64UnwindInfo`: a cyclic chain is an error.
  `RichHeader`, `DOSHeader`, `OldDOSHeader`, `PortableExecutable`: only PE-writing code removed (not ported in Rust).

### DWARF
* `DWARFIndirectTable`/headers: a compilation unit's base may point anywhere inside an address or string-offset table
  (the index is relative to it); range and location list bases must be the first element. Headers are looked up by the
  last one starting at or before the base (a sorted map) instead of an exact match.

## Effect on pins and goldens

Every golden (`*.ghidra-functions.tsv`, `-calls`, `-references`, `-frames`, `-signatures`, `-data`, `-c`) comes from the
release, so none moved; no pin has to change to follow the port, and none could be tightened by it:
* `ghidra-ui-model` (231 `program_import` and other unit tests, `decomp_interface`, `decompiler_c_output` with the PE
  floors 262/261, `decompiler_flow`, `decompiler_param_id`, `decompiler_program_seam`, `decompiler_run`,
  `decompiler_scope_ghidra`, `decompiler_switch`): all pass unchanged. The fixtures are well-formed (no `.cold` symbols,
  aligned PE sections, a segment per ELF section group), so the rules that differ only show on other inputs.
* Unit-level pins that recorded the snapshot's behaviour were changed to the release's, each with the Java reason:
  `set_min_store_load_offset_...`, `segment_with_sections_keeps_its_execute_bit_and_fragments`,
  `is_external_requires_global_or_weak_undefined_notype`, the PE section tests
  (`section_running_past_the_end_of_the_file_is_truncated`, `section_starting_after_the_end_of_the_file_has_no_raw_data`,
  `fixture_sections_match_the_independent_dump`, `load_funcs_o0_exe_into_program_db_with_real_language`: the PE blocks are
  now `.text` 0x29000 and `.data` 0x2000 bytes, whole pages, where they were 0x28200 and 0x1138).

## Not ported, and why

* **`pcode/opbehavior/*`, `pcode/exec/*`**: the release turned `OpBehavior*` classes into enums and reshaped the
  userop library API. No behaviour change in the opbehaviors; the Rust port already uses its own shapes.
* **`HighSymbol.resolveStorage`, `HighFunctionDBUtil`**: `HighSymbol`, `DynamicEntry` and the variable types are seam
  stubs in `program/seam_stubs.rs`; porting the release body would add to the stubs.
* **Mach-O hardening** (`RebaseTable`/`BindingTable` count limits, `DyldChainedStartsInImage` bounds,
  `DyldChainedFixups` visited-set and `Set<DyldFixup>`): the fixup lists are `Vec`s in Rust and chain offsets only move
  forward, so the cycle guard has no reachable case to test; the count limits only reject malformed files.
* **`MingwRelocationAnalyzer`** (170 diff lines): not ported in Rust at all (TODO row), so it is a port, not a sync.
  Its `canAnalyze` needs the `windows` compiler spec and the `gcc` compiler id; the PE fixtures import as
  `clang:unknown`, so it does not run on them. Candidate for a task of its own.
* **`LoadConfigDirectory`'s DVRT RVA** (`getAlignedVirtualAddress` instead of `getVirtualAddress`): the directory still
  takes the `seam_stubs` `OptionalHeader` trait, which has no section alignment; extending the seam was out of scope.
* **`DebugDataDirectory`/`DebugDirectoryParser`** take the section and file alignments in the release; not wired
  (no behavioural difference on the fixtures).
* **`SectionHeader.getAlignedPointerToRawData`'s `alignDown` call** has no effect in the release (the result is
  discarded) and none here.
* **`AbstractProgramLoader.setProgramProperties`** (monitor messages), `ElfLoader`/`MachoLoader`/`PeLoader`
  `getAssociatedFileExtensions`, `BinaryLoader.supportsLoadIntoProgram(Program)`: loader-service API, no effect on the
  loaded program.
* **`PefSectionHeader`**, `NE`, `OMF`, `CoffArchiveMemberHeader`, `DyldCacheHeader`, `BuildVersionCommand` (record
  refactor): hardening or refactors of formats outside the stock path under test.
* **Framework, file systems, server, debugger, trace, emulator JIT**: nothing in them feeds the import, analysis or
  decompiler pins.
