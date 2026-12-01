# Third-party notices

## Qt 6 (https://www.qt.io)
The `ghidra-qt` binary links the Qt 6 libraries dynamically under the GNU LGPL v3.
Qt is not distributed in this repository.

## Qt Advanced Docking System (https://github.com/githubuser0xFFFF/Qt-Advanced-Docking-System)
Vendored as a git submodule at `ghidra-qt/third_party/ads` (commit 4f4f602c3f7b02ee041793e9bc5833bab1bdb4ab)
and compiled into `ghidra-qt`. Licensed under the GNU LGPL v2.1; its complete source is
the submodule, so users can modify and relink it.

## Ghidra theme files and icons (https://github.com/NationalSecurityAgency/ghidra)
`ghidra-ui-model/resources/ghidra-theme` holds Ghidra's `*.theme.properties` files and the
icon images they reference, copied from a Ghidra source checkout (version recorded in
`SOURCE_VERSION`, currently Ghidra 12.2 DEV) by `scripts/vendor_ghidra_theme.py`, with
Ghidra's module layout preserved. Ghidra itself is licensed under the Apache License 2.0
(`licenses/GHIDRA_LICENSE`, `licenses/GHIDRA_NOTICE`). Several icon sets carry their own
licences, recorded per file in `ICON_LICENSES.tsv` (taken from Ghidra's
`certification.manifest` files), with the full licence texts in `licenses/`:
- GHIDRA icons: Apache 2.0.
- FAMFAMFAM Icons: CC BY 2.5, attribution Mark James (famfamfam.com).
- FAMFAMFAM Mini Icons, Tango Icons: public domain.
- Oxygen Icons and one other file: LGPL 3.0 (`LGPL_3.0.html` with `GPL_3.html`, as LGPLv3 requires).
- Nuvola, Modified Nuvola and Crystal Clear Icons: LGPL 2.1 (`LGPL_2.1.txt`). The sources of the
  Modified Nuvola icons are in `GPL/Icons/ModifiedNuvola`.
- One file under MIT.

## Ghidra language schemas (https://github.com/NationalSecurityAgency/ghidra)
`ghidra-rs/data/languages/*.rxg` are the RELAX NG schemas for `.ldefs`/`.pspec`/`.cspec`, copied
unmodified from `Ghidra/Framework/SoftwareModeling/data/languages` at the commit recorded in
`ghidra-rs/data/languages/SOURCE_VERSION`. Apache License 2.0 (`ghidra-ui-model/resources/ghidra-theme/licenses/GHIDRA_LICENSE`).

## Ghidra no-return function name lists (https://github.com/NationalSecurityAgency/ghidra)
`ghidra-rs/data/noreturn/` holds `noReturnFunctionConstraints.xml` and the `*FunctionsThatDoNotReturn`
name lists, copied unmodified from `Ghidra/Features/Base/data` at the commit recorded in
`ghidra-rs/data/noreturn/SOURCE_VERSION`. Apache License 2.0 (`ghidra-ui-model/resources/ghidra-theme/licenses/GHIDRA_LICENSE`).

## Ghidra x86 function-start pattern files (https://github.com/NationalSecurityAgency/ghidra)
`ghidra-rs/data/patterns/x86/` holds `patternconstraints.xml`, `prepatternconstraints.xml` and the `x86*_patterns.xml`/`x86*_prepatterns.xml`
pattern files, copied unmodified from `Ghidra/Processors/x86/data/patterns` at the commit recorded in
`ghidra-rs/data/patterns/x86/SOURCE_VERSION`. Apache License 2.0 (`ghidra-ui-model/resources/ghidra-theme/licenses/GHIDRA_LICENSE`).

## Ghidra AArch64 pattern files (https://github.com/NationalSecurityAgency/ghidra)
`ghidra-rs/data/patterns/AARCH64/` holds the AARCH64 `patternconstraints.xml`, `prepatternconstraints.xml`, `AARCH64_*_patterns.xml` and
`aarch64-pltThunks.xml` (the PLT thunk patterns of `AARCH64PltThunkAnalyzer`), copied unmodified from `Ghidra/Processors/AARCH64/data` at the
commit recorded in `ghidra-rs/data/patterns/AARCH64/SOURCE_VERSION`. Apache License 2.0 (`ghidra-ui-model/resources/ghidra-theme/licenses/GHIDRA_LICENSE`).

## Ghidra ARM pattern files (https://github.com/NationalSecurityAgency/ghidra)
`ghidra-rs/data/patterns/ARM/` holds the ARM `patternconstraints.xml`, `prepatternconstraints.xml`, `ARM_LE_patterns.xml`, `ARM_BE_patterns.xml` and
`ARM_switch_patterns.xml`, copied unmodified from `Ghidra/Processors/ARM/data/patterns` at the commit recorded in
`ghidra-rs/data/patterns/ARM/SOURCE_VERSION`. Apache License 2.0 (`ghidra-ui-model/resources/ghidra-theme/licenses/GHIDRA_LICENSE`).
