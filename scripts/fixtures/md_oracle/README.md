# Microsoft demangler oracle (slice 14, M1)

Regenerates `ghidra-rs/src/demangler/tests/md_mang_base_cases.rs`: every `MDMangBaseTest` symbol with the
output of the Ghidra 12.2 `MicrosoftDmang.jar` under the Base, Ghidra, VS2015 and VS2013 configurations,
plus `MDMangParseInfo` (printed result and an FNV-1a hash of `getParseInfoIncremental()`) and
`MDMangGenericize` (generic symbol and round trip).

```bash
DIST=tools/ghidra-dist/ghidra_12.2_PUBLIC
CP="$DIST/Ghidra/Features/MicrosoftDmang/lib/MicrosoftDmang.jar;$DIST/Ghidra/Framework/Generic/lib/Generic.jar;$DIST/Ghidra/Framework/Utility/lib/Utility.jar;$DIST/Ghidra/Framework/Generic/lib/commons-lang3-3.20.0.jar"
OUT=$(mktemp -d)
T=orig_src/Ghidra/Features/MicrosoftDmang/src/test/java/mdemangler/MDMangBaseTest.java
# 1. extract the cases (writes cases.tsv next to the .rs; the .rs has no Java column yet)
python3 scripts/fixtures/md_oracle/gen_md_cases.py "$T" "$OUT/cases.rs"
# 2. run the 12.2 jar over them (JDK 21+)
javac -cp "$CP" -d "$OUT" scripts/fixtures/md_oracle/Oracle.java
java -cp "$CP;$OUT" Oracle "$OUT/cases.tsv" "$OUT/out.tsv"
# 3. write the table with the Java outputs
python3 scripts/fixtures/md_oracle/gen_md_cases.py "$T" ghidra-rs/src/demangler/tests/md_mang_base_cases.rs "$OUT/out.tsv"
```

The classpath separator is `;` on Windows and `:` elsewhere. Java 12.2 does not terminate on
`testTemplateConstantParameterWithInitializers1` under VS2015/VS2013 (the Rust port guards that loop); run
the oracle without that symbol and put `HANG` in its VS2015 and VS2013 columns of `out.tsv` by hand, as M1
did.
