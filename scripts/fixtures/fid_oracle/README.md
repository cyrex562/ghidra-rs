# Function ID oracle

`FidOracle.java` is a Ghidra headless post-script. It opens the shipped Function ID databases
(`Ghidra/Features/FunctionID/data/*.fidbf`) through stock Ghidra's own `FidFileManager`, `FidFile`
and `FidDB`, and prints what they answer: the file list, every library record, `canProcess` for a
few language/compiler pairs, and the function records returned by a set of queries (by library and
name, name substring, full hash, specific hash, id, domain path substring) plus
`findFullHashValueAtOrAfter` probes. The row format is documented at the top of the script.

The output is committed as `ghidra-rs/tests/fixtures/fid/fid-oracle.tsv`, and
`ghidra-rs/tests/fid_parity.rs` asks the Rust port the same questions and compares every row. The
`.fidbf` files themselves are not copied into the repository; the test skips with a message when no
Ghidra distribution is available.

## Regenerating

Needs the Ghidra distribution (`scripts/fixtures/setup_ghidra.sh`) and the JDK it requires (12.2
needs JDK 25 or newer; the newest `tools/jdk/jdk-*` is used if present).

    scripts/fixtures/fid_oracle/gen_fid_oracle.sh            # TOOLS_DIR=... to use another tools directory

The script imports `ghidra-rs/tests/fixtures/pe/features-msvc-O0.exe` without analysis (the script
only needs some program to run against), runs the post-script, and writes the fixture. Rerunning
with the same Ghidra reproduces it byte for byte. After a Ghidra upgrade, read the diff before
accepting it: a changed row is a change in Ghidra's behaviour.
