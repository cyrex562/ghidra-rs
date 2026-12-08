# Function ID hash oracle (slice 15, H1)

`ExportFidHashes.java` is a Ghidra headless post-script. After stock default auto-analysis of a fixture it
calls `FidService.hashFunction` for every function and writes one row per function:

```
entry  status  code_unit_size  full_hash  specific_hash_additional_size  specific_hash
```

`status` is `hashed`, or `rejected` where stock returns `null` (fewer than 4 code units; the four hash
columns are then empty). Hashes are the unsigned 16-hex-digit view of the 64-bit values.

```bash
scripts/fixtures/fid_hash_oracle/gen_fid_hashes.sh                 # features-msvc-O0.exe and -O2.exe
scripts/fixtures/fid_hash_oracle/gen_fid_hashes.sh <fixture-name>  # another file of ghidra-rs/tests/fixtures/pe
```

It needs the Ghidra 12.2 distribution (`scripts/fixtures/setup_ghidra.sh`) and JDK 25. The goldens it
writes, `ghidra-rs/tests/fixtures/pe/<name>.ghidra-fid-hashes.tsv`, are committed; the Rust test
`ghidra-ui-model/tests/fid_hash_parity.rs` hashes every function of our analysis of the same fixture
through `FidService::hash_function` and compares, pinning the number of rows in each outcome.
