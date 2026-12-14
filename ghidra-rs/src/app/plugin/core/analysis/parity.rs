//! Comparison of ghidra-rs function analysis against goldens exported from stock
//! Ghidra (`scripts/fixtures/gen_golden.sh`, `ExportFunctions.java`).
//!
//! The goldens are `<fixture>.ghidra-functions.tsv` and `<fixture>.ghidra-calls.tsv` next to the
//! ELF fixtures. Both start with `#` comment lines (the first records the Ghidra version).
//! Addresses are Ghidra `Address.toString()` output lowercased -- unprefixed, zero-padded hex such
//! as `00401136`, whereas ghidra-rs prints `ram:0x401136` -- so this module parses them to plain
//! offsets and compares offsets, never strings.

use std::collections::BTreeMap;
use std::fmt;

use crate::program::database::external::ExternalStore;
use crate::program::database::function::function_store::FunctionStore;
use crate::program::database::references::ReferenceStore;
use crate::program::database::symbol::SymbolManagerDB;
use crate::program::model::symbol::Reference;
use crate::program::model::address::Address;

/// A function reduced to the properties the parity check compares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionRow {
    pub entry: u64,
    pub name: String,
    pub is_thunk: bool,
    /// Entry of the thunked function; `None` for a non-thunk or a thunk of an external function.
    pub thunk_target: Option<u64>,
    /// When the thunk's target is an external function, its id in the EXTERNAL address space
    /// (Ghidra exports it as `external:<id>`, the id in hex).
    pub thunk_external: Option<u32>,
    pub no_return: bool,
    /// Inclusive `(start, end)` ranges, sorted and non-overlapping.
    pub body: Vec<(u64, u64)>,
}

/// One call or jump reference from the calls golden.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CallRow {
    pub from: u64,
    /// The destination: an address offset, or -- when [`to_external`](Self::to_external) -- the id
    /// of an external location (Ghidra exports an external destination as `external:<id>`, the id
    /// in hex).
    pub to: u64,
    /// Whether the destination is in the EXTERNAL address space (an imported function).
    pub to_external: bool,
    pub ref_type: String,
}

/// A failure to parse a golden file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParityParseError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for ParityParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

fn err(line: usize, message: impl Into<String>) -> ParityParseError {
    ParityParseError { line, message: message.into() }
}

/// The address text without the name of the default space: stock prints `ram:010016ac` rather than
/// `010016ac` for the languages (RISC-V) whose default space is not shown bare.
fn plain_address(s: &str) -> &str {
    s.strip_prefix("ram:").unwrap_or(s)
}

fn parse_hex(s: &str, line: usize) -> Result<u64, ParityParseError> {
    u64::from_str_radix(plain_address(s), 16).map_err(|_| err(line, format!("bad hex address {s:?}")))
}

fn parse_bool(s: &str, line: usize) -> Result<bool, ParityParseError> {
    match s {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(err(line, format!("bad boolean {s:?}"))),
    }
}

fn data_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim_end_matches('\r')))
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
}

/// Parses a body column (`start-end,start-end,...`) into sorted inclusive ranges.
pub fn parse_body(s: &str, line: usize) -> Result<Vec<(u64, u64)>, ParityParseError> {
    let mut ranges = Vec::new();
    for part in s.split(',').filter(|p| !p.is_empty()) {
        let (a, b) = part.split_once('-').ok_or_else(|| err(line, format!("bad range {part:?}")))?;
        let (a, b) = (parse_hex(a, line)?, parse_hex(b, line)?);
        if b < a {
            return Err(err(line, format!("inverted range {part:?}")));
        }
        ranges.push((a, b));
    }
    ranges.sort_unstable();
    Ok(ranges)
}

/// Parses a `*.ghidra-functions.tsv` golden.
pub fn parse_functions_tsv(text: &str) -> Result<Vec<FunctionRow>, ParityParseError> {
    let mut rows = Vec::new();
    for (line, l) in data_lines(text) {
        let cols: Vec<&str> = l.split('\t').collect();
        if cols.len() != 6 {
            return Err(err(line, format!("expected 6 columns, found {}", cols.len())));
        }
        let thunk_external = match cols[3].strip_prefix("external:") {
            Some(id) => Some(
                u32::from_str_radix(id, 16).map_err(|e| err(line, format!("bad external id {id:?}: {e}")))?,
            ),
            None => None,
        };
        let thunk_target =
            if cols[3].is_empty() || thunk_external.is_some() { None } else { Some(parse_hex(cols[3], line)?) };
        rows.push(FunctionRow {
            entry: parse_hex(cols[0], line)?,
            name: cols[1].to_string(),
            is_thunk: parse_bool(cols[2], line)?,
            thunk_target,
            thunk_external,
            no_return: parse_bool(cols[4], line)?,
            body: parse_body(cols[5], line)?,
        });
    }
    Ok(rows)
}

/// Parses a `*.ghidra-calls.tsv` golden into rows sorted by `(from, to, type)`.
pub fn parse_calls_tsv(text: &str) -> Result<Vec<CallRow>, ParityParseError> {
    let mut rows = Vec::new();
    for (line, l) in data_lines(text) {
        let cols: Vec<&str> = l.split('\t').collect();
        if cols.len() != 3 {
            return Err(err(line, format!("expected 3 columns, found {}", cols.len())));
        }
        let (to, to_external) = match cols[1].strip_prefix("external:") {
            Some(id) => (parse_hex(id, line)?, true),
            None => (parse_hex(cols[1], line)?, false),
        };
        rows.push(CallRow { from: parse_hex(cols[0], line)?, to, to_external, ref_type: cols[2].to_string() });
    }
    rows.sort();
    Ok(rows)
}

/// Snapshots every function in `store` as [`FunctionRow`]s, ordered by entry offset. `symbols`
/// and `externals` supply the names (see [`FunctionStore::function_name`]).
pub fn rows_from_store(store: &FunctionStore, symbols: &SymbolManagerDB, externals: &ExternalStore) -> Vec<FunctionRow> {
    let offset = |a: &Address| a.offset() as u64;
    let mut rows: Vec<FunctionRow> = store
        .functions()
        .map(|f| {
            let mut body: Vec<(u64, u64)> = f
                .body()
                .to_list()
                .iter()
                .map(|r| (offset(r.min_address()), offset(r.max_address())))
                .collect();
            body.sort_unstable();
            let target = f.thunk_target().and_then(|t| store.function(t));
            let target_external = target.and_then(|t| t.external()).and_then(|loc| externals.location(loc));
            FunctionRow {
                entry: offset(f.entry()),
                name: store.function_name(f.id(), symbols, externals).unwrap_or_default(),
                is_thunk: f.is_thunk(),
                thunk_target: if target_external.is_some() { None } else { target.map(|t| offset(t.entry())) },
                thunk_external: target_external.map(|loc| loc.ext_addr()),
                // `Function.hasNoReturn`, which Ghidra's export uses: a thunk reads its target's flag
                no_return: store.has_no_return(f.id()),
                body,
            }
        })
        .collect();
    rows.sort_by_key(|r| r.entry);
    rows
}

/// Snapshots every call or jump reference in `references` as [`CallRow`]s sorted by
/// `(from, to, type)`: the rows `scripts/fixtures/ExportFunctions.java` writes (references whose
/// type `isCall()` or `isJump()`, named by `RefType.getName()`).
pub fn calls_from_store(references: &ReferenceStore) -> Vec<CallRow> {
    let mut rows: Vec<CallRow> = references
        .iter()
        .filter(|r| {
            let t = r.reference_type();
            t.is_call() || t.is_jump()
        })
        .map(|r| CallRow {
            from: r.from_address().offset() as u64,
            to: r.to_address().offset() as u64,
            to_external: r.to_address().is_external_address(),
            ref_type: r.reference_type().name().to_string(),
        })
        .collect();
    rows.sort();
    rows
}

/// A stack variable as the frames golden lists it: `offset:length:name`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FrameVariableRow {
    pub offset: i32,
    pub length: i32,
    pub name: String,
}

/// A function's calling convention, stack purge and stack frame, the properties of
/// `*.ghidra-frames.tsv`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameRow {
    pub entry: u64,
    /// `Function.getCallingConventionName` (`unknown` when none is set).
    pub calling_convention: String,
    /// `Function.getStackPurgeSize` (`2147483647` is `UNKNOWN_STACK_DEPTH_CHANGE`).
    pub stack_purge: i32,
    /// `StackFrame.getLocalSize`.
    pub local_size: i32,
    /// The frame's stack variables by ascending offset.
    pub variables: Vec<FrameVariableRow>,
}

/// Parses a `*.ghidra-frames.tsv` golden.
pub fn parse_frames_tsv(text: &str) -> Result<Vec<FrameRow>, ParityParseError> {
    let mut rows = Vec::new();
    for (line, l) in data_lines(text) {
        let cols: Vec<&str> = l.split('\t').collect();
        if cols.len() != 5 {
            return Err(err(line, format!("expected 5 columns, found {}", cols.len())));
        }
        let int = |s: &str| s.parse::<i32>().map_err(|_| err(line, format!("bad integer {s:?}")));
        let mut variables = Vec::new();
        for part in cols[4].split(',').filter(|p| !p.is_empty()) {
            let mut fields = part.splitn(3, ':');
            let (Some(offset), Some(length), Some(name)) = (fields.next(), fields.next(), fields.next()) else {
                return Err(err(line, format!("bad stack variable {part:?}")));
            };
            variables.push(FrameVariableRow { offset: int(offset)?, length: int(length)?, name: name.to_string() });
        }
        variables.sort();
        rows.push(FrameRow {
            entry: parse_hex(cols[0], line)?,
            calling_convention: cols[1].to_string(),
            stack_purge: int(cols[2])?,
            local_size: int(cols[3])?,
            variables,
        });
    }
    rows.sort_by_key(|r| r.entry);
    Ok(rows)
}

/// Snapshots the frame of every non-thunk, non-external function of `program` as [`FrameRow`]s
/// ordered by entry: the rows `scripts/fixtures/ExportFunctions.java` writes.
pub fn frames_from_store(program: &crate::program::database::program_db::ProgramDB) -> Vec<FrameRow> {
    let functions = program.get_function_store();
    let functions = functions.read().unwrap_or_else(|p| p.into_inner());
    let mut rows: Vec<FrameRow> = functions
        .functions()
        .filter(|f| !f.is_thunk() && !f.is_external())
        .map(|f| {
            let geometry = program.frame_geometry(f.calling_convention());
            let frame = f.frame();
            FrameRow {
                entry: f.entry().offset() as u64,
                calling_convention: f.calling_convention().unwrap_or("unknown").to_string(),
                stack_purge: functions.stack_purge_size(f.id()).unwrap_or(i32::MAX),
                local_size: frame.local_size(&geometry),
                variables: frame
                    .variables()
                    .iter()
                    .map(|v| FrameVariableRow {
                        offset: v.offset(),
                        length: v.length(),
                        name: frame.variable_name(v, &geometry),
                    })
                    .collect(),
            }
        })
        .collect();
    rows.sort_by_key(|r| r.entry);
    rows
}

/// A property that differs between a golden function's frame and ours at the same entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameMismatch {
    CallingConvention { golden: String, ours: String },
    StackPurge { golden: i32, ours: i32 },
    LocalSize { golden: i32, ours: i32 },
    Variables { golden: Vec<FrameVariableRow>, ours: Vec<FrameVariableRow> },
}

/// Structured result of [`diff_frames`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FrameDiff {
    /// Entries in the golden but not ours.
    pub missing: Vec<u64>,
    /// Entries in ours but not the golden.
    pub extra: Vec<u64>,
    /// Per-entry property mismatches for functions present on both sides.
    pub mismatched: BTreeMap<u64, Vec<FrameMismatch>>,
}

impl FrameDiff {
    /// True when the two frame lists agree exactly.
    pub fn is_empty(&self) -> bool {
        self.missing.is_empty() && self.extra.is_empty() && self.mismatched.is_empty()
    }
}

impl fmt::Display for FrameDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for a in &self.missing {
            writeln!(f, "missing frame {a:08x}")?;
        }
        for a in &self.extra {
            writeln!(f, "extra frame {a:08x}")?;
        }
        for (a, ms) in &self.mismatched {
            for m in ms {
                writeln!(f, "{a:08x}: {m:?}")?;
            }
        }
        Ok(())
    }
}

/// Compares golden frames with ours: entries are matched by offset, then calling convention,
/// purge, local size and the stack variables are compared.
pub fn diff_frames(golden: &[FrameRow], ours: &[FrameRow]) -> FrameDiff {
    let g: BTreeMap<u64, &FrameRow> = golden.iter().map(|r| (r.entry, r)).collect();
    let o: BTreeMap<u64, &FrameRow> = ours.iter().map(|r| (r.entry, r)).collect();
    let mut diff = FrameDiff::default();
    for (entry, gr) in &g {
        let Some(or) = o.get(entry) else {
            diff.missing.push(*entry);
            continue;
        };
        let mut ms = Vec::new();
        if gr.calling_convention != or.calling_convention {
            ms.push(FrameMismatch::CallingConvention {
                golden: gr.calling_convention.clone(),
                ours: or.calling_convention.clone(),
            });
        }
        if gr.stack_purge != or.stack_purge {
            ms.push(FrameMismatch::StackPurge { golden: gr.stack_purge, ours: or.stack_purge });
        }
        if gr.local_size != or.local_size {
            ms.push(FrameMismatch::LocalSize { golden: gr.local_size, ours: or.local_size });
        }
        if gr.variables != or.variables {
            ms.push(FrameMismatch::Variables { golden: gr.variables.clone(), ours: or.variables.clone() });
        }
        if !ms.is_empty() {
            diff.mismatched.insert(*entry, ms);
        }
    }
    diff.extra = o.keys().filter(|k| !g.contains_key(k)).copied().collect();
    diff
}

/// A property that differs between a golden function and ours at the same entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mismatch {
    Name { golden: String, ours: String },
    Thunk { golden: bool, ours: bool },
    ThunkTarget { golden: Option<u64>, ours: Option<u64> },
    ThunkExternal { golden: Option<u32>, ours: Option<u32> },
    NoReturn { golden: bool, ours: bool },
    Body { golden: Vec<(u64, u64)>, ours: Vec<(u64, u64)> },
}

/// Structured result of [`diff_functions`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FunctionDiff {
    /// Entries in the golden but not ours.
    pub missing: Vec<u64>,
    /// Entries in ours but not the golden.
    pub extra: Vec<u64>,
    /// Per-entry property mismatches for functions present on both sides.
    pub mismatched: BTreeMap<u64, Vec<Mismatch>>,
}

impl FunctionDiff {
    /// True when the two function lists agree exactly.
    pub fn is_empty(&self) -> bool {
        self.missing.is_empty() && self.extra.is_empty() && self.mismatched.is_empty()
    }
}

impl fmt::Display for FunctionDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for a in &self.missing {
            writeln!(f, "missing function {a:08x}")?;
        }
        for a in &self.extra {
            writeln!(f, "extra function {a:08x}")?;
        }
        for (a, ms) in &self.mismatched {
            for m in ms {
                writeln!(f, "{a:08x}: {m:?}")?;
            }
        }
        Ok(())
    }
}

/// Compares a golden function list with ours: entries are matched by offset, then name, thunk
/// flag/target, no-return and body are compared.
pub fn diff_functions(golden: &[FunctionRow], ours: &[FunctionRow]) -> FunctionDiff {
    let g: BTreeMap<u64, &FunctionRow> = golden.iter().map(|r| (r.entry, r)).collect();
    let o: BTreeMap<u64, &FunctionRow> = ours.iter().map(|r| (r.entry, r)).collect();
    let mut diff = FunctionDiff::default();
    for (entry, gr) in &g {
        let Some(or) = o.get(entry) else {
            diff.missing.push(*entry);
            continue;
        };
        let mut ms = Vec::new();
        if gr.name != or.name {
            ms.push(Mismatch::Name { golden: gr.name.clone(), ours: or.name.clone() });
        }
        if gr.is_thunk != or.is_thunk {
            ms.push(Mismatch::Thunk { golden: gr.is_thunk, ours: or.is_thunk });
        }
        if gr.thunk_target != or.thunk_target {
            ms.push(Mismatch::ThunkTarget { golden: gr.thunk_target, ours: or.thunk_target });
        }
        if gr.thunk_external != or.thunk_external {
            ms.push(Mismatch::ThunkExternal { golden: gr.thunk_external, ours: or.thunk_external });
        }
        if gr.no_return != or.no_return {
            ms.push(Mismatch::NoReturn { golden: gr.no_return, ours: or.no_return });
        }
        if gr.body != or.body {
            ms.push(Mismatch::Body { golden: gr.body.clone(), ours: or.body.clone() });
        }
        if !ms.is_empty() {
            diff.mismatched.insert(*entry, ms);
        }
    }
    diff.extra = o.keys().filter(|k| !g.contains_key(k)).copied().collect();
    diff
}

/// Call references only in the golden (`.0`) and only in ours (`.1`).
pub fn diff_calls(golden: &[CallRow], ours: &[CallRow]) -> (Vec<CallRow>, Vec<CallRow>) {
    let missing = golden.iter().filter(|r| !ours.contains(r)).cloned().collect();
    let extra = ours.iter().filter(|r| !golden.contains(r)).cloned().collect();
    (missing, extra)
}

/// A function's signature as `*.ghidra-signatures.tsv` lists it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SignatureRow {
    /// The entry as Ghidra prints it: `00401000`, or `external:00000001` for an external function.
    pub entry: String,
    pub name: String,
    /// `Function.getSignatureSource().name()`: `DEFAULT`, `IMPORTED`, ...
    pub source: String,
    /// `getSignature().getPrototypeString(true)`.
    pub prototype: String,
}

/// Parses a `*.ghidra-signatures.tsv` golden into rows in file order (entry order).
pub fn parse_signatures_tsv(text: &str) -> Result<Vec<SignatureRow>, ParityParseError> {
    let mut rows = Vec::new();
    for (line, l) in data_lines(text) {
        let cols: Vec<&str> = l.split('\t').collect();
        if cols.len() != 4 {
            return Err(err(line, format!("expected 4 columns, found {}", cols.len())));
        }
        rows.push(SignatureRow {
            entry: cols[0].to_string(),
            name: cols[1].to_string(),
            source: cols[2].to_string(),
            prototype: cols[3].to_string(),
        });
    }
    Ok(rows)
}

/// The name `SourceType.name()` gives a source.
fn source_type_name(source: crate::program::model::symbol::SourceType) -> &'static str {
    use crate::program::model::symbol::SourceType;
    match source {
        SourceType::Default => "DEFAULT",
        SourceType::Analysis => "ANALYSIS",
        SourceType::AI => "AI",
        SourceType::Imported => "IMPORTED",
        SourceType::UserDefined => "USER_DEFINED",
    }
}

/// Snapshots the signature of every function of `program` as [`SignatureRow`]s in entry order
/// (memory functions by address, then external functions by their `external:` id): the rows
/// `scripts/fixtures/ExportFunctions.java` writes.
pub fn signatures_from_program(program: &crate::program::database::program_db::ProgramDB) -> Vec<SignatureRow> {
    let functions = program.get_function_store();
    let functions = functions.read().unwrap_or_else(|p| p.into_inner());
    let symbols = program.get_symbol_table();
    let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
    let externals = program.get_external_store();
    let externals = externals.read().unwrap_or_else(|p| p.into_inner());
    let mut rows: Vec<SignatureRow> = functions
        .functions()
        .chain(functions.external_functions())
        .map(|f| {
            let entry = if f.is_external() {
                format!("external:{:08x}", f.entry().offset())
            } else {
                ghidra_address_string(f.entry())
            };
            SignatureRow {
                entry,
                name: functions.function_name(f.id(), &symbols, &externals).unwrap_or_default(),
                source: source_type_name(functions.signature_source(f.id())).to_string(),
                prototype: functions.prototype_string(f.id(), &symbols, &externals, true).unwrap_or_default(),
            }
        })
        .collect();
    rows.sort_by(|a, b| a.entry.cmp(&b.entry));
    rows
}

#[cfg(test)]
mod signature_tests;

/// A property that differs between a golden signature and ours at the same entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureMismatch {
    Name { golden: String, ours: String },
    Source { golden: String, ours: String },
    Prototype { golden: String, ours: String },
}

/// Structured result of [`diff_signatures`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignatureDiff {
    /// Entries in the golden but not ours.
    pub missing: Vec<String>,
    /// Entries in ours but not the golden.
    pub extra: Vec<String>,
    /// Per-entry property mismatches for functions present on both sides.
    pub mismatched: BTreeMap<String, Vec<SignatureMismatch>>,
}

impl SignatureDiff {
    /// True when the two signature lists agree exactly.
    pub fn is_empty(&self) -> bool {
        self.missing.is_empty() && self.extra.is_empty() && self.mismatched.is_empty()
    }
}

impl fmt::Display for SignatureDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for a in &self.missing {
            writeln!(f, "missing signature {a}")?;
        }
        for a in &self.extra {
            writeln!(f, "extra signature {a}")?;
        }
        for (a, ms) in &self.mismatched {
            for m in ms {
                writeln!(f, "{a}: {m:?}")?;
            }
        }
        Ok(())
    }
}

/// Compares golden signatures with ours: entries are matched by their printed entry, then name,
/// signature source and prototype string are compared.
pub fn diff_signatures(golden: &[SignatureRow], ours: &[SignatureRow]) -> SignatureDiff {
    let g: BTreeMap<&str, &SignatureRow> = golden.iter().map(|r| (r.entry.as_str(), r)).collect();
    let o: BTreeMap<&str, &SignatureRow> = ours.iter().map(|r| (r.entry.as_str(), r)).collect();
    let mut diff = SignatureDiff::default();
    for (entry, gr) in &g {
        let Some(or) = o.get(entry) else {
            diff.missing.push(entry.to_string());
            continue;
        };
        let mut ms = Vec::new();
        if gr.name != or.name {
            ms.push(SignatureMismatch::Name { golden: gr.name.clone(), ours: or.name.clone() });
        }
        if gr.source != or.source {
            ms.push(SignatureMismatch::Source { golden: gr.source.clone(), ours: or.source.clone() });
        }
        if gr.prototype != or.prototype {
            ms.push(SignatureMismatch::Prototype { golden: gr.prototype.clone(), ours: or.prototype.clone() });
        }
        if !ms.is_empty() {
            diff.mismatched.insert(entry.to_string(), ms);
        }
    }
    diff.extra = o.keys().filter(|k| !g.contains_key(*k)).map(|k| k.to_string()).collect();
    diff
}

/// One defined data item from a `*.ghidra-data.tsv` golden (`Listing.getDefinedData`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DataRow {
    /// The address as Ghidra prints it: `00402004`, or `.strtab::000000f5` in an overlay block.
    pub address: String,
    pub length: u32,
    /// `DataType.getName()`: `string`, `pointer`, `Elf64_Dyn[24]`, ...
    pub data_type: String,
}

/// Parses a `*.ghidra-data.tsv` golden into rows in file order.
pub fn parse_data_tsv(text: &str) -> Result<Vec<DataRow>, ParityParseError> {
    let mut rows = Vec::new();
    for (line, l) in data_lines(text) {
        let f: Vec<&str> = l.split('\t').collect();
        if f.len() != 3 {
            return Err(err(line, format!("expected 3 columns, found {}", f.len())));
        }
        if f[0] == "address" {
            continue;
        }
        let length = f[1].parse().map_err(|_| err(line, format!("bad length {:?}", f[1])))?;
        rows.push(DataRow { address: f[0].to_string(), length, data_type: f[2].to_string() });
    }
    Ok(rows)
}

/// An address as Ghidra's `Address.toString()` prints it, lowercased: the default space bare
/// (`00402004`), any other space as `name::offset`.
pub fn ghidra_address_string(address: &Address) -> String {
    let offset = address.format(false, 8);
    if address.space().name() == "ram" {
        // a language with several physical spaces (RISC-V) prints `ram:010016ac`
        if address.space().shows_space_name() { format!("ram:{offset}") } else { offset }
    } else {
        format!("{}::{}", address.space().name(), offset).to_lowercase()
    }
}

/// The defined data of `program` as parity rows, in listing order.
pub fn data_from_program(program: &crate::program::database::program_db::ProgramDB) -> Vec<DataRow> {
    let listing = program.get_listing_store();
    let listing = listing.read().unwrap_or_else(|p| p.into_inner());
    listing
        .defined_data()
        .map(|d| DataRow {
            address: ghidra_address_string(d.address()),
            length: d.length() as u32,
            data_type: d.data_type().get_name(),
        })
        .collect()
}

/// Structured result of [`diff_data`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DataDiff {
    /// Rows (by address) in the golden but not ours.
    pub missing: Vec<DataRow>,
    /// Rows in ours but not the golden.
    pub extra: Vec<DataRow>,
    /// Address -> (golden, ours) where both sides have data starting there but length or data
    /// type differ.
    pub mismatched: BTreeMap<String, (DataRow, DataRow)>,
}

impl DataDiff {
    /// True when the two data lists agree exactly.
    pub fn is_empty(&self) -> bool {
        self.missing.is_empty() && self.extra.is_empty() && self.mismatched.is_empty()
    }
}

impl fmt::Display for DataDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for r in &self.missing {
            writeln!(f, "missing data {} {} {}", r.address, r.length, r.data_type)?;
        }
        for r in &self.extra {
            writeln!(f, "extra data {} {} {}", r.address, r.length, r.data_type)?;
        }
        for (g, o) in self.mismatched.values() {
            writeln!(f, "data {}: golden {} {} ours {} {}", g.address, g.length, g.data_type, o.length, o.data_type)?;
        }
        Ok(())
    }
}

/// Compares defined data by start address.
pub fn diff_data(golden: &[DataRow], ours: &[DataRow]) -> DataDiff {
    let g: BTreeMap<&str, &DataRow> = golden.iter().map(|r| (r.address.as_str(), r)).collect();
    let o: BTreeMap<&str, &DataRow> = ours.iter().map(|r| (r.address.as_str(), r)).collect();
    let mut diff = DataDiff::default();
    for r in golden {
        match o.get(r.address.as_str()) {
            None => diff.missing.push(r.clone()),
            Some(or) if **or != *r => {
                diff.mismatched.insert(r.address.clone(), (r.clone(), (**or).clone()));
            }
            Some(_) => {}
        }
    }
    diff.extra = ours.iter().filter(|r| !g.contains_key(r.address.as_str())).cloned().collect();
    diff
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, RwLock};

    use super::*;
    use crate::framework::db::DBHandle;
    use crate::program::database::map::AddressMapDB;
    use crate::program::database::symbol::namespace_manager::NamespaceManagerDB;
    use crate::program::model::address::{AddressSet, AddressSpace, AddressSpaceType, DefaultAddressFactory};
    use crate::program::model::symbol::SourceType;

    const FUNCS: &str = "# ghidra 12.2 x\n# entry\tname\n\
00401000\t_init\tfalse\t\tfalse\t00401000-0040101a\n\
00401030\tputs\ttrue\t00500000\tfalse\t00401030-00401035,00401040-00401041\n\
00401100\texit\tfalse\t\ttrue\t00401100-00401110\n";

    fn row(entry: u64, name: &str) -> FunctionRow {
        FunctionRow {
            entry,
            name: name.into(),
            is_thunk: false,
            thunk_target: None,
            thunk_external: None,
            no_return: false,
            body: vec![(entry, entry + 3)],
        }
    }

    #[test]
    fn parses_an_external_thunk_target_as_its_hex_id() {
        let rows = parse_functions_tsv(
            "00405018	exit	true	external:0000000a	true	00405018-00405018
",
        )
        .unwrap();
        assert_eq!(rows[0].thunk_external, Some(10));
        assert_eq!(rows[0].thunk_target, None);
        assert!(parse_functions_tsv("00405018	exit	true	external:zz	true	00405018-00405018
").is_err());
    }

    #[test]
    fn a_different_external_id_is_a_mismatch() {
        let mut golden = row(0x405008, "printf");
        golden.thunk_external = Some(2);
        let mut ours = golden.clone();
        ours.thunk_external = Some(3);
        let diff = diff_functions(&[golden], &[ours]);
        assert_eq!(
            diff.mismatched[&0x405008],
            vec![Mismatch::ThunkExternal { golden: Some(2), ours: Some(3) }]
        );
    }

    #[test]
    fn parses_functions_tsv() {
        let rows = parse_functions_tsv(FUNCS).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].entry, 0x401000);
        assert_eq!(rows[0].body, vec![(0x401000, 0x40101a)]);
        assert!(rows[1].is_thunk);
        assert_eq!(rows[1].thunk_target, Some(0x500000));
        assert_eq!(rows[1].body, vec![(0x401030, 0x401035), (0x401040, 0x401041)]);
        assert!(rows[2].no_return);
    }

    #[test]
    fn rejects_malformed_rows() {
        assert!(parse_functions_tsv("00401000\tf\tfalse\n").is_err());
        assert!(parse_functions_tsv("zz\tf\tfalse\t\tfalse\t1-2\n").is_err());
        assert!(parse_functions_tsv("1\tf\tmaybe\t\tfalse\t1-2\n").is_err());
        assert!(parse_functions_tsv("1\tf\tfalse\t\tfalse\t5-2\n").is_err());
        assert!(parse_calls_tsv("1\t2\n").is_err());
    }

    #[test]
    fn parses_calls_tsv_sorted() {
        let rows = parse_calls_tsv(
            "# h\n00401200\t00401000\tUNCONDITIONAL_CALL\n00401100\t00401000\tCOMPUTED_CALL\n",
        )
        .unwrap();
        assert_eq!(rows[0].from, 0x401100);
        assert_eq!(rows[1].ref_type, "UNCONDITIONAL_CALL");
    }

    #[test]
    fn identical_lists_have_empty_diff() {
        let a = vec![row(0x10, "a"), row(0x20, "b")];
        assert!(diff_functions(&a, &a.clone()).is_empty());
    }

    #[test]
    fn reports_missing_and_extra() {
        let golden = vec![row(0x10, "a"), row(0x20, "b")];
        let ours = vec![row(0x20, "b"), row(0x30, "c")];
        let d = diff_functions(&golden, &ours);
        assert_eq!(d.missing, vec![0x10]);
        assert_eq!(d.extra, vec![0x30]);
        assert!(d.mismatched.is_empty());
        assert!(d.to_string().contains("missing function 00000010"));
    }

    #[test]
    fn reports_property_mismatches() {
        let golden = vec![row(0x10, "a")];
        let mut o = row(0x10, "FUN_00000010");
        o.is_thunk = true;
        o.thunk_target = Some(0x40);
        o.no_return = true;
        o.body = vec![(0x10, 0x20)];
        let d = diff_functions(&golden, &[o]);
        let ms = &d.mismatched[&0x10];
        assert_eq!(ms.len(), 5);
        assert!(ms.contains(&Mismatch::Name { golden: "a".into(), ours: "FUN_00000010".into() }));
        assert!(ms.contains(&Mismatch::Thunk { golden: false, ours: true }));
        assert!(ms.contains(&Mismatch::ThunkTarget { golden: None, ours: Some(0x40) }));
        assert!(ms.contains(&Mismatch::NoReturn { golden: false, ours: true }));
        assert!(ms.contains(&Mismatch::Body { golden: vec![(0x10, 0x13)], ours: vec![(0x10, 0x20)] }));
    }

    #[test]
    fn parses_and_diffs_frames() {
        let rows = parse_frames_tsv(
            "# h\n# cols\n00401295\tunknown\t2147483647\t64\t-56:8:local_38,-16:8:local_10\n00401000\t__stdcall\t0\t8\t\n",
        )
        .unwrap();
        assert_eq!(rows[0].entry, 0x401000);
        assert_eq!(rows[0].stack_purge, 0);
        assert!(rows[0].variables.is_empty());
        assert_eq!(rows[1].local_size, 64);
        assert_eq!(rows[1].variables[0], FrameVariableRow { offset: -56, length: 8, name: "local_38".into() });
        assert!(parse_frames_tsv("1\tunknown\t1\t2\n").is_err());
        assert!(parse_frames_tsv("1\tunknown\tx\t2\t\n").is_err());
        assert!(parse_frames_tsv("1\tunknown\t1\t2\t-8:4\n").is_err());

        assert!(diff_frames(&rows, &rows.clone()).is_empty());
        let mut ours = rows.clone();
        ours[1].local_size = 56;
        ours[1].variables.pop();
        ours[0].calling_convention = "unknown".into();
        ours.push(FrameRow { entry: 0x500000, ..ours[0].clone() });
        ours.remove(0);
        let diff = diff_frames(&rows, &ours);
        assert_eq!(diff.missing, vec![0x401000]);
        assert_eq!(diff.extra, vec![0x500000]);
        assert_eq!(diff.mismatched[&0x401295].len(), 2);
        assert!(diff.to_string().contains("missing frame 00401000"));
    }

    #[test]
    fn parses_an_external_call_destination_as_its_hex_id() {
        let rows = parse_calls_tsv("# h\n140001295\texternal:00000021\tCOMPUTED_CALL\n140001296\t140001300\tUNCONDITIONAL_CALL\n")
            .unwrap();
        assert_eq!((rows[0].from, rows[0].to, rows[0].to_external), (0x140001295, 0x21, true));
        assert_eq!((rows[1].to, rows[1].to_external), (0x140001300, false));
        assert!(parse_calls_tsv("1\texternal:zz\tCOMPUTED_CALL\n").is_err());
    }

    #[test]
    fn diffs_calls() {
        let c = |f, t| CallRow { from: f, to: t, to_external: false, ref_type: "UNCONDITIONAL_CALL".into() };
        let (missing, extra) = diff_calls(&[c(1, 2), c(3, 4)], &[c(3, 4), c(5, 6)]);
        assert_eq!(missing, vec![c(1, 2)]);
        assert_eq!(extra, vec![c(5, 6)]);
    }

    #[test]
    fn rows_from_store_matches_parsed_golden() {
        let handle = Arc::new(RwLock::new(DBHandle::new().unwrap()));
        let space = AddressSpace::new("RAM", 32, 1, AddressSpaceType::Ram, 1);
        let factory = Arc::new(DefaultAddressFactory::new(vec![space.clone()]));
        let addr_map = Arc::new(RwLock::new(AddressMapDB::new(handle.clone(), factory).unwrap()));
        let ns = Arc::new(RwLock::new(NamespaceManagerDB::new(handle.clone(), addr_map.clone()).unwrap()));
        let mut symbols = SymbolManagerDB::new(handle, addr_map, ns, true).unwrap();
        let mut store = FunctionStore::new();

        let at = |o: i64| Address::new(space.clone(), o);
        let body = |s: i64, e: i64| AddressSet::from_start_end(at(s), at(e));
        let target = store
            .create_function("main", &at(0x401000), &body(0x401000, 0x40100f), SourceType::Imported, &mut symbols)
            .unwrap();
        let thunk = store
            .create_thunk_function("puts", &at(0x401030), &body(0x401030, 0x401035), target, SourceType::Imported, &mut symbols, &ExternalStore::new())
            .unwrap();
        store.set_no_return(target, true);
        let _ = thunk;

        let ours = rows_from_store(&store, &symbols, &ExternalStore::new());
        // a thunk reads its target's no-return flag (`Function.hasNoReturn`), as Ghidra exports it
        let golden = parse_functions_tsv(
            "00401000\tmain\tfalse\t\ttrue\t00401000-0040100f\n00401030\tputs\ttrue\t00401000\ttrue\t00401030-00401035\n",
        )
        .unwrap();
        assert_eq!(diff_functions(&golden, &ours), FunctionDiff::default());
    }

    #[test]
    fn checked_in_goldens_parse_and_are_non_empty() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/elf");
        // The goldens are generated by scripts/fixtures/gen_golden.sh, which needs the JDK that
        // the installed Ghidra demands. Until they are checked in there is nothing to parse;
        // once any exists, all four must.
        if !dir.join("funcs-O0.ghidra-functions.tsv").exists() {
            eprintln!("no Ghidra goldens checked in yet; run scripts/fixtures/gen_golden.sh");
            return;
        }
        for name in ["funcs-O0", "funcs-O2", "funcs-O0-pie", "funcs-O0-stripped"] {
            let f = std::fs::read_to_string(dir.join(format!("{name}.ghidra-functions.tsv"))).unwrap();
            let c = std::fs::read_to_string(dir.join(format!("{name}.ghidra-calls.tsv"))).unwrap();
            assert!(f.starts_with("# ghidra "), "{name}: version header");
            let funcs = parse_functions_tsv(&f).unwrap();
            let calls = parse_calls_tsv(&c).unwrap();
            assert!(!funcs.is_empty(), "{name}: no functions");
            assert!(!calls.is_empty(), "{name}: no calls");
        }
    }

    const DATA: &str = "# ghidra 12.2 x
# address	length	data_type
00400000	64	Elf64_Ehdr
00402004	15	string
.strtab::000000f5	29	string-utf8
";

    fn drow(address: &str, length: u32, data_type: &str) -> DataRow {
        DataRow { address: address.into(), length, data_type: data_type.into() }
    }

    #[test]
    fn parses_data_tsv_including_overlay_addresses() {
        let rows = parse_data_tsv(DATA).unwrap();
        assert_eq!(
            rows,
            vec![
                drow("00400000", 64, "Elf64_Ehdr"),
                drow("00402004", 15, "string"),
                drow(".strtab::000000f5", 29, "string-utf8"),
            ]
        );
        assert!(parse_data_tsv("00400000	64
").is_err());
        assert!(parse_data_tsv("00400000	x	byte
").is_err());
    }

    #[test]
    fn data_diff_separates_missing_extra_and_mismatched_rows() {
        let golden = vec![drow("00400000", 64, "Elf64_Ehdr"), drow("00400040", 4, "dword"), drow("00400050", 8, "pointer")];
        let ours = vec![drow("00400000", 64, "Elf64_Ehdr"), drow("00400050", 8, "pointer64"), drow("00400060", 1, "byte")];
        let diff = diff_data(&golden, &ours);
        assert_eq!(diff.missing, vec![drow("00400040", 4, "dword")]);
        assert_eq!(diff.extra, vec![drow("00400060", 1, "byte")]);
        assert_eq!(
            diff.mismatched.into_iter().collect::<Vec<_>>(),
            vec![("00400050".to_string(), (drow("00400050", 8, "pointer"), drow("00400050", 8, "pointer64")))]
        );
        assert!(diff_data(&golden, &golden).is_empty());
    }
}
