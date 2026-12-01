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

fn parse_hex(s: &str, line: usize) -> Result<u64, ParityParseError> {
    u64::from_str_radix(s, 16).map_err(|_| err(line, format!("bad hex address {s:?}")))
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
}
