//! The Decompiler window (Java `DecompilerProvider`, `DecompilerPanel`, `ClangLayoutController`): the C of
//! the function at the current location as styled lines.
//!
//! [`DecompilerText`] turns the decompiler's markup (`DecompileResults::get_c_code_markup`, printed into
//! lines by `PrettyPrinter`) into [`StyledRun`]s: each token takes its theme color id from
//! `DecompileOptions` (`syntax_color_id`), a function name takes the layout controller's function color,
//! and a token with an address is a link.
//!
//! # Links
//!
//! * `addr:<hex>` is the address of the token's p-code op (a click moves the current location there);
//! * `goto:<callee>` is a function name in a direct call, `<callee>` the entry of the called function
//!   (a double click goes there). When the token also has an address, the link is
//!   `goto:<callee>@<address>` so that a single click can still move the location to the call.
//!
//! All numbers are lower-case hex without a prefix. Indentation is a plain run.

use ghidra_rs::app::decompiler::decompile_options::{syntax_color_id, BACKGROUND_COLOR_ID, EXTERNAL_FUNCTION_COLOR_ID};
use ghidra_rs::app::decompiler::{clang_token, ClangToken, ClangTokenKind, DecompileResults, PrettyPrinter};
use ghidra_rs::program::database::ProgramDB;
use ghidra_rs::program::model::address::Address;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::view_models::{StyledRun, TextModel};

/// The theme color id of a call to a function of the program (`SymbolInspector`'s color of a function
/// symbol, which `ClangLayoutController.getFunctionColor` uses for a function that is not external).
pub const FUNCTION_COLOR_ID: &str = "color.fg.listing.function.name";
/// The theme color id of a call to a thunk of the program (`SymbolInspector`'s color of a thunk).
pub const THUNK_COLOR_ID: &str = "color.fg.listing.function.name.thunk";
/// The theme color id of an error message (`DecompileOptions.getErrorColor`).
pub const ERROR_COLOR_ID: &str = "color.fg.decompiler.error";
/// The theme color id of the window's background, for a renderer to paint (`DecompileOptions`).
pub const BACKGROUND: &str = BACKGROUND_COLOR_ID;

/// What `ClangLayoutController.getFunctionColor` sees of the function a name token stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Callee {
    /// A function of the program.
    Function,
    /// A thunk of the program.
    Thunk,
    /// An external function, or a thunk of one: all of them one color.
    External,
    /// No function (`isValidFunction` is false): the token takes `syntaxColor[FUNCTION_COLOR]`, which
    /// is unset, so the error color.
    Invalid,
}

/// The lines of the Decompiler window: styled runs, built once, handed out one line at a time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DecompilerText {
    lines: Vec<Vec<StyledRun>>,
    /// The entry of the function shown, if the text is a decompile.
    entry: Option<u64>,
}

impl DecompilerText {
    /// The text of a decompile, without a program to look the called functions up in: every function
    /// name is a call to a function of the program.
    pub fn from_results(results: &DecompileResults) -> Self {
        Self::build(results, &|_| Callee::Function)
    }

    /// The text of a decompile of a function of `program`: a function name is colored by what it calls
    /// (an external function, or a thunk of one, in the external function color).
    pub fn from_results_in(results: &DecompileResults, program: &ProgramDB) -> Self {
        Self::build(results, &|entry| classify(program, entry))
    }

    /// A message in place of C (`EmptyDecompileData`, `DecompileData.getErrorMessage`): one run per
    /// line, in the error color when `error`, else in the toolkit's text color.
    pub fn message(text: &str, error: bool) -> Self {
        let color = error.then(|| ERROR_COLOR_ID.to_owned());
        let lines = text.split('\n').map(|l| vec![StyledRun { text: l.to_owned(), color_id: color.clone(), ..StyledRun::default() }]).collect();
        Self { lines, entry: None }
    }

    /// The entry point of the function shown, `None` for a message.
    pub fn function_entry(&self) -> Option<u64> {
        self.entry
    }

    /// The text of line `index` as one string (indentation and tokens), empty when out of range.
    pub fn line_text(&self, index: usize) -> String {
        self.lines.get(index).map(|runs| runs.iter().map(|r| r.text.as_str()).collect()).unwrap_or_default()
    }

    fn build(results: &DecompileResults, callee: &dyn Fn(&Address) -> Callee) -> Self {
        let Some(markup) = results.get_c_code_markup() else {
            return Self::message(results.get_error_message().unwrap_or("Unknown Error"), true);
        };
        let own_name = results.function_name();
        let printer = PrettyPrinter::without_function(markup, None);
        let mut lines = Vec::with_capacity(printer.get_lines().len());
        for line in printer.get_lines() {
            let mut runs = Vec::with_capacity(line.get_num_tokens() + 1);
            let indent = line.get_indent_string();
            if !indent.is_empty() {
                runs.push(StyledRun::plain(indent));
            }
            for token in line.get_all_tokens() {
                runs.push(run_of(token.as_ref(), own_name, callee));
            }
            lines.push(runs);
        }
        Self { lines, entry: results.function_entry().map(|a| a.offset() as u64) }
    }
}

impl TextModel for DecompilerText {
    fn line_count(&self) -> usize {
        self.lines.len()
    }

    fn line(&self, index: usize) -> Vec<StyledRun> {
        self.lines.get(index).cloned().unwrap_or_default()
    }
}

/// A [`DecompilerText`] shared between the window and the controller that swaps it.
#[derive(Clone, Default)]
pub struct SharedDecompilerText(Arc<Mutex<DecompilerText>>);

impl SharedDecompilerText {
    /// Shares `text`.
    pub fn new(text: DecompilerText) -> Self {
        Self(Arc::new(Mutex::new(text)))
    }

    fn lock(&self) -> MutexGuard<'_, DecompilerText> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Replaces the text every holder shows.
    pub fn set(&self, text: DecompilerText) {
        *self.lock() = text;
    }

    /// The entry of the function shown, `None` for a message.
    pub fn function_entry(&self) -> Option<u64> {
        self.lock().function_entry()
    }

    /// The text of line `index`, empty when out of range.
    pub fn line_text(&self, index: usize) -> String {
        self.lock().line_text(index)
    }
}

impl TextModel for SharedDecompilerText {
    fn line_count(&self) -> usize {
        self.lock().line_count()
    }

    fn line(&self, index: usize) -> Vec<StyledRun> {
        self.lock().line(index)
    }
}

/// The run of one token: its text, theme color and link.
fn run_of(token: &dyn ClangToken, own_name: &str, callee: &dyn Fn(&Address) -> Callee) -> StyledRun {
    let site = token.get_min_address().map(|a| a.offset() as u64);
    let mut run = StyledRun { text: token.get_text().to_owned(), ..StyledRun::default() };
    run.link = site.map(|a| format!("addr:{a:x}"));
    if token.kind() == ClangTokenKind::FuncName {
        match token.callee_entry() {
            Some(entry) => {
                let target = entry.offset() as u64;
                run.color_id = Some(function_color(callee(&entry)).to_owned());
                run.link = Some(match site {
                    Some(site) => format!("goto:{target:x}@{site:x}"),
                    None => format!("goto:{target:x}"),
                });
            }
            // the name in the function's own prototype (`parent instanceof ClangFuncProto`)
            None if token.get_text() == own_name => run.color_id = Some(function_color(Callee::Function).to_owned()),
            None => run.color_id = Some(function_color(Callee::Invalid).to_owned()),
        }
        return run;
    }
    // `ClangLayoutController.getTokenColor`: the syntax color, the error color when it has none
    run.color_id = Some(syntax_color_id(token.get_syntax_type()).unwrap_or_else(|| syntax_color_id(clang_token::ERROR_COLOR).unwrap_or(ERROR_COLOR_ID)).to_owned());
    run
}

fn function_color(callee: Callee) -> &'static str {
    match callee {
        Callee::Function => FUNCTION_COLOR_ID,
        Callee::Thunk => THUNK_COLOR_ID,
        Callee::External => EXTERNAL_FUNCTION_COLOR_ID,
        Callee::Invalid => ERROR_COLOR_ID,
    }
}

/// `DecompilerUtils.getFunction` then `getFunctionColor`: the function at `entry` (an external one
/// through a thunk too).
fn classify(program: &ProgramDB, entry: &Address) -> Callee {
    let store = program.get_function_store();
    let store = store.read().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(function) = store.function_at(entry) else { return Callee::Invalid };
    if function.is_external() {
        return Callee::External;
    }
    if !function.is_thunk() {
        return Callee::Function;
    }
    // `getThunkedFunction(true)`: follow the chain to the end
    let (mut id, mut hops) = (function.thunk_target(), 0);
    while let Some(next) = id.filter(|_| hops < 32) {
        if store.is_external(next) {
            return Callee::External;
        }
        id = store.function(next).and_then(|f| f.thunk_target());
        hops += 1;
    }
    Callee::Thunk
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghidra_rs::app::decompiler::{DecompInterface, DecompileOptions};
    use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
    use ghidra_rs::decompiler::core::address::Address as CoreAddress;
    use ghidra_rs::decompiler::core::arch::{Architecture, ProgramDbDecompilerProgram};
    use ghidra_rs::util::task::DummyMonitor;
    use std::path::{Path, PathBuf};

    use crate::program_import::{import_elf, AnalysisMode};

    fn fixtures() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures")
    }

    fn code_address(program: &ProgramDB, offset: u64) -> Address {
        let decomp = ProgramDbDecompilerProgram::new(program).unwrap();
        let code = Architecture::from_program(&decomp).unwrap().default_code_space();
        decomp.to_model_address(&CoreAddress::new(code, offset)).unwrap()
    }

    /// `(entry, name, C text)` of the golden C of a fixture, in entry order.
    fn golden_c(dir: &Path) -> Vec<(u64, String, String)> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            let file = path.file_name().unwrap().to_string_lossy().to_string();
            let Some(stem) = file.strip_suffix(".c") else { continue };
            let (entry, name) = stem.split_once('_').unwrap();
            let text = std::fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
            out.push((u64::from_str_radix(entry, 16).unwrap(), name.to_string(), text));
        }
        out.sort();
        out
    }

    /// The text without the blank lines around it and without trailing blanks (as `decompiler_c_output`).
    fn trimmed(text: &str) -> String {
        text.trim_matches('\n').lines().map(str::trim_end).collect::<Vec<_>>().join("\n")
    }

    /// The functions of `funcs-O2` whose C is exactly stock's (`O2_MUST_MATCH` of `decompiler_c_output`).
    const EXACT: [&str; 14] = [
        "_start",
        "_dl_relocate_static_pie",
        "deregister_tm_clones",
        "register_tm_clones",
        "__do_global_dtors_aux",
        "triple",
        "leaf_add",
        "apply",
        "classify",
        "die",
        "_fini",
        "main",
        "fact",
        "_init",
    ];

    fn imported() -> Option<(crate::program_import::ImportedProgram, PathBuf)> {
        let dist = require_ghidra_distribution("decompiler_window")?;
        let imported = import_elf(&fixtures().join("elf/funcs-O2"), &dist, AnalysisMode::Default).unwrap();
        Some((imported, dist))
    }

    /// Decompiles each of `entries` as the goldens were made (`decompiler_c_output::compare_fixture`).
    fn decompile(program: &ProgramDB, entry: u64) -> DecompileResults {
        let mut iface = DecompInterface::new();
        let mut options = DecompileOptions::new();
        options.set_proto_eval_model("default");
        assert!(iface.set_options(options));
        assert!(iface.open_program(program));
        assert!(iface.toggle_c_code(true));
        iface.decompile_function_at(&code_address(program, entry), 0, &DummyMonitor)
    }

    #[test]
    fn the_decompiler_window_shows_stocks_c() {
        let Some((imported, _)) = imported() else { return };
        let program = imported.live.as_ref().expect("a live program").program();
        let gold = golden_c(&fixtures().join("elf/funcs-O2.ghidra-c"));
        let mut iface = DecompInterface::new();
        let mut options = DecompileOptions::new();
        options.set_proto_eval_model("default");
        assert!(iface.set_options(options));
        assert!(iface.open_program(program));
        assert!(iface.toggle_c_code(true));
        let mut checked = 0;
        for (entry, name, stock) in &gold {
            if !EXACT.contains(&name.as_str()) {
                continue;
            }
            let results = iface.decompile_function_at(&code_address(program, *entry), 0, &DummyMonitor);
            assert!(results.decompile_completed(), "{name}: {:?}", results.get_error_message());
            for text in [DecompilerText::from_results(&results), DecompilerText::from_results_in(&results, program)] {
                let shown: Vec<String> = (0..text.line_count()).map(|i| text.line(i).iter().map(|r| r.text.as_str()).collect::<String>()).collect();
                assert_eq!(trimmed(&shown.join("\n")), trimmed(stock), "{name}");
                assert_eq!(text.function_entry(), Some(*entry), "{name}");
            }
            checked += 1;
        }
        assert_eq!(checked, EXACT.len(), "a golden function is missing");
    }

    #[test]
    fn the_styles_of_main_follow_the_tokens() {
        let Some((imported, _)) = imported() else { return };
        let program = imported.live.as_ref().expect("a live program").program();
        let gold = golden_c(&fixtures().join("elf/funcs-O2.ghidra-c"));
        let (entry, _, _) = gold.iter().find(|(_, n, _)| n == "main").expect("main");
        let results = decompile(program, *entry);
        let text = DecompilerText::from_results_in(&results, program);
        let runs: Vec<StyledRun> = (0..text.line_count()).flat_map(|i| text.line(i)).collect();

        let ret = runs.iter().find(|r| r.text == "return").expect("a return");
        assert_eq!(ret.color_id.as_deref(), Some("color.fg.decompiler.keyword"));

        // a call: a goto link to the callee's entry, carrying the call's address, in a function color
        let call = runs.iter().find(|r| r.link.as_deref().is_some_and(|l| l.starts_with("goto:"))).expect("a call");
        let link = call.link.as_deref().unwrap();
        let (callee, site) = link["goto:".len()..].split_once('@').expect("the call site");
        let callee = u64::from_str_radix(callee, 16).unwrap();
        u64::from_str_radix(site, 16).expect("a hex call site");
        let store = program.get_function_store();
        let store = store.read().unwrap();
        let target = store.function_at(&code_address(program, callee)).expect("the callee is a function");
        let expected = if target.is_external() || target.thunk_target().is_some_and(|t| store.is_external(t)) {
            EXTERNAL_FUNCTION_COLOR_ID
        } else {
            FUNCTION_COLOR_ID
        };
        assert!(call.color_id.as_deref() == Some(expected) || call.color_id.as_deref() == Some(THUNK_COLOR_ID), "{call:?}");

        // every run with an address has an addr: (or goto:) link, every link parses
        let addresses = runs.iter().filter(|r| r.link.is_some()).count();
        assert!(addresses > 0, "no links at all");
        for r in runs.iter().filter(|r| r.link.is_some()) {
            let link = r.link.as_deref().unwrap();
            let (kind, rest) = link.split_once(':').unwrap();
            assert!(kind == "addr" || kind == "goto", "{link}");
            for part in rest.split('@') {
                u64::from_str_radix(part, 16).unwrap_or_else(|_| panic!("bad link {link}"));
            }
        }
        // the indentation of a nested line is a plain run
        assert!(runs.iter().any(|r| r.link.is_none() && r.color_id.is_none() && r.text.chars().all(|c| c == ' ') && !r.text.is_empty()));
    }

    #[test]
    fn a_message_is_one_run_per_line_in_the_error_color_when_it_is_one() {
        let ok = DecompilerText::message("No Function", false);
        assert_eq!((ok.line_count(), ok.line_text(0)), (1, "No Function".to_owned()));
        assert_eq!(ok.line(0), vec![StyledRun::plain("No Function")]);
        assert_eq!(ok.function_entry(), None);
        let bad = DecompilerText::message("Decompile timeout\nsecond line", true);
        assert_eq!(bad.line_count(), 2);
        assert_eq!(bad.line(1)[0].color_id.as_deref(), Some("color.fg.decompiler.error"));
        assert!(bad.line(2).is_empty(), "out of range is empty");
    }

    #[test]
    fn a_huge_text_hands_out_a_line_without_rebuilding() {
        let big = DecompilerText { lines: (0..300_000).map(|i| vec![StyledRun::plain(format!("line {i}"))]).collect(), entry: Some(1) };
        assert_eq!(big.line_count(), 300_000);
        let shared = SharedDecompilerText::new(big);
        let start = std::time::Instant::now();
        for i in (0..300_000).step_by(7) {
            assert_eq!(shared.line(i)[0].text, format!("line {i}"));
        }
        // one clone of one line each: a rebuild per line would take minutes
        assert!(start.elapsed() < std::time::Duration::from_secs(5), "{:?}", start.elapsed());
    }
}
