//! `MDMangBaseTest` and its configurations, driven from the generated case table.
//!
//! The Java suite is one class (`MDMangBaseTest`) run under several configurations
//! (`MDBaseTestConfiguration` and its subclasses); each `@Test` method sets `mangled` and some of
//! the four "truths" (`mdTruth`, `msTruth`, `ghTruth`, `ms2013Truth`) and calls one of
//! `demangleAndTest`, `demangleAndTestFunction32Bit` or `demangleAndTest16Bit`. The table in
//! [`md_mang_base_cases`] is that set of methods; this module is the configurations.

mod gnu_demangler_analyzer_test;
mod gnu_demangler_options_test;
mod gnu_demangler_parser2_test;
mod gnu_demangler_test;
mod gnu_demangler_parser_test;
mod gnu_test_support;
mod md_mang_base_cases;
mod md_mang_extra;
mod microsoft_demangler_extra_test;
mod microsoft_demangler_test;

use std::panic::{catch_unwind, AssertUnwindSafe};

use crate::demangler::md_mang::MdMang;
use crate::demangler::md_parsable_item::{DataType, Item};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Mode {
    /// `demangleAndTest()`.
    Plain,
    /// `demangleAndTestFunction32Bit()`.
    Function32,
    /// `demangleAndTest16Bit()`.
    Arch16,
}

pub(super) struct Case {
    pub name: &'static str,
    pub mangled: &'static str,
    pub md: Option<&'static str>,
    pub ms: Option<&'static str>,
    pub gh: Option<&'static str>,
    pub ms2013: Option<&'static str>,
    pub mode: Mode,
    /// `@Category(MDMangFailingTestCategory.class)` or `@Ignore` in the Java source.
    pub expected_failing: bool,
    /// What the Ghidra 12.2 `MicrosoftDmang.jar` actually prints for this symbol under the four
    /// configurations (Base, Ghidra, VS2015, VS2013), recorded by running the release classes.
    /// `"HANG"` marks a symbol on which the Java parser never returns.
    pub java: [&'static str; 4],
    /// What `MDMangParseInfo` prints, what `MDMangGenericize` prints after the generic symbol is
    /// demangled again (empty when that fails), and the generic symbol itself.
    pub extra: [&'static str; 3],
    /// FNV-1a (64-bit) of `MDMangParseInfo.getParseInfoIncremental()`, which is too large to
    /// store for every symbol.
    pub parse_info_hash: u64,
}

fn fnv1a(text: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in text.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// One `MDBaseTestConfiguration` subclass.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Config {
    Base,
    Ghidra,
    Vs2015,
    Vs2013,
}

impl Config {
    fn new_mang(self) -> MdMang {
        match self {
            Config::Base => MdMang::new(),
            Config::Ghidra => MdMang::new_ghidra(),
            Config::Vs2015 => MdMang::new_vs2015(),
            Config::Vs2013 => MdMang::new_vs2013(),
        }
    }

    /// `setTruth`.
    fn truth(self, c: &Case) -> Option<&'static str> {
        match self {
            Config::Base => c.md,
            Config::Ghidra => c.gh.or(c.md),
            Config::Vs2015 => c.ms,
            Config::Vs2013 => c.ms2013.or(c.ms),
        }
    }

    fn index(self) -> usize {
        match self {
            Config::Base => 0,
            Config::Ghidra => 1,
            Config::Vs2015 => 2,
            Config::Vs2013 => 3,
        }
    }

    /// `doDemangleSymbol`: the base and Ghidra configurations set `errorOnRemainingChars`.
    fn error_on_remaining_chars(self) -> bool {
        matches!(self, Config::Base | Config::Ghidra)
    }
}

/// `MDBaseTestConfiguration.isMangled`.
fn is_mangled(s: &str) -> bool {
    s.starts_with('?') || s.starts_with("__")
}

/// `MDBaseTestConfiguration.demangleAndTest`; returns a description of the mismatch, if any.
fn demangle_case(config: Config, c: &Case) -> (MdMang, Option<crate::demangler::md_parsable_item::ItemId>, String) {
    let mut mdm = config.new_mang();
    match c.mode {
        Mode::Plain => {
            mdm.set_is_function(false);
            mdm.set_architecture_size(64);
        }
        Mode::Function32 => {
            mdm.set_is_function(true);
            mdm.set_architecture_size(32);
        }
        Mode::Arch16 => {
            mdm.set_is_function(false);
            mdm.set_architecture_size(16);
        }
    }
    mdm.set_mangled_symbol(c.mangled);
    if config.error_on_remaining_chars() {
        mdm.set_error_on_remaining_chars(true);
    }
    let item = mdm.demangle().ok().flatten();
    let demangled = match item {
        Some(i) => mdm.to_string_of(i),
        None => String::new(),
    };
    (mdm, item, demangled)
}

/// The `assertTrue`/`assertEquals` of `demangleAndTest`, applied to Java's own output.
fn java_meets_truth(config: Config, c: &Case) -> bool {
    match config.truth(c) {
        Some(truth) => {
            let java = c.java[config.index()];
            if truth == c.mangled && is_mangled(c.mangled) {
                java.is_empty()
            } else {
                truth == java
            }
        }
        None => false,
    }
}

fn run_case(config: Config, c: &Case) -> Result<(), String> {
    let truth = match config.truth(c) {
        Some(t) => t,
        None => return Err("no truth available for this configuration".to_string()),
    };
    let (mdm, item, demangled) = demangle_case(config, c);
    if truth == c.mangled && is_mangled(c.mangled) {
        if !demangled.is_empty() {
            return Err(format!("expected no demangling, got {demangled:?}"));
        }
    } else if truth != demangled {
        return Err(format!("expected {truth:?}\n          got {demangled:?}"));
    }
    if c.mangled.starts_with(".?A") {
        let is_data = matches!(item.map(|i| mdm.item_of(i)), Some(Item::Data(DataType { .. })));
        if !is_data {
            return Err("expected a data type item".to_string());
        }
    }
    Ok(())
}

/// Runs every non-failing case under `config`, returning the failures.
fn run_all(config: Config) -> Vec<String> {
    let mut failures = Vec::new();
    for c in md_mang_base_cases::CASES {
        if c.expected_failing || !java_meets_truth(config, c) {
            continue;
        }
        let result = catch_unwind(AssertUnwindSafe(|| run_case(config, c)));
        match result {
            Ok(Ok(())) => {}
            Ok(Err(msg)) => failures.push(format!("{} [{}]\n  mangled: {}\n  {}", c.name, c.mode as u8, c.mangled, msg)),
            Err(_) => failures.push(format!("{}\n  mangled: {}\n  PANIC", c.name, c.mangled)),
        }
    }
    failures
}

fn assert_config(config: Config) {
    let failures = run_all(config);
    assert!(
        failures.is_empty(),
        "{config:?}: {} of {} cases failed:\n{}",
        failures.len(),
        md_mang_base_cases::CASES.len(),
        failures.join("\n")
    );
}

/// Every symbol, including the ones Java's own test suite marks as failing or that its truth
/// strings disagree with, must print exactly what the release Java classes print.
fn assert_matches_java(config: Config) {
    let mut failures = Vec::new();
    for c in md_mang_base_cases::CASES {
        let java = c.java[config.index()];
        if java == "HANG" {
            continue;
        }
        let result = catch_unwind(AssertUnwindSafe(|| demangle_case(config, c).2));
        match result {
            Ok(out) if out == java => {}
            Ok(out) => failures.push(format!("{}
  mangled: {}
  java: {java:?}
  rust: {out:?}", c.name, c.mangled)),
            Err(_) => failures.push(format!("{}
  mangled: {}
  PANIC", c.name, c.mangled)),
        }
    }
    assert!(
        failures.is_empty(),
        "{config:?}: {} of {} symbols differ from Java:
{}",
        failures.len(),
        md_mang_base_cases::CASES.len(),
        failures.join("
")
    );
}

/// Runs one case against `mdm`, as the Java oracle does: the same mode set-up, with
/// `errorOnRemainingChars`.
fn run_with(mut mdm: MdMang, c: &Case) -> (MdMang, Option<crate::demangler::md_parsable_item::ItemId>, String) {
    match c.mode {
        Mode::Plain => {
            mdm.set_is_function(false);
            mdm.set_architecture_size(64);
        }
        Mode::Function32 => {
            mdm.set_is_function(true);
            mdm.set_architecture_size(32);
        }
        Mode::Arch16 => {
            mdm.set_is_function(false);
            mdm.set_architecture_size(16);
        }
    }
    mdm.set_mangled_symbol(c.mangled);
    mdm.set_error_on_remaining_chars(true);
    let item = mdm.demangle().ok().flatten();
    let out = match item {
        Some(i) => mdm.to_string_of(i),
        None => String::new(),
    };
    (mdm, item, out)
}

/// `MDMangParseInfo`: the printed result and the incremental parse trace.
#[test]
fn md_mang_parse_info_matches_java() {
    let mut failures = Vec::new();
    for c in md_mang_base_cases::CASES {
        if c.extra[0] == "HANG" {
            continue;
        }
        let result = catch_unwind(AssertUnwindSafe(|| {
            let (mdm, _item, out) = run_with(MdMang::new_parse_info(), c);
            (out, fnv1a(&mdm.get_parse_info_incremental()))
        }));
        match result {
            Ok((out, hash)) if out == c.extra[0] && hash == c.parse_info_hash => {}
            Ok((out, hash)) => failures.push(format!(
                "{}
  mangled: {}
  java out: {:?}
  rust out: {out:?}
  hash java {:#x} rust {hash:#x}",
                c.name, c.mangled, c.extra[0], c.parse_info_hash
            )),
            Err(_) => failures.push(format!("{}
  mangled: {}
  PANIC", c.name, c.mangled)),
        }
    }
    assert!(failures.is_empty(), "{} symbols differ from Java:
{}", failures.len(), failures.join("
"));
}

/// `MDMangGenericize`: the generic symbol, and the output after it is demangled again.
#[test]
fn md_mang_genericize_matches_java() {
    let mut failures = Vec::new();
    for c in md_mang_base_cases::CASES {
        if c.extra[1] == "HANG" {
            continue;
        }
        let result = catch_unwind(AssertUnwindSafe(|| {
            let (mdm, item, mut out) = run_with(MdMang::new_genericize(), c);
            let mut generic = String::new();
            if item.is_some() {
                generic = mdm.get_generic_symbol();
                let mut again = MdMang::new();
                again.set_mangled_symbol(&generic);
                again.set_error_on_remaining_chars(true);
                if again.demangle().ok().flatten().is_none() {
                    out = String::new();
                }
            }
            (out, generic)
        }));
        match result {
            Ok((out, generic)) if out == c.extra[1] && generic == c.extra[2] => {}
            Ok((out, generic)) => failures.push(format!(
                "{}
  mangled: {}
  java: {:?} / {:?}
  rust: {out:?} / {generic:?}",
                c.name, c.mangled, c.extra[1], c.extra[2]
            )),
            Err(_) => failures.push(format!("{}
  mangled: {}
  PANIC", c.name, c.mangled)),
        }
    }
    assert!(failures.is_empty(), "{} symbols differ from Java:
{}", failures.len(), failures.join("
"));
}

#[test]
fn md_mang_matches_java_base() {
    assert_matches_java(Config::Base);
}

#[test]
fn md_mang_matches_java_ghidra() {
    assert_matches_java(Config::Ghidra);
}

#[test]
fn md_mang_matches_java_vs2015() {
    assert_matches_java(Config::Vs2015);
}

#[test]
fn md_mang_matches_java_vs2013() {
    assert_matches_java(Config::Vs2013);
}

#[test]
fn md_mang_base_test_base_configuration() {
    assert_config(Config::Base);
}

#[test]
fn md_mang_base_test_ghidra_configuration() {
    assert_config(Config::Ghidra);
}

#[test]
fn md_mang_base_test_vs2015_configuration() {
    assert_config(Config::Vs2015);
}

#[test]
fn md_mang_base_test_vs2013_configuration() {
    assert_config(Config::Vs2013);
}
