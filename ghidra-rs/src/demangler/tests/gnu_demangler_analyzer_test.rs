//! Port of `ghidra.app.plugin.core.analysis.GnuDemanglerAnalyzerTest`, less
//! `testUseDeprecatedOptionUpdatesAvailableFormats`.
//!
//! That one reads the choices of the Swing `EnumEditor` the analyzer registers for its format
//! option (`GnuOptionsEditor`, used only when not headless); this crate's analyzer registers no
//! editors, so it has nothing to read.
//!
//! The Java suite uses a `ToyProgramBuilder("test", true)` program with a `.text` block at
//! `0x0100` of `0x100` bytes; the release distribution does not ship Toy, so the program here is
//! an x86-64 one with the same block.

use std::collections::HashMap;

use crate::app::plugin::core::analysis::gnu_demangler_analyzer::{
    GnuDemanglerAnalyzer, OPTION_NAME_DEMANGLER_FORMAT, OPTION_NAME_USE_DEPRECATED_DEMANGLER,
};
use crate::app::plugin::core::analysis::test_support::{at, program_of_language, run_added, Block};
use crate::app::services::analyzer::Analyzer;
use crate::demangler::gnu::GnuDemanglerFormat;
use crate::framework::options::Options;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::symbol::{SourceType, SymbolTable};

/// What `program.getOptions("Analyzers")` holds for the analyzer: booleans and strings by name.
#[derive(Default)]
struct StoredOptions {
    booleans: HashMap<String, bool>,
    strings: HashMap<String, String>,
}

impl Options for StoredOptions {
    fn get_boolean(&self, option_name: &str, default_value: bool) -> bool {
        self.booleans.get(option_name).copied().unwrap_or(default_value)
    }

    fn get_string(&self, option_name: &str, default_value: &str) -> String {
        self.strings.get(option_name).cloned().unwrap_or_else(|| default_value.to_string())
    }
}

struct Fixture {
    program: ProgramDB,
    analyzer: GnuDemanglerAnalyzer,
    options: StoredOptions,
}

/// `setUp`.
fn fixture(test: &str) -> Option<Fixture> {
    let code = vec![0u8; 0x100];
    let program = program_of_language(
        test,
        "x86:LE:64:default",
        &[Block { name: ".text", start: 0x0100, bytes: &code, execute: false }],
    )?;
    Some(Fixture { program, analyzer: GnuDemanglerAnalyzer::new(), options: StoredOptions::default() })
}

impl Fixture {
    fn addr(&self, offset: i64) -> Address {
        at(&self.program, offset)
    }

    /// `createSymbol`: an `AddLabelCmd` with `SourceType.ANALYSIS`.
    fn create_symbol(&self, address: &Address, mangled: &str) {
        self.program
            .get_symbol_table()
            .write()
            .unwrap()
            .create_label(address, mangled, SourceType::Analysis)
            .unwrap();
    }

    fn analyze(&mut self) {
        run_added(&mut self.analyzer, &mut self.program, None);
    }

    /// `setOption`: set the boolean, then tell the analyzer, as no tool does.
    fn set_boolean(&mut self, name: &str, value: bool) {
        self.options.booleans.insert(name.to_string(), value);
        self.analyzer.options_changed(&self.options, &self.program);
    }

    /// `setFormat`.
    fn set_format(&mut self, format: GnuDemanglerFormat) {
        self.options.strings.insert(OPTION_NAME_DEMANGLER_FORMAT.to_string(), format.name().to_string());
        self.analyzer.options_changed(&self.options, &self.program);
    }

    fn symbol_named(&self, address: &Address, name: &str) -> bool {
        let symbols = self.program.get_symbol_table();
        let symbols = symbols.read().unwrap();
        symbols.get_symbols(address).unwrap().iter().any(|s| s.get_name() == name)
    }

    fn assert_demangled(&self, address: &Address, name: &str) {
        assert!(self.symbol_named(address, name), "Unable to find demangled symbol '{name}'");
    }

    fn assert_not_demangled(&self, address: &Address, name: &str) {
        assert!(!self.symbol_named(address, name), "Symbol should not have been demangled '{name}'");
    }
}

#[test]
fn test_demangle_multiple_symbols_at_an_address() {
    let Some(mut f) = fixture("test_demangle_multiple_symbols_at_an_address") else { return };
    let addr = f.addr(0x110);
    f.create_symbol(&addr, "_ZGV17globalVariableFoo");
    f.create_symbol(&addr, "_ZZ18__gthread_active_pvE20__gthread_active_ptr");
    f.create_symbol(&addr, "_ZGVZN10KDirLister11emitChangesEvE3dot");

    f.analyze();

    f.assert_demangled(&addr, "globalVariableFoo");
    f.assert_demangled(&addr, "__gthread_active_ptr");
    f.assert_demangled(&addr, "dot");
}

#[test]
fn test_deprecated_mangled_string_without_deprecated_demangler() {
    let Some(mut f) = fixture("test_deprecated_mangled_string_without_deprecated_demangler") else { return };
    // The below demangles to MsoDAL::VertFrame::__dt( (void)); note the (void) syntax, from
    // program Microsoft Entourage
    let addr = f.addr(0x110);
    f.create_symbol(&addr, "__dt__Q26MsoDAL9VertFrameFv");

    f.set_boolean(OPTION_NAME_USE_DEPRECATED_DEMANGLER, false);

    f.analyze();

    f.assert_not_demangled(&addr, "__dt");
}

#[test]
fn test_deprecated_mangled_string_with_deprecated_demangler() {
    let Some(mut f) = fixture("test_deprecated_mangled_string_with_deprecated_demangler") else { return };
    let addr = f.addr(0x110);
    f.create_symbol(&addr, "__dt__Q26MsoDAL9VertFrameFv");

    f.set_format(GnuDemanglerFormat::Auto);
    f.set_boolean(OPTION_NAME_USE_DEPRECATED_DEMANGLER, true);

    f.analyze();

    f.assert_demangled(&addr, "__dt");
}

#[test]
fn test_mangled_string_with_arguments_valid() {
    let Some(mut f) = fixture("test_mangled_string_with_arguments_valid") else { return };
    // The below demangles to std::io::Read::read_to_end
    let addr = f.addr(0x110);
    f.create_symbol(&addr, "_ZN3std2io4Read11read_to_end17hb85a0f6802e14499E");

    f.set_format(GnuDemanglerFormat::Rust);

    f.analyze();

    f.assert_demangled(&addr, "read_to_end");
}

#[test]
fn test_mangled_string_with_arguments_valid_but_wrong_format() {
    let Some(mut f) = fixture("test_mangled_string_with_arguments_valid_but_wrong_format") else { return };
    let addr = f.addr(0x110);
    f.create_symbol(&addr, "_ZN3std2io4Read11read_to_end17hb85a0f6802e14499E");

    f.set_format(GnuDemanglerFormat::Dlang);

    f.analyze();

    f.assert_not_demangled(&addr, "read_to_end");
}
