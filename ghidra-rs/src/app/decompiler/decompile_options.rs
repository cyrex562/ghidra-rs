//! Port of the analysis half of `ghidra.app.decompiler.DecompileOptions`: the options that the
//! in-process decompiler ([`DecompInterface`](super::DecompInterface)) honours.
//!
//! Java's class mixes three things: the analysis options sent to the native process
//! (`encode`), the display options of the Swing component (colours, mouse buttons, brace style,
//! comment style, integer format ...), and the `grabFromProgram`/`registerOptions` plumbing that
//! reads and registers them in a tool's option store. Only the first group changes what the Rust
//! decompiler core computes, and only the options that the core implements are fields here; each
//! field names the Java option it stands for. The display options belong to the printing
//! half of the core (`decompiler::core::print`) and to the UI model and are not fields of this
//! struct until those exist.
//!
//! Options Java sends that the core has no switch for yet (and so are not fields): "Infer constant
//! pointers", "Recover -for- loops", "Alias Blocking", "Simplify bitfield access" (the `bitfields`
//! rule group is registered, but the C++ default is also "on" and nothing reads the toggle),
//! "Print 'NULL'", in-place operators, the namespace strategy, and the NaN
//! `Compare` mode (the core has the `All` switch only).

use crate::decompiler::core::arch::{SPLIT_ARRAY, SPLIT_POINTER, SPLIT_STRUCT};
use crate::decompiler::core::flow::{flow_flags, FlowOptions};

/// `DecompileOptions.SUGGESTED_DECOMPILE_TIMEOUT_SECS`.
pub const SUGGESTED_DECOMPILE_TIMEOUT_SECS: i32 = 30;
/// `DecompileOptions.SUGGESTED_MAX_INSTRUCTIONS`.
pub const SUGGESTED_MAX_INSTRUCTIONS: u32 = 100_000;
/// `DecompileOptions.SUGGESTED_MAX_JUMPTABLE_ENTRIES`.
pub const SUGGESTED_MAX_JUMPTABLE_ENTRIES: u32 = 1024;
/// `DecompileOptions.SUGGESTED_MAX_BADDATA`.
pub const SUGGESTED_MAX_BADDATA: u32 = 4;

/// `DecompileOptions.NanIgnoreEnum`: which floating-point comparisons ignore NaN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NanIgnore {
    /// Print NaN checks everywhere.
    None,
    /// Ignore NaN in comparisons (the default).
    Compare,
    /// Ignore NaN everywhere.
    All,
}

/// The decompiler options that change the recovered data-flow, with Java's defaults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecompileOptions {
    /// "Analysis.Simplify predication": the `conditionalexe` rule group (default on).
    pub predicate: bool,
    /// "Analysis.Respect readonly flags": read-only memory propagates as constants (default on).
    pub read_only: bool,
    /// "Analysis.Eliminate unreachable code": the `unreachable` action group (default on).
    pub eliminate_unreachable: bool,
    /// "Analysis.Simplify extended integer operations": the `doubleprecis` group (default on).
    pub simplify_double_precision: bool,
    /// "Analysis.Ignore unimplemented instructions": treat them as no-ops (default off).
    pub ignore_unimplemented: bool,
    /// "Analysis.Split structure/array/pointer": the `<splitdatatype>` option, as `struct`.
    pub split_structures: bool,
    /// The `<splitdatatype>` option, as `array`.
    pub split_arrays: bool,
    /// The `<splitdatatype>` option, as `pointer`.
    pub split_pointers: bool,
    /// "Analysis.NaN operations".
    pub nan_ignore: NanIgnore,
    /// Maximum instructions in a function (`maxIntructionsPer`).
    pub max_instructions_per: u32,
    /// Maximum entries of one jump table (`maxJumpTableEntries`).
    pub max_jump_table_entries: u32,
    /// Maximum bad instructions in a function (`maxBadData`).
    pub max_bad_data: u32,
    /// `protoEvalModel` (the `<protoeval>` option): the prototype model the decompiler assumes for a
    /// function whose model is not set. `Some("default")` is the compiler specification's default
    /// model, so that no `<resolveprototype>` merge is tried, as for a Java `DecompileOptions` that
    /// was not filled by `grabFromProgram` (the stock-C goldens). `None` leaves the specification's
    /// own `<eval_current_prototype>`, which is what `grabFromProgram` makes of the option and what
    /// the analyzers run with.
    pub proto_eval_model: Option<String>,
}

impl Default for DecompileOptions {
    fn default() -> Self {
        DecompileOptions {
            predicate: true,
            read_only: true,
            eliminate_unreachable: true,
            simplify_double_precision: true,
            ignore_unimplemented: false,
            split_structures: true,
            split_arrays: true,
            split_pointers: true,
            nan_ignore: NanIgnore::Compare,
            max_instructions_per: SUGGESTED_MAX_INSTRUCTIONS,
            max_jump_table_entries: SUGGESTED_MAX_JUMPTABLE_ENTRIES,
            max_bad_data: SUGGESTED_MAX_BADDATA,
            proto_eval_model: None,
        }
    }
}

impl DecompileOptions {
    /// The defaults (`new DecompileOptions()`).
    pub fn new() -> Self {
        Self::default()
    }

    /// `isEliminateUnreachable`.
    pub fn is_eliminate_unreachable(&self) -> bool {
        self.eliminate_unreachable
    }

    /// `setEliminateUnreachable`.
    pub fn set_eliminate_unreachable(&mut self, val: bool) {
        self.eliminate_unreachable = val;
    }

    /// `getMaxInstructions`.
    pub fn max_instructions(&self) -> u32 {
        self.max_instructions_per
    }

    /// `setMaxInstructions`.
    pub fn set_max_instructions(&mut self, num: u32) {
        self.max_instructions_per = num;
    }

    /// `getProtoEvalModel`.
    pub fn proto_eval_model(&self) -> Option<&str> {
        self.proto_eval_model.as_deref()
    }

    /// `setProtoEvalModel`.
    pub fn set_proto_eval_model(&mut self, name: &str) {
        self.proto_eval_model = Some(name.to_string());
    }

    /// `getMaxJumpTableEntries`.
    pub fn max_jump_table_entries(&self) -> u32 {
        self.max_jump_table_entries
    }

    /// `setMaxJumpTableEntries`.
    pub fn set_max_jump_table_entries(&mut self, num: u32) {
        self.max_jump_table_entries = num;
    }

    /// The `<splitdatatype>` bits (`OptionSplitDatatypes`).
    pub(crate) fn split_config(&self) -> u32 {
        let mut config = 0;
        if self.split_structures {
            config |= SPLIT_STRUCT;
        }
        if self.split_arrays {
            config |= SPLIT_ARRAY;
        }
        if self.split_pointers {
            config |= SPLIT_POINTER;
        }
        config
    }

    /// The flow settings these options give (`ignoreunimplemented`, `maxinstruction`,
    /// `baddatacount`), starting from the architecture default and adding `jump_loads` when the
    /// caller asked for the jump-table load records (`toggleJumpLoads`).
    pub(crate) fn flow_options(&self, jump_loads: bool) -> FlowOptions {
        let mut flags = FlowOptions::default().flags;
        if self.ignore_unimplemented {
            flags |= flow_flags::IGNORE_UNIMPLEMENTED;
        }
        if jump_loads {
            flags |= flow_flags::RECORD_JUMPLOADS;
        }
        FlowOptions { flags, max_instructions: self.max_instructions_per, max_baddata: self.max_bad_data }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_javas() {
        let mut o = DecompileOptions::new();
        assert!(o.predicate && o.read_only && o.eliminate_unreachable && o.simplify_double_precision);
        assert!(!o.ignore_unimplemented);
        assert_eq!(o.nan_ignore, NanIgnore::Compare);
        assert_eq!(o.max_instructions(), 100_000);
        assert_eq!(o.max_jump_table_entries(), 1024);
        assert_eq!(o.proto_eval_model(), None);
        o.set_proto_eval_model("default");
        assert_eq!(o.proto_eval_model(), Some("default"));
        assert_eq!(o.split_config(), SPLIT_STRUCT | SPLIT_ARRAY | SPLIT_POINTER);
        assert_eq!(o.flow_options(false), FlowOptions::default());
    }

    #[test]
    fn options_change_flow_settings() {
        let mut o = DecompileOptions::new();
        o.ignore_unimplemented = true;
        o.set_max_instructions(50);
        let f = o.flow_options(true);
        assert_ne!(f.flags & flow_flags::IGNORE_UNIMPLEMENTED, 0);
        assert_ne!(f.flags & flow_flags::RECORD_JUMPLOADS, 0);
        assert_ne!(f.flags & flow_flags::ERROR_TOOMANYINSTRUCTIONS, 0);
        assert_eq!(f.max_instructions, 50);
        o.split_arrays = false;
        assert_eq!(o.split_config(), SPLIT_STRUCT | SPLIT_POINTER);
        o.set_eliminate_unreachable(false);
        assert!(!o.is_eliminate_unreachable());
    }
}

/// The theme color id `DecompileOptions` gives each syntax type of a token (`ClangToken.*_COLOR`), which
/// `ClangLayoutController.updateOptions` copies into its table: `None` for `FUNCTION_COLOR`, which "is not
/// used by the UI" (a function name takes its color from the function), and for a value that is no syntax type.
pub fn syntax_color_id(syntax_type: i32) -> Option<&'static str> {
    use crate::app::decompiler::clang_token as t;
    Some(match syntax_type {
        t::KEYWORD_COLOR => "color.fg.decompiler.keyword",
        t::TYPE_COLOR => "color.fg.decompiler.type",
        t::COMMENT_COLOR => "color.fg.decompiler.comment",
        t::VARIABLE_COLOR => "color.fg.decompiler.variable",
        t::CONST_COLOR => "color.fg.decompiler.constant",
        t::PARAMETER_COLOR => "color.fg.decompiler.parameter",
        t::GLOBAL_COLOR => "color.fg.decompiler.global",
        t::DEFAULT_COLOR => "color.fg.decompiler",
        t::ERROR_COLOR => "color.fg.decompiler.error",
        t::SPECIAL_COLOR => "color.fg.decompiler.special",
        _ => return None,
    })
}

/// The theme color id of the color of a function name that calls an external function
/// (`ClangLayoutController.COLOR_EXTERNAL_FUNCTION`).
pub const EXTERNAL_FUNCTION_COLOR_ID: &str = "color.fg.decompiler.external.function";

/// The theme color id of the decompiler window's background (`DecompileOptions.BACKGROUND_COLOR_ID`).
pub const BACKGROUND_COLOR_ID: &str = "color.bg.decompiler";

#[cfg(test)]
mod syntax_color_tests {
    use super::*;
    use crate::app::decompiler::clang_token as t;

    #[test]
    fn every_syntax_type_but_function_has_a_color_id() {
        for ty in 0..t::MAX_COLOR {
            assert_eq!(syntax_color_id(ty).is_none(), ty == t::FUNCTION_COLOR, "type {ty}");
        }
        assert_eq!(syntax_color_id(t::MAX_COLOR), None);
        assert_eq!(syntax_color_id(t::KEYWORD_COLOR), Some("color.fg.decompiler.keyword"));
    }
}
