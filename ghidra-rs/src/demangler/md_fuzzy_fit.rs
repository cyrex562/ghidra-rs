//! Explores a symbol that cannot currently be parsed into recognizable components, by trying to
//! apply a handful of candidate grammars against every offset within the mangled string.
//!
//! Mirrors `mdemangler.MDFuzzyFit`. As the original's own doc comment says, "This class is still
//! not used and might be turned into a derivative of the MDMang class... The details of this class
//! are still vague and incomplete": it has no callers anywhere in the original codebase.
//!
//! Shape: a concrete Java class, so a struct. Java builds each trial item reflectively
//! (`Class<? extends MDParsableItem>` + `getDeclaredConstructor`/`newInstance`); the closed trial
//! list `MDType`, `MDDataType`, `MDFunctionType` is the [`MdFuzzyCandidateKind`] enum, and the
//! reflection is a `match` that allocates the matching node in the [`MdMang`] item arena.
//!
//! Deviation: the Java class never initializes the `MDMang`'s character iterator (it is only
//! created inside `demangle()`), so every trial would fail with a `NullPointerException`. Here
//! each trial initializes the demangler's state first, which is what the exploration obviously
//! intends.

use crate::demangler::md_exception::MdResult;
use crate::demangler::md_mang::MdMang;
use crate::demangler::md_parsable_item::{Item, ItemId};
use crate::util::msg::Msg;

/// The trial classes registered (in this fixed order) in the `MDFuzzyFit()` constructor's
/// `classList`: `MDType`, `MDDataType` (`// TODO: remove; needs factory`), and `MDFunctionType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MdFuzzyCandidateKind {
    /// The `MDType` entry.
    Type,
    /// The `MDDataType` entry.
    DataType,
    /// The `MDFunctionType` entry.
    FunctionType,
}

impl MdFuzzyCandidateKind {
    /// The fixed trial order, as added in the `MDFuzzyFit()` constructor.
    pub const TRIAL_ORDER: [MdFuzzyCandidateKind; 3] =
        [MdFuzzyCandidateKind::Type, MdFuzzyCandidateKind::DataType, MdFuzzyCandidateKind::FunctionType];

    /// Mirrors `Class.getSimpleName()` of the trial class.
    pub fn simple_name(self) -> &'static str {
        match self {
            MdFuzzyCandidateKind::Type => "MDType",
            MdFuzzyCandidateKind::DataType => "MDDataType",
            MdFuzzyCandidateKind::FunctionType => "MDFunctionType",
        }
    }
}

/// Mirrors `MDFuzzyFit`.
#[derive(Debug, Clone)]
pub struct MdFuzzyFit {
    class_list: Vec<MdFuzzyCandidateKind>,
    num_chars_remaining: i64,
}

impl Default for MdFuzzyFit {
    fn default() -> Self {
        Self::new()
    }
}

impl MdFuzzyFit {
    /// Mirrors `MDFuzzyFit()`.
    pub fn new() -> Self {
        MdFuzzyFit { class_list: MdFuzzyCandidateKind::TRIAL_ORDER.to_vec(), num_chars_remaining: 0 }
    }

    /// Mirrors `fuzz(String)`: logs the exploration report and answers `true`.
    pub fn fuzz(&mut self, mangled: &str) -> bool {
        Msg::info("MDFuzzyFit", &format!("Symbol: {mangled}"));
        Msg::info("MDFuzzyFit", &format!("Length: {}", mangled.chars().count()));
        let best_type_info_location = Self::get_best_type_info_location(mangled);
        Msg::info("MDFuzzyFit", &format!("Best type location: {best_type_info_location}"));
        let best_type_location = Self::get_best_type_location(mangled);
        Msg::info("MDFuzzyFit", &format!("Best type location: {best_type_location}"));
        let report = self.fuzz_report(mangled);
        Msg::info("MDFuzzyFit", &report);
        true
    }

    /// The `outputBuilder` text of `fuzz(String)`.
    pub fn fuzz_report(&mut self, mangled: &str) -> String {
        let chars: Vec<char> = mangled.chars().collect();
        let mut out = String::new();
        let mut dmang = MdMang::new();
        out.push_str("Symbol: ");
        out.push_str(mangled);
        let mut offset = chars.len();
        while offset > 0 {
            offset -= 1;
            let substring: String = chars[offset..].iter().collect();
            for kind in self.class_list.clone() {
                let mut pass = true;
                match self.try_candidate(&mut dmang, kind, &substring) {
                    Ok(demangled) => {
                        if self.num_chars_remaining == 0 {
                            out.push_str("Offset: ");
                            out.push_str(&offset.to_string());
                            out.push_str("; Class: ");
                            out.push_str(kind.simple_name());
                            out.push_str("; Output:");
                            out.push_str(&demangled);
                        }
                    }
                    Err(_) => pass = false,
                }
                out.push_str("Offset: ");
                out.push_str(&offset.to_string());
                out.push_str("; Class: ");
                out.push_str(kind.simple_name());
                out.push_str("; GoodResult: ");
                out.push_str(if pass { "true" } else { "false" });
            }
        }
        out
    }

    /// One trial: `setMangledSymbol`, `pushContext`, `createItem`, `parse`, then print the item.
    fn try_candidate(&mut self, dmang: &mut MdMang, kind: MdFuzzyCandidateKind, substring: &str) -> MdResult<String> {
        dmang.set_mangled_symbol(substring);
        dmang.init_state()?;
        dmang.push_context();
        self.num_chars_remaining = substring.chars().count() as i64;
        let item = Self::create_item(dmang, kind);
        dmang.parse(item)?;
        self.num_chars_remaining = dmang.get_num_chars_remaining();
        dmang.pop_context();
        let mut sb = String::new();
        dmang.insert(item, &mut sb);
        Ok(sb)
    }

    /// Mirrors `getBestTypeInfoLocation`: the lowest offset at which an `MDTypeInfo` consumes the
    /// rest of the symbol (the symbol length when there is none).
    pub fn get_best_type_info_location(mangled: &str) -> usize {
        Self::best_location(mangled, |dmang| {
            let type_info = dmang.type_info_parser_parse(-1)?;
            dmang.parse(type_info)
        })
    }

    /// Mirrors `getBestTypeLocation`: the lowest offset at which an `MDDataType` consumes the rest
    /// of the symbol (the symbol length when there is none).
    pub fn get_best_type_location(mangled: &str) -> usize {
        Self::best_location(mangled, |dmang| {
            let data_type = dmang.parse_data_type(false)?;
            dmang.parse(data_type)
        })
    }

    fn best_location(mangled: &str, parse: impl Fn(&mut MdMang) -> MdResult<()>) -> usize {
        let chars: Vec<char> = mangled.chars().collect();
        let mut dmang = MdMang::new();
        let mut best_offset = chars.len();
        let mut offset = chars.len();
        while offset > 0 {
            offset -= 1;
            let substring: String = chars[offset..].iter().collect();
            dmang.set_mangled_symbol(&substring);
            let attempt: MdResult<i64> = (|| {
                dmang.init_state()?;
                dmang.push_context();
                parse(&mut dmang)?;
                let num = dmang.get_num_chars_remaining();
                dmang.pop_context();
                Ok(num)
            })();
            // Failures are ignored, as in the original.
            if let Ok(0) = attempt {
                best_offset = offset;
            }
        }
        best_offset
    }

    /// Mirrors `createItem(Class, MDMang)`: allocates the trial item of the given class.
    fn create_item(dmang: &mut MdMang, kind: MdFuzzyCandidateKind) -> ItemId {
        match kind {
            MdFuzzyCandidateKind::Type => dmang.alloc("MDType", 0, Item::MdType),
            MdFuzzyCandidateKind::DataType => dmang.new_plain_data_type(),
            MdFuzzyCandidateKind::FunctionType => dmang.new_function_type(true, true),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_trial_order_is_the_constructor_order() {
        let f = MdFuzzyFit::new();
        assert_eq!(
            f.class_list,
            vec![MdFuzzyCandidateKind::Type, MdFuzzyCandidateKind::DataType, MdFuzzyCandidateKind::FunctionType]
        );
        assert_eq!(MdFuzzyCandidateKind::Type.simple_name(), "MDType");
        assert_eq!(MdFuzzyCandidateKind::FunctionType.simple_name(), "MDFunctionType");
    }

    #[test]
    fn a_data_type_at_the_tail_is_found() {
        // `.?AUname0@name1@@` is a struct type; the type parser consumes everything from offset 1
        // ("?AUname0@name1@@"), whereas offset 0 starts with the optional `.`.
        let loc = MdFuzzyFit::get_best_type_location(".?AUname0@name1@@");
        assert!(loc < ".?AUname0@name1@@".len(), "{loc}");
    }

    #[test]
    fn no_type_info_is_found_in_text_that_is_not_mangled() {
        assert_eq!(MdFuzzyFit::get_best_type_info_location("zzz"), 3);
    }

    #[test]
    fn the_report_lists_every_offset_and_trial() {
        let mut f = MdFuzzyFit::new();
        let report = f.fuzz_report("ab");
        assert!(report.starts_with("Symbol: ab"));
        for offset in [1, 0] {
            for kind in MdFuzzyCandidateKind::TRIAL_ORDER {
                let needle = format!("Offset: {offset}; Class: {}; GoodResult: ", kind.simple_name());
                assert!(report.contains(&needle), "{needle} not in {report}");
            }
        }
        assert!(f.fuzz("ab"));
    }
}
