//! Port of `ghidra.feature.fid.db.FidProgramID`.

use std::collections::HashSet;

use crate::app::util::sourcelanguage::source_language_id::SourceLanguageIdValue;
use crate::program::model::lang::compiler_spec_id::CompilerSpecID;
use crate::program::model::lang::language_id::LanguageID;
use crate::program::model::listing::Program;

/// The properties of a program that decide which FID databases apply to it: its language, its
/// compiler spec, and its source languages. A property that is `None` matches anything.
///
/// Port of `ghidra.feature.fid.db.FidProgramID`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FidProgramID {
    /// The language of the program; `None` matches every database.
    pub language: Option<LanguageID>,
    /// The compiler spec of the program; `None` matches any spec.
    pub compiler: Option<CompilerSpecID>,
    /// The source languages of the program; `None` matches all source languages.
    pub sources: Option<HashSet<SourceLanguageIdValue>>,
}

impl FidProgramID {
    /// A program id that matches every database (`new FidProgramID()`).
    pub fn matching_all() -> Self {
        Self::default()
    }

    /// The program id of `program`. With `ignore_compiler_spec` the compiler spec and source
    /// languages are left out, so only the language is matched.
    ///
    /// # Panics
    /// If the program's language id is empty, which a program never has.
    pub fn from_program(program: &dyn Program, ignore_compiler_spec: bool) -> Self {
        let language =
            LanguageID::new(program.get_language_id()).expect("a program's language id is never empty");
        if ignore_compiler_spec {
            return Self { language: Some(language), compiler: None, sources: None };
        }
        Self {
            language: Some(language),
            compiler: program.get_compiler_spec_id(),
            sources: Some(program.get_source_language_ids().into_iter().collect()),
        }
    }

    /// A program id for a language and, optionally, a compiler spec and source languages.
    pub fn new(
        language: LanguageID,
        compiler: Option<CompilerSpecID>,
        sources: Option<HashSet<SourceLanguageIdValue>>,
    ) -> Self {
        Self { language: Some(language), compiler, sources }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn language(id: &str) -> LanguageID {
        LanguageID::new(id).unwrap()
    }

    #[test]
    fn the_default_id_matches_everything() {
        let id = FidProgramID::matching_all();
        assert!(id.language.is_none() && id.compiler.is_none() && id.sources.is_none());
    }

    #[test]
    fn equality_compares_each_property() {
        let windows = CompilerSpecID::new(Some("windows"));
        let a = FidProgramID::new(language("x86:LE:64:default"), Some(windows.clone()), None);
        assert_eq!(a, FidProgramID::new(language("x86:LE:64:default"), Some(windows.clone()), None));
        assert_ne!(a, FidProgramID::new(language("x86:LE:32:default"), Some(windows.clone()), None));
        assert_ne!(a, FidProgramID::new(language("x86:LE:64:default"), None, None));
        let objc = SourceLanguageIdValue::new("objc").unwrap();
        let with_source = FidProgramID::new(
            language("x86:LE:64:default"),
            Some(windows.clone()),
            Some(HashSet::from([objc.clone()])),
        );
        assert_ne!(a, with_source);
        assert_eq!(
            with_source,
            FidProgramID::new(language("x86:LE:64:default"), Some(windows), Some(HashSet::from([objc])))
        );
    }
}
