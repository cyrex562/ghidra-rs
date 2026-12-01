//! Port of `ghidra.app.analyzers.Patterns`: which byte-pattern files apply to a program, and
//! reading them into [`Pattern`]s.
//!
//! Java loads every module's `data/patterns/patternconstraints.xml` into a `ProgramDecisionTree`
//! and asks it, per program, for the `patternfile` values whose constraint path matches. The
//! constraints those files use are `language` (the language ID equals the constraint's `id`,
//! token by token, `*` matching any token), `compiler` (the `id` equals the compiler spec ID and
//! the `name` -- as a string -- contains the program's compiler name) and `executable_format`.
//! `DecisionNode.populateDecisions` returns a node's own file only when none of its children
//! matched, and sibling matches all contribute.
//!
//! # Deviations
//!
//! * The x86 and AArch64 pattern data is vendored under `ghidra-rs/data/patterns/{x86,AARCH64}`
//!   (source commit in each `SOURCE_VERSION`) and compiled in, instead of being found in module
//!   `data/patterns` directories at run time -- the two modules' constraint files are merged into
//!   one tree, as Java merges every module's; the other processors' pattern files are not
//!   vendored, so a program of another architecture has no pattern files. [`Patterns::get_pattern_decision_tree`] parses
//!   the default `patternconstraints.xml` once.
//! * Only the three constraints above are implemented; another element in a constraint file is a
//!   load error, as Java's unregistered constraint type would be.
//! * Java returns `ResourceFile`s; [`PatternFile`] carries the file's name and its text.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use crate::program::model::listing::Program;
use crate::util::bytesearch::align_rule::AlignRule;
use crate::util::bytesearch::match_action::MatchAction;
use crate::util::bytesearch::pattern::Pattern;
use crate::util::bytesearch::pattern_factory::PatternFactory;
use crate::util::bytesearch::post_rule::PostRule;
use crate::util::bytesearch::{Match, PatternXmlParser};
use crate::program::model::address::Address;
use crate::util::xml::element::Element;
use crate::util::xml::xml_element::XmlElement;
use crate::util::xml::xml_exception::XmlException;
use crate::util::xml::xml_pull_parser::XmlPullParser;

/// The vendored x86 pattern files, by file name.
const X86_PATTERN_FILES: [(&str, &str); 10] = [
    ("patternconstraints.xml", include_str!("../../../data/patterns/x86/patternconstraints.xml")),
    ("prepatternconstraints.xml", include_str!("../../../data/patterns/x86/prepatternconstraints.xml")),
    ("x86-16_default_patterns.xml", include_str!("../../../data/patterns/x86/x86-16_default_patterns.xml")),
    ("x86-64gcc_patterns.xml", include_str!("../../../data/patterns/x86/x86-64gcc_patterns.xml")),
    ("x86-64win_patterns.xml", include_str!("../../../data/patterns/x86/x86-64win_patterns.xml")),
    ("x86delphi_patterns.xml", include_str!("../../../data/patterns/x86/x86delphi_patterns.xml")),
    ("x86gcc_patterns.xml", include_str!("../../../data/patterns/x86/x86gcc_patterns.xml")),
    ("x86gcc_prepatterns.xml", include_str!("../../../data/patterns/x86/x86gcc_prepatterns.xml")),
    ("x86win_patterns.xml", include_str!("../../../data/patterns/x86/x86win_patterns.xml")),
    ("x86win_prepatterns.xml", include_str!("../../../data/patterns/x86/x86win_prepatterns.xml")),
];

/// The vendored AArch64 pattern files, by file name; the module's two constraint files carry the
/// directory name, since they share their names with the x86 module's.
const AARCH64_PATTERN_FILES: [(&str, &str); 5] = [
    ("AARCH64/patternconstraints.xml", include_str!("../../../data/patterns/AARCH64/patternconstraints.xml")),
    ("AARCH64/prepatternconstraints.xml", include_str!("../../../data/patterns/AARCH64/prepatternconstraints.xml")),
    ("AARCH64_LE_patterns.xml", include_str!("../../../data/patterns/AARCH64/AARCH64_LE_patterns.xml")),
    ("AARCH64_win_patterns.xml", include_str!("../../../data/patterns/AARCH64/AARCH64_win_patterns.xml")),
    ("aarch64-pltThunks.xml", include_str!("../../../data/patterns/AARCH64/aarch64-pltThunks.xml")),
];

/// The vendored ARM pattern files, by file name; the module's two constraint files carry the
/// directory name, since they share their names with the other modules'.
const ARM_PATTERN_FILES: [(&str, &str); 5] = [
    ("ARM/patternconstraints.xml", include_str!("../../../data/patterns/ARM/patternconstraints.xml")),
    ("ARM/prepatternconstraints.xml", include_str!("../../../data/patterns/ARM/prepatternconstraints.xml")),
    ("ARM_LE_patterns.xml", include_str!("../../../data/patterns/ARM/ARM_LE_patterns.xml")),
    ("ARM_BE_patterns.xml", include_str!("../../../data/patterns/ARM/ARM_BE_patterns.xml")),
    ("ARM_switch_patterns.xml", include_str!("../../../data/patterns/ARM/ARM_switch_patterns.xml")),
];

/// The directories of the vendored modules whose constraint files are merged with the x86 ones.
const MERGED_MODULE_DIRS: [&str; 2] = ["AARCH64", "ARM"];

/// Why a pattern file could not be found or read.
#[derive(Debug, thiserror::Error)]
pub enum PatternsError {
    /// A constraint file is not well-formed XML.
    #[error("error processing pattern constraint file {file}: {message}")]
    Xml {
        /// The file that failed.
        file: String,
        /// What the parser reported.
        message: String,
    },
    /// A constraint file holds an element that is neither a known constraint nor a property
    /// (`XmlParseException`/`XmlAttributeException` in Java).
    #[error("{0}")]
    Invalid(String),
    /// A constraint names a pattern file that is not vendored (`FileNotFoundException`).
    #[error("can't find pattern file: {0}")]
    MissingPatternFile(String),
    /// A pattern file could not be read into patterns.
    #[error("error reading pattern file {file}: {message}")]
    Read {
        /// The file that failed.
        file: String,
        /// What the parser reported.
        message: String,
    },
}

/// What a program's constraints are evaluated against: Java's `Program` accessors
/// `getLanguageID`, `getCompilerSpec().getCompilerSpecID()`, `getCompiler` and
/// `getExecutableFormat`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternProgramFacts {
    /// The language ID, e.g. `x86:LE:64:default`.
    pub language_id: String,
    /// The compiler spec ID as a string, e.g. `gcc`, `windows`.
    pub compiler_spec_id: String,
    /// The compiler name; Java's `getCompiler()` answers `"unknown"` when none was determined.
    pub compiler: String,
    /// The executable format; `""` when unknown.
    pub executable_format: String,
}

impl PatternProgramFacts {
    /// The facts of `program`. An unset compiler reads `"unknown"`, as `ProgramDB.getCompiler`
    /// answers.
    pub fn of_program(program: &dyn Program) -> Self {
        let compiler = program.get_compiler();
        PatternProgramFacts {
            language_id: program.get_language_id(),
            compiler_spec_id: program
                .get_compiler_spec_id()
                .map(|id| id.get_id_as_string().to_string())
                .unwrap_or_default(),
            compiler: if compiler.is_empty() { "unknown".to_string() } else { compiler },
            executable_format: program.get_executable_format(),
        }
    }

    /// Facts for a language and compiler spec, with the compiler name `unknown` and no
    /// executable format: what a loader knows before it names a compiler.
    pub fn for_language(language_id: &str, compiler_spec_id: &str) -> Self {
        PatternProgramFacts {
            language_id: language_id.to_string(),
            compiler_spec_id: compiler_spec_id.to_string(),
            compiler: "unknown".to_string(),
            executable_format: String::new(),
        }
    }
}

#[derive(Debug)]
enum Constraint {
    Language(String),
    Compiler { id: Option<String>, name: Option<String> },
    ExecutableFormat(String),
}

impl Constraint {
    /// `ProgramConstraint.isSatisfied(Program)`.
    fn is_satisfied(&self, facts: &PatternProgramFacts) -> bool {
        match self {
            Constraint::Language(wanted) => {
                // `LanguageConstraint`: ':'-separated tokens, `*` matches any token
                let mut a = wanted.split(':').filter(|t| !t.is_empty());
                let mut b = facts.language_id.split(':').filter(|t| !t.is_empty());
                loop {
                    match (a.next(), b.next()) {
                        (None, None) => return true,
                        (Some(x), Some(y)) => {
                            if x != "*" && x != y {
                                return false;
                            }
                        }
                        _ => return false,
                    }
                }
            }
            Constraint::Compiler { id, name } => {
                // `CompilerConstraint.isSatisfied`: the name constraint contains the program's
                // compiler name, not the other way round
                id.as_ref().is_none_or(|id| *id == facts.compiler_spec_id)
                    && name.as_ref().is_none_or(|name| name.contains(&facts.compiler))
            }
            Constraint::ExecutableFormat(format) => *format == facts.executable_format,
        }
    }
}

/// A `DecisionNode`: one constraint, its property values, and the nodes under it.
#[derive(Debug)]
struct Node {
    constraint: Constraint,
    properties: BTreeMap<String, String>,
    children: Vec<Node>,
}

impl Node {
    /// `DecisionNode.populateDecisions`: appends this node's value of `property` unless a
    /// satisfied child already decided; true when anything was decided.
    fn populate(&self, facts: &PatternProgramFacts, property: &str, values: &mut Vec<String>) -> bool {
        if !self.constraint.is_satisfied(facts) {
            return false;
        }
        let mut found = false;
        for child in &self.children {
            found |= child.populate(facts, property, values);
        }
        if !found {
            if let Some(value) = self.properties.get(property) {
                values.push(value.clone());
                found = true;
            }
        }
        found
    }
}

/// The `ProgramDecisionTree` of `patternconstraints.xml`: which pattern files apply to which
/// program.
#[derive(Debug)]
pub struct PatternDecisionTree {
    roots: Vec<Node>,
}

/// The property whose value names a pattern file (`PATTERN_FILE_NAME_XMLTAG`).
const PATTERN_FILE_NAME_XMLTAG: &str = "patternfile";

impl PatternDecisionTree {
    /// Parses one constraint file's text into a tree (`DecisionTree.loadConstraints`).
    ///
    /// # Errors
    /// [`PatternsError`] for malformed XML, an unknown constraint element, a constraint missing
    /// its attributes, or a property set twice on one node.
    pub fn parse(xml: &str, file: &str) -> Result<PatternDecisionTree, PatternsError> {
        let root = Element::parse_str(xml)
            .map_err(|e| PatternsError::Xml { file: file.to_string(), message: e.message().to_string() })?;
        let mut roots = Vec::new();
        for child in root.get_children() {
            roots.push(Self::parse_node(child)?);
        }
        Ok(PatternDecisionTree { roots })
    }

    fn parse_node(element: &Element) -> Result<Node, PatternsError> {
        let constraint = match element.get_name() {
            "language" => Constraint::Language(
                element
                    .get_attribute_value("id")
                    .ok_or_else(|| PatternsError::Invalid("language is missing its id".into()))?
                    .to_string(),
            ),
            "compiler" => {
                let id = element.get_attribute_value("id").map(str::to_string);
                let name = element.get_attribute_value("name").map(str::to_string);
                if id.is_none() && name.is_none() {
                    return Err(PatternsError::Invalid("Missing both id and name attributes".into()));
                }
                Constraint::Compiler { id, name }
            }
            "executable_format" => Constraint::ExecutableFormat(
                element
                    .get_attribute_value("name")
                    .ok_or_else(|| PatternsError::Invalid("executable_format is missing its name".into()))?
                    .to_string(),
            ),
            other => return Err(PatternsError::Invalid(format!("unsupported constraint type: {other}"))),
        };
        let mut node = Node { constraint, properties: BTreeMap::new(), children: Vec::new() };
        for child in element.get_children() {
            if child.get_name() == PATTERN_FILE_NAME_XMLTAG {
                let value = child.get_text().trim().to_string();
                if node.properties.insert(PATTERN_FILE_NAME_XMLTAG.to_string(), value).is_some() {
                    return Err(PatternsError::Invalid(format!(
                        "Attempted to overwrite property value for {PATTERN_FILE_NAME_XMLTAG}"
                    )));
                }
            } else {
                node.children.push(Self::parse_node(child)?);
            }
        }
        Ok(node)
    }

    /// The pattern file names that apply to `facts`, in tree order (`DecisionSet.getValues`).
    pub fn get_pattern_file_names(&self, facts: &PatternProgramFacts) -> Vec<String> {
        let mut values = Vec::new();
        for root in &self.roots {
            root.populate(facts, PATTERN_FILE_NAME_XMLTAG, &mut values);
        }
        values
    }
}

/// A pattern file: Java's `ResourceFile`, as its name and text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatternFile {
    /// The file name, as the constraint file names it.
    pub name: &'static str,
    /// The file's text.
    pub text: &'static str,
}

/// The kinds of action a pattern file attaches to a pattern, by their XML tag
/// (`FunctionStartAnalyzer`'s `getMatchActionByName`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PatternActionKind {
    /// `<funcstart/>`: a function starts at the match.
    FuncStart,
    /// `<possiblefuncstart/>`: a function may start at the match.
    PossibleFuncStart,
    /// `<codeboundary/>`: code starts or ends at the match.
    CodeBoundary,
    /// `<setcontext name=".." value=".."/>`: sets a context register at the match.
    SetContext,
}

impl PatternActionKind {
    /// The kind a tag names, if any.
    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "funcstart" => Some(Self::FuncStart),
            "possiblefuncstart" => Some(Self::PossibleFuncStart),
            "codeboundary" => Some(Self::CodeBoundary),
            "setcontext" => Some(Self::SetContext),
            _ => None,
        }
    }

    /// The XML tag of this kind.
    pub fn tag(self) -> &'static str {
        match self {
            Self::FuncStart => "funcstart",
            Self::PossibleFuncStart => "possiblefuncstart",
            Self::CodeBoundary => "codeboundary",
            Self::SetContext => "setcontext",
        }
    }
}

/// A pattern file's action as written: its kind and attributes (`after`, `validcode`, `name`,
/// ...), with the attribute names lower-cased as `FunctionStartAction.restoreXmlAttributes` reads
/// them.
///
/// Reading a pattern file for its content -- counting patterns, finding where they match, as the
/// analyzers' statistics and Java's `ClipboardPatternFactory` do -- needs the action's data and
/// not an analyzer's behavior, so this action only records what was restored; applying it
/// changes nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedMatchAction {
    kind: PatternActionKind,
    attributes: Vec<(String, String)>,
}

impl RecordedMatchAction {
    /// An action of `kind` with no attributes, to be filled by [`MatchAction::restore_xml`].
    pub fn new(kind: PatternActionKind) -> Self {
        RecordedMatchAction { kind, attributes: Vec::new() }
    }

    /// Which action this is.
    pub fn kind(&self) -> PatternActionKind {
        self.kind
    }

    /// The restored attributes, names lower-cased, in file order.
    pub fn attributes(&self) -> &[(String, String)] {
        &self.attributes
    }

    /// The value of the attribute `name` (lower-case), if the file set it.
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

impl MatchAction for RecordedMatchAction {
    /// Applying a recorded action changes nothing; see the type's docs.
    fn apply(&self, _program: &dyn Program, _addr: &Address, _match: &Match<Pattern>) {}

    fn restore_xml(&mut self, parser: &mut PatternXmlParser) -> Result<(), XmlException> {
        let el = parser.start(&[self.kind.tag()])?;
        self.attributes = el.get_attribute_iter().map(|(k, v)| (k.to_lowercase(), v)).collect();
        parser.end()?;
        Ok(())
    }
}

/// The [`PatternFactory`] for reading pattern files for their content: `funcstart`,
/// `possiblefuncstart`, `codeboundary` and `setcontext` become [`RecordedMatchAction`]s and
/// `align` an [`AlignRule`]. A `FunctionStartAnalyzer` supplies its own factory with the actions
/// that do the work.
#[derive(Debug, Default, Clone, Copy)]
pub struct RecordingPatternFactory;

impl PatternFactory for RecordingPatternFactory {
    fn get_match_action_by_name(&self, nm: &str) -> Option<Box<dyn MatchAction>> {
        PatternActionKind::from_tag(nm).map(|kind| Box::new(RecordedMatchAction::new(kind)) as Box<dyn MatchAction>)
    }

    fn get_post_rule_by_name(&self, nm: &str) -> Option<Box<dyn PostRule>> {
        (nm == "align").then(|| Box::new(AlignRule::new()) as Box<dyn PostRule>)
    }
}

/// Port of `ghidra.app.analyzers.Patterns`' static methods.
pub struct Patterns;

impl Patterns {
    /// `DEFAULT_PATTERNCONSTRAINTS_XML`.
    pub const DEFAULT_PATTERNCONSTRAINTS_XML: &'static str = "patternconstraints.xml";

    /// The vendored pattern file called `name`.
    pub fn vendored_file(name: &str) -> Option<PatternFile> {
        X86_PATTERN_FILES
            .iter()
            .chain(AARCH64_PATTERN_FILES.iter())
            .chain(ARM_PATTERN_FILES.iter())
            .find(|(n, _)| *n == name)
            .map(|(n, t)| PatternFile { name: n, text: t })
    }

    /// Port of `getPatternDecisionTree()`: the default constraint file's tree, parsed once.
    ///
    /// # Panics
    /// If the vendored file does not parse; it is compiled in and covered by a test.
    pub fn get_pattern_decision_tree() -> &'static PatternDecisionTree {
        static DEFAULT: OnceLock<PatternDecisionTree> = OnceLock::new();
        DEFAULT.get_or_init(|| {
            Self::get_pattern_decision_tree_for(Self::DEFAULT_PATTERNCONSTRAINTS_XML)
                .expect("vendored patternconstraints.xml parses")
        })
    }

    /// Port of `getPatternDecisionTree(String)`: the tree of the vendored constraint file
    /// `pattern_constraints_file_name` (`patternconstraints.xml` or `prepatternconstraints.xml`).
    ///
    /// # Errors
    /// [`PatternsError::MissingPatternFile`] when no such file is vendored, or the file's own
    /// parse error.
    pub fn get_pattern_decision_tree_for(
        pattern_constraints_file_name: &str,
    ) -> Result<PatternDecisionTree, PatternsError> {
        // Java merges the `patternconstraints.xml` of every module into one tree
        let mut tree: Option<PatternDecisionTree> = None;
        let names = std::iter::once(pattern_constraints_file_name.to_string())
            .chain(MERGED_MODULE_DIRS.iter().map(|dir| format!("{dir}/{pattern_constraints_file_name}")));
        for name in names {
            let Some(file) = Self::vendored_file(&name) else { continue };
            let parsed = PatternDecisionTree::parse(file.text, file.name)?;
            match tree.as_mut() {
                Some(merged) => merged.roots.extend(parsed.roots),
                None => tree = Some(parsed),
            }
        }
        tree.ok_or_else(|| PatternsError::MissingPatternFile(pattern_constraints_file_name.to_string()))
    }

    /// Port of `hasPatternFiles(Program, ProgramDecisionTree)`.
    pub fn has_pattern_files(facts: &PatternProgramFacts, decision_tree: &PatternDecisionTree) -> bool {
        !decision_tree.get_pattern_file_names(facts).is_empty()
    }

    /// Port of `findPatternFiles(Program, ProgramDecisionTree)`: the pattern files that apply to
    /// the program, one for each name the tree gives.
    ///
    /// # Errors
    /// [`PatternsError::MissingPatternFile`] when the tree names a file that is not vendored.
    pub fn find_pattern_files(
        facts: &PatternProgramFacts,
        decision_tree: &PatternDecisionTree,
    ) -> Result<Vec<PatternFile>, PatternsError> {
        decision_tree
            .get_pattern_file_names(facts)
            .into_iter()
            .map(|name| Self::vendored_file(&name).ok_or(PatternsError::MissingPatternFile(name)))
            .collect()
    }
}

/// Reads every pattern file that applies to a program with `facts` -- the work of
/// `FunctionStartAnalyzer.readPatterns` -- into patterns, building each pattern's rules and
/// actions with `factory`. The result is the list a searcher is given: for each
/// `<patternpairs>` the final patterns of its pre/post combinations
/// ([`PatternPairSet::create_final_patterns`](crate::util::bytesearch::PatternPairSet::create_final_patterns)),
/// and each plain `<pattern>`, in file order.
///
/// # Errors
/// [`PatternsError`] when a file the constraints name is not vendored or does not read.
pub fn load_patterns_for(
    facts: &PatternProgramFacts,
    factory: &dyn PatternFactory,
) -> Result<Vec<Pattern>, PatternsError> {
    load_patterns_with_tree(Patterns::get_pattern_decision_tree(), facts, factory)
}

/// [`load_patterns_for`] with the pattern files `tree` names for the program instead of the
/// default constraint file's: `FunctionStartPreFuncAnalyzer` reads its own
/// (`prepatternconstraints.xml`).
///
/// # Errors
/// [`PatternsError`] when a file the constraints name is not vendored or does not read.
pub fn load_patterns_with_tree(
    tree: &PatternDecisionTree,
    facts: &PatternProgramFacts,
    factory: &dyn PatternFactory,
) -> Result<Vec<Pattern>, PatternsError> {
    let mut patterns = Vec::new();
    for file in Patterns::find_pattern_files(facts, tree)? {
        Pattern::read_patterns(file.text, file.name, &mut patterns, factory)
            .map_err(|e| PatternsError::Read { file: file.name.to_string(), message: e.message().to_string() })?;
    }
    Ok(patterns)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::bytesearch::byte_pattern::BytePattern;
    use crate::util::bytesearch::{test_parser, BulkPatternSearcher, PatternPairSet};

    fn gcc64() -> PatternProgramFacts {
        PatternProgramFacts::for_language("x86:LE:64:default", "gcc")
    }

    #[test]
    fn x86_64_gcc_resolves_to_the_gcc_64_pattern_file() {
        let tree = Patterns::get_pattern_decision_tree();
        assert_eq!(tree.get_pattern_file_names(&gcc64()), vec!["x86-64gcc_patterns.xml"]);
        assert!(Patterns::has_pattern_files(&gcc64(), tree));
        let files = Patterns::find_pattern_files(&gcc64(), tree).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].name, "x86-64gcc_patterns.xml");
    }

    #[test]
    fn other_x86_programs_resolve_to_their_own_files() {
        let tree = Patterns::get_pattern_decision_tree();
        let names = |lang: &str, spec: &str| tree.get_pattern_file_names(&PatternProgramFacts::for_language(lang, spec));
        assert_eq!(names("x86:LE:64:default", "windows"), vec!["x86-64win_patterns.xml"]);
        assert_eq!(names("x86:LE:32:default", "gcc"), vec!["x86gcc_patterns.xml"]);
        assert_eq!(names("x86:LE:32:default", "windows"), vec!["x86win_patterns.xml"]);
        assert_eq!(names("x86:LE:32:default", "borlanddelphi"), vec!["x86delphi_patterns.xml"]);
        assert_eq!(names("x86:LE:16:Real Mode", "default"), vec!["x86-16_default_patterns.xml"]);
    }

    #[test]
    fn aarch64_programs_resolve_to_the_aarch64_pattern_files() {
        // both modules' constraint files are merged into the one tree
        let tree = Patterns::get_pattern_decision_tree();
        let names = |lang: &str, spec: &str| tree.get_pattern_file_names(&PatternProgramFacts::for_language(lang, spec));
        assert_eq!(names("AARCH64:LE:64:v8A", "default"), vec!["AARCH64_LE_patterns.xml"]);
        assert_eq!(names("AARCH64:BE:64:v8A", "default"), vec!["AARCH64_LE_patterns.xml"]);
        // the Windows compiler spec's file is in the pre-pattern constraints
        let pre = Patterns::get_pattern_decision_tree_for("prepatternconstraints.xml").unwrap();
        let pre_names = pre.get_pattern_file_names(&PatternProgramFacts::for_language("AARCH64:LE:64:v8A", "windows"));
        assert_eq!(pre_names, vec!["AARCH64_win_patterns.xml"]);
        // x86 programs are untouched
        assert_eq!(names("x86:LE:64:default", "gcc"), vec!["x86-64gcc_patterns.xml"]);
    }

    #[test]
    fn the_aarch64_pattern_files_read_into_function_start_patterns() {
        let facts = PatternProgramFacts::for_language("AARCH64:LE:64:v8A", "default");
        let patterns = load_patterns_for(&facts, &RecordingPatternFactory).unwrap();
        assert!(!patterns.is_empty());
        // `ret` followed by `stp x29, x30, [sp, #-0x10]!` (0xa9bf7bfd) is a function start
        let bytes = [0xc0, 0x03, 0x5f, 0xd6, 0xfd, 0x7b, 0xbf, 0xa9];
        let searcher = crate::util::bytesearch::BulkPatternSearcher::new(patterns);
        let mut found = Vec::new();
        searcher.search(&bytes, &mut found);
        assert!(!found.is_empty(), "the ret; stp prologue pair matches");
        // the thunk patterns are vendored for AARCH64PltThunkAnalyzer
        assert!(Patterns::vendored_file("aarch64-pltThunks.xml").is_some());
    }

    #[test]
    fn arm_programs_resolve_to_the_arm_pattern_files() {
        let tree = Patterns::get_pattern_decision_tree();
        let names = |lang: &str, spec: &str| tree.get_pattern_file_names(&PatternProgramFacts::for_language(lang, spec));
        assert_eq!(names("ARM:LE:32:v8", "default"), vec!["ARM_LE_patterns.xml"]);
        assert_eq!(names("ARM:LE:32:v7", "default"), vec!["ARM_LE_patterns.xml"]);
        assert_eq!(names("ARM:BE:32:v8", "default"), vec!["ARM_BE_patterns.xml"]);
        assert_eq!(names("ARM:LEBE:32:v8LEInstruction", "default"), vec!["ARM_LE_patterns.xml"]);
        // the switch patterns are pre-pattern constraints for every ARM language
        let pre = Patterns::get_pattern_decision_tree_for("prepatternconstraints.xml").unwrap();
        let pre_names = pre.get_pattern_file_names(&PatternProgramFacts::for_language("ARM:LE:32:v8", "default"));
        assert_eq!(pre_names, vec!["ARM_switch_patterns.xml"]);
        // the other modules' programs are untouched
        assert_eq!(names("x86:LE:64:default", "gcc"), vec!["x86-64gcc_patterns.xml"]);
        assert_eq!(names("AARCH64:LE:64:v8A", "default"), vec!["AARCH64_LE_patterns.xml"]);
    }

    #[test]
    fn the_arm_pattern_files_read_into_function_start_patterns() {
        let facts = PatternProgramFacts::for_language("ARM:LE:32:v8", "default");
        let patterns = load_patterns_for(&facts, &RecordingPatternFactory).unwrap();
        assert!(!patterns.is_empty());
        // `bx lr` (0xe12fff1e) followed by `stmdb sp!,{r4,lr}` (0xe92d4010) is a function start
        let bytes = [0x1e, 0xff, 0x2f, 0xe1, 0x10, 0x40, 0x2d, 0xe9];
        let searcher = crate::util::bytesearch::BulkPatternSearcher::new(patterns);
        let mut found = Vec::new();
        searcher.search(&bytes, &mut found);
        assert!(!found.is_empty(), "the bx lr; push prologue pair matches");
    }

    #[test]
    fn programs_with_no_pattern_files_get_none() {
        let tree = Patterns::get_pattern_decision_tree();
        for (lang, spec) in
            [("PowerPC:BE:32:default", "default"), ("x86:LE:64:default", "golang"), ("x86:LE:32:default", "default")]
        {
            let facts = PatternProgramFacts::for_language(lang, spec);
            assert!(!Patterns::has_pattern_files(&facts, tree), "{lang}/{spec}");
            assert!(Patterns::find_pattern_files(&facts, tree).unwrap().is_empty());
        }
    }

    #[test]
    fn the_language_constraint_matches_by_token_with_wildcards() {
        let xml = "<c><language id=\"x86:*:64:default\"><patternfile>a.xml</patternfile></language></c>";
        let tree = PatternDecisionTree::parse(xml, "t").unwrap();
        let names = |lang: &str| tree.get_pattern_file_names(&PatternProgramFacts::for_language(lang, "gcc"));
        assert_eq!(names("x86:LE:64:default"), vec!["a.xml"]);
        assert_eq!(names("x86:BE:64:default"), vec!["a.xml"]);
        assert!(names("x86:LE:32:default").is_empty());
        assert!(names("x86:LE:64").is_empty());
        assert!(names("x86:LE:64:default:extra").is_empty());
    }

    #[test]
    fn a_satisfied_child_replaces_its_parents_file() {
        let xml = "<c><language id=\"x86:LE:64:default\"><patternfile>base.xml</patternfile>\
                   <compiler id=\"gcc\"><patternfile>gcc.xml</patternfile></compiler></language></c>";
        let tree = PatternDecisionTree::parse(xml, "t").unwrap();
        assert_eq!(tree.get_pattern_file_names(&gcc64()), vec!["gcc.xml"]);
        let other = PatternProgramFacts::for_language("x86:LE:64:default", "windows");
        assert_eq!(tree.get_pattern_file_names(&other), vec!["base.xml"]);
    }

    #[test]
    fn parsing_rejects_what_java_rejects() {
        let unknown = "<c><nonsense id=\"x\"/></c>";
        assert!(matches!(PatternDecisionTree::parse(unknown, "t"), Err(PatternsError::Invalid(_))));
        let bare = "<c><language id=\"x\"><compiler/></language></c>";
        assert_eq!(PatternDecisionTree::parse(bare, "t").unwrap_err().to_string(), "Missing both id and name attributes");
        let twice = "<c><language id=\"x\"><patternfile>a</patternfile><patternfile>b</patternfile></language></c>";
        assert!(matches!(PatternDecisionTree::parse(twice, "t"), Err(PatternsError::Invalid(_))));
        assert!(matches!(PatternDecisionTree::parse("<c>", "t"), Err(PatternsError::Xml { .. })));
    }

    #[test]
    fn every_vendored_file_the_constraints_name_is_vendored() {
        for constraints in [Patterns::DEFAULT_PATTERNCONSTRAINTS_XML, "prepatternconstraints.xml"] {
            let tree = Patterns::get_pattern_decision_tree_for(constraints).unwrap();
            for (lang, spec) in [
                ("x86:LE:32:default", "windows"),
                ("x86:LE:32:default", "borlandcpp"),
                ("x86:LE:32:default", "borlanddelphi"),
                ("x86:LE:32:default", "gcc"),
                ("x86:LE:64:default", "windows"),
                ("x86:LE:64:default", "gcc"),
                ("x86:LE:16:Real Mode", "default"),
                ("x86:LE:16:Protected Mode", "default"),
            ] {
                let facts = PatternProgramFacts::for_language(lang, spec);
                let found = Patterns::find_pattern_files(&facts, &tree);
                assert!(found.is_ok(), "{constraints} {lang}/{spec}: {found:?}");
            }
        }
        assert!(Patterns::get_pattern_decision_tree_for("nothing.xml").is_err());
    }

    /// The `<data>` count of a vendored file, by a plain text scan.
    fn count(text: &str, needle: &str) -> usize {
        text.matches(needle).count()
    }

    #[test]
    fn the_vendored_gcc_64_file_parses_to_the_counts_the_file_states() {
        let file = Patterns::vendored_file("x86-64gcc_patterns.xml").unwrap();
        let sets = read_pair_sets(file.text);
        // the file holds two <patternpairs>: function starts, then code boundaries
        assert_eq!(sets.len(), count(file.text, "<patternpairs"));
        assert_eq!(sets.len(), 2);
        let pre_blocks = blocks(file.text, "<prepatterns>", "</prepatterns>");
        let post_blocks = blocks(file.text, "<postpatterns>", "</postpatterns>");
        assert_eq!(pre_blocks.len(), 2);
        assert_eq!(post_blocks.len(), 2);
        for (i, set) in sets.iter().enumerate() {
            assert_eq!(set.get_total_bits_of_check(), 40);
            assert_eq!(set.get_post_bits_of_check(), 24);
            // every <data> of the prepatterns block is read
            assert_eq!(set.get_pre_sequences().len(), count(pre_blocks[i], "<data>"), "set {i}");
            // a post <data> survives when it has at least `postbits` fixed bits
            let post_data = count(post_blocks[i], "<data>");
            assert!(set.get_post_patterns().len() <= post_data);
            assert!(!set.get_post_patterns().is_empty());
            assert!(set.get_post_patterns().iter().all(|p| p.sequence().get_num_fixed_bits() >= 24));
            // each of the block's sequences carries the block's one action
            assert!(set.get_post_patterns().iter().all(|p| p.get_match_actions().len() == 1));
        }
        assert_eq!(sets[0].get_pre_sequences().len(), 21);
    }

    /// The `<patternpairs>` sets of a pattern file, read the way `Pattern::read_patterns` does.
    fn read_pair_sets(text: &str) -> Vec<PatternPairSet> {
        let mut parser = test_parser(text);
        parser.start(&["patternlist"]).unwrap();
        let mut sets = Vec::new();
        while parser.has_next() && parser.peek().get_name() == "patternpairs" {
            let mut set = PatternPairSet::new();
            set.restore_xml(&mut parser, Some(&RecordingPatternFactory)).unwrap();
            sets.push(set);
        }
        sets
    }

    /// The text between each `open` and the next `close`.
    fn blocks<'a>(text: &'a str, open: &str, close: &str) -> Vec<&'a str> {
        let mut out = Vec::new();
        let mut rest = text;
        while let Some(i) = rest.find(open) {
            let after = &rest[i + open.len()..];
            let j = after.find(close).unwrap();
            out.push(&after[..j]);
            rest = &after[j + close.len()..];
        }
        out
    }

    #[test]
    fn load_patterns_for_x86_64_gcc_builds_every_final_pattern() {
        let patterns = load_patterns_for(&gcc64(), &RecordingPatternFactory).unwrap();
        let file = Patterns::vendored_file("x86-64gcc_patterns.xml").unwrap();

        // independently: the pairs' final patterns + the plain <pattern> entries
        let mut expected = Vec::new();
        for set in read_pair_sets(file.text) {
            set.create_final_patterns(&mut expected);
        }
        let plain = count(file.text, "<pattern>");
        assert_eq!(plain, 18);
        assert!(!expected.is_empty());
        assert_eq!(patterns.len(), expected.len() + plain);
        eprintln!("x86-64 gcc: {} pair patterns + {plain} plain = {} patterns", expected.len(), patterns.len());

        // pair-built patterns are marked after their pre sequence; plain ones at the start
        let marked = patterns.iter().filter(|p| p.get_mark_offset() > 0).count();
        assert_eq!(marked, expected.len());
        // every pattern carries an action
        assert!(patterns.iter().all(|p| !p.get_match_actions().is_empty()));
    }

    #[test]
    fn the_plain_patterns_carry_their_funcstart_attributes() {
        let xml = "<patternlist><pattern><data>0x554889e5</data>\
                   <funcstart after=\"defined\" validcode=\"5\" /></pattern>\
                   <pattern><data>0xc3</data><codeboundary/></pattern></patternlist>";
        let mut patterns = Vec::new();
        Pattern::read_patterns(xml, "t", &mut patterns, &RecordingPatternFactory).unwrap();
        assert_eq!(patterns.len(), 2);
        let mut parser = test_parser("<funcstart after=\"defined\" ValidCode=\"5\"/>");
        let mut action = RecordedMatchAction::new(PatternActionKind::FuncStart);
        action.restore_xml(&mut parser).unwrap();
        assert_eq!(action.attribute("after"), Some("defined"));
        assert_eq!(action.attribute("validcode"), Some("5"));
        assert_eq!(patterns[0].get_match_actions().len(), 1);
        assert_eq!(patterns[1].get_match_actions().len(), 1);
    }

    #[test]
    fn a_pre_pattern_then_a_gcc_prologue_matches_and_misaligned_matches_are_rejected() {
        let patterns = load_patterns_for(&gcc64(), &RecordingPatternFactory).unwrap();
        let searcher = BulkPatternSearcher::new(patterns);

        // `ret` then `nop nop`, then `push rbp; mov rbp, rsp; sub rsp, 0x20`
        let mut buf = vec![0xccu8; 0x40];
        let code = [0xc3, 0x90, 0x90, 0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20];
        buf[0x10..0x10 + code.len()].copy_from_slice(&code);
        let mut results = Vec::new();
        searcher.search(&buf, &mut results);
        // `pre + post` matches start at the pre sequence; the mark is the first post byte
        let hit = results
            .iter()
            .find(|m| m.get_start() as usize + m.get_pattern().get_mark_offset() as usize == 0x10 + 3)
            .expect("a pre + prologue pattern matches with its mark at the prologue");
        assert!(hit.get_pattern().get_match_actions().len() == 1);
        assert!(hit.get_pattern().check_post_rules(hit.get_start() as i64));
        // the byte buffer only has the one prologue
        assert!(results
            .iter()
            .filter(|m| m.get_pattern().get_mark_offset() > 0)
            .all(|m| m.get_start() as usize + m.get_pattern().get_mark_offset() as usize == 0x13));
        assert!(hit.get_pattern().size() > 3);
    }

    #[test]
    fn the_win_64_file_carries_align_rules() {
        let facts = PatternProgramFacts::for_language("x86:LE:64:default", "windows");
        let patterns = load_patterns_for(&facts, &RecordingPatternFactory).unwrap();
        assert!(!patterns.is_empty());
        let aligned: Vec<&Pattern> = patterns.iter().filter(|p| !p.get_post_rules().is_empty()).collect();
        assert!(!aligned.is_empty(), "x86-64win_patterns.xml has <align/> rules");
        // an aligned pattern rejects an offset the mask forbids
        let p = aligned[0];
        assert!(p.check_post_rules(0));
        assert!(!p.check_post_rules(1));
    }

    /// An action that logs `(address, tag)` when applied, for the fixture test.
    struct TagAction {
        tag: String,
        log: std::sync::Arc<std::sync::Mutex<Vec<(i64, String)>>>,
    }

    impl MatchAction for TagAction {
        fn apply(&self, _program: &dyn Program, addr: &Address, _match: &Match<Pattern>) {
            self.log.lock().unwrap().push((addr.offset(), self.tag.clone()));
        }

        fn restore_xml(&mut self, parser: &mut PatternXmlParser) -> Result<(), XmlException> {
            parser.start(&[self.tag.as_str()])?;
            parser.end()?;
            Ok(())
        }
    }

    struct TagFactory(std::sync::Arc<std::sync::Mutex<Vec<(i64, String)>>>);

    impl PatternFactory for TagFactory {
        fn get_match_action_by_name(&self, nm: &str) -> Option<Box<dyn MatchAction>> {
            PatternActionKind::from_tag(nm)
                .map(|_| Box::new(TagAction { tag: nm.to_string(), log: self.0.clone() }) as Box<dyn MatchAction>)
        }

        fn get_post_rule_by_name(&self, nm: &str) -> Option<Box<dyn PostRule>> {
            RecordingPatternFactory.get_post_rule_by_name(nm)
        }
    }

    /// The entries of the golden functions that are not thunks to an external location.
    fn golden_entries(name: &str) -> Vec<i64> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/elf").join(name);
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .map(|l| l.split('\t').collect::<Vec<_>>())
            .filter(|cols| !cols[3].starts_with("external"))
            .map(|cols| i64::from_str_radix(cols[0], 16).unwrap())
            .collect()
    }

    /// How many of the x86-64 gcc function-start patterns match, over the raw loaded bytes of the
    /// stripped -O0 fixture (no analysis), and how many of those matches are at Ghidra's function
    /// entries (`funcs-O0-stripped.ghidra-functions.tsv`).
    #[test]
    fn gcc_64_patterns_over_the_stripped_fixture_report_matches_at_golden_entries() {
        use crate::program::disassemble::disassembler::listing_tests::load_funcs_fixture;
        use crate::util::bytesearch::MemoryBytePatternSearcher;
        use crate::util::task::DummyMonitor;
        use std::collections::{BTreeMap, BTreeSet};

        let Some((_program, program, _entry)) =
            load_funcs_fixture("funcs-O0-stripped", "gcc_64_patterns_over_the_stripped_fixture")
        else {
            return;
        };
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let patterns = load_patterns_for(&gcc64(), &TagFactory(log.clone())).unwrap();
        let mut searcher = MemoryBytePatternSearcher::new("function starts", &patterns);
        searcher.set_search_executable_only(true);
        searcher.search_all(program, &DummyMonitor).unwrap();

        let log = log.lock().unwrap().clone();
        let entries: BTreeSet<i64> = golden_entries("funcs-O0-stripped.ghidra-functions.tsv").into_iter().collect();
        let matched: BTreeSet<i64> = log.iter().map(|(a, _)| *a).collect();
        let at_entries: BTreeSet<i64> = matched.intersection(&entries).copied().collect();
        let mut by_tag: BTreeMap<&str, usize> = BTreeMap::new();
        for (_, tag) in &log {
            *by_tag.entry(tag.as_str()).or_default() += 1;
        }
        eprintln!(
            "funcs-O0-stripped: {} patterns, {} match applications at {} distinct addresses ({by_tag:?}); \
             {} of {} golden function entries have a match: {:x?}; matches not at an entry: {:x?}",
            patterns.len(),
            log.len(),
            matched.len(),
            at_entries.len(),
            entries.len(),
            at_entries,
            matched.difference(&entries).collect::<Vec<_>>()
        );
        assert!(!at_entries.is_empty());
    }

    #[test]
    fn a_program_with_no_pattern_files_loads_no_patterns() {
        let facts = PatternProgramFacts::for_language("PowerPC:BE:32:default", "default");
        assert!(load_patterns_for(&facts, &RecordingPatternFactory).unwrap().is_empty());
    }
}
