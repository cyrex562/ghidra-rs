//! Port of `ghidra.app.plugin.core.analysis.NonReturningFunctionNames`: which of the vendored
//! no-return name lists apply to a program.
//!
//! Java loads `noReturnFunctionConstraints.xml` from the module `data` directories into a
//! `ProgramDecisionTree` and asks it, per program, for the `functionNamesFile` values whose
//! constraint path matches. The constraints that file uses are `executable_format` (the program's
//! executable format equals the `name`) and `compiler` (the `id` equals the compiler spec ID and
//! the `name` -- as a string -- contains the program's compiler name). `DecisionNode.
//! populateDecisions` returns a node's own file only when none of its children matched, so a Go
//! ELF gets the Go list and not the ELF one; sibling matches all contribute.
//!
//! # Deviations
//!
//! * The constraint file and the name lists are vendored under `ghidra-rs/data/noreturn` (source
//!   commit in its `SOURCE_VERSION`) and compiled in, instead of being found in module data
//!   directories at run time. The tree is parsed once ([`NonReturningFunctionNames::shared`]).
//! * Only the constraints `noReturnFunctionConstraints.xml` uses are implemented
//!   (`executable_format`, `compiler`); another element is a load error, as Java's unregistered
//!   constraint type would be.
//! * Java registers further decision-tree files by scanning every module; there is one here.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use crate::program::model::listing::Program;
use crate::util::xml::element::Element;

/// The vendored `noReturnFunctionConstraints.xml`.
const CONSTRAINTS_XML: &str = include_str!("../../../../../data/noreturn/noReturnFunctionConstraints.xml");

/// The property whose value names a list file (`CONSTRAINED_FILENAME_PROPERTY`).
const CONSTRAINED_FILENAME_PROPERTY: &str = "functionNamesFile";

/// The vendored name lists, by the file name `noReturnFunctionConstraints.xml` gives them.
const NAME_LISTS: [(&str, &str); 5] = [
    ("ElfFunctionsThatDoNotReturn", include_str!("../../../../../data/noreturn/ElfFunctionsThatDoNotReturn")),
    ("GolangFunctionsThatDoNotReturn", include_str!("../../../../../data/noreturn/GolangFunctionsThatDoNotReturn")),
    ("MachOFunctionsThatDoNotReturn", include_str!("../../../../../data/noreturn/MachOFunctionsThatDoNotReturn")),
    ("PEFunctionsThatDoNotReturn", include_str!("../../../../../data/noreturn/PEFunctionsThatDoNotReturn")),
    ("RustFunctionsThatDoNotReturn", include_str!("../../../../../data/noreturn/RustFunctionsThatDoNotReturn")),
];

/// What a program's constraints are evaluated against: Java's `Program` accessors
/// `getExecutableFormat`, `getCompilerSpec().getCompilerSpecID()` and `getCompiler`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramFacts {
    /// The executable format; `""` when unknown (Java maps `null` to `""`).
    pub executable_format: String,
    /// The compiler spec ID as a string, e.g. `gcc`, `golang`.
    pub compiler_spec_id: String,
    /// The compiler name; Java's `getCompiler()` answers `"unknown"` when none was determined.
    pub compiler: String,
}

impl ProgramFacts {
    /// The facts of `program`. An unset compiler reads `"unknown"`, as `ProgramDB.getCompiler`
    /// answers.
    pub fn of_program(program: &dyn Program) -> Self {
        let compiler = program.get_compiler();
        ProgramFacts {
            executable_format: program.get_executable_format(),
            compiler_spec_id: program
                .get_compiler_spec_id()
                .map(|id| id.get_id_as_string().to_string())
                .unwrap_or_default(),
            compiler: if compiler.is_empty() { "unknown".to_string() } else { compiler },
        }
    }
}

/// Why `noReturnFunctionConstraints.xml` could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum NonReturningNamesError {
    /// The constraint file is not well-formed XML.
    #[error("error processing no-return constraint file: {0}")]
    Xml(String),
    /// The file holds an element that is neither a known constraint nor a property
    /// (`XmlParseException`/`XmlAttributeException` in Java).
    #[error("{0}")]
    Invalid(String),
    /// A constraint names a list file that is not vendored (`FileNotFoundException`).
    #[error("can't find data file: {0}")]
    MissingDataFile(String),
}

#[derive(Debug)]
enum Constraint {
    ExecutableFormat(String),
    Compiler { id: Option<String>, name: Option<String> },
}

impl Constraint {
    /// `ProgramConstraint.isSatisfied(Program)`.
    fn is_satisfied(&self, facts: &ProgramFacts) -> bool {
        match self {
            Constraint::ExecutableFormat(format) => *format == facts.executable_format,
            Constraint::Compiler { id, name } => {
                // `CompilerConstraint.isSatisfied`: the name constraint contains the program's
                // compiler name, not the other way round
                id.as_ref().is_none_or(|id| *id == facts.compiler_spec_id)
                    && name.as_ref().is_none_or(|name| name.contains(&facts.compiler))
            }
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
    fn populate(&self, facts: &ProgramFacts, property: &str, values: &mut Vec<String>) -> bool {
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

/// The parsed `noReturnFunctionConstraints.xml`: which list files apply to which program.
#[derive(Debug)]
pub struct NonReturningFunctionNames {
    roots: Vec<Node>,
}

impl NonReturningFunctionNames {
    /// The vendored constraints, parsed on first use.
    ///
    /// # Panics
    /// If the vendored file does not parse; it is compiled in and covered by a test.
    pub fn shared() -> &'static NonReturningFunctionNames {
        static SHARED: OnceLock<NonReturningFunctionNames> = OnceLock::new();
        SHARED.get_or_init(|| {
            NonReturningFunctionNames::parse(CONSTRAINTS_XML).expect("vendored noReturnFunctionConstraints.xml parses")
        })
    }

    /// Parses a constraint file in `noReturnFunctionConstraints.xml`'s format.
    ///
    /// # Errors
    /// [`NonReturningNamesError`] for malformed XML, an unknown constraint element, a constraint
    /// missing its attributes, or a property set twice on one node.
    pub fn parse(xml: &str) -> Result<NonReturningFunctionNames, NonReturningNamesError> {
        let root = Element::parse_str(xml).map_err(|e| NonReturningNamesError::Xml(e.message().to_string()))?;
        let mut roots = Vec::new();
        for child in root.get_children() {
            roots.push(Self::parse_node(child)?);
        }
        Ok(NonReturningFunctionNames { roots })
    }

    fn parse_node(element: &Element) -> Result<Node, NonReturningNamesError> {
        let constraint = match element.get_name() {
            "executable_format" => Constraint::ExecutableFormat(
                element
                    .get_attribute_value("name")
                    .ok_or_else(|| NonReturningNamesError::Invalid("executable_format is missing its name".into()))?
                    .to_string(),
            ),
            "compiler" => {
                let id = element.get_attribute_value("id").map(str::to_string);
                let name = element.get_attribute_value("name").map(str::to_string);
                if id.is_none() && name.is_none() {
                    return Err(NonReturningNamesError::Invalid("Missing both id and name attributes".into()));
                }
                Constraint::Compiler { id, name }
            }
            other => return Err(NonReturningNamesError::Invalid(format!("unsupported constraint type: {other}"))),
        };
        let mut node = Node { constraint, properties: BTreeMap::new(), children: Vec::new() };
        for child in element.get_children() {
            if child.get_name() == CONSTRAINED_FILENAME_PROPERTY {
                let value = child.get_text().trim().to_string();
                if node.properties.insert(CONSTRAINED_FILENAME_PROPERTY.to_string(), value).is_some() {
                    return Err(NonReturningNamesError::Invalid(format!(
                        "Attempted to overwrite property value for {CONSTRAINED_FILENAME_PROPERTY}"
                    )));
                }
            } else {
                node.children.push(Self::parse_node(child)?);
            }
        }
        Ok(node)
    }

    /// The list file names that apply to `facts`, in tree order (`DecisionSet.getValues`).
    pub fn data_file_names(&self, facts: &ProgramFacts) -> Vec<String> {
        let mut values = Vec::new();
        for root in &self.roots {
            root.populate(facts, CONSTRAINED_FILENAME_PROPERTY, &mut values);
        }
        values
    }

    /// Whether any list applies to `facts` (`NonReturningFunctionNames.hasDataFiles`).
    pub fn has_data_files(&self, facts: &ProgramFacts) -> bool {
        !self.data_file_names(facts).is_empty()
    }

    /// The contents of the lists that apply to `facts` (`findDataFiles`, read).
    ///
    /// # Errors
    /// [`NonReturningNamesError::MissingDataFile`] when the constraints name a list that is not
    /// vendored.
    pub fn data_files(&self, facts: &ProgramFacts) -> Result<Vec<&'static str>, NonReturningNamesError> {
        self.data_file_names(facts)
            .into_iter()
            .map(|name| {
                NAME_LISTS
                    .iter()
                    .find(|(list, _)| *list == name)
                    .map(|(_, text)| *text)
                    .ok_or(NonReturningNamesError::MissingDataFile(name))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(format: &str, spec: &str, compiler: &str) -> ProgramFacts {
        ProgramFacts {
            executable_format: format.into(),
            compiler_spec_id: spec.into(),
            compiler: compiler.into(),
        }
    }

    const ELF: &str = "Executable and Linking Format (ELF)";

    #[test]
    fn a_plain_elf_gets_the_elf_list_only() {
        let names = NonReturningFunctionNames::shared();
        assert_eq!(names.data_file_names(&facts(ELF, "gcc", "unknown")), vec!["ElfFunctionsThatDoNotReturn"]);
        assert!(names.has_data_files(&facts(ELF, "gcc", "gcc")));
    }

    #[test]
    fn a_more_specific_compiler_match_replaces_the_formats_own_list() {
        let names = NonReturningFunctionNames::shared();
        assert_eq!(names.data_file_names(&facts(ELF, "golang", "unknown")), vec!["GolangFunctionsThatDoNotReturn"]);
        // the name constraint contains the program's compiler name
        assert_eq!(names.data_file_names(&facts(ELF, "gcc", "rustc")), vec!["RustFunctionsThatDoNotReturn"]);
        assert_eq!(
            names.data_file_names(&facts("Portable Executable (PE)", "windows", "rustc")),
            vec!["RustFunctionsThatDoNotReturn"]
        );
        assert_eq!(
            names.data_file_names(&facts("Portable Executable (PE)", "windows", "unknown")),
            vec!["PEFunctionsThatDoNotReturn"]
        );
    }

    #[test]
    fn mach_o_and_dyld_cache_share_a_list() {
        let names = NonReturningFunctionNames::shared();
        assert_eq!(
            names.data_file_names(&facts("Mac OS X Mach-O", "clang", "unknown")),
            vec!["MachOFunctionsThatDoNotReturn"]
        );
        assert_eq!(
            names.data_file_names(&facts("DYLD Cache", "clang", "unknown")),
            vec!["MachOFunctionsThatDoNotReturn"]
        );
        assert_eq!(
            names.data_file_names(&facts("Mac OS X Mach-O", "golang", "unknown")),
            vec!["GolangFunctionsThatDoNotReturn"]
        );
    }

    #[test]
    fn an_unknown_format_gets_no_list() {
        let names = NonReturningFunctionNames::shared();
        assert!(!names.has_data_files(&facts("", "default", "unknown")));
        assert!(!names.has_data_files(&facts("Raw Binary", "default", "unknown")));
    }

    #[test]
    fn every_vendored_list_a_constraint_names_is_embedded() {
        let names = NonReturningFunctionNames::shared();
        for format in [ELF, "Mac OS X Mach-O", "DYLD Cache", "Portable Executable (PE)"] {
            for (spec, compiler) in [("gcc", "unknown"), ("golang", "unknown"), ("gcc", "rustc")] {
                let files = names.data_files(&facts(format, spec, compiler)).expect("list is vendored");
                assert!(files.iter().all(|text| text.lines().any(|l| !l.trim().is_empty() && !l.starts_with('#'))));
            }
        }
    }

    #[test]
    fn parsing_rejects_what_java_rejects() {
        let unknown = "<c><language name=\"x\"/></c>";
        assert!(matches!(NonReturningFunctionNames::parse(unknown), Err(NonReturningNamesError::Invalid(_))));
        let bare = "<c><executable_format name=\"f\"><compiler/></executable_format></c>";
        let err = NonReturningFunctionNames::parse(bare).unwrap_err();
        assert_eq!(err.to_string(), "Missing both id and name attributes");
        let twice = "<c><executable_format name=\"f\"><functionNamesFile>a</functionNamesFile>\
                     <functionNamesFile>b</functionNamesFile></executable_format></c>";
        assert!(matches!(NonReturningFunctionNames::parse(twice), Err(NonReturningNamesError::Invalid(_))));
        assert!(matches!(NonReturningFunctionNames::parse("<c>"), Err(NonReturningNamesError::Xml(_))));
    }
}
