//! The data tests of the decompiler: an XML file holding a program, a script of console commands
//! and expectations about the output (`testfunction.hh` / `testfunction.cc`).
//!
//! ```xml
//! <decompilertest>
//!   <binaryimage arch="x86:LE:64:default:gcc"> ... </binaryimage>
//!   <script> <com>lo fu main</com> <com>decompile</com> <com>print C</com> </script>
//!   <stringmatch name="Test #1" min="1" max="1">local = perfect\(100\);</stringmatch>
//! </decompilertest>
//! ```
//!
//! [`FunctionTestCollection`] reads such a file; [`FunctionTestProperty`] is one `<stringmatch>`.
//! The command interpreter that runs the script (`ConsoleCommands`) is not here: it needs the
//! decompiler's actions. [`FunctionTestCollection::evaluate_output`] is the half of `runTests`
//! that checks the expectations against whatever output the script produced.

use std::path::Path;

use regex::Regex;
use thiserror::Error;

use crate::decompiler::core::error::CoreError;
use crate::decompiler::core::load_image_xml::LoadImageXml;
use crate::util::xml::element::Element;

/// Why a test file could not be read (`IfaceParseError` and the failures under it).
#[derive(Debug, Error)]
pub enum TestFileError {
    /// The file could not be read.
    #[error("cannot read {file}: {source}")]
    Io {
        /// The file.
        file: String,
        /// The failure.
        source: std::io::Error,
    },
    /// The file is not well-formed XML.
    #[error("XML error in {file}: {message}")]
    Xml {
        /// The file.
        file: String,
        /// The parser's message.
        message: String,
    },
    /// The file is XML but not a test file (the C++ `IfaceParseError`).
    #[error("{0}")]
    Parse(String),
    /// A `<stringmatch>` pattern is not a regular expression.
    #[error("bad pattern \"{pattern}\" in test \"{test}\": {message}")]
    Pattern {
        /// The test name.
        test: String,
        /// The line of the pattern.
        pattern: String,
        /// The regex engine's message.
        message: String,
    },
    /// The `<binaryimage>` is not valid.
    #[error(transparent)]
    Image(#[from] CoreError),
}

/// Read a pattern as `std::regex` does (ECMAScript grammar) with the engine of the `regex` crate: the
/// two grammars agree but for the escapes of `<` and `>`, which ECMAScript reads as the characters
/// themselves (`std::regex("-\>")` matches `->`) and the `regex` crate reads as the word-boundary
/// assertions `\<` and `\>`.
fn ecmascript_pattern(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some(e @ ('<' | '>')) => out.push(e), // an identity escape
            Some(e) => {
                out.push('\\');
                out.push(e);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// The C++ XML decoder turns a character reference into one *byte*: `&#xc2;&#xa3;` is the two bytes
/// of the UTF-8 `£`, which the test then finds in the output, while the Rust decoder makes the two
/// characters `Â£`. If every character is a byte (below 0x100) and the bytes are UTF-8, read them so.
pub(super) fn char_refs_as_bytes(text: &str) -> String {
    if text.is_ascii() || text.chars().any(|c| c as u32 > 0xff) {
        return text.to_string();
    }
    let bytes: Vec<u8> = text.chars().map(|c| c as u32 as u8).collect();
    String::from_utf8(bytes).unwrap_or_else(|_| text.to_string())
}

/// One `<stringmatch>`: the output must contain between `min` and `max` matches of a pattern
/// (`FunctionTestProperty`). A pattern of several lines matches that many consecutive lines of
/// output, each against its own regular expression.
#[derive(Clone, Debug)]
pub struct FunctionTestProperty {
    name: String,
    patterns: Vec<Regex>,
    minimum_match: i32,
    maximum_match: i32,
    count: i32,
    patnum: usize,
}

impl FunctionTestProperty {
    /// A property from its parts. `pattern` is the text of the element: a newline in it
    /// separates the lines of a multi-line pattern, and whitespace at the front of each line is
    /// dropped.
    ///
    /// # Errors
    /// [`TestFileError::Pattern`] if a line is not a valid regular expression.
    pub fn new(name: impl Into<String>, min: i32, max: i32, pattern: &str) -> Result<Self, TestFileError> {
        let name = name.into();
        let mut patterns = Vec::new();
        let mut pos = 0usize;
        loop {
            // Remove whitespace at front of pattern
            while pos < pattern.len() && matches!(pattern.as_bytes()[pos], b' ' | b'\t') {
                pos += 1;
            }
            if pos >= pattern.len() {
                break;
            }
            let (line, next) = match pattern[pos..].find('\n') {
                Some(n) => (&pattern[pos..pos + n], Some(pos + n + 1)),
                None => (&pattern[pos..], None),
            };
            patterns.push(Regex::new(&ecmascript_pattern(line)).map_err(|e| TestFileError::Pattern {
                test: name.clone(),
                pattern: line.to_string(),
                message: e.to_string(),
            })?);
            match next {
                Some(p) => pos = p,
                None => break,
            }
        }
        Ok(FunctionTestProperty { name, patterns, minimum_match: min, maximum_match: max, count: 0, patnum: 0 })
    }

    /// Read a `<stringmatch>` element (`restoreXml`).
    ///
    /// # Errors
    /// A missing or non-numeric `name`, `min` or `max` attribute, or a bad pattern.
    pub fn from_element(el: &Element) -> Result<Self, TestFileError> {
        let attr = |key: &str| {
            el.get_attribute_value(key)
                .ok_or_else(|| TestFileError::Parse(format!("Missing attribute {key} in <stringmatch>")))
        };
        let number = |key: &str| -> Result<i32, TestFileError> {
            let text = attr(key)?;
            text.trim()
                .parse()
                .map_err(|_| TestFileError::Parse(format!("Bad {key} value \"{text}\" in <stringmatch>")))
        };
        Self::new(attr("name")?, number("min")?, number("max")?, &char_refs_as_bytes(&el.get_text()))
    }

    /// The name of the test.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The least number of matches that passes.
    pub fn minimum_match(&self) -> i32 {
        self.minimum_match
    }

    /// The most matches that passes.
    pub fn maximum_match(&self) -> i32 {
        self.maximum_match
    }

    /// Prepare for a new run of output (`startTest`).
    pub fn start_test(&mut self) {
        self.count = 0;
        self.patnum = 0;
    }

    /// Feed one line of output (`processLine`).
    pub fn process_line(&mut self, line: &str) {
        if self.patterns.is_empty() {
            return;
        }
        if self.patterns[self.patnum].is_match(line) {
            self.patnum += 1;
            if self.patnum >= self.patterns.len() {
                self.count += 1; // the full pattern has matched
                self.patnum = 0;
            }
        } else if self.patnum > 0 {
            // Abort the current multi-line match and restart on the first line
            self.patnum = 0;
            if self.patterns[0].is_match(line) {
                self.patnum += 1;
            }
        }
    }

    /// Did the lines fed since [`start_test`](Self::start_test) match often enough (`endTest`)?
    pub fn end_test(&self) -> bool {
        self.count >= self.minimum_match && self.count <= self.maximum_match
    }

    /// The number of complete matches so far.
    pub fn match_count(&self) -> i32 {
        self.count
    }
}

/// The verdict on one [`FunctionTestProperty`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestResult {
    /// The name of the test.
    pub name: String,
    /// Whether the output satisfied it.
    pub passed: bool,
}

/// A command of the script that names a function (`lo fu NAME`) or declares one
/// (`map fun ADDRESS NAME`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScriptFunction {
    /// `load function NAME`: select the function with the symbol name.
    Load(String),
    /// `map fun ADDRESS NAME`: a function symbol at the address (a space shortcut and an offset
    /// such as `r0x1000`).
    Map {
        /// The address as written.
        address: String,
        /// The function's name.
        name: String,
        /// The command ended in `nocode`: the function has no code in the image.
        no_code: bool,
    },
}

/// A `set context NAME VALUE [space,first] [space,last]` command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptContext {
    /// The context register.
    pub name: String,
    /// Its value.
    pub value: u64,
    /// The name of the address space of the range.
    pub space: String,
    /// The first offset of the range.
    pub first: u64,
    /// The last offset of the range, inclusive.
    pub last: u64,
}

/// `strtoul`-style parse of `0x` hexadecimal, else decimal.
fn parse_number(text: &str) -> Option<u64> {
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// `[space,offset]`.
fn parse_space_offset(text: &str) -> Option<(&str, u64)> {
    let inner = text.strip_prefix('[')?.strip_suffix(']')?;
    let (space, offset) = inner.split_once(',')?;
    Some((space, parse_number(offset)?))
}

/// A parsed data test file (`FunctionTestCollection`, without the architecture and console it
/// owns in C++): the program image, the script and the expectations.
#[derive(Debug)]
pub struct FunctionTestCollection {
    file_name: String,
    image: LoadImageXml,
    commands: Vec<String>,
    tests: Vec<FunctionTestProperty>,
}

/// The text of a command with carriage returns removed and newlines turned into spaces
/// (`stripNewlines`).
fn strip_newlines(text: &str) -> String {
    text.chars().filter(|&c| c != '\r').map(|c| if c == '\n' { ' ' } else { c }).collect()
}

/// Is `word` a non-empty prefix of `full` (as the console accepts abbreviated commands)?
fn is_abbreviation(word: &str, full: &str) -> bool {
    !word.is_empty() && full.starts_with(word)
}

impl FunctionTestCollection {
    /// Read the test file at `path` (`loadTest`).
    ///
    /// # Errors
    /// As [`FunctionTestCollection::parse`], and [`TestFileError::Io`].
    pub fn load_test(path: &Path) -> Result<Self, TestFileError> {
        let file = path.display().to_string();
        let bytes = std::fs::read(path).map_err(|source| TestFileError::Io { file: file.clone(), source })?;
        let root = Element::parse_bytes(&bytes).map_err(|e| TestFileError::Xml { file: file.clone(), message: e.message().to_string() })?;
        Self::from_element(file, root)
    }

    /// Read the text of a test file.
    ///
    /// # Errors
    /// [`TestFileError::Xml`] if it is not XML; [`TestFileError::Parse`] if the root is not
    /// `decompilertest` (a root of `binaryimage` is the old form, "not supported"), if an
    /// unknown element is inside it, or if it has no `<script>`, no `<stringmatch>` or no
    /// `<binaryimage>`; [`TestFileError::Pattern`]; [`TestFileError::Image`].
    pub fn parse(file_name: impl Into<String>, xml: &str) -> Result<Self, TestFileError> {
        let file = file_name.into();
        let root = Element::parse_str(xml).map_err(|e| TestFileError::Xml { file: file.clone(), message: e.message().to_string() })?;
        Self::from_element(file, root)
    }

    fn from_element(file: String, root: Element) -> Result<Self, TestFileError> {
        match root.get_name() {
            "decompilertest" => {}
            "binaryimage" => return Err(TestFileError::Parse("Old format test not supported".to_string())),
            other => {
                return Err(TestFileError::Parse(format!("Test file {file} has unrecognized XML tag: {other}")));
            }
        }
        let mut commands = Vec::new();
        let mut tests = Vec::new();
        let mut image = None;
        let (mut saw_script, mut saw_tests) = (false, false);
        for sub in root.get_children() {
            match sub.get_name() {
                "script" => {
                    saw_script = true;
                    commands.extend(sub.get_children().iter().map(|com| strip_newlines(&com.get_text())));
                }
                "stringmatch" => {
                    saw_tests = true;
                    tests.push(FunctionTestProperty::from_element(sub)?);
                }
                "binaryimage" => image = Some(LoadImageXml::from_element(file.clone(), sub.clone())?),
                other => return Err(TestFileError::Parse(format!("Unknown tag in <decompilertest>: {other}"))),
            }
        }
        if !saw_script {
            return Err(TestFileError::Parse("Did not see <script> tag in <decompilertest>".to_string()));
        }
        if !saw_tests {
            return Err(TestFileError::Parse("Did not see any <stringmatch> tags in <decompilertest>".to_string()));
        }
        let image = image.ok_or_else(|| TestFileError::Parse("No <binaryimage> tag in <decompilertest>".to_string()))?;
        Ok(FunctionTestCollection { file_name: file, image, commands, tests })
    }

    /// The file the test was read from.
    pub fn file_name(&self) -> &str {
        &self.file_name
    }

    /// The program image (not yet opened).
    pub fn image(&self) -> &LoadImageXml {
        &self.image
    }

    /// Take the program image, to give it to an [`XmlTestProgram`](crate::decompiler::core::arch::XmlTestProgram).
    pub fn into_image(self) -> LoadImageXml {
        self.image
    }

    /// The script, one console command per entry.
    pub fn commands(&self) -> &[String] {
        &self.commands
    }

    /// The expectations.
    pub fn tests(&self) -> &[FunctionTestProperty] {
        &self.tests
    }

    /// The functions the script loads (`load function`) or declares (`map fun`), in script
    /// order.
    pub fn script_functions(&self) -> Vec<ScriptFunction> {
        let mut found = Vec::new();
        for command in &self.commands {
            let words: Vec<&str> = command.split_whitespace().collect();
            match words.as_slice() {
                [load, function, name, ..]
                    if is_abbreviation(load, "load") && load.len() >= 2 && is_abbreviation(function, "function") && function.len() >= 2 =>
                {
                    found.push(ScriptFunction::Load((*name).to_string()));
                }
                [map, fun, address, name, rest @ ..] if *map == "map" && *fun == "fun" => {
                    found.push(ScriptFunction::Map {
                        address: (*address).to_string(),
                        name: (*name).to_string(),
                        no_code: rest.first() == Some(&"nocode"),
                    });
                }
                _ => {}
            }
        }
        found
    }

    /// Does the script switch the option `name` on (`option NAME on`)? The last such command wins.
    pub fn script_option_on(&self, name: &str) -> bool {
        let mut on = false;
        for command in &self.commands {
            let words: Vec<&str> = command.split_whitespace().collect();
            if let ["option", opt, val, ..] = words.as_slice() {
                if *opt == name {
                    on = *val == "on";
                }
            }
        }
        on
    }

    /// The `set context` commands of the script, in order. Commands whose range is not two
    /// `[space,offset]` pairs are skipped.
    pub fn script_contexts(&self) -> Vec<ScriptContext> {
        let mut found = Vec::new();
        for command in &self.commands {
            let words: Vec<&str> = command.split_whitespace().collect();
            if let [set, context, name, value, first, last] = words.as_slice() {
                if *set != "set" || !is_abbreviation(context, "context") || context.len() < 3 {
                    continue;
                }
                let (Some(value), Some((space, first)), Some((_, last))) =
                    (parse_number(value), parse_space_offset(first), parse_space_offset(last))
                else {
                    continue;
                };
                found.push(ScriptContext { name: (*name).to_string(), value, space: space.to_string(), first, last });
            }
        }
        found
    }

    /// Check every expectation against `output`, the text the script printed (`runTests` after
    /// the script has run). The output is cut into lines at `\n`, a last line without one
    /// included, and each line is passed to every test.
    pub fn evaluate_output(&mut self, output: &str) -> Vec<TestResult> {
        for test in &mut self.tests {
            test.start_test();
        }
        let mut lines: Vec<&str> = output.split('\n').collect();
        if lines.last() == Some(&"") {
            lines.pop(); // the output ended with a newline
        }
        for line in lines {
            for test in &mut self.tests {
                test.process_line(line);
            }
        }
        self.tests
            .iter()
            .map(|test| TestResult { name: test.name().to_string(), passed: test.end_test() })
            .collect()
    }
}
