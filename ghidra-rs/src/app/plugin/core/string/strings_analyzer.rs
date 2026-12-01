//! Port of `ghidra.app.plugin.core.string.StringsAnalyzer` ("ASCII Strings"): searches the
//! program's initialized memory for runs of ASCII characters, scores each against a trigram
//! model of English-like text ([`NGramModel`]), and defines the ones that pass as strings.
//!
//! A string is defined when it is not in the way of an instruction, its start is not inside
//! other data, and any data it contains is a single string of the same type that ends where it
//! does (which is cleared). With `Require Null Termination` and an end alignment above 1, zero
//! bytes after the terminator that are undefined are included, up to the alignment.
//!
//! # Rust shape
//!
//! * The model is the shared [`NGramModel`] [`start_new_session`] loads from the Ghidra
//!   distribution's `Ghidra/Features/Base/data/stringngrams/*.sng` (not vendored). Without a
//!   distribution the model cannot load, and the analyzer reports Java's "Error accessing string
//!   model file" and fails, as it does when the file is missing.
//! * Java's enum options (`Minimum String Length`, `String Start Alignment`) are
//!   [`EnumOptionValue`]s of the Java classes `StringsAnalyzer$MinStringLen` and
//!   `StringsAnalyzer$Alignment`.
//! * Java's unused `TODO` iterator fields are not here.
//!
//! # Not ported
//!
//! * The "all character widths" mode (`allCharWidths`), which Java keeps `false` and does not
//!   expose as an option; the searcher supports it.

use std::any::Any;
use std::cell::RefCell;
use std::sync::Arc;

use crate::app::plugin::core::string::n_gram_utils::{get_minimum_string_length, start_new_session, NGramModel};
use crate::app::plugin::core::string::string_and_scores::StringAndScores;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::{EnumOptionValue, Options};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::listing::Program;
use crate::program::model::mem::{Memory, MemoryBlock};
use crate::program::util::string::{AbstractStringSearcher, FoundString, StringSearcher};
use crate::util::exception::CancelledException;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

const NAME: &str = "ASCII Strings";
const DESCRIPTION: &str = "This analyzer searches for valid ASCII strings and automatically creates them in the binary.";

const MODELFILE_OPTION_NAME: &str = "Model File";
const MODELFILE_OPTION_DESCRIPTION: &str = "Any model files for this analyzer should be located in the Ghidra/Features/Base/data/stringngrams directory and end in \".sng\".";

const FORCE_MODEL_RELOAD_OPTION_NAME: &str = "Force Model Reload";
const FORCE_MODEL_RELOAD_OPTION_DESCRIPTION: &str = "When checked, forces reload of model files every time the analyzer is run. When unchecked, model files will only be reloaded when Ghidra is restarted or when model file option name is changed.";

const MINIMUM_STRING_LENGTH_OPTION_NAME: &str = "Minimum String Length";
const MINIMUM_STRING_LENGTH_OPTION_DESCRIPTION: &str = "The smallest number of characters in a string to be considered a valid string. (Smaller numbers will give more false positives). String length must be 4 or greater.";

const REQUIRE_NULL_TERMINATION_OPTION_NAME: &str = "Require Null Termination for String";
const REQUIRE_NULL_TERMINATION_OPTION_DESCRIPTION: &str = "If set to true, requires all strings to end in null.";

const ALLOW_STRING_CREATION_WITH_MIDDLE_REF_NAME: &str = "Create Strings Containing References";
const ALLOW_STRING_CREATION_WITH_MIDDLE_REF_DESCRIPTION: &str = "If checked, allows a string that contains, but does not start with, one or more references to be created.";

const ALLOW_STRING_CREATION_WITH_EXISTING_SUBSTR_NAME: &str = "Create Strings Containing Existing Strings";
const ALLOW_STRING_CREATION_WITH_EXISTING_SUBSTR_DESCRIPTION: &str = "If checked, allows a string to be created even if it contains existing strings (existing strings will be cleared). The string will be created only if existing strings (a) are wholly contained within the potential string, (b) do not share the same starting address as the potential string, (c) share the same ending address as the potential string, and (d) are the same datatype as the potential string.";

const START_ALIGNMENT_OPTION_NAME: &str = "String Start Alignment";
const START_ALIGNMENT_OPTION_DESCRIPTION: &str = "Specifies an alignment requirement for the start of the string. An alignment of 1 means the string can start at any address.  An alignment of 2 means the string must start on an even address and so on.  Only allowed values are 1,2, and 4.";

const END_ALIGNMENT_OPTION_NAME: &str = "String end alignment";
const END_ALIGNMENT_OPTION_DESCRIPTION: &str = "Specifies an alignment requirement for the end of the string. An alignment of 1 means the string can end at any address. Alignments greater than 1 require that (a) the 'require null termination' option be enabled, and (b) if the null-terminated string does not end at an aligned boundary, that there exist enough trailing '0' bytes following the string to allow alignment. If neither (a) nor (b) apply, end alignment is not enforced.";

const SEARCH_ONLY_ACCESSIBLE_MEM_BLOCKS_NAME: &str = "Search Only in Accessible Memory Blocks";
const SEARCH_ONLY_ACCESSIBLE_MEM_BLOCKS_DESCRIPTION: &str = "If checked, this analyzer only searches in memory blocks that have at least one of the Read (R), Write (W), or Execute (X) permissions set to true. Enabling this option ensures that strings are not created in areas such as overlays or debug sections.";

const MODEL_DEFAULT_NAME: &str = "StringModel.sng";
const FORCE_MODEL_RELOAD_DEFAULT_VALUE: bool = false;
const REQUIRE_NULL_TERMINATION_DEFAULT_VALUE: bool = true;
const ALL_CHAR_WIDTHS_DEFAULT_VALUE: bool = false;
const ALLOW_STRING_CREATION_WITH_MIDDLE_REF_DEFAULT: bool = true;
const ALLOW_STRING_CREATION_WITH_EXISTING_SUBSTR_DEFAULT: bool = true;
const SEARCH_ONLY_ACCESSIBLE_MEM_BLOCKS_DEFAULT: bool = true;

/// The Java class names the enum options are registered under.
const ALIGNMENT_CLASS: &str = "ghidra.app.plugin.core.string.StringsAnalyzer$Alignment";
const MIN_STRING_LEN_CLASS: &str = "ghidra.app.plugin.core.string.StringsAnalyzer$MinStringLen";

/// The alignments allowed for the start of a string. Port of `StringsAnalyzer.Alignment`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alignment {
    /// `ALIGN_1`.
    Align1,
    /// `ALIGN_2`.
    Align2,
    /// `ALIGN_4`.
    Align4,
}

impl Alignment {
    /// The alignments to choose from. Port of `alignmentChoices`.
    pub const CHOICES: [Alignment; 3] = [Alignment::Align1, Alignment::Align2, Alignment::Align4];

    /// Port of `getAlignment()`.
    pub fn get_alignment(self) -> i32 {
        match self {
            Alignment::Align1 => 1,
            Alignment::Align2 => 2,
            Alignment::Align4 => 4,
        }
    }

    /// The constant's `name()`.
    pub fn name(self) -> &'static str {
        match self {
            Alignment::Align1 => "ALIGN_1",
            Alignment::Align2 => "ALIGN_2",
            Alignment::Align4 => "ALIGN_4",
        }
    }

    fn from_name(name: &str) -> Option<Alignment> {
        Self::CHOICES.into_iter().find(|a| a.name() == name)
    }
}

impl std::fmt::Display for Alignment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// The minimum string lengths to choose from, 4 to 25. Port of `StringsAnalyzer.MinStringLen`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MinStringLen(u8);

impl MinStringLen {
    /// The shortest, `LEN_4`.
    pub const MIN: u8 = 4;
    /// The longest, `LEN_25`.
    pub const MAX: u8 = 25;
    /// `LEN_5`, the default.
    pub const LEN_5: MinStringLen = MinStringLen(5);

    /// The constant of that length, `None` outside 4 to 25.
    pub fn of(length: u8) -> Option<MinStringLen> {
        (Self::MIN..=Self::MAX).contains(&length).then_some(MinStringLen(length))
    }

    /// Port of `getMinLength()`.
    pub fn get_min_length(self) -> i32 {
        i32::from(self.0)
    }

    /// The constant's `name()`: `LEN_<length>`.
    pub fn name(self) -> String {
        format!("LEN_{}", self.0)
    }

    fn from_name(name: &str) -> Option<MinStringLen> {
        name.strip_prefix("LEN_").and_then(|n| n.parse().ok()).and_then(Self::of)
    }
}

impl std::fmt::Display for MinStringLen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.name())
    }
}

const START_ALIGNMENT_DEFAULT_VALUE: Alignment = Alignment::Align1;
const END_ALIGNMENT_DEFAULT_VALUE: i32 = 4;

/// Reads an enum option: the value `options` holds as an [`EnumOptionValue`] (or a constant's
/// name), `default` where it holds none or one that names no constant.
fn enum_option<T: Copy + Send + Sync + 'static>(
    options: &dyn Options,
    name: &str,
    default: T,
    default_value: EnumOptionValue,
    parse: impl Fn(&str) -> Option<T>,
) -> T {
    let held: Box<dyn Any> = options.get_object(name, Box::new(default_value));
    let held = match held.downcast::<T>() {
        Ok(value) => return *value,
        Err(other) => other,
    };
    let held = match held.downcast::<EnumOptionValue>() {
        Ok(value) => return parse(&value.name).unwrap_or(default),
        Err(other) => other,
    };
    match held.downcast::<String>() {
        Ok(value) => parse(&value).unwrap_or(default),
        Err(_) => default,
    }
}

fn alignment_value(alignment: Alignment) -> EnumOptionValue {
    EnumOptionValue { class_name: ALIGNMENT_CLASS.to_string(), name: alignment.name().to_string() }
}

fn min_length_value(length: MinStringLen) -> EnumOptionValue {
    EnumOptionValue { class_name: MIN_STRING_LEN_CLASS.to_string(), name: length.name() }
}

/// The ASCII Strings analyzer. Port of `StringsAnalyzer`.
pub struct StringsAnalyzer {
    base: AbstractAnalyzerBase,
    model_name: String,
    force_model_reload: bool,
    min_string_length: i32,
    require_null_end: bool,
    start_alignment: i32,
    end_alignment: i32,
    allow_string_creation_with_offcut_references: bool,
    allow_string_creation_with_existing_substring: bool,
    search_only_accessible_mem_blocks: bool,
    /// Currently not available to user, since we can only process ASCII.
    all_char_widths: bool,
    trigram_file: String,
}

impl StringsAnalyzer {
    /// `StringsAnalyzer()`: a byte analyzer, on by default, that supports one-time analysis and
    /// runs five priorities after data type propagation.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(NAME, DESCRIPTION, AnalyzerType::ByteAnalyzer);
        base.set_default_enablement(true);
        base.set_supports_one_time_analysis(true);
        base.set_priority(AnalysisPriority::data_type_propagation().after().after().after().after().after());
        StringsAnalyzer {
            base,
            model_name: MODEL_DEFAULT_NAME.to_string(),
            force_model_reload: FORCE_MODEL_RELOAD_DEFAULT_VALUE,
            min_string_length: MinStringLen::LEN_5.get_min_length(),
            require_null_end: REQUIRE_NULL_TERMINATION_DEFAULT_VALUE,
            start_alignment: START_ALIGNMENT_DEFAULT_VALUE.get_alignment(),
            end_alignment: END_ALIGNMENT_DEFAULT_VALUE,
            allow_string_creation_with_offcut_references: ALLOW_STRING_CREATION_WITH_MIDDLE_REF_DEFAULT,
            allow_string_creation_with_existing_substring: ALLOW_STRING_CREATION_WITH_EXISTING_SUBSTR_DEFAULT,
            search_only_accessible_mem_blocks: SEARCH_ONLY_ACCESSIBLE_MEM_BLOCKS_DEFAULT,
            all_char_widths: ALL_CHAR_WIDTHS_DEFAULT_VALUE,
            trigram_file: MODEL_DEFAULT_NAME.to_string(),
        }
    }

    /// `setCreateStringOverExistingString`.
    pub fn set_create_string_over_existing_string(&mut self, allow: bool) {
        self.allow_string_creation_with_existing_substring = allow;
    }

    /// `setCreateStringOverExistingReference`.
    pub fn set_create_string_over_existing_reference(&mut self, allow: bool) {
        self.allow_string_creation_with_offcut_references = allow;
    }

    /// `setMinStringLength`.
    pub fn set_min_string_length(&mut self, length: i32) {
        self.min_string_length = length;
    }

    /// `setRequireNullTermination`.
    pub fn set_require_null_termination(&mut self, require: bool) {
        self.require_null_end = require;
    }

    /// `setStringStartAlignment`: 1, 2 or 4; another value is reported and the default (1) used.
    pub fn set_string_start_alignment(&mut self, alignment: i32) {
        if Alignment::CHOICES.iter().any(|choice| choice.get_alignment() == alignment) {
            self.start_alignment = alignment;
        } else {
            Msg::error(
                NAME,
                &format!(
                    "'{alignment} is not a valid string start alignment! Setting alignment to default of {}",
                    START_ALIGNMENT_DEFAULT_VALUE.get_alignment()
                ),
            );
            self.start_alignment = START_ALIGNMENT_DEFAULT_VALUE.get_alignment();
        }
    }

    /// `setModelName`: the string n-grams model to use; the `.sng` extension is assumed and may
    /// be left off.
    pub fn set_model_name(&mut self, name: &str) {
        self.model_name = name.to_string();
        self.set_trigram_file_name(name);
    }

    /// `setForceModelReload`: reload the model the next time the analyzer is run.
    pub fn set_force_model_reload(&mut self, force: bool) {
        self.force_model_reload = force;
    }

    /// `setStringEndAlignment`: a value of 0 or less is 1.
    pub fn set_string_end_alignment(&mut self, alignment: i32) {
        self.end_alignment = if alignment <= 0 { 1 } else { alignment };
    }

    /// `setSearchAccessibleMemoryBlocks`: search only blocks with a read, write or execute
    /// permission, or all (loaded) blocks.
    pub fn set_search_accessible_memory_blocks(&mut self, only_accessible: bool) {
        self.search_only_accessible_mem_blocks = only_accessible;
    }

    fn set_trigram_file_name(&mut self, name: &str) {
        self.trigram_file = if name.ends_with(".sng") { name.to_string() } else { format!("{name}.sng") };
    }

    /// `getMemoryBlockAddresses`: the loaded blocks with a read, write or execute permission.
    fn memory_block_addresses(memory: &dyn Memory) -> AddressSet {
        let mut addresses = AddressSet::new();
        for block in memory.get_blocks() {
            if !block.get_start().is_loaded_memory_address() {
                continue;
            }
            if block.is_write() || block.is_read() || block.is_execute() {
                addresses.add_range(&block.get_start(), &block.get_end());
            }
        }
        addresses
    }

    /// `getStringPadLength`: the number of zero bytes needed after `end_address` to end the
    /// string at the end alignment (0 if the bytes there are not all zero).
    fn string_pad_length(&self, memory: &dyn Memory, end_address: &Address) -> i32 {
        let Ok(next) = end_address.next() else { return 0 };

        let modulo = next.offset() % i64::from(self.end_alignment);
        if modulo == 0 {
            return 0;
        }

        let pad_bytes_needed = self.end_alignment - modulo as i32;
        let mut bytes = vec![0u8; pad_bytes_needed as usize];
        let read = memory.get_bytes(&next, &mut bytes);
        if read == 0 {
            // Java's getBytes throws when `next` is not in memory
            return 0;
        }
        if read == bytes.len() && bytes.iter().any(|&b| b != 0) {
            return 0;
        }
        pad_bytes_needed
    }

    /// `getValidPadLength`: verify that adding padding bytes won't violate boundaries or allow
    /// defined data or instructions to be overwritten.
    fn valid_pad_length(db: &ProgramDB, memory: &dyn Memory, string_end: &Address, pad_length: i32) -> i32 {
        let mut address = string_end.clone();
        for _ in 0..pad_length {
            address = match address.next() {
                Ok(next) => next,
                Err(_) => return 0,
            };
            // null implies there cannot be data here
            if !memory.contains(&address) {
                return 0;
            }
            let free = db.get_listing_store().read().unwrap_or_else(|p| p.into_inner()).is_undefined(&address, &address);
            if !free {
                return 0;
            }
        }
        pad_length
    }

    /// `hasOffcut`: whether anything references an address after `start` through `end`.
    fn has_offcut(db: &ProgramDB, start: &Address, end: &Address) -> bool {
        let references = db.get_reference_store();
        let references = references.read().unwrap_or_else(|p| p.into_inner());
        let mut current = start.next().ok();
        while let Some(address) = current {
            if address > *end {
                break;
            }
            if references.reference_count_to(&address) > 0 {
                return true;
            }
            current = address.next().ok();
        }
        false
    }

    /// `createStringIfValid`: takes a found string, determines if it is a "valid" sequence of
    /// ASCII characters (as the model says) and creates it if no instruction overlaps it, the
    /// exact string does not exist, and any data within it is one string of the same type that
    /// ends where it does (that data is cleared).
    ///
    /// # Errors
    /// A message when the data could not be created or the string has no value (Java throws an
    /// `AssertException`, or fails with a null pointer).
    fn create_string_if_valid(
        &self,
        found: &FoundString,
        db: &ProgramDB,
        memory: &Arc<dyn Memory>,
        model: &NGramModel,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), String> {
        if monitor.is_cancelled() {
            return Ok(());
        }

        let string = found.get_string(memory).ok_or_else(|| format!("{found} has no string value"))?;
        let mut candidate = StringAndScores::new(&string, model.is_lower_case_model());

        if candidate.get_scored_string_length() < get_minimum_string_length() {
            return Ok(());
        }

        model.score_string(&mut candidate);

        if !candidate.is_score_above_threshold() {
            return Ok(());
        }

        let start = found.get_address().clone();
        let end = found.get_end_address();

        let data_type = found.get_data_type();
        if !db.is_undefined_range(&start, &end) {
            if self.allow_string_creation_with_existing_substring {
                // Check for single string with a common end address which be consumed
                let consumable = db.defined_data_containing(&end).is_some_and(|defined| {
                    defined.address() > &start
                        && data_type.is_equivalent(defined.data_type().as_ref())
                        && defined.address().previous().is_ok_and(|before| db.is_undefined_range(&start, &before))
                });
                if !consumable {
                    return Ok(()); // conflict data can not be consumed
                }
            } else {
                return Ok(()); // data conflict
            }
        }

        // Only make a string if no offcut references or there are offcut references, but the
        // user says so
        if !self.allow_string_creation_with_offcut_references && Self::has_offcut(db, &start, &end) {
            return Ok(());
        }

        let mut length = found.get_length();

        if self.require_null_end && self.end_alignment > 1 {
            let pad_length = self.string_pad_length(memory.as_ref(), &end);

            // Check to make sure extra padding doesn't go over memory boundaries or allow
            // writing over defined data/instructions
            if pad_length > 0 {
                length += Self::valid_pad_length(db, memory.as_ref(), &end, pad_length);
            }
        }

        // Need to pass length into command for when (requireNullEnd == false). Using the
        // CreateDataCmd (which doesn't allow you to pass in a length) creates a string at the
        // starting address up to the length of the next "00".
        db.create_data_clearing_conflicts_with_length(&start, data_type.clone(), length)
            .map_err(|e| format!("Unexpected exception: {}", e.message()))?;

        Msg::trace(NAME, &format!("Created string '{}' at {start}", candidate.get_original_string()));
        monitor.set_message(&format!("Creating String at {start}"));
        Ok(())
    }

    /// `findStrings`: determines if found ASCII strings are valid strings, and creates them if
    /// so.
    fn find_strings(
        &self,
        program: &dyn Program,
        db: &ProgramDB,
        model: &NGramModel,
        address_set: &AddressSet,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), String> {
        let memory = program.get_memory().ok_or_else(|| "program has no memory".to_string())?;
        let failure: RefCell<Option<String>> = RefCell::new(None);
        let mut found_string_callback = |found: &FoundString| {
            if failure.borrow().is_some() {
                return;
            }
            if let Err(message) = self.create_string_if_valid(found, db, &memory, model, monitor) {
                *failure.borrow_mut() = Some(message);
            }
        };

        let searcher = StringSearcher::new(
            program,
            self.min_string_length,
            self.start_alignment,
            self.all_char_widths,
            self.require_null_end,
        );
        searcher.search(Some(address_set), &mut found_string_callback, true, monitor);

        match failure.into_inner() {
            Some(message) => Err(message),
            None => Ok(()),
        }
    }
}

impl Default for StringsAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for StringsAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    /// As long as it has memory blocks defined, we can analyze.
    fn can_analyze(&self, program: &dyn Program) -> bool {
        program.get_min_address().is_some()
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let program: &dyn Program = &*program;
        let Some(db) = program.as_program_db() else { return Ok(false) };
        let (Some(factory), Some(memory)) = (program.get_address_factory(), program.get_memory()) else {
            return Ok(false);
        };

        let initialized_memory = memory.get_loaded_and_initialized_address_set();

        let model = match start_new_session(&self.trigram_file, self.force_model_reload) {
            Ok(model) => model,
            Err(error) => {
                let message = format!("Error accessing string model file: {}: {error}", self.trigram_file);
                log.append_msg(message.clone());
                log.set_status(message);
                return Ok(false);
            }
        };

        let mut search_set = initialized_memory.intersect(set);

        if self.search_only_accessible_mem_blocks {
            // Intersect current AddressSet with accessible memory blocks
            search_set = search_set.intersect(&Self::memory_block_addresses(memory.as_ref()));
        }

        for space in factory.get_address_spaces() {
            monitor.check_cancelled()?;

            // Portion of current address space that intersects with initialized memory
            let intersecting = search_set.intersect_range(&space.min_address(), &space.max_address());

            if let Err(message) = self.find_strings(program, db, &model, &intersecting, monitor) {
                Msg::error(NAME, &format!("Unexpected exception during string analysis: {message}"));
                log.set_status("Unexpected exception during string analysis (see console)");
                return Ok(false);
            }
        }

        Ok(true)
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        options.register_option(
            MODELFILE_OPTION_NAME,
            Box::new(MODEL_DEFAULT_NAME.to_string()),
            None,
            MODELFILE_OPTION_DESCRIPTION,
        );
        options.register_option(
            MINIMUM_STRING_LENGTH_OPTION_NAME,
            Box::new(min_length_value(MinStringLen::LEN_5)),
            None,
            MINIMUM_STRING_LENGTH_OPTION_DESCRIPTION,
        );
        options.register_option(
            REQUIRE_NULL_TERMINATION_OPTION_NAME,
            Box::new(REQUIRE_NULL_TERMINATION_DEFAULT_VALUE),
            None,
            REQUIRE_NULL_TERMINATION_OPTION_DESCRIPTION,
        );
        options.register_option(
            START_ALIGNMENT_OPTION_NAME,
            Box::new(alignment_value(START_ALIGNMENT_DEFAULT_VALUE)),
            None,
            START_ALIGNMENT_OPTION_DESCRIPTION,
        );
        options.register_option(
            END_ALIGNMENT_OPTION_NAME,
            Box::new(END_ALIGNMENT_DEFAULT_VALUE),
            None,
            END_ALIGNMENT_OPTION_DESCRIPTION,
        );
        options.register_option(
            FORCE_MODEL_RELOAD_OPTION_NAME,
            Box::new(FORCE_MODEL_RELOAD_DEFAULT_VALUE),
            None,
            FORCE_MODEL_RELOAD_OPTION_DESCRIPTION,
        );
        options.register_option(
            ALLOW_STRING_CREATION_WITH_MIDDLE_REF_NAME,
            Box::new(ALLOW_STRING_CREATION_WITH_MIDDLE_REF_DEFAULT),
            None,
            ALLOW_STRING_CREATION_WITH_MIDDLE_REF_DESCRIPTION,
        );
        options.register_option(
            ALLOW_STRING_CREATION_WITH_EXISTING_SUBSTR_NAME,
            Box::new(ALLOW_STRING_CREATION_WITH_EXISTING_SUBSTR_DEFAULT),
            None,
            ALLOW_STRING_CREATION_WITH_EXISTING_SUBSTR_DESCRIPTION,
        );
        options.register_option(
            SEARCH_ONLY_ACCESSIBLE_MEM_BLOCKS_NAME,
            Box::new(SEARCH_ONLY_ACCESSIBLE_MEM_BLOCKS_DEFAULT),
            None,
            SEARCH_ONLY_ACCESSIBLE_MEM_BLOCKS_DESCRIPTION,
        );
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.model_name = options.get_string(MODELFILE_OPTION_NAME, MODEL_DEFAULT_NAME);
        let name = self.model_name.clone();
        self.set_trigram_file_name(&name);

        self.min_string_length = enum_option(
            options,
            MINIMUM_STRING_LENGTH_OPTION_NAME,
            MinStringLen::LEN_5,
            min_length_value(MinStringLen::LEN_5),
            MinStringLen::from_name,
        )
        .get_min_length();

        self.require_null_end =
            options.get_boolean(REQUIRE_NULL_TERMINATION_OPTION_NAME, REQUIRE_NULL_TERMINATION_DEFAULT_VALUE);

        self.start_alignment = enum_option(
            options,
            START_ALIGNMENT_OPTION_NAME,
            START_ALIGNMENT_DEFAULT_VALUE,
            alignment_value(START_ALIGNMENT_DEFAULT_VALUE),
            Alignment::from_name,
        )
        .get_alignment();

        self.set_string_end_alignment(options.get_int(END_ALIGNMENT_OPTION_NAME, END_ALIGNMENT_DEFAULT_VALUE));

        self.force_model_reload =
            options.get_boolean(FORCE_MODEL_RELOAD_OPTION_NAME, FORCE_MODEL_RELOAD_DEFAULT_VALUE);

        self.allow_string_creation_with_offcut_references = options.get_boolean(
            ALLOW_STRING_CREATION_WITH_MIDDLE_REF_NAME,
            ALLOW_STRING_CREATION_WITH_MIDDLE_REF_DEFAULT,
        );

        self.allow_string_creation_with_existing_substring = options.get_boolean(
            ALLOW_STRING_CREATION_WITH_EXISTING_SUBSTR_NAME,
            ALLOW_STRING_CREATION_WITH_EXISTING_SUBSTR_DEFAULT,
        );

        self.search_only_accessible_mem_blocks = options.get_boolean(
            SEARCH_ONLY_ACCESSIBLE_MEM_BLOCKS_NAME,
            SEARCH_ONLY_ACCESSIBLE_MEM_BLOCKS_DEFAULT,
        );
    }
}

#[cfg(test)]
mod tests;
