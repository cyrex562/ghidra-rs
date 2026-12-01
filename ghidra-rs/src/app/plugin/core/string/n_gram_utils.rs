//! Port of `ghidra.app.plugin.core.string.NGramUtils`: scores strings against a trigram model of
//! ASCII text, to tell the strings of a program from the bytes that merely look like them.
//!
//! # Shape
//!
//! Java's class is static methods over static state (the loaded model's log probabilities, its
//! name and its type). The state is a value here, [`NGramModel`]: built from a model file or a
//! [`StringModel`], and scoring through `&self`. The "session" of `startNewSession` -- load the
//! named model unless it is the one loaded last -- is [`start_new_session`], which keeps the
//! last model loaded and hands it out shared. Differences that follow from that:
//!
//! * the model type is the model's own, where Java keeps the last one read in a static (so a
//!   file without the type line is an error here even after a file with one was read, and a model
//!   built from a [`StringModel`] has no type);
//! * the model file is looked for in the data directories of the Ghidra distribution
//!   ([`ghidra_distribution`]), as `Application.findFilesByExtensionInApplication("sng")` looks
//!   in the application's modules.
//!
//! The scoring of a string is Java's: the mean over its characters of the log (base 10)
//! probabilities of its beginning pair, each trigram, and its ending pair, compared with a
//! threshold that depends on the length of the string.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use crate::app::plugin::core::datamgr::util::data_type_archive_utility::module_data_directories;
use crate::app::plugin::core::string::string_and_scores::StringAndScores;
use crate::app::plugin::core::string::string_model::StringModel;
use crate::app::plugin::processors::sleigh::sleigh_language_provider::ghidra_distribution;

const ASCII_CHAR_COUNT: usize = 128;

const MODEL_FILE_EXTENSION: &str = "sng";
const MODEL_TYPE_PREFIX: &str = "Model Type: ";

/// "Bad" log to be used as default score when we know the string is bad.
const DEFAULT_LOG_VALUE: f64 = -20.0;

/// Thresholds by string length: the index is the string length (length 4's threshold is -2.71).
/// A string of 101 characters or more uses [`MAX_NG_THRESHOLD`].
///
/// Strings shorter than the minimum string length are not scored but have an entry, so the
/// array can be indexed by any length: those of length 0 to 3 have a threshold of 10, which no
/// score (always negative) can exceed.
#[rustfmt::skip]
const NG_THRESHOLDS: [f64; 101] = [
    10.0, 10.0, 10.0, 10.0, -2.71, -3.26, -3.52, -3.84, -4.23, -4.49,          // 0 - 9
    -4.55, -4.74, -4.88, -5.03, -5.06, -5.2, -5.24, -5.29, -5.29, -5.42,       // 10 - 19
    -5.51, -5.52, -5.53, -5.6, -5.6, -5.62, -5.7, -5.7, -5.78, -5.79,          // 20 - 29
    -5.81, -5.81, -5.84, -5.85, -5.86, -5.88, -5.92, -5.92, -5.93, -5.95,      // 30 - 39
    -5.99, -6.0, -6.0, -6.0, -6.02, -6.02, -6.02, -6.05, -6.06, -6.07,         // 40 - 49
    -6.08, -6.1, -6.12, -6.12, -6.13, -6.13, -6.13, -6.13, -6.13, -6.13,       // 50 - 59
    -6.13, -6.15, -6.15, -6.16, -6.16, -6.16, -6.17, -6.19, -6.19, -6.21,      // 60 - 69
    -6.21, -6.21, -6.21, -6.21, -6.21, -6.25, -6.25, -6.25, -6.25, -6.25,      // 70 - 79
    -6.25, -6.25, -6.26, -6.26, -6.26, -6.26, -6.26, -6.26, -6.26, -6.26,      // 80 - 89
    -6.26, -6.29, -6.29, -6.3, -6.3, -6.3, -6.3, -6.3, -6.3, -6.3, -6.3,       // 90 - 100
];

const MAX_NG_THRESHOLD: f64 = -6.3;

/// The shortest string that is scored: the first length with a negative threshold. Port of
/// `getMinimumStringLength()`.
pub fn get_minimum_string_length() -> usize {
    NG_THRESHOLDS.iter().position(|&t| t < 0.0).unwrap_or(3)
}

/// The ASCII code each model-file name of a control character stands for
/// (`assignDescriptionsToASCIINums`).
fn description_to_ascii(name: &str) -> Option<usize> {
    const NAMES: [&str; 32] = [
        "[NUL]", "[SOH]", "[STX]", "[ETX]", "[EOT]", "[ENQ]", "[ACK]", "[BEL]", "[BS]", "[HT]", "[LF]",
        "[VT]", "[FF]", "[CR]", "[SO]", "[SI]", "[DLE]", "[DC1]", "[DC2]", "[DC3]", "[DC4]", "[NAK]",
        "[SYN]", "[ETB]", "[CAN]", "[EM]", "[SUB]", "[ESC]", "[FS]", "[GS]", "[RS]", "[US]",
    ];
    match name {
        "[SP]" => Some(32),
        "[DEL]" => Some(127),
        _ => NAMES.iter().position(|&n| n == name),
    }
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// The log probabilities of a model, after its counts were smoothed (Java's
/// `ModelLogProbabilities`), and the type the model file gave it.
pub struct NGramModel {
    begin_log_trigrams: Vec<f64>,
    end_log_trigrams: Vec<f64>,
    log_trigrams: Vec<f64>,
    model_type: String,
}

/// The index of a pair (`[i][j]`) or triple (`[i][j][k]`) of ASCII codes in the flat arrays.
#[inline]
fn pair(i: usize, j: usize) -> usize {
    i * ASCII_CHAR_COUNT + j
}

#[inline]
fn triple(i: usize, j: usize, k: usize) -> usize {
    (i * ASCII_CHAR_COUNT + j) * ASCII_CHAR_COUNT + k
}

impl std::fmt::Debug for NGramModel {
    /// The model type only: the probabilities are two million numbers.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NGramModel").field("model_type", &self.model_type).finish_non_exhaustive()
    }
}

impl NGramModel {
    /// Reads a model file's contents. Port of `ingestModel(InputStream, String)`: the file has a
    /// `# Model Type: <type>` comment line and one tab-separated `char char char count` line per
    /// trigram, a character being a printable ASCII one, a `[NAME]` of a control character, `[^]`
    /// (the beginning of a string; first character only) or `[$]` (the end; last only).
    ///
    /// # Errors
    /// `InvalidData` for a line that is not four fields, a character that is not ASCII or a name
    /// of one, a count that is not an integer, or a file without a model type.
    pub fn from_reader(mut reader: impl io::Read, model_name: &str) -> io::Result<Self> {
        let mut text = Vec::new();
        reader.read_to_end(&mut text)?;
        let text = String::from_utf8_lossy(&text);

        let mut begin = vec![0i32; ASCII_CHAR_COUNT * ASCII_CHAR_COUNT];
        let mut end = vec![0i32; ASCII_CHAR_COUNT * ASCII_CHAR_COUNT];
        let mut trigrams = vec![0i32; ASCII_CHAR_COUNT * ASCII_CHAR_COUNT * ASCII_CHAR_COUNT];
        let mut total: i64 = 0;
        let mut model_type = String::new();

        for line in text.lines() {
            if line.starts_with('#') {
                if line.contains(MODEL_TYPE_PREFIX) {
                    model_type = line
                        .get(MODEL_TYPE_PREFIX.len() + 2..)
                        .ok_or_else(|| invalid(format!("Can not parse line: {line} in model file '{model_name}'")))?
                        .to_string();
                }
            } else if !line.trim_matches(|c: char| c <= ' ').is_empty() {
                // Java's `split` drops the trailing empty fields
                let mut fields: Vec<&str> = line.split('\t').collect();
                while fields.last().is_some_and(|f| f.is_empty()) {
                    fields.pop();
                }
                if fields.len() != 4 {
                    return Err(invalid(format!(
                        "In model file {model_name}, this line should split into 4 parts: {line}"
                    )));
                }
                let unparsable = || invalid(format!("Can not parse line: {line} in model file '{model_name}'"));
                let count: i32 = fields[3].parse().map_err(|_| unparsable())?;

                let first = convert_to_ascii(fields[0])?;
                let second = convert_to_ascii(fields[1])?;
                let third = convert_to_ascii(fields[2])?;
                let index = |c: &Character| match c {
                    Character::Code(code) => Ok(*code),
                    _ => Err(unparsable()),
                };

                if first == Character::Begin {
                    // Ignore the ^ 0 $ case, if somehow one-character strings were ingested
                    // during model creation
                    if third != Character::End {
                        let at = pair(index(&second)?, index(&third)?);
                        begin[at] = begin[at].wrapping_add(count);
                    }
                } else if third == Character::End {
                    let at = pair(index(&first)?, index(&second)?);
                    end[at] = end[at].wrapping_add(count);
                } else {
                    let at = triple(index(&first)?, index(&second)?, index(&third)?);
                    trigrams[at] = trigrams[at].wrapping_add(count);
                }
                total += i64::from(count);
            }
        }

        if model_type.is_empty() {
            return Err(invalid(format!("Model file: {model_name} does not contain the model type.")));
        }

        Ok(Self::smooth_counts_and_calculate_log_probs(begin, end, trigrams, total, model_type))
    }

    /// Reads the model file at `path`. Port of `startNewSession(File)`.
    ///
    /// # Errors
    /// As [`from_reader`](Self::from_reader), and the errors of opening the file.
    pub fn from_file(path: &Path) -> io::Result<Self> {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        Self::from_reader(std::fs::File::open(path)?, &name)
    }

    /// The model of a [`StringModel`]'s counts (which are copied, not changed by the smoothing).
    /// Port of `loadStringModels(StringModel)`. The model has no type, so is not lower case.
    pub fn from_string_model(model: &StringModel) -> Self {
        let mut begin = vec![0i32; ASCII_CHAR_COUNT * ASCII_CHAR_COUNT];
        let mut end = vec![0i32; ASCII_CHAR_COUNT * ASCII_CHAR_COUNT];
        let mut trigrams = vec![0i32; ASCII_CHAR_COUNT * ASCII_CHAR_COUNT * ASCII_CHAR_COUNT];
        for i in 0..ASCII_CHAR_COUNT {
            for j in 0..ASCII_CHAR_COUNT {
                begin[pair(i, j)] = model.get_begin_trigram_counts()[i][j];
                end[pair(i, j)] = model.get_end_trigram_counts()[i][j];
                for k in 0..ASCII_CHAR_COUNT {
                    trigrams[triple(i, j, k)] = model.get_trigram_counts()[i][j][k];
                }
            }
        }
        Self::smooth_counts_and_calculate_log_probs(begin, end, trigrams, model.get_total_num_trigrams(), String::new())
    }

    /// Port of `smoothCountsAndCalculateLogProbs`: every count of 0 becomes 1 (and adds one to
    /// the total), then each is the log (base 10) of its share of the total.
    fn smooth_counts_and_calculate_log_probs(
        mut begin: Vec<i32>,
        mut end: Vec<i32>,
        mut trigrams: Vec<i32>,
        mut total: i64,
        model_type: String,
    ) -> Self {
        for i in 0..ASCII_CHAR_COUNT {
            for j in 0..ASCII_CHAR_COUNT {
                if begin[pair(i, j)] == 0 {
                    begin[pair(i, j)] = 1;
                    total += 1;
                }
                if end[pair(i, j)] == 0 {
                    end[pair(i, j)] = 1;
                    total += 1;
                }
                for k in 0..ASCII_CHAR_COUNT {
                    if trigrams[triple(i, j, k)] == 0 {
                        trigrams[triple(i, j, k)] = 1;
                        total += 1;
                    }
                }
            }
        }

        let total = total as f64;
        let log = |counts: Vec<i32>| -> Vec<f64> { counts.into_iter().map(|c| (f64::from(c) / total).log10()).collect() };
        NGramModel {
            begin_log_trigrams: log(begin),
            end_log_trigrams: log(end),
            log_trigrams: log(trigrams),
            model_type,
        }
    }

    /// The type of the model its file gave (`lowercase`, ...). Port of `getModelType()`.
    pub fn get_model_type(&self) -> &str {
        &self.model_type
    }

    /// Whether the model is of lower case text, so strings are lower cased before they are
    /// scored. Port of `isLowerCaseModel()`.
    pub fn is_lower_case_model(&self) -> bool {
        self.model_type.eq_ignore_ascii_case("lowercase")
    }

    /// Calculates and stores the score of a string, and the threshold for its length. Port of
    /// `scoreString(StringAndScores)`.
    pub fn score_string(&self, string_and_scores: &mut StringAndScores) {
        let codes = string_and_scores.get_ascii_codes();
        let score = if codes.len() < 3 { DEFAULT_LOG_VALUE } else { self.calculate_trigrams(codes) };
        string_and_scores.set_ngram_score(score);

        let length = string_and_scores.get_scored_string_length();
        let threshold = if length >= NG_THRESHOLDS.len() { MAX_NG_THRESHOLD } else { NG_THRESHOLDS[length] };
        string_and_scores.set_score_threshold(threshold);
    }

    /// Scores each of `strings`. Port of `scoreStrings(List)`.
    pub fn score_strings(&self, strings: &mut [StringAndScores]) {
        for string in strings {
            self.score_string(string);
        }
    }

    /// Port of `calculateTrigrams(int[])`: the mean log probability of the beginning pair, the
    /// trigrams and the ending pair of a string of at least 3 characters.
    fn calculate_trigrams(&self, codes: &[i32]) -> f64 {
        let length = codes.len();
        if length < 3 {
            return DEFAULT_LOG_VALUE;
        }
        let code = |i: usize| codes[i] as usize;
        let max_index_ngram = length - 3;

        let mut likelihood = self.begin_log_trigrams[pair(code(0), code(1))];
        let mut index = 1;
        while index <= max_index_ngram {
            likelihood += self.log_trigrams[triple(code(index), code(index + 1), code(index + 2))];
            index += 1;
        }
        // the end-of-string trigram
        likelihood += self.end_log_trigrams[pair(code(index), code(index + 1))];

        likelihood / length as f64
    }
}

/// A character of a model file's trigram line.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Character {
    /// `[^]`.
    Begin,
    /// `[$]`.
    End,
    /// An ASCII code.
    Code(usize),
}

/// Port of `convertToAsciiNums` for one field.
fn convert_to_ascii(field: &str) -> io::Result<Character> {
    let mut chars = field.chars();
    match (chars.next(), chars.next()) {
        (None, _) => Err(invalid("Empty character in model file".to_string())),
        (Some(c), None) => {
            if (c as usize) < ASCII_CHAR_COUNT {
                Ok(Character::Code(c as usize))
            } else {
                Err(invalid(format!("Can not parse character {field} in model file (not an ASCII character).")))
            }
        }
        _ => match field {
            "[^]" => Ok(Character::Begin),
            "[$]" => Ok(Character::End),
            _ => description_to_ascii(field).map(Character::Code).ok_or_else(|| {
                invalid(format!(
                    "Can not parse character {field} in model file (expecting a string representation of an ASCII character)."
                ))
            }),
        },
    }
}

/// The model loaded last, by the file name it was loaded under, and where it was found.
struct Session {
    name: String,
    path: PathBuf,
    model: Arc<NGramModel>,
}

fn session() -> &'static Mutex<Option<Session>> {
    static SESSION: OnceLock<Mutex<Option<Session>>> = OnceLock::new();
    SESSION.get_or_init(|| Mutex::new(None))
}

/// The model files (`.sng`) of a Ghidra distribution by file name, from the `data` directories
/// of its modules. The first of a name is kept.
fn model_files(distribution: &Path) -> HashMap<String, PathBuf> {
    fn collect(directory: &Path, files: &mut HashMap<String, PathBuf>) {
        let Ok(entries) = std::fs::read_dir(directory) else { return };
        let mut entries: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                collect(&path, files);
            } else if path.extension().is_some_and(|e| e == MODEL_FILE_EXTENSION) {
                if let Some(name) = path.file_name() {
                    files.entry(name.to_string_lossy().into_owned()).or_insert(path);
                }
            }
        }
    }
    let mut files = HashMap::new();
    for directory in module_data_directories(distribution) {
        collect(&directory, &mut files);
    }
    files
}

/// The file `trigram_file` in the data directories of `distribution`, if there is one.
pub fn find_model_file(distribution: &Path, trigram_file: &str) -> Option<PathBuf> {
    model_files(distribution).remove(trigram_file)
}

/// Loads the named model unless it is the one loaded last (or `force_reload`), and answers the
/// model that is loaded. Port of `startNewSession(String, boolean)`.
///
/// # Errors
/// An error when the file is not found in the Ghidra distribution (there may be none) or cannot
/// be read as a model; the model loaded last is then forgotten, as in Java.
pub fn start_new_session(trigram_file: &str, force_reload: bool) -> io::Result<Arc<NGramModel>> {
    let mut last = session().lock().unwrap_or_else(|p| p.into_inner());
    if !force_reload {
        if let Some(loaded) = last.as_ref().filter(|s| s.name == trigram_file) {
            return Ok(loaded.model.clone());
        }
    }
    *last = None;
    let found = ghidra_distribution()
        .and_then(|distribution| find_model_file(&distribution, trigram_file))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("Was not able to load the strings model file ({trigram_file})"),
            )
        })?;
    let model = Arc::new(NGramModel::from_file(&found)?);
    *last = Some(Session { name: trigram_file.to_string(), path: found, model: model.clone() });
    Ok(model)
}

/// The name of the model file loaded last, empty if none. Port of `getLastLoadedTrigramModel()`.
pub fn get_last_loaded_trigram_model() -> String {
    session().lock().unwrap_or_else(|p| p.into_inner()).as_ref().map(|s| s.name.clone()).unwrap_or_default()
}

/// The path the model file loaded last was found at, empty if none. Port of
/// `getLastLoadedTrigramModelPath()`.
pub fn get_last_loaded_trigram_model_path() -> String {
    session()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
        .map(|s| s.path.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A model of three trigrams: `^ a b`, `a b c` and `b c $`.
    const TINY_MODEL: &str = "# Model Type: lowercase\n# a comment\n\n[^]\ta\tb\t10\na\tb\tc\t20\nb\tc\t[$]\t30\n";

    /// The total after smoothing the tiny model: its 60 plus one for every other slot.
    const TINY_TOTAL: f64 = (60 + 2 * 128 * 128 + 128 * 128 * 128 - 3) as f64;

    fn tiny_model() -> NGramModel {
        NGramModel::from_reader(TINY_MODEL.as_bytes(), "tiny.sng").unwrap()
    }

    fn assert_close(a: f64, b: f64) {
        assert!((a - b).abs() < 1e-12, "{a} != {b}");
    }

    #[test]
    fn the_minimum_string_length_is_the_first_scored_length() {
        assert_eq!(get_minimum_string_length(), 4);
        assert_eq!(NG_THRESHOLDS.len(), 101);
    }

    #[test]
    fn the_model_type_comes_from_its_comment_line() {
        let model = tiny_model();
        assert_eq!(model.get_model_type(), "lowercase");
        assert!(model.is_lower_case_model());
        let other = NGramModel::from_reader("# Model Type: MixedCase\n".as_bytes(), "m.sng").unwrap();
        assert!(!other.is_lower_case_model());
        let loud = NGramModel::from_reader("# Model Type: LOWERCASE\n".as_bytes(), "m.sng").unwrap();
        assert!(loud.is_lower_case_model());
    }

    #[test]
    fn a_three_character_string_scores_its_begin_and_end_pairs() {
        // length 3: begin[a][b] and end[b][c]; the trigram is not used (the loop is empty)
        let mut abc = StringAndScores::new("abc", false);
        tiny_model().score_string(&mut abc);
        let expected = ((10.0f64 / TINY_TOTAL).log10() + (30.0f64 / TINY_TOTAL).log10()) / 3.0;
        assert_close(abc.get_ngram_score(), expected);
        // a length of 3 has the threshold 10 (never exceeded)
        assert_eq!(abc.get_score_threshold(), 10.0);
        assert!(!abc.is_score_above_threshold());
    }

    #[test]
    fn longer_strings_add_each_trigram_and_unseen_ones_count_as_one() {
        // "abcc": begin[a][b], trigram [b][c][c] (unseen: 1), end[c][c] (unseen: 1)
        let mut abcc = StringAndScores::new("abcc", false);
        tiny_model().score_string(&mut abcc);
        let expected = ((10.0f64 / TINY_TOTAL).log10() + 2.0 * (1.0f64 / TINY_TOTAL).log10()) / 4.0;
        assert_close(abcc.get_ngram_score(), expected);
        assert_eq!(abcc.get_score_threshold(), -2.71);
        // "abcab"-like string reaching the seen trigram [a][b][c]: "xabc" has begin[x][a] unseen,
        // trigram [a][b][c] = 20, end[b][c] = 30
        let mut xabc = StringAndScores::new("xabc", false);
        tiny_model().score_string(&mut xabc);
        let expected = ((1.0f64 / TINY_TOTAL).log10() + (20.0f64 / TINY_TOTAL).log10() + (30.0f64 / TINY_TOTAL).log10()) / 4.0;
        assert_close(xabc.get_ngram_score(), expected);
    }

    #[test]
    fn a_string_of_less_than_three_characters_scores_the_default() {
        let mut short = StringAndScores::new("ab", false);
        tiny_model().score_string(&mut short);
        assert_eq!(short.get_ngram_score(), -20.0);
        assert_eq!(short.get_score_threshold(), 10.0);
    }

    #[test]
    fn the_threshold_follows_the_length_and_levels_off() {
        let model = tiny_model();
        for (length, threshold) in [(4usize, -2.71), (5, -3.26), (10, -4.55), (20, -5.51), (100, -6.3), (101, -6.3), (500, -6.3)] {
            let mut s = StringAndScores::new(&"a".repeat(length), false);
            model.score_string(&mut s);
            assert_eq!(s.get_score_threshold(), threshold, "length {length}");
        }
    }

    #[test]
    fn score_strings_scores_each() {
        let mut strings = vec![StringAndScores::new("abcc", false), StringAndScores::new("ab", false)];
        tiny_model().score_strings(&mut strings);
        assert!(strings[0].get_ngram_score() < 0.0 && strings[0].get_ngram_score() > -20.0);
        assert_eq!(strings[1].get_ngram_score(), -20.0);
    }

    #[test]
    fn control_character_names_and_a_one_character_string_line() {
        let text = "# Model Type: lowercase\n[^]\t[SP]\t[HT]\t5\n[DEL]\t[NUL]\t[$]\t7\n[^]\tx\t[$]\t99\n";
        let model = NGramModel::from_reader(text.as_bytes(), "ctl.sng").unwrap();
        // `^ x $` is dropped, but is still counted into the total: 5 + 7 + 99, plus the slots
        // that are not 1 + 1 (a begin pair and a trigram, an end pair): 2 * 16384 + 2097152 - 3
        let total = (111 + 2 * 128 * 128 + 128 * 128 * 128 - 2) as f64;
        assert_close(model.begin_log_trigrams[pair(32, 9)], (5.0 / total).log10());
        assert_close(model.end_log_trigrams[pair(127, 0)], (7.0 / total).log10());
        // x is not a begin of a string with an end: the slot stays smoothed
        assert_close(model.begin_log_trigrams[pair(b'x' as usize, 0)], (1.0 / total).log10());
    }

    #[test]
    fn a_count_is_added_to_the_same_trigram_each_time() {
        let text = "# Model Type: lowercase\na\tb\tc\t4\na\tb\tc\t6\n";
        let model = NGramModel::from_reader(text.as_bytes(), "dup.sng").unwrap();
        let total = (10 + 2 * 128 * 128 + 128 * 128 * 128 - 1) as f64;
        assert_close(model.log_trigrams[triple(97, 98, 99)], (10.0 / total).log10());
    }

    #[test]
    fn malformed_model_files_are_errors() {
        let read = |text: &str| NGramModel::from_reader(text.as_bytes(), "bad.sng");
        // no model type
        assert!(read("a\tb\tc\t1\n").unwrap_err().to_string().contains("does not contain the model type"));
        // not 4 parts
        assert!(read("# Model Type: lowercase\na\tb\t1\n").unwrap_err().to_string().contains("4 parts"));
        // a count that is not a number
        assert!(read("# Model Type: lowercase\na\tb\tc\tmany\n").unwrap_err().to_string().contains("Can not parse line"));
        // a name that is not a character
        assert!(read("# Model Type: lowercase\n[XYZ]\tb\tc\t1\n").unwrap_err().to_string().contains("Can not parse character"));
        // a marker where a character is needed
        assert!(read("# Model Type: lowercase\na\t[^]\tc\t1\n").unwrap_err().to_string().contains("Can not parse line"));
        // not ASCII
        assert!(read("# Model Type: lowercase\n\u{e9}\tb\tc\t1\n").is_err());
    }

    #[test]
    fn a_string_model_is_smoothed_without_changing_it() {
        let n = ASCII_CHAR_COUNT;
        let mut trigrams = vec![vec![vec![0i32; n]; n]; n];
        trigrams[97][98][99] = 20;
        let mut begin = vec![vec![0i32; n]; n];
        begin[97][98] = 10;
        let end = vec![vec![0i32; n]; n];
        let string_model = StringModel::new(trigrams, begin, end, 30);
        let model = NGramModel::from_string_model(&string_model);
        let total = (30 + 128 * 128 + 128 * 128 + 128 * 128 * 128 - 2) as f64;
        assert_close(model.log_trigrams[triple(97, 98, 99)], (20.0 / total).log10());
        assert_close(model.begin_log_trigrams[pair(97, 98)], (10.0 / total).log10());
        assert_close(model.end_log_trigrams[pair(0, 0)], (1.0 / total).log10());
        assert!(!model.is_lower_case_model());
        // the source counts are untouched
        assert_eq!(string_model.get_end_trigram_counts()[0][0], 0);
    }

    #[test]
    fn model_files_are_found_in_module_data_directories() {
        let root = std::env::temp_dir().join(format!("ghidra-rs-ngram-{}", std::process::id()));
        let data = root.join("Ghidra").join("Features").join("Base").join("data").join("stringngrams");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("Tiny.sng"), TINY_MODEL).unwrap();
        std::fs::write(data.join("notes.txt"), "x").unwrap();
        assert_eq!(find_model_file(&root, "Tiny.sng"), Some(data.join("Tiny.sng")));
        assert_eq!(find_model_file(&root, "Other.sng"), None);
        assert_eq!(find_model_file(&root, "notes.txt"), None);
        let model = NGramModel::from_file(&data.join("Tiny.sng")).unwrap();
        assert!(model.is_lower_case_model());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// The stock model, as Ghidra loads it, scores strings as Java does: the expected values
    /// are the Java algorithm (`NGramUtils.calculateTrigrams`) evaluated over the distribution's
    /// `StringModel.sng` outside this crate.
    #[test]
    fn the_stock_model_scores_strings_as_java_does() {
        let Some(dist) = crate::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(
            "the_stock_model_scores_strings_as_java_does",
        ) else {
            return;
        };
        let file = find_model_file(&dist, "StringModel.sng").expect("the distribution has StringModel.sng");
        let model = NGramModel::from_file(&file).unwrap();
        assert!(model.is_lower_case_model());
        for (text, score, threshold) in STOCK_SCORES {
            let mut s = StringAndScores::new(text, model.is_lower_case_model());
            model.score_string(&mut s);
            assert_close(s.get_ngram_score(), *score);
            assert_eq!(s.get_score_threshold(), *threshold, "{text}");
        }
    }

    /// `(string, score, threshold)` computed with the Java algorithm (see the test above).
    const STOCK_SCORES: &[(&str, f64, f64)] = &[
        ("Hello, World!", -3.9464616844192717, -5.03),
        ("This program cannot be run in DOS mode.", -3.4732001162444854, -5.95),
        ("%s: error %d", -3.333433445075245, -4.88),
        ("xq#7zz", -5.6031589925474465, -3.52),
        ("KERNEL32.dll", -3.8485663064903295, -4.88),
        ("abcd", -3.765818016259954, -2.71),
        ("Mingw-w64 runtime failure:", -4.106285919089401, -5.7),
        ("ab", -20.0, 10.0),
        ("ZZZZZ", -4.54051495255529, -3.26),
        ("Argument domain error (DOMAIN)", -3.601004716114113, -5.81),
        ("GCC: (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0", -5.495177299359506, -6.0),
        ("h$ABH", -5.221196257251118, -3.26),
    ];
}
