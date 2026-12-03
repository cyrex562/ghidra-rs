//! Port of `ghidra.app.plugin.core.string.variadic.FormatStringParser`: parses the format string of
//! a variadic function (`printf`, `scanf` and their variants) to find the number of arguments the
//! call takes and their data types.
//!
//! The formats follow
//! <https://pubs.opengroup.org/onlinepubs/009695399/functions/fprintf.html> and
//! <https://en.cppreference.com/w/c/io/fscanf>. A format string that does not adhere to them is not
//! parsed any further, since the behaviour is undefined.
//!
//! The standard C formats may use these extended-precision types, which a program may define as
//! typedefs; one it does not define is fabricated (with a warning, once per parser):
//! `intmax_t` (`long long`), `uintmax_t` (`unsigned long long`), `size_t` (an unsigned integer of
//! the pointer's size) and `ptrdiff_t` (a signed one).
//!
//! # Rust shape
//!
//! Java answers with `DataType`s made by the program's `DataTypeManager`. The program model of this
//! crate keeps a data type used in a signature as a [`SignatureDataType`] value, so the parser
//! answers with those: `new IntegerDataType()` is `BuiltIn("int")`, `getPointer(dt)` a
//! [`SignatureDataType::Pointer`] of the data organization's pointer size, and a typedef is a
//! `Named` typedef whose base is [`fabricated_typedef_base`]. The parser takes the three sizes it
//! reads from the data organization ([`FormatTypeSizes`]) instead of a program. The program has no
//! data-type manager to look a typedef up in (`lookupTypeDef`), so a typedef is always fabricated,
//! as Java does when the program defines none.
//!
//! # Differences from Java
//!
//! Where Java reads past the end of the format string and throws `StringIndexOutOfBoundsException`
//! (a `%` that ends the string, a `$` parameter number that does), or `Integer.parseInt` throws
//! on a parameter number too large for an `int`, the format string is one that cannot be parsed
//! and the answer is `None`.

use std::collections::HashMap;

use crate::app::plugin::core::string::variadic::format_argument::FormatArgument;
use crate::program::database::ProgramDB;
use crate::program::model::data::function_definition_value::{NamedTypeKind, SignatureDataType};
use crate::program::model::lang::CompilerSpec;
use crate::util::msg::Msg;

/// `FormatStringParser.INTMAX_T_NAME`.
pub const INTMAX_T_NAME: &str = "intmax_t";
/// `FormatStringParser.UINTMAX_T_NAME`.
pub const UINTMAX_T_NAME: &str = "uintmax_t";
/// `FormatStringParser.SIZE_T_NAME`.
pub const SIZE_T_NAME: &str = "size_t";
/// `FormatStringParser.PTRDIFF_T_NAME`.
pub const PTRDIFF_T_NAME: &str = "ptrdiff_t";

const FLAGS: &str = "0+ -#'";
const LENGTH_MODIFIERS: &str = "hljztLq";
const CONVERSION_SPECIFIERS: &str = "diuofeaFEApcsxXgGnCS";

/// The sizes of the program's data organization that the parser reads (`DataOrganization`'s
/// `getPointerSize`, `getIntegerSize`, `getLongSize`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormatTypeSizes {
    /// `getPointerSize`.
    pub pointer_size: i32,
    /// `getIntegerSize`.
    pub int_size: i32,
    /// `getLongSize`.
    pub long_size: i32,
}

impl FormatTypeSizes {
    /// The sizes of `program`'s compiler specification (`program.getDataTypeManager()
    /// .getDataOrganization()`); `None` when the program's language does not offer its compiler
    /// specification.
    pub fn of_program(program: &ProgramDB) -> Option<Self> {
        let spec = program.basic_compiler_spec()?;
        let org = CompilerSpec::get_data_organization(&*spec);
        Some(FormatTypeSizes {
            pointer_size: org.get_pointer_size(),
            int_size: org.get_integer_size(),
            long_size: org.get_long_size(),
        })
    }
}

/// The base type of the typedef `FormatStringParser` fabricates when the program defines none of
/// that name: `intmax_t` is `longlong`, `uintmax_t` `ulonglong`, and `size_t` / `ptrdiff_t` the
/// unsigned / signed integer of the pointer's size (`getIntegralPointerType`: an `int` when the
/// pointer is shorter than a `long` and no shorter than an `int`, else a `long`). `None` for any
/// other name.
pub fn fabricated_typedef_base(name: &str, sizes: &FormatTypeSizes) -> Option<SignatureDataType> {
    let builtin = |n: &str| Some(SignatureDataType::BuiltIn(n.to_string()));
    let integral_pointer = |signed: bool| {
        if sizes.pointer_size < sizes.long_size && sizes.pointer_size >= sizes.int_size {
            builtin(if signed { "int" } else { "uint" })
        } else {
            builtin(if signed { "long" } else { "ulong" })
        }
    };
    match name {
        INTMAX_T_NAME => builtin("longlong"),
        UINTMAX_T_NAME => builtin("ulonglong"),
        SIZE_T_NAME => integral_pointer(false),
        PTRDIFF_T_NAME => integral_pointer(true),
        _ => None,
    }
}

/// `FormatParsingData`: what has been seen of one conversion.
#[derive(Default)]
struct FormatParsingData {
    conversion_specifier: Option<char>,
    length_modifier: Option<String>,
    field_width_complete: bool,
    precision_complete: bool,
    in_conversion: bool,
    parameter_index: i32,
}

impl FormatParsingData {
    fn clear_data(&mut self) {
        self.precision_complete = false;
        self.field_width_complete = false;
        self.length_modifier = None;
        self.conversion_specifier = None;
    }
}

/// `Character.isDigit` for the characters a format string has in practice.
fn is_digit(c: char) -> bool {
    c.is_ascii_digit()
}

fn is_flag(c: char) -> bool {
    FLAGS.contains(c)
}

fn detect_length_modifier(c: char) -> Option<String> {
    LENGTH_MODIFIERS.contains(c).then(|| c.to_string())
}

fn detect_conversion_specifier(c: char) -> Option<char> {
    CONVERSION_SPECIFIERS.contains(c).then_some(c)
}

fn is_conversion_specifier(c: char) -> bool {
    detect_conversion_specifier(c).is_some()
}

fn is_length_modifier(c: char) -> bool {
    detect_length_modifier(c).is_some()
}

fn is_unsigned_integer(spec: char) -> bool {
    "ouxX".contains(spec)
}

fn is_signed_integer(spec: char) -> bool {
    "di".contains(spec)
}

fn is_integer(spec: char) -> bool {
    is_unsigned_integer(spec) || is_signed_integer(spec)
}

fn is_double(spec: char) -> bool {
    "aAeEfFgG".contains(spec)
}

fn is_integer_pointer(spec: char) -> bool {
    spec == 'n'
}

fn is_void_pointer(spec: char) -> bool {
    spec == 'p'
}

/// `emitPercent`: two consecutive `%` signs print one, and take no argument.
fn emit_percent(f: &[char], i: usize) -> bool {
    f.get(i) == Some(&'%') && f.get(i + 1) == Some(&'%')
}

/// `skipFlags`: the index of the last of the flags that start at `i`.
fn skip_flags(f: &[char], mut i: isize) -> isize {
    while at(f, i).is_some_and(is_flag) {
        i += 1;
    }
    i - 1
}

/// `skipIntegers`: the index of the last digit of the number that starts at `i`; `i - 1` when a
/// length modifier or conversion specifier is there instead; `-1` when anything else is.
fn skip_integers(f: &[char], mut i: isize) -> isize {
    let Some(c) = at(f, i) else { return -1 };
    if !is_digit(c) {
        if is_length_modifier(c) || is_conversion_specifier(c) {
            return i - 1;
        }
        return -1;
    }
    while at(f, i).is_some_and(is_digit) {
        i += 1;
    }
    i - 1
}

/// `charAt` where Java would throw past either end.
fn at(f: &[char], i: isize) -> Option<char> {
    usize::try_from(i).ok().and_then(|i| f.get(i)).copied()
}

fn decimal_len(n: i32) -> isize {
    n.to_string().len() as isize
}

/// `locateParameterIndex`: in `%n$` or `*n$` the argument number `n` (at least 1); 0 on any problem.
fn locate_parameter_index(f: &[char], mut i: isize) -> i32 {
    let mut c = match at(f, i) {
        Some(c) if c == '%' || c == '*' => {
            i += 1;
            match at(f, i) {
                Some(c) => c,
                None => return 0,
            }
        }
        _ => return 0,
    };
    let mut digits = String::new();
    while is_digit(c) {
        digits.push(c);
        i += 1;
        c = match at(f, i) {
            Some(c) => c,
            None => return 0,
        };
    }
    match digits.parse::<i32>() {
        Ok(n) if c == '$' && n != 0 => n,
        _ => 0,
    }
}

/// The parser. Port of `FormatStringParser`.
pub struct FormatStringParser {
    sizes: FormatTypeSizes,
    intmax_t: Option<SignatureDataType>,
    uintmax_t: Option<SignatureDataType>,
    size_t: Option<SignatureDataType>,
    ptrdiff_t: Option<SignatureDataType>,
}

impl FormatStringParser {
    /// `FormatStringParser(Program)`, over the data organization sizes of the program. A warning
    /// is logged once per instantiation for each of `intmax_t`, `uintmax_t`, `size_t` and
    /// `ptrdiff_t` that has to be fabricated.
    pub fn new(sizes: FormatTypeSizes) -> Self {
        FormatStringParser { sizes, intmax_t: None, uintmax_t: None, size_t: None, ptrdiff_t: None }
    }

    /// The parser for `program`; `None` when its compiler specification is not available.
    pub fn for_program(program: &ProgramDB) -> Option<Self> {
        FormatTypeSizes::of_program(program).map(Self::new)
    }

    // ---- format strings to arguments -------------------------------------------------------------

    /// `parseFormatString`: the pieces of the format string that each hold one conversion, from the
    /// character after its `%` to its conversion specifier, so that `"%d %4.2s"` gives `["d",
    /// "4.2s"]`. `None` for a conversion that is not finished.
    fn parse_format_string(f: &[char]) -> Option<Vec<String>> {
        let mut list = Vec::new();
        let mut current = String::new();
        let mut i = 0usize;
        while i < f.len() {
            if f[i] == '%' {
                if emit_percent(f, i) {
                    i += 1;
                } else {
                    i += 1;
                    let mut c = *f.get(i)?;
                    while !is_conversion_specifier(c) {
                        current.push(c);
                        i += 1;
                        c = *f.get(i)?;
                    }
                    current.push(c);
                    list.push(std::mem::take(&mut current));
                }
            }
            i += 1;
        }
        Some(list)
    }

    /// `convertToFormatArguments`: one piece of `parse_format_string` to the arguments it takes,
    /// added to `list`. `is_output` is true for a function that outputs (`printf`), false for one
    /// that inputs (`scanf`). False when the piece is not valid.
    fn convert_to_format_arguments(f: &[char], list: &mut Vec<FormatArgument>, is_output: bool) -> bool {
        let mut data = FormatParsingData::default();
        let mut i: isize = 0;
        while (i as usize) < f.len() {
            let c = f[i as usize];
            i = Self::preprocess_char(f, i, is_output);
            if i == -1 {
                return false;
            }
            if is_flag(c) {
                i += 1;
                continue;
            }
            if data.length_modifier.is_some() {
                return Self::add_argument_with_modifier(c, &mut data, list);
            }
            data.length_modifier = detect_length_modifier(c);
            if data.length_modifier.is_none() {
                data.conversion_specifier = detect_conversion_specifier(c);
                if let Some(spec) = data.conversion_specifier {
                    // no length modifier: any pair verifies
                    list.push(FormatArgument::new(None, spec.to_string()));
                    return true;
                }
                // If length modifier and conversion specs aren't present
                // and we get an unknown char, format string is invalid
                if data.precision_complete {
                    return false;
                }
                if !is_digit(c) && c != '.' && c != '*' {
                    return false;
                }
                i = if is_output {
                    Self::handle_output_conversion_argument(f, i, &mut data, list)
                } else {
                    Self::handle_input_conversion_argument(f, i, &mut data, list)
                };
                if i == -1 {
                    return false;
                }
            } else if (i as usize) + 1 < f.len() {
                i = Self::initiate_length_modifier_extension(f, i, &mut data);
            }
            i += 1;
        }
        true
    }

    /// `preprocessChar`: `$` is not valid here; flags are skipped (and are not valid for input).
    fn preprocess_char(f: &[char], i: isize, is_output: bool) -> isize {
        let Some(c) = at(f, i) else { return -1 };
        if c == '$' {
            return -1;
        }
        if is_flag(c) {
            if !is_output {
                return -1;
            }
            return skip_flags(f, i);
        }
        i
    }

    /// `initiateLengthModifierExtension`: `h` followed by `h` and `l` by `l` make one modifier.
    fn initiate_length_modifier_extension(f: &[char], i: isize, data: &mut FormatParsingData) -> isize {
        let (Some(modifier), Some(next)) = (data.length_modifier.as_deref(), at(f, i + 1)) else { return i };
        if (modifier == "h" && next == 'h') || (modifier == "l" && next == 'l') {
            data.length_modifier = Some(format!("{modifier}{next}"));
            return i + 1;
        }
        i
    }

    /// `addArgumentWithModifier`.
    fn add_argument_with_modifier(c: char, data: &mut FormatParsingData, list: &mut Vec<FormatArgument>) -> bool {
        data.conversion_specifier = detect_conversion_specifier(c);
        match data.conversion_specifier {
            Some(spec) if Self::verify_conversion_pair(data.length_modifier.as_deref(), spec) => {
                list.push(FormatArgument::new(data.length_modifier.clone(), spec.to_string()));
                true
            }
            _ => false, // Problem with format string
        }
    }

    /// `handleOutputConversionArgument`: a field width and a precision, each a number or `*` (which
    /// takes an `int` argument).
    fn handle_output_conversion_argument(
        f: &[char],
        mut i: isize,
        data: &mut FormatParsingData,
        list: &mut Vec<FormatArgument>,
    ) -> isize {
        let Some(c) = at(f, i) else { return -1 };
        if !data.precision_complete && !data.field_width_complete && c != '.' {
            if c == '*' {
                list.push(FormatArgument::new(None, "*".to_string()));
            } else {
                i = skip_integers(f, i);
            }
            if i == -1 {
                return i;
            }
            data.field_width_complete = true;
        } else if data.field_width_complete && c != '.' {
            return -1;
        } else if !data.precision_complete && c == '.' {
            if at(f, i + 1) == Some('*') {
                i += 1;
                list.push(FormatArgument::new(None, "*".to_string()));
            } else {
                i = skip_integers(f, i + 1);
            }
            if i == -1 {
                return i;
            }
            data.precision_complete = true;
        } else {
            return -1;
        }
        i
    }

    /// `handleInputConversionArgument`: for input, `*` skips the assignment and a number is the
    /// maximum field width.
    fn handle_input_conversion_argument(
        f: &[char],
        mut i: isize,
        data: &mut FormatParsingData,
        list: &mut Vec<FormatArgument>,
    ) -> isize {
        let Some(c) = at(f, i) else { return -1 };
        if c == '*' {
            list.push(FormatArgument::new(None, "*".to_string()));
        } else if is_digit(c) {
            i = skip_integers(f, i + 1);
            if i == -1 {
                return i;
            }
            data.precision_complete = true;
        } else {
            return -1;
        }
        i
    }

    /// `convertToFormatArgumentList`: the arguments the format string takes, in order, one per
    /// argument (a `*` field width or precision is an argument of its own). `is_output` is true when
    /// the format is for output (`printf`, `fprintf`...), false for input (`scanf`...). `None` for
    /// no format string or one that is not valid.
    pub fn convert_to_format_argument_list(format_string: Option<&str>, is_output: bool) -> Option<Vec<FormatArgument>> {
        let format_string = format_string?;
        let chars: Vec<char> = format_string.chars().collect();
        let pieces = Self::parse_format_string(&chars)?;
        let mut arguments = Vec::new();
        for piece in &pieces {
            let piece: Vec<char> = piece.chars().collect();
            if !Self::convert_to_format_arguments(&piece, &mut arguments, is_output) {
                if pieces.iter().any(|p| p.contains('$')) {
                    return Self::analyze_format_string_with_parameters(format_string);
                }
                return None;
            }
        }
        Some(arguments)
    }

    /// `analyzeFormatStringWithParameters`: a format string whose conversions name their arguments,
    /// `%n$` and `*n$` with `n` the argument's index. If one conversion names its argument all must;
    /// there may be no gap in the indexes; a conversion that gives an index to an argument already
    /// given one overwrites the earlier type. `None` for a format that does not follow this.
    pub fn analyze_format_string_with_parameters(format_string: &str) -> Option<Vec<FormatArgument>> {
        let f: Vec<char> = format_string.chars().collect();
        let mut data = FormatParsingData::default();
        let mut arguments: HashMap<i32, FormatArgument> = HashMap::new();
        let mut i: isize = 0;
        while (i as usize) < f.len() {
            let c = f[i as usize];
            if c == ' ' {
                i += 1;
                continue;
            }
            if c == '%' {
                if emit_percent(&f, i as usize) {
                    i += 1;
                } else {
                    data.in_conversion = true;
                    data.clear_data();
                    data.parameter_index = locate_parameter_index(&f, i);
                    if data.parameter_index == 0 {
                        return None; // $ operand number is required
                    }
                    i += decimal_len(data.parameter_index) + 1; // i should be at $
                    if is_flag(at(&f, i + 1)?) {
                        i = skip_flags(&f, i + 1);
                    }
                    i += 1;
                    continue;
                }
            }
            if data.in_conversion {
                if data.length_modifier.is_some() {
                    data.conversion_specifier = detect_conversion_specifier(c);
                    let spec = data.conversion_specifier?; // Problem with format string
                    arguments.insert(data.parameter_index, FormatArgument::new(data.length_modifier.clone(), spec.to_string()));
                    data.in_conversion = false;
                    i += 1;
                    continue;
                }
                data.length_modifier = detect_length_modifier(c);
                if data.length_modifier.is_none() {
                    i = Self::search_with_null_modifier(&f, i, &mut data, &mut arguments);
                    if i == -1 {
                        return None;
                    }
                }
            }
            i += 1;
        }
        Self::convert_map_to_list(&arguments)
    }

    /// `searchWithNullModifier`: the rest of a conversion with parameters when it has no length
    /// modifier.
    fn search_with_null_modifier(
        f: &[char],
        mut i: isize,
        data: &mut FormatParsingData,
        arguments: &mut HashMap<i32, FormatArgument>,
    ) -> isize {
        let Some(c) = at(f, i) else { return -1 };
        data.conversion_specifier = detect_conversion_specifier(c);
        if let Some(spec) = data.conversion_specifier {
            arguments.insert(data.parameter_index, FormatArgument::new(data.length_modifier.clone(), spec.to_string()));
            data.in_conversion = false;
        } else {
            if data.precision_complete {
                return -1;
            }
            if !is_digit(c) && c != '.' && c != '*' {
                return -1;
            }
            // At this point c is either a number, '*', or '.'
            if !data.precision_complete && !data.field_width_complete && c != '.' {
                i = Self::handle_output_conversion_for_parameters(f, i, data, arguments);
                if i == -1 {
                    return -1;
                }
            } else if data.field_width_complete && c != '.' {
                return -1;
            } else if !data.precision_complete && c == '.' {
                i = Self::handle_precision_for_parameters(f, i, data, arguments);
                if i == -1 {
                    return -1;
                }
            } else {
                return -1;
            }
        }
        i
    }

    /// `handlePrecisionForParameters`: the optional precision, a `.` and then `*n$` or a number.
    fn handle_precision_for_parameters(
        f: &[char],
        mut i: isize,
        data: &mut FormatParsingData,
        arguments: &mut HashMap<i32, FormatArgument>,
    ) -> isize {
        if at(f, i + 1) == Some('*') {
            i += 1;
            let precision_index = locate_parameter_index(f, i);
            if precision_index == 0 {
                return -1;
            }
            i += decimal_len(precision_index) + 1; // i should be at $
            arguments.insert(precision_index, FormatArgument::new(None, "d".to_string()));
        } else {
            i = skip_integers(f, i + 1); // i should be at last number
            if i == -1 {
                return -1;
            }
        }
        data.precision_complete = true;
        i
    }

    /// `handleOutputConversionForParameters`: the field width, `*n$` or a number.
    fn handle_output_conversion_for_parameters(
        f: &[char],
        mut i: isize,
        data: &mut FormatParsingData,
        arguments: &mut HashMap<i32, FormatArgument>,
    ) -> isize {
        if at(f, i) == Some('*') {
            let field_width_index = locate_parameter_index(f, i);
            if field_width_index == 0 {
                return i;
            }
            i += decimal_len(field_width_index) + 1; // i should be at $
            arguments.insert(field_width_index, FormatArgument::new(None, "d".to_string()));
        } else {
            i = skip_integers(f, i);
            if i == -1 {
                return i;
            }
        }
        data.field_width_complete = true;
        i
    }

    /// `convertMapToList`: arguments 1 to n in order; `None` if one is missing.
    fn convert_map_to_list(arguments: &HashMap<i32, FormatArgument>) -> Option<Vec<FormatArgument>> {
        (1..=arguments.len() as i32).map(|i| arguments.get(&i).cloned()).collect()
    }

    // ---- arguments to data types -----------------------------------------------------------------

    /// `convertToOutputDataTypes`: the data type of each argument of an output function. `None` for
    /// no arguments given, or one whose type is not known.
    pub fn convert_to_output_data_types(&mut self, arguments: Option<&[FormatArgument]>) -> Option<Vec<SignatureDataType>> {
        arguments?
            .iter()
            .map(|argument| {
                let specifier = argument.get_conversion_specifier();
                self.convert_pair_to_data_type(argument.get_length_modifier(), if specifier == "*" { "d" } else { specifier })
            })
            .collect()
    }

    /// `convertToInputDataTypes`: the data type of each argument of an input function, which are
    /// pointers to where the value goes; a `*` skips the next conversion's assignment. `None` for no
    /// arguments given, a type not known, or two `*` in a row.
    pub fn convert_to_input_data_types(&mut self, arguments: Option<&[FormatArgument]>) -> Option<Vec<SignatureDataType>> {
        let arguments = arguments?;
        let mut types = Vec::new();
        let mut i = 0;
        while i < arguments.len() {
            let argument = &arguments[i];
            // * means to skip
            if argument.get_conversion_specifier() == "*" {
                if arguments.get(i + 1)?.get_conversion_specifier() == "*" {
                    return None;
                }
                i += 2;
                continue;
            }
            let data_type = self.convert_pair_to_data_type(argument.get_length_modifier(), argument.get_conversion_specifier())?;
            let specifier = argument.get_conversion_specifier().chars().next()?;
            if !matches!(data_type, SignatureDataType::Pointer { .. }) || is_void_pointer(specifier) {
                types.push(self.pointer_to(data_type));
            } else {
                types.push(data_type);
            }
            i += 1;
        }
        Some(types)
    }

    /// `verifyConversionPair`: the length modifier goes with the conversion.
    fn verify_conversion_pair(length_modifier: Option<&str>, specifier: char) -> bool {
        match length_modifier {
            None | Some("l") => true,
            Some("L") => is_double(specifier),
            Some(_) => is_integer(specifier) || is_integer_pointer(specifier),
        }
    }

    fn builtin(name: &str) -> SignatureDataType {
        SignatureDataType::BuiltIn(name.to_string())
    }

    /// `DataTypeManager.getPointer(dt)`: a pointer of the data organization's pointer size.
    fn pointer_to(&self, target: SignatureDataType) -> SignatureDataType {
        SignatureDataType::Pointer { target: Some(Box::new(target)), length: self.sizes.pointer_size }
    }

    /// `convertPairToDataType`.
    fn convert_pair_to_data_type(&mut self, length_modifier: Option<&str>, specifier: &str) -> Option<SignatureDataType> {
        let conversion = specifier.chars().next()?;
        let Some(modifier) = length_modifier else { return self.conversion_specifier_to_data_type(conversion) };
        if matches!(conversion, 'c' | 's' | 'C' | 'S') {
            return self.conversion_specifier_to_data_type(conversion);
        }
        match modifier {
            "h" => Some(self.integer_with_length("short", "ushort", conversion)),
            "hh" => Some(self.integer_with_length("char", "uchar", conversion)),
            "l" => Some(self.long_length_modification(conversion)),
            "ll" | "q" => Some(self.integer_with_length("longlong", "ulonglong", conversion)),
            "j" => {
                let int_type = if is_unsigned_integer(conversion) { self.uintmax_t() } else { self.intmax_t() };
                Some(self.maybe_pointer(int_type, conversion))
            }
            "z" => {
                let size_type = self.size_t();
                Some(self.maybe_pointer(size_type, conversion))
            }
            "t" => {
                let int_type = if is_unsigned_integer(conversion) { self.size_t() } else { self.ptrdiff_t() };
                Some(self.maybe_pointer(int_type, conversion))
            }
            "L" => Some(Self::builtin("longdouble")),
            _ => None,
        }
    }

    /// `conversionSpecifierToDataType`: the type a conversion takes with no length modifier.
    fn conversion_specifier_to_data_type(&self, specifier: char) -> Option<SignatureDataType> {
        Some(match specifier {
            'd' | 'i' => Self::builtin("int"),
            'o' | 'u' | 'x' | 'X' => Self::builtin("uint"),
            'p' => self.pointer_to(Self::builtin("void")),
            's' => self.pointer_to(Self::builtin("char")),
            'n' => self.pointer_to(Self::builtin("int")),
            'c' => Self::builtin("uchar"),
            'a' | 'A' | 'g' | 'G' | 'e' | 'E' | 'f' => Self::builtin("double"),
            'S' | 'C' => self.pointer_to(Self::builtin("wchar_t")),
            _ => return None,
        })
    }

    /// `shortLengthModification`, `charLengthModification` and `longLongLengthModification`: a
    /// pointer to the signed type for `n`, the signed type for `d` and `i`, else the unsigned one.
    fn integer_with_length(&self, signed: &str, unsigned: &str, specifier: char) -> SignatureDataType {
        if is_integer_pointer(specifier) {
            return self.pointer_to(Self::builtin(signed));
        }
        Self::builtin(if is_signed_integer(specifier) { signed } else { unsigned })
    }

    /// `longLengthModification`: also `%ls` and `%lc`, which take wide characters.
    fn long_length_modification(&self, specifier: char) -> SignatureDataType {
        if is_integer_pointer(specifier) {
            return self.pointer_to(Self::builtin("long"));
        }
        if specifier == 's' || specifier == 'c' {
            return self.pointer_to(Self::builtin("wchar_t"));
        }
        Self::builtin(if is_signed_integer(specifier) { "long" } else { "ulong" })
    }

    /// The integer type, or a pointer to it for `n` (`intmax_t_LengthModification` and the like).
    fn maybe_pointer(&self, int_type: SignatureDataType, specifier: char) -> SignatureDataType {
        if is_integer_pointer(specifier) {
            self.pointer_to(int_type)
        } else {
            int_type
        }
    }

    fn typedef(&mut self, name: &'static str) -> SignatureDataType {
        let cached = match name {
            INTMAX_T_NAME => &self.intmax_t,
            UINTMAX_T_NAME => &self.uintmax_t,
            SIZE_T_NAME => &self.size_t,
            _ => &self.ptrdiff_t,
        };
        if let Some(typedef) = cached {
            return typedef.clone();
        }
        let typedef = SignatureDataType::Named { kind: NamedTypeKind::Typedef, category: "/".to_string(), name: name.to_string() };
        Msg::warn("FormatStringParser", &format!("{name} not defined.  Generated as `{name}'"));
        match name {
            INTMAX_T_NAME => self.intmax_t = Some(typedef.clone()),
            UINTMAX_T_NAME => self.uintmax_t = Some(typedef.clone()),
            SIZE_T_NAME => self.size_t = Some(typedef.clone()),
            _ => self.ptrdiff_t = Some(typedef.clone()),
        }
        typedef
    }

    fn intmax_t(&mut self) -> SignatureDataType {
        self.typedef(INTMAX_T_NAME)
    }

    fn uintmax_t(&mut self) -> SignatureDataType {
        self.typedef(UINTMAX_T_NAME)
    }

    fn size_t(&mut self) -> SignatureDataType {
        self.typedef(SIZE_T_NAME)
    }

    fn ptrdiff_t(&mut self) -> SignatureDataType {
        self.typedef(PTRDIFF_T_NAME)
    }

    /// `skipToNextWhitespace`: the index of the next space at or after `i`. `None` where Java would
    /// run off the end of the string.
    pub fn skip_to_next_whitespace(format_string: &str, i: usize) -> Option<usize> {
        let chars: Vec<char> = format_string.chars().collect();
        (i..chars.len()).find(|&j| chars[j] == ' ')
    }
}

#[cfg(test)]
mod tests {
    //! The cases of `FormatStringParserTest`, over the sizes of a 32-bit toy language (`long` is
    //! as long as a pointer, as in `ProgramBuilder._TOY`) except where noted.
    use super::*;

    const TOY: FormatTypeSizes = FormatTypeSizes { pointer_size: 4, int_size: 4, long_size: 4 };

    fn b(name: &str) -> SignatureDataType {
        SignatureDataType::BuiltIn(name.to_string())
    }

    fn ptr(target: SignatureDataType) -> SignatureDataType {
        SignatureDataType::Pointer { target: Some(Box::new(target)), length: TOY.pointer_size }
    }

    fn typedef(name: &str) -> SignatureDataType {
        SignatureDataType::Named { kind: NamedTypeKind::Typedef, category: "/".to_string(), name: name.to_string() }
    }

    /// `runFormatTest`.
    fn run(test: &str, expected: Option<Vec<SignatureDataType>>, output: bool) {
        let mut parser = FormatStringParser::new(TOY);
        let arguments = FormatStringParser::convert_to_format_argument_list(Some(test), output);
        let actual = if output {
            parser.convert_to_output_data_types(arguments.as_deref())
        } else {
            parser.convert_to_input_data_types(arguments.as_deref())
        };
        assert_eq!(actual, expected, "format string {test:?} (output: {output})");
    }

    #[test]
    fn invalid_format_strings_give_nothing() {
        run("%r", None, true); // r is not a conversion specifier
        run("%%%lw", None, true); // w is not a conversion specifier
        run("%#0*.*ld", None, false); // scanf doesn't use flags or period
        run("%d::%%%ld%z", None, true); // z is not a conversion specifier
        run("thisisatest%%%#**u", None, true); // two consecutive asterisks
        run("%#0'*rd", None, true); // r is not length modifier
        run("%%%#'*md", None, true); // m is not length modifier
        run("%*.**d", None, true); // two consecutive asterisks
        run("%lD", None, true); // D is not a conversion specifier
        run("%-0+**d", None, false); // scanf doesn't use flags, two consecutive asterisks
        run("%-0+*.*d", None, false); // scanf doesn't use flags or period
        run("%2.3d", None, false); // scanf doesn't use period
        run("%*1$d %d\n", None, true); // If one placeholder specifies parameter, the others must too
        run("%2$d %d\n", None, true); // If one placeholder specifies parameter, the others must too
    }

    #[test]
    fn scanf_format_strings_take_pointers() {
        run("%d", Some(vec![ptr(b("int"))]), false);
        run("%d%hi", Some(vec![ptr(b("int")), ptr(b("short"))]), false);
        run("%p%*d%s", Some(vec![ptr(ptr(b("void"))), ptr(b("char"))]), false);
        run(
            "!:%12La%*d+=%2s%3p%*20d",
            Some(vec![ptr(b("longdouble")), ptr(b("char")), ptr(ptr(b("void")))]),
            false,
        );
    }

    #[test]
    fn complex_format_strings() {
        run("#12%n\nd2", Some(vec![ptr(b("int"))]), true);
        run("#thisisatest%+-4.12s%#.1lin\nd2", Some(vec![ptr(b("char")), b("long")]), true);
        run("%01.3pp%%%#1.2Lg%%%%%hhXxn2", Some(vec![ptr(b("void")), b("longdouble"), b("uchar")]), true);
        run(
            "%0#+-*.*hhX%%%.*La",
            Some(vec![b("int"), b("int"), b("uchar"), b("int"), b("longdouble")]),
            true,
        );
        run(
            "%.*n%*C%%%%%.*LE",
            Some(vec![b("int"), ptr(b("int")), b("int"), ptr(b("wchar_t")), b("int"), b("longdouble")]),
            true,
        );
    }

    #[test]
    fn asterisk_field_widths_and_precisions_are_int_arguments() {
        run("%*d", Some(vec![b("int"), b("int")]), true);
        run("%.*ld", Some(vec![b("int"), b("long")]), true);
        run("%*.*d", Some(vec![b("int"), b("int"), b("int")]), true);
        run("*%%%+-*.*d", Some(vec![b("int"), b("int"), b("int")]), true);
    }

    #[test]
    fn length_modifiers() {
        run("%ld %ln", Some(vec![b("long"), ptr(b("long"))]), true);
        run("%hd %hhi %hn %hhn", Some(vec![b("short"), b("char"), ptr(b("short")), ptr(b("char"))]), true);
        run("%hx %hhu", Some(vec![b("ushort"), b("uchar")]), true);
        run(
            "%lX %lld %llx %lln",
            Some(vec![b("ulong"), b("longlong"), b("ulonglong"), ptr(b("longlong"))]),
            true,
        );
        run(
            "%LE %lli %llX %hu %hhX",
            Some(vec![b("longdouble"), b("longlong"), b("ulonglong"), b("ushort"), b("uchar")]),
            true,
        );
    }

    #[test]
    fn special_length_modifiers_use_fabricated_typedefs() {
        run("%zd", Some(vec![typedef("size_t")]), true);
        run("%zu", Some(vec![typedef("size_t")]), true);
        run("%td", Some(vec![typedef("ptrdiff_t")]), true);
        run("%tu", Some(vec![typedef("size_t")]), true);
        run("%jd", Some(vec![typedef("intmax_t")]), true);
        run("%ju", Some(vec![typedef("uintmax_t")]), true);
        run("%jn", Some(vec![ptr(typedef("intmax_t"))]), true);
    }

    #[test]
    fn fabricated_typedefs_have_the_bases_of_the_javas_default_test() {
        // the toy language of the Java test: `long` is as long as a pointer, so `size_t` is `ulong`
        assert_eq!(fabricated_typedef_base("size_t", &TOY), Some(b("ulong")));
        assert_eq!(fabricated_typedef_base("ptrdiff_t", &TOY), Some(b("long")));
        assert_eq!(fabricated_typedef_base("intmax_t", &TOY), Some(b("longlong")));
        assert_eq!(fabricated_typedef_base("uintmax_t", &TOY), Some(b("ulonglong")));
        assert_eq!(fabricated_typedef_base("other_t", &TOY), None);
        // a pointer that is longer than an int and shorter than a long is an int
        let odd = FormatTypeSizes { pointer_size: 4, int_size: 2, long_size: 8 };
        assert_eq!(fabricated_typedef_base("size_t", &odd), Some(b("uint")));
        assert_eq!(fabricated_typedef_base("ptrdiff_t", &odd), Some(b("int")));
        let lp64 = FormatTypeSizes { pointer_size: 8, int_size: 4, long_size: 8 };
        assert_eq!(fabricated_typedef_base("size_t", &lp64), Some(b("ulong")));
    }

    #[test]
    fn conversion_specifiers() {
        run("%d", Some(vec![b("int")]), true);
        run("%i %i %x %s", Some(vec![b("int"), b("int"), b("uint"), ptr(b("char"))]), true);
        run("%d %d %s", Some(vec![b("int"), b("int"), ptr(b("char"))]), true);
        run("%e %f %E %G %c", Some(vec![b("double"), b("double"), b("double"), b("double"), b("uchar")]), true);
        run("%u %x %X %e %g", Some(vec![b("uint"), b("uint"), b("uint"), b("double"), b("double")]), true);
        run("%.d", Some(vec![b("int")]), true);
    }

    #[test]
    fn format_parameters() {
        run("%1$d", Some(vec![b("int")]), true);
        run("%1$*2$d", Some(vec![b("int"), b("int")]), true);
        run("%1$.*2$d", Some(vec![b("int"), b("int")]), true);
        run("%1$d:%2$.*3$d:%4$.*3$d\n", Some(vec![b("int"), b("int"), b("int"), b("int")]), true);
        run("%2$d %2$#x; %1$d %1$#x", Some(vec![b("uint"), b("uint")]), true);
        run("%2$+#*3$d:%2$#x;0-:'.~%1$0*2$d:!2%1$#x", Some(vec![b("uint"), b("int"), b("int")]), true);
        run("%2$+#*3$f:*;`2!%1$#qu", Some(vec![b("ulonglong"), b("double"), b("int")]), true);
    }

    #[test]
    fn no_format_string_and_no_arguments_give_nothing() {
        assert_eq!(FormatStringParser::convert_to_format_argument_list(None, true), None);
        let mut parser = FormatStringParser::new(TOY);
        assert_eq!(parser.convert_to_output_data_types(None), None);
        assert_eq!(parser.convert_to_input_data_types(None), None);
        // no conversion at all is a format with no arguments
        assert_eq!(FormatStringParser::convert_to_format_argument_list(Some("hello %% world"), true), Some(vec![]));
    }

    #[test]
    fn a_format_the_java_throws_on_is_unparseable() {
        // a `%` that ends the string: `StringIndexOutOfBoundsException` in Java
        assert_eq!(FormatStringParser::convert_to_format_argument_list(Some("abc%"), true), None);
        // a conversion that never ends
        assert_eq!(FormatStringParser::convert_to_format_argument_list(Some("abc%5"), true), None);
        // a parameter number too large for an `int`: `NumberFormatException`
        assert_eq!(FormatStringParser::convert_to_format_argument_list(Some("%99999999999$d"), true), None);
    }

    #[test]
    fn the_arguments_of_a_format_string_keep_their_modifiers() {
        let arguments = FormatStringParser::convert_to_format_argument_list(Some("%*.*hhX %d"), true).unwrap();
        let shown: Vec<String> = arguments.iter().map(ToString::to_string).collect();
        assert_eq!(shown, ["[null, *]", "[null, *]", "[hh, X]", "[null, d]"]);
    }

    #[test]
    fn skip_to_next_whitespace_finds_the_space() {
        assert_eq!(FormatStringParser::skip_to_next_whitespace("ab cd", 0), Some(2));
        assert_eq!(FormatStringParser::skip_to_next_whitespace("ab cd", 3), None);
    }

    #[test]
    fn the_sizes_of_a_program_come_from_its_compiler_spec() {
        use crate::app::plugin::core::analysis::test_support::{x86_program, Block};
        let Some(program) = x86_program("the_sizes_of_a_program_come_from_its_compiler_spec", &[Block { name: ".text", start: 0x1000, bytes: &[0xc3], execute: true }]) else { return };
        // x86-64: 8-byte pointers, 4-byte ints (the test program's default specification)
        let sizes = FormatTypeSizes::of_program(&program).expect("a compiler spec");
        assert_eq!((sizes.pointer_size, sizes.int_size), (8, 4));
        assert!(FormatStringParser::for_program(&program).is_some());
    }
}
