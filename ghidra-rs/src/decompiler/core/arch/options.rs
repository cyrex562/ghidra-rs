//! The option commands that configure an [`Architecture`] (`options.cc`, `options.hh`).
//!
//! C++ keeps one `ArchOption` subclass per command in an `OptionDatabase`, keyed by the id of the
//! command's element name; `apply` receives the `Architecture` and up to three string parameters
//! and answers a message. A closed table of commands that is only ever dispatched by name is a
//! `match` here, not a class hierarchy: [`OptionDatabase::set`] is `OptionDatabase::set`, and
//! [`OptionDatabase::decode`] is `OptionDatabase::decode` (an `<optionslist>` of commands).
//!
//! Ported are the commands that set a field of the [`Architecture`] or toggle an action or rule of
//! the root action:
//!
//! | element | C++ class | effect |
//! |---|---|---|
//! | `readonly` | `OptionReadOnly` | `readonlypropagate` |
//! | `inferconstptr` | `OptionInferConstPtr` | `infer_pointers` |
//! | `analyzeforloops` | `OptionForLoops` | `analyze_for_loops` |
//! | `jumptablemax` | `OptionJumpTableMax` | `max_jumptable_size` |
//! | `aliasblock` | `OptionAliasBlock` | `alias_block_level` |
//! | `maxinstruction` | `OptionMaxInstruction` | `max_instructions` |
//! | `splitdatatype` | `OptionSplitDatatypes` | `split_datatype_config`, toggles `splitcopy`, `splitpointer` |
//! | `nanignore` | `OptionNanIgnore` | `nan_ignore_all`, `nan_ignore_compare`, toggles rule `ignorenan` |
//! | `protoeval` | `OptionProtoEval` | `evalfp_current` |
//!
//! The commands that configure printing, comments, the other prototype models, inlining, the action database
//! as a whole, the language or the namespace strategy are not ported here (they need the printer, the
//! function database or the full `Architecture`); naming one is an "Unknown option" error, as for any
//! element that is not an option.
//!
//! The commands that toggle actions take the [`ActionDatabase`] as an optional argument: C++ reaches it
//! through `glb->allacts`, which the Rust `Architecture` does not own. Without one only the field is
//! set.

use crate::decompiler::core::action::ActionDatabase;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::ids::{
    ElementId, ATTRIB_CONTENT, ELEM_ALIASBLOCK, ELEM_ANALYZEFORLOOPS, ELEM_INFERCONSTPTR, ELEM_JUMPTABLEMAX,
    ELEM_MAXINSTRUCTION, ELEM_NANIGNORE, ELEM_OPTIONSLIST, ELEM_PARAM1, ELEM_PARAM2, ELEM_PARAM3, ELEM_PROTOEVAL, ELEM_READONLY,
    ELEM_SPLITDATATYPE,
};

use super::architecture::{Architecture, SPLIT_ARRAY, SPLIT_POINTER, SPLIT_STRUCT};

/// The commands this database dispatches.
const COMMANDS: [ElementId; 9] = [
    ELEM_READONLY,
    ELEM_INFERCONSTPTR,
    ELEM_ANALYZEFORLOOPS,
    ELEM_JUMPTABLEMAX,
    ELEM_ALIASBLOCK,
    ELEM_MAXINSTRUCTION,
    ELEM_SPLITDATATYPE,
    ELEM_NANIGNORE,
    ELEM_PROTOEVAL,
];

fn parse_error(msg: impl Into<String>) -> CoreError {
    CoreError::low(msg)
}

/// Parse an `on`/`off` parameter (`ArchOption::onOrOff`): empty means on.
///
/// # Errors
/// Any other value.
pub fn on_or_off(p: &str) -> CoreResult<bool> {
    match p {
        "" | "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(parse_error("Must specify toggle value, on/off")),
    }
}

/// Read an integer the way `istringstream` with no base flag does: `0x` prefix hex, a leading `0`
/// octal, else decimal. `None` where the stream would fail (C++ then leaves its initial value, or zero).
fn parse_c_integer(p: &str) -> Option<i64> {
    let p = p.trim_start();
    let (neg, rest) = match p.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, p.strip_prefix('+').unwrap_or(p)),
    };
    let (radix, digits) = if let Some(h) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        (16, h)
    } else if rest.len() > 1 && rest.starts_with('0') {
        (8, &rest[1..])
    } else {
        (10, rest)
    };
    // the stream stops at the first character that is not a digit of the base
    let end = digits.find(|c: char| !c.is_digit(radix)).unwrap_or(digits.len());
    if end == 0 {
        return if radix == 8 || (radix == 10 && rest.starts_with('0')) { Some(0) } else { None };
    }
    let v = i64::from_str_radix(&digits[..end], radix).ok()?;
    Some(if neg { -v } else { v })
}

/// A bit of the `splitdatatype` option (`OptionSplitDatatypes::getOptionBit`).
fn split_option_bit(val: &str) -> CoreResult<u32> {
    match val {
        "" => Ok(0),
        "struct" => Ok(SPLIT_STRUCT),
        "array" => Ok(SPLIT_ARRAY),
        "pointer" => Ok(SPLIT_POINTER),
        _ => Err(CoreError::low(format!("Unknown data-type split option: {val}"))),
    }
}

fn action_error(e: impl std::fmt::Display) -> CoreError {
    CoreError::low(e.to_string())
}

/// The dispatcher of option commands (`OptionDatabase`).
pub struct OptionDatabase;

impl OptionDatabase {
    /// Is `id` the id of an element that names a command of this database?
    fn find(id: i32) -> Option<ElementId> {
        COMMANDS.iter().copied().find(|c| c.id == id)
    }

    /// Perform the command named by the element `name` with up to three parameters and answer the
    /// confirmation message (`OptionDatabase::set`). `acts`, if given, is the action database whose
    /// current root is changed by the commands that toggle actions.
    ///
    /// # Errors
    /// The name is not a command, or a parameter is invalid.
    pub fn set(
        arch: &mut Architecture<'_>,
        acts: Option<&mut ActionDatabase>,
        name: &str,
        p1: &str,
        p2: &str,
        p3: &str,
    ) -> CoreResult<String> {
        let Some(cmd) = COMMANDS.iter().copied().find(|c| c.name == name) else {
            return Err(parse_error("Unknown option"));
        };
        Self::apply(arch, acts, cmd, p1, p2, p3)
    }

    fn apply(
        arch: &mut Architecture<'_>,
        acts: Option<&mut ActionDatabase>,
        cmd: ElementId,
        p1: &str,
        p2: &str,
        p3: &str,
    ) -> CoreResult<String> {
        match cmd.name {
            "readonly" => {
                // OptionReadOnly
                if p1.is_empty() {
                    return Err(parse_error("Read-only option must be set \"on\" or \"off\""));
                }
                let on = on_or_off(p1)?;
                arch.set_readonly_propagate(on);
                Ok(if on {
                    "Read-only memory locations now propagate as constants".into()
                } else {
                    "Read-only memory locations now do not propagate".into()
                })
            }
            "protoeval" => {
                // OptionProtoEval: `default` is the default model, not the `<eval_current_prototype>` merge
                if p1.is_empty() {
                    return Err(parse_error("Must specify prototype model"));
                }
                let model = if p1 == "default" {
                    arch.default_model()
                } else {
                    Some(arch.model_by_name(p1).ok_or_else(|| parse_error(format!("Unknown prototype model: {p1}")))?)
                };
                arch.set_eval_current_model(model);
                Ok(format!("Set current evaluation to {p1}"))
            }
            "inferconstptr" => {
                // OptionInferConstPtr
                let on = on_or_off(p1)?;
                arch.set_infer_pointers(on);
                Ok(if on { "Constant pointers are now inferred" } else { "Constant pointers must now be set explicitly" }.into())
            }
            "analyzeforloops" => {
                // OptionForLoops
                arch.set_analyze_for_loops(on_or_off(p1)?);
                Ok(format!("Recovery of for-loops is {p1}"))
            }
            "jumptablemax" => {
                // OptionJumpTableMax: an unsigned integer that must not be zero
                let val = parse_c_integer(p1).and_then(|v| u32::try_from(v).ok()).unwrap_or(0);
                if val == 0 {
                    return Err(parse_error("Must specify integer maximum"));
                }
                arch.set_max_jumptable_size(val);
                Ok(format!("Maximum jumptable size set to {p1}"))
            }
            "aliasblock" => {
                // OptionAliasBlock
                if p1.is_empty() {
                    return Err(parse_error("Must specify alias block level"));
                }
                let old = arch.alias_block_level();
                let level = match p1 {
                    "none" => 0,
                    "struct" => 1,
                    "array" => 2, // The default. Let structs and arrays block aliases
                    "all" => 3,
                    _ => return Err(parse_error(format!("Unknown alias block level: {p1}"))),
                };
                arch.set_alias_block_level(level);
                Ok(if old == level { "Alias block level unchanged".to_string() } else { format!("Alias block level set to {p1}") })
            }
            "maxinstruction" => {
                // OptionMaxInstruction: a failed read leaves zero (C++11 `istream >>`)
                if p1.is_empty() {
                    return Err(parse_error("Must specify number of instructions"));
                }
                let new_max = parse_c_integer(p1).unwrap_or(0);
                let new_max = u32::try_from(new_max).map_err(|_| parse_error("Bad maxinstruction parameter"))?;
                arch.set_max_instructions(new_max);
                Ok("Maximum instructions per function set".into())
            }
            "splitdatatype" => {
                // OptionSplitDatatypes
                let old = arch.split_datatype_config();
                let config = split_option_bit(p1)? | split_option_bit(p2)? | split_option_bit(p3)?;
                arch.set_split_datatype_config(config);
                if let Some(acts) = acts {
                    let current = acts.get_current_name().to_string();
                    if config & (SPLIT_STRUCT | SPLIT_ARRAY) == 0 {
                        acts.toggle_action_allow_missing(&current, "splitcopy", false).map_err(action_error)?;
                        acts.toggle_action_allow_missing(&current, "splitpointer", false).map_err(action_error)?;
                    } else {
                        let pointers = config & SPLIT_POINTER != 0;
                        acts.toggle_action_allow_missing(&current, "splitcopy", true).map_err(action_error)?;
                        acts.toggle_action_allow_missing(&current, "splitpointer", pointers).map_err(action_error)?;
                    }
                }
                Ok(if old == config { "Split data-type configuration unchanged" } else { "Split data-type configuration set" }.into())
            }
            "nanignore" => {
                // OptionNanIgnore
                let (old_all, old_compare) = (arch.nan_ignore_all(), arch.nan_ignore_compare());
                let (all, compare) = match p1 {
                    "none" => (false, false), // Don't ignore any NaN operation
                    "compare" => (false, true), // Ignore only NaN operations protecting floating-point comparisons
                    "all" => (true, true),    // Ignore all NaN operations
                    _ => return Err(CoreError::low(format!("Unknown nanignore option: {p1}"))),
                };
                arch.set_nan_ignore_all(all);
                arch.set_nan_ignore_compare(compare);
                if let Some(root) = acts.and_then(|a| a.get_current_mut()) {
                    if !all && !compare {
                        root.disable_rule("ignorenan");
                    } else {
                        root.enable_rule("ignorenan");
                    }
                }
                Ok(if old_all == all && old_compare == compare {
                    "NaN ignore configuration unchanged".to_string()
                } else {
                    format!("Nan ignore configuration set to: {p1}")
                })
            }
            other => Err(parse_error(format!("Unknown option: {other}"))),
        }
    }

    /// Scan one option element, its name and optional parameters, and perform it (`decodeOne`).
    ///
    /// # Errors
    /// The element is not a command of this database, a parameter is invalid, or the stream is malformed.
    pub fn decode_one(arch: &mut Architecture<'_>, acts: Option<&mut ActionDatabase>, decoder: &dyn Decoder) -> CoreResult<String> {
        let (mut p1, mut p2, mut p3) = (String::new(), String::new(), String::new());
        let elem_id = decoder.open_element()?;
        let mut sub_id = decoder.open_element()?;
        if sub_id == ELEM_PARAM1.id {
            p1 = decoder.read_string_with_id(ATTRIB_CONTENT)?;
            decoder.close_element(sub_id)?;
            sub_id = decoder.open_element()?;
            if sub_id == ELEM_PARAM2.id {
                p2 = decoder.read_string_with_id(ATTRIB_CONTENT)?;
                decoder.close_element(sub_id)?;
                sub_id = decoder.open_element()?;
                if sub_id == ELEM_PARAM3.id {
                    p3 = decoder.read_string_with_id(ATTRIB_CONTENT)?;
                    decoder.close_element(sub_id)?;
                }
            }
        } else if sub_id == 0 {
            p1 = decoder.read_string_with_id(ATTRIB_CONTENT)?; // If no children, content is param 1
        }
        decoder.close_element(elem_id)?;
        let Some(cmd) = Self::find(elem_id) else {
            return Err(parse_error("Unknown option"));
        };
        Self::apply(arch, acts, cmd, &p1, &p2, &p3)
    }

    /// Parse an `<optionslist>` element, treating each child as an option command (`decode`).
    ///
    /// # Errors
    /// As [`decode_one`](Self::decode_one); commands before the failing one have been applied.
    pub fn decode(
        arch: &mut Architecture<'_>,
        mut acts: Option<&mut ActionDatabase>,
        decoder: &dyn Decoder,
    ) -> CoreResult<()> {
        let elem_id = decoder.open_element_with_id(ELEM_OPTIONSLIST)?;
        while decoder.peek_element()? != 0 {
            Self::decode_one(arch, acts.as_deref_mut(), decoder)?;
        }
        decoder.close_element(elem_id)?;
        Ok(())
    }
}
