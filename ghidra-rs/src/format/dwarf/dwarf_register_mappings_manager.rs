//! Port of `ghidra.app.util.bin.format.dwarf.DWARFRegisterMappingsManager`: reads and caches the
//! DWARF register mappings of a language, from the file its `.ldefs` entry names in an
//! `<external_name tool="DWARF.register.mapping.file" .../>` element.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};

use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;

use crate::format::dwarf::dwarf_register_mappings::DWARFRegisterMappings;
use crate::format::dwarf::dwarf_util::get_language_external_file;
use crate::program::model::lang::language::Language;
use crate::program::model::lang::register::RegisterRef;
use crate::util::msg::Msg;

const DWARF_REGISTER_MAPPING_NAME: &str = "DWARF.register.mapping.file";

static CACHE: Mutex<Option<HashMap<String, Arc<DWARFRegisterMappings>>>> = Mutex::new(None);

fn io_error(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// Whether `lang` has DWARF register mappings (`hasDWARFRegisterMapping`).
///
/// # Errors
/// An error in the language's `.ldefs` entry.
pub fn has_dwarf_register_mapping(lang: &dyn Language) -> io::Result<bool> {
    Ok(get_language_external_file(lang, DWARF_REGISTER_MAPPING_NAME)?.is_some())
}

/// A possibly cached [`DWARFRegisterMappings`] for the language (`getMappingForLang`).
///
/// # Errors
/// As [`read_mapping_for_lang`].
pub fn get_mapping_for_lang(lang: &dyn Language) -> io::Result<Arc<DWARFRegisterMappings>> {
    let key = lang.get_language_id().get_id_as_string().to_string();
    let mut cache = CACHE.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(result) = cache.as_ref().and_then(|map| map.get(&key)) {
        return Ok(Arc::clone(result));
    }
    let result = Arc::new(read_mapping_for_lang(lang)?);
    cache.get_or_insert_with(HashMap::new).insert(key, Arc::clone(&result));
    Ok(result)
}

/// Finds the register mapping file the language's `.ldefs` entry names and returns the mappings
/// read from it (`readMappingForLang`).
///
/// # Errors
/// An error if the language has no mapping file, or the file is missing or invalid.
pub fn read_mapping_for_lang(lang: &dyn Language) -> io::Result<DWARFRegisterMappings> {
    let language_id = lang.get_language_id().get_id_as_string().to_string();
    let dwarf_file = get_language_external_file(lang, DWARF_REGISTER_MAPPING_NAME)?
        .ok_or_else(|| io_error(format!("Missing DWARF register mapping file for language {language_id}")))?;
    if !dwarf_file.exists() {
        return Err(io_error(format!(
            "Missing DWARF register mapping file {} for language {language_id}",
            dwarf_file.absolute_path()
        )));
    }
    let mut text = String::new();
    io::Read::read_to_string(&mut dwarf_file.get_input_stream()?, &mut text)?;
    read_mapping_from_str(&text, &|name| lang.get_register_by_name(name)).map_err(|e| {
        Msg::error("DWARFRegisterMappingsManager", &format!("Bad DWARF register mapping file {}", dwarf_file.absolute_path()));
        io_error(format!("Failed to read DWARF register mapping file {}: {e}", dwarf_file.absolute_path()))
    })
}

fn attributes(e: &BytesStart<'_>) -> io::Result<HashMap<String, String>> {
    let mut attrs = HashMap::new();
    for attr in e.attributes() {
        let attr = attr.map_err(|e| io_error(format!("Bad XML attribute: {e}")))?;
        let key = String::from_utf8_lossy(attr.key.as_ref()).to_string();
        let raw = String::from_utf8_lossy(&attr.value).to_string();
        let value = quick_xml::escape::unescape(&raw)
            .map_err(|e| io_error(format!("Bad XML attribute value: {e}")))?
            .to_string();
        attrs.insert(key, value);
    }
    Ok(attrs)
}

fn bounded_int(attrs: &HashMap<String, String>, name: &str, element: &str) -> io::Result<i32> {
    let text = attrs.get(name).ok_or_else(|| io_error(format!("Missing required attribute {name} on <{element}>")))?;
    text.trim().parse::<i32>().map_err(|e| io_error(format!("Failed to parse DWARF register mappings: {name}={text}: {e}")))
}

/// Creates the mappings from the text of a mapping file (`readMappingFrom`), resolving register
/// names with `lookup_register` (`lang.getRegister(name)`).
///
/// # Errors
/// Malformed XML, a missing required element or attribute, an unknown register, a duplicate
/// mapping, or no stack pointer specification.
pub fn read_mapping_from_str(
    xml: &str,
    lookup_register: &dyn Fn(&str) -> Option<RegisterRef>,
) -> io::Result<DWARFRegisterMappings> {
    let mut reader = Reader::from_str(xml);
    let mut depth = 0usize;
    let mut saw_register_mappings = false;
    let mut regmap: HashMap<i32, RegisterRef> = HashMap::new();
    let mut stack_pointer_index = -1;
    let mut cfa: Option<i32> = None;
    let mut stack_frame_register: Option<RegisterRef> = None;
    let mut stack_frame_register_offset = 0;
    let mut use_fps = false;
    let mut seen_call_frame_cfa = false;
    let mut seen_stack_frame = false;

    loop {
        let event = reader.read_event().map_err(|e| io_error(format!("Bad XML: {e}")))?;
        let (element, is_start, is_empty) = match &event {
            Event::Start(e) => (Some(e.clone().into_owned()), true, false),
            Event::Empty(e) => (Some(e.clone().into_owned()), false, true),
            _ => (None, false, false),
        };
        if let Some(e) = element {
            let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
            let attrs = attributes(&e)?;
            let level = depth + 1;
            match (level, name.as_str()) {
                (2, "register_mappings") => saw_register_mappings = true,
                (3, "register_mapping") => {
                    read_register_mapping(&attrs, lookup_register, &mut regmap, &mut stack_pointer_index)?;
                }
                (2, "call_frame_cfa") if !seen_call_frame_cfa => {
                    seen_call_frame_cfa = true;
                    cfa = Some(if attrs.contains_key("value") { bounded_int(&attrs, "value", "call_frame_cfa")? } else { 0 });
                }
                (2, "stack_frame") if !seen_stack_frame => {
                    seen_stack_frame = true;
                    let register_name = attrs.get("register").map(String::as_str).unwrap_or("");
                    if !register_name.is_empty() {
                        stack_frame_register = lookup_register(register_name);
                        if stack_frame_register.is_some() {
                            stack_frame_register_offset = bounded_int(&attrs, "offset", "stack_frame")?;
                        }
                    }
                }
                (2, "use_formal_parameter_storage") => use_fps = true,
                _ => {}
            }
            if is_start {
                depth += 1;
            }
            let _ = is_empty;
        } else if matches!(event, Event::End(_)) {
            depth = depth.saturating_sub(1);
        } else if matches!(event, Event::Eof) {
            break;
        }
    }

    if !saw_register_mappings {
        return Err(io_error("Missing required DWARF <register_mappings> element"));
    }
    if stack_pointer_index < 0 {
        return Err(io_error("Missing stackpointer specification in registermappings"));
    }
    Ok(DWARFRegisterMappings::new(
        regmap,
        cfa,
        stack_pointer_index,
        stack_frame_register,
        stack_frame_register_offset,
        use_fps,
    ))
}

/// `readMappingsElem`'s handling of one `<register_mapping>` element.
fn read_register_mapping(
    attrs: &HashMap<String, String>,
    lookup_register: &dyn Fn(&str) -> Option<RegisterRef>,
    regmap: &mut HashMap<i32, RegisterRef>,
    stack_pointer_index: &mut i32,
) -> io::Result<()> {
    let dwarf_reg_num = bounded_int(attrs, "dwarf", "register_mapping")?;
    if dwarf_reg_num < 0 {
        return Err(io_error(format!("DWARF register number out of range: {dwarf_reg_num}")));
    }
    let ghidra_reg_name = attrs
        .get("ghidra")
        .ok_or_else(|| io_error("Missing required attribute ghidra on <register_mapping>"))?;
    let stack_pointer = attrs.get("stackpointer").is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let auto_inc_count = match attrs.get("auto_count") {
        Some(_) => bounded_int(attrs, "auto_count", "register_mapping")?,
        None => -1,
    };

    if auto_inc_count > 0 {
        // ([a-zA-Z]+)([0-9]+)
        let split = ghidra_reg_name
            .char_indices()
            .find(|(_, c)| c.is_ascii_digit())
            .map(|(i, _)| i)
            .filter(|&i| i > 0)
            .filter(|&i| ghidra_reg_name[..i].chars().all(|c| c.is_ascii_alphabetic()))
            .filter(|&i| ghidra_reg_name[i..].chars().all(|c| c.is_ascii_digit()))
            .ok_or_else(|| io_error(format!("Unsupported register name for auto-increment: {ghidra_reg_name}")))?;
        let base_name = &ghidra_reg_name[..split];
        let base_num: i32 = ghidra_reg_name[split..]
            .parse()
            .map_err(|e| io_error(format!("Unsupported register name for auto-increment: {ghidra_reg_name}: {e}")))?;
        for auto_inc_num in 0..auto_inc_count {
            let reg_name = format!("{base_name}{}", base_num + auto_inc_num);
            let reg = lookup_register(&reg_name)
                .ok_or_else(|| io_error(format!("Unknown Ghidra auto-increment register: {reg_name}")))?;
            let actual = dwarf_reg_num + auto_inc_num;
            if regmap.contains_key(&actual) {
                return Err(io_error(format!("Duplicate mapping for DWARF register {actual}")));
            }
            regmap.insert(actual, reg);
        }
    } else {
        let reg = lookup_register(ghidra_reg_name)
            .ok_or_else(|| io_error(format!("Unknown Ghidra register: {ghidra_reg_name}")))?;
        if regmap.contains_key(&dwarf_reg_num) {
            return Err(io_error(format!("Duplicate mapping for DWARF register {dwarf_reg_num}")));
        }
        regmap.insert(dwarf_reg_num, reg);
        if stack_pointer {
            *stack_pointer_index = dwarf_reg_num;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::address::{AddressSpace, AddressSpaceType};
    use crate::program::model::lang::register::Register;

    fn register(name: &str, offset: i64) -> RegisterRef {
        let space = AddressSpace::new("register", 32, 1, AddressSpaceType::Register, 1);
        Register::new(name, name, space.address(offset), 8, false, 0)
    }

    fn lookup(name: &str) -> Option<RegisterRef> {
        const KNOWN: [&str; 8] = ["RAX", "RDX", "RSP", "RBP", "R8", "R9", "R10", "XMM0"];
        KNOWN.iter().position(|k| *k == name).map(|i| register(name, i as i64 * 8))
    }

    const X86_64_LIKE: &str = r#"<dwarf>
        <register_mappings>
            <register_mapping dwarf="0" ghidra="RAX"/>
            <register_mapping dwarf="1" ghidra="RDX"/>
            <register_mapping dwarf="7" ghidra="RSP" stackpointer="true"/>
            <register_mapping dwarf="8" ghidra="R8" auto_count="3"/>
        </register_mappings>
        <call_frame_cfa value="8"/>
        <stack_frame register="RBP" offset="-8"/>
        <use_formal_parameter_storage/>
    </dwarf>"#;

    #[test]
    fn a_mapping_file_is_read_into_register_cfa_stack_frame_and_flags() {
        let mappings = read_mapping_from_str(X86_64_LIKE, &lookup).unwrap();
        assert_eq!(mappings.ghidra_reg(0).unwrap().name(), "RAX");
        assert_eq!(mappings.ghidra_reg(8).unwrap().name(), "R8");
        assert_eq!(mappings.ghidra_reg(10).unwrap().name(), "R10");
        assert!(mappings.ghidra_reg(11).is_none());
        assert_eq!(mappings.dwarf_stack_pointer_reg_num(), 7);
        assert_eq!(mappings.stack_register().unwrap().name(), "RSP");
        assert!(mappings.has_static_cfa());
        assert_eq!(mappings.call_frame_cfa(), 8);
        assert_eq!(mappings.stack_frame_register().unwrap().name(), "RBP");
        assert_eq!(mappings.stack_frame_register_offset(), -8);
        assert!(mappings.is_use_formal_parameter_storage());
    }

    #[test]
    fn optional_elements_may_be_absent() {
        let xml = r#"<dwarf><register_mappings><register_mapping dwarf="7" ghidra="RSP" stackpointer="true"/></register_mappings></dwarf>"#;
        let mappings = read_mapping_from_str(xml, &lookup).unwrap();
        assert!(!mappings.has_static_cfa());
        assert!(mappings.stack_frame_register().is_none());
        assert!(!mappings.is_use_formal_parameter_storage());
    }

    #[test]
    fn bad_files_are_rejected() {
        let no_mappings = "<dwarf></dwarf>";
        assert!(read_mapping_from_str(no_mappings, &lookup).err().unwrap().to_string().contains("register_mappings"));
        let no_sp = r#"<dwarf><register_mappings><register_mapping dwarf="0" ghidra="RAX"/></register_mappings></dwarf>"#;
        assert!(read_mapping_from_str(no_sp, &lookup).err().unwrap().to_string().contains("stackpointer"));
        let unknown = r#"<dwarf><register_mappings><register_mapping dwarf="0" ghidra="NOPE" stackpointer="true"/></register_mappings></dwarf>"#;
        assert!(read_mapping_from_str(unknown, &lookup).err().unwrap().to_string().contains("Unknown Ghidra register: NOPE"));
        let duplicate = r#"<dwarf><register_mappings><register_mapping dwarf="0" ghidra="RAX" stackpointer="true"/><register_mapping dwarf="0" ghidra="RDX"/></register_mappings></dwarf>"#;
        assert!(read_mapping_from_str(duplicate, &lookup).err().unwrap().to_string().contains("Duplicate mapping"));
        let bad_auto = r#"<dwarf><register_mappings><register_mapping dwarf="0" ghidra="XMM" auto_count="2"/></register_mappings></dwarf>"#;
        assert!(read_mapping_from_str(bad_auto, &lookup).err().unwrap().to_string().contains("auto-increment"));
        let missing_reg = r#"<dwarf><register_mappings><register_mapping dwarf="0" ghidra="R10" auto_count="3"/></register_mappings></dwarf>"#;
        assert!(read_mapping_from_str(missing_reg, &lookup).err().unwrap().to_string().contains("R11"));
    }
}
