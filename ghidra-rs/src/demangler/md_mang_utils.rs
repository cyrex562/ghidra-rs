//! Utility operations for `MDMang` users (and perhaps internal).
//!
//! Mirrors `mdemangler.MDMangUtils`: a Java class with a private constructor and only `static`
//! members, which rule R7 of `scripts/shape_rules.py` ports as a plain module. There is therefore
//! no type of that name; the helpers that need the parsed item tree are `impl MdMang` methods
//! over the item arena ([`crate::demangler::md_parsable_item`]), and the rest are free functions.

use std::sync::OnceLock;

use regex::Regex;

use crate::app::util::symbol_path::{parse_symbol_path, SymbolPath, SymbolPathNode};
use crate::demangler::md_mang::MdMang;
use crate::demangler::md_parsable_item::*;

const ANONYMOUS_NAMESPACE_MANGLED: &str = "`anonymous-namespace'";
const ANONYMOUS_NAMESPACE: &str = "`anonymous namespace'";

// @formatter:off
const SEARCH_LIST: [&str; 27] = [
    "<class ", "<struct ", "<union ", "<coclass ", "<cointerface ", "<enum ",
    "(class ", "(struct ", "(union ", "(coclass ", "(cointerface ", "(enum ",
    "`class ", "`struct ", "`union ", "`coclass ", "`cointerface ", "`enum ",
    ",class ", ",struct ", ",union ", ",coclass ", ",cointerface ", ",enum ",
    " __ptr64", "__unaligned ", " __restrict", // purposeful trailing space on "__unaligned "
];

// The third row starts with "," (not "`") in the 12.2 source; ported as written.
const REPLACEMENT_LIST: [&str; 27] = [
    "<", "<", "<", "<", "<", "<",
    "(", "(", "(", "(", "(", "(",
    ",", "`", "`", "`", "`", "`",
    ",", ",", ",", ",", ",", ",",
    "", "", "",
];
// @formatter:on

impl MdMang {
    /// Returns the [`SymbolPath`] for the demangled item.
    ///
    /// Mirrors `getSymbolPath(MDParsableItem)`.
    pub fn get_symbol_path(&mut self, item: ItemId) -> Option<Box<dyn SymbolPath>> {
        self.symbol_path(item, false)
    }

    /// Returns a more simple [`SymbolPath`] for the demangled item. Any embedded object found at
    /// the main namespace level will have its namespace components retrieved and inserted
    /// appropriately in the main `SymbolPath` namespace. However, embedded objects that are more
    /// deeply placed (such as when used for a template argument) don't and shouldn't take part in
    /// this simplification.
    ///
    /// Mirrors `getSimpleSymbolPath(MDParsableItem)`.
    pub fn get_simple_symbol_path(&mut self, item: ItemId) -> Option<Box<dyn SymbolPath>> {
        self.symbol_path(item, true)
    }

    /// Mirrors the private `getSymbolPath(MDParsableItem, boolean)`.
    fn symbol_path(&mut self, item: ItemId, simple: bool) -> Option<Box<dyn SymbolPath>> {
        let mut parts = Vec::new();
        self.recurse_namespace(&mut parts, item, simple);
        create_symbol_path(&parts)
    }

    /// Mirrors `getReferencedType`: follows `MDModifierType` references down to the first
    /// non-modifier item (`None` where the Java code reaches `null`).
    fn get_referenced_type(&self, item: Option<ItemId>) -> Option<ItemId> {
        let mut current = item?;
        loop {
            match self.item_of(current) {
                Item::Data(DataType { kind: DataKind::Modifier(m), .. }) => current = m.ref_type?,
                _ => return Some(current),
            }
        }
    }

    /// Mirrors the private `recurseNamespace(List<String>, MDParsableItem, boolean)`.
    fn recurse_namespace(&mut self, parts: &mut Vec<String>, item: ItemId, recurse_nested: bool) {
        let item = match self.get_referenced_type(Some(item)) {
            Some(i) => i,
            None => return,
        };
        let (name, qualification) = match self.item_of(item) {
            Item::Data(DataType { kind: DataKind::Complex(c), .. }) => {
                let qual_name = c.qualified_name;
                let (_, qualification) = self.qualified_name_parts(qual_name);
                (self.qualified_name_get_name(qual_name), qualification)
            }
            Item::ObjectCpp(_) => {
                let embedded = self.object_cpp_embedded_object(item);
                let name = self.object_cpp_name(embedded);
                match self.object_cpp_qualification(embedded) {
                    Some(q) => (name, q),
                    None => return,
                }
            }
            _ => return,
        };
        let mut my_parts: Vec<String> = Vec::new();
        for qual in self.qualification_quals(qualification) {
            let q = self.qualifier(qual).clone();
            if let (Some(nested_name), true) = (q.name_nested, recurse_nested) {
                if let Some(nested_obj) = self.nested_name_object(nested_name) {
                    let mut nested_parts = Vec::new();
                    self.recurse_namespace(&mut nested_parts, nested_obj, recurse_nested);
                    nested_parts.extend(my_parts);
                    my_parts = nested_parts;
                }
            } else if q.name_anonymous.is_some() {
                let anon = self.qualifier_anonymous_name(qual);
                my_parts.insert(0, create_standard_anonymous_namespace_node(&anon));
            } else {
                let text = self.to_string_of(qual);
                my_parts.insert(0, strip_tags(&text));
            }
        }
        my_parts.push(strip_tags(&name));
        parts.extend(my_parts);
    }

    /// Mirrors the public static `consolidateSymbolPath(MDParsableItem, String, boolean)`.
    pub fn consolidate_symbol_path(
        &mut self,
        item: ItemId,
        regular_path_name: &str,
        simple: bool,
    ) -> Option<Box<dyn SymbolPath>> {
        let mut demangled_parts = Vec::new();
        // When simple is true, we need to recurse the nested hierarchy to pull the names up to
        // the main namespace level, so we set recurse = true.
        self.recurse_namespace(&mut demangled_parts, item, simple);
        consolidate_parts(demangled_parts, regular_path_name)
    }
}

/// Mirrors `StringUtils.replaceEach`: one left-to-right pass in which, at each step, the search
/// string that occurs earliest (the first of equals, in list order) is replaced and scanning
/// resumes after it.
fn replace_each(text: &str, search: &[&str], replacement: &[&str]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pos = 0;
    while pos <= text.len() {
        let mut best: Option<(usize, usize)> = None; // (index, search position)
        for (i, s) in search.iter().enumerate() {
            if s.is_empty() {
                continue;
            }
            if let Some(found) = text[pos..].find(s) {
                let idx = pos + found;
                if best.map_or(true, |(b, _)| idx < b) {
                    best = Some((idx, i));
                }
            }
        }
        match best {
            None => break,
            Some((idx, i)) => {
                out.push_str(&text[pos..idx]);
                out.push_str(replacement[i]);
                pos = idx + search[i].len();
            }
        }
    }
    out.push_str(&text[pos.min(text.len())..]);
    out
}

/// Mirrors the private `stripTags(String)`.
pub(crate) fn strip_tags(input: &str) -> String {
    replace_each(input, &SEARCH_LIST, &REPLACEMENT_LIST)
}

/// Mirrors the private `createSymbolPath(List<String>)`.
fn create_symbol_path(parts: &[String]) -> Option<Box<dyn SymbolPath>> {
    if parts.is_empty() {
        return None;
    }
    SymbolPathNode::from_names(parts.to_vec()).ok().map(|node| Box::new(node) as Box<dyn SymbolPath>)
}

/// Mirrors `createStandardAnonymousNamespaceNode(String)`.
///
/// Note that we are converting to upper case and doing zero padding to 8 hex digits. Unlike the
/// original, which throws `NumberFormatException` on a malformed hex suffix, this returns the
/// input unchanged.
pub fn create_standard_anonymous_namespace_node(anon: &str) -> String {
    let stripped = if let Some(rest) = anon.strip_prefix("A0x") {
        rest
    } else if let Some(rest) = anon.strip_prefix('`') {
        rest
    } else {
        return anon.to_string();
    };
    match u64::from_str_radix(stripped, 16) {
        Ok(num) => format!("_anon_{num:08X}"),
        Err(_) => anon.to_string(),
    }
}

/// Mirrors `createStandardLocalNamespaceNode(String)`.
pub fn create_standard_local_namespace_node(local_number: &str) -> String {
    format!("__l{local_number}")
}

/// The path-merging half of `consolidateSymbolPath`, applied to the already-recovered demangled
/// parts.
pub(crate) fn consolidate_parts(
    demangled_parts: Vec<String>,
    regular_path_name: &str,
) -> Option<Box<dyn SymbolPath>> {
    if regular_path_name.is_empty() {
        return create_symbol_path(&demangled_parts);
    }
    let regular_parts = parse_symbol_path(regular_path_name).unwrap_or_default();

    let m = demangled_parts.len().min(regular_parts.len());

    let mut parts: Vec<String> = Vec::new();
    for i in 1..=m {
        let ni = demangled_parts.len() - i;
        // Prefer the mangled part, but could get more sophisticated and decide to use regular
        // parts too.
        parts.insert(0, demangled_parts[ni].clone());
    }
    for i in (m + 1)..=regular_parts.len() {
        let ri = regular_parts.len() - i;
        let r = &regular_parts[ri];
        if r == ANONYMOUS_NAMESPACE_MANGLED {
            parts.insert(0, ANONYMOUS_NAMESPACE.to_string());
        } else {
            parts.insert(0, r.clone());
        }
    }
    for i in (m + 1)..=demangled_parts.len() {
        let ni = demangled_parts.len() - i;
        parts.insert(0, demangled_parts[ni].clone());
    }

    create_symbol_path(&parts)
}

fn local_ns_pattern() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^__l([0-9]+)$").unwrap())
}

fn embedded_local_ns_pattern() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"::__l([0-9]+)::").unwrap())
}

fn demangled_local_ns_pattern() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^`([0-9]+)'$").unwrap())
}

fn demangled_embedded_local_ns_pattern() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"::`([0-9]+)'::").unwrap())
}

/// Mirrors the public static `standarizeSymbolPathTicks(SymbolPath)`.
pub fn standardize_symbol_path_ticks(symbol_path: &dyn SymbolPath) -> Box<dyn SymbolPath> {
    let parts: Vec<String> =
        symbol_path.as_list().iter().map(|part| standardize_ticks_part(part)).collect();
    Box::new(SymbolPathNode::from_names(parts).expect("SymbolPath::as_list is never empty"))
}

fn standardize_ticks_part(part: &str) -> String {
    // The original's `Strings.CS.replace(part, ...)` result is discarded (a no-op), so no
    // replacement of the anonymous-namespace spelling happens here either.
    if let Some(caps) = local_ns_pattern().captures(part) {
        return format!("`{}'", &caps[1]);
    }
    embedded_local_ns_pattern().replace_all(part, "::`$1'::").into_owned()
}

/// Mirrors the public static `standarizeSymbolPathUnderscores(SymbolPath)`.
pub fn standardize_symbol_path_underscores(symbol_path: &dyn SymbolPath) -> Box<dyn SymbolPath> {
    let parts: Vec<String> =
        symbol_path.as_list().iter().map(|part| standardize_underscores_part(part)).collect();
    Box::new(SymbolPathNode::from_names(parts).expect("SymbolPath::as_list is never empty"))
}

fn standardize_underscores_part(part: &str) -> String {
    if let Some(caps) = demangled_local_ns_pattern().captures(part) {
        return format!("__l{}", &caps[1]);
    }
    demangled_embedded_local_ns_pattern().replace_all(part, "::__l$1::").into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_standard_anonymous_namespace_node_zero_pads_and_upper_cases() {
        assert_eq!(create_standard_anonymous_namespace_node("A0xdeadbeef"), "_anon_DEADBEEF");
        assert_eq!(create_standard_anonymous_namespace_node("`a"), "_anon_0000000A");
        assert_eq!(create_standard_anonymous_namespace_node("unrecognized"), "unrecognized");
    }

    #[test]
    fn create_standard_local_namespace_node_formats_with_prefix() {
        assert_eq!(create_standard_local_namespace_node("2"), "__l2");
    }

    #[test]
    fn standardize_symbol_path_ticks_converts_local_namespace_form() {
        let path = SymbolPathNode::from_names(vec!["Outer".to_string(), "__l2".to_string()]).unwrap();
        assert_eq!(standardize_symbol_path_ticks(&path).path(), "Outer::`2'");
    }

    #[test]
    fn standardize_symbol_path_underscores_converts_tick_form() {
        let path = SymbolPathNode::from_names(vec!["Outer".to_string(), "`2'".to_string()]).unwrap();
        assert_eq!(standardize_symbol_path_underscores(&path).path(), "Outer::__l2");
    }

    #[test]
    fn standardize_embedded_forms() {
        let path = SymbolPathNode::from_names(vec!["a::__l3::b".to_string()]).unwrap();
        assert_eq!(standardize_symbol_path_ticks(&path).path(), "a::`3'::b");
        let path = SymbolPathNode::from_names(vec!["a::`3'::b".to_string()]).unwrap();
        assert_eq!(standardize_symbol_path_underscores(&path).path(), "a::__l3::b");
    }

    #[test]
    fn strip_tags_collapses_class_struct_and_calling_convention_tags() {
        assert_eq!(strip_tags("Foo<class Bar>"), "Foo<Bar>");
        assert_eq!(strip_tags("Foo(struct Bar)"), "Foo(Bar)");
        assert_eq!(strip_tags("int * __ptr64"), "int *");
        assert_eq!(strip_tags("a,enum B"), "a,B");
    }

    #[test]
    fn strip_tags_is_a_single_pass_like_replace_each() {
        // A sequential replace would turn "<struct X" into "<X" after the first replacement.
        assert_eq!(strip_tags("<class struct X"), "<struct X");
    }

    #[test]
    fn strip_tags_backtick_class_replacement_is_a_comma_in_12_2() {
        assert_eq!(strip_tags("`class A"), ",A");
        assert_eq!(strip_tags("`struct A"), "`A");
    }

    #[test]
    fn consolidate_prefers_demangled_parts_and_falls_back_to_regular() {
        let c = consolidate_parts(vec!["Bar".into(), "MyClass".into()], "Outer::Bar::MyClass").unwrap();
        assert_eq!(c.path(), "Outer::Bar::MyClass");
    }

    #[test]
    fn consolidate_uses_demangled_when_regular_path_is_empty() {
        let c = consolidate_parts(vec!["Bar".into(), "MyClass".into()], "").unwrap();
        assert_eq!(c.path(), "Bar::MyClass");
    }

    #[test]
    fn consolidate_rewrites_the_mangled_anonymous_namespace_spelling() {
        let c = consolidate_parts(vec!["MyClass".into()], "`anonymous-namespace'::MyClass").unwrap();
        assert_eq!(c.path(), "`anonymous namespace'::MyClass");
    }

    #[test]
    fn consolidate_of_nothing_is_none() {
        assert!(consolidate_parts(Vec::new(), "").is_none());
    }
}
