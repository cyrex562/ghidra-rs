//! State of the genericizing demangler.
//!
//! Mirrors the fields and helpers of `mdemangler.MDMangGenericize`, a subclass of `MDMang` that
//! records the characters it consumes into a "generic symbol", replacing every fragment name by a
//! unique `nameN` token. The class is the [`crate::demangler::md_mang::Variant::Genericize`]
//! variant of [`crate::demangler::md_mang::MdMang`]; the overridden hooks
//! (`getAndIncrement`/`increment`/`parseFragmentName`/`demangle`) live in `md_mang.rs` and
//! `naming/md_fragment_name.rs` and call into this state.

use std::collections::HashMap;

/// Mirrors the private fields of `MDMangGenericize`.
#[derive(Debug, Clone)]
pub struct GenericizeState {
    generic: String,
    unique_count: i32,
    next_unique: String,
    unique_fragments: HashMap<String, String>,
}

impl Default for GenericizeState {
    fn default() -> Self {
        let mut s = Self {
            generic: String::new(),
            unique_count: -1,
            next_unique: String::new(),
            unique_fragments: HashMap::new(),
        };
        s.reset();
        s
    }
}

impl GenericizeState {
    /// Mirrors `MDMangGenericize.resetState()`.
    pub fn reset(&mut self) {
        self.generic = String::new();
        self.unique_count = -1;
        self.next_unique = self.next_unique_name();
        self.unique_fragments = HashMap::new();
    }

    fn next_unique_name(&mut self) -> String {
        self.unique_count += 1;
        format!("name{}", self.unique_count)
    }

    /// Records a consumed character.
    pub fn append_char(&mut self, c: char) {
        self.generic.push(c);
    }

    /// Records a string (the unparsed remainder).
    pub fn append_str(&mut self, s: &str) {
        self.generic.push_str(s);
    }

    /// Mirrors `createAndAppendGenericFragment`.
    pub fn create_and_append_generic_fragment(&mut self, fragment: &str) {
        if fragment.is_empty() {
            return;
        }
        if fragment.starts_with('A') {
            self.next_unique = format!("A{}", self.next_unique);
        }
        let unique = match self.unique_fragments.get(fragment) {
            Some(existing) => existing.clone(),
            None => {
                let chosen = self.next_unique.clone();
                self.unique_fragments.insert(fragment.to_string(), chosen.clone());
                self.next_unique = self.next_unique_name();
                chosen
            }
        };
        self.generic.push_str(&unique);
    }

    /// Mirrors `getGenericSymbol()`.
    pub fn generic_symbol(&self) -> String {
        self.generic.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_names_are_assigned_per_distinct_fragment() {
        let mut g = GenericizeState::default();
        g.create_and_append_generic_fragment("foo");
        g.create_and_append_generic_fragment("bar");
        g.create_and_append_generic_fragment("foo");
        assert_eq!(g.generic_symbol(), "name0name1name0");
    }

    #[test]
    fn fragments_starting_with_a_get_an_a_prefix() {
        let mut g = GenericizeState::default();
        g.create_and_append_generic_fragment("Abc");
        assert_eq!(g.generic_symbol(), "Aname0");
        g.create_and_append_generic_fragment("x");
        assert_eq!(g.generic_symbol(), "Aname0name1");
    }

    #[test]
    fn empty_fragment_is_ignored() {
        let mut g = GenericizeState::default();
        g.create_and_append_generic_fragment("");
        assert_eq!(g.generic_symbol(), "");
    }
}
