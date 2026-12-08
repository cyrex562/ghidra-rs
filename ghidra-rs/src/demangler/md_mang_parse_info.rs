//! State of the parse-information demangler.
//!
//! Mirrors the fields and helpers of `mdemangler.MDMangParseInfo`, a subclass of `MDMang` that
//! records, for every parsed item, where in the mangled string it began and ended, and renders
//! the result as an indented outline next to the mangled characters. It is the
//! [`crate::demangler::md_mang::Variant::ParseInfo`] variant of
//! [`crate::demangler::md_mang::MdMang`]; the `parseInfoPush`/`parseInfoPop` hooks call into this
//! state.

#[derive(Debug, Clone)]
struct ParseInfo {
    start_index: i64,
    item_depth: usize,
    item_name: String,
}

/// Mirrors the private fields of `MDMangParseInfo`.
#[derive(Debug, Clone, Default)]
pub struct ParseInfoState {
    info_stack: Vec<ParseInfo>,
    info_list: Vec<ParseInfo>,
    parse_info_mangled_index: i64,
    parse_info_builder: String,
}

const TAB0: &str = "       ";
const TAB1A: &str = "|  ";
const TAB1B: &str = "|";
const TAB2: &str = "+--";
const EOL: &str = "\n";

impl ParseInfoState {
    /// Mirrors `MDMangParseInfo.resetState()`.
    pub fn reset(&mut self) {
        self.info_stack.clear();
        self.info_list.clear();
        self.parse_info_mangled_index = 0;
        self.parse_info_builder.clear();
    }

    /// Mirrors `parseInfoPush`.
    pub fn push(&mut self, mangled: &[char], iter_index: usize, start_index_offset: usize, name: &str) {
        let info = ParseInfo {
            start_index: iter_index as i64 - start_index_offset as i64,
            item_depth: self.info_stack.len(),
            item_name: name.to_string(),
        };
        self.info_stack.push(info.clone());
        self.info_list.push(info);
        let mut builder = std::mem::take(&mut self.parse_info_builder);
        self.parse_info_mangled_index = self.do_parse_info_single(
            mangled,
            &mut builder,
            self.parse_info_mangled_index,
            self.info_list.len() - 1,
        );
        self.parse_info_builder = builder;
    }

    /// Mirrors `parseInfoPop`.
    pub fn pop(&mut self, mangled: &[char], iter_index: usize) {
        let last_start = self.info_list.last().map(|i| i.start_index).unwrap_or(0);
        let index = (iter_index as i64 - 1).max(last_start);
        let old = match self.info_stack.pop() {
            Some(old) => old,
            None => return,
        };
        let info = ParseInfo {
            start_index: index,
            item_depth: self.info_stack.len(),
            item_name: format!("{} -- END", old.item_name),
        };
        self.info_list.push(info);
        let mut builder = std::mem::take(&mut self.parse_info_builder);
        self.parse_info_mangled_index = self.do_parse_info_single(
            mangled,
            &mut builder,
            self.parse_info_mangled_index,
            self.info_list.len() - 1,
        );
        self.parse_info_builder = builder;
    }

    /// Mirrors `getParseInfoIncremental()`.
    pub fn get_parse_info_incremental(&self) -> String {
        self.parse_info_builder.clone()
    }

    fn output_mangled_char_and_info(
        mangled: &[char],
        builder: &mut String,
        index: i64,
        mut depth: usize,
        item_name: Option<&str>,
    ) {
        if index >= 0 {
            if (index as usize) < mangled.len() {
                builder.push_str(&format!("{:04} {} ", index, mangled[index as usize]));
            } else {
                builder.push_str(&format!("{:04}   ", index));
            }
        } else {
            builder.push_str(TAB0);
        }
        match item_name {
            None => {
                while depth > 0 {
                    builder.push_str(TAB1A);
                    depth -= 1;
                }
                builder.push_str(TAB1B);
            }
            Some(name) => {
                while depth > 0 {
                    builder.push_str(TAB2);
                    depth -= 1;
                }
                builder.push_str(name);
            }
        }
        builder.push_str(EOL);
    }

    /// Mirrors `getParseInfo()`.
    pub fn get_parse_info(&self, mangled: &[char]) -> String {
        let mut builder = String::new();
        let mut local = 0i64;
        let mut info_index = 0usize;
        while info_index < self.info_list.len() {
            local = self.do_parse_info_single(mangled, &mut builder, local, info_index);
            info_index += 1;
        }
        builder
    }

    /// Mirrors `doParseInfoSingle`.
    pub fn do_parse_info_single(
        &self,
        mangled: &[char],
        builder: &mut String,
        mut arg: i64,
        info_index: usize,
    ) -> i64 {
        let cur = &self.info_list[info_index];
        while arg < cur.start_index {
            if info_index == 0 || arg > self.info_list[info_index - 1].start_index {
                Self::output_mangled_char_and_info(mangled, builder, arg, cur.item_depth, None);
            }
            arg += 1;
        }
        if arg >= cur.start_index {
            if info_index == 0 || cur.start_index != self.info_list[info_index - 1].start_index {
                Self::output_mangled_char_and_info(
                    mangled,
                    builder,
                    cur.start_index,
                    cur.item_depth,
                    Some(&cur.item_name),
                );
            } else {
                Self::output_mangled_char_and_info(mangled, builder, -1, cur.item_depth, Some(&cur.item_name));
            }
        }
        arg
    }
}
