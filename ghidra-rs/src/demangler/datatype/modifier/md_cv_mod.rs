//! The const/volatile/pointer-modifier descriptor (`MDCVMod`).

use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang::{
    append_string, insert_spaced_string, insert_string, MdMang,
};
use crate::demangler::md_parsable_item::*;

const POINTER: &str = "*";
const AMPERSAND: &str = "&";
const CARET: &str = "^";
const PERCENT: &str = "%";
const DOUBLE_AMPERSAND: &str = "&&";
const PTR64: &str = " __ptr64";
const UNALIGNED: &str = "__unaligned ";
const RESTRICT: &str = " __restrict";
const CONST: &str = "const ";
const VOLATILE: &str = "volatile ";
const LREF: &str = "& ";
const RREF: &str = "&& ";
const PREFIX_EMIT_CLAUSE_PIN_POINTER: &str = "cli::pin_ptr<";
const SUFFIX_EMIT_CLAUSE_PIN_POINTER: &str = ">";
const PREFIX_EMIT_CLAUSE_CLI_ARRAY: &str = "cli::array<";
const SUFFIX_EMIT_CLAUSE_CLI_ARRAY: &str = ">^";

impl MdMang {
    /// `new MDCVMod(dmang)`.
    pub(crate) fn new_cv_mod(&mut self) -> ItemId {
        self.alloc(
            "MDCVMod",
            0,
            Item::CvMod(CvMod {
                is_pointer64: false,
                is_unaligned: false,
                is_restricted: false,
                is_this_pointer_mod: false,
                is_lref: false,
                is_rref: false,
                is_const: false,
                is_volatile: false,
                is_function: false,
                is_based: false,
                is_member: false,
                is_data: false,
                found_managed_property: false,
                is_gc: false,
                is_pin_pointer: false,
                is_cli_property: false,
                is_cli_array: false,
                array_rank: 0,
                no_properties: false,
                no_cv: false,
                qual: None,
                this_pointer_cv_mod: None,
                based_type: None,
                prefix_list: Vec::new(),
                mod_type: CvModType::Plain,
            }),
        )
    }

    pub(crate) fn cv(&self, id: ItemId) -> &CvMod {
        match self.item_of(id) {
            Item::CvMod(c) => c,
            _ => panic!("MdMang: item {id:?} is not an MDCVMod"),
        }
    }

    pub(crate) fn cv_mut(&mut self, id: ItemId) -> &mut CvMod {
        match self.item_mut(id) {
            Item::CvMod(c) => c,
            _ => panic!("MdMang: item {id:?} is not an MDCVMod"),
        }
    }

    /// `MDCVMod.isFunctionPointerType`.
    pub(crate) fn cv_is_function_pointer_type(&self, id: ItemId) -> bool {
        let c = self.cv(id);
        c.is_function && c.mod_type == CvModType::Pointer
    }

    /// `MDCVMod.isFunctionReferenceType`.
    pub(crate) fn cv_is_function_reference_type(&self, id: ItemId) -> bool {
        let c = self.cv(id);
        c.is_function && c.mod_type == CvModType::Reference
    }

    /// `MDCVMod.getBasedName`.
    pub(crate) fn cv_based_name(&mut self, id: ItemId) -> Option<String> {
        let based = self.cv(id).based_type?;
        Some(self.to_string_of(based))
    }

    /// `MDCVMod.getMemberScope`.
    pub(crate) fn cv_member_scope(&mut self, id: ItemId) -> Option<String> {
        let qual = self.cv(id).qual?;
        Some(self.to_string_of(qual))
    }

    /// `MDCVMod.isBasedPtrBased`.
    pub(crate) fn cv_is_based_ptr_based(&self, id: ItemId) -> bool {
        let c = self.cv(id);
        c.is_based && c.based_type.map_or(false, |b| self.based_is_based_ptr_based(b))
    }

    /// `MDCVMod.checkInvalidSymbol`.
    fn cv_check_invalid_symbol(&self, id: ItemId) -> MdResult<()> {
        let c = self.cv(id);
        if c.is_function && (c.found_managed_property || !c.prefix_list.is_empty()) {
            return Err(MdException::new(
                "EFI and Managed Properies not permitted for function pointer/reference",
            ));
        }
        if c.is_function && c.mod_type == CvModType::Question {
            return Err(MdException::new("Function refType only permitted on pointer or reference"));
        }
        Ok(())
    }

    /// `MDCVMod.parseInternal`.
    pub(crate) fn parse_cv_mod(&mut self, id: ItemId) -> MdResult<()> {
        if !self.cv(id).no_properties {
            self.cv_parse_efghi(id)?;
            while self.cv_parse_managed_property(id)? && self.cv_parse_efghi(id)? {}
        }
        if !self.cv(id).no_cv {
            self.cv_parse_cv(id)?;
        }
        self.cv_check_invalid_symbol(id)
    }

    fn cv_parse_efghi(&mut self, id: ItemId) -> MdResult<bool> {
        let mut prefix_done = false;
        let mut found_one = false;
        while !prefix_done {
            match self.peek() {
                'E' => {
                    self.parse_info_push(0, "__ptr64");
                    self.increment();
                    let c = self.cv_mut(id);
                    c.is_pointer64 = true;
                    c.prefix_list.push(CvPrefix::Ptr64);
                    found_one = true;
                    self.parse_info_pop();
                }
                'F' => {
                    self.parse_info_push(0, "__unaligned");
                    self.increment();
                    let c = self.cv_mut(id);
                    c.is_unaligned = true;
                    c.prefix_list.push(CvPrefix::Unaligned);
                    found_one = true;
                    self.parse_info_pop();
                }
                'G' => {
                    if self.allow_cv_mod_lref_rref() {
                        if !self.cv(id).is_this_pointer_mod {
                            return Err(MdException::new("LRef only permitted on 'this' pointer"));
                        }
                        self.parse_info_push(0, "LRef");
                        self.increment();
                        self.cv_mut(id).is_lref = true;
                        found_one = true;
                        self.parse_info_pop();
                    } else {
                        prefix_done = true;
                    }
                }
                'H' => {
                    if self.allow_cv_mod_lref_rref() {
                        if !self.cv(id).is_this_pointer_mod {
                            return Err(MdException::new("RRef only permitted on 'this' pointer"));
                        }
                        self.parse_info_push(0, "RRef");
                        self.increment();
                        self.cv_mut(id).is_rref = true;
                        found_one = true;
                        self.parse_info_pop();
                    } else {
                        prefix_done = true;
                    }
                }
                'I' => {
                    self.parse_info_push(0, "__restricted");
                    self.increment();
                    let c = self.cv_mut(id);
                    c.is_restricted = true;
                    c.prefix_list.push(CvPrefix::Restrict);
                    found_one = true;
                    self.parse_info_pop();
                }
                _ => prefix_done = true,
            }
        }
        Ok(found_one)
    }

    fn cv_parse_managed_property(&mut self, id: ItemId) -> MdResult<bool> {
        if self.peek() != '$' {
            return Ok(false);
        }
        self.increment();
        let code = self.peek();
        match code {
            'A' => {
                self.increment();
                self.cv_mut(id).is_gc = true;
            }
            'B' => {
                self.increment();
                let mt = self.cv(id).mod_type;
                if mt != CvModType::Plain && mt != CvModType::Other {
                    self.cv_mut(id).is_pin_pointer = true;
                }
            }
            'C' => {
                self.increment();
                let c = self.cv_mut(id);
                c.is_cli_property = true;
                if c.mod_type == CvModType::Plain {
                    c.mod_type = CvModType::Pointer;
                }
            }
            '0'..='9' => {
                self.cv_mut(id).is_cli_array = true;
                self.increment();
                let mut rank = code as u32 - '0' as u32;
                let c2 = self.get_and_increment();
                rank = rank.wrapping_mul(16).wrapping_add(c2 as u32).wrapping_sub('0' as u32);
                self.cv_mut(id).array_rank = rank;
            }
            _ => return Err(MdException::new(format!("unknown managed property: {code}"))),
        }
        self.cv_mut(id).found_managed_property = true;
        Ok(true)
    }

    fn cv_parse_cv(&mut self, id: ItemId) -> MdResult<()> {
        let code = self.get_and_increment();
        {
            let c = self.cv_mut(id);
            match code {
                'A' => c.is_data = true,
                'B' | 'J' => {
                    c.is_data = true;
                    c.is_const = true;
                }
                'C' | 'G' | 'K' => {
                    c.is_data = true;
                    c.is_volatile = true;
                }
                'D' | 'H' | 'L' => {
                    c.is_data = true;
                    c.is_const = true;
                    c.is_volatile = true;
                }
                'M' => {
                    c.is_data = true;
                    c.is_based = true;
                }
                'N' => {
                    c.is_data = true;
                    c.is_const = true;
                    c.is_based = true;
                }
                'O' => {
                    c.is_data = true;
                    c.is_volatile = true;
                    c.is_based = true;
                }
                'P' => {
                    c.is_data = true;
                    c.is_const = true;
                    c.is_volatile = true;
                    c.is_based = true;
                }
                'Q' | 'U' | 'Y' => {
                    c.is_data = true;
                    c.is_member = true;
                }
                'R' | 'V' | 'Z' => {
                    c.is_data = true;
                    c.is_const = true;
                    c.is_member = true;
                }
                'S' | 'W' | '0' => {
                    c.is_data = true;
                    c.is_volatile = true;
                    c.is_member = true;
                }
                'T' | 'X' | '1' => {
                    c.is_data = true;
                    c.is_const = true;
                    c.is_volatile = true;
                    c.is_member = true;
                }
                '2' => {
                    c.is_data = true;
                    c.is_based = true;
                    c.is_member = true;
                }
                '3' => {
                    c.is_data = true;
                    c.is_const = true;
                    c.is_based = true;
                    c.is_member = true;
                }
                '4' => {
                    c.is_data = true;
                    c.is_volatile = true;
                    c.is_based = true;
                    c.is_member = true;
                }
                '5' => {
                    c.is_data = true;
                    c.is_const = true;
                    c.is_volatile = true;
                    c.is_based = true;
                    c.is_member = true;
                }
                '6' | '7' => c.is_function = true,
                '8' | '9' => {
                    c.is_function = true;
                    c.is_member = true;
                }
                '_' => c.is_function = true,
                MdMang::DONE => {}
                _ => return Err(MdException::new(format!("CV code not expected: {code}"))),
            }
        }
        if code == '_' {
            let code1 = self.get_and_increment();
            let c = self.cv_mut(id);
            match code1 {
                'A' | 'B' => c.is_based = true,
                'C' | 'D' => {
                    c.is_based = true;
                    c.is_member = true;
                }
                _ => return Err(MdException::new(format!("CV code not expected: _{code1}"))),
            }
        }
        if self.cv(id).is_member {
            let qual = self.new_qualified_name();
            self.parse(qual)?;
            self.cv_mut(id).qual = Some(qual);
            if self.cv(id).is_function {
                let this_mod = self.new_cv_mod();
                self.cv_mut(this_mod).is_this_pointer_mod = true;
                self.parse(this_mod)?;
                self.cv_mut(id).this_pointer_cv_mod = Some(this_mod);
            }
        }
        if self.cv(id).is_based {
            let based = self.new_based_attribute();
            self.parse(based)?;
            self.cv_mut(id).based_type = Some(based);
        }
        Ok(())
    }

    /// `MDCVMod.insertManagedPropertiesPrefix`.
    pub(crate) fn cv_mod_insert_managed_properties_prefix(&mut self, id: ItemId, sb: &mut String) {
        let c = self.cv(id);
        if c.is_cli_array {
            insert_string(sb, PREFIX_EMIT_CLAUSE_CLI_ARRAY);
        } else if c.is_pin_pointer {
            insert_string(sb, PREFIX_EMIT_CLAUSE_PIN_POINTER);
        }
    }

    /// `MDCVMod.insertManagedPropertiesSuffix`.
    pub(crate) fn cv_mod_insert_managed_properties_suffix(&mut self, id: ItemId, sb: &mut String) {
        let c = self.cv(id);
        if c.is_cli_array {
            let rank = c.array_rank;
            append_string(sb, " ");
            if rank > 1 {
                append_string(sb, ",");
                append_string(sb, &rank.to_string());
            }
            append_string(sb, SUFFIX_EMIT_CLAUSE_CLI_ARRAY);
        } else if c.is_pin_pointer {
            append_string(sb, SUFFIX_EMIT_CLAUSE_PIN_POINTER);
        }
    }

    /// `MDCVMod.insertManagedProperties`.
    pub(crate) fn cv_mod_insert_managed_properties(&mut self, id: ItemId, sb: &mut String) {
        let c = self.cv(id);
        if c.is_cli_array {
            let rank = c.array_rank;
            insert_string(sb, PREFIX_EMIT_CLAUSE_CLI_ARRAY);
            append_string(sb, " ");
            if rank > 1 {
                append_string(sb, ",");
                append_string(sb, &rank.to_string());
            }
            append_string(sb, SUFFIX_EMIT_CLAUSE_CLI_ARRAY);
        } else if c.is_pin_pointer {
            insert_string(sb, PREFIX_EMIT_CLAUSE_PIN_POINTER);
            append_string(sb, " ");
            append_string(sb, SUFFIX_EMIT_CLAUSE_PIN_POINTER);
        }
    }

    /// `MDCVMod.getModTypeAnnotation`.
    pub(crate) fn cv_mod_type_annotation(&self, id: ItemId) -> &'static str {
        let c = self.cv(id);
        match c.mod_type {
            CvModType::Pointer => {
                if c.is_cli_property {
                    PERCENT
                } else if c.is_gc {
                    CARET
                } else {
                    POINTER
                }
            }
            CvModType::Reference => {
                if c.is_cli_property || c.is_gc {
                    PERCENT
                } else {
                    AMPERSAND
                }
            }
            CvModType::RightReference => {
                if c.is_cli_property || c.is_gc {
                    PERCENT
                } else {
                    DOUBLE_AMPERSAND
                }
            }
            CvModType::Array => "",
            CvModType::Other | CvModType::Plain | CvModType::Question => {
                if c.is_cli_property {
                    PERCENT
                } else {
                    ""
                }
            }
        }
    }

    /// `MDCVMod.insert`.
    pub(crate) fn insert_cv_mod(&mut self, id: ItemId, sb: &mut String) {
        if self.cv(id).is_cli_array {
            return;
        }
        let mut mod_builder = String::new();
        self.cv_insert_gh(id, &mut mod_builder);
        self.cv_insert_prefix_ei(id, &mut mod_builder);
        let annotation = self.cv_mod_type_annotation(id);
        insert_spaced_string(&mut mod_builder, annotation);
        self.cv_insert_f(id, &mut mod_builder);
        self.cv_insert_cv(id, &mut mod_builder);
        insert_spaced_string(sb, &mod_builder);
    }

    fn cv_insert_f(&self, id: ItemId, sb: &mut String) {
        for p in &self.cv(id).prefix_list {
            if *p == CvPrefix::Unaligned {
                insert_spaced_string(sb, UNALIGNED);
            }
        }
    }

    fn cv_insert_gh(&self, id: ItemId, sb: &mut String) {
        let c = self.cv(id);
        if c.is_rref {
            insert_string(sb, RREF);
        }
        if c.is_lref {
            insert_string(sb, LREF);
        }
    }

    fn cv_insert_prefix_ei(&self, id: ItemId, sb: &mut String) {
        let mut ei = String::new();
        for p in self.cv(id).prefix_list.iter().rev() {
            match p {
                CvPrefix::Ptr64 => insert_spaced_string(&mut ei, PTR64),
                CvPrefix::Restrict => insert_spaced_string(&mut ei, RESTRICT),
                CvPrefix::Unaligned => {}
            }
        }
        insert_string(sb, &ei);
    }

    fn cv_insert_cv(&mut self, id: ItemId, sb: &mut String) {
        let (is_member, qual, mod_type, is_based, based, is_volatile, is_const) = {
            let c = self.cv(id);
            (c.is_member, c.qual, c.mod_type, c.is_based, c.based_type, c.is_volatile, c.is_const)
        };
        if is_member {
            if let Some(q) = qual {
                if mod_type != CvModType::Plain {
                    let mut qual_builder = String::new();
                    self.insert(q, &mut qual_builder);
                    if !qual_builder.is_empty() {
                        qual_builder.push_str("::");
                        insert_string(sb, &qual_builder);
                    }
                }
            }
        }
        if is_based {
            if let Some(b) = based {
                self.insert(b, sb);
                if self.based_is_based_ptr_based(b) {
                    return;
                }
            }
        }
        if is_volatile {
            insert_spaced_string(sb, VOLATILE);
        }
        if is_const {
            insert_spaced_string(sb, CONST);
        }
    }
}
