//! Chooses and parses the top-level object for a mangled symbol (`MDMangObjectParser`).

use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang::{MdMang, ProcessingMode};
use crate::demangler::md_parsable_item::*;

impl MdMang {
    /// `MDMangObjectParser.determineItemAndParse`: the standard pass, then the LLVM fallback.
    pub(crate) fn determine_item_and_parse(&mut self) -> MdResult<ItemId> {
        self.set_processing_mode(ProcessingMode::DefaultStandard);
        match self.object_parser_parse() {
            Ok(item) => Ok(item),
            Err(e1) => {
                self.reset_state();
                self.set_processing_mode(ProcessingMode::Llvm);
                match self.object_parser_parse() {
                    Ok(item) => Ok(item),
                    Err(e2) => Err(MdException::new(format!(
                        "Reason1: {}; Reason2: {}",
                        e1.message().trim(),
                        e2.message().trim()
                    ))),
                }
            }
        }
    }

    /// Runs `parse` on `item` inside its own back-reference context.
    fn parse_in_context(&mut self, item: ItemId) -> MdResult<ItemId> {
        self.push_context();
        self.parse(item)?;
        self.pop_context();
        Ok(item)
    }

    /// `MDMangObjectParser.parse`.
    fn object_parser_parse(&mut self) -> MdResult<ItemId> {
        if self.peek() == '.' && !self.mangled_tail(1).contains('.') {
            self.increment();
            let item = self.parse_data_type(false)?;
            return self.parse_in_context(item);
        }
        if self.peek() == '?' {
            if self.peek_at(1) == '@' {
                let item = self.new_object_cpp(true);
                return self.parse_in_context(item);
            }
            if self.peek_at(1) == '$' {
                let item = self.new_template_name_and_arguments();
                self.push_context();
                if self.parse(item).is_ok() {
                    self.pop_context();
                    if self.get_num_chars_remaining() == 0 {
                        return Ok(item);
                    }
                }
                self.reset_state();
            }
            let item = self.new_object_cpp(false);
            return self.parse_in_context(item);
        }
        if self.peek() == '_' && (self.peek_at(1) == '_' || (self.peek_at(1) >= 'A' && self.peek_at(1) <= 'Z')) {
            let item = self.parse_object_reserved_kind();
            return self.parse_in_context(item);
        }
        let item = self.new_object_c();
        self.parse_in_context(item)
    }

    /// `MDMangObjectParser.parseObjectReserved`.
    fn parse_object_reserved_kind(&mut self) -> ItemId {
        const PREFIXED: [(&str, ReservedKind); 12] = [
            ("__TI", ReservedKind::ThrowInfo),
            ("_TI", ReservedKind::ThrowInfo),
            ("__CTA", ReservedKind::CatchableTypeArray),
            ("__CT", ReservedKind::CatchableType),
            ("_CTA", ReservedKind::CatchableTypeArray),
            ("_CT", ReservedKind::CatchableType),
            ("__catch$", ReservedKind::Catch),
            ("__catchsym$", ReservedKind::CatchSym),
            ("__unwindfunclet$", ReservedKind::UnwindFunclet),
            ("__tryblocktable$", ReservedKind::TryBlockTable),
            ("__unwindtable$", ReservedKind::UnwindTable),
            ("__ehhandler$", ReservedKind::EhHandler),
        ];
        for (prefix, kind) in PREFIXED {
            if self.position_starts_with(prefix) {
                self.increment_by(prefix.chars().count());
                return self.new_object_reserved(kind);
            }
        }
        for prefix in ["__m2mep@", "__mep@", "__t2m@", "__unep@"] {
            if self.position_starts_with(prefix) {
                return self.new_object_reserved(ReservedKind::Bracket);
            }
        }
        self.new_object_reserved(ReservedKind::UnknownReserved)
    }
}
