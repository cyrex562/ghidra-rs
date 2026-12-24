//! Port of `ghidra.app.decompiler.ClangMarkup`.
//!
//! The decompiler's `<function>` markup (the stream [`EmitMarkup`](crate::decompiler::core::print::EmitMarkup)
//! writes) decoded into a tree of [`ClangTokenGroup`]s and tokens.
//!
//! Java's `buildClangTree` also hands the `HighFunction` to the `ClangFunction` it makes for a
//! `function` root. The in-process decompiler has no `HighFunction` object (its results carry
//! [`HighFunctionResults`](crate::app::decompiler::HighFunctionResults) instead, see
//! `decompile_results.rs`), and the tree needs it for nothing but
//! `ClangFunction.getHighFunction()`, so the root is a plain [`ClangTokenGroup`] whichever element
//! it was written as. The op and variable references of the tokens are resolved through
//! [`ClangPcodeRefs`](crate::app::decompiler::clang_token::ClangPcodeRefs).

use crate::app::decompiler::clang_token::ClangPcodeRefs;
use crate::app::decompiler::clang_token_group::ClangTokenGroup;
use crate::program::model::pcode::{Decoder, DecoderException};

/// Placeholder for the CLANG markup identifiers in Java (`ClangMarkup` is an abstract class with one
/// static method).
pub struct ClangMarkup;

impl ClangMarkup {
    /// Decode the document the decoder is at into a token tree. Port of
    /// `ClangMarkup.buildClangTree(Decoder, HighFunction)`.
    ///
    /// # Errors
    /// The stream is not markup: an element is missing or is not a token or group element.
    pub fn build_clang_tree(
        decoder: &dyn Decoder,
        pfactory: &dyn ClangPcodeRefs,
    ) -> Result<ClangTokenGroup, DecoderException> {
        let el = decoder.open_element().map_err(|e| DecoderException::with_cause("failed to open the markup", e))?;
        let mut docroot = ClangTokenGroup::new(None);
        docroot.decode(decoder, pfactory)?;
        decoder
            .close_element(el)
            .map_err(|e| DecoderException::with_cause("failed to close the markup", e))?;
        Ok(docroot)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use super::*;
    use crate::app::decompiler::clang_node::ClangNode as _;
    use crate::app::decompiler::clang_token::{
        ClangPcodeRefs, ClangToken, ClangTokenBase, ClangTokenKind, COMMENT_COLOR, DEFAULT_COLOR, KEYWORD_COLOR, VARIABLE_COLOR,
    };
    use crate::decompiler::core::print::emit::{Emit, SpaceTag, SyntaxHighlight};
    use crate::decompiler::core::print::EmitMarkup;
    use crate::program::model::address::{Address, AddressSpace, AddressSpaceType, DefaultAddressFactory};
    use crate::program::model::pcode::{OpCode, PackedDecode, PcodeOp, SequenceNumber, Varnode};

    struct Refs {
        ops: HashMap<i32, PcodeOp>,
        varnodes: HashMap<i32, Varnode>,
    }

    impl ClangPcodeRefs for Refs {
        fn get_ref(&self, refid: i32) -> Option<Varnode> {
            self.varnodes.get(&refid).cloned()
        }
        fn get_op_ref(&self, refid: i32) -> Option<PcodeOp> {
            self.ops.get(&refid).cloned()
        }
    }

    fn ram() -> Arc<AddressSpace> {
        AddressSpace::new("ram", 64, 1, AddressSpaceType::Ram, 2)
    }

    /// The tree of the markup `write` emits, with `refs`.
    fn tree(write: impl FnOnce(&mut EmitMarkup), refs: &Refs) -> ClangTokenGroup {
        let mut emit = EmitMarkup::new();
        write(&mut emit);
        let bytes = emit.finish().unwrap();
        let factory = Arc::new(DefaultAddressFactory::new(vec![ram()]));
        ClangMarkup::build_clang_tree(&PackedDecode::new(factory, bytes), refs).unwrap()
    }

    fn leaves(group: &ClangTokenGroup) -> Vec<&ClangTokenBase> {
        let mut nodes = Vec::new();
        group.flatten(&mut nodes);
        nodes.into_iter().map(|n| n.as_any().downcast_ref::<ClangTokenBase>().expect("a token")).collect()
    }

    fn op(opcode: OpCode, at: u64, inputs: Vec<Varnode>) -> PcodeOp {
        PcodeOp::new(opcode, SequenceNumber::new(ram().address(at as i64), 0), inputs, None)
    }

    #[test]
    fn a_call_gives_a_function_name_token_that_knows_its_callee() {
        let callee = ram().address(0x401000);
        let refs = Refs {
            ops: HashMap::from([(7, op(OpCode::Call, 0x400100, vec![Varnode::new(callee.clone(), 1)]))]),
            varnodes: HashMap::new(),
        };
        let root = tree(
            |e| {
                let f = e.begin_function();
                e.tag_func_name("helper", SyntaxHighlight::FuncName, Some(7));
                e.print("(", SyntaxHighlight::NoColor);
                e.print(")", SyntaxHighlight::NoColor);
                e.end_function(f);
            },
            &refs,
        );
        let tokens = leaves(&root);
        assert_eq!(tokens.len(), 3);
        let name = tokens[0];
        assert_eq!(name.kind(), ClangTokenKind::FuncName);
        assert_eq!(name.get_text(), "helper");
        assert_eq!(name.callee_entry(), Some(callee));
        assert_eq!(name.get_min_address(), Some(ram().address(0x400100)), "the address of the call");
        assert_eq!(tokens[1].callee_entry(), None);
        assert_eq!(tokens[1].get_min_address(), None);
        assert_eq!(root.get_min_address(), Some(ram().address(0x400100)), "the group takes its token's address");
    }

    #[test]
    fn an_indirect_call_has_no_callee_entry() {
        let refs = Refs { ops: HashMap::from([(1, op(OpCode::CallInd, 0x400100, vec![]))]), varnodes: HashMap::new() };
        let root = tree(
            |e| {
                let f = e.begin_function();
                e.tag_func_name("fp", SyntaxHighlight::FuncName, Some(1));
                e.end_function(f);
            },
            &refs,
        );
        let tokens = leaves(&root);
        assert_eq!(tokens[0].callee_entry(), None);
        assert!(tokens[0].get_pcode_op().is_some());
    }

    #[test]
    fn a_local_variable_token_has_the_variable_syntax_type_and_its_op_address() {
        let refs = Refs {
            ops: HashMap::from([(3, op(OpCode::Copy, 0x400200, vec![]))]),
            varnodes: HashMap::from([(9, Varnode::new(ram().address(0x600000), 4))]),
        };
        let root = tree(
            |e| {
                let f = e.begin_function();
                e.tag_variable("local_c", SyntaxHighlight::Var, Some(9), Some(3));
                e.tag_variable("other", SyntaxHighlight::Var, None, None);
                e.end_function(f);
            },
            &refs,
        );
        let tokens = leaves(&root);
        assert_eq!(tokens[0].kind(), ClangTokenKind::Variable);
        assert_eq!(tokens[0].get_syntax_type(), VARIABLE_COLOR);
        assert!(tokens[0].is_variable_ref());
        assert_eq!(tokens[0].get_varnode().map(|v| v.get_size()), Some(4));
        assert_eq!(tokens[0].get_min_address(), Some(ram().address(0x400200)));
        assert_eq!(tokens[1].get_min_address(), None, "a variable with no op has no address");
    }

    #[test]
    fn a_comment_token_has_comment_color_and_the_address_it_is_about() {
        let root = tree(
            |e| {
                let f = e.begin_function();
                e.tag_comment("/* hi */", SyntaxHighlight::Comment, &SpaceTag { index: 2, name: "ram".into() }, 0x400300);
                e.end_function(f);
            },
            &Refs { ops: HashMap::new(), varnodes: HashMap::new() },
        );
        let tokens = leaves(&root);
        assert_eq!(tokens[0].kind(), ClangTokenKind::Comment);
        assert_eq!(tokens[0].get_syntax_type(), COMMENT_COLOR);
        assert_eq!(tokens[0].get_text(), "/* hi */");
        assert_eq!(tokens[0].get_min_address(), Some(ram().address(0x400300)));
        assert_eq!(tokens[0].get_max_address(), Some(ram().address(0x400300)));
    }

    #[test]
    fn a_label_token_has_the_address_it_labels_and_a_case_token_its_value() {
        let refs = Refs { ops: HashMap::from([(4, op(OpCode::Copy, 0x400500, vec![]))]), varnodes: HashMap::new() };
        let root = tree(
            |e| {
                let f = e.begin_function();
                e.tag_label("LAB_00400400", SyntaxHighlight::NoColor, &SpaceTag { index: 2, name: "ram".into() }, 0x400400);
                e.tag_case_label("case 5:", SyntaxHighlight::NoColor, Some(4), 5);
                e.end_function(f);
            },
            &refs,
        );
        let tokens = leaves(&root);
        assert_eq!(tokens[0].kind(), ClangTokenKind::Label);
        assert_eq!(tokens[0].get_min_address(), Some(ram().address(0x400400)));
        assert_eq!(tokens[1].kind(), ClangTokenKind::Case);
        assert_eq!(tokens[1].get_value(), 5);
        assert_eq!(tokens[1].get_min_address(), Some(ram().address(0x400500)));
    }

    #[test]
    fn breaks_carry_the_indent_and_split_lines() {
        use crate::app::decompiler::PrettyPrinter;
        let root = tree(
            |e| {
                let f = e.begin_function();
                e.print("if", SyntaxHighlight::Keyword);
                e.tag_line_indent(2);
                e.print("x", SyntaxHighlight::NoColor);
                e.tag_line_indent(0);
                e.end_function(f);
            },
            &Refs { ops: HashMap::new(), varnodes: HashMap::new() },
        );
        let tokens = leaves(&root);
        assert_eq!(tokens[0].get_syntax_type(), KEYWORD_COLOR);
        assert_eq!((tokens[1].kind(), tokens[1].get_indent(), tokens[1].get_text()), (ClangTokenKind::Break, 2, ""));
        let printer = PrettyPrinter::without_function(&root, None);
        let text: Vec<String> = printer.get_lines().iter().map(PrettyPrinter::get_text).collect();
        assert_eq!(text, vec!["if", "  x", ""]);
        assert_eq!(printer.get_lines()[1].get_indent(), 2);
        assert_eq!(printer.get_lines()[0].get_token(0).get_syntax_type(), KEYWORD_COLOR);
    }

    #[test]
    fn an_unmarked_token_is_the_default_color_and_a_funcproto_is_the_signature() {
        use crate::app::decompiler::PrettyPrinter;
        let root = tree(
            |e| {
                let f = e.begin_function();
                let p = e.begin_func_proto();
                e.print("void", SyntaxHighlight::NoColor);
                e.print(" ", SyntaxHighlight::NoColor);
                e.print("f", SyntaxHighlight::NoColor);
                e.end_func_proto(p);
                e.end_function(f);
            },
            &Refs { ops: HashMap::new(), varnodes: HashMap::new() },
        );
        assert_eq!(leaves(&root)[0].get_syntax_type(), DEFAULT_COLOR);
        assert_eq!(PrettyPrinter::without_function(&root, None).print().signature(), "void f;");
    }

    #[test]
    fn text_that_is_not_markup_is_an_error() {
        let factory = Arc::new(DefaultAddressFactory::new(vec![ram()]));
        let decoder = PackedDecode::new(factory, vec![0x00]);
        let refs = Refs { ops: HashMap::new(), varnodes: HashMap::new() };
        assert!(ClangMarkup::build_clang_tree(&decoder, &refs).is_err());
        let _: Option<Address> = None;
    }
}
