//! Tests of the emitters: the markup encoding (decoded back with the packed decoder the Java
//! side uses), and the pretty printer's line breaking, indenting and comment wrapping.

use crate::decompiler::core::print::emit::{
    ATTRIB_BLOCKREF, ATTRIB_CLOSE, ATTRIB_INDENT, ATTRIB_OPEN, ATTRIB_OPREF, ATTRIB_VARREF,
};
use crate::decompiler::core::print::{
    BraceStyle, DatatypeRef, Emit, EmitMarkup, EmitNoMarkup, EmitPrettyPrint, PendPrint, SpaceTag, SyntaxHighlight,
};
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::AddrSpace;
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::ids::*;
use crate::program::model::pcode::packed::PackedDecode;

use SyntaxHighlight::{Comment, Keyword, NoColor, Type, Var};

const RAM: SpaceId = SpaceId(2);

fn manager() -> AddrSpaceManager {
    let mut m = AddrSpaceManager::new();
    m.insert_space(AddrSpace::constant()).unwrap();
    m.insert_space(AddrSpace::other()).unwrap();
    m.insert_space(AddrSpace::processor("ram", false, 4, 1, RAM, crate::decompiler::core::space::space_flags::HAS_PHYSICAL, 1, 1))
        .unwrap();
    m.insert_space(AddrSpace::unique(SpaceId(3), false, 0)).unwrap();
    m.set_default_code_space(RAM).unwrap();
    m
}

fn element_name(id: i32) -> &'static str {
    for e in [
        ELEM_CLANG_DOCUMENT, ELEM_FUNCTION, ELEM_BLOCK, ELEM_BREAK, ELEM_RETURN_TYPE, ELEM_VARDECL, ELEM_STATEMENT,
        ELEM_FUNCPROTO, ELEM_VARIABLE, ELEM_OP, ELEM_FUNCNAME, ELEM_TYPE, ELEM_FIELD, ELEM_BITFIELD, ELEM_COMMENT,
        ELEM_LABEL, ELEM_VALUE, ELEM_SYNTAX,
    ] {
        if e.id == id {
            return e.name;
        }
    }
    "?"
}

/// Decode a packed markup stream into one line per element: `name(attr=value ...)`, indented by
/// depth, and `/name` for the end of an element that had children. Attribute values are read the
/// way the Java `ClangToken` decoders do (by attribute id).
fn read_markup(bytes: Vec<u8>) -> Vec<String> {
    let m = manager();
    let dec = PackedDecode::new(m.marshal_factory(), bytes);
    let mut out = Vec::new();
    // one top-level element: a decoder has no way to peek past the end of its stream
    walk(&dec, 0, &mut out);
    out
}

fn walk(dec: &PackedDecode, depth: usize, out: &mut Vec<String>) {
    let mut first = true;
    while depth > 0 || first {
        if depth > 0 && dec.peek_element().unwrap() == 0 {
            break;
        }
        first = false;
        let id = dec.open_element().unwrap();
        let mut attrs = Vec::new();
        loop {
            let a = dec.get_next_attribute_id().unwrap();
            if a == 0 {
                break;
            }
            let text = if a == ATTRIB_CONTENT.id {
                format!("{:?}", dec.read_string().unwrap())
            } else if a == ATTRIB_NAME.id {
                format!("name={}", dec.read_string().unwrap())
            } else if a == ATTRIB_COLOR.id {
                format!("color={}", dec.read_unsigned_integer().unwrap())
            } else if a == ATTRIB_VARREF.id {
                format!("varref={}", dec.read_unsigned_integer().unwrap())
            } else if a == ATTRIB_OPREF.id {
                format!("opref={}", dec.read_unsigned_integer().unwrap())
            } else if a == ATTRIB_SYMREF.id {
                format!("symref={}", dec.read_unsigned_integer().unwrap())
            } else if a == ATTRIB_ID.id {
                format!("id={}", dec.read_unsigned_integer().unwrap())
            } else if a == ATTRIB_BLOCKREF.id {
                format!("blockref={}", dec.read_signed_integer().unwrap())
            } else if a == ATTRIB_INDENT.id {
                format!("indent={}", dec.read_signed_integer().unwrap())
            } else if a == ATTRIB_OPEN.id {
                format!("open={}", dec.read_signed_integer().unwrap())
            } else if a == ATTRIB_CLOSE.id {
                format!("close={}", dec.read_signed_integer().unwrap())
            } else if a == ATTRIB_SPACE.id {
                format!("space={}", dec.read_space().unwrap().name())
            } else if a == ATTRIB_OFF.id {
                // signed for fields (id 128/131), unsigned for comment, label and value
                match id {
                    i if i == ELEM_FIELD.id || i == ELEM_BITFIELD.id => format!("off={}", dec.read_signed_integer().unwrap()),
                    _ => format!("off={}", dec.read_unsigned_integer().unwrap()),
                }
            } else {
                panic!("unexpected attribute {a}");
            };
            attrs.push(text);
        }
        out.push(format!("{}{}({})", "  ".repeat(depth), element_name(id), attrs.join(" ")));
        walk(dec, depth + 1, out);
        dec.close_element(id).unwrap();
    }
}

fn type_ref(name: &str, id: u64) -> DatatypeRef {
    DatatypeRef { name: name.into(), unsized_id: id }
}

fn ram_tag() -> SpaceTag {
    SpaceTag { index: RAM.0 as i32, name: "ram".into() }
}

// ---------------------------------------------------------------------------------------------
// EmitMarkup
// ---------------------------------------------------------------------------------------------

#[test]
fn markup_encodes_a_small_document_and_the_decoder_reads_it_back() {
    let mut e = EmitMarkup::new();
    assert!(e.emits_markup());
    let doc = e.begin_document();
    let func = e.begin_function();
    let proto = e.begin_func_proto();
    let rt = e.begin_return_type(Some(5));
    e.tag_type("int", Type, &type_ref("int", 0x1234));
    e.end_return_type(rt);
    e.spaces(1, 0);
    e.tag_func_name("main", SyntaxHighlight::FuncName, Some(3));
    let paren = e.open_paren("(", 0);
    assert_eq!(paren, 0);
    assert_eq!(e.paren_level(), 1);
    e.close_paren(")", 0);
    assert_eq!(e.paren_level(), 0);
    e.end_func_proto(proto);
    let blk = e.begin_block(2);
    let vd = e.begin_var_decl(77);
    e.tag_type("int", Type, &type_ref("int", 0));
    e.tag_variable("x", Var, Some(4), None);
    e.end_var_decl(vd);
    let st = e.begin_statement(Some(9));
    e.tag_variable("x", Var, Some(4), Some(9));
    e.print(" = ", NoColor);
    e.tag_op("+", Keyword, Some(9));
    e.tag_variable("y", NoColor, None, None);
    e.tag_case_label("case 3", Keyword, Some(9), 3);
    e.tag_line();
    e.end_statement(st);
    e.end_block(blk);
    e.end_function(func);
    e.end_document(doc);
    let bytes = e.finish().unwrap();

    assert_eq!(
        read_markup(bytes),
        [
            "clang_document()",
            "  function()",
            "    funcproto()",
            "      return_type(varref=5)",
            "        type(color=2 id=4660 \"int\")",
            "      syntax(\" \")",
            "      funcname(color=3 opref=3 \"main\")",
            "      syntax(open=0 \"(\")",
            "      syntax(close=0 \")\")",
            "    block(blockref=2)",
            "      vardecl(symref=77)",
            "        type(color=2 \"int\")",
            "        variable(color=4 varref=4 \"x\")",
            "      statement(opref=9)",
            "        variable(color=4 varref=4 opref=9 \"x\")",
            "        syntax(\" = \")",
            "        op(color=0 opref=9 \"+\")",
            "        variable(\"y\")",
            "        value(color=0 off=3 opref=9 \"case 3\")",
            "        break(indent=0)",
        ]
    );
}

#[test]
fn markup_fields_comments_and_labels_carry_their_attributes() {
    let mut e = EmitMarkup::new();
    e.begin_document();
    e.tag_field("len", Var, Some(&type_ref("pkt", 77)), 8, Some(4));
    e.tag_field("anon", Var, None, 0, Some(4)); // no data-type: only the colour and text
    e.tag_bit_field("flag", Var, &type_ref("hdr", 0), 2, None);
    e.tag_comment("/* hi */", Comment, &ram_tag(), 0x40);
    e.tag_label("LAB_40", SyntaxHighlight::Const, &ram_tag(), 0x40);
    e.end_document(0);
    assert_eq!(
        read_markup(e.finish().unwrap()),
        [
            "clang_document()",
            "  field(color=4 name=pkt id=77 off=8 opref=4 \"len\")",
            "  field(color=4 \"anon\")",
            "  bitfield(color=4 name=hdr off=2 \"flag\")",
            "  comment(color=1 space=ram off=64 \"/* hi */\")",
            "  label(color=5 space=ram off=64 \"LAB_40\")",
        ]
    );
}

#[test]
fn markup_line_breaks_use_the_current_indent_and_run_the_pending_print() {
    let mut e = EmitMarkup::new();
    e.begin_document();
    let t = e.set_pending_print(PendPrint::Brace { brace: "{".into(), style: BraceStyle::SameLine });
    e.tag_line(); // runs the brace first: " " + indent + "{", then the break at the new level
    assert_eq!(e.take_indent_id(t), 0);
    e.tag_line_indent(11);
    e.end_document(0);
    assert_eq!(
        read_markup(e.finish().unwrap()),
        [
            "clang_document()",
            "  syntax(\" \")",
            "  syntax(\"{\")",
            "  break(indent=2)",
            "  break(indent=11)",
        ]
    );
}

#[test]
fn markup_can_be_xml_and_keeps_what_was_written_before_the_switch() {
    let mut e = EmitMarkup::new();
    e.print("a", NoColor);
    e.set_packed_output(false);
    e.begin_document();
    e.tag_variable("v", Var, Some(1), None);
    e.end_document(0);
    let out = e.take_output();
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("<clang_document>"), "{text}");
    assert!(text.contains("<variable"), "{text}");
    assert!(text.contains(">v<"), "{text}");
}

// ---------------------------------------------------------------------------------------------
// EmitPrettyPrint
// ---------------------------------------------------------------------------------------------

/// A pretty printer of the given width, with everything wrapped in a document group.
fn printer(width: i32) -> (EmitPrettyPrint, i32) {
    let mut e = EmitPrettyPrint::new();
    e.set_max_line_size(width).unwrap();
    let doc = e.begin_document();
    (e, doc)
}

fn finish(mut e: EmitPrettyPrint, doc: i32) -> String {
    e.end_document(doc);
    e.flush().unwrap();
    e.take_text()
}

/// `word word word` separated by breakable single spaces, in one printing group.
fn words(e: &mut EmitPrettyPrint, words: &[&str], bump: i32) {
    let g = e.open_group();
    for (i, w) in words.iter().enumerate() {
        if i > 0 {
            e.spaces(1, bump);
        }
        e.print(w, NoColor);
    }
    e.close_group(g);
}

#[test]
fn a_statement_that_fits_stays_on_one_line() {
    let (mut e, doc) = printer(40);
    let f = e.begin_function();
    let s = e.begin_statement(None);
    e.tag_variable("x", Var, None, None);
    e.spaces(1, 0);
    e.tag_op("=", NoColor, None);
    e.spaces(1, 0);
    e.tag_variable("y", Var, None, None);
    e.print(";", NoColor);
    e.end_statement(s);
    e.end_function(f);
    assert_eq!(finish(e, doc), "x = y;");
}

#[test]
fn braces_and_indents_nest_statements() {
    let (mut e, doc) = printer(40);
    let f = e.begin_function();
    e.print("void f(void)", NoColor);
    let id = e.open_brace_indent("{", BraceStyle::SameLine);
    e.tag_line();
    let s = e.begin_statement(None);
    e.print("a = 1;", NoColor);
    e.end_statement(s);
    let inner = e.open_brace_indent("{", BraceStyle::NextLine);
    e.tag_line();
    e.print("b = 2;", NoColor);
    e.close_brace_indent("}", inner);
    e.close_brace_indent("}", id);
    e.end_function(f);
    assert_eq!(finish(e, doc), "void f(void) {\n  a = 1;\n  {\n    b = 2;\n  }\n}");
}

#[test]
fn a_long_group_breaks_where_it_overflows_and_realigns_to_the_group_start() {
    let (mut e, doc) = printer(40);
    words(
        &mut e,
        &["aaaaaaaaaaaa", "bbbbbbbbbbbb", "cccccccccccc", "dddddddddddd", "eeeeeeeeeeee", "ffffffffffff"],
        0,
    );
    // two words of 12 plus one separator is 25; the third ends at 38; the fourth does not fit
    assert_eq!(finish(e, doc), "aaaaaaaaaaaa bbbbbbbbbbbb cccccccccccc\ndddddddddddd eeeeeeeeeeee ffffffffffff");
}

#[test]
fn the_bump_of_a_break_indents_the_continuation() {
    let (mut e, doc) = printer(40);
    words(
        &mut e,
        &["aaaaaaaaaaaa", "bbbbbbbbbbbb", "cccccccccccc", "dddddddddddd", "eeeeeeeeeeee"],
        4,
    );
    assert_eq!(finish(e, doc), "aaaaaaaaaaaa bbbbbbbbbbbb cccccccccccc\n    dddddddddddd eeeeeeeeeeee");
}

#[test]
fn nested_parentheses_keep_their_contents_together_when_they_fit() {
    let (mut e, doc) = printer(40);
    let f = e.begin_function();
    e.tag_func_name("call", SyntaxHighlight::FuncName, None);
    let p = e.open_paren("(", 0);
    e.print("a", NoColor);
    e.print(",", NoColor);
    e.spaces(1, 0);
    e.print("b", NoColor);
    e.close_paren(")", p);
    e.print(";", NoColor);
    e.end_function(f);
    assert_eq!(finish(e, doc), "call(a, b);");
}

#[test]
fn a_call_that_does_not_fit_breaks_between_its_arguments() {
    let (mut e, doc) = printer(30);
    let f = e.begin_function();
    e.tag_func_name("compute_checksum", SyntaxHighlight::FuncName, None);
    let p = e.open_paren("(", 0);
    for (i, arg) in ["first_argument", "second_argument", "third_argument"].iter().enumerate() {
        if i > 0 {
            e.print(",", NoColor);
            e.spaces(1, 0);
        }
        e.print(arg, NoColor);
    }
    e.close_paren(")", p);
    e.print(";", NoColor);
    e.end_function(f);
    // The unresolved breaks are taken oldest first. Opening the parenthesis group puts a
    // zero-width break between the name and `(` (as `checkstart` does in C++), and that break is
    // the oldest one, so it is the first to become a line break; then the breaks after the commas.
    let out = finish(e, doc);
    assert_eq!(out, "compute_checksum\n(first_argument,\nsecond_argument,\nthird_argument);");
    assert!(out.lines().all(|l| l.len() <= 30));
}

#[test]
fn a_token_wider_than_the_line_gets_a_fresh_line() {
    let (mut e, doc) = printer(40);
    let g = e.open_group();
    e.print("short", NoColor);
    e.spaces(1, 0);
    e.print(&"L".repeat(50), NoColor);
    e.close_group(g);
    assert_eq!(finish(e, doc), format!("short \n{}", "L".repeat(50)));
}

#[test]
fn a_break_that_gains_less_than_ten_columns_is_not_taken() {
    // The line is 20 wide. After "aaa" the next word does not fit, but moving it to a new line
    // would gain only 3 columns (less than 10), so the space is kept and the word itself
    // overflows onto a fresh line, leaving the space behind.
    let (mut e, doc) = printer(20);
    words(&mut e, &["aaa", &"b".repeat(18)], 0);
    assert_eq!(finish(e, doc), format!("aaa \n{}", "b".repeat(18)));
}

#[test]
fn a_break_that_gains_ten_columns_or_more_is_taken() {
    let (mut e, doc) = printer(40);
    words(&mut e, &["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bb", "cc"], 0);
    // after the 38 column word, "bb" does not fit by one column and the break gains 38 columns
    assert_eq!(finish(e, doc), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nbb cc");
}

#[test]
fn comments_wrap_with_the_comment_fill() {
    let (mut e, doc) = printer(30);
    e.set_comment_fill(" * ");
    let spc = ram_tag();
    let c = e.start_comment();
    e.tag_comment("/*", Comment, &spc, 0);
    for w in ["alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta"] {
        e.spaces(1, 0);
        e.tag_comment(w, Comment, &spc, 0);
    }
    e.spaces(1, 0);
    e.tag_comment("*/", Comment, &spc, 0);
    e.stop_comment(c);
    let out = finish(e, doc);
    let lines: Vec<&str> = out.lines().collect();
    assert!(lines.len() >= 2, "{out:?}");
    assert!(lines[0].starts_with("/* alpha beta"), "{out:?}");
    for l in &lines[1..] {
        assert!(l.starts_with(" * "), "continuation without fill: {out:?}");
    }
    assert!(lines.iter().all(|l| l.len() <= 30), "{out:?}");
    let words: Vec<&str> = out.split_whitespace().filter(|w| *w != "*").collect();
    assert_eq!(words, ["/*", "alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta", "*/"]);
}

#[test]
fn a_pending_brace_is_emitted_by_the_next_line_break() {
    let (mut e, doc) = printer(40);
    let f = e.begin_function();
    e.print("if (x)", Keyword);
    let t = e.set_pending_print(PendPrint::Brace { brace: "{".into(), style: BraceStyle::SameLine });
    assert!(e.has_pending_print(t));
    e.tag_line();
    assert!(!e.has_pending_print(t));
    let id = e.take_indent_id(t);
    assert!(id >= 0);
    e.print("y;", NoColor);
    e.close_brace_indent("}", id);
    e.end_function(f);
    assert_eq!(finish(e, doc), "if (x) {\n  y;\n}");
}

#[test]
fn a_cancelled_pending_brace_prints_nothing() {
    let (mut e, doc) = printer(40);
    e.print("else", Keyword);
    let t = e.set_pending_print(PendPrint::Brace { brace: "{".into(), style: BraceStyle::NextLine });
    e.cancel_pending_print();
    assert!(!e.has_pending_print(t));
    e.spaces(1, 0);
    e.print("if", Keyword);
    assert_eq!(finish(e, doc), "else if");
}

#[test]
fn the_line_size_is_validated() {
    let mut e = EmitPrettyPrint::new();
    assert_eq!(e.max_line_size(), 100);
    assert!(e.set_max_line_size(19).is_err());
    assert!(e.set_max_line_size(10001).is_err());
    assert_eq!(e.max_line_size(), 100);
    e.set_max_line_size(20).unwrap();
    e.set_max_line_size(10000).unwrap();
    assert_eq!(e.max_line_size(), 10000);
    e.reset_defaults();
    assert_eq!(e.max_line_size(), 100);
    assert_eq!(e.indent_increment(), 2);
}

#[test]
fn flushing_with_an_open_group_is_an_error() {
    let (mut e, _doc) = printer(40);
    e.print("abc", NoColor);
    let err = e.flush().unwrap_err();
    assert!(err.to_string().contains("Missing group end"), "{err}");
}

#[test]
fn an_unbalanced_end_is_reported_by_flush() {
    let mut e = EmitPrettyPrint::new();
    e.stop_indent(0); // an end_indent with nothing begun
    e.print("x", NoColor);
    let err = e.flush().unwrap_err();
    assert!(err.to_string().contains("indent error"), "{err}");
}

#[test]
fn the_token_queue_grows_when_a_group_holds_more_tokens_than_it_was_sized_for() {
    let (mut e, doc) = printer(20); // queues of 60 tokens
    let g = e.open_group();
    e.print("x", NoColor);
    for _ in 0..400 {
        e.print("", NoColor);
    }
    e.print("y", NoColor);
    e.close_group(g);
    assert_eq!(finish(e, doc), "xy");
}

#[test]
fn clear_forgets_everything_queued() {
    let (mut e, _doc) = printer(40);
    e.print("abandoned", NoColor);
    e.clear();
    let d = e.begin_document();
    e.print("kept", NoColor);
    e.end_document(d);
    e.flush().unwrap();
    assert_eq!(e.take_text(), "kept");
}

#[test]
fn a_pretty_printer_can_switch_to_markup_and_back() {
    let mut e = EmitPrettyPrint::new();
    assert!(!e.emits_markup());
    e.set_markup(true);
    assert!(e.emits_markup());
    let d = e.begin_document();
    let f = e.begin_function();
    e.tag_variable("v", Var, Some(2), Some(5));
    e.end_function(f);
    e.end_document(d);
    e.flush().unwrap();
    let marked = e.take_output();
    assert_eq!(
        read_markup(marked),
        ["clang_document()", "  function()", "    variable(color=4 varref=2 opref=5 \"v\")"]
    );
    e.set_markup(false);
    assert!(!e.emits_markup());
}

#[test]
fn markup_through_the_pretty_printer_has_the_line_breaks_it_chose() {
    let mut e = EmitPrettyPrint::new();
    e.set_markup(true);
    e.set_max_line_size(30).unwrap();
    let d = e.begin_document();
    let g = e.open_group();
    for w in ["aaaaaaaaaaaa", "bbbbbbbbbbbb", "cccccccccccc"] {
        if w != "aaaaaaaaaaaa" {
            e.spaces(1, 0);
        }
        e.tag_variable(w, Var, None, None);
    }
    e.close_group(g);
    e.end_document(d);
    e.flush().unwrap();
    let lines = read_markup(e.take_output());
    assert_eq!(lines[0], "clang_document()");
    assert!(lines.iter().any(|l| l.contains("break(indent=0)")), "{lines:?}");
    assert_eq!(lines.iter().filter(|l| l.contains("variable(")).count(), 3);
}

#[test]
fn the_plain_and_the_pretty_printer_agree_on_text_that_needs_no_breaking() {
    let tokens = |e: &mut dyn FnMut(&str)| {
        for t in ["int", " ", "x", " ", "=", " ", "1", ";"] {
            e(t);
        }
    };
    let mut plain = EmitNoMarkup::new();
    tokens(&mut |t| plain.print(t, NoColor));
    let (mut pretty, doc) = printer(100);
    tokens(&mut |t| pretty.print(t, NoColor));
    assert_eq!(finish(pretty, doc), String::from_utf8(plain.take_output()).unwrap());
}
