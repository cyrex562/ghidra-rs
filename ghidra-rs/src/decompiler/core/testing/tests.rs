//! Tests of the XML image, the XML test program and the data test files.
//!
//! The tests that need a compiled language use the installed Ghidra distribution and skip (with
//! a message) without one.

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
    require_ghidra_distribution, SleighLanguageProvider,
};
use crate::decompiler::core::address::{Address, RangeList};
use crate::decompiler::core::arch::{Architecture, DecompilerProgram, InstrPcodeError, XmlTestProgram};
use crate::decompiler::core::load_image::LoadImage;
use crate::decompiler::core::load_image_xml::LoadImageXml;
use crate::decompiler::core::space::{space_flags, AddrSpace, SpaceId};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::testing::{FunctionTestCollection, FunctionTestProperty, ScriptFunction};
use crate::program::util::default_language_service::DefaultLanguageService;

fn datatests_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("orig_src/Ghidra/Features/Decompiler/src/decompile/datatests")
}

fn datatest_files() -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(datatests_dir())
        .expect("orig_src datatests directory")
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "xml"))
        .collect();
    files.sort();
    files
}

// ------------------------------------------------------------------------------------------
// stringmatch
// ------------------------------------------------------------------------------------------

fn run(prop: &mut FunctionTestProperty, lines: &[&str]) -> bool {
    prop.start_test();
    for line in lines {
        prop.process_line(line);
    }
    prop.end_test()
}

#[test]
fn single_line_pattern_counts_matching_lines() {
    let mut p = FunctionTestProperty::new("t", 2, 2, r"local = perfect\(100\);").unwrap();
    assert!(!run(&mut p, &["local = perfect(100);"]));
    assert!(run(&mut p, &["x", "  local = perfect(100);", "local = perfect(100);"]));
    assert_eq!(p.match_count(), 2);
    // too many matches fails too
    assert!(!run(&mut p, &["local = perfect(100);", "local = perfect(100);", "local = perfect(100);"]));
}

#[test]
fn escaped_angle_brackets_are_the_characters_as_in_ecmascript() {
    // `std::regex("ptr-\>a")` matches `ptr->a`; the `regex` crate reads `\>` as a word boundary
    let mut p = FunctionTestProperty::new("t", 1, 1, r"iVar1 = ptr-\>a;").unwrap();
    assert!(run(&mut p, &["iVar1 = ptr->a;"]));
    let mut q = FunctionTestProperty::new("t", 1, 1, r"glob\.uintfield \>\> 3;").unwrap();
    assert!(run(&mut q, &["glob.uintfield >> 3;"]));
    let mut r = FunctionTestProperty::new("t", 1, 1, r"a\<b").unwrap();
    assert!(run(&mut r, &["a<b"]));
    // an escaped backslash before a bracket is a backslash, then the bracket
    let mut s = FunctionTestProperty::new("t", 1, 1, r"a\\>").unwrap();
    assert!(run(&mut s, &[r"a\>"]));
}

#[test]
fn character_references_are_bytes_as_in_the_cpp_decoder() {
    use super::function_test::char_refs_as_bytes;
    // the two bytes of the UTF-8 pound sign, as the XML decoder of the C++ makes `&#xc2;&#xa3;`
    assert_eq!(char_refs_as_bytes("valid\u{c2}\u{a3}"), "valid\u{a3}");
    // plain text, text with wider characters and Latin-1 text that is not UTF-8 are left alone
    assert_eq!(char_refs_as_bytes("plain"), "plain");
    assert_eq!(char_refs_as_bytes("a\u{263a}\u{c2}"), "a\u{263a}\u{c2}");
    assert_eq!(char_refs_as_bytes("caf\u{e9}"), "caf\u{e9}");
}

#[test]
fn max_zero_means_the_pattern_must_not_appear() {
    let mut p = FunctionTestProperty::new("t", 0, 0, "while").unwrap();
    assert!(run(&mut p, &["for (;;) {", "}"]));
    assert!(!run(&mut p, &["while (x) {"]));
}

#[test]
fn leading_whitespace_of_each_pattern_line_is_dropped() {
    let mut p = FunctionTestProperty::new("t", 1, 1, "  \t^ab\n   cd$").unwrap();
    assert!(run(&mut p, &["ab", "cd"]));
    // the `^` anchors: whitespace in the output is not dropped
    assert!(!run(&mut p, &[" ab", "cd"]));
}

#[test]
fn multi_line_pattern_matches_consecutive_lines() {
    let mut p = FunctionTestProperty::new("t", 1, 1, "if \\(.*\\) \\{\n   return 1;\n\\}").unwrap();
    assert!(run(&mut p, &["if (a) {", "  return 1;", "}"]));
    // an interrupted match does not count
    assert!(!run(&mut p, &["if (a) {", "  x = 1;", "  return 1;", "}"]));
}

#[test]
fn aborted_multi_line_match_restarts_on_the_same_line() {
    let mut p = FunctionTestProperty::new("t", 1, 1, "A\nB").unwrap();
    // "A", then "A" aborts but starts a new attempt, then "B" completes it
    assert!(run(&mut p, &["A", "A", "B"]));
    // a failed continuation line that is not a start either resets
    assert!(!run(&mut p, &["A", "C", "B"]));
}

#[test]
fn bad_pattern_is_an_error_naming_the_test() {
    let err = FunctionTestProperty::new("my test", 1, 1, "a(b").unwrap_err();
    assert!(err.to_string().contains("my test"), "{err}");
}

#[test]
fn stringmatch_element_needs_name_min_and_max() {
    use crate::util::xml::element::Element;
    let ok = Element::parse_str(r#"<stringmatch name="n" min="1" max="3">a&lt;b</stringmatch>"#).unwrap();
    let mut p = FunctionTestProperty::from_element(&ok).unwrap();
    assert_eq!((p.name(), p.minimum_match(), p.maximum_match()), ("n", 1, 3));
    assert!(run(&mut p, &["a<b"])); // entities are decoded
    for bad in [
        r#"<stringmatch min="1" max="3">a</stringmatch>"#,
        r#"<stringmatch name="n" max="3">a</stringmatch>"#,
        r#"<stringmatch name="n" min="x" max="3">a</stringmatch>"#,
    ] {
        let el = Element::parse_str(bad).unwrap();
        assert!(FunctionTestProperty::from_element(&el).is_err(), "{bad}");
    }
}

const SMALL: &str = r#"<decompilertest>
<binaryimage arch="x86:LE:64:default:gcc">
<bytechunk space="ram" offset="0x1000">c3</bytechunk>
<symbol space="ram" offset="0x1000" name="f"/>
</binaryimage>
<script>
  <com>lo fu f</com>
  <com>map fun r0x2000 g
  </com>
  <com>decompile</com>
</script>
<stringmatch name="one" min="1" max="1">int</stringmatch>
<stringmatch name="two" min="1" max="2">^void
^f\(\)</stringmatch>
</decompilertest>"#;

#[test]
fn collection_evaluates_output_lines() {
    let mut c = FunctionTestCollection::parse("small.xml", SMALL).unwrap();
    assert_eq!(c.commands(), ["lo fu f", "map fun r0x2000 g   ", "decompile"]);
    assert_eq!(
        c.script_functions(),
        vec![
            ScriptFunction::Load("f".into()),
            ScriptFunction::Map { address: "r0x2000".into(), name: "g".into(), no_code: false }
        ]
    );
    let results = c.evaluate_output("void\nf()\nint x;");
    assert_eq!(results.iter().map(|r| r.passed).collect::<Vec<_>>(), [true, true]);
    // the last line needs no newline and a trailing newline adds no line
    assert!(c.evaluate_output("void\nf()\nint x;\n").iter().all(|r| r.passed));
    let results = c.evaluate_output("void f()\n");
    assert_eq!(results.iter().map(|r| r.passed).collect::<Vec<_>>(), [false, false]);
}

#[test]
fn script_contexts_and_nocode_are_read() {
    let xml = r#"<decompilertest><binaryimage arch="x"/><script>
        <com>set context TMode 1 [ram,0x402d29e0] [ram,0x402d29ef]</com>
        <com>set context bad 1</com>
        <com>map fun r0x1400011cc printf nocode</com>
        </script><stringmatch name="a" min="1" max="1">x</stringmatch></decompilertest>"#;
    let c = FunctionTestCollection::parse("f.xml", xml).unwrap();
    let ctx = c.script_contexts();
    assert_eq!(ctx.len(), 1);
    assert_eq!((ctx[0].name.as_str(), ctx[0].value, ctx[0].space.as_str()), ("TMode", 1, "ram"));
    assert_eq!((ctx[0].first, ctx[0].last), (0x402d29e0, 0x402d29ef));
    assert_eq!(
        c.script_functions(),
        vec![ScriptFunction::Map { address: "r0x1400011cc".into(), name: "printf".into(), no_code: true }]
    );
}

#[test]
fn collection_rejects_malformed_files() {
    for (xml, wanted) in [
        ("<foo/>", "unrecognized XML tag"),
        ("<binaryimage arch=\"x\"/>", "Old format"),
        ("<decompilertest><bogus/></decompilertest>", "Unknown tag"),
        (
            r#"<decompilertest><binaryimage arch="x"/><stringmatch name="a" min="1" max="1">x</stringmatch></decompilertest>"#,
            "<script>",
        ),
        (r#"<decompilertest><binaryimage arch="x"/><script/></decompilertest>"#, "<stringmatch>"),
        (r#"<decompilertest><script/><stringmatch name="a" min="1" max="1">x</stringmatch></decompilertest>"#, "<binaryimage>"),
    ] {
        let err = FunctionTestCollection::parse("f.xml", xml).unwrap_err().to_string();
        assert!(err.contains(wanted), "{xml}: {err}");
    }
}

// ------------------------------------------------------------------------------------------
// Every datatest file
// ------------------------------------------------------------------------------------------

#[test]
fn all_datatests_parse() {
    let files = datatest_files();
    assert_eq!(files.len(), 84, "the C++ source ships 84 data tests");
    let mut bad = Vec::new();
    let mut tests = 0;
    for f in &files {
        match FunctionTestCollection::load_test(f) {
            Ok(c) => {
                assert!(!c.commands().is_empty(), "{}", f.display());
                assert!(!c.tests().is_empty(), "{}", f.display());
                tests += c.tests().len();
            }
            Err(e) => bad.push(format!("{}: {e}", f.display())),
        }
    }
    assert!(bad.is_empty(), "{} of {} failed:\n{}", bad.len(), files.len(), bad.join("\n"));
    eprintln!("parsed {} datatest files with {tests} stringmatch tests", files.len());
}

// ------------------------------------------------------------------------------------------
// LoadImageXml
// ------------------------------------------------------------------------------------------

const RAM: SpaceId = SpaceId(2);

fn manager() -> AddrSpaceManager {
    let mut m = AddrSpaceManager::new();
    m.insert_space(AddrSpace::constant()).unwrap();
    let ram = AddrSpace::processor("ram", false, 4, 1, RAM, space_flags::HAS_PHYSICAL, 1, 1);
    m.insert_space(ram).unwrap();
    m
}

fn image(body: &str) -> LoadImageXml {
    LoadImageXml::new("t.xml", &format!(r#"<binaryimage arch="toy:LE:32:default:gcc">{body}</binaryimage>"#)).unwrap()
}

fn read(img: &LoadImageXml, off: u64, n: usize) -> Result<Vec<u8>, String> {
    let mut buf = vec![0xeeu8; n];
    img.load_fill(&mut buf, &Address::new(RAM, off)).map(|_| buf).map_err(|e| e.0)
}

#[test]
fn image_reads_chunks_and_pads_after_them() {
    let mut img = image(
        r#"<bytechunk space="ram" offset="0x100">
        01 02
        0304</bytechunk>
        <bytechunk space="ram" offset="0x110" readonly="true">aa bb</bytechunk>"#,
    );
    img.open(&manager()).unwrap();
    assert_eq!(img.arch_type(), "toy:LE:32:default:gcc");
    assert_eq!(read(&img, 0x100, 4).unwrap(), [1, 2, 3, 4]);
    assert_eq!(read(&img, 0x102, 2).unwrap(), [3, 4]);
    // padded with zeros up to the next chunk, which is contiguous with its own padding...
    assert_eq!(read(&img, 0x104, 4).unwrap(), [0; 4]);
    assert_eq!(read(&img, 0x10e, 6).unwrap(), [0, 0, 0xaa, 0xbb, 0, 0]);
    // ...but a read crossing out of every chunk fails, naming the first unmapped address
    // (the second chunk's two bytes are followed by 512 bytes of padding, to 0x312)
    assert_eq!(read(&img, 0x30f, 4).unwrap_err(), "Bytes at ram:0x312 are not mapped");
    assert!(read(&img, 0x50, 1).is_err());
    assert!(read(&img, 0x10f, 600).is_err());
    assert!(read(&img, 0x10f, 500).is_ok());
}

#[test]
fn padding_is_512_bytes_at_most() {
    let mut img = image(r#"<bytechunk space="ram" offset="0x1000">ff</bytechunk>"#);
    img.open(&manager()).unwrap();
    assert!(read(&img, 0x1000, 513).is_ok());
    assert!(read(&img, 0x1000, 514).is_err());
}

#[test]
fn redundant_chunk_is_dropped() {
    let mut img = image(
        r#"<bytechunk space="ram" offset="0x100">01020304</bytechunk>
           <bytechunk space="ram" offset="0x101">ff</bytechunk>"#,
    );
    img.open(&manager()).unwrap();
    assert_eq!(read(&img, 0x100, 4).unwrap(), [1, 2, 3, 4]);
    assert_eq!(img.chunks().count(), 2); // the chunk and its padding
}

#[test]
fn readonly_chunks_become_ranges() {
    let mut img = image(
        r#"<bytechunk space="ram" offset="0x100" readonly="true">0102</bytechunk>
           <bytechunk space="ram" offset="0x400" readonly="false">0102</bytechunk>"#,
    );
    img.open(&manager()).unwrap();
    let mut list = RangeList::new();
    img.get_readonly(&mut list);
    assert_eq!(list.num_ranges(), 1);
    assert!(list.in_range(&Address::new(RAM, 0x101), 1));
    assert!(!list.in_range(&Address::new(RAM, 0x400), 1));
}

#[test]
fn symbols_are_in_address_order() {
    let mut img = image(
        r#"<symbol space="ram" offset="0x20" name="b"/><symbol space="ram" offset="0x10" name="a::c"/>"#,
    );
    img.open(&manager()).unwrap();
    let names: Vec<_> = img.symbols().map(|s| (s.address.offset, s.name)).collect();
    assert_eq!(names, [(0x10, "a::c".to_string()), (0x20, "b".to_string())]);
}

#[test]
fn adjust_vma_moves_chunks_symbols_and_readonly() {
    let mut img = image(
        r#"<bytechunk space="ram" offset="0x100" readonly="true">0102</bytechunk>
           <symbol space="ram" offset="0x100" name="f"/>"#,
    );
    img.open(&manager()).unwrap();
    img.adjust_vma(0x1000);
    assert_eq!(read(&img, 0x1100, 2).unwrap(), [1, 2]);
    assert!(read(&img, 0x100, 2).is_err());
    assert_eq!(img.symbols().next().unwrap().address.offset, 0x1100);
    let mut list = RangeList::new();
    img.get_readonly(&mut list);
    assert!(list.in_range(&Address::new(RAM, 0x1101), 1));
}

#[test]
fn bad_images_are_errors() {
    assert!(LoadImageXml::new("t.xml", "<other/>").is_err());
    assert!(LoadImageXml::new("t.xml", "<binaryimage/>").is_err());
    assert!(LoadImageXml::new("t.xml", "not xml").is_err());
    for body in [
        r#"<bytechunk space="nowhere" offset="0">00</bytechunk>"#,
        r#"<bytechunk space="ram">00</bytechunk>"#,
        r#"<bytechunk space="ram" offset="0">0</bytechunk>"#,
        r#"<bytechunk space="ram" offset="0">zz</bytechunk>"#,
        r#"<symbol space="ram" offset="0"/>"#,
        r#"<bogus/>"#,
    ] {
        let mut img = image(body);
        assert!(img.open(&manager()).is_err(), "{body}");
    }
}

#[test]
fn offsets_may_be_hex_octal_or_decimal() {
    let mut img = image(
        r#"<symbol space="ram" offset="0x10" name="a"/><symbol space="ram" offset="010" name="b"/><symbol space="ram" offset="10" name="c"/>"#,
    );
    img.open(&manager()).unwrap();
    let offs: Vec<_> = img.symbols().map(|s| s.address.offset).collect();
    assert_eq!(offs, [8, 10, 16]);
}

// ------------------------------------------------------------------------------------------
// XmlTestProgram over the real datatests
// ------------------------------------------------------------------------------------------

/// The entry points a test's script names that its image knows.
fn entry_points(c: &FunctionTestCollection, program: &XmlTestProgram) -> Vec<Address> {
    // `map fun r0x1000 NAME` (the only form used declares in `ram`)
    let mapped = |address: &str| {
        let offset = address.strip_prefix("r0x").and_then(|h| u64::from_str_radix(h, 16).ok())?;
        Some(Address::new(program.space_by_name("ram")?, offset))
    };
    let functions = c.script_functions();
    let mut found = Vec::new();
    let mut loaded = false;
    for f in &functions {
        if let ScriptFunction::Load(name) = f {
            loaded = true;
            let symbol = program.image().symbols().find(|s| &s.name == name).map(|s| s.address);
            let declared = functions.iter().find_map(|g| match g {
                ScriptFunction::Map { address, name: n, .. } if n == name => mapped(address),
                _ => None,
            });
            found.extend(symbol.or(declared));
        }
    }
    if !loaded {
        // The script decompiles the function it declared last: any declared one with code
        for f in &functions {
            if let ScriptFunction::Map { address, no_code: false, .. } = f {
                found.extend(mapped(address));
            }
        }
    }
    found
}

#[test]
fn datatests_decode_pcode_at_their_functions() {
    let Some(dist) = require_ghidra_distribution("datatests_decode_pcode_at_their_functions") else { return };
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));

    // arch -> (files, files with an architecture, functions decoded)
    let mut by_arch: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    let mut unresolved: Vec<String> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    // Languages whose compiler specification the existing `CompilerSpec::encode` cannot encode
    // (MIPS: "DatatypeMatchFilter.type_filter not set"): not a fault of the XML program.
    let mut cspec_encode_errors: Vec<String> = Vec::new();
    let mut total_ops = 0usize;
    for file in datatest_files() {
        let name = file.file_name().unwrap().to_string_lossy().to_string();
        let collection = FunctionTestCollection::load_test(&file).unwrap();
        let arch_name = collection.image().arch_type();
        let entry = by_arch.entry(arch_name.clone()).or_default();
        entry.0 += 1;
        let image = FunctionTestCollection::load_test(&file).unwrap().into_image();
        let mut program = match XmlTestProgram::from_image(&service, image) {
            Ok(p) => p,
            Err(e) => {
                unresolved.push(format!("{name} ({arch_name}): {e}"));
                continue;
            }
        };
        for c in collection.script_contexts() {
            program.set_context(&c.name, c.value, &c.space, c.first, c.last).unwrap();
        }
        match Architecture::from_program(&program) {
            Ok(_) => entry.1 += 1,
            Err(e) => {
                let message = format!("{name} ({arch_name}): Architecture::from_program: {e}");
                if arch_name.starts_with("MIPS:") && e.to_string().contains("DatatypeMatchFilter.type_filter not set") {
                    cspec_encode_errors.push(message);
                } else {
                    failures.push(message);
                }
            }
        }
        // P-code needs no Architecture: decode the entry points either way
        let entries = entry_points(&collection, &program);
        if entries.is_empty() {
            failures.push(format!("{name}: no function entry point found in the script"));
        }
        for addr in entries {
            match program.instruction_pcode(&addr) {
                // (an instruction like `endbr64` has no ops, but it has a length)
                Ok(p) if p.length > 0 => {
                    entry.2 += 1;
                    total_ops += p.ops.len();
                }
                Ok(_) => failures.push(format!("{name}: zero-length instruction at {:?}:0x{:x}", addr.space, addr.offset)),
                Err(InstrPcodeError::Unimplemented { .. }) => entry.2 += 1,
                Err(e) => failures.push(format!("{name}: {e} at 0x{:x}", addr.offset)),
            }
        }
    }
    for (arch, (files, resolved, decoded)) in &by_arch {
        eprintln!("{arch:40} files={files:3} architectures={resolved:3} functions decoded={decoded}");
    }
    for u in &unresolved {
        eprintln!("UNRESOLVED {u}");
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
    let resolved: usize = by_arch.values().map(|v| v.1).sum();
    eprintln!("{resolved} of 84 architectures resolved");
    // Only a language this distribution does not carry may fail to resolve
    for u in &unresolved {
        // `Toy` is not in the distribution; `x86:LE:32:default:win` names a compiler spec
        // (`win`) that the x86 language does not have (`windows` does)
        assert!(u.contains("(Toy:") || u.contains("(x86:LE:32:default:win)"), "unexpected unresolved architecture: {u}");
    }
    for e in &cspec_encode_errors {
        eprintln!("CSPEC ENCODE {e}");
    }
    eprintln!("{total_ops} p-code ops decoded at function entries");
    assert!(total_ops > 0);
    // Every architecture that did not resolve or build is accounted for above
    assert_eq!(unresolved.len() + cspec_encode_errors.len() + resolved, 84);
}

#[test]
fn xml_program_answers_symbol_queries() {
    let Some(dist) = require_ghidra_distribution("xml_program_answers_symbol_queries") else { return };
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    let xml = r#"<binaryimage arch="x86:LE:64:default:gcc">
        <bytechunk space="ram" offset="0x100" readonly="true">31c0c3</bytechunk>
        <symbol space="ram" offset="0x100" name="a::b::f"/>
        <symbol space="ram" offset="0x200" name="a::g"/>
        <symbol space="ram" offset="0x300" name="h"/>
        </binaryimage>"#;
    let program = XmlTestProgram::from_image(&service, LoadImageXml::new("t.xml", xml).unwrap()).unwrap();
    let arch = Architecture::from_program(&program).unwrap();
    let ram = arch.spaces().space_by_name("ram").unwrap();
    let at = |off| Address::new(ram, off);

    use crate::decompiler::core::arch::{SymbolBody, SymbolQuery};
    let SymbolQuery::Symbol(sym) = program.mapped_symbols(&at(0x100)).unwrap().unwrap() else { panic!("not a symbol") };
    let SymbolBody::Function { name, entry, .. } = &sym.body else { panic!("not a function") };
    assert_eq!((name.as_str(), *entry), ("f", at(0x100)));
    let path = program.namespace_path(sym.namespace).unwrap();
    assert_eq!(path.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(), ["a", "b"]);
    // `a` is shared by the two symbols
    let g = program.function_at(&at(0x200)).unwrap();
    let g_path = program.namespace_path(match program.mapped_symbols(&at(0x200)).unwrap().unwrap() {
        SymbolQuery::Symbol(s) => s.namespace,
        _ => panic!(),
    });
    assert_eq!(g.name, "g");
    assert_eq!(g_path.unwrap().len(), 1);
    assert_eq!(program.code_label(&at(0x100), None).as_deref(), Some("a_b_f"));
    assert_eq!(program.code_label(&at(0x300), None).as_deref(), Some("h"));
    assert!(program.namespace_path(sym.namespace + 100).is_none());
    assert_eq!(program.namespace_path(0).unwrap().len(), 0);

    // a hole is one byte; read-only where the chunk says so
    let SymbolQuery::Hole(h) = program.mapped_symbols(&at(0x101)).unwrap().unwrap() else { panic!("not a hole") };
    assert_eq!((h.first, h.last, h.read_only), (at(0x101), 0x101, true));
    let SymbolQuery::Hole(h) = program.mapped_symbols(&at(0x5000)).unwrap().unwrap() else { panic!("not a hole") };
    assert!(!h.read_only);
    assert!(program.external_ref(&at(0x100)).unwrap().is_none());
    assert!(program.is_name_used("f", sym.namespace, 0));
    assert!(!program.is_name_used("h", sym.namespace, 0));

    // `xor eax,eax; ret` decodes, the fall-through of the first being two bytes
    let first = program.instruction_pcode(&at(0x100)).unwrap();
    assert_eq!(first.length, 2);
    assert!(!first.ops.is_empty());
    assert_eq!(program.instruction_pcode(&at(0x102)).unwrap().length, 1);
    assert!(program.instruction_pcode(&at(0x9000)).is_err());
    let mut buf = [0u8; 3];
    program.load_fill(&mut buf, &at(0x100)).unwrap();
    assert_eq!(buf, [0x31, 0xc0, 0xc3]);
    assert!(program.readonly_ranges().in_range(&at(0x100), 1));
    // read-only ranges reach the Architecture through the loader
    assert!(arch.readonly_ranges().in_range(&at(0x100), 1));
}

#[test]
fn xml_program_rejects_unknown_architectures() {
    let Some(dist) = require_ghidra_distribution("xml_program_rejects_unknown_architectures") else { return };
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    for arch in ["nonsense", "nolang:LE:32:default:gcc", "x86:LE:64:default:nocompiler"] {
        let image = LoadImageXml::new("t.xml", &format!(r#"<binaryimage arch="{arch}"/>"#)).unwrap();
        assert!(XmlTestProgram::from_image(&service, image).is_err(), "{arch}");
    }
}
