//! `DecompilerProgram::function_comments` over a `ProgramDB`, and the comment cache that
//! consumes it. These use the installed Ghidra distribution and skip (with a message) without one.

use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
use crate::decompiler::core::address::Address;
use crate::decompiler::core::arch::{DecompilerProgram, ProgramDbDecompilerProgram};
use crate::decompiler::core::comment::{comment_type::*, CommentBacking, CommentDatabase, ProgramComment};
use crate::program::database::ProgramDB;
use crate::program::model::address::AddressSet;
use crate::program::model::listing::CommentType;
use crate::program::model::symbol::SourceType;

/// A `nop; nop; nop; ret` function at 0x1000..=0x1003 and a second one at 0x1010, with comments
/// of every kind.
fn program(test: &str) -> Option<ProgramDB> {
    let mut text = [0x90u8; 0x20];
    text[3] = 0xc3;
    text[0x10] = 0xc3;
    let program = x86_program(test, &[Block { name: ".text", start: 0x1000, bytes: &text, execute: true }])?;
    let entry = at(&program, 0x1000);
    let body = AddressSet::from_start_end(entry.clone(), at(&program, 0x1003));
    program.create_function("main", &entry, &body, SourceType::Imported).unwrap();
    let other = at(&program, 0x1010);
    program
        .create_function("other", &other, &AddressSet::from_address(other.clone()), SourceType::Imported)
        .unwrap();
    let set = |offset: i64, ty: CommentType, text: &str| program.set_comment(&at(&program, offset), ty, Some(text));
    set(0x1000, CommentType::Plate, "entry plate");
    set(0x1000, CommentType::Eol, "eol at entry");
    set(0x1001, CommentType::Eol, "eol");
    set(0x1001, CommentType::Pre, "pre");
    set(0x1002, CommentType::Post, "post");
    set(0x1002, CommentType::Plate, "inner plate");
    set(0x1010, CommentType::Eol, "other function");
    set(0x2000, CommentType::Eol, "outside any function");
    set(0x1001, CommentType::Repeatable, "never sent");
    Some(program)
}

fn summary(c: &[ProgramComment]) -> Vec<(u32, u64, &str)> {
    c.iter().map(|c| (c.comment_type, c.addr.offset, c.text.as_str())).collect()
}

#[test]
fn function_comments_follow_get_comments() {
    let Some(program) = program("function_comments_follow_get_comments") else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let entry = decomp.to_address(&at(&program, 0x1000)).unwrap();

    // everything: the entry plate first as the header, then end-of-line, before, after, plate
    let all = decomp.function_comments(&entry, 0xf).unwrap();
    assert_eq!(
        summary(&all),
        [
            (HEADER, 0x1000, "entry plate"),
            (USER1, 0x1000, "eol at entry"),
            (USER1, 0x1001, "eol"),
            (USER2, 0x1001, "pre"),
            (USER3, 0x1002, "post"),
            (HEADER, 0x1002, "inner plate"),
        ]
    );
    assert!(all.iter().all(|c| c.func == entry));

    // each kind is selected by its own bit; the repeatable comment is never sent
    assert_eq!(summary(&decomp.function_comments(&entry, 1).unwrap()), [(USER1, 0x1000, "eol at entry"), (USER1, 0x1001, "eol")]);
    assert_eq!(summary(&decomp.function_comments(&entry, 2).unwrap()), [(USER2, 0x1001, "pre")]);
    assert_eq!(summary(&decomp.function_comments(&entry, 4).unwrap()), [(USER3, 0x1002, "post")]);
    // the plate bit sends the header and the inner plate comments, but not the entry one twice
    assert_eq!(
        summary(&decomp.function_comments(&entry, 8).unwrap()),
        [(HEADER, 0x1000, "entry plate"), (HEADER, 0x1002, "inner plate")]
    );
    assert!(decomp.function_comments(&entry, 0).unwrap().is_empty());

    // the other function sees only its own comments; an address that is no function entry, none
    let other = decomp.to_address(&at(&program, 0x1010)).unwrap();
    assert_eq!(summary(&decomp.function_comments(&other, 0xf).unwrap()), [(USER1, 0x1010, "other function")]);
    let inside = decomp.to_address(&at(&program, 0x1001)).unwrap();
    assert!(decomp.function_comments(&inside, 0xf).unwrap().is_empty());
}

#[test]
fn the_comment_cache_fills_once_per_function() {
    let Some(program) = program("the_comment_cache_fills_once_per_function") else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let entry = decomp.to_address(&at(&program, 0x1000)).unwrap();

    let mut db = CommentDatabase::new_program();
    db.fill_cache(&decomp, &entry, 1 | 8).unwrap(); // end-of-line and plate comments
    assert_eq!(db.backing(), CommentBacking::Program { filled: true });
    let got: Vec<(u32, u64, String)> =
        db.comments_of(&entry).map(|(_, c)| (c.comment_type(), c.addr().offset, c.text().to_string())).collect();
    assert_eq!(
        got,
        [
            (HEADER, 0x1000, "entry plate".to_string()),
            (USER1, 0x1000, "eol at entry".to_string()),
            (USER1, 0x1001, "eol".to_string()),
            (HEADER, 0x1002, "inner plate".to_string()),
        ]
    );
    // comments at one address are numbered as they arrive
    let at_entry: Vec<i32> = db.comments_of(&entry).filter(|(k, _)| k.addr == entry).map(|(k, _)| k.uniq).collect();
    assert_eq!(at_entry, [0, 1]);

    // asking again changes nothing, whatever the filter
    db.fill_cache(&decomp, &entry, 0xf).unwrap();
    assert_eq!(db.len(), 4);
    // a warning added by the decompiler lives in the cache only
    db.add_comment(WARNING, entry, entry, "decompiler warning");
    assert_eq!(db.len(), 5);

    // clearing between functions makes the next fill fetch again
    db.clear();
    assert_eq!(db.backing(), CommentBacking::Program { filled: false });
    db.fill_cache(&decomp, &entry, 0).unwrap(); // no comment kinds wanted: nothing is fetched
    assert!(db.is_empty());
    assert_eq!(db.backing(), CommentBacking::Program { filled: true });

    // a standalone database ignores the program
    let mut internal = CommentDatabase::new_internal();
    internal.fill_cache(&decomp, &entry, 0xf).unwrap();
    assert!(internal.is_empty());
}
