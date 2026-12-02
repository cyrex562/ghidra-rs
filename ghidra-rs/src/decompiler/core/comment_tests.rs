//! Tests of the comment database and the comment sorter.

use super::comment_type::*;
use super::*;
use crate::decompiler::core::space::{space_flags, AddrSpace, SpaceId};
use crate::decompiler::core::space_manager::NoRegisters;
use crate::program::model::pcode::packed::{PackedDecode, PackedEncode};

const RAM: SpaceId = SpaceId(2);

fn manager() -> AddrSpaceManager {
    let mut m = AddrSpaceManager::new();
    m.insert_space(AddrSpace::constant()).unwrap();
    m.insert_space(AddrSpace::other()).unwrap();
    m.insert_space(AddrSpace::processor("ram", false, 4, 1, RAM, space_flags::HAS_PHYSICAL, 1, 1)).unwrap();
    m.set_default_code_space(RAM).unwrap();
    m
}

fn ram(off: u64) -> Address {
    Address::new(RAM, off)
}

fn texts(db: &CommentDatabase, func: u64) -> Vec<String> {
    db.comments_of(&ram(func)).map(|(_, c)| c.text().to_string()).collect()
}

#[test]
fn comment_type_names_round_trip_and_reject_unknowns() {
    for (name, val) in [
        ("user1", USER1),
        ("user2", USER2),
        ("user3", USER3),
        ("header", HEADER),
        ("warning", WARNING),
        ("warningheader", WARNINGHEADER),
    ] {
        assert_eq!(Comment::encode_comment_type(name).unwrap(), val);
        assert_eq!(Comment::decode_comment_type(val).unwrap(), name);
    }
    assert!(Comment::encode_comment_type("user4").unwrap_err().to_string().contains("Unknown comment type: user4"));
    assert!(Comment::decode_comment_type(0).is_err());
    assert!(Comment::decode_comment_type(USER1 | USER2).is_err());
}

#[test]
fn comments_at_one_address_are_numbered_in_insertion_order() {
    let mut db = CommentDatabase::new_internal();
    let a = db.add_comment(USER1, ram(0x100), ram(0x104), "first");
    let b = db.add_comment(USER1, ram(0x100), ram(0x104), "second");
    let c = db.add_comment(USER2, ram(0x100), ram(0x104), "third");
    let other = db.add_comment(USER1, ram(0x100), ram(0x108), "elsewhere");
    assert_eq!((a.uniq, b.uniq, c.uniq, other.uniq), (0, 1, 2, 0));
    assert_eq!(texts(&db, 0x100), ["first", "second", "third", "elsewhere"]);
    // a comment inserted at a lower address sorts before them but does not disturb the numbering
    let low = db.add_comment(USER1, ram(0x100), ram(0x100), "low");
    assert_eq!(low.uniq, 0);
    assert_eq!(texts(&db, 0x100), ["low", "first", "second", "third", "elsewhere"]);
    assert_eq!(db.len(), 5);
    assert_eq!(db.get(&b).unwrap().text(), "second");
    assert_eq!(db.get(&b).unwrap().comment_type(), USER1);
}

#[test]
fn the_comments_of_two_functions_are_kept_apart() {
    let mut db = CommentDatabase::new_internal();
    db.add_comment(USER1, ram(0x100), ram(0x104), "in f");
    db.add_comment(USER1, ram(0x200), ram(0x104), "in g");
    db.add_comment(USER1, ram(0x100), ram(0x104), "also f");
    assert_eq!(texts(&db, 0x100), ["in f", "also f"]);
    assert_eq!(texts(&db, 0x200), ["in g"]);
    assert!(texts(&db, 0x300).is_empty());
    // the same address in another function starts again at 0
    let k = db.add_comment(USER1, ram(0x200), ram(0x104), "again g");
    assert_eq!(k.uniq, 1);
}

#[test]
fn no_duplicate_refuses_the_same_text_at_the_same_address() {
    let mut db = CommentDatabase::new_internal();
    assert!(db.add_comment_no_duplicate(WARNING, ram(0x100), ram(0x104), "careful"));
    assert!(!db.add_comment_no_duplicate(WARNING, ram(0x100), ram(0x104), "careful"));
    assert!(db.add_comment_no_duplicate(WARNING, ram(0x100), ram(0x104), "different"));
    assert!(db.add_comment_no_duplicate(WARNING, ram(0x100), ram(0x108), "careful")); // another address
    assert!(db.add_comment_no_duplicate(WARNING, ram(0x200), ram(0x104), "careful")); // another function
    assert!(!db.add_comment_no_duplicate(WARNING, ram(0x100), ram(0x104), "different"));
    assert_eq!(texts(&db, 0x100), ["careful", "different", "careful"]);
    let uniqs: Vec<i32> = db.comments_of(&ram(0x100)).map(|(k, _)| k.uniq).collect();
    assert_eq!(uniqs, [0, 1, 0]);
}

#[test]
fn clear_type_removes_only_matching_comments_of_one_function() {
    let mut db = CommentDatabase::new_internal();
    db.add_comment(USER1, ram(0x100), ram(0x104), "eol");
    db.add_comment(WARNING, ram(0x100), ram(0x104), "warn");
    db.add_comment(HEADER, ram(0x100), ram(0x100), "head");
    db.add_comment(WARNING, ram(0x200), ram(0x204), "other function");
    db.clear_type(&ram(0x100), WARNING | HEADER);
    assert_eq!(texts(&db, 0x100), ["eol"]);
    assert_eq!(texts(&db, 0x200), ["other function"]);
    db.clear_type(&ram(0x100), USER2); // nothing matches
    assert_eq!(texts(&db, 0x100), ["eol"]);
    db.clear();
    assert!(db.is_empty());
}

#[test]
fn delete_removes_one_comment() {
    let mut db = CommentDatabase::new_internal();
    let a = db.add_comment(USER1, ram(0x100), ram(0x104), "a");
    let b = db.add_comment(USER1, ram(0x100), ram(0x104), "b");
    db.delete_comment(&a).unwrap();
    assert_eq!(texts(&db, 0x100), ["b"]);
    assert!(db.get(&a).is_none());
    // a new comment continues numbering after the highest remaining
    let c = db.add_comment(USER1, ram(0x100), ram(0x104), "c");
    assert_eq!(c.uniq, b.uniq + 1);
}

#[test]
fn the_emitted_flag_is_shared_state_of_the_stored_comment() {
    let mut db = CommentDatabase::new_internal();
    let k = db.add_comment(USER1, ram(0x100), ram(0x104), "a");
    assert!(!db.get(&k).unwrap().is_emitted());
    db.get(&k).unwrap().set_emitted(true);
    assert!(db.get(&k).unwrap().is_emitted());
    assert!(db.get(&k).unwrap().clone().is_emitted());
}

#[test]
fn a_database_round_trips_through_the_packed_encoding() {
    let mut m = manager();
    let mut db = CommentDatabase::new_internal();
    db.add_comment(USER1, ram(0x100), ram(0x104), "end of line");
    db.add_comment(USER2, ram(0x100), ram(0x104), "before");
    db.add_comment(HEADER, ram(0x100), ram(0x100), "plate \u{e9}\u{4e2d}");
    db.add_comment(WARNINGHEADER, ram(0x200), ram(0x200), "warn");

    let mut enc = PackedEncode::new(Vec::new());
    db.encode(&mut enc, &m).unwrap();
    let dec = PackedDecode::new(m.marshal_factory(), enc.into_inner());
    let mut back = CommentDatabase::new_internal();
    back.decode(&dec, &mut m, &NoRegisters).unwrap();

    assert_eq!(back.len(), 4);
    let a: Vec<_> = db.iter().map(|(k, c)| (*k, c.comment_type(), c.text().to_string())).collect();
    let b: Vec<_> = back.iter().map(|(k, c)| (*k, c.comment_type(), c.text().to_string())).collect();
    assert_eq!(a, b);
}

#[test]
fn an_unknown_type_cannot_be_encoded() {
    let m = manager();
    let c = Comment::new(USER1 | USER3, ram(0), ram(0), 0, "x");
    let mut enc = PackedEncode::new(Vec::new());
    assert!(c.encode(&mut enc, &m).is_err());
}

#[test]
fn a_program_backed_database_only_caches_and_refuses_to_delete_or_marshal() {
    let mut m = manager();
    let mut db = CommentDatabase::new_program();
    assert_eq!(db.backing(), CommentBacking::Program { filled: false });
    let k = db.add_comment(WARNING, ram(0x100), ram(0x104), "warn");
    assert!(db.add_comment_no_duplicate(WARNINGHEADER, ram(0x100), ram(0x100), "head"));
    assert!(db.delete_comment(&k).unwrap_err().to_string().contains("deleteComment unimplemented"));
    let mut enc = PackedEncode::new(Vec::new());
    assert!(db.encode(&mut enc, &m).is_err());
    let dec = PackedDecode::new(m.marshal_factory(), vec![]);
    assert!(db.decode(&dec, &mut m, &NoRegisters).is_err());
    db.clear_type(&ram(0x100), WARNING);
    assert_eq!(texts(&db, 0x100), ["head"]);
    db.clear();
    assert!(db.is_empty());
}

// ---------------------------------------------------------------------------------------------
// CommentSorter
// ---------------------------------------------------------------------------------------------

/// A function at ram:0x100 with two blocks: block 0 holds ops at 0x100 (order 1), 0x104 (2) and
/// 0x108 (3) and covers 0x100..=0x10b; block 1 holds ops at 0x110 (1) and 0x114 (2) and covers
/// 0x110..=0x11b. The gap 0x10c..=0x10f belongs to no block.
struct Ctx {
    ops: Vec<(u64, u32, Option<i32>)>,
    blocks: Vec<(i32, u64, u64)>,
}

impl Ctx {
    fn standard() -> Self {
        Ctx {
            ops: vec![
                (0x100, 1, Some(0)),
                (0x104, 2, Some(0)),
                (0x108, 3, Some(0)),
                (0x110, 1, Some(1)),
                (0x114, 2, Some(1)),
            ],
            blocks: vec![(0, 0x100, 0x10b), (1, 0x110, 0x11b)],
        }
    }

    fn op(&self, i: usize, at: &Address) -> CommentOp {
        let (addr, order, block) = self.ops[i];
        let contains = block.is_some_and(|b| {
            self.blocks.iter().any(|&(idx, lo, hi)| idx == b && at.offset >= lo && at.offset <= hi)
        });
        CommentOp {
            addr: ram(addr),
            order,
            block,
            block_contains: contains,
        }
    }
}

impl CommentContext for Ctx {
    fn function_address(&self) -> Address {
        ram(0x100)
    }

    fn ops_near(&self, addr: &Address) -> OpsNear {
        let idx = self.ops.partition_point(|&(a, _, _)| a < addr.offset);
        OpsNear {
            at_or_after: (idx < self.ops.len()).then(|| self.op(idx, addr)),
            before: (idx > 0).then(|| self.op(idx - 1, addr)),
        }
    }
}

fn drain(sorter: &mut CommentSorter, db: &CommentDatabase) -> Vec<String> {
    let mut out = Vec::new();
    while let Some(k) = sorter.next_comment() {
        out.push(db.get(&k).unwrap().text().to_string());
    }
    out
}

fn standard_db() -> CommentDatabase {
    let mut db = CommentDatabase::new_internal();
    let f = ram(0x100);
    db.add_comment(HEADER, f, ram(0x100), "plate");
    db.add_comment(USER2, f, ram(0x100), "pre-first");
    db.add_comment(USER1, f, ram(0x104), "eol-second");
    db.add_comment(USER1, f, ram(0x105), "inside-third"); // inside the instruction at 0x104? no: before op 0x108
    db.add_comment(USER3, f, ram(0x10a), "tail-of-block-0"); // after the last op of block 0
    db.add_comment(USER1, f, ram(0x10c), "in-the-gap");
    db.add_comment(USER1, f, ram(0x114), "eol-block-1");
    db.add_comment(USER3, f, ram(0x118), "tail-of-block-1");
    db.add_comment(USER1, f, ram(0x300), "beyond-the-function");
    db
}

#[test]
fn comments_are_placed_by_block_and_op_order() {
    let ctx = Ctx::standard();
    let db = standard_db();
    let mut s = CommentSorter::new();
    s.setup_function_list(USER1 | HEADER, &ctx, &db, false).unwrap();

    s.setup_header(header_kind::BASIC);
    assert_eq!(drain(&mut s, &db), ["plate"]);

    s.setup_block_list(0);
    // up to and including the statement of the op at 0x104 (order 2)
    s.setup_op_list(Some((0, 2)));
    assert_eq!(drain(&mut s, &db), ["pre-first", "eol-second"]);
    // up to the op at 0x108 (order 3): the comment at 0x105 hangs on it
    s.setup_op_list(Some((0, 3)));
    assert_eq!(drain(&mut s, &db), ["inside-third"]);
    // whatever remains in the block, after its last op
    s.setup_op_list(None);
    assert_eq!(drain(&mut s, &db), ["tail-of-block-0"]);

    s.setup_block_list(1);
    s.setup_op_list(None);
    assert_eq!(drain(&mut s, &db), ["eol-block-1", "tail-of-block-1"]);

    // the comment in the gap and the one beyond the function are not placed
    s.setup_header(header_kind::UNPLACED);
    assert!(drain(&mut s, &db).is_empty());
}

#[test]
fn unplaced_comments_become_header_comments_when_asked() {
    let ctx = Ctx::standard();
    let db = standard_db();
    let mut s = CommentSorter::new();
    s.setup_function_list(USER1, &ctx, &db, true).unwrap();
    s.setup_header(header_kind::UNPLACED);
    assert_eq!(drain(&mut s, &db), ["in-the-gap", "beyond-the-function"]);
    s.setup_header(header_kind::BASIC);
    assert_eq!(drain(&mut s, &db), ["plate"]);
}

#[test]
fn the_same_op_keeps_its_comments_in_database_order() {
    let ctx = Ctx::standard();
    let mut db = CommentDatabase::new_internal();
    db.add_comment(USER1, ram(0x100), ram(0x104), "one");
    db.add_comment(USER2, ram(0x100), ram(0x104), "two");
    db.add_comment(USER3, ram(0x100), ram(0x104), "three");
    let mut s = CommentSorter::new();
    s.setup_function_list(USER1, &ctx, &db, false).unwrap();
    s.setup_block_list(0);
    s.setup_op_list(None);
    assert_eq!(drain(&mut s, &db), ["one", "two", "three"]);
}

#[test]
fn setting_up_the_list_clears_the_emitted_flag_and_zero_properties_collect_nothing() {
    let ctx = Ctx::standard();
    let db = standard_db();
    for (_, c) in db.iter() {
        c.set_emitted(true);
    }
    let mut s = CommentSorter::new();
    s.setup_function_list(0, &ctx, &db, false).unwrap();
    s.setup_block_list(0);
    s.setup_op_list(None);
    assert!(!s.has_next());
    // the comments of another function are not touched, and nothing was cleared above
    assert!(db.iter().all(|(_, c)| c.is_emitted()));
    s.setup_function_list(USER1, &ctx, &db, false).unwrap();
    let placed = db.comments_of(&ram(0x100)).filter(|(_, c)| !c.is_emitted()).count();
    assert_eq!(placed, 7); // all but the two that cannot be placed
}

#[test]
fn comments_with_no_properties_are_ignored() {
    let ctx = Ctx::standard();
    let mut db = CommentDatabase::new_internal();
    db.add_comment(0, ram(0x100), ram(0x104), "propertyless");
    db.add_comment(USER1, ram(0x100), ram(0x104), "kept");
    let mut s = CommentSorter::new();
    s.setup_function_list(USER1, &ctx, &db, false).unwrap();
    s.setup_block_list(0);
    s.setup_op_list(None);
    assert_eq!(drain(&mut s, &db), ["kept"]);
}

#[test]
fn a_warning_header_only_goes_to_the_header_at_the_function_address() {
    let ctx = Ctx::standard();
    let mut db = CommentDatabase::new_internal();
    db.add_comment(WARNINGHEADER, ram(0x100), ram(0x100), "at entry");
    db.add_comment(WARNINGHEADER, ram(0x100), ram(0x104), "inside");
    db.add_comment(USER1, ram(0x100), ram(0x100), "plain at entry");
    let mut s = CommentSorter::new();
    s.setup_function_list(USER1, &ctx, &db, false).unwrap();
    s.setup_header(header_kind::BASIC);
    assert_eq!(drain(&mut s, &db), ["at entry"]);
    s.setup_block_list(0);
    s.setup_op_list(None);
    assert_eq!(drain(&mut s, &db), ["plain at entry", "inside"]);
}

#[test]
fn a_function_with_no_ops_puts_everything_at_the_start_of_block_zero() {
    let ctx = Ctx { ops: vec![], blocks: vec![] };
    let mut db = CommentDatabase::new_internal();
    db.add_comment(USER1, ram(0x100), ram(0x140), "anywhere");
    db.add_comment(HEADER, ram(0x100), ram(0x100), "plate");
    let mut s = CommentSorter::new();
    s.setup_function_list(USER1, &ctx, &db, false).unwrap();
    s.setup_block_list(0);
    s.setup_op_list(None);
    assert_eq!(drain(&mut s, &db), ["anywhere"]);
    s.setup_header(header_kind::BASIC);
    assert_eq!(drain(&mut s, &db), ["plate"]);
}

#[test]
fn a_comment_on_an_op_that_moved_out_of_its_block_still_finds_it() {
    // the op at 0x120 migrated to block 1, whose range does not cover its own address
    let ctx = Ctx {
        ops: vec![(0x100, 1, Some(0)), (0x120, 1, Some(1))],
        blocks: vec![(0, 0x100, 0x107), (1, 0x130, 0x13f)],
    };
    let mut db = CommentDatabase::new_internal();
    db.add_comment(USER1, ram(0x100), ram(0x120), "exact");
    db.add_comment(USER1, ram(0x100), ram(0x118), "lost");
    let mut s = CommentSorter::new();
    s.setup_function_list(USER1, &ctx, &db, false).unwrap();
    s.setup_block_list(1);
    s.setup_op_list(None);
    assert_eq!(drain(&mut s, &db), ["exact"]);
}

#[test]
fn a_dead_op_is_an_error() {
    let ctx = Ctx {
        ops: vec![(0x100, 1, None)],
        blocks: vec![],
    };
    let mut db = CommentDatabase::new_internal();
    db.add_comment(USER1, ram(0x100), ram(0x104), "x");
    let mut s = CommentSorter::new();
    let err = s.setup_function_list(USER1, &ctx, &db, false).unwrap_err();
    assert!(err.to_string().contains("Dead op reaching CommentSorter"), "{err}");
}

#[test]
fn an_op_landmark_before_the_cursor_yields_nothing() {
    let ctx = Ctx::standard();
    let db = standard_db();
    let mut s = CommentSorter::new();
    s.setup_function_list(USER1, &ctx, &db, false).unwrap();
    s.setup_block_list(0);
    s.setup_op_list(Some((0, 3)));
    assert_eq!(drain(&mut s, &db).len(), 3);
    s.setup_op_list(Some((0, 1))); // earlier than what was already handed out
    assert!(!s.has_next());
    assert!(s.next_comment().is_none());
}
