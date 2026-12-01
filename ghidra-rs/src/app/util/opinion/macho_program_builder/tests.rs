//! Tests for the Mach-O program builder: the block partition (Java's `createMemoryBlock` split
//! logic) and the small static helpers.

use super::*;

const RX: (bool, bool, bool) = (true, false, true);
const RW: (bool, bool, bool) = (true, true, false);

fn summary(pieces: &BlockPieces) -> Vec<(i64, i64, String, PieceData)> {
    pieces.pieces.iter().map(|p| (p.start, p.length, p.name.clone(), p.data)).collect()
}

#[test]
fn a_block_in_empty_memory_is_a_new_block_backed_by_the_file() {
    let mut pieces = BlockPieces::default();
    assert!(pieces.create("__TEXT", 0x1000, 0x40, 0x100, "__TEXT", "f", RX, false));
    assert_eq!(summary(&pieces), vec![(0x1000, 0x100, "__TEXT".to_owned(), PieceData::File(0x40))]);
}

#[test]
fn zero_fill_blocks_are_uninitialized() {
    let mut pieces = BlockPieces::default();
    assert!(pieces.create("__bss", 0x2000, 0, 0x10, "__DATA", "f", RW, true));
    assert_eq!(pieces.pieces[0].data, PieceData::Uninitialized);
}

#[test]
fn a_section_in_the_middle_of_a_segment_splits_it_in_three_keeping_file_offsets() {
    let mut pieces = BlockPieces::default();
    pieces.create("__TEXT", 0x1000, 0, 0x1000, "__TEXT", "f", RX, false);
    assert!(pieces.create("__text", 0x1100, 0x100, 0x200, "__TEXT", "f", RX, false));
    assert_eq!(
        summary(&pieces),
        vec![
            (0x1000, 0x100, "__TEXT".to_owned(), PieceData::File(0)),
            (0x1100, 0x200, "__text".to_owned(), PieceData::File(0x100)),
            (0x1300, 0xd00, "__TEXT".to_owned(), PieceData::File(0x300)),
        ]
    );
}

#[test]
fn a_section_at_the_start_of_a_segment_splits_it_in_two() {
    let mut pieces = BlockPieces::default();
    pieces.create("__DATA", 0x3000, 0x2000, 0x20, "__DATA", "f", RW, false);
    pieces.create("__la_symbol_ptr", 0x3000, 0x2000, 0x10, "__DATA", "f", RW, false);
    assert_eq!(
        summary(&pieces),
        vec![
            (0x3000, 0x10, "__la_symbol_ptr".to_owned(), PieceData::File(0x2000)),
            (0x3010, 0x10, "__DATA".to_owned(), PieceData::File(0x2010)),
        ]
    );
}

#[test]
fn a_section_covering_the_whole_segment_only_retags_it() {
    let mut pieces = BlockPieces::default();
    pieces.create("__DATA_CONST", 0x2000, 0x2000, 8, "__DATA_CONST", "f", RW, false);
    pieces.create("__got", 0x2000, 0x2000, 8, "__DATA_CONST", "f", (true, false, false), false);
    assert_eq!(summary(&pieces), vec![(0x2000, 8, "__got".to_owned(), PieceData::File(0x2000))]);
    assert!(!pieces.pieces[0].w, "the section's permissions replace the segment's");
}

#[test]
fn a_section_spanning_the_initialized_and_uninitialized_halves_retags_both() {
    // a segment whose VM size exceeds its file size has a file-backed and a zero-fill block
    let mut pieces = BlockPieces::default();
    pieces.create("__DATA", 0x4000, 0x4000, 0x10, "__DATA", "f", RW, false);
    pieces.create("__DATA", 0x4010, 0, 0x30, "__DATA", "f", RW, true);
    pieces.create("__common", 0x4008, 0, 0x20, "__DATA", "f", RW, true);
    assert_eq!(
        summary(&pieces),
        vec![
            (0x4000, 8, "__DATA".to_owned(), PieceData::File(0x4000)),
            (0x4008, 8, "__common".to_owned(), PieceData::File(0x4008)),
            (0x4010, 0x18, "__common".to_owned(), PieceData::Uninitialized),
            (0x4028, 0x18, "__DATA".to_owned(), PieceData::Uninitialized),
        ]
    );
}

#[test]
fn split_pieces_keep_the_name_comment_and_source_of_their_block() {
    let mut pieces = BlockPieces::default();
    pieces.create("__TEXT", 0x1000, 0, 0x100, "segment comment", "src", RX, false);
    pieces.create("__text", 0x1040, 0x40, 0x10, "section comment", "src2", RX, false);
    let tail = pieces.pieces.last().unwrap();
    assert_eq!((tail.name.as_str(), tail.comment.as_str(), tail.source.as_str()), ("__TEXT", "segment comment", "src"));
    let middle = &pieces.pieces[1];
    assert_eq!((middle.comment.as_str(), middle.source.as_str()), ("section comment", "src2"));
}

#[test]
fn an_empty_range_creates_nothing() {
    let mut pieces = BlockPieces::default();
    assert!(!pieces.create("x", 0x1000, 0, 0, "", "", RX, false));
    assert!(pieces.pieces.is_empty());
}

#[test]
fn required_library_properties_are_right_justified_in_four_columns() {
    assert_eq!(MachoProgramBuilder::get_required_library_property(0), "Required Library [   0]");
    assert_eq!(MachoProgramBuilder::get_required_library_property(12), "Required Library [  12]");
}
