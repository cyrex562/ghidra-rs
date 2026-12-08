//! Port of the parts of `ghidra.program.util.ProgramMemoryUtil` the Microsoft RTTI analysis
//! needs: finding the memory blocks whose names start with a string, locating a string in memory,
//! and finding the direct (pointer) references to an address.
//!
//! # Not ported
//!
//! The rest of the class (`copyBytesInRanges`, `getMemBlocks`, `getAddressSet`,
//! `getOverlayAddresses`, `loadDirectReferenceList`, `findDirectReferencesCodeUnit`,
//! `findImageBaseOffsets32`) is not used yet, so `PORT_MANIFEST.tsv` keeps the class `TODO`.
//! Segmented addresses (the `SegmentedAddress` branches of `getDirectAddressBytes`) do not exist
//! in this crate's address model and are not handled, and the shifted-pointer search
//! (`getShiftedDirectAddressBytes`, for processors whose data organization has a pointer shift)
//! is not done: a program here carries no data type manager and so no pointer shift.

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::listing::Program;
use crate::program::model::mem::MemoryBlock;
use crate::util::exception::CancelledException;
use crate::util::function::TerminatingConsumer;
use crate::util::task::TaskMonitor;

/// Port of `ProgramMemoryUtil.getMemoryBlocksStartingWithName`: the initialized blocks of the
/// program's memory that intersect `set` and whose names start with `name`, in memory order.
///
/// # Errors
/// [`CancelledException`] when the monitor is cancelled.
pub fn get_memory_blocks_starting_with_name(
    program: &dyn Program,
    set: &dyn AddressSetView,
    name: &str,
    monitor: &dyn TaskMonitor,
) -> Result<Vec<Arc<dyn MemoryBlock>>, CancelledException> {
    let mut blocks = Vec::new();
    let Some(memory) = program.get_memory() else { return Ok(blocks) };
    for block in memory.get_blocks() {
        monitor.check_cancelled()?;
        let block_set = AddressSet::from_start_end(block.get_start(), block.get_end());
        let intersection = block_set.intersect(set);
        if !intersection.is_empty() && block.is_initialized() && block.get_name().starts_with(name) {
            blocks.push(block);
        }
    }
    Ok(blocks)
}

/// The address of the first occurrence of `pattern` in `[start, end]` of `block`, at or after
/// `start` (`Memory.findBytes(start, end, bytes, null, true, monitor)` over one block).
fn find_bytes_in_block(block: &dyn MemoryBlock, start: &Address, end: &Address, pattern: &[u8]) -> Option<Address> {
    if pattern.is_empty() || start > end {
        return None;
    }
    let from = start.offset().checked_sub(block.get_start().offset())?;
    let to = end.offset().checked_sub(block.get_start().offset())?;
    if from < 0 || to < from {
        return None;
    }
    let length = (to - from + 1) as usize;
    let mut bytes = vec![0u8; length];
    let read = block.get_bytes(start, &mut bytes);
    let bytes = &bytes[..read];
    if bytes.len() < pattern.len() {
        return None;
    }
    let index = bytes.windows(pattern.len()).position(|window| window == pattern)?;
    start.add(index as i64).ok()
}

/// Port of `ProgramMemoryUtil.locateString`: reports each place `search_string` occurs in `blocks`
/// and within `set` to `consumer`, until it asks for termination.
///
/// # Errors
/// [`CancelledException`] when the monitor is cancelled.
pub fn locate_string(
    search_string: &str,
    consumer: &dyn TerminatingConsumer<Address>,
    blocks: &[Arc<dyn MemoryBlock>],
    set: &dyn AddressSetView,
    monitor: &dyn TaskMonitor,
) -> Result<(), CancelledException> {
    monitor.set_message(&format!("Finding \"{search_string}\"."));
    let length = search_string.len() as i64;
    let bytes = search_string.as_bytes();
    for block in blocks {
        monitor.check_cancelled()?;
        let mut start = block.get_start();
        let end = block.get_end();
        loop {
            let Some(found) = find_bytes_in_block(block.as_ref(), &start, &end, bytes) else {
                break; // no more found in the block
            };
            if set.contains(&found) {
                consumer.accept(found.clone());
                if consumer.termination_requested() {
                    return Ok(());
                }
            }
            match found.add(length) {
                Ok(next) => start = next,
                Err(_) => break, // at the end of the address space
            }
            if start > end {
                break;
            }
        }
    }
    Ok(())
}

/// Port of `ProgramMemoryUtil.getDirectAddressBytes`: the bytes of `to_address` as a pointer of
/// the address's size, in the program's byte order.
pub fn get_direct_address_bytes(program: &dyn Program, to_address: &Address) -> Vec<u8> {
    let big_endian = program.get_memory().is_some_and(|m| m.is_big_endian());
    let size = (to_address.space().size() / 8).max(1) as usize;
    let word_offset = to_address.addressable_word_offset();
    let little = word_offset.to_le_bytes();
    let mut bytes = vec![0u8; size];
    for (i, byte) in bytes.iter_mut().enumerate() {
        // the low `size` bytes of the offset, least significant first for little endian
        let source = if big_endian { size - 1 - i } else { i };
        *byte = if source < little.len() { little[source] } else { 0 };
    }
    bytes
}

/// Port of `ProgramMemoryUtil.getImageBaseOffsets32Bytes`: the four bytes (least significant
/// first, whatever the program's byte order) of `to_address`'s offset from the image base.
pub fn get_image_base_offsets32_bytes(program: &dyn Program, _alignment: i32, to_address: &Address) -> Vec<u8> {
    let image_base = program.get_image_base().unwrap_or_else(|| Address::new(to_address.space().clone(), 0));
    let mut offset = to_address.subtract(&image_base);
    let mut bytes = vec![0u8; 4];
    for byte in bytes.iter_mut() {
        *byte = offset as u8;
        offset >>= 8;
    }
    bytes
}

/// `ProgramMemoryUtil.findBytePattern(Memory, List<MemoryBlock>, ...)`: every aligned occurrence
/// of `pattern` in the initialized `blocks`.
fn find_byte_pattern(
    blocks: &[Arc<dyn MemoryBlock>],
    pattern: &[u8],
    alignment: i32,
    found: &mut BTreeSet<Address>,
    monitor: &dyn TaskMonitor,
) -> Result<(), CancelledException> {
    for block in blocks {
        if !block.is_initialized() {
            continue;
        }
        let mut start = block.get_start();
        let end = block.get_end();
        loop {
            monitor.check_cancelled()?;
            let Some(address) = find_bytes_in_block(block.as_ref(), &start, &end, pattern) else { break };
            match address.add(1) {
                Ok(next) => start = next,
                Err(_) => {
                    if address.offset() % i64::from(alignment) == 0 {
                        found.insert(address);
                    }
                    break;
                }
            }
            if address.offset() % i64::from(alignment) == 0 {
                found.insert(address);
            }
            if start > end {
                break;
            }
        }
    }
    Ok(())
}

/// Port of `ProgramMemoryUtil.findDirectReferences(Program, List<MemoryBlock>, int, Address,
/// TaskMonitor)`: the addresses in `blocks` (every block of the program when `None`) where a
/// pointer to `to_address` is stored, at `alignment`.
///
/// # Errors
/// [`CancelledException`] when the monitor is cancelled.
pub fn find_direct_references(
    program: &dyn Program,
    blocks: Option<&[Arc<dyn MemoryBlock>]>,
    alignment: i32,
    to_address: &Address,
    monitor: &dyn TaskMonitor,
) -> Result<BTreeSet<Address>, CancelledException> {
    let address_bytes = get_direct_address_bytes(program, to_address);
    let all_blocks: Vec<Arc<dyn MemoryBlock>>;
    let blocks = match blocks {
        Some(blocks) => blocks,
        None => {
            all_blocks = program.get_memory().map(|m| m.get_blocks()).unwrap_or_default();
            &all_blocks
        }
    };
    let mut found = BTreeSet::new();
    find_byte_pattern(blocks, &address_bytes, alignment, &mut found, monitor)?;
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
    use crate::util::task::DummyMonitor;
    use std::sync::Mutex;

    struct Collector {
        found: Mutex<Vec<Address>>,
        stop_after: usize,
    }

    impl TerminatingConsumer<Address> for Collector {
        fn accept(&self, item: Address) {
            self.found.lock().unwrap().push(item);
        }
        fn termination_requested(&self) -> bool {
            self.found.lock().unwrap().len() >= self.stop_after
        }
    }

    #[test]
    fn blocks_are_found_by_name_prefix_within_the_set() {
        let Some(p) = x86_program(
            "blocks_are_found_by_name_prefix_within_the_set",
            &[
                Block { name: ".data", start: 0x1000, bytes: &[0; 16], execute: false },
                Block { name: ".data2", start: 0x2000, bytes: &[0; 16], execute: false },
                Block { name: ".rdata", start: 0x3000, bytes: &[0; 16], execute: false },
            ],
        ) else {
            return;
        };
        let everything = Program::get_memory(&p).unwrap().get_loaded_and_initialized_address_set();
        let blocks = get_memory_blocks_starting_with_name(&p, everything.as_ref(), ".data", &DummyMonitor).unwrap();
        let names: Vec<String> = blocks.iter().map(|b| b.get_name().to_string()).collect();
        assert_eq!(names, [".data", ".data2"]);

        let only_first = AddressSet::from_start_end(at(&p, 0x1000), at(&p, 0x100f));
        let blocks = get_memory_blocks_starting_with_name(&p, &only_first, ".data", &DummyMonitor).unwrap();
        assert_eq!(blocks.len(), 1);
        let blocks = get_memory_blocks_starting_with_name(&p, everything.as_ref(), ".text", &DummyMonitor).unwrap();
        assert!(blocks.is_empty());
    }

    #[test]
    fn a_string_is_located_wherever_it_occurs_until_termination_is_requested() {
        let mut bytes = [0u8; 32];
        bytes[2..5].copy_from_slice(b".?A");
        bytes[10..13].copy_from_slice(b".?A");
        bytes[20..23].copy_from_slice(b".?A");
        let Some(p) = x86_program(
            "a_string_is_located_wherever_it_occurs_until_termination_is_requested",
            &[Block { name: ".data", start: 0x1000, bytes: &bytes, execute: false }],
        ) else {
            return;
        };
        let set = Program::get_memory(&p).unwrap().get_loaded_and_initialized_address_set();
        let blocks = get_memory_blocks_starting_with_name(&p, set.as_ref(), ".data", &DummyMonitor).unwrap();
        let all = Collector { found: Mutex::new(Vec::new()), stop_after: usize::MAX };
        locate_string(".?A", &all, &blocks, set.as_ref(), &DummyMonitor).unwrap();
        let offsets: Vec<i64> = all.found.lock().unwrap().iter().map(|a| a.offset()).collect();
        assert_eq!(offsets, [0x1002, 0x100a, 0x1014]);

        let two = Collector { found: Mutex::new(Vec::new()), stop_after: 2 };
        locate_string(".?A", &two, &blocks, set.as_ref(), &DummyMonitor).unwrap();
        assert_eq!(two.found.lock().unwrap().len(), 2);

        // only the occurrences inside the set are reported
        let narrow = AddressSet::from_start_end(at(&p, 0x1008), at(&p, 0x1010));
        let one = Collector { found: Mutex::new(Vec::new()), stop_after: usize::MAX };
        locate_string(".?A", &one, &blocks, &narrow, &DummyMonitor).unwrap();
        let offsets: Vec<i64> = one.found.lock().unwrap().iter().map(|a| a.offset()).collect();
        assert_eq!(offsets, [0x100a]);
    }

    #[test]
    fn direct_references_are_the_aligned_stores_of_the_pointer_bytes() {
        // 8-byte little endian pointers to 0x4000 at offsets 0 and 24 (8-aligned) and at 12 (4-aligned)
        let mut bytes2 = [0u8; 32];
        bytes2[0..8].copy_from_slice(&0x4000u64.to_le_bytes());
        bytes2[12..20].copy_from_slice(&0x4000u64.to_le_bytes());
        bytes2[24..32].copy_from_slice(&0x4000u64.to_le_bytes());
        let Some(p) = x86_program(
            "direct_references_are_the_aligned_stores_of_the_pointer_bytes",
            &[Block { name: ".data", start: 0x1000, bytes: &bytes2, execute: false }],
        ) else {
            return;
        };
        let target = at(&p, 0x4000);
        assert_eq!(get_direct_address_bytes(&p, &target), 0x4000u64.to_le_bytes());
        let found = find_direct_references(&p, None, 8, &target, &DummyMonitor).unwrap();
        let offsets: Vec<i64> = found.iter().map(|a| a.offset()).collect();
        assert_eq!(offsets, [0x1000, 0x1018]);
        let found = find_direct_references(&p, None, 4, &target, &DummyMonitor).unwrap();
        let offsets: Vec<i64> = found.iter().map(|a| a.offset()).collect();
        assert_eq!(offsets, [0x1000, 0x100c, 0x1018]);
    }

    #[test]
    fn image_base_offsets_are_four_little_endian_bytes() {
        let Some(p) = x86_program("image_base_offsets_are_four_little_endian_bytes", &[]) else { return };
        Program::set_image_base(&p, at(&p, 0x1_4000_0000), true).unwrap();
        let bytes = get_image_base_offsets32_bytes(&p, 4, &at(&p, 0x1_4000_7000));
        assert_eq!(bytes, [0x00, 0x70, 0x00, 0x00]);
    }
}
