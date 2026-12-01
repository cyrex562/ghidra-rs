//! Port of `ghidra.program.util.string.AbstractStringSearcher`: the scan over a program's memory
//! that string searchers share.
//!
//! # Shape
//!
//! Java's abstract class has instance state (the program, the matchers, the alignment) and one
//! abstract method (`processSequence`), so, as the shape rules say for such a class, it is split
//! into a shared-state struct, [`StringSearcherBase`], and a trait, [`AbstractStringSearcher`],
//! that supplies the abstract method and the scan built on the base.
//!
//! The matchers are stateful scratch space of a scan, kept in a `RefCell` so that a scan only
//! needs `&self` (the callback and `process_sequence` run while the matchers are borrowed).
//!
//! Java holds the `Program` and reads its memory a byte at a time through a `MemBuffer`; here the
//! base holds the program's [`Memory`] and reads each range in blocks, giving a byte that cannot
//! be read the value Java's `getByte` falls back to (`-1`, which is `0xFF`).

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use crate::program::model::address::{Address, AddressRange, AddressSet, AddressSetView};
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::string_data_type::StringDataType;
use crate::program::model::data::unicode32_data_type::Unicode32DataType;
use crate::program::model::data::unicode_data_type::UnicodeDataType;
use crate::program::model::lang::Endian;
use crate::program::model::mem::Memory;
use crate::program::util::string::found_string::FoundString;
use crate::program::util::string::found_string_callback::FoundStringCallback;
use crate::util::ascii::{CharSetRecognizer, CharWidth, MultiByteCharMatcher, Sequence};
use crate::util::task::TaskMonitor;

/// How many bytes of a range are read from memory at once.
const READ_BLOCK_SIZE: usize = 0x10000;

/// The byte a scan sees where memory cannot be read: Java's `getByte` answers `-1`.
const UNREADABLE_BYTE: u8 = 0xFF;

/// A character set the several matchers of a searcher share.
struct SharedCharSet(Rc<dyn CharSetRecognizer>);

impl CharSetRecognizer for SharedCharSet {
    fn contains(&self, c: i32) -> bool {
        self.0.contains(c)
    }
}

/// The data type that defines strings of `width`-wide characters (Java's
/// `Sequence.getStringDataType()` as `MultiByteCharMatcher.getSequence` assigns it).
fn string_data_type_of(width: CharWidth) -> Arc<dyn DataType> {
    match width {
        CharWidth::Utf8 => StringDataType::data_type(),
        CharWidth::Utf16 => UnicodeDataType::data_type(),
        CharWidth::Utf32 => Unicode32DataType::data_type(),
    }
}

/// The state of an `AbstractStringSearcher`: the memory searched, the matchers (one per character
/// width and byte offset) and the alignment of a string's start.
pub struct StringSearcherBase {
    memory: Arc<dyn Memory>,
    matchers: RefCell<Vec<MultiByteCharMatcher>>,
    alignment: i32,
}

impl StringSearcherBase {
    /// Port of the `AbstractStringSearcher(Program, CharSetRecognizer, int, int, boolean, boolean,
    /// boolean)` constructor, over the program's `memory` and its byte order.
    pub fn new(
        memory: Arc<dyn Memory>,
        big_endian: bool,
        char_set: Rc<dyn CharSetRecognizer>,
        minimum_string_size: i32,
        alignment: i32,
        include_utf8: bool,
        include_utf16: bool,
        include_utf32: bool,
    ) -> Self {
        let endian = if big_endian { Endian::Big } else { Endian::Little };
        let matcher = |width: CharWidth, offset: i32| {
            MultiByteCharMatcher::new(
                minimum_string_size,
                Box::new(SharedCharSet(char_set.clone())),
                width,
                endian,
                alignment,
                offset,
            )
        };

        let mut matchers = Vec::new();
        if include_utf8 {
            matchers.push(matcher(CharWidth::Utf8, 0));
        }
        if include_utf16 {
            // addUTF16Matchers
            matchers.push(matcher(CharWidth::Utf16, 0));
            if alignment == 1 {
                matchers.push(matcher(CharWidth::Utf16, 1));
            }
        }
        if include_utf32 {
            // addUTF32Matchers
            matchers.push(matcher(CharWidth::Utf32, 0));
            if alignment == 2 || alignment == 1 {
                matchers.push(matcher(CharWidth::Utf32, 2));
            }
            if alignment == 1 {
                matchers.push(matcher(CharWidth::Utf32, 1));
                matchers.push(matcher(CharWidth::Utf32, 3));
            }
        }

        StringSearcherBase { memory, matchers: RefCell::new(matchers), alignment }
    }

    /// The alignment of a string's start. Port of `getAlignment()`.
    pub fn get_alignment(&self) -> i32 {
        self.alignment
    }

    /// The memory searched.
    pub fn memory(&self) -> &Arc<dyn Memory> {
        &self.memory
    }

    /// The part of `address_set` to search: its intersection with the loaded and initialized
    /// memory, or with all initialized memory. Port of `updateAddressesToSearch(AddressSetView,
    /// boolean)`.
    pub fn update_addresses_to_search(
        &self,
        address_set: &dyn AddressSetView,
        use_loaded_blocks_only: bool,
    ) -> AddressSet {
        if use_loaded_blocks_only {
            address_set.intersect(self.memory.get_loaded_and_initialized_address_set().as_ref())
        } else {
            address_set.intersect(self.memory.get_all_initialized_address_set().as_ref())
        }
    }

    /// Port of `adjustRangeForAlignment(AddressRange)`: the range from its first aligned address.
    ///
    /// As in Java, a start moved past the range's end gives the range between the two (the
    /// address range constructor orders its arguments).
    fn adjust_range_for_alignment(&self, range: &AddressRange) -> AddressRange {
        if self.alignment == 1 {
            return range.clone();
        }
        let offset = range.min_address().offset();
        let modulo = offset % i64::from(self.alignment);
        if modulo == 0 {
            return range.clone();
        }
        let new_start = range.min_address().space().address(offset + i64::from(self.alignment) - modulo);
        AddressRange::new(new_start, range.max_address().clone())
    }

    /// The next `buffer.len()` bytes of memory from `address`; any that cannot be read are
    /// `0xFF`.
    fn read_block(&self, address: &Address, buffer: &mut [u8]) {
        let read = self.memory.get_bytes(address, buffer);
        if read >= buffer.len() {
            return;
        }
        for (i, byte) in buffer.iter_mut().enumerate().skip(read) {
            *byte = address
                .add(i as i64)
                .ok()
                .and_then(|at| self.memory.get_byte(&at).ok())
                .unwrap_or(UNREADABLE_BYTE);
        }
    }

    /// Port of `search(AddressSetView, FoundStringCallback, boolean, TaskMonitor)`, handing each
    /// sequence a matcher finds to `process`, in the order Java does.
    ///
    /// `address_set` of `None` is all the memory; the set searched is returned.
    pub fn search(
        &self,
        address_set: Option<&dyn AddressSetView>,
        callback: &mut dyn FoundStringCallback,
        search_loaded_memory_blocks_only: bool,
        monitor: &dyn TaskMonitor,
        process: &dyn Fn(&mut dyn FoundStringCallback, &Sequence, &Address, Arc<dyn DataType>),
    ) -> AddressSet {
        let everything;
        let address_set: &dyn AddressSetView = match address_set {
            Some(set) => set,
            None => {
                everything = AddressSet::from_set(self.memory.get_all_initialized_address_set().as_ref());
                &everything
            }
        };

        let updated = self.update_addresses_to_search(address_set, search_loaded_memory_blocks_only);

        monitor.initialize(i64::try_from(address_set.num_addresses()).unwrap_or(i64::MAX));
        for range in updated.address_ranges() {
            if monitor.is_cancelled() {
                return updated;
            }
            self.search_range(&range, callback, monitor, process);
        }
        updated
    }

    /// Port of `searchRange(AddressRange, FoundStringCallback, TaskMonitor)`.
    fn search_range(
        &self,
        range: &AddressRange,
        callback: &mut dyn FoundStringCallback,
        monitor: &dyn TaskMonitor,
        process: &dyn Fn(&mut dyn FoundStringCallback, &Sequence, &Address, Arc<dyn DataType>),
    ) {
        let mut matchers = self.matchers.borrow_mut();
        for matcher in matchers.iter_mut() {
            matcher.reset();
        }
        let range = self.adjust_range_for_alignment(range);
        let start = range.min_address().clone();
        let length = range.length();

        let mut buffer = vec![0u8; READ_BLOCK_SIZE.min(length as usize)];
        let mut done: u64 = 0;
        while done < length {
            if monitor.is_cancelled() {
                return;
            }
            let count = buffer.len().min((length - done) as usize);
            let block_start = start.add_wrap(done as i64);
            self.read_block(&block_start, &mut buffer[..count]);
            for (i, &byte) in buffer[..count].iter().enumerate() {
                let index = done + i as u64;
                if index % 1000 == 999 {
                    monitor.increment_progress(1000);
                }
                for matcher in matchers.iter_mut() {
                    if matcher.add(byte) {
                        let sequence = matcher.get_sequence().expect("a matcher that matched has a sequence");
                        process(callback, &sequence, &start, string_data_type_of(matcher.char_width()));
                    }
                }
            }
            done += count as u64;
        }

        for matcher in matchers.iter_mut() {
            if matcher.end_sequence() {
                let sequence = matcher.get_sequence().expect("a matcher that matched has a sequence");
                process(callback, &sequence, &start, string_data_type_of(matcher.char_width()));
            }
        }
    }

    /// Port of `getFoundString(MemBuffer, Sequence, DataType)`: the string of `sequence` in a
    /// buffer that begins at `buffer_start`.
    pub fn get_found_string(
        &self,
        buffer_start: &Address,
        sequence: &Sequence,
        string_data_type: Arc<dyn DataType>,
    ) -> FoundString {
        let address = buffer_start.add_wrap(sequence.get_start());
        FoundString::new(address, sequence.get_length(), string_data_type)
    }
}

/// A searcher of memory for strings; what a concrete one adds to [`StringSearcherBase`] is what
/// it does with each sequence found.
///
/// Port of `ghidra.program.util.string.AbstractStringSearcher`.
pub trait AbstractStringSearcher {
    /// The shared state.
    fn base(&self) -> &StringSearcherBase;

    /// Port of the abstract `processSequence(FoundStringCallback, Sequence, MemBuffer)`:
    /// `buffer_start` is where the sequence's offsets start (the memory buffer's address), and
    /// `string_data_type` is the data type of the matcher that found it.
    fn process_sequence(
        &self,
        callback: &mut dyn FoundStringCallback,
        sequence: &Sequence,
        buffer_start: &Address,
        string_data_type: Arc<dyn DataType>,
    );

    /// Searches `address_set` for strings, calling `callback` with each found; see
    /// [`StringSearcherBase::search`]. Port of `search(AddressSetView, FoundStringCallback,
    /// boolean, TaskMonitor)`.
    fn search(
        &self,
        address_set: Option<&dyn AddressSetView>,
        callback: &mut dyn FoundStringCallback,
        search_loaded_memory_blocks_only: bool,
        monitor: &dyn TaskMonitor,
    ) -> AddressSet {
        self.base().search(address_set, callback, search_loaded_memory_blocks_only, monitor, &|cb, sequence, start, dt| {
            self.process_sequence(cb, sequence, start, dt)
        })
    }

    /// Port of `getAlignment()`.
    fn get_alignment(&self) -> i32 {
        self.base().get_alignment()
    }
}
