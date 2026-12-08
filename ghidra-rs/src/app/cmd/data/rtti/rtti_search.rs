//! The byte pattern searches the RTTI commands and the RTTI analyzer make: look in some memory
//! blocks for the bytes of a set of addresses and say where each was found.
//!
//! Java gives each pattern a `GenericMatchAction` that validates the hit in `apply`. A match
//! action here only records the hit (a key and the address), and the caller validates the hits
//! once the search is over, in the order the search found them, which is the order Java's
//! actions ran in.

use std::sync::{Arc, Mutex};

use crate::program::model::address::{Address, AddressSet};
use crate::program::model::listing::Program;
use crate::program::model::mem::MemoryBlock;
use crate::util::bytesearch::dummy_match_action::DummyMatchAction;
use crate::util::bytesearch::match_action::MatchAction;
use crate::util::bytesearch::memory_byte_pattern_searcher::{MemoryBytePatternSearcher, NoMatchHooks};
use crate::util::bytesearch::pattern::Pattern;
use crate::util::bytesearch::{DittedBitSequence, Match, PatternXmlParser};
use crate::util::xml::xml_exception::XmlException;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// A match action that notes `(key, address)` for each hit.
struct RecordingAction {
    key: usize,
    hits: Arc<Mutex<Vec<(usize, Address)>>>,
}

impl MatchAction for RecordingAction {
    fn apply(&self, _program: &dyn Program, addr: &Address, _match: &Match<Pattern>) {
        self.hits.lock().unwrap_or_else(|p| p.into_inner()).push((self.key, addr.clone()));
    }

    fn restore_xml(&mut self, parser: &mut PatternXmlParser) -> Result<(), XmlException> {
        DummyMatchAction::new().restore_xml(parser)
    }
}

/// Searches `blocks` for each of the `(key, bytes)` patterns (a pattern with no bytes is
/// skipped, as Java skips a `null` byte array) and returns the `(key, address)` of each hit in
/// the order the search found them.
///
/// # Errors
/// [`CancelledException`] when the user cancels.
pub fn search_blocks_for_bytes(
    name: &str,
    program: &dyn Program,
    blocks: &[Arc<dyn MemoryBlock>],
    patterns: Vec<(usize, Vec<u8>)>,
    monitor: &dyn TaskMonitor,
) -> Result<Vec<(usize, Address)>, CancelledException> {
    let hits = Arc::new(Mutex::new(Vec::new()));
    let mut searcher = MemoryBytePatternSearcher::with_name(name);
    for (key, bytes) in patterns {
        if bytes.is_empty() {
            continue;
        }
        let action = RecordingAction { key, hits: Arc::clone(&hits) };
        searcher.add_pattern(Pattern::from_parts(DittedBitSequence::from_bytes(bytes), 0, Vec::new(), vec![Box::new(action)]));
    }
    let mut search_set = AddressSet::new();
    for block in blocks {
        search_set.add_range(&block.get_start(), &block.get_end());
    }
    searcher.search_borrowed(program, Some(&search_set), monitor, &mut NoMatchHooks)?;
    let found = hits.lock().unwrap_or_else(|p| p.into_inner()).clone();
    Ok(found)
}
