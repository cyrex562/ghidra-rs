use std::sync::Arc;

use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::listing::Program;
use crate::program::model::mem::Memory;
use crate::util::bytesearch::address_match::AddressMatch;
use crate::util::bytesearch::bulk_pattern_searcher::BulkPatternSearcher;
use crate::util::bytesearch::match_action::MatchAction;
use crate::util::bytesearch::pattern::Pattern;
use crate::util::bytesearch::program_memory_searcher::ProgramMemorySearcher;
use crate::util::bytesearch::Match;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The two override points of Java's `MemoryBytePatternSearcher`: code run around the actions of
/// each match (a subclass overrode `preMatchApply`/`postMatchApply` to set up and flush state
/// shared by the actions of one pattern).
pub trait MatchHooks {
    /// Called just before any match rules are applied, with the actions from the pattern that
    /// matched and the address of the match.
    fn pre_match_apply(&mut self, _actions: &[Arc<dyn MatchAction>], _address: &Address) {}

    /// Called just after any match rules are applied. Can be used for cross post rule matching
    /// state application and cleanup.
    fn post_match_apply(&mut self, _actions: &[Arc<dyn MatchAction>], _address: &Address) {}
}

/// Hooks that do nothing: Java's base-class `preMatchApply`/`postMatchApply`.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoMatchHooks;

impl MatchHooks for NoMatchHooks {}

/// A program that answers only for its memory: what the byte source of a search over a borrowed
/// program reads through.
struct MemoryView {
    name: String,
    language_id: String,
    memory: Arc<dyn Memory>,
}

impl crate::framework::model::DomainObject for MemoryView {}

impl Program for MemoryView {
    fn get_name(&self) -> String {
        self.name.clone()
    }

    fn get_language_id(&self) -> String {
        self.language_id.clone()
    }

    fn get_memory(&self) -> Option<Arc<dyn Memory>> {
        Some(self.memory.clone())
    }
}

/// Multi pattern/mask/action memory searcher.
///
/// Port of `ghidra.util.bytesearch.MemoryBytePatternSearcher`. This is the legacy memory searcher
/// that specifically uses [`Pattern`] objects, which rely on patterns having actions that get
/// invoked as the pattern is found in memory. For a simpler, more generic bulk search of program
/// memory use [`ProgramMemorySearcher`]; for one that is not restricted to program memory use a
/// [`BulkPatternSearcher`] directly.
///
/// Patterns can be given at construction time or added one at a time. A pre-built
/// [`BulkPatternSearcher`] can be given instead, which is not compatible with adding patterns
/// later: adding one discards it and the searcher is rebuilt from only the patterns added after
/// construction. Once patterns have been added, call [`search`](Self::search) or
/// [`search_all`](Self::search_all).
///
/// # Deviations
///
/// * `search` takes the program as `Arc<dyn Program>`, as [`ProgramMemorySearcher`] does.
/// * The overridable `preMatchApply`/`postMatchApply` are the [`MatchHooks`] a caller passes to
///   [`search_with_hooks`](Self::search_with_hooks).
pub struct MemoryBytePatternSearcher {
    pattern_searcher: Option<BulkPatternSearcher<Pattern>>,
    pattern_list: Vec<Pattern>,
    search_name: String,
    /// Only search executable blocks.
    do_executable_blocks_only: bool,
}

impl MemoryBytePatternSearcher {
    /// Port of `MemoryBytePatternSearcher(String, List<Pattern>)`: created with a pre-created
    /// pattern list.
    pub fn new(search_name: &str, pattern_list: &[Pattern]) -> Self {
        MemoryBytePatternSearcher {
            pattern_searcher: None,
            pattern_list: pattern_list.to_vec(),
            search_name: search_name.to_string(),
            do_executable_blocks_only: false,
        }
    }

    /// Port of `MemoryBytePatternSearcher(String, BulkPatternSearcher<Pattern>)`: created with an
    /// initialized searcher.
    pub fn with_searcher(search_name: &str, searcher: BulkPatternSearcher<Pattern>) -> Self {
        MemoryBytePatternSearcher {
            pattern_searcher: Some(searcher),
            pattern_list: Vec::new(),
            search_name: search_name.to_string(),
            do_executable_blocks_only: false,
        }
    }

    /// Port of `MemoryBytePatternSearcher(String)`: created with no patterns, which must be added
    /// before searching.
    pub fn with_name(search_name: &str) -> Self {
        Self::new(search_name, &[])
    }

    /// Port of `addPattern(Pattern)`: adds a search pattern (bytes/mask/action).
    pub fn add_pattern(&mut self, pattern: Pattern) {
        self.pattern_list.push(pattern);
        self.pattern_searcher = None;
    }

    /// Port of `setSearchExecutableOnly(boolean)`.
    pub fn set_search_executable_only(&mut self, do_executable_blocks_only: bool) {
        self.do_executable_blocks_only = do_executable_blocks_only;
    }

    /// Port of `searchAll(Program, TaskMonitor)`: searches all initialized memory blocks and
    /// applies the actions on matches.
    ///
    /// # Errors
    /// [`CancelledException`] if canceled.
    pub fn search_all(&mut self, program: Arc<dyn Program>, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
        self.search(program, None, monitor)
    }

    /// Port of `search(Program, AddressSetView, TaskMonitor)`: searches the initialized memory
    /// for all patterns (bytes/mask/action), calling each matched pattern's actions. `search_set`
    /// restricts the search; `None` (Java's `null`) searches every initialized block. With
    /// [`set_search_executable_only`](Self::set_search_executable_only) the search is further
    /// restricted to executable blocks.
    ///
    /// # Errors
    /// [`CancelledException`] if canceled.
    pub fn search(
        &mut self,
        program: Arc<dyn Program>,
        search_set: Option<&dyn AddressSetView>,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        self.search_with_hooks(program, search_set, monitor, &mut NoMatchHooks)
    }

    /// [`search`](Self::search) with `hooks` called around each match's actions.
    ///
    /// # Errors
    /// [`CancelledException`] if canceled.
    pub fn search_with_hooks(
        &mut self,
        program: Arc<dyn Program>,
        search_set: Option<&dyn AddressSetView>,
        monitor: &dyn TaskMonitor,
        hooks: &mut dyn MatchHooks,
    ) -> Result<(), CancelledException> {
        let applied = program.clone();
        self.search_impl(program, applied.as_ref(), search_set, monitor, hooks)
    }

    /// [`search_with_hooks`](Self::search_with_hooks) over a program the caller only borrows, as
    /// an analyzer is lent the program it analyzes. Memory is read through the program's own
    /// memory handle and the actions are applied to `program` itself.
    ///
    /// # Errors
    /// [`CancelledException`] if canceled.
    pub fn search_borrowed(
        &mut self,
        program: &dyn Program,
        search_set: Option<&dyn AddressSetView>,
        monitor: &dyn TaskMonitor,
        hooks: &mut dyn MatchHooks,
    ) -> Result<(), CancelledException> {
        let memory = program.get_memory().expect("MemoryBytePatternSearcher requires a program with memory");
        let bytes: Arc<dyn Program> =
            Arc::new(MemoryView { name: Program::get_name(program), language_id: program.get_language_id(), memory });
        self.search_impl(bytes, program, search_set, monitor, hooks)
    }

    /// The search itself: bytes are read through `byte_program`, and each match's actions are
    /// applied to `applied_to`.
    fn search_impl(
        &mut self,
        byte_program: Arc<dyn Program>,
        applied_to: &dyn Program,
        search_set: Option<&dyn AddressSetView>,
        monitor: &dyn TaskMonitor,
        hooks: &mut dyn MatchHooks,
    ) -> Result<(), CancelledException> {
        if self.pattern_searcher.is_none() {
            self.pattern_searcher = Some(BulkPatternSearcher::new(self.pattern_list.clone()));
        }
        let searcher = self.pattern_searcher.clone().expect("built above");
        let mut memory_searcher = ProgramMemorySearcher::with_pattern_searcher(
            format!("{} Search", self.search_name),
            byte_program.clone(),
            searcher,
        );

        let memory = byte_program.get_memory().expect("MemoryBytePatternSearcher requires a program with memory");
        let mut set = match search_set {
            Some(set) => AddressSet::from_set(set),
            None => AddressSet::from_set(memory.get_all_initialized_address_set().as_ref()),
        };
        if self.do_executable_blocks_only {
            let mut execute_set = AddressSet::new();
            for block in memory.get_blocks() {
                if block.is_execute() {
                    execute_set.add_range(&block.get_start(), &block.get_end());
                }
            }
            set = set.intersect(&execute_set);
        }

        memory_searcher.search(
            &set,
            &mut |m| Self::process_match(applied_to, hooks, m),
            monitor,
        )
    }

    /// Port of the private `processMatch(Program, AddressMatch<Pattern>)`.
    fn process_match(program: &dyn Program, hooks: &mut dyn MatchHooks, address_match: AddressMatch<Pattern>) {
        let pattern = address_match.get_pattern();
        let addr = address_match.get_address();
        // the post rules work off the offset where the first pattern matched, not where its mark
        // starts. The address is at the mark offset, so subtract that back out
        let raw_pattern_offset = addr.offset() - pattern.get_mark_offset() as i64;
        if !pattern.check_post_rules(raw_pattern_offset) {
            return;
        }

        let match_actions = pattern.get_match_actions();
        hooks.pre_match_apply(match_actions, addr);
        let as_match = Match::new(pattern.clone(), address_match.get_start(), address_match.get_length());
        for action in match_actions {
            action.apply(program, addr, &as_match);
        }
        hooks.post_match_apply(match_actions, addr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
    use crate::program::database::program_db::ProgramDB;
    use crate::util::bytesearch::align_rule::AlignRule;
    use crate::util::bytesearch::generic_byte_sequence_pattern::GenericByteSequencePattern;
    use crate::util::bytesearch::generic_match_action::GenericMatchAction;
    use crate::util::bytesearch::post_rule::PostRule;
    use crate::util::task::DummyMonitor;

    /// Records the offsets it is applied at.
    struct Recorder {
        label: &'static str,
        log: Arc<Mutex<Vec<String>>>,
    }

    impl MatchAction for Recorder {
        fn apply(&self, _program: &dyn Program, addr: &Address, m: &Match<Pattern>) {
            self.log.lock().unwrap().push(format!("{}@{:x}+{}", self.label, addr.offset(), m.get_length()));
        }

        fn restore_xml(
            &mut self,
            _parser: &mut crate::util::bytesearch::PatternXmlParser,
        ) -> Result<(), crate::util::xml::xml_exception::XmlException> {
            Ok(())
        }
    }

    fn recorder_pattern(bytes: &[u8], mark: i32, rules: Vec<Box<dyn PostRule>>, log: &Arc<Mutex<Vec<String>>>) -> Pattern {
        Pattern::from_parts(
            crate::util::bytesearch::DittedBitSequence::from_bytes(bytes.to_vec()),
            mark,
            rules,
            vec![Box::new(Recorder { label: "hit", log: log.clone() })],
        )
    }

    const PROLOGUE: [u8; 4] = [0x55, 0x48, 0x89, 0xe5];

    /// An executable block at 0x1000 and a data block at 0x2000 with a prologue in each, and an
    /// executable block at 0x3000 holding one further prologue at an odd address.
    fn program(test: &str) -> Option<Arc<ProgramDB>> {
        let mut text = vec![0x90u8; 0x20];
        text[0x04..0x08].copy_from_slice(&PROLOGUE);
        let mut data = vec![0u8; 0x20];
        data[0x10..0x14].copy_from_slice(&PROLOGUE);
        let mut more = vec![0x90u8; 0x20];
        more[0x09..0x0d].copy_from_slice(&PROLOGUE);
        let p = x86_program(
            test,
            &[
                Block { name: ".text", start: 0x1000, bytes: &text, execute: true },
                Block { name: ".data", start: 0x2000, bytes: &data, execute: false },
                Block { name: ".more", start: 0x3000, bytes: &more, execute: true },
            ],
        )?;
        Some(Arc::new(p))
    }

    fn sorted(log: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
        let mut v = log.lock().unwrap().clone();
        v.sort();
        v
    }

    #[test]
    fn search_all_finds_matches_in_every_initialized_block() {
        let Some(program) = program("search_all_finds_matches_in_every_initialized_block") else { return };
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut searcher = MemoryBytePatternSearcher::new("test", &[recorder_pattern(&PROLOGUE, 0, vec![], &log)]);
        searcher.search_all(program.clone(), &DummyMonitor).unwrap();
        assert_eq!(sorted(&log), vec!["hit@1004+4", "hit@2010+4", "hit@3009+4"]);
    }

    #[test]
    fn executable_only_skips_non_executable_blocks() {
        let Some(program) = program("executable_only_skips_non_executable_blocks") else { return };
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut searcher = MemoryBytePatternSearcher::new("test", &[recorder_pattern(&PROLOGUE, 0, vec![], &log)]);
        searcher.set_search_executable_only(true);
        searcher.search_all(program.clone(), &DummyMonitor).unwrap();
        assert_eq!(sorted(&log), vec!["hit@1004+4", "hit@3009+4"]);
    }

    #[test]
    fn a_search_set_restricts_the_search() {
        let Some(program) = program("a_search_set_restricts_the_search") else { return };
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut searcher = MemoryBytePatternSearcher::with_name("test");
        searcher.add_pattern(recorder_pattern(&PROLOGUE, 0, vec![], &log));
        let mut set = AddressSet::new();
        set.add_range(&at(&program, 0x2000), &at(&program, 0x2fff));
        searcher.search(program.clone(), Some(&set), &DummyMonitor).unwrap();
        assert_eq!(sorted(&log), vec!["hit@2010+4"]);
        // a set reaching past memory only finds what is in initialized memory, and an
        // executable-only search intersects it with the executable blocks
        log.lock().unwrap().clear();
        let mut wide = AddressSet::new();
        wide.add_range(&at(&program, 0x0), &at(&program, 0x1_0000));
        searcher.set_search_executable_only(true);
        searcher.search(program.clone(), Some(&wide), &DummyMonitor).unwrap();
        assert_eq!(sorted(&log), vec!["hit@1004+4", "hit@3009+4"]);
    }

    #[test]
    fn post_rules_see_the_offset_of_the_pattern_start_not_its_mark() {
        let Some(program) = program("post_rules_see_the_offset_of_the_pattern_start_not_its_mark") else { return };
        let log = Arc::new(Mutex::new(Vec::new()));
        // `nop nop` then the prologue, marked on the prologue
        let mut bytes = vec![0x90, 0x90];
        bytes.extend_from_slice(&PROLOGUE);
        // the nops start at 0x1002 (for the prologue at 0x1004), which a 4-byte alignment
        // rejects, and at 0x3007 (for the prologue at 0x3009)
        let rule: Box<dyn PostRule> = Box::new(AlignRule::with_offset_and_mask(0, 0x3));
        let mut searcher = MemoryBytePatternSearcher::new("test", &[recorder_pattern(&bytes, 2, vec![rule], &log)]);
        searcher.search_all(program.clone(), &DummyMonitor).unwrap();
        assert!(sorted(&log).is_empty(), "{:?}", sorted(&log));

        // a 2-byte alignment accepts the nops at 0x1002 but not those at 0x3007
        let rule: Box<dyn PostRule> = Box::new(AlignRule::with_offset_and_mask(0, 0x1));
        let mut searcher = MemoryBytePatternSearcher::new("test", &[recorder_pattern(&bytes, 2, vec![rule], &log)]);
        searcher.search_all(program.clone(), &DummyMonitor).unwrap();
        // reported at the mark: the prologue's address
        assert_eq!(sorted(&log), vec!["hit@1004+6"]);
    }

    #[test]
    fn hooks_run_around_the_actions_of_each_match() {
        struct Hooks(Arc<Mutex<Vec<String>>>);
        impl MatchHooks for Hooks {
            fn pre_match_apply(&mut self, actions: &[Arc<dyn MatchAction>], address: &Address) {
                self.0.lock().unwrap().push(format!("pre{}@{:x}", actions.len(), address.offset()));
            }
            fn post_match_apply(&mut self, _actions: &[Arc<dyn MatchAction>], address: &Address) {
                self.0.lock().unwrap().push(format!("post@{:x}", address.offset()));
            }
        }
        let Some(program) = program("hooks_run_around_the_actions_of_each_match") else { return };
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut searcher = MemoryBytePatternSearcher::new("test", &[recorder_pattern(&PROLOGUE, 0, vec![], &log)]);
        searcher.set_search_executable_only(true);
        searcher
            .search_with_hooks(program.clone(), None, &DummyMonitor, &mut Hooks(log.clone()))
            .unwrap();
        assert_eq!(
            log.lock().unwrap().clone(),
            vec!["pre1@1004", "hit@1004+4", "post@1004", "pre1@3009", "hit@3009+4", "post@3009"]
        );
    }

    #[test]
    fn adding_a_pattern_after_a_prebuilt_searcher_rebuilds_from_the_added_patterns_only() {
        let Some(program) = program("adding_a_pattern_after_a_prebuilt_searcher") else { return };
        let log = Arc::new(Mutex::new(Vec::new()));
        let prebuilt = BulkPatternSearcher::new(vec![recorder_pattern(&PROLOGUE, 0, vec![], &log)]);
        let mut searcher = MemoryBytePatternSearcher::with_searcher("test", prebuilt);
        searcher.search_all(program.clone(), &DummyMonitor).unwrap();
        assert_eq!(sorted(&log).len(), 3);
        log.lock().unwrap().clear();
        // Java: the prebuilt searcher is dropped; only the added pattern is searched for
        let other = GenericByteSequencePattern::new(&[0xcc], GenericMatchAction::new(())).into_pattern();
        searcher.add_pattern(other);
        searcher.search_all(program.clone(), &DummyMonitor).unwrap();
        assert!(sorted(&log).is_empty());
    }
}
