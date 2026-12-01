use std::hash::Hash;
use std::io;
use std::sync::Arc;

use crate::util::bytesearch::byte_pattern::BytePattern;
use crate::util::bytesearch::ditted_bit_sequence::DittedBitSequence;
use crate::util::bytesearch::match_action::MatchAction;
use crate::util::bytesearch::pattern_factory::PatternFactory;
use crate::util::bytesearch::pattern_pair_set::PatternPairSet;
use crate::util::bytesearch::post_rule::PostRule;
use crate::util::bytesearch::PatternXmlParser;
use crate::util::xml::non_threaded_xml_pull_parser_impl::NonThreadedXmlPullParserImpl;
use crate::util::xml::spec_xml_utils;
use crate::util::xml::xml_element::XmlElement;
use crate::util::xml::xml_exception::XmlException;
use crate::util::xml::xml_pull_parser::XmlPullParser;

/// An association of a [`DittedBitSequence`] to match, a set of post rules checked after a
/// match is found, and a set of actions to take if the pattern matches.
///
/// Port of `ghidra.util.bytesearch.Pattern`. Java's `Pattern extends DittedBitSequence`; per
/// this crate's composition-over-inheritance convention the base sequence is a field rather
/// than faked via a trait default or blanket impl. The Java class has no subclasses that
/// override any of its behavior (`GenericByteSequencePattern` only adds specialized
/// constructors; a test-only `TestPattern` overrides `toString()`, not part of this trait
/// surface), so per this crate's shape rule for a concrete class with no genuinely abstract
/// methods, this ports as a `struct` rather than a `struct` + `trait` split -- the fields and
/// all (non-abstract) methods live directly on `Pattern`.
///
/// This was a `seam_stubs.rs` placeholder (`pub trait Pattern: Send + Sync { ... }`) that
/// [`MatchAction`], [`PostRule`], [`DummyMatchAction`](super::DummyMatchAction), and
/// [`GenericMatchAction`](super::GenericMatchAction) were built against before this class had
/// its own port; those were all edited in this same change to use `&Pattern`/`Match<Pattern>`
/// (a concrete reference/value) instead of `&dyn Pattern`/`Match<Box<dyn Pattern>>`, since
/// nothing in this crate actually needs `Pattern` as a trait object.
///
/// # Sharing and equality
///
/// Post rules and match actions are held behind `Arc`, so a `Pattern` is cheap to `Clone` --
/// [`BulkPatternSearcher`](super::BulkPatternSearcher) and
/// [`ProgramMemorySearcher`](super::ProgramMemorySearcher) copy patterns into their match
/// results. Two patterns are equal when their sequences, mark offsets and the identity of their
/// rules and actions are equal. (Java compares only the sequence; the searcher caches states by
/// pattern equality, so two patterns that differ only in their actions would be merged there and
/// one set of actions silently lost.)
///
/// # XML
///
/// [`Pattern::restore_xml`], [`Pattern::restore_xml_attributes`] and
/// [`Pattern::read_patterns`] drive the crate's real XML pull parser through the dyn-compatible
/// [`PatternXmlParser`]. [`PostRule::restore_xml`] and [`MatchAction::restore_xml`] take it too.
#[derive(Default, Clone)]
pub struct Pattern {
    sequence: DittedBitSequence,
    mark_offset: i32,
    postrule: Vec<Arc<dyn PostRule>>,
    actions: Vec<Arc<dyn MatchAction>>,
}

impl PartialEq for Pattern {
    fn eq(&self, other: &Self) -> bool {
        self.sequence == other.sequence
            && self.mark_offset == other.mark_offset
            && same_arcs(&self.postrule, &other.postrule)
            && same_arcs(&self.actions, &other.actions)
    }
}

impl Eq for Pattern {}

impl std::hash::Hash for Pattern {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.sequence.hash(state);
        self.mark_offset.hash(state);
        self.postrule.len().hash(state);
        self.actions.len().hash(state);
    }
}

fn same_arcs<T: ?Sized>(a: &[Arc<T>], b: &[Arc<T>]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| Arc::ptr_eq(x, y))
}

impl Pattern {
    /// Constructs an empty pattern. Use [`Pattern::from_parts`] or XML restoration to
    /// initialize it.
    ///
    /// Port of the no-arg `Pattern()` constructor.
    pub fn new() -> Self {
        Self::default()
    }

    /// Constructs the pattern based on a [`DittedBitSequence`], a match offset, post matching
    /// rules, and a set of actions to take when the match occurs.
    ///
    /// Port of `Pattern(DittedBitSequence, int, PostRule[], MatchAction[])`.
    pub fn from_parts(
        seq: DittedBitSequence,
        offset: i32,
        post_rules: Vec<Box<dyn PostRule>>,
        actions: Vec<Box<dyn MatchAction>>,
    ) -> Self {
        Pattern {
            sequence: seq,
            mark_offset: offset,
            postrule: post_rules.into_iter().map(Arc::from).collect(),
            actions: actions.into_iter().map(Arc::from).collect(),
        }
    }

    /// [`Pattern::from_parts`] for rules and actions that already live behind `Arc`, so patterns
    /// built from one `<postpatterns>` block share them (Java shares the array).
    pub fn from_shared_parts(
        seq: DittedBitSequence,
        offset: i32,
        post_rules: Vec<Arc<dyn PostRule>>,
        actions: Vec<Arc<dyn MatchAction>>,
    ) -> Self {
        Pattern { sequence: seq, mark_offset: offset, postrule: post_rules, actions }
    }

    /// Returns the underlying ditted bit sequence.
    pub fn sequence(&self) -> &DittedBitSequence {
        &self.sequence
    }

    /// Port of `getPostRules()`.
    pub fn get_post_rules(&self) -> &[Arc<dyn PostRule>] {
        &self.postrule
    }

    /// Port of `getMatchActions()`.
    pub fn get_match_actions(&self) -> &[Arc<dyn MatchAction>] {
        &self.actions
    }

    /// Port of `setMatchActions(MatchAction[])`.
    pub fn set_match_actions(&mut self, actions: Vec<Box<dyn MatchAction>>) {
        self.actions = actions.into_iter().map(Arc::from).collect();
    }

    /// Port of `getMarkOffset()`.
    pub fn get_mark_offset(&self) -> i32 {
        self.mark_offset
    }

    /// Checks that the possible post rules are satisfied.
    ///
    /// Port of `checkPostRules(long)`.
    pub fn check_post_rules(&self, offset: i64) -> bool {
        self.postrule.iter().all(|rule| rule.apply(self, offset))
    }

    /// Restores this pattern's mark offset from a `mark` XML attribute value, mirroring the
    /// `mark` attribute handling in `restoreXml(XmlPullParser, PatternFactory)`. See the
    /// struct's own docs for why the rest of `restoreXml` (the `<data>` tag and post-rule /
    /// match-action child tags) cannot be restored through the dyn-compatible `XmlPullParser`
    /// seam this crate's `Pattern` callers are built against.
    pub fn restore_xml_mark_attribute(&mut self, mark_attribute: Option<&str>) -> io::Result<()> {
        self.mark_offset = 0;
        if let Some(mark) = mark_attribute {
            self.mark_offset = mark.parse::<i32>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, format!("bad mark attribute: {mark}"))
            })?;
        }
        Ok(())
    }

    /// Port of `restoreXmlAttributes(ArrayList<PostRule>, ArrayList<MatchAction>, XmlPullParser,
    /// PatternFactory)`: reads the run of post-rule and match-action child tags at the parser's
    /// position, asking `factory` for each tag's object by name.
    ///
    /// # Errors
    /// An [`XmlException`] for a tag the factory knows neither as a post rule nor as a match
    /// action (`Bad <pattern> subtag`), or whatever a rule or action reports restoring itself.
    pub fn restore_xml_attributes(
        postrulelist: &mut Vec<Box<dyn PostRule>>,
        actionlist: &mut Vec<Box<dyn MatchAction>>,
        parser: &mut PatternXmlParser,
        factory: &dyn PatternFactory,
    ) -> Result<(), XmlException> {
        while parser.has_next() && parser.peek().is_start() {
            let name = parser.peek().get_name().to_string();
            if let Some(mut rule) = factory.get_post_rule_by_name(&name) {
                rule.restore_xml(parser)?;
                postrulelist.push(rule);
            } else if let Some(mut action) = factory.get_match_action_by_name(&name) {
                action.restore_xml(parser)?;
                actionlist.push(action);
            } else {
                return Err(XmlException::with_message("Bad <pattern> subtag"));
            }
        }
        Ok(())
    }

    /// Port of `restoreXml(XmlPullParser, PatternFactory)`: restores this pattern from a
    /// `<pattern mark="..."> <data>...</data> rules/actions </pattern>` element. With no
    /// `factory` the rule and action tags are not read (Java's `pfactory != null` check).
    ///
    /// # Errors
    /// An [`XmlException`] when the element is not `<pattern>`, its `<data>` is malformed, or a
    /// child tag cannot be restored.
    pub fn restore_xml(
        &mut self,
        parser: &mut PatternXmlParser,
        factory: Option<&dyn PatternFactory>,
    ) -> Result<(), XmlException> {
        self.mark_offset = 0;
        let mut postrulelist: Vec<Box<dyn PostRule>> = Vec::new();
        let mut actionlist: Vec<Box<dyn MatchAction>> = Vec::new();
        let element = parser.start(&["pattern"])?;
        if let Some(mark) = element.get_attribute("mark") {
            self.mark_offset = spec_xml_utils::decode_int(Some(&mark));
        }
        let moff = self.sequence.restore_xml_data(parser)?;
        if moff >= 0 {
            self.mark_offset = moff;
        }
        if let Some(factory) = factory {
            Self::restore_xml_attributes(&mut postrulelist, &mut actionlist, parser, factory)?;
        }
        parser.end()?;
        self.actions = actionlist.into_iter().map(Arc::from).collect();
        self.postrule = postrulelist.into_iter().map(Arc::from).collect();
        Ok(())
    }

    /// Port of `readPatterns(ResourceFile, ArrayList<Pattern>, PatternFactory)` for a pattern
    /// file whose text is already in hand: reads a `<patternlist>` and appends every pattern to
    /// `patlist`. A `<patternpairs>` entry contributes the final patterns its pre/post
    /// combinations make ([`PatternPairSet::create_final_patterns`]); any other entry is read as
    /// a `<pattern>`. `name` identifies the file in parse errors.
    ///
    /// # Errors
    /// An [`XmlException`] for malformed XML or a malformed pattern.
    pub fn read_patterns(
        xml: &str,
        name: &str,
        patlist: &mut Vec<Pattern>,
        factory: &dyn PatternFactory,
    ) -> Result<(), XmlException> {
        let mut parser = NonThreadedXmlPullParserImpl::from_str(xml, name, None, false)
            .map_err(|e| XmlException::with_message(format!("{name}: {e}")))?;
        parser.start(&["patternlist"])?;
        while parser.has_next() && parser.peek().is_start() {
            if parser.peek().get_name() == "patternpairs" {
                let mut pairset = PatternPairSet::new();
                pairset.restore_xml(&mut parser, Some(factory))?;
                pairset.create_final_patterns(patlist);
            } else {
                let mut pat = Pattern::new();
                pat.restore_xml(&mut parser, Some(factory))?;
                patlist.push(pat);
            }
        }
        parser.end()?;
        Ok(())
    }
}

impl BytePattern for Pattern {
    /// Port of `getPreSequenceLength()` via `DittedBitSequence::size()` (inherited unchanged).
    fn size(&self) -> usize {
        self.sequence.size()
    }

    /// Inherited unchanged from `DittedBitSequence.isMatch(int, int)`.
    fn is_match(&self, pattern_offset: usize, byte_value: u8) -> bool {
        self.sequence.is_match(pattern_offset, byte_value)
    }

    /// Port of `Pattern.getPreSequenceLength()`, which overrides
    /// `DittedBitSequence.getPreSequenceLength()` (always `0`) to return `markOffset` instead:
    /// within the pattern, this is the "marked" byte to report the match position at.
    fn pre_sequence_length(&self) -> usize {
        self.mark_offset.max(0) as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::bytesearch::test_parser;

    struct RecordingPostRule {
        satisfied: bool,
    }

    impl PostRule for RecordingPostRule {
        fn apply(&self, _pat: &Pattern, _matchoffset: i64) -> bool {
            self.satisfied
        }

        fn restore_xml(&mut self, _parser: &mut PatternXmlParser) -> Result<(), XmlException> {
            Ok(())
        }
    }

    #[test]
    fn new_is_empty_and_matches_default() {
        let pattern = Pattern::new();
        assert_eq!(pattern.get_mark_offset(), 0);
        assert!(pattern.get_post_rules().is_empty());
        assert!(pattern.get_match_actions().is_empty());
        assert_eq!(pattern.size(), 0);
    }

    #[test]
    fn from_parts_carries_sequence_and_mark_offset() {
        let seq = DittedBitSequence::from_bytes(vec![0xDE, 0xAD]);
        let pattern = Pattern::from_parts(seq, 1, Vec::new(), Vec::new());
        assert_eq!(pattern.get_mark_offset(), 1);
        assert_eq!(pattern.size(), 2);
    }

    #[test]
    fn pre_sequence_length_returns_mark_offset_not_zero() {
        // DittedBitSequence::pre_sequence_length() (the base Java class) always returns 0;
        // Pattern overrides it to return markOffset instead.
        let seq = DittedBitSequence::from_bytes(vec![1, 2, 3]);
        let pattern = Pattern::from_parts(seq, 2, Vec::new(), Vec::new());
        assert_eq!(pattern.pre_sequence_length(), 2);

        let base = DittedBitSequence::from_bytes(vec![1, 2, 3]);
        assert_eq!(base.pre_sequence_length(), 0);
    }

    #[test]
    fn is_match_delegates_to_sequence() {
        let seq = DittedBitSequence::from_bytes(vec![0xAB]);
        let pattern = Pattern::from_parts(seq, 0, Vec::new(), Vec::new());
        assert!(pattern.is_match(0, 0xAB));
        assert!(!pattern.is_match(0, 0xAC));
    }

    #[test]
    fn set_match_actions_replaces_actions() {
        let mut pattern = Pattern::new();
        assert!(pattern.get_match_actions().is_empty());
        pattern.set_match_actions(vec![Box::new(crate::util::bytesearch::DummyMatchAction::new())]);
        assert_eq!(pattern.get_match_actions().len(), 1);
    }

    #[test]
    fn check_post_rules_true_when_all_rules_satisfied() {
        let pattern = Pattern::from_parts(
            DittedBitSequence::new(),
            0,
            vec![
                Box::new(RecordingPostRule { satisfied: true }),
                Box::new(RecordingPostRule { satisfied: true }),
            ],
            Vec::new(),
        );
        assert!(pattern.check_post_rules(42));
    }

    #[test]
    fn check_post_rules_false_when_any_rule_fails() {
        let pattern = Pattern::from_parts(
            DittedBitSequence::new(),
            0,
            vec![
                Box::new(RecordingPostRule { satisfied: true }),
                Box::new(RecordingPostRule { satisfied: false }),
            ],
            Vec::new(),
        );
        assert!(!pattern.check_post_rules(7));
    }

    #[test]
    fn check_post_rules_true_with_no_rules() {
        let pattern = Pattern::new();
        assert!(pattern.check_post_rules(0));
    }

    #[test]
    fn restore_xml_mark_attribute_parses_present_value() {
        let mut pattern = Pattern::new();
        pattern.restore_xml_mark_attribute(Some("3")).expect("should parse");
        assert_eq!(pattern.get_mark_offset(), 3);
    }

    #[test]
    fn restore_xml_mark_attribute_defaults_to_zero_when_absent() {
        let mut pattern = Pattern::from_parts(DittedBitSequence::new(), 5, Vec::new(), Vec::new());
        pattern.restore_xml_mark_attribute(None).expect("should not error");
        assert_eq!(pattern.get_mark_offset(), 0);
    }

    #[test]
    fn restore_xml_mark_attribute_errors_on_bad_value() {
        let mut pattern = Pattern::new();
        assert!(pattern.restore_xml_mark_attribute(Some("not-a-number")).is_err());
    }
}

#[cfg(test)]
mod xml_tests {
    use super::*;
    use crate::util::bytesearch::{test_parser, AlignRule, DummyMatchAction};

    struct Factory;

    impl PatternFactory for Factory {
        fn get_match_action_by_name(&self, nm: &str) -> Option<Box<dyn MatchAction>> {
            (nm == "dummy").then(|| Box::new(DummyMatchAction::new()) as Box<dyn MatchAction>)
        }

        fn get_post_rule_by_name(&self, nm: &str) -> Option<Box<dyn PostRule>> {
            (nm == "align").then(|| Box::new(AlignRule::new()) as Box<dyn PostRule>)
        }
    }

    #[test]
    fn restore_xml_reads_mark_data_rules_and_actions() {
        let xml = "<pattern mark=\"1\"><data>0x55 0x48 0x89</data><align mark=\"0\" bits=\"2\"/><dummy/></pattern>";
        let mut pattern = Pattern::new();
        pattern.restore_xml(&mut test_parser(xml), Some(&Factory)).unwrap();
        assert_eq!(pattern.get_mark_offset(), 1);
        assert_eq!(pattern.size(), 3);
        assert_eq!(pattern.get_post_rules().len(), 1);
        assert_eq!(pattern.get_match_actions().len(), 1);
        assert!(pattern.check_post_rules(8));
        assert!(!pattern.check_post_rules(9));
    }

    #[test]
    fn a_star_in_the_data_overrides_the_mark_attribute() {
        let xml = "<pattern mark=\"1\"><data>0x55 * 0x48</data></pattern>";
        let mut pattern = Pattern::new();
        pattern.restore_xml(&mut test_parser(xml), Some(&Factory)).unwrap();
        assert_eq!(pattern.get_mark_offset(), 1);
        let xml = "<pattern><data>0x55 0x48 * 0x89</data></pattern>";
        pattern.restore_xml(&mut test_parser(xml), Some(&Factory)).unwrap();
        assert_eq!(pattern.get_mark_offset(), 2);
    }

    #[test]
    fn an_unknown_subtag_is_bad() {
        let xml = "<pattern><data>0x55</data><bogus/></pattern>";
        let err = Pattern::new().restore_xml(&mut test_parser(xml), Some(&Factory)).unwrap_err();
        assert_eq!(err.message(), "Bad <pattern> subtag");
    }

    #[test]
    fn without_a_factory_the_child_tags_are_left_alone() {
        let xml = "<pattern><data>0x55</data></pattern>";
        let mut pattern = Pattern::new();
        pattern.restore_xml(&mut test_parser(xml), None).unwrap();
        assert!(pattern.get_match_actions().is_empty());
    }

    #[test]
    fn read_patterns_reads_plain_patterns_and_pairs_in_order() {
        let xml = "<patternlist>            <patternpairs totalbits=\"8\" postbits=\"8\"><prepatterns><data>0xc3</data><data>0x90</data></prepatterns>              <postpatterns><data>0x55</data><dummy/></postpatterns></patternpairs>            <pattern><data>0xcc</data><dummy/></pattern></patternlist>";
        let mut list = Vec::new();
        Pattern::read_patterns(xml, "t", &mut list, &Factory).unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].size(), 2);
        assert_eq!(list[0].get_mark_offset(), 1);
        assert_eq!(list[2].size(), 1);
        assert_eq!(list[2].get_mark_offset(), 0);
    }

    #[test]
    fn read_patterns_reports_malformed_xml_and_the_wrong_root() {
        let mut list = Vec::new();
        assert!(Pattern::read_patterns("<patternlist>", "bad.xml", &mut list, &Factory).is_err());
        assert!(Pattern::read_patterns("<pattern/>", "root.xml", &mut list, &Factory).is_err());
    }

    #[test]
    fn clones_share_their_actions_and_compare_equal_but_distinct_actions_differ() {
        let xml = "<pattern><data>0x55</data><dummy/></pattern>";
        let mut a = Pattern::new();
        a.restore_xml(&mut test_parser(xml), Some(&Factory)).unwrap();
        let b = a.clone();
        assert!(a == b);
        let mut c = Pattern::new();
        c.restore_xml(&mut test_parser(xml), Some(&Factory)).unwrap();
        assert!(a != c, "same bytes, different action objects");
    }
}
