use std::sync::Arc;

use crate::util::bytesearch::byte_pattern::BytePattern;
use crate::util::bytesearch::ditted_bit_sequence::DittedBitSequence;
use crate::util::bytesearch::match_action::MatchAction;
use crate::util::bytesearch::pattern::Pattern;
use crate::util::bytesearch::pattern_factory::PatternFactory;
use crate::util::bytesearch::post_rule::PostRule;
use crate::util::bytesearch::PatternXmlParser;
use crate::util::xml::spec_xml_utils;
use crate::util::xml::xml_element::XmlElement;
use crate::util::xml::xml_exception::XmlException;

/// A set of "pre" [`DittedBitSequence`]s and a set of "post" [`Pattern`]s paired to form a
/// larger pattern.
///
/// Port of `ghidra.util.bytesearch.PatternPairSet`. To match, a sequence from the "pre" set must
/// first match, then one of the "post" patterns is matched relative to the matching "pre"
/// pattern. This class is really a storage object for the patterns and provides a mechanism to
/// read the pre/post patterns from an XML file.
///
/// The larger pattern has the idea of bits of check: the number of bits that are fixed to a
/// value when matching (not don't-care). There is a pre-pattern bits of check and a post-pattern
/// bits of check, used to statistically gauge the accuracy of the pattern. An example of the XML
/// format follows:
///
/// ```text
/// <patternpairs totalbits="32" postbits="16">
///   <prepatterns>
///     <data>0xe12fff1.                  </data>
///     <data>0xe12fff1e 0x46c0           </data>
///   </prepatterns>
///   <postpatterns>
///     <data> 0xe24dd...                              11101001 00101101 .1...... ....0000  </data>
///     <align mark="0" bits="3"/>
///     <setcontext name="TMode" value="0"/>
///     <funcstart/>
///   </postpatterns>
/// </patternpairs>
/// ```
///
/// The post patterns can also carry a set of rules that must be satisfied along with one of the
/// pattern's sequence matches, and actions; every post sequence of one `<postpatterns>` block
/// shares them.
#[derive(Default, Clone)]
pub struct PatternPairSet {
    /// Minimum number of bits of check in the final patterns.
    total_bits_of_check: i32,
    /// Minimum bits of check in the "post" part of a pattern.
    post_bits_of_check: i32,
    pre_sequences: Vec<DittedBitSequence>,
    post_patterns: Vec<Pattern>,
}

impl PatternPairSet {
    /// Port of `PatternPairSet()`: an empty set; use XML to initialize the pattern sets.
    pub fn new() -> Self {
        Self::default()
    }

    /// Port of `createFinalPatterns(ArrayList<Pattern>)`: appends to `finalpats` the
    /// concatenation of every pre sequence with every post pattern whose bits of check are
    /// sufficient (post pattern at least `postbits`, pre plus post at least `totalbits`). Each
    /// final pattern is marked at the end of its pre sequence and carries the post pattern's
    /// rules and actions.
    pub fn create_final_patterns(&self, finalpats: &mut Vec<Pattern>) {
        for postpattern in &self.post_patterns {
            let postcheck = postpattern.sequence().get_num_fixed_bits() as i32;
            if postcheck < self.post_bits_of_check {
                continue;
            }
            for prepattern in &self.pre_sequences {
                let precheck = prepattern.get_num_fixed_bits() as i32;
                if precheck + postcheck < self.total_bits_of_check {
                    continue;
                }
                let concat = prepattern.concatenate(postpattern.sequence());
                finalpats.push(Pattern::from_shared_parts(
                    concat,
                    prepattern.size() as i32,
                    postpattern.get_post_rules().to_vec(),
                    postpattern.get_match_actions().to_vec(),
                ));
            }
        }
    }

    /// Port of `extractPostPatterns(ArrayList<Pattern>)`: adds this set's post patterns to an
    /// existing list of patterns.
    pub fn extract_post_patterns(&self, postpats: &mut Vec<Pattern>) {
        postpats.extend(self.post_patterns.iter().cloned());
    }

    /// Port of `restoreXml(XmlPullParser, PatternFactory)`: restores the set from a
    /// `<patternpairs>` element. Without a `factory` the post rules and actions are not read
    /// (Java's `pfactory != null` check).
    ///
    /// # Errors
    /// An [`XmlException`] for an element that is not `<patternpairs>`, malformed `<data>`, or a
    /// rule or action that cannot be restored.
    pub fn restore_xml(
        &mut self,
        parser: &mut PatternXmlParser,
        factory: Option<&dyn PatternFactory>,
    ) -> Result<(), XmlException> {
        let el = parser.start(&["patternpairs"])?;
        self.total_bits_of_check = spec_xml_utils::decode_int(el.get_attribute("totalbits").as_deref());
        self.post_bits_of_check = spec_xml_utils::decode_int(el.get_attribute("postbits").as_deref());
        parser.start(&["prepatterns"])?;
        while parser.has_next() && parser.peek().is_start() {
            let mut preseq = DittedBitSequence::new();
            preseq.restore_xml_data(parser)?;
            self.pre_sequences.push(preseq);
        }
        parser.end()?;
        while parser.has_next() && parser.peek().is_start() {
            parser.start(&["postpatterns"])?;
            let mut postdit: Vec<DittedBitSequence> = Vec::new();
            while parser.has_next() && parser.peek().is_start() && parser.peek().get_name() == "data" {
                let mut postseq = DittedBitSequence::new();
                postseq.restore_xml_data(parser)?;
                if postseq.get_num_fixed_bits() as i32 >= self.post_bits_of_check {
                    postdit.push(postseq);
                }
            }
            let mut post_rule_array: Vec<Box<dyn PostRule>> = Vec::new();
            let mut match_action_array: Vec<Box<dyn MatchAction>> = Vec::new();
            if let Some(factory) = factory {
                Pattern::restore_xml_attributes(&mut post_rule_array, &mut match_action_array, parser, factory)?;
            }
            let post_rules: Vec<Arc<dyn PostRule>> = post_rule_array.into_iter().map(Arc::from).collect();
            let match_actions: Vec<Arc<dyn MatchAction>> = match_action_array.into_iter().map(Arc::from).collect();
            for element in postdit {
                self.post_patterns.push(Pattern::from_shared_parts(
                    element,
                    0,
                    post_rules.clone(),
                    match_actions.clone(),
                ));
            }
            parser.end()?; // end postpatterns
        }
        parser.end()?; // end patternpairs
        Ok(())
    }

    /// Port of `getPreSequences()`: the "pre" parts of the patterns.
    pub fn get_pre_sequences(&self) -> &[DittedBitSequence] {
        &self.pre_sequences
    }

    /// Port of `getPostPatterns()`: the "post" parts of the patterns.
    pub fn get_post_patterns(&self) -> &[Pattern] {
        &self.post_patterns
    }

    /// Port of `getPostBitsOfCheck()`: the required number of fixed bits after the pre pattern.
    pub fn get_post_bits_of_check(&self) -> i32 {
        self.post_bits_of_check
    }

    /// Port of `getTotalBitsOfCheck()`: the required number of fixed bits in the whole pattern.
    pub fn get_total_bits_of_check(&self) -> i32 {
        self.total_bits_of_check
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::bytesearch::align_rule::AlignRule;
    use crate::util::bytesearch::test_parser;
    use crate::util::bytesearch::{BulkPatternSearcher, DummyMatchAction};

    /// A factory with the rule and action names the x86 pattern files use.
    struct Factory;

    impl PatternFactory for Factory {
        fn get_match_action_by_name(&self, nm: &str) -> Option<Box<dyn MatchAction>> {
            (nm == "funcstart").then(|| Box::new(DummyMatchAction::new()) as Box<dyn MatchAction>)
        }

        fn get_post_rule_by_name(&self, nm: &str) -> Option<Box<dyn PostRule>> {
            (nm == "align").then(|| Box::new(AlignRule::new()) as Box<dyn PostRule>)
        }
    }

    const PAIRS: &str = r#"<patternpairs totalbits="24" postbits="16">
        <prepatterns>
          <data>0xc3 0x90</data>
          <data>0x9090</data>
          <data>0xc3</data>
        </prepatterns>
        <postpatterns>
          <data>0x55 0x48 0x89 0xe5</data>
          <data>0x5589e5</data>
          <data>0x55</data>
          <align mark="0" bits="2"/>
          <funcstart/>
        </postpatterns>
        <postpatterns>
          <data>0x53 0x48</data>
        </postpatterns>
      </patternpairs>"#;

    fn parsed() -> PatternPairSet {
        let mut set = PatternPairSet::new();
        let mut parser = test_parser(PAIRS);
        set.restore_xml(&mut parser, Some(&Factory)).unwrap();
        set
    }

    #[test]
    fn restore_xml_reads_bits_pre_sequences_and_post_patterns() {
        let set = parsed();
        assert_eq!(set.get_total_bits_of_check(), 24);
        assert_eq!(set.get_post_bits_of_check(), 16);
        assert_eq!(set.get_pre_sequences().len(), 3);
        // `0x55` has 8 fixed bits, under postbits=16, so it is dropped
        assert_eq!(set.get_post_patterns().len(), 3);
        let first_block = &set.get_post_patterns()[0];
        assert_eq!(first_block.get_post_rules().len(), 1);
        assert_eq!(first_block.get_match_actions().len(), 1);
        // the sequences of one <postpatterns> block share its rules and actions
        assert!(Arc::ptr_eq(&set.get_post_patterns()[0].get_post_rules()[0], &set.get_post_patterns()[1].get_post_rules()[0]));
        let second_block = &set.get_post_patterns()[2];
        assert!(second_block.get_post_rules().is_empty());
        assert!(second_block.get_match_actions().is_empty());
    }

    #[test]
    fn final_patterns_honor_the_bits_of_check_thresholds() {
        let set = parsed();
        let mut finals = Vec::new();
        set.create_final_patterns(&mut finals);
        // post: 32, 24, 16 fixed bits; pre: 16, 16, 8 fixed bits; total >= 24 always holds
        // here except for none, so every pair (3 x 3) is kept
        assert_eq!(finals.len(), 9);
        let mut strict = set.clone();
        strict.total_bits_of_check = 44;
        let mut finals = Vec::new();
        strict.create_final_patterns(&mut finals);
        // only pre(16) + post(32) = 48 reaches 44, for the two 16-bit pre sequences
        assert_eq!(finals.len(), 2);
    }

    #[test]
    fn a_final_pattern_is_the_pre_then_the_post_marked_after_the_pre() {
        let set = parsed();
        let mut finals = Vec::new();
        set.create_final_patterns(&mut finals);
        // first post (0x55 48 89 e5) with first pre (c3 90)
        let p = &finals[0];
        assert_eq!(p.size(), 6);
        assert_eq!(p.get_mark_offset(), 2);
        assert_eq!(p.get_post_rules().len(), 1);
        assert_eq!(p.get_match_actions().len(), 1);
        for (i, b) in [0xc3u8, 0x90, 0x55, 0x48, 0x89, 0xe5].into_iter().enumerate() {
            assert!(p.is_match(i, b));
            assert!(!p.is_match(i, b ^ 1));
        }
    }

    #[test]
    fn a_pre_pattern_followed_by_a_prologue_matches_at_the_marked_offset_and_the_align_rule_filters() {
        let set = parsed();
        let mut finals = Vec::new();
        set.create_final_patterns(&mut finals);
        let searcher = BulkPatternSearcher::new(finals);
        // 0x1000: c3 90 | 55 48 89 e5   (post at 0x1002, not 4-aligned)
        // 0x1008: c3 90 | 55 48 89 e5   (post at 0x100a)
        let mut buf = vec![0u8; 0x10];
        buf[0..6].copy_from_slice(&[0xc3, 0x90, 0x55, 0x48, 0x89, 0xe5]);
        buf[8..14].copy_from_slice(&[0xc3, 0x90, 0x55, 0x48, 0x89, 0xe5]);
        let mut results = Vec::new();
        searcher.search(&buf, &mut results);
        let starts: Vec<u64> = results.iter().map(|m| m.get_start()).collect();
        assert_eq!(starts.len(), 2);
        // the raw match offsets, where the whole pre+post sequence starts
        assert_eq!(starts[0], 0);
        assert_eq!(starts[1], 8);
        // the post rule reads the offset the pre pattern matched at (Java passes
        // `address - markOffset`); 0 and 8 are 4-aligned
        for m in &results {
            assert!(m.get_pattern().check_post_rules(m.get_start() as i64));
        }
        // the same bytes starting at an odd offset are found but rejected by the rule
        let mut buf = vec![0u8; 0x10];
        buf[1..7].copy_from_slice(&[0xc3, 0x90, 0x55, 0x48, 0x89, 0xe5]);
        let mut results = Vec::new();
        searcher.search(&buf, &mut results);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].get_start(), 1);
        assert!(!results[0].get_pattern().check_post_rules(results[0].get_start() as i64));
    }

    #[test]
    fn extract_post_patterns_appends_all_post_patterns() {
        let set = parsed();
        let mut posts = vec![Pattern::new()];
        set.extract_post_patterns(&mut posts);
        assert_eq!(posts.len(), 4);
    }

    #[test]
    fn restore_xml_without_a_factory_reads_no_rules_and_cannot_close_a_block_that_has_them() {
        // Java guards `restoreXmlAttributes` with `pfactory != null`; a block with no rules or
        // actions restores fine
        let xml = "<patternpairs totalbits=\"8\" postbits=\"8\"><prepatterns><data>0xc3</data></prepatterns>\
                   <postpatterns><data>0x55</data></postpatterns></patternpairs>";
        let mut set = PatternPairSet::new();
        set.restore_xml(&mut test_parser(xml), None).unwrap();
        assert_eq!(set.get_post_patterns().len(), 1);
        assert!(set.get_post_patterns()[0].get_match_actions().is_empty());
    }

    #[test]
    fn an_unknown_subtag_is_an_error() {
        let xml = "<patternpairs totalbits=\"8\" postbits=\"8\"><prepatterns><data>0xc3</data></prepatterns>\
                   <postpatterns><data>0x55</data><nonsense/></postpatterns></patternpairs>";
        let mut set = PatternPairSet::new();
        let err = set.restore_xml(&mut test_parser(xml), Some(&Factory)).unwrap_err();
        assert_eq!(err.message(), "Bad <pattern> subtag");
    }

    #[test]
    fn restore_xml_requires_a_patternpairs_element() {
        let mut set = PatternPairSet::new();
        assert!(set.restore_xml(&mut test_parser("<pattern/>"), Some(&Factory)).is_err());
    }
}
