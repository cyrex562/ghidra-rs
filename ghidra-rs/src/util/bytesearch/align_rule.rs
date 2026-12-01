use crate::util::bytesearch::pattern::Pattern;
use crate::util::bytesearch::post_rule::PostRule;
use crate::util::bytesearch::PatternXmlParser;
use crate::util::xml::spec_xml_utils;
use crate::util::xml::xml_element::XmlElement;
use crate::util::xml::xml_exception::XmlException;

/// ByteSearch post search rule when a pattern is found. Used when a pattern must have a certain
/// alignment at an offset from the location the pattern matches.
///
/// Port of `ghidra.util.bytesearch.AlignRule`. The rule can be constructed, or restored from XML
/// of the form (`alignOffset` = `mark`, `alignmask` = `(1 << bits) - 1`):
///
/// ```text
///   <align mark="0" bits="1"/>
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AlignRule {
    /// Position, relative to the start of the pattern, to check alignment at.
    align_offset: i32,
    /// Mask of bits that must be zero.
    alignmask: i32,
}

impl AlignRule {
    /// Port of the no-arg `AlignRule()`: offset 0 and an empty mask, which every offset satisfies
    /// until the rule is restored from XML.
    pub fn new() -> Self {
        Self::default()
    }

    /// Port of `AlignRule(int, int)`. Normally `align_offset` is 0, since most patterns match at
    /// the address that must be aligned. To align a match use
    ///
    /// * align to 2: `alignmask` 0x1 (the lower bit must be zero)
    /// * align to 4: `alignmask` 0x3
    /// * align to 8: `alignmask` 0x7
    /// * align to 16: `alignmask` 0xF
    ///
    /// # Arguments
    /// * `align_offset` - bytes offset from pattern to check for alignment
    /// * `alignmask` - the mask where a 1 bit must be zero
    pub fn with_offset_and_mask(align_offset: i32, alignmask: i32) -> Self {
        AlignRule { align_offset, alignmask }
    }

    /// Port of `getAlignMask()`.
    pub fn get_align_mask(&self) -> i32 {
        self.alignmask
    }

    /// The offset from the match the rule checks (Java's private `alignOffset`).
    pub fn get_align_offset(&self) -> i32 {
        self.align_offset
    }
}

impl PostRule for AlignRule {
    /// Port of `apply(Pattern, long)`: `((int) matchoffset + alignOffset) & alignmask == 0`, with
    /// Java's 32-bit wrap-around.
    fn apply(&self, _pat: &Pattern, matchoffset: i64) -> bool {
        let off = matchoffset as i32;
        (off.wrapping_add(self.align_offset) & self.alignmask) == 0
    }

    /// Port of `restoreXml(XmlPullParser)`: reads `<align mark=".." bits=".."/>`.
    fn restore_xml(&mut self, parser: &mut PatternXmlParser) -> Result<(), XmlException> {
        let el = parser.start(&["align"])?;
        self.align_offset = spec_xml_utils::decode_int(el.get_attribute("mark").as_deref());
        let bits = spec_xml_utils::decode_int(el.get_attribute("bits").as_deref());
        self.alignmask = 1i32.wrapping_shl(bits as u32).wrapping_sub(1);
        parser.end()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::bytesearch::test_parser;
    use crate::util::xml::xml_pull_parser::XmlPullParser;

    fn restored(xml: &str) -> AlignRule {
        let mut parser = test_parser(xml);
        let mut rule = AlignRule::new();
        rule.restore_xml(&mut parser).unwrap();
        assert!(!parser.has_next(), "the whole <align/> element is consumed");
        rule
    }

    #[test]
    fn a_default_rule_accepts_every_offset() {
        let rule = AlignRule::new();
        for off in [0i64, 1, 2, 3, 0x1001, -7] {
            assert!(rule.apply(&Pattern::new(), off));
        }
    }

    #[test]
    fn mask_bits_must_be_zero() {
        let by4 = AlignRule::with_offset_and_mask(0, 0x3);
        assert!(by4.apply(&Pattern::new(), 0x1000));
        assert!(by4.apply(&Pattern::new(), 0x1004));
        assert!(!by4.apply(&Pattern::new(), 0x1002));
        assert!(!by4.apply(&Pattern::new(), 0x1001));
        let by16 = AlignRule::with_offset_and_mask(0, 0xf);
        assert!(by16.apply(&Pattern::new(), 0x40));
        assert!(!by16.apply(&Pattern::new(), 0x48));
    }

    #[test]
    fn the_offset_is_added_before_the_check() {
        // a pattern whose aligned location is 2 bytes after the match
        let rule = AlignRule::with_offset_and_mask(2, 0x3);
        assert!(rule.apply(&Pattern::new(), 0x1002));
        assert!(!rule.apply(&Pattern::new(), 0x1000));
    }

    #[test]
    fn the_offset_is_truncated_to_an_int_as_java_casts_it() {
        let rule = AlignRule::with_offset_and_mask(0, 0x7);
        assert!(rule.apply(&Pattern::new(), 0x1_0000_0008));
        assert!(!rule.apply(&Pattern::new(), 0x1_0000_0009));
    }

    #[test]
    fn restore_xml_turns_bits_into_a_mask() {
        let rule = restored("<align mark=\"0\" bits=\"3\"/>");
        assert_eq!(rule.get_align_mask(), 0x7);
        assert_eq!(rule.get_align_offset(), 0);
        let rule = restored("<align mark=\"1\" bits=\"1\"/>");
        assert_eq!(rule.get_align_mask(), 0x1);
        assert_eq!(rule.get_align_offset(), 1);
        assert!(rule.apply(&Pattern::new(), 7));
        assert!(!rule.apply(&Pattern::new(), 8));
    }

    #[test]
    fn restore_xml_rejects_another_element() {
        let mut parser = test_parser("<funcstart/>");
        assert!(AlignRule::new().restore_xml(&mut parser).is_err());
    }
}
