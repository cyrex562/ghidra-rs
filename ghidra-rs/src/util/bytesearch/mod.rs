pub mod addressable_byte_sequence;
pub mod align_rule;
pub mod byte_pattern;
pub mod byte_sequence;
pub mod ditted_bit_sequence;
pub mod extended_byte_sequence;
pub mod generic_byte_sequence_pattern;
pub mod input_stream_buffer_byte_sequence;
pub mod r#match;
pub mod address_match;
pub mod bulk_pattern_searcher;
pub mod dummy_match_action;
pub mod generic_match_action;
pub mod match_action;
pub mod memory_byte_pattern_searcher;
pub mod pattern;
pub mod pattern_pair_set;
pub mod post_rule;
pub mod pattern_factory;
pub mod program_memory_searcher;

pub use addressable_byte_sequence::AddressableByteSequence;
pub use align_rule::AlignRule;
pub use byte_pattern::BytePattern;
pub use byte_sequence::ByteSequence;
pub use ditted_bit_sequence::DittedBitSequence;
pub use extended_byte_sequence::ExtendedByteSequence;
pub use generic_byte_sequence_pattern::GenericByteSequencePattern;
pub use input_stream_buffer_byte_sequence::InputStreamBufferByteSequence;
pub use r#match::Match;
pub use address_match::AddressMatch;
pub use bulk_pattern_searcher::BulkPatternSearcher;
pub use dummy_match_action::DummyMatchAction;
pub use generic_match_action::GenericMatchAction;
pub use match_action::MatchAction;
pub use memory_byte_pattern_searcher::MemoryBytePatternSearcher;
pub use pattern::Pattern;
pub use pattern_pair_set::PatternPairSet;
pub use post_rule::PostRule;
pub use pattern_factory::PatternFactory;
pub use program_memory_searcher::ProgramMemorySearcher;

/// The XML pull parser that [`PostRule::restore_xml`] and [`MatchAction::restore_xml`] read
/// from: the crate's real [`XmlPullParser`](crate::util::xml::xml_pull_parser::XmlPullParser),
/// as a trait object over its one element type.
pub type PatternXmlParser = dyn crate::util::xml::xml_pull_parser::XmlPullParser<
    Element = crate::util::xml::xml_element_impl::XmlElementImpl,
>;

/// A parser over `xml`, for this module's tests.
#[cfg(test)]
pub(crate) fn test_parser(
    xml: &str,
) -> crate::util::xml::non_threaded_xml_pull_parser_impl::NonThreadedXmlPullParserImpl {
    crate::util::xml::non_threaded_xml_pull_parser_impl::NonThreadedXmlPullParserImpl::from_str(xml, "test", None, false)
        .expect("test XML parses")
}
