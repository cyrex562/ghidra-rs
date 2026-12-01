use crate::program::model::address::Address;
use crate::program::model::listing::program::Program;
use crate::util::bytesearch::match_action::MatchAction;
use crate::util::bytesearch::pattern::Pattern;
use crate::util::bytesearch::Match;
use crate::util::bytesearch::PatternXmlParser;
use crate::util::xml::xml_exception::XmlException;
use crate::util::xml::xml_pull_parser::XmlPullParser;

/// Dummy action attached to a match sequence. Action is not restored from XML.
///
/// Port of `ghidra.util.bytesearch.DummyMatchAction`.
#[derive(Debug, Default, Clone, Copy)]
pub struct DummyMatchAction;

impl DummyMatchAction {
    /// Creates a new `DummyMatchAction`.
    pub fn new() -> Self {
        Self
    }
}

impl MatchAction for DummyMatchAction {
    /// Java: `apply(Program, Address, Match)`. The body is empty: this action performs no work
    /// when a match is found.
    fn apply(&self, _program: &dyn Program, _addr: &Address, _match_: &Match<Pattern>) {}

    /// Java: `restoreXml(XmlPullParser)`, which discards the (nonexistent) subtree since this
    /// action carries no XML-configurable state.
    fn restore_xml(&mut self, parser: &mut PatternXmlParser) -> Result<(), XmlException> {
        parser.discard_sub_tree();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::model::DomainObject;
    use crate::program::model::address::{
        AddressFactory, AddressSpace, AddressSpaceType, DefaultAddressFactory,
    };
    use std::sync::Arc;
    use crate::util::xml::xml_element::XmlElement;

    struct MockProgram {
        factory: Arc<dyn AddressFactory>,
    }

    impl DomainObject for MockProgram {}

    impl Program for MockProgram {
        fn get_name(&self) -> String {
            "test".to_string()
        }
        fn get_language_id(&self) -> String {
            "x86".to_string()
        }
        fn get_address_factory(&self) -> Option<Arc<dyn AddressFactory>> {
            Some(self.factory.clone())
        }
    }

    fn mock_program() -> MockProgram {
        MockProgram { factory: Arc::new(DefaultAddressFactory::new(vec![])) as Arc<dyn AddressFactory> }
    }

    fn some_address() -> Address {
        let ram = AddressSpace::new("ram", 32, 1, AddressSpaceType::Ram, 0);
        Address::new(ram, 0x1000)
    }

    /// Builds a minimal `Match<Pattern>`, just enough to exercise `apply`.
    fn some_match() -> Match<Pattern> {
        Match::new(Pattern::new(), 0, 1)
    }

    /// A parser positioned just inside `<root>` whose remaining content is `body`.
    fn parser_inside_root(body: &str) -> crate::util::xml::non_threaded_xml_pull_parser_impl::NonThreadedXmlPullParserImpl {
        let mut parser = crate::util::bytesearch::test_parser(&format!("<root>{body}</root>"));
        parser.start(&["root"]).unwrap();
        parser
    }

    #[test]
    fn apply_is_a_true_no_op() {
        // Java: `apply(Program, Address, Match)` has an empty body -- it must not touch the
        // program, address, or match in any observable way. There is nothing to assert on the
        // program/address/match themselves (DummyMatchAction never reads them), so this test
        // just confirms the call completes without panicking for a real match value.
        let action = DummyMatchAction::new();
        let program = mock_program();
        let addr = some_address();
        let m = some_match();
        action.apply(&program, &addr, &m);
    }

    #[test]
    fn restore_xml_discards_subtree() {
        // Java: `restoreXml(XmlPullParser parser)` calls `parser.discardSubTree()` and nothing
        // else -- action state is never populated from XML.
        let mut action = DummyMatchAction::new();
        let mut parser = parser_inside_root("<a><b/></a><c/>");
        action.restore_xml(&mut parser).unwrap();
        // the whole `<a>` subtree is gone; `<c/>` is what remains
        assert_eq!(parser.peek().get_name(), "c");
    }

    #[test]
    fn restore_xml_discards_subtree_exactly_once_per_call() {
        let mut action = DummyMatchAction::new();
        let mut parser = parser_inside_root("<a/><b/><c/>");
        action.restore_xml(&mut parser).unwrap();
        action.restore_xml(&mut parser).unwrap();
        assert_eq!(parser.peek().get_name(), "c");
    }

    #[test]
    fn implements_match_action_trait_object() {
        let mut action: Box<dyn MatchAction> = Box::new(DummyMatchAction::new());
        let program = mock_program();
        let addr = some_address();
        let m = some_match();
        action.apply(&program, &addr, &m);
        let mut parser = parser_inside_root("<a/><b/>");
        action.restore_xml(&mut parser).unwrap();
        assert_eq!(parser.peek().get_name(), "b");
    }

    #[test]
    fn default_and_new_are_equivalent() {
        let a = DummyMatchAction::default();
        let b = DummyMatchAction::new();
        // Both are unit structs; this just confirms both construction paths compile and are
        // usable interchangeably.
        let program = mock_program();
        let addr = some_address();
        let m = some_match();
        a.apply(&program, &addr, &m);
        b.apply(&program, &addr, &m);
    }
}
