use crate::program::model::address::Address;
use crate::program::model::listing::program::Program;
use crate::util::bytesearch::dummy_match_action::DummyMatchAction;
use crate::util::bytesearch::match_action::MatchAction;
use crate::util::bytesearch::pattern::Pattern;
use crate::util::bytesearch::Match;
use crate::util::bytesearch::PatternXmlParser;
use crate::util::xml::xml_exception::XmlException;

/// Template for a generic match action attached to a match sequence. Used to store an
/// associated value on the matching sequence; the associated value can be retrieved when the
/// sequence is matched.
///
/// Port of `ghidra.util.bytesearch.GenericMatchAction<T>`.
///
/// Java's `GenericMatchAction<T> extends DummyMatchAction`, inheriting `apply`/`restoreXml`
/// unchanged (it overrides neither) and adding only the `matchValue` field and its getter. Per
/// this crate's composition-over-inheritance convention, the inherited behavior is captured by
/// composing a [`DummyMatchAction`] field and delegating [`MatchAction::apply`]/
/// [`MatchAction::restore_xml`] to it, rather than attempting to fake `extends` with a trait
/// default or a blanket impl.
#[derive(Debug, Clone, Copy)]
pub struct GenericMatchAction<T> {
    inner: DummyMatchAction,
    match_value: T,
}

impl<T> GenericMatchAction<T> {
    /// Constructs a match action used when a match occurs for some `GenericByteSequence`.
    ///
    /// Port of `GenericMatchAction(T matchValue)`.
    pub fn new(match_value: T) -> Self {
        Self {
            inner: DummyMatchAction::new(),
            match_value,
        }
    }

    /// The specialized object associated with this match action.
    ///
    /// Port of `GenericMatchAction.getMatchValue()`.
    pub fn get_match_value(&self) -> &T {
        &self.match_value
    }
}

impl<T: Send + Sync> MatchAction for GenericMatchAction<T> {
    /// Inherited unchanged from `DummyMatchAction.apply` -- Java's `GenericMatchAction` does not
    /// override it, so applying this action is still a no-op.
    fn apply(&self, program: &dyn Program, addr: &Address, match_: &Match<Pattern>) {
        self.inner.apply(program, addr, match_);
    }

    /// Inherited unchanged from `DummyMatchAction.restoreXml` -- Java's `GenericMatchAction`
    /// does not override it either, so this still just discards the (nonexistent) subtree
    /// rather than restoring `matchValue` from XML.
    fn restore_xml(&mut self, parser: &mut PatternXmlParser) -> Result<(), XmlException> {
        self.inner.restore_xml(parser)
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
    use crate::util::xml::xml_pull_parser::XmlPullParser;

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
        MockProgram {
            factory: Arc::new(DefaultAddressFactory::new(vec![])) as Arc<dyn AddressFactory>,
        }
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
    fn parser_inside_root(
        body: &str,
    ) -> crate::util::xml::non_threaded_xml_pull_parser_impl::NonThreadedXmlPullParserImpl {
        let mut parser = crate::util::bytesearch::test_parser(&format!("<root>{body}</root>"));
        parser.start(&["root"]).unwrap();
        parser
    }

    #[test]
    fn new_stores_the_match_value() {
        // Java: the constructor just assigns `this.matchValue = matchValue`.
        let action = GenericMatchAction::new(42);
        assert_eq!(*action.get_match_value(), 42);
    }

    #[test]
    fn get_match_value_returns_the_exact_stored_object() {
        let action = GenericMatchAction::new("payload".to_string());
        assert_eq!(action.get_match_value(), "payload");
    }

    #[test]
    fn apply_is_inherited_as_a_true_no_op() {
        // Java: `GenericMatchAction` does not override `apply`, so `DummyMatchAction.apply`'s
        // empty body runs -- nothing observable happens to the program/address/match.
        let action = GenericMatchAction::new(7);
        let program = mock_program();
        let addr = some_address();
        let m = some_match();
        action.apply(&program, &addr, &m);
    }

    #[test]
    fn restore_xml_is_inherited_and_discards_subtree() {
        // Java: `GenericMatchAction` does not override `restoreXml` either, so
        // `DummyMatchAction.restoreXml`'s `parser.discardSubTree()` call runs, and
        // `matchValue` is never touched by XML restoration.
        let mut action = GenericMatchAction::new(99);
        let mut parser = parser_inside_root("<a><b/></a><c/>");
        action.restore_xml(&mut parser).unwrap();
        assert_eq!(parser.peek().get_name(), "c");
        assert_eq!(*action.get_match_value(), 99);
    }

    #[test]
    fn implements_match_action_trait_object() {
        let mut action: Box<dyn MatchAction> = Box::new(GenericMatchAction::new(5i32));
        let program = mock_program();
        let addr = some_address();
        let m = some_match();
        action.apply(&program, &addr, &m);
        let mut parser = parser_inside_root("<a/><b/>");
        action.restore_xml(&mut parser).unwrap();
        assert_eq!(parser.peek().get_name(), "b");
    }

    #[test]
    fn distinct_generic_match_actions_hold_independent_values() {
        let a = GenericMatchAction::new(1);
        let b = GenericMatchAction::new(2);
        assert_eq!(*a.get_match_value(), 1);
        assert_eq!(*b.get_match_value(), 2);
    }
}
