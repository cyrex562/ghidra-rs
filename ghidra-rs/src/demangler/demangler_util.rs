//! Port of the `demangle(Program, String)` overload of `ghidra.app.util.demangler.DemanglerUtil`.
//!
//! Java finds every [`Demangler`] through `ClassSearcher` and asks each that can demangle the
//! program to demangle the string with its default options, answering the first success. This
//! crate has no class searcher, so the demanglers are listed: the order is the one the class
//! searcher yields (by qualified class name: `gnu.GnuDemangler`, then
//! `microsoft.MicrosoftDemangler`). The Swift demangler is not consulted: it needs the program's
//! Swift type metadata, and only answers for programs whose source language is Swift.
//!
//! The other overloads of `DemanglerUtil` are not ported (nothing needs them yet), so its manifest
//! row stays TODO.

use crate::demangler::demangled_object::DemangledObject;
use crate::demangler::demangler::Demangler;
use crate::demangler::gnu::gnu_demangler::GnuDemangler;
use crate::demangler::microsoft::microsoft_demangler::MicrosoftDemangler;
use crate::program::model::listing::Program;

/// `DemanglerUtil.demangle(Program, String)`: the first object a demangler that can demangle
/// `program` makes of `mangled`, or `None` when none can (a demangler's own failure is ignored,
/// as Java ignores its `DemangledException`).
pub fn demangle(program: &dyn Program, mangled: &str) -> Option<Box<dyn DemangledObject>> {
    let demanglers: [Box<dyn Demangler>; 2] = [Box::new(GnuDemangler::new()), Box::new(MicrosoftDemangler::new())];
    demangle_with(&demanglers, program, mangled)
}

/// [`demangle`] over an explicit list of demanglers, in order.
pub fn demangle_with(
    demanglers: &[Box<dyn Demangler>],
    program: &dyn Program,
    mangled: &str,
) -> Option<Box<dyn DemangledObject>> {
    for demangler in demanglers {
        if !demangler.can_demangle(program) {
            continue;
        }
        if let Ok(Some(object)) = demangler.demangle(&demangler.create_mangled_context(mangled, None, None, None)) {
            return Some(object);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demangler::demangle_exception::DemangledException;
    use crate::demangler::demangled::Demangled;
    use crate::demangler::demangled_object::tests::TestDemangledObject;
    use crate::demangler::mangled_context::MangledContext;
    use crate::framework::model::DomainObject;
    use crate::util::classfinder::extension_point::ExtensionPoint;

    struct MockProgram;
    impl DomainObject for MockProgram {}
    impl Program for MockProgram {
        fn get_name(&self) -> String {
            "mock".to_string()
        }
        fn get_language_id(&self) -> String {
            "mock".to_string()
        }
    }

    /// A demangler that can or cannot demangle the program, and fails or succeeds.
    struct Scripted {
        can: bool,
        fails: bool,
        name: &'static str,
    }
    impl ExtensionPoint for Scripted {}
    impl Demangler for Scripted {
        fn can_demangle(&self, _program: &dyn Program) -> bool {
            self.can
        }
        fn demangle(&self, context: &MangledContext) -> Result<Option<Box<dyn DemangledObject>>, DemangledException> {
            if self.fails {
                return Err(DemangledException::from_invalid_mangled_name(true));
            }
            Ok(Some(Box::new(TestDemangledObject::new(context.mangled(), None, self.name))))
        }
    }

    #[test]
    fn the_first_demangler_that_can_demangle_and_succeeds_answers() {
        let demanglers: Vec<Box<dyn Demangler>> = vec![
            Box::new(Scripted { can: false, fails: false, name: "skipped" }),
            Box::new(Scripted { can: true, fails: true, name: "failed" }),
            Box::new(Scripted { can: true, fails: false, name: "first" }),
            Box::new(Scripted { can: true, fails: false, name: "second" }),
        ];
        let object = demangle_with(&demanglers, &MockProgram, "_Zfoo").expect("a demangling");
        assert_eq!(Demangled::get_name(&*object), "first");
    }

    #[test]
    fn no_demangler_that_can_demangle_gives_none() {
        let demanglers: Vec<Box<dyn Demangler>> = vec![Box::new(Scripted { can: false, fails: false, name: "x" })];
        assert!(demangle_with(&demanglers, &MockProgram, "_Zfoo").is_none());
        assert!(demangle_with(&[], &MockProgram, "_Zfoo").is_none());
    }

    #[test]
    fn a_program_neither_demangler_claims_is_not_demangled() {
        // the mock has no executable format, compiler or compiler spec
        assert!(demangle(&MockProgram, "?foo@@YAXXZ").is_none());
    }
}
