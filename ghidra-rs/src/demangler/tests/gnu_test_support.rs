//! Helpers shared by the ports of the GNU demangler's Java tests (`GnuDemanglerParserTest`,
//! `GnuDemanglerParser2Test`, `GnuDemanglerTest`, `GnuDemanglerOptionsTest`).

use std::any::Any;
use std::sync::Arc;

use crate::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
use crate::demangler::demangled::Demangled;
use crate::demangler::demangled_object::DemangledObject;
use crate::demangler::gnu::gnu_demangler_native_process::{get_demangler_native_process, GnuDemanglerNativeProcess};
use crate::demangler::gnu::GnuDemanglerParser;

/// `GnuDemanglerNativeProcess.getDemanglerNativeProcess(name)`: the process running the release
/// executable `name`, or `None` (with a `SKIPPED` line in the log) when no Ghidra distribution is
/// installed to hold it.
pub(super) fn process(name: &str) -> Option<Arc<GnuDemanglerNativeProcess>> {
    require_ghidra_distribution(&format!("GNU demangler tests using {name}"))?;
    Some(get_demangler_native_process(name, "").unwrap_or_else(|e| panic!("cannot start {name}: {e}")))
}

/// `process.demangle(mangled)`.
pub(super) fn demangle(process: &GnuDemanglerNativeProcess, mangled: impl AsRef<str>) -> String {
    process
        .demangle(mangled.as_ref(), None)
        .unwrap_or_else(|e| panic!("demangling {:?} failed: {e}", mangled.as_ref()))
        .unwrap_or_default()
}

/// `parser.parse(mangled, demangled)`, which simplifies types.
pub(super) fn parse(
    parser: &mut GnuDemanglerParser,
    mangled: impl AsRef<str>,
    demangled: impl AsRef<str>,
) -> Box<dyn DemangledObject> {
    parser
        .parse_simplified(mangled.as_ref(), demangled.as_ref())
        .unwrap_or_else(|e| panic!("parsing {:?} failed: {e}", demangled.as_ref()))
}

/// `assertType`.
pub(super) fn assert_type<T: Any>(object: &dyn Demangled) {
    let any: &dyn Any = object;
    assert!(
        any.is::<T>(),
        "Wrong demangled type. \nExpected {}; \nfound {}",
        std::any::type_name::<T>(),
        object.get_signature()
    );
}

/// `(T) object`.
pub(super) fn downcast<T: Any>(object: &dyn Demangled) -> &T {
    let any: &dyn Any = object;
    any.downcast_ref::<T>().unwrap_or_else(|| panic!("class cast to {}", std::any::type_name::<T>()))
}

/// `assertName`.
pub(super) fn assert_name(object: &dyn DemangledObject, name: impl AsRef<str>, namespaces: &[&str]) {
    assert_eq!(name.as_ref(), object.get_name(), "Unexpected demangled name");
    let mut namespace = object.get_namespace();
    for expected in namespaces.iter().rev() {
        let current = namespace.expect("Namespace mismatch");
        assert_eq!(*expected, current.get_namespace_name());
        namespace = current.get_namespace();
    }
    assert!(namespace.is_none(), "Namespace mismatch");
}

/// `assertLegacyDemangled`.
pub(super) fn assert_legacy_demangled(
    process: &GnuDemanglerNativeProcess,
    parser: &mut GnuDemanglerParser,
    mangled: &str,
    demangled_expected: &str,
    signature_expected: &str,
) {
    let demangled_actual = demangle(process, mangled);
    assert_eq!(demangled_expected, demangled_actual);

    let object = parse(parser, mangled, demangled_expected);
    assert_type::<crate::demangler::demangled_function::DemangledFunction>(&*object);
    assert_eq!(signature_expected, object.get_signature());
}
