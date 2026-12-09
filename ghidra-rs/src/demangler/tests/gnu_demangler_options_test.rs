//! Port of `ghidra.app.util.demangler.gnu.GnuDemanglerOptionsTest`: every format is checked
//! against the demanglers that Java says offer it, by starting the native demangler with the
//! options' application name and arguments. Java's `@Test(expected = IllegalArgumentException)`
//! cases are the formats an options object refuses (an `Err` here).

use std::io;
use std::sync::Arc;

use crate::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
use crate::demangler::gnu::gnu_demangler_native_process::{get_demangler_native_process, GnuDemanglerNativeProcess};
use crate::demangler::gnu::{GnuDemanglerFormat, GnuDemanglerOptions};

/// `getNativeProcess`; `None` (with a `SKIPPED` line) when no Ghidra distribution is installed.
fn native_process(test: &str, options: &GnuDemanglerOptions) -> Option<io::Result<Arc<GnuDemanglerNativeProcess>>> {
    require_ghidra_distribution(test)?;
    Some(get_demangler_native_process(options.demangler_name(), &options.demangler_application_arguments()))
}

#[test]
fn test_auto_with_deprecated() {
    let options = GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Auto, true).unwrap();
    if let Some(process) = native_process("test_auto_with_deprecated", &options) {
        process.unwrap();
    }
}

#[test]
fn test_auto_with_modern() {
    let options = GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Auto, false).unwrap();
    if let Some(process) = native_process("test_auto_with_modern", &options) {
        process.unwrap();
    }
}

#[test]
fn test_gnu_with_deprecated() {
    let options = GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Gnu, true).unwrap();
    if let Some(process) = native_process("test_gnu_with_deprecated", &options) {
        process.unwrap();
    }
}

#[test]
fn test_lucid_with_deprecated() {
    let options = GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Lucid, true).unwrap();
    if let Some(process) = native_process("test_lucid_with_deprecated", &options) {
        process.unwrap();
    }
}

#[test]
fn test_arm_with_deprecated() {
    let options = GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Arm, true).unwrap();
    if let Some(process) = native_process("test_arm_with_deprecated", &options) {
        process.unwrap();
    }
}

#[test]
fn test_hp_with_deprecated() {
    let options = GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Hp, true).unwrap();
    if let Some(process) = native_process("test_hp_with_deprecated", &options) {
        process.unwrap();
    }
}

#[test]
fn test_edg_with_deprecated() {
    let options = GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Edg, true).unwrap();
    if let Some(process) = native_process("test_edg_with_deprecated", &options) {
        process.unwrap();
    }
}

#[test]
fn test_gnu_v3_with_deprecated() {
    let options = GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::GnuV3, true).unwrap();
    if let Some(process) = native_process("test_gnu_v3_with_deprecated", &options) {
        process.unwrap();
    }
}

#[test]
fn test_gnu_v3_with_modern() {
    let options = GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::GnuV3, false).unwrap();
    if let Some(process) = native_process("test_gnu_v3_with_modern", &options) {
        process.unwrap();
    }
}

#[test]
fn test_java_with_deprecated() {
    let options = GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Java, true).unwrap();
    if let Some(process) = native_process("test_java_with_deprecated", &options) {
        process.unwrap();
    }
}

#[test]
fn test_java_with_modern() {
    let options = GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Java, false).unwrap();
    if let Some(process) = native_process("test_java_with_modern", &options) {
        process.unwrap();
    }
}

#[test]
fn test_gnat_with_deprecated() {
    let options = GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Gnat, true).unwrap();
    if let Some(process) = native_process("test_gnat_with_deprecated", &options) {
        process.unwrap();
    }
}

#[test]
fn test_gnat_with_modern() {
    let options = GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Gnat, false).unwrap();
    if let Some(process) = native_process("test_gnat_with_modern", &options) {
        process.unwrap();
    }
}

#[test]
fn test_dlang_with_modern() {
    let options = GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Dlang, false).unwrap();
    if let Some(process) = native_process("test_dlang_with_modern", &options) {
        process.unwrap();
    }
}

#[test]
fn test_rust_with_modern() {
    let options = GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Rust, false).unwrap();
    if let Some(process) = native_process("test_rust_with_modern", &options) {
        process.unwrap();
    }
}

#[test]
fn test_gnu_with_modern() {
    // Java: `IllegalArgumentException`
    assert!(GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Gnu, false).is_err());
}

#[test]
fn test_lucid_with_modern() {
    // Java: `IllegalArgumentException`
    assert!(GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Lucid, false).is_err());
}

#[test]
fn test_arm_with_modern() {
    // Java: `IllegalArgumentException`
    assert!(GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Arm, false).is_err());
}

#[test]
fn test_hp_with_modern() {
    // Java: `IllegalArgumentException`
    assert!(GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Hp, false).is_err());
}

#[test]
fn test_edg_with_modern() {
    // Java: `IllegalArgumentException`
    assert!(GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Edg, false).is_err());
}

#[test]
fn test_dlang_with_deprecated() {
    // Java: `IllegalArgumentException`
    assert!(GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Dlang, true).is_err());
}

#[test]
fn test_rust_with_deprecated() {
    // Java: `IllegalArgumentException`
    assert!(GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Rust, true).is_err());
}
