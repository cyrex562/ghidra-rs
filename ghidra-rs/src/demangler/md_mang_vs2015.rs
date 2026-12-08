//! `MDMangVS2015`: the demangler that tailors output to Visual Studio 2015 results.
//!
//! Shape decision: the Java class is a concrete subclass of `MDMang` that overrides a handful of
//! hook methods. `MDMang`'s subclasses (`MDMangGhidra`, `MDMangVS2015`, `MDMangVS2013`,
//! `MDMangGenericize`, `MDMangParseInfo`) are a closed set, so they are the
//! [`Variant`](crate::demangler::md_mang::Variant) enum of the single arena-owning
//! [`MdMang`](crate::demangler::md_mang::MdMang), and `MDMangVS2015` is `Variant::Vs2015`; there
//! is no type of this name. Its overrides are the `Variant::Vs2015` arms of the hooks in
//! `md_mang.rs` (and the items that consult them):
//!
//! * `demangle()` rejects `MDObjectReserved` results other than `MDObjectBracket`
//!   ([`MdMang::demangle`](crate::demangler::md_mang::MdMang::demangle));
//! * `insert(StringBuilder, MDString)` prints the string's name rather than its text;
//! * `insert(StringBuilder, MDQualification)` uses `insert_VSAll`;
//! * `emptyFirstArgComma` is `true` and `templateBackrefComma` is `false`;
//! * `insertManagedPropertiesSuffix` does nothing;
//! * `parseFragmentName` uses `parseFragmentName_VS2All`, and `insertCLIArrayRefSuffix` the
//!   VS2015 spelling.
//!
//! The complete behaviour is verified against the release classes by the `MDMangBaseTest`
//! tables in `demangler::tests` (`md_mang_base_test_vs2015_configuration` and
//! `md_mang_matches_java_vs2015`); the tests below pin the individual overrides.

#[cfg(test)]
mod tests {
    use crate::demangler::md_mang::MdMang;

    fn demangle(mut m: MdMang, mangled: &str) -> Option<String> {
        m.set_mangled_symbol(mangled);
        m.set_error_on_remaining_chars(true);
        let item = m.demangle().ok().flatten()?;
        Some(m.to_string_of(item))
    }

    #[test]
    fn reserved_objects_other_than_brackets_are_rejected() {
        let mangled = "__ehhandler$?test_except_f@@YAXH@Z";
        assert_eq!(
            demangle(MdMang::new(), mangled).as_deref(),
            Some("[EHHandler]{void __cdecl test_except_f(int)}")
        );
        assert_eq!(demangle(MdMang::new_vs2015(), mangled), None);
    }

    #[test]
    fn bracket_objects_are_accepted() {
        let mangled = "?@?var@@3HA";
        assert_eq!(demangle(MdMang::new_vs2015(), mangled), demangle(MdMang::new(), mangled));
        assert!(demangle(MdMang::new_vs2015(), mangled).is_some());
    }

    #[test]
    fn a_string_literal_prints_its_name_not_its_text() {
        let mangled = "??_C@_1BA@KFOBIOMM@?$AAT?$AAY?$AAP?$AAE?$AAL?$AAI?$AAB?$AA?$AA@";
        assert_eq!(demangle(MdMang::new(), mangled).as_deref(), Some("TYPELIB"));
        assert_eq!(demangle(MdMang::new_vs2015(), mangled).as_deref(), Some("`string'"));
    }

    #[test]
    fn the_cv_modifier_lref_rref_forms_are_allowed_unlike_vs2013() {
        let m = MdMang::new_vs2015();
        assert!(m.allow_cv_mod_lref_rref());
        assert!(!MdMang::new_vs2013().allow_cv_mod_lref_rref());
    }
}
