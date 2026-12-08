//! Port of `ghidra.feature.fid.service.NameVersions`.

use crate::demangler::demangled::Demangled;
use crate::demangler::demangled_object::DemangledObject;
use crate::demangler::demangler_util;
use crate::program::model::listing::Program;

/// The forms of one library function name that `MatchNameAnalysis` compares to decide whether
/// several matches name the same function.
///
/// Port of `ghidra.feature.fid.service.NameVersions`. Java's public fields are public here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameVersions {
    /// Original name.
    pub raw_name: Option<String>,
    /// Name with leading underscores removed.
    pub similar_name: Option<String>,
    /// Demangled string with its (first) template removed.
    pub demangled_no_template: Option<String>,
    /// Base name of the demangled string.
    pub demangled_base_name: Option<String>,
    /// The full demangled signature.
    pub demangled_full: Option<String>,
}

impl NameVersions {
    /// `NameVersions(String raw)`: only the raw name is known.
    pub fn new(raw: &str) -> Self {
        Self {
            raw_name: Some(raw.to_string()),
            similar_name: None,
            demangled_no_template: None,
            demangled_base_name: None,
            demangled_full: None,
        }
    }

    /// `NameVersions.demangle(Program, String)`: what the demanglers that can demangle `program`
    /// make of `mangled_name`, `None` when none can.
    pub fn demangle(program: &dyn Program, mangled_name: &str) -> Option<Box<dyn DemangledObject>> {
        demangler_util::demangle(program, mangled_name)
    }

    /// `getBaseClass`: the first level of the namespace, or, for an anonymous or unnamed namespace
    /// (a back quote and a digit, which does not tell classes apart), the whole namespace.
    fn base_class(namespace: &dyn Demangled) -> String {
        let name = namespace.get_namespace_name(); // first level of namespace
        let mut chars = name.chars();
        if name.chars().count() > 1 && chars.next() == Some('`') {
            if let Some(first_char) = chars.next() {
                if first_char.is_ascii_digit() {
                    return namespace.get_namespace_string(); // get full namespace
                }
            }
        }
        name
    }

    /// `removeTemplateParams`: if the demangled name has an initial set of template parameters
    /// bracketed by `<` and `>`, the name without them (the brackets stay), else `None`.
    fn remove_template_params(demangled: &dyn DemangledObject) -> Option<String> {
        let name: Vec<char> = Demangled::get_demangled_name(demangled).chars().collect();
        let pos1 = name.iter().position(|&c| c == '<')?;
        let mut nesting = 1;
        let mut pos2 = pos1 + 1;
        while pos2 < name.len() {
            match name[pos2] {
                '<' => nesting += 1,
                '>' => {
                    nesting -= 1;
                    if nesting == 0 {
                        break;
                    }
                }
                _ => {}
            }
            pos2 += 1;
        }
        if nesting != 0 {
            return None;
        }
        Some(name[..=pos1].iter().chain(name[pos2..].iter()).collect())
    }

    /// `constructBaseName`: the demangled name without leading underscores; for a destructor, an
    /// operator or a `dtor$` function in a namespace, qualified by the first level of that
    /// namespace; for a member of the common `std` containers, by the whole namespace.
    fn construct_base_name(demangled: &dyn DemangledObject) -> String {
        let orig_name = Demangled::get_name(demangled);
        let name = orig_name.trim_start_matches('_');
        if let Some(namespace) = Demangled::get_namespace(demangled) {
            if name.ends_with("destructor'") || name.starts_with("operator") || name.starts_with("dtor$") {
                let base_class_name = Self::base_class(namespace);
                return format!("{base_class_name}::{orig_name}");
            }
            let full_string = namespace.get_namespace_string();
            if full_string.starts_with("std::") {
                // Common containers, make sure we keep the whole name
                if full_string.starts_with("std::vector")
                    || full_string.starts_with("std::list")
                    || full_string.starts_with("std::map")
                    || full_string.starts_with("std::set")
                    || full_string.starts_with("std::basic_string")
                {
                    return format!("{full_string}::{orig_name}");
                }
            }
        }
        name.to_string()
    }

    /// `generate(String, Program)`: the versions of `raw_name`, demangled with the demanglers of
    /// `program`.
    pub fn generate(raw_name: &str, program: &dyn Program) -> Self {
        Self::generate_from(raw_name, Self::demangle(program, raw_name).as_deref())
    }

    /// [`generate`](Self::generate) given what the demanglers made of the name.
    pub fn generate_from(raw_name: &str, demangled: Option<&dyn DemangledObject>) -> Self {
        let mut result = Self::new(raw_name);
        if let Some(demangled) = demangled {
            result.demangled_full = Some(Demangled::get_original_demangled(demangled));
            result.demangled_no_template = Self::remove_template_params(demangled);
            result.demangled_base_name = Some(Self::construct_base_name(demangled));
        }
        // names with underscores removed
        result.similar_name = Some(raw_name.trim_start_matches('_').to_string());
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demangler::demangled_object::tests::TestDemangledObject;
    use crate::demangler::demangled_type::DemangledType;
    use crate::framework::model::DomainObject;

    struct PeProgram;
    impl DomainObject for PeProgram {}
    impl Program for PeProgram {
        fn get_name(&self) -> String {
            "pe".to_string()
        }
        fn get_language_id(&self) -> String {
            "x86:LE:32:default".to_string()
        }
        fn get_executable_format(&self) -> String {
            "Portable Executable (PE)".to_string()
        }
    }

    fn object(name: &str, namespace: Option<&str>) -> TestDemangledObject {
        let mut object = TestDemangledObject::new("?mangled", Some(&format!("orig {name}")), name);
        if let Some(namespace) = namespace {
            Demangled::set_namespace(&mut object, Some(Box::new(DemangledType::new("?mangled", namespace, namespace))));
        }
        object
    }

    #[test]
    fn the_similar_name_loses_only_the_leading_underscores() {
        let versions = NameVersions::generate_from("__imp__foo_", None);
        assert_eq!(versions.raw_name.as_deref(), Some("__imp__foo_"));
        assert_eq!(versions.similar_name.as_deref(), Some("imp__foo_"));
        assert_eq!(versions.demangled_full, None);
        assert_eq!(versions.demangled_no_template, None);
        assert_eq!(versions.demangled_base_name, None);
        assert_eq!(NameVersions::generate_from("___", None).similar_name.as_deref(), Some(""));
        assert_eq!(NameVersions::generate_from("foo", None).similar_name.as_deref(), Some("foo"));
    }

    #[test]
    fn a_demangled_name_has_its_template_arguments_removed() {
        let mut object = object("vector", None);
        Demangled::set_name(&mut object, "vector<int,std::allocator<int> >");
        // `getDemangledName` is the name as set
        assert_eq!(
            NameVersions::remove_template_params(&object).as_deref(),
            Some("vector<>"),
            "nested angle brackets are matched"
        );
        Demangled::set_name(&mut object, "a<b>::c<d>");
        assert_eq!(NameVersions::remove_template_params(&object).as_deref(), Some("a<>::c<d>"), "only the first");
        Demangled::set_name(&mut object, "plain");
        assert_eq!(NameVersions::remove_template_params(&object), None);
        Demangled::set_name(&mut object, "unbalanced<a<b>");
        assert_eq!(NameVersions::remove_template_params(&object), None);
    }

    #[test]
    fn the_base_name_of_an_ordinary_function_is_its_name_without_leading_underscores() {
        assert_eq!(NameVersions::construct_base_name(&object("__foo", None)), "foo");
        assert_eq!(NameVersions::construct_base_name(&object("__foo", Some("ns"))), "foo");
    }

    #[test]
    fn operators_and_destructors_keep_the_class() {
        let op = object("operator new", Some("Outer"));
        assert_eq!(NameVersions::construct_base_name(&op), "Outer::operator_new");
        let dtor = object("`scalar deleting destructor'", Some("Widget"));
        assert_eq!(NameVersions::construct_base_name(&dtor), "Widget::`scalar_deleting_destructor'");
        // without a namespace they are only stripped
        assert_eq!(NameVersions::construct_base_name(&object("operator new", None)), "operator_new");
    }

    #[test]
    fn an_anonymous_namespace_is_kept_whole() {
        let mut inner = DemangledType::new("?m", "`1'", "`1'");
        Demangled::set_namespace(&mut inner, Some(Box::new(DemangledType::new("?m", "outer", "outer"))));
        let mut op = TestDemangledObject::new("?m", None, "operator delete");
        Demangled::set_namespace(&mut op, Some(Box::new(inner)));
        assert_eq!(NameVersions::construct_base_name(&op), "outer::`1'::operator_delete");
    }

    #[test]
    fn members_of_the_common_std_containers_keep_the_whole_namespace() {
        let mut inner = DemangledType::new("?m", "vector", "vector");
        Demangled::set_namespace(&mut inner, Some(Box::new(DemangledType::new("?m", "std", "std"))));
        let mut push = TestDemangledObject::new("?m", None, "push_back");
        Demangled::set_namespace(&mut push, Some(Box::new(inner)));
        assert_eq!(NameVersions::construct_base_name(&push), "std::vector::push_back");

        let mut inner = DemangledType::new("?m", "exception", "exception");
        Demangled::set_namespace(&mut inner, Some(Box::new(DemangledType::new("?m", "std", "std"))));
        let mut what = TestDemangledObject::new("?m", None, "what");
        Demangled::set_namespace(&mut what, Some(Box::new(inner)));
        assert_eq!(NameVersions::construct_base_name(&what), "what");
    }

    #[test]
    fn a_microsoft_mangled_name_is_demangled_for_a_pe_program() {
        let versions = NameVersions::generate("?foo@Bar@@QAEXH@Z", &PeProgram);
        assert_eq!(versions.raw_name.as_deref(), Some("?foo@Bar@@QAEXH@Z"));
        assert_eq!(versions.demangled_full.as_deref(), Some("public: void __thiscall Bar::foo(int)"));
        assert_eq!(versions.demangled_base_name.as_deref(), Some("foo"));
        assert_eq!(versions.demangled_no_template, None);
        assert_eq!(versions.similar_name.as_deref(), Some("?foo@Bar@@QAEXH@Z"));
    }

    #[test]
    fn a_plain_name_has_no_demangled_forms() {
        let versions = NameVersions::generate("_snprintf", &PeProgram);
        assert_eq!(versions.demangled_full, None);
        assert_eq!(versions.demangled_base_name, None);
        assert_eq!(versions.similar_name.as_deref(), Some("snprintf"));
    }
}
