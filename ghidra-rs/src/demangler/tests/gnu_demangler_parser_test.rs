//! Port of `ghidra.app.util.demangler.GnuDemanglerParserTest`.
//!
//! Each test demangles with the release native demangler (the `process.demangle` of the Java
//! test; skipped with a `SKIPPED` line when no Ghidra distribution is installed) and checks the
//! objects `GnuDemanglerParser` builds from its output.

use super::gnu_test_support::{assert_legacy_demangled, assert_name, assert_type, demangle, downcast, parse, process};
use crate::demangler::demangled::Demangled;
use crate::demangler::demangled_object::DemangledObject;
use crate::demangler::demangled_address_table::DemangledAddressTable;
use crate::demangler::demangled_function::DemangledFunction;
use crate::demangler::demangled_string::DemangledString;
use crate::demangler::demangled_thunk::DemangledThunk;
use crate::demangler::demangled_variable::DemangledVariable;
use crate::demangler::demangled_data_type::{DemangledDataType, DemangledTypeContext, LONG_LONG};
use crate::demangler::demangler::Demangler;
use crate::demangler::demangler_options::DemanglerOptions;
use crate::demangler::gnu::{GnuDemangler, GnuDemanglerOptions, GnuDemanglerParser};
use crate::demangler::mangled_context::MangledContext;

#[test]
fn test_parse_array_pointer_reference_pattern_const_array() {
    let mut parser = GnuDemanglerParser::new();
    // bob(int const[8] (*) [12])

    //
    // Note: it is not clear whether the this demangled string is valid modern demangler output.
    // We are creating a constant array pointer from this construct, but is this what
    // we should be creating?
    //

    let demangled = "bob(int const[8] (*) [12])".to_string();
    let object = parse(&mut parser, "fake", &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "bob", &[]);

    let function = downcast::<DemangledFunction>(&*object);
    let parameters = function.get_parameters();
    assert_eq!(1, parameters.len());
    let p1 = parameters[0].get_type();
    assert_eq!(String::from("bob(int const[8] (*) [12])"), String::from(p1.get_original_demangled()));
    assert_eq!(String::from("undefined bob(int const *[])"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_parse_array_pointer_reference_pattern_const_pointer_to_array_reference() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    // _S_ptr(entt::sparse_set<EntityId> const * &[])

    let mangled = "_ZNSt14__array_traitsIPKN4entt10sparse_setI8EntityIdEELm3EE6_S_ptrERA3_KS5_".to_string();
    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("undefined std::__array_traits<entt::sparse_set<EntityId>const*,3ul>::_S_ptr(entt::sparse_set<EntityId> const * &[])"), String::from(&signature));
}

#[test]
fn test_parse_cast_in_templates() {
    let mut parser = GnuDemanglerParser::new();
    let demangled = "std::__default_alloc_template<(bool)1, (int)0>::allocate(unsigned)".to_string();
    let object = parse(&mut parser, "fake", &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "allocate", &["std", "__default_alloc_template<(bool)1,(int)0>"]);

    assert_eq!(String::from("undefined std::__default_alloc_template<(bool)1,(int)0>::allocate(unsigned)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_parse_cast_in_templates_with_negative_number() {
    let mut parser = GnuDemanglerParser::new();
    let demangled = "A::B::C<int, (int)-2147483648>::Foo::Foo(A::B::Bar*, A::B::C<int, (int)-2147483648>::Foo*)".to_string();
    let object = parse(&mut parser, "fake", &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "Foo", &["A", "B", "C<int,(int)-2147483648>", "Foo"]);

    assert_eq!(String::from("undefined A::B::C<int,(int)-2147483648>::Foo::Foo(A::B::Bar *,A::B::C<int,(int)-2147483648>::Foo *)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_parse_cast_in_templates_to_pointer() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZN3ndk4impl15ScopedAResourceIP7AStatusXadL_Z14AStatus_deleteEELS3_0EEaSEOS4_".to_string();
    let demangled = demangle(&process, &mangled);
    assert_eq!(String::from("ndk::impl::ScopedAResource<AStatus*, &AStatus_delete, (AStatus*)0>::operator=(ndk::impl::ScopedAResource<AStatus*, &AStatus_delete, (AStatus*)0>&&)"), String::from(&demangled));

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "operator=", &["ndk", "impl", "ScopedAResource<AStatus*,&AStatus_delete,(AStatus*)0>"]);

    assert_eq!(String::from("undefined ndk::impl::ScopedAResource<AStatus*,&AStatus_delete,(AStatus*)0>::operator=(ndk::impl::ScopedAResource<AStatus *,&AStatus_delete,(AStatus*)0> &&)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_parse_multi_dimensional_array() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "Layout::graphNew(short[][][][], char*)");
    assert_type::<DemangledFunction>(&*object);
    let function = downcast::<DemangledFunction>(&*object);
    let parameters = function.get_parameters();
    assert_eq!(2, parameters.len());
    let p1 = parameters[0].get_type();
    assert_eq!(4, p1.get_array_dimensions());
}

#[test]
fn test_data_type_parameters() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_Z8glob_fn9cilxjmfdebPvPS_".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    assert_eq!(String::from(concat!("undefined glob_fn9(", "char,int,long,long long,unsigned int,unsigned long,float,double,long double,bool,void *,void * *)")), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_function_pointers() {
    let mut parser = GnuDemanglerParser::new();
    let mangled = "__t6XpsMap2ZlZP14CORBA_TypeCodePFRCl_UlUlUlf".to_string();

    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_24) else { return };

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "XpsMap", &["XpsMap<long,CORBA_TypeCode*>"]);

    assert_eq!(String::from(concat!("undefined XpsMap<long,CORBA_TypeCode*>::XpsMap(", "unsigned long (*)(long const &),unsigned long,unsigned long,float)")), String::from(object.get_signature_formatted(false)));

    let method = downcast::<DemangledFunction>(&*object);

    let parameters = method.get_parameters();
    assert_eq!(4, parameters.len());
    assert_eq!(String::from("unsigned long (*)(long const &)"), String::from(parameters[0].get_type().get_signature()));
    assert_eq!(String::from("unsigned long"), String::from(parameters[1].get_type().get_signature()));
    assert_eq!(String::from("unsigned long"), String::from(parameters[2].get_type().get_signature()));
    assert_eq!(String::from("float"), String::from(parameters[3].get_type().get_signature()));
}

#[test]
fn test_legacy_demangled_function_character() {
    let mut parser = GnuDemanglerParser::new();
    // This is only supported in the older v24 demangler.  The 'F' character was not being
    // correctly demangled.  The native demangler was updated to fix this.
    let mangled = "foo__03FooCFUcT1".to_string();
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_24) else { return };
    let demangled = demangle(&process, &mangled);
    assert_eq!(String::from("Foo::foo(unsigned char, unsigned char) const"), String::from(&demangled));

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "foo", &["Foo"]);
    assert_eq!(String::from("undefined Foo::foo(unsigned char,unsigned char)"), String::from(object.get_signature()));
}

#[test]
fn test_legacy_demanged_function_character_qualifiers() {
    let mut parser = GnuDemanglerParser::new();
    // This is only supported in the older v24 demangler.  The 'F' character was not being
    // correctly demangled along with some qualifier characters.  The native demangler was
    // updated to fix this.
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_24) else { return };

    // @formatter:off
    assert_legacy_demangled(&process, &mut parser, "foo__03FooCF", "Foo::foo(void) const", "undefined Foo::foo(void)");

    assert_legacy_demangled(&process, &mut parser, "foo__03FooSF", "Foo::foo(void) static", "undefined Foo::foo(void)");

    assert_legacy_demangled(&process, &mut parser, "foo__03FooSFUcT1", "Foo::foo(unsigned char, unsigned char) static", "undefined Foo::foo(unsigned char,unsigned char)");

    assert_legacy_demangled(&process, &mut parser, "foo__03FooSCFUcT1", "Foo::foo(unsigned char, unsigned char) static const", "undefined Foo::foo(unsigned char,unsigned char)");

    // @formatter:on
}

#[test]
fn test_templates_templated_type() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZNKSt8_Rb_treeI8LocationS0_St9_IdentityIS0_ESt4lessIS0_ESaIS0_EE4findERKS0_".to_string();
    let demangled = demangle(&process, &mangled);
    assert_eq!(String::from(concat!("std", "::", "_Rb_tree<Location, Location, std::_Identity<Location>, std::less<Location>, std::allocator<Location> >", "::", "find(Location const&) const")), String::from(&demangled));

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "find", &["std", "_Rb_tree<Location,Location,std::_Identity<Location>,std::less<Location>,std::allocator<Location>>"]);

    let function = downcast::<DemangledFunction>(&*object);
    let parameters = function.get_parameters();
    assert_eq!(1, parameters.len());
    assert_eq!(String::from("Location const &"), String::from(parameters[0].get_type().get_signature()));
}

#[test]
fn test_templates_templated_insertion_sort() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZSt16__insertion_sortIN9__gnu_cxx17__normal_iteratorIPSt4pairImP7PcodeOpESt6vectorIS5_SaIS5_EEEEPFbRKS5_SC_EEvT_SF_T0_".to_string();
    let demangled = demangle(&process, &mangled);
    assert_eq!(String::from("void std::__insertion_sort<__gnu_cxx::__normal_iterator<std::pair<unsigned long, PcodeOp*>*, std::vector<std::pair<unsigned long, PcodeOp*>, std::allocator<std::pair<unsigned long, PcodeOp*> > > >, bool (*)(std::pair<unsigned long, PcodeOp*> const&, std::pair<unsigned long, PcodeOp*> const&)>(__gnu_cxx::__normal_iterator<std::pair<unsigned long, PcodeOp*>*, std::vector<std::pair<unsigned long, PcodeOp*>, std::allocator<std::pair<unsigned long, PcodeOp*> > > >, __gnu_cxx::__normal_iterator<std::pair<unsigned long, PcodeOp*>*, std::vector<std::pair<unsigned long, PcodeOp*>, std::allocator<std::pair<unsigned long, PcodeOp*> > > >, bool (*)(std::pair<unsigned long, PcodeOp*> const&, std::pair<unsigned long, PcodeOp*> const&))"), String::from(&demangled));
    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    let function = downcast::<DemangledFunction>(&*object);
    let parameters = function.get_parameters();

    assert_eq!(String::from("__insertion_sort<__gnu_cxx::__normal_iterator<std::pair<unsigned_long,PcodeOp*>*,std::vector<std::pair<unsigned_long,PcodeOp*>,std::allocator<std::pair<unsigned_long,PcodeOp*>>>>,bool(*)(std::pair<unsigned_long,PcodeOp*>const&,std::pair<unsigned_long,PcodeOp*>const&)>"), String::from(function.get_name()));
    assert_eq!(String::from("std"), String::from(function.get_namespace().unwrap().get_name()));

    assert_eq!(String::from("__gnu_cxx::__normal_iterator<std::pair<unsigned long,PcodeOp *> *,std::vector<std::pair<unsigned long,PcodeOp *>,std::allocator<std::pair<unsigned long,PcodeOp *>>>>"), String::from(parameters[0].to_string()));
    assert_eq!(String::from("__gnu_cxx::__normal_iterator<std::pair<unsigned long,PcodeOp *> *,std::vector<std::pair<unsigned long,PcodeOp *>,std::allocator<std::pair<unsigned long,PcodeOp *>>>>"), String::from(parameters[1].to_string()));
    assert_eq!(String::from("bool (*)(std::pair<unsigned long,PcodeOp *> const &,std::pair<unsigned long,PcodeOp *> const &)"), String::from(parameters[2].to_string()));

    assert!(parameters[2].get_type().is_function_pointer());

    let fptr = parameters[2].get_type().function_pointer().unwrap();

    assert_eq!(String::from("bool"), String::from(fptr.get_return_type().unwrap().get_name()));
}

#[test]
fn test_templated_constructor() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZNSt3setIP6bbnodeSt4lessIS1_ESaIS1_EE6insertERKS1_".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "insert", &["std", "set<bbnode*,std::less<bbnode*>,std::allocator<bbnode*>>"]);

    let method = downcast::<DemangledFunction>(&*object);
    assert_eq!(String::from("undefined std::set<bbnode*,std::less<bbnode*>,std::allocator<bbnode*>>::insert(bbnode const * &)"), String::from(method.get_signature_formatted(false)));
    let parameters = method.get_parameters();
    assert_eq!(1, parameters.len());
    assert_eq!(String::from("bbnode const * &"), String::from(parameters[0].get_type().get_signature()));
}

#[test]
fn test_constructor() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZN3Bar4FredC1Ei".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "Fred", &["Bar", "Fred"]);

    let method = downcast::<DemangledFunction>(&*object);
    assert_eq!(String::from("undefined Bar::Fred::Fred(int)"), String::from(method.get_signature_formatted(false)));

    let parameters = method.get_parameters();
    assert_eq!(1, parameters.len());
    assert_eq!(String::from("int"), String::from(parameters[0].get_type().get_signature()));
}

#[test]
fn test_destructor() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZN6Magick5ImageD1Ev".to_string();
    let demangled = demangle(&process, &mangled);
    assert_eq!(String::from("Magick::Image::~Image()"), String::from(&demangled));

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "~Image", &["Magick", "Image"]);

    assert_eq!(String::from("undefined Magick::Image::~Image(void)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_thunk_virtual() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZTv0_n24_NSt19basic_ostringstreamIcSt11char_traitsIcE14pool_allocatorIcEED0Ev".to_string();
    let demangled = demangle(&process, &mangled);
    assert_eq!(String::from("virtual thunk to std::basic_ostringstream<char, std::char_traits<char>, pool_allocator<char> >::~basic_ostringstream()"), String::from(&demangled));

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledThunk>(&*object);
    assert_name(&*object, "~ostringstream", &["std", "ostringstream"]);

    assert_eq!(String::from("virtual thunk to undefined __thiscall std::ostringstream::~ostringstream(void)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_thunk_non_virtual() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZThn8_N14nsPrintSession6AddRefEv".to_string();
    let demangled = demangle(&process, &mangled);
    assert_eq!(String::from("non-virtual thunk to nsPrintSession::AddRef()"), String::from(&demangled));

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledThunk>(&*object);
    assert_name(&*object, "AddRef", &["nsPrintSession"]);

    assert_eq!(String::from("non-virtual thunk to undefined __thiscall nsPrintSession::AddRef(void)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_parse_thunk_non_virtual_with_extra_info() {
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZThn8_N14nsPrintSession14QueryInterfaceERK4nsIDPPv".to_string();

    // this is an older format
    let demangled = "non-virtual thunk [nv:-8] to nsPrintSession::QueryInterface(nsID const&, void**)".to_string();
    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledThunk>(&*object);
    assert_name(&*object, "QueryInterface", &["nsPrintSession"]);

    // for now we preserve the extra stuff between 'thunk' and 'to' in the signature
    assert_eq!(String::from("non-virtual thunk [nv:-8] to undefined __thiscall nsPrintSession::QueryInterface(nsID const &,void * *)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_thunk_covariant_return() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZTch0_h16_NK8KHotKeys13WindowTrigger4copyEPNS_10ActionDataE".to_string();
    let demangled = demangle(&process, &mangled);
    assert_eq!(String::from("covariant return thunk to KHotKeys::WindowTrigger::copy(KHotKeys::ActionData*) const"), String::from(&demangled));

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledThunk>(&*object);
    assert_name(&*object, "copy", &["KHotKeys", "WindowTrigger"]);

    assert_eq!(String::from("covariant return thunk to undefined __thiscall KHotKeys::WindowTrigger::copy(KHotKeys::ActionData *)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_parse_thunk_test_thunk_covariant_return_with_extra_info() {
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZTch0_h16_NK8KHotKeys13WindowTrigger4copyEPNS_10ActionDataE".to_string();

    // this is an older format
    let demangled = "covariant return thunk [nv:0] [nv:16] to KHotKeys::WindowTrigger::copy(KHotKeys::ActionData*) const".to_string();
    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledThunk>(&*object);
    assert_name(&*object, "copy", &["KHotKeys", "WindowTrigger"]);

    // for now we preserve the extra stuff between 'thunk' and 'to' in the signature
    assert_eq!(String::from("covariant return thunk [nv:0] [nv:16] to undefined __thiscall KHotKeys::WindowTrigger::copy(KHotKeys::ActionData *)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_parse_default_arg() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // The demangled string contains this string: {default arg#1}
    //
    let mangled = "_ZZN12PackManifest18CapabilityRegistry18registerCapabilityEN3gsl17basic_string_spanIKcLln1EEEbSt8functionIFbRS_R10PackReportbEEEd_NKUlS6_S8_bE_clES6_S8_b".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("PackManifest::CapabilityRegistry::registerCapability(gsl::basic_string_span<char_const,-1l>,bool,std::function<bool(PackManifest&,PackReport&,bool)>)::{default arg#1}::{lambda(PackManifest&,PackReport&,bool)#1}::operator()(PackManifest &,PackReport &,bool)"), String::from(&signature));
}

#[test]
fn test_parse_unnamed_type() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // The demangled string contains this string: {unnamed_type#1}
    //
    let mangled = "_ZN14GoalDefinitionUt_aSERKS0_".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("undefined GoalDefinition::{unnamed_type#1}::operator=({unnamed const &)"), String::from(&signature));
}

#[test]
fn test_parse_decltype_auto() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_Z9enum_castIN17FurnaceBlockActorUt_EEDcT_".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("decltype (auto)"), String::from(&signature));
}

#[test]
fn test_method() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZN3Foo7getBoolEf".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "getBool", &["Foo"]);

    let function = downcast::<DemangledFunction>(&*object);
    assert_eq!(String::from("undefined Foo::getBool(float)"), String::from(function.get_signature_formatted(false)));

    let parameters = function.get_parameters();
    assert_eq!(1, parameters.len());
    assert_eq!(String::from("float"), String::from(parameters[0].get_type().get_signature()));
}

#[test]
fn test_functions() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_Z7toFloatidcls".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "toFloat", &[]);

    assert_eq!(String::from("undefined toFloat(int,double,char,long,short)"), String::from(object.get_signature_formatted(false)));

    let function = downcast::<DemangledFunction>(&*object);

    let parameters = function.get_parameters();
    assert_eq!(5, parameters.len());
    assert_eq!(String::from("int"), String::from(parameters[0].get_type().get_signature()));
    assert_eq!(String::from("double"), String::from(parameters[1].get_type().get_signature()));
    assert_eq!(String::from("char"), String::from(parameters[2].get_type().get_signature()));
    assert_eq!(String::from("long"), String::from(parameters[3].get_type().get_signature()));
    assert_eq!(String::from("short"), String::from(parameters[4].get_type().get_signature()));
}

#[test]
fn test_variables() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZN6Magick18magickCleanUpGuardE".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledVariable>(&*object);
    assert_name(&*object, "magickCleanUpGuard", &["Magick"]);

    assert_eq!(String::from("Magick::magickCleanUpGuard"), String::from(object.get_signature_formatted(false)));

    let variable = downcast::<DemangledVariable>(&*object);

    assert!(variable.get_data_type().is_none());
    // no type information provided
}

#[test]
fn test_v_tables() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZTVN6Magick21DrawableTextAntialiasE".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledAddressTable>(&*object);
    assert_name(&*object, "vtable", &["Magick", "DrawableTextAntialias"]);

    assert_eq!(String::from("Magick::DrawableTextAntialias::vtable"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_reference_temporary_for() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZGRZNK17KSimpleFileFilter12passesFilterEPK9KFileItemE6dotdot".to_string();
    let demangled = demangle(&process, &mangled);
    assert_eq!(String::from("reference temporary #0 for KSimpleFileFilter::passesFilter(KFileItem const*) const::dotdot"), String::from(&demangled));

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledVariable>(&*object);
    assert_name(&*object, "dotdot", &["KSimpleFileFilter", "passesFilter(KFileItem_const*)"]);

    assert_eq!(String::from("KSimpleFileFilter::passesFilter(KFileItem_const*)::dotdot"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_type_info_address_table() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZTIN10NonDiamond1AE".to_string();
    let demangled = demangle(&process, &mangled);
    assert_eq!(String::from("typeinfo for NonDiamond::A"), String::from(&demangled));

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledAddressTable>(&*object);
    assert_name(&*object, "typeinfo", &["NonDiamond", "A"]);

    assert_eq!(String::from("NonDiamond::A::typeinfo"), String::from(object.get_signature_formatted(false)));

    let address_table = downcast::<DemangledAddressTable>(&*object);
    assert_eq!(String::from("typeinfo"), String::from(address_table.get_name()));
    assert_eq!(String::from("NonDiamond::A::typeinfo"), String::from(address_table.get_namespace_string()));
    assert_eq!(String::from("A"), String::from(address_table.get_namespace().unwrap().get_namespace_name()));
    assert_eq!(String::from("NonDiamond::A"), String::from(address_table.get_namespace().unwrap().get_namespace_string()));
}

#[test]
fn test_type_info_address_table_with_trailing_numbers() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZTI31class_with_trailing_numbers1234".to_string();
    let demangled = demangle(&process, &mangled);
    assert_eq!(String::from("typeinfo for class_with_trailing_numbers1234"), String::from(&demangled));

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledAddressTable>(&*object);
    assert_name(&*object, "typeinfo", &["class_with_trailing_numbers1234"]);

    assert_eq!(String::from("class_with_trailing_numbers1234::typeinfo"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_type_info_address_table_in_function_namespace() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZTIFR17ClimateAttributesPSt4pairISt17reference_wrapperI5BiomeES2_I24IWorldRegistriesProviderEEE".to_string();
    let demangled = demangle(&process, &mangled);
    assert_eq!(String::from("typeinfo for ClimateAttributes& (std::pair<std::reference_wrapper<Biome>, std::reference_wrapper<IWorldRegistriesProvider> >*)"), String::from(&demangled));

    let object = parse(&mut parser, &mangled, &demangled);
    let namespace_string = "ClimateAttributes&(std::pair<std::reference_wrapper<Biome>,std::reference_wrapper<IWorldRegistriesProvider>>*)".to_string();
    assert_type::<DemangledAddressTable>(&*object);
    assert_name(&*object, "typeinfo", &[&namespace_string]);

    assert_eq!(String::from(&[&*namespace_string, "::typeinfo"].concat()), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_type_info() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZTIN4Arts28FileInputStream_impl_FactoryE".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledAddressTable>(&*object);
    assert_name(&*object, "typeinfo", &["Arts", "FileInputStream_impl_Factory"]);

    assert_eq!(String::from("Arts::FileInputStream_impl_Factory::typeinfo"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_type_info_for() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZTISt14unary_functionIPN9MagickLib12_DrawContextEvE".to_string();
    let demangled = demangle(&process, &mangled);
    assert_eq!(String::from("typeinfo for std::unary_function<MagickLib::_DrawContext*, void>"), String::from(&demangled));

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledAddressTable>(&*object);
    assert_name(&*object, "typeinfo", &["std", "unary_function<MagickLib::_DrawContext*,void>"]);

    assert_eq!(String::from("std::unary_function<MagickLib::_DrawContext*,void>::typeinfo"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_type_info_name_for() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZTSSt14unary_functionIPN9MagickLib12_DrawContextEvE".to_string();
    let demangled = demangle(&process, &mangled);
    assert_eq!(String::from("typeinfo name for std::unary_function<MagickLib::_DrawContext*, void>"), String::from(&demangled));

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledString>(&*object);
    assert_name(&*object, "typeinfo-name", &["std", "unary_function<MagickLib::_DrawContext*,void>"]);

    assert_eq!(String::from("typeinfo name for std::unary_function<MagickLib::_DrawContext*, void>"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_vtable_construction_vtable_for() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZTCN4Arts17StdoutWriter_implE68_NS_11Object_skelE".to_string();
    let demangled = demangle(&process, &mangled);
    assert_eq!(String::from("construction vtable for Arts::Object_skel-in-Arts::StdoutWriter_impl"), String::from(&demangled));

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledAddressTable>(&*object);
    assert_name(&*object, "construction-vtable", &["Arts", "Object_skel-in-Arts", "StdoutWriter_impl"]);

    assert_eq!(String::from("Arts::Object_skel-in-Arts::StdoutWriter_impl::construction-vtable"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_tls_init_function_for() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZTH8SomeName".to_string();
    let demangled = demangle(&process, &mangled);

    assert_eq!(String::from("TLS init function for SomeName"), String::from(&demangled));

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "__tls_init", &["SomeName"]);

    let function = downcast::<DemangledFunction>(&*object);
    let plate = function.generate_plate_comment();
    assert_eq!(String::from("TLS init function for SomeName"), String::from(&plate));
    assert_eq!(String::from("SomeName::__tls_init(void)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_guard_variable_with_guard_variable_text() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZGVZN10KDirLister11emitChangesEvE3dot".to_string();
    let demangled = demangle(&process, &mangled);
    assert_eq!(String::from("guard variable for KDirLister::emitChanges()::dot"), String::from(&demangled));

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledVariable>(&*object);
    assert_name(&*object, "dot", &["KDirLister", "emitChanges()"]);

    assert_eq!(String::from("KDirLister::emitChanges()::dot"), String::from(object.get_signature_formatted(false)));

    let variable = downcast::<DemangledVariable>(&*object);
    assert_eq!(String::from("dot"), String::from(variable.get_name()));
    assert_eq!(String::from("KDirLister::emitChanges()::dot"), String::from(variable.get_namespace_string()));
    assert_eq!(String::from("emitChanges()"), String::from(variable.get_namespace().unwrap().get_namespace_name()));
    assert_eq!(String::from("KDirLister::emitChanges()"), String::from(variable.get_namespace().unwrap().get_namespace_string()));
    assert!(variable.get_data_type().is_none());
    // no type information provided
}

#[test]
fn test_guard_variable_thread_pointer() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZZ18__gthread_active_pvE20__gthread_active_ptr".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledVariable>(&*object);
    assert_name(&*object, "__gthread_active_ptr", &["__gthread_active_p()"]);

    assert_eq!(String::from("__gthread_active_p()::__gthread_active_ptr"), String::from(object.get_signature_formatted(false)));

    let variable = downcast::<DemangledVariable>(&*object);
    assert_eq!(String::from("__gthread_active_ptr"), String::from(variable.get_name()));
    assert_eq!(String::from("__gthread_active_p()"), String::from(variable.get_namespace().unwrap().get_namespace_name()));
    assert!(variable.get_data_type().is_none());
    // no type information provided
}

#[test]
fn test_guard_variable_global_variable() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZGV17globalVariableFoo".to_string();

    let demangled = demangle(&process, &mangled);

    assert_eq!(String::from("guard variable for globalVariableFoo"), String::from(&demangled));

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledVariable>(&*object);
    assert_name(&*object, "globalVariableFoo", &[]);

    assert_eq!(String::from("globalVariableFoo"), String::from(object.get_signature_formatted(false)));

    let variable = downcast::<DemangledVariable>(&*object);
    assert_eq!(String::from("globalVariableFoo"), String::from(variable.get_name()));
    assert!(variable.get_data_type().is_none());
    // no type information provided
}

#[test]
fn test_const_function() {
    let mut parser = GnuDemanglerParser::new();
    //
    // The below demangles to LScrollerView::CalcPortExposedRect( const(Rect &, bool))
    // note the const() syntax
    //
    let mangled = "CalcPortExposedRect__13LScrollerViewCFR4Rectb".to_string();

    // use an older demangler; the current demangler cannot handle this string
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_24) else { return };

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "CalcPortExposedRect", &["LScrollerView"]);

    assert_eq!(String::from("undefined LScrollerView::CalcPortExposedRect(Rect &,bool)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_void_parameter() {
    let mut parser = GnuDemanglerParser::new();
    //
    // The below demangles to MsoDAL::VertFrame::__dt( (void))
    // note the (void) syntax
    //
    // from program Microsoft Entourage
    //
    let mangled = "__dt__Q26MsoDAL9VertFrameFv".to_string();

    // use an older demangler; the current demangler cannot handle this string
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_24) else { return };

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "__dt", &["MsoDAL", "VertFrame"]);

    assert_eq!(String::from("undefined MsoDAL::VertFrame::__dt(void)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_static_local_variable() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // The below demangles to DDDSaveOptionsCB(_WidgetRec*, void*, void*)::dialog [#1]
    //
    let mangled = "_ZZ16DDDSaveOptionsCBP10_WidgetRecPvS1_E6dialog_0".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledVariable>(&*object);
    assert_name(&*object, "dialog", &["DDDSaveOptionsCB(_WidgetRec*,void*,void*)"]);

    assert_eq!(String::from("DDDSaveOptionsCB(_WidgetRec*,void*,void*)::dialog"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_array_reference_with_size() {
    let mut parser = GnuDemanglerParser::new();
    //
    // The below demangles to CDataRenderer::GetColWidths( const(short (&)[7]))
    // note the short (&)[7] syntax
    //
    // from program Microsoft Entourage
    //
    let mangled = "GetColWidths__13CDataRendererCFRA7_s".to_string();

    // use an older demangler; the current demangler cannot handle this string
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_24) else { return };

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "GetColWidths", &["CDataRenderer"]);

    assert_eq!(String::from("undefined CDataRenderer::GetColWidths(short &[])"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_array_pointer_with_size() {
    let mut parser = GnuDemanglerParser::new();
    //
    // The below demangles to CDataRenderer::GetColWidths( const(short (*)[7]))
    // note the short (*)[7] syntax
    //
    // from program Microsoft Entourage
    //
    let mangled = "GetColWidths__13CDataRendererCFPA7_s".to_string();

    // use an older demangler; the current demangler cannot handle this string
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_24) else { return };

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "GetColWidths", &["CDataRenderer"]);

    assert_eq!(String::from("undefined CDataRenderer::GetColWidths(short *[])"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_pointer_to_array_pointer() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // The below demangled to Layout::graphNew(_GRAPH* (*) [41], char*)
    //

    let mangled = "_ZN6Layout8graphNewEPA41_P6_GRAPHPc".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "graphNew", &["Layout"]);

    assert_eq!(String::from("undefined Layout::graphNew(_GRAPH * *[],char *)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_pointer_to_array_with_space() {
    let mut parser = GnuDemanglerParser::new();
    //
    // A fabricated example test space between the pointer and the array syntax
    //

    let mangled = "fake".to_string();
    let demangled = "Layout::graphNew(short (*) [41], char*)".to_string();

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "graphNew", &["Layout"]);

    assert_eq!(String::from("undefined Layout::graphNew(short *[],char *)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_array_pointer_with_size_trailed_by_another_paramter() {
    let mut parser = GnuDemanglerParser::new();
    //
    // This is testing a bug where we were 'off by one' when the array pointer syntax was
    // followed by another parameter.
    //
    // The below demangles to _gmStage2(SECTION_INFO *, int *, int (*)[12], int, short const *)
    //
    let mangled = "_gmStage2__FP12SECTION_INFOPiPA12_iiPCs".to_string();

    // use an older demangler; the current demangler cannot handle this string
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_24) else { return };

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "_gmStage2", &[]);

    assert_eq!(String::from("undefined _gmStage2(SECTION_INFO *,int *,int *[],int,short const *)"), String::from(object.get_signature_formatted(false)));

    let method = downcast::<DemangledFunction>(&*object);

    let parameters = method.get_parameters();
    assert_eq!(5, parameters.len());
    assert_eq!(String::from("SECTION_INFO *"), String::from(parameters[0].get_type().get_signature()));
    assert_eq!(String::from("int *"), String::from(parameters[1].get_type().get_signature()));
    assert_eq!(String::from("int *[]"), String::from(parameters[2].get_type().get_signature()));
    assert_eq!(String::from("int"), String::from(parameters[3].get_type().get_signature()));
    assert_eq!(String::from("short const *"), String::from(parameters[4].get_type().get_signature()));
}

#[test]
fn test_unnecessary_parentheses() {
    let mut parser = GnuDemanglerParser::new();
    //
    // The below demangles to CStr::Buffer::__ct( (CStr &, unsigned long))
    // note the ((...)) syntax
    //
    // from program Microsoft Entourage
    //
    let mangled = "__ct__Q24CStr6BufferFR4CStrUl".to_string();

    // use an older demangler; the current demangler cannot handle this string
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_24) else { return };

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "__ct", &["CStr", "Buffer"]);

    assert_eq!(String::from("undefined CStr::Buffer::__ct(CStr &,unsigned long)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_templated_parameters_with_assignment() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // This tests templates that have default values, which look something like this:
    // template <class T=char, int N=100>
    //
    // with a demangled symbol looking like this:
    // classname<char,(int)100>
    //
    // note the casting, which is not always there
    //

    //
    // Variable
    //
    let mangled = "_Z3aaaILN3bbb3cccE120E3dddE".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledVariable>(&*object);
    assert_name(&*object, "aaa<(bbb::ccc)120,ddd>", &[]);

    assert_eq!(String::from("aaa<(bbb::ccc)120,ddd>"), String::from(object.get_signature_formatted(false)));

    //
    // Functions
    //

    // template with cast
    let mangled = "_ZN10mysequenceIiLi5EE9setmemberEii".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "setmember", &["mysequence<int,5>"]);

    assert_eq!(String::from("undefined mysequence<int,5>::setmember(int,int)"), String::from(object.get_signature_formatted(false)));

    //
    // Class
    //

    // constructor with template (this was broken once during changes--here now for regression)
    let mangled = "_ZN6Magick5ImageC1ERKSs".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "Image", &["Magick", "Image"]);

    assert_eq!(String::from("undefined Magick::Image::Image(std::string const &)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_operator() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZN6MagickltERKNS_10CoordinateES2_".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "operator<", &["Magick"]);

    let method = downcast::<DemangledFunction>(&*object);
    assert_eq!(String::from("undefined Magick::operator<(Magick::Coordinate const &,Magick::Coordinate const &)"), String::from(method.get_signature_formatted(false)));

    let parameters = method.get_parameters();
    assert_eq!(2, parameters.len());
    assert_eq!(String::from("Magick::Coordinate const &"), String::from(parameters[0].get_type().get_signature()));
    assert_eq!(String::from("Magick::Coordinate const &"), String::from(parameters[1].get_type().get_signature()));
}

#[test]
fn test_operator_as_namespace() {
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: __ZN3WTF15__visitor_tableINS_7VisitorIZZN7WebCore12SubtleCrypto11generateKeyERN3JSC9ExecStateEONS_7VariantIJNS4_6StrongINS4_8JSObjectEEENS_6StringEEEEbONS_6VectorINS2_14CryptoKeyUsageELm0ENS_15CrashOnOverflowELm16ENS_10FastMallocEEEONS_3RefINS2_15DeferredPromiseENS_13DumbPtrTraitsISL_EEEEEN4$_10clEONS7_IJNS_6RefPtrINS2_9CryptoKeyENSM_ISS_EEEENS2_13CryptoKeyPairEEEEEUlRSU_E_JZZNS3_11generateKeyES6_SD_bSJ_SP_ENSQ_clESX_EUlRSV_E_EEEJSU_SV_EE12__trampolineE
    //
    // Demangled: WTF::__visitor_table<WTF::Visitor<WebCore::SubtleCrypto::generateKey(JSC::ExecState&, WTF::Variant<JSC::Strong<JSC::JSObject>, WTF::String>&&, bool, WTF::Vector<WebCore::CryptoKeyUsage, 0ul, WTF::CrashOnOverflow, 16ul, WTF::FastMalloc>&&, WTF::Ref<WebCore::DeferredPromise, WTF::DumbPtrTraits<WebCore::DeferredPromise> >&&)::$_10::operator()(WTF::Variant<WTF::RefPtr<WebCore::CryptoKey, WTF::DumbPtrTraits<WebCore::CryptoKey> >, WebCore::CryptoKeyPair>&&)::{lambda(WTF::RefPtr<WebCore::CryptoKey, WTF::DumbPtrTraits<WebCore::CryptoKey> >&)#1}, WebCore::SubtleCrypto::generateKey(JSC::ExecState&, WTF::Variant<JSC::Strong<JSC::JSObject>, WTF::String>&&, bool, WTF::Vector<WebCore::CryptoKeyUsage, 0ul, WTF::CrashOnOverflow, 16ul, WTF::FastMalloc>&&, WTF::Ref<WebCore::DeferredPromise, WTF::DumbPtrTraits<WebCore::DeferredPromise> >&&)::$_10::operator()(WTF::Variant<WTF::RefPtr<WebCore::CryptoKey, WTF::DumbPtrTraits<WebCore::CryptoKey> >, WebCore::CryptoKeyPair>&&)::{lambda(WebCore::CryptoKeyPair&)#1}>, WTF::RefPtr<WebCore::CryptoKey, WTF::DumbPtrTraits<WebCore::CryptoKey> >, WebCore::CryptoKeyPair>::__trampoline
    //

    let object = parse(&mut parser, "__ZN3WTF15__visitor_tableINS_7VisitorIZZN7WebCore12SubtleCrypto11generateKeyERN3JSC9ExecStateEONS_7VariantIJNS4_6StrongINS4_8JSObjectEEENS_6StringEEEEbONS_6VectorINS2_14CryptoKeyUsageELm0ENS_15CrashOnOverflowELm16ENS_10FastMallocEEEONS_3RefINS2_15DeferredPromiseENS_13DumbPtrTraitsISL_EEEEEN4$_10clEONS7_IJNS_6RefPtrINS2_9CryptoKeyENSM_ISS_EEEENS2_13CryptoKeyPairEEEEEUlRSU_E_JZZNS3_11generateKeyES6_SD_bSJ_SP_ENSQ_clESX_EUlRSV_E_EEEJSU_SV_EE12__trampolineE", "WTF::__visitor_table<WTF::Visitor<WebCore::SubtleCrypto::generateKey(JSC::ExecState&, WTF::Variant<JSC::Strong<JSC::JSObject>, WTF::String>&&, bool, WTF::Vector<WebCore::CryptoKeyUsage, 0ul, WTF::CrashOnOverflow, 16ul, WTF::FastMalloc>&&, WTF::Ref<WebCore::DeferredPromise, WTF::DumbPtrTraits<WebCore::DeferredPromise> >&&)::$_10::operator()(WTF::Variant<WTF::RefPtr<WebCore::CryptoKey, WTF::DumbPtrTraits<WebCore::CryptoKey> >, WebCore::CryptoKeyPair>&&)::{lambda(WTF::RefPtr<WebCore::CryptoKey, WTF::DumbPtrTraits<WebCore::CryptoKey> >&)#1}, WebCore::SubtleCrypto::generateKey(JSC::ExecState&, WTF::Variant<JSC::Strong<JSC::JSObject>, WTF::String>&&, bool, WTF::Vector<WebCore::CryptoKeyUsage, 0ul, WTF::CrashOnOverflow, 16ul, WTF::FastMalloc>&&, WTF::Ref<WebCore::DeferredPromise, WTF::DumbPtrTraits<WebCore::DeferredPromise> >&&)::$_10::operator()(WTF::Variant<WTF::RefPtr<WebCore::CryptoKey, WTF::DumbPtrTraits<WebCore::CryptoKey> >, WebCore::CryptoKeyPair>&&)::{lambda(WebCore::CryptoKeyPair&)#1}>, WTF::RefPtr<WebCore::CryptoKey, WTF::DumbPtrTraits<WebCore::CryptoKey> >, WebCore::CryptoKeyPair>::__trampoline");

    assert_type::<DemangledVariable>(&*object);

    let name = "__trampoline".to_string();
    assert_name(&*object, &name, &["WTF", "__visitor_table<WTF::Visitor<WebCore::SubtleCrypto::generateKey(JSC::ExecState&,WTF::Variant<JSC::Strong<JSC::JSObject>,WTF::String>&&,bool,WTF::Vector<WebCore::CryptoKeyUsage,0ul,WTF::CrashOnOverflow,16ul,WTF::FastMalloc>&&,WTF::Ref<WebCore::DeferredPromise,WTF::DumbPtrTraits<WebCore::DeferredPromise>>&&)::$_10::operator()(WTF::Variant<WTF::RefPtr<WebCore::CryptoKey,WTF::DumbPtrTraits<WebCore::CryptoKey>>,WebCore::CryptoKeyPair>&&)::{lambda(WTF::RefPtr<WebCore::CryptoKey,WTF::DumbPtrTraits<WebCore::CryptoKey>>&)#1},WebCore::SubtleCrypto::generateKey(JSC::ExecState&,WTF::Variant<JSC::Strong<JSC::JSObject>,WTF::String>&&,bool,WTF::Vector<WebCore::CryptoKeyUsage,0ul,WTF::CrashOnOverflow,16ul,WTF::FastMalloc>&&,WTF::Ref<WebCore::DeferredPromise,WTF::DumbPtrTraits<WebCore::DeferredPromise>>&&)::$_10::operator()(WTF::Variant<WTF::RefPtr<WebCore::CryptoKey,WTF::DumbPtrTraits<WebCore::CryptoKey>>,WebCore::CryptoKeyPair>&&)::{lambda(WebCore::CryptoKeyPair&)#1}>,WTF::RefPtr<WebCore::CryptoKey,WTF::DumbPtrTraits<WebCore::CryptoKey>>,WebCore::CryptoKeyPair>"]);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("WTF::__visitor_table<WTF::Visitor<WebCore::SubtleCrypto::generateKey(JSC::ExecState&,WTF::Variant<JSC::Strong<JSC::JSObject>,WTF::String>&&,bool,WTF::Vector<WebCore::CryptoKeyUsage,0ul,WTF::CrashOnOverflow,16ul,WTF::FastMalloc>&&,WTF::Ref<WebCore::DeferredPromise,WTF::DumbPtrTraits<WebCore::DeferredPromise>>&&)::$_10::operator()(WTF::Variant<WTF::RefPtr<WebCore::CryptoKey,WTF::DumbPtrTraits<WebCore::CryptoKey>>,WebCore::CryptoKeyPair>&&)::{lambda(WTF::RefPtr<WebCore::CryptoKey,WTF::DumbPtrTraits<WebCore::CryptoKey>>&)#1},WebCore::SubtleCrypto::generateKey(JSC::ExecState&,WTF::Variant<JSC::Strong<JSC::JSObject>,WTF::String>&&,bool,WTF::Vector<WebCore::CryptoKeyUsage,0ul,WTF::CrashOnOverflow,16ul,WTF::FastMalloc>&&,WTF::Ref<WebCore::DeferredPromise,WTF::DumbPtrTraits<WebCore::DeferredPromise>>&&)::$_10::operator()(WTF::Variant<WTF::RefPtr<WebCore::CryptoKey,WTF::DumbPtrTraits<WebCore::CryptoKey>>,WebCore::CryptoKeyPair>&&)::{lambda(WebCore::CryptoKeyPair&)#1}>,WTF::RefPtr<WebCore::CryptoKey,WTF::DumbPtrTraits<WebCore::CryptoKey>>,WebCore::CryptoKeyPair>::__trampoline"), String::from(&signature));
}

#[test]
fn test_overloaded_shift_operator_templated_right_shift() {
    let mut parser = GnuDemanglerParser::new();
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fakemangled", concat!("std::basic_istream<char, std::char_traits<char> >& ", "std::operator>><char, std::char_traits<char> >", "(std::basic_istream<char, std::char_traits<char> >&, char&)"));
    let name = object.get_name();
    assert_eq!(String::from("operator>>"), String::from(&name));
    assert_eq!(String::from("std::istream & std::operator>><char,std::char_traits<char>>(std::istream &,char &)"), String::from(object.get_signature()));
}

#[test]
fn test_overloaded_shift_operator_templated_left_shift() {
    let mut parser = GnuDemanglerParser::new();
    let raw = concat!("std::basic_ostream<char, std::char_traits<char> >& ", "std::operator<< <std::char_traits<char> >", "(std::basic_ostream<char, std::char_traits<char> >&, char const*)").to_string();
    let formatted = "std::ostream & std::operator<<<std::char_traits<char>>(std::ostream &,char const *)".to_string();
    let object = parse(&mut parser, "_ZStlsISt11char_traitsIcEERSt13basic_ostreamIcT_ES5_PKc", &raw);
    let name = object.get_name();
    assert_eq!(String::from("operator<<"), String::from(&name));
    assert_eq!(String::from(&formatted), String::from(object.get_signature()));
}

#[test]
fn test_overloaded_left_shift_operator_with_function_pointer() {
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZNSolsEPFRSoS_E".to_string();
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, &mangled, concat!("std::basic_ostream<char, std::char_traits<char> >", "::operator<<(std::basic_ostream<char, std::char_traits<char> >&", "(*)(std::basic_ostream<char, std::char_traits<char> >&))"));
    let name = object.get_name();
    assert_eq!(String::from("operator<<"), String::from(&name));
    assert_name(&*object, "operator<<", &["std", "ostream"]);
    assert_eq!(String::from("undefined std::ostream::operator<<(std::ostream & (*)(std::ostream &))"), String::from(object.get_signature()));
}

#[test]
fn test_type_info_for_function_that_contains_operator_text() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = concat!("_ZTINSt6__ndk110__function6__funcIZZN5dummy2it5other9Namespace8functionEfENK3$", "_2clEPNS4_9NamespaceEEUlS8_E_NS_9allocatorIS9_EEFiS8_EEE").to_string();
    let demangled = demangle(&process, &mangled);

    //
    // typeinfo for
    // std::__ndk1::__function::__func<
    // dummy::it::other::Namespace::function(float)::$_2::operator()(dummy::it::other::Namespace*) const::{lambda(dummy::it::other::Namespace*)#1},
    // std::__ndk1::allocator<dummy::it::other::Namespace::function(float)::$_2::operator()(dummy::it::other::Namespace*) const::{lambda(dummy::it::other::Namespace*)#1}>,
    // int (dummy::it::other::Namespace*)>
    //
    // '__func' has 3 template parameters, the operator and the allocator
    //
    //

    let dummy_ns = "dummy::it::other::Namespace".to_string();
    let dummy_ns_p = [&*dummy_ns, "*"].concat();
    let lambda = ["{lambda(", &*dummy_ns_p, ")#1}"].concat();

    let lambda_operator = [&*dummy_ns, "::function(float)::$_2::operator()(", &*dummy_ns_p, ")const::", &*lambda].concat();
    let lambda_allocator = ["std::__ndk1::allocator<", &*lambda_operator, ">"].concat();
    let third_param = ["int(", &*dummy_ns_p, ")"].concat();

    let info_ns = "std::__ndk1::__function::".to_string();
    let name = ["__func<", &*lambda_operator, ",", &*lambda_allocator, ",", &*third_param, ">"].concat();
    assert!(demangled.starts_with(&["typeinfo for ", &*info_ns].concat()));
    assert!(demangled.split_whitespace().collect::<String>().ends_with(&*name));

    let object = parse(&mut parser, &mangled, &demangled);

    assert_type::<DemangledAddressTable>(&*object);
    assert_name(&*object, "typeinfo", &["std", "__ndk1", "__function", &name]);

    assert_eq!(String::from(&[&*info_ns, &*name, "::typeinfo"].concat()), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_operator_functor() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZNK6Magick9pageImageclERNS_5ImageE".to_string();
    let demangled = demangle(&process, &mangled);
    assert_eq!(String::from("Magick::pageImage::operator()(Magick::Image&) const"), String::from(&demangled));

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "operator()", &["Magick", "pageImage"]);

    let method = downcast::<DemangledFunction>(&*object);
    assert_eq!(String::from("undefined Magick::pageImage::operator()(Magick::Image &)"), String::from(method.get_signature_formatted(false)));

    let parameters = method.get_parameters();
    assert_eq!(1, parameters.len());
    assert_eq!(String::from("Magick::Image &"), String::from(parameters[0].get_type().get_signature()));
}

#[test]
fn test_pointer_to_array_with_lambda() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZNSt14__array_traitsIN12LayerDetails15RandomProviderTIZNKS0_9LayerBase10initRandomEllEUlRljE_EELm4EE6_S_refERA4_KS5_m".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("undefined std::__array_traits<LayerDetails::RandomProviderT<LayerDetails::LayerBase::initRandom(long,long)const::{lambda(long&,unsigned_int)#1}>,4ul>::_S_ref(LayerDetails::RandomProviderT<LayerDetails::LayerBase::initRandom(long, long) const::{lambda(long&, unsigned int)#1}> const &[],unsigned long)"), String::from(&signature));
}

#[test]
fn test_operator_with_templates_missing_a_template_argument() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    //
    // Note: the empty template type: '<, std...'
    // <, std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char>>>
    //
    //
    // std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> > std::_Bind<std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> > (EduAppConfigs::*(EduAppConfigs const*))() const>::operator()<, std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> > >()
    //
    //
    let mangled = "_ZNSt5_BindIFM13EduAppConfigsKFNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEvEPKS0_EEclIJES6_EET0_DpOT_".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("std::__cxx11::string std::_Bind<std::__cxx11::string(EduAppConfigs::*(EduAppConfigs_const*))()const>::operator()<missing_argument,std::__cxx11::string>(void)"), String::from(&signature));
}

#[test]
fn test_paramegter_with_template_value_data_type_literal_int() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_Z13reverse_rangeIjLin1EE5RangeIiXT0_EET_".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("Range<int,int> reverse_range<unsigned_int,-1>(unsigned int)"), String::from(&signature));
}

#[test]
fn test_paramegter_with_template_value_data_type_literal_long() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZN3gsl9to_stringIKcLln1EEENSt7__cxx1112basic_stringINSt12remove_constIT_E4typeESt11char_traitsIS7_ESaIS7_EEENS_17basic_string_spanIS5_XT0_EEE".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("std::__cxx11::string gsl::to_string<char_const,-1l>(gsl::basic_string_span<char const,long>)"), String::from(&signature));
}

#[test]
fn test_lambda_with_lambda_parameters() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    //
    // lambda contents - lambdas in templates and as a parameter
    //
    // Note: the demangled string makes use of the 'auto' parameter keyword
    //
    // bool (***
    // const* std::
    // __addressof<
    // Bedrock::
    // Threading::
    // TLSDetail::
    // DefaultConstructor<bool (**)(AssertHandlerContext const&), void>::
    // create()::
    // {lambda(bool (*** const)(AssertHandlerContext const&))#1}
    // >
    // (
    // Bedrock::
    // Threading::
    // TLSDetail::
    // DefaultConstructor<bool (**)(AssertHandlerContext const&), void>::
    // create()::
    // {lambda(bool (*** const&)(AssertHandlerContext const&))#1}
    // )
    // )(AssertHandlerContext const&)
    //
    //

    let mangled = "_ZSt11__addressofIKZN7Bedrock9Threading9TLSDetail18DefaultConstructorIPPFbRK20AssertHandlerContextEvE6createEvEUlPS9_E_EPT_RSE_".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("undefined Bedrock::Threading::TLSDetail::DefaultConstructor<bool(**)(AssertHandlerContext_const&),void>::create()::{lambda(bool(***const*std::__addressof<Bedrock::Threading::TLSDetail::DefaultConstructor<bool(**)(AssertHandlerContext_const&),void>::create()::{lambda(bool(***const)(AssertHandlerContext_const&))#1}>(auto:1&))(AssertHandlerContext_const&))#1}"), String::from(&signature));
}

#[test]
fn test_operator_cast_to() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: _ZNKSt17integral_constantIbLb0EEcvbEv
    //
    // Demangled: std::integral_constant<bool, false>::operator bool() const

    let mangled = "_ZNKSt17integral_constantIbLb0EEcvbEv".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("bool std::integral_constant::operator.cast.to.bool(void)"), String::from(&signature));
}

#[test]
fn test_operator_cast_to_function_pointer() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZZNK4entt14basic_registryI8EntityIdE6assureI32FilteredTransformationAttributesI26PreHillsEdgeTransformationEEERKNS2_12pool_handlerIT_EEvENKUlRNS_10sparse_setIS1_EERS2_S1_E_cvPFvSE_SF_S1_EEv".to_string();
    let demangled = demangle(&process, &mangled);

    //
    //
    // Full demangled:
    //
    // Operator Text
    //
    // entt::
    // basic_registry<EntityId>::
    // assure<FilteredTransformationAttributes<PreHillsEdgeTransformation> >() const::
    // {lambda(entt::sparse_set<EntityId>&, entt::basic_registry<EntityId>&, EntityId)#1}::
    // operator void (*)(entt::sparse_set<EntityId>&, entt::basic_registry<EntityId>&, EntityId)() const
    //
    // Operartor Without Namespace
    //
    // operator void (*)(entt::sparse_set<EntityId>&, entt::basic_registry<EntityId>&, EntityId)()
    //
    // Simplified Cast Operator Construct
    //
    // operator void (*)(A,B,C)()
    //
    //

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    // @formatter:off
    let expected = concat!("void (* ", "entt::", "basic_registry::", "assure() const::", "{lambda(entt::sparse_set&,entt::basic_registry&,EntityId)#1}::", "operator.cast.to.function.pointer(void)", ")(entt::sparse_set<EntityId> &,entt::basic_registry<EntityId> &,EntityId)").to_string();
    // @formatter:on
    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from(&expected), String::from(&signature));
}

#[test]
fn test_conversion_operator() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Converts the object upon which it is overridden to the given value.
    //
    // Format: operator std::string() const { return "bob"; }
    //
    //
    //
    //
    // Mangled: _ZNK6Magick5ColorcvSsEv
    //
    // Demangled: Magick::Color::operator std::basic_string<char, std::char_traits<char>, std::allocator<char> >() const
    //

    let mangled = "_ZNK6Magick5ColorcvSsEv".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "operator.cast.to.string", &["Magick", "Color"]);

    assert_eq!(String::from("std::string Magick::Color::operator.cast.to.string(void)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_conversion_operator_with_const() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    //
    // Mangled: _ZN12_GLOBAL__N_120decode_charset_iconvEPKc
    //
    // Demangled: GCC_IndicationPDU::operator GCC_ApplicationInvokeIndication const&() const
    //

    //
    // Converts the object upon which it is overridden to the given value.
    //
    // Format: operator std::string() const { return "bob"; }
    //
    //

    let mangled = "_ZNK17GCC_IndicationPDUcvRK31GCC_ApplicationInvokeIndicationEv".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "operator.cast.to.GCC_ApplicationInvokeIndication&", &["GCC_IndicationPDU"]);

    assert_eq!(String::from("GCC_ApplicationInvokeIndication const & GCC_IndicationPDU::operator.cast.to.GCC_ApplicationInvokeIndication&(void)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_operator_delete() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Converts the object upon which it is overridden to the given value.
    //
    // Format: operator delete(void*)
    //

    let mangled = "_ZdlPv".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "operator.delete", &[]);

    assert_eq!(String::from("void operator.delete(void *)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_operator_delete_with_array_syntax() {
    let mut parser = GnuDemanglerParser::new();
    //
    // Converts the object upon which it is overridden to the given value.
    //
    // Format: operator delete[](void*)
    //

    let object = parse(&mut parser, "mangled", "operator delete[](void*)");
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "operator.delete[]", &[]);

    assert_eq!(String::from("void operator.delete[](void *)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_operator_new() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Converts the object upon which it is overridden to the given value.
    //
    // Format: operator new(unsigned long)
    //

    let mangled = "_Znwm".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "operator.new", &[]);

    assert_eq!(String::from("void * operator.new(unsigned long)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_functor_operator() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZNK6Magick9viewImageclERNS_5ImageE".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "operator()", &["Magick", "viewImage"]);

    assert_eq!(String::from("undefined Magick::viewImage::operator()(Magick::Image &)"), String::from(object.get_signature_formatted(false)));
    // c++filt results: "undefined Magick::viewImage::operator()(Magick::Image&) const"
}

#[test]
fn test_anonymous_namespace() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: _ZN12_GLOBAL__N_120decode_charset_iconvEPKc
    //
    // Demangled: (anonymous namespace)::decode_charset_iconv(char const*)
    //
    let mangled = "_ZN12_GLOBAL__N_120decode_charset_iconvEPKc".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "decode_charset_iconv", &["(anonymous_namespace)"]);

    assert_eq!(String::from("undefined (anonymous_namespace)::decode_charset_iconv(char const *)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_embedded_anonymous_namespace() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: _ZN5MeCab12_GLOBAL__N_18mystrdupEPKc
    //
    // Demangled: MeCab::(anonymous namespace)::mystrdup(char const*)
    //
    let mangled = "_ZN5MeCab12_GLOBAL__N_18mystrdupEPKc".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "mystrdup", &["MeCab", "(anonymous_namespace)"]);

    assert_eq!(String::from("undefined MeCab::(anonymous_namespace)::mystrdup(char const *)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_anonymous_namespace_in_templates_and_return_type_and_parameters() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: _ZSt24__uninitialized_copy_auxIPN5MeCab12_GLOBAL__N_15RangeES3_ET0_T_S5_S4_St12__false_type
    //
    // Demangled: MeCab::(anonymous namespace)::Range* std::__uninitialized_copy_aux<MeCab::(anonymous namespace)::Range*, MeCab::(anonymous namespace)::Range*>(MeCab::(anonymous namespace)::Range*, MeCab::(anonymous namespace)::Range*, MeCab::(anonymous namespace)::Range*, std::__false_type)
    //
    let mangled = "_ZSt24__uninitialized_copy_auxIPN5MeCab12_GLOBAL__N_15RangeES3_ET0_T_S5_S4_St12__false_type".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    assert_name(&*object, "__uninitialized_copy_aux<MeCab::(anonymous_namespace)::Range*,MeCab::(anonymous_namespace)::Range*>", &["std"]);

    assert_eq!(String::from("MeCab::(anonymous_namespace)::Range * std::__uninitialized_copy_aux<MeCab::(anonymous_namespace)::Range*,MeCab::(anonymous_namespace)::Range*>(MeCab::(anonymous_namespace)::Range *,MeCab::(anonymous_namespace)::Range *,MeCab::(anonymous_namespace)::Range *,std::__false_type)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_anonymous_namespace_in_parameter_first_namespace() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: __ZL7pperrorPN12_GLOBAL__N_17ContextEPKc
    //
    // Demangled: pperror((anonymous namespace)::Context*, char const*)
    //
    let mangled = "_ZL7pperrorPN12_GLOBAL__N_17ContextEPKc".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "pperror", &[]);

    assert_eq!(String::from("undefined pperror((anonymous_namespace)::Context *,char const *)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_templated_parameters_with_cast() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: _ZN2Dr15ClipboardHelper17FTransferGvmlDataERN3Art11TransactionERKN3Ofc13TReferringPtrINS_10DrawingE2oEEEbNS4_7TCntPtrI11IDataObjectEERNS_18IClientDataCreatorERNS4_7TVectorINS4_8TWeakPtrINS_14DrawingElementEEELj0ELj4294967295EEERNS1_6Rect64E
    //
    // Demangled: Dr::ClipboardHelper::FTransferGvmlData(Art::Transaction&, Ofc::TReferringPtr<Dr::DrawingE2o> const&, bool, Ofc::TCntPtr<IDataObject>, Dr::IClientDataCreator&, Ofc::TVector<Ofc::TWeakPtr<Dr::DrawingElement>, 0u, 4294967295u>&, Art::Rect64&)
    //
    let mangled = "_ZN2Dr15ClipboardHelper17FTransferGvmlDataERN3Art11TransactionERKN3Ofc13TReferringPtrINS_10DrawingE2oEEEbNS4_7TCntPtrI11IDataObjectEERNS_18IClientDataCreatorERNS4_7TVectorINS4_8TWeakPtrINS_14DrawingElementEEELj0ELj4294967295EEERNS1_6Rect64E".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "FTransferGvmlData", &["Dr", "ClipboardHelper"]);

    assert_eq!(String::from("undefined Dr::ClipboardHelper::FTransferGvmlData(Art::Transaction &,Ofc::TReferringPtr<Dr::DrawingE2o> const &,bool,Ofc::TCntPtr<IDataObject>,Dr::IClientDataCreator &,Ofc::TVector<Ofc::TWeakPtr<Dr::DrawingElement>,int,int> &,Art::Rect64 &)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_templated_parameters_with_cast_old_style_demangle() {
    let mut parser = GnuDemanglerParser::new();
    //
    // This demangled string has appeared at some point in the past.  It no longer looks like
    // this (note the odd syntax of '<(int)2085>&)')
    //
    // Ofc::TSimpleTypeHelper<Art::Percentage>::ToString(Art::Percentage const&, Ofc::TFixedVarStr<(int)2085>&)
    //
    let demangled = "Ofc::TSimpleTypeHelper<Art::Percentage>::ToString(Art::Percentage const&, Ofc::TFixedVarStr<(int)2085>&)".to_string();
    let object = parse(&mut parser, "nomangled", &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "ToString", &["Ofc", "TSimpleTypeHelper<Art::Percentage>"]);

    assert_eq!(String::from("undefined Ofc::TSimpleTypeHelper<Art::Percentage>::ToString(Art::Percentage const &,Ofc::TFixedVarStr<(int)2085> &)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_templated_name_spaces() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: _ZN4Core9AsyncFile7performEON3WTF1FIFNS2_IFvRNS_10FileClientEEEERNS_4FileEEEE
    //
    // Demangled: Core::AsyncFile::perform(WTF::F<WTF::F<void (Core::FileClient&)> (Core::File&)>&&)
    //
    let mangled = "_ZN4Core9AsyncFile7performEON3WTF1FIFNS2_IFvRNS_10FileClientEEEERNS_4FileEEEE".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "perform", &["Core", "AsyncFile"]);

    let df = downcast::<DemangledFunction>(&*object);

    let parameters = df.get_parameters();
    assert_eq!(1, parameters.len(), "{}", "Number of parameters");
    assert_eq!(String::from("F"), String::from(parameters[0].get_type().get_name()), "{}", "Name of type parsed");
    assert_eq!(String::from("WTF"), String::from(parameters[0].get_type().get_namespace().unwrap().get_namespace_string()), "{}", "Param Type Name parsed");
    assert_eq!(String::from("<WTF::F<void (Core::FileClient &)> (Core::File &)>"), String::from(parameters[0].get_type().get_template().unwrap().to_string()), "{}", "Param Template was parsed");

    assert_eq!(String::from("undefined Core::AsyncFile::perform(WTF::F<WTF::F<void (Core::FileClient &)> (Core::File &)> &&)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_function_inside_of_templates_no_arguments_no_pointer_parens() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: _ZN15LogLevelMonitor27registerKeysChangedCallbackERKN5boost8functionIFvvEEE
    //
    // Demangled: LogLevelMonitor::registerKeysChangedCallback(boost::function<void ()> const&)

    let mangled = "_ZN15LogLevelMonitor27registerKeysChangedCallbackERKN5boost8functionIFvvEEE".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    assert_name(&*object, "registerKeysChangedCallback", &["LogLevelMonitor"]);

    let df = downcast::<DemangledFunction>(&*object);

    let parameters = df.get_parameters();
    assert_eq!(1, parameters.len(), "{}", "Number of parameters");
    let demang_param_dt = parameters[0].get_type();

    assert_eq!(String::from("function"), String::from(demang_param_dt.get_name()), "{}", "Name of type parsed");
    assert_eq!(String::from("boost"), String::from(demang_param_dt.get_namespace().unwrap().get_namespace_string()), "{}", "Param Type Name parsed");
    assert_eq!(String::from("<void ()>"), String::from(demang_param_dt.get_template().unwrap().to_string()), "{}", "Param Template parsed");
    assert!(demang_param_dt.is_l_value_reference(), "Is referent");

    assert_eq!(String::from("undefined LogLevelMonitor::registerKeysChangedCallback(boost::function<void ()> const &)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_function_inside_of_templates_with_arguments_no_pointer_parens() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: _ZN9DnsThread32set_mutate_ares_options_callbackERKN5boost8functionIFvP12ares_optionsPiEEE
    //
    // Demangled: DnsThread::set_mutate_ares_options_callback(boost::function<void (ares_options*, int*)> const&)

    let mangled = "_ZN9DnsThread32set_mutate_ares_options_callbackERKN5boost8functionIFvP12ares_optionsPiEEE".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "set_mutate_ares_options_callback", &["DnsThread"]);

    let df = downcast::<DemangledFunction>(&*object);

    let parameters = df.get_parameters();
    assert_eq!(1, parameters.len(), "{}", "Number of parameters");
    let demang_param_dt = parameters[0].get_type();

    assert_eq!(String::from("function"), String::from(demang_param_dt.get_name()), "{}", "Name of type parsed");
    assert_eq!(String::from("boost"), String::from(demang_param_dt.get_namespace().unwrap().get_namespace_string()), "{}", "Param Type Name parsed");
    assert_eq!(String::from("<void (ares_options *,int *)>"), String::from(demang_param_dt.get_template().unwrap().to_string()), "{}", "Param Template parsed");
    assert!(demang_param_dt.is_l_value_reference(), "Is referent");
    assert!(demang_param_dt.is_const(), "Is Const");

    assert_eq!(String::from("undefined DnsThread::set_mutate_ares_options_callback(boost::function<void (ares_options *,int *)> const &)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_templates_that_contain_function_signatures() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: _ZNSt6vectorIN5boost8functionIFvvEEESaIS3_EE13_M_insert_auxEN9__gnu_cxx17__normal_iteratorIPS3_S5_EERKS3_
    //
    // Demangled: std::vector<boost::function<void ()>, std::allocator<boost::function<void ()> > >::_M_insert_aux(__gnu_cxx::__normal_iterator<boost::function<void ()>*, std::vector<boost::function<void ()>, std::allocator<boost::function<void ()> > > >, boost::function<void ()> const&)

    let mangled = "_ZNSt6vectorIN5boost8functionIFvvEEESaIS3_EE13_M_insert_auxEN9__gnu_cxx17__normal_iteratorIPS3_S5_EERKS3_".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);
    assert_name(&*object, "_M_insert_aux", &["std", "vector<boost::function<void()>,std::allocator<boost::function<void()>>>"]);

    assert_eq!(String::from("undefined std::vector<boost::function<void()>,std::allocator<boost::function<void()>>>::_M_insert_aux(__gnu_cxx::__normal_iterator<boost::function<void ()> *,std::vector<boost::function<void ()>,std::allocator<boost::function<void ()>>>>,boost::function<void ()> const &)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_templates_that_contain_function_signatures_regression() {
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: _ZN7WebCore27ContentFilterUnblockHandlerC2EN3WTF6StringENSt3__18functionIFvNS4_IFvbEEEEEE
    //
    // Demangled: WebCore::ContentFilterUnblockHandler::ContentFilterUnblockHandler(WTF::String, std::__1::function<void (std::__1::function<void (bool)>)>)
    //
    // Note: this parameter name caused an infinite loop
    //
    // function<void (std::__1::function<void (bool)>)>)
    //

    let object = parse(&mut parser, "_ZN7WebCore27ContentFilterUnblockHandlerC2EN3WTF6StringENSt3__18functionIFvNS4_IFvbEEEEEE", "WebCore::ContentFilterUnblockHandler::ContentFilterUnblockHandler(WTF::String, std::__1::function<void (std::__1::function<void (bool)>)>)");

    assert_type::<DemangledFunction>(&*object);

    let name = "ContentFilterUnblockHandler".to_string();
    assert_name(&*object, &name, &["WebCore", "ContentFilterUnblockHandler"]);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("undefined WebCore::ContentFilterUnblockHandler::ContentFilterUnblockHandler(WTF::String,std::function<void (std::function<void (bool)>)>)"), String::from(&signature));
}

#[test]
fn test_vtable_parsing_error_no_space_before_trailing_digits() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: _ZTCN6Crypto10HmacSha256E0_NS_3MacE
    //
    // Demangled: construction vtable for Crypto::Mac-in-Crypto::HmacSha256
    //

    let mangled = "_ZTCN6Crypto10HmacSha256E0_NS_3MacE".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledAddressTable>(&*object);
    assert_name(&*object, "construction-vtable", &["Crypto", "Mac-in-Crypto", "HmacSha256"]);

    assert_eq!(String::from("Crypto::Mac-in-Crypto::HmacSha256::construction-vtable"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_var_args() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: _Z11testVarArgsiz
    //
    // Demangled: testVarArgs(int, ...)
    //

    let mangled = "_Z11testVarArgsiz".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    let function = downcast::<DemangledFunction>(&*object);
    let parameters = function.get_parameters();
    assert_eq!(2, parameters.len());
    assert!(parameters[1].get_type().is_var_args());

    assert_eq!(String::from("undefined testVarArgs(int,...)"), String::from(object.get_signature_formatted(false)));
}

#[test]
fn test_multidimensional_array_function_parameter() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: _ZN12uavcan_stm329CanDriverC1ILj64EEERA2_AT__NS_9CanRxItemE
    //
    // Demangled: uavcan_stm32::CanDriver::CanDriver<64u>(uavcan_stm32::CanRxItem (&) [2][64u])
    //

    let mangled = "_ZN12uavcan_stm329CanDriverC1ILj64EEERA2_AT__NS_9CanRxItemE".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("undefined uavcan_stm32::CanDriver::CanDriver<64u>(uavcan_stm32::CanRxItem &[][])"), String::from(&signature));
}

#[test]
fn test_invalid_mangled_symbol() {
    let mut parser = GnuDemanglerParser::new();
    //
    // This is a function name that the native demangler tries to demangle, but should not:
    // Input: uv__dup
    // Incorrect Native Output: uv(double,  *__restrict)
    //
    let mangled = "uv__dup".to_string();
    let demangler = GnuDemangler::new();
    let context = MangledContext::new(None, DemanglerOptions::new(), mangled, None);
    let demangled = demangler.demangle(&context).expect("skipped, not an error");
    assert!(demangled.is_none());
}

#[test]
fn test_structure_constructor_within_templated_function() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: _ZZN9__gnu_cxx6__stoaIlicJiEEET0_PFT_PKT1_PPS3_DpT2_EPKcS5_PmS9_EN11_Save_errnoC2Ev
    //
    // Demangled: __gnu_cxx
    // ::
    // __stoa<long, int, char, int>(long (*)(char const*, char**, int), char const*, char const*, unsigned long*, int)
    // ::
    // _Save_errno
    // ::
    // _Save_errno()
    //
    // This is _Save_errno struct's constructor inside of the stoa templated function, in the
    // __gnu_cxx namespace.
    //

    let mangled = "_ZZN9__gnu_cxx6__stoaIlicJiEEET0_PFT_PKT1_PPS3_DpT2_EPKcS5_PmS9_EN11_Save_errnoC2Ev".to_string();
    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from(concat!("undefined ", "__gnu_cxx::__stoa<long,int,char,int>(long(*)(char_const*,char**,int),char_const*,char_const*,unsigned_long*,int)", "::_Save_errno::_Save_errno(void)")), String::from(&signature));
}

#[test]
fn test_operator_not_equals() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: _ZNK2cc14ScrollSnapTypeneERKS0_
    //
    // Demangled: cc::ScrollSnapType::operator!=(cc::ScrollSnapType const&) const
    //

    let mangled = "_ZNK2cc14ScrollSnapTypeneERKS0_".to_string();
    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("undefined cc::ScrollSnapType::operator!=(cc::ScrollSnapType const &)"), String::from(&signature));
}

#[test]
fn test_namespace_element_with_multiple_function_parentheses() {
    let mut parser = GnuDemanglerParser::new();
    // __ZN7brigand13for_each_argsIZN7WebCore11JSConverterINS1_8IDLUnionIJNS1_7IDLNullENS1_12IDLDOMStringENS1_21IDLUnrestrictedDoubleEEEEE7convertERN3JSC9ExecStateERNS1_17JSDOMGlobalObjectERKN3WTF7VariantIJDnNSE_6StringEdEEEEUlOT_E_JNS_5type_INSt3__117integral_constantIlLl0EEEEENSN_INSP_IlLl1EEEEENSN_INSP_IlLl2EEEEEEEESK_SK_DpOT0_

    let object = parse(&mut parser, "__ZN7brigand13for_each_argsIZN7WebCore11JSConverterINS1_8IDLUnionIJNS1_7IDLNullENS1_12IDLDOMStringENS1_21IDLUnrestrictedDoubleEEEEE7convertERN3JSC9ExecStateERNS1_17JSDOMGlobalObjectERKN3WTF7VariantIJDnNSE_6StringEdEEEEUlOT_E_JNS_5type_INSt3__117integral_constantIlLl0EEEEENSN_INSP_IlLl1EEEEENSN_INSP_IlLl2EEEEEEEESK_SK_DpOT0_", "WebCore::JSConverter<WebCore::IDLUnion<WebCore::IDLNull, WebCore::IDLDOMString, WebCore::IDLUnrestrictedDouble> >::convert(JSC::ExecState&, WebCore::JSDOMGlobalObject&, WTF::Variant<decltype(nullptr), WTF::String, double> const&)::{lambda(auto:1&&)#1} brigand::for_each_args<WebCore::JSConverter<WebCore::IDLUnion<WebCore::IDLNull, WebCore::IDLDOMString, WebCore::IDLUnrestrictedDouble> >::convert(JSC::ExecState&, WebCore::JSDOMGlobalObject&, WTF::Variant<decltype(nullptr), WTF::String, double> const&)::{lambda(auto:1&&)#1}, brigand::type_<std::__1::integral_constant<long, 0l> >, WebCore::JSConverter<WebCore::IDLUnion<WebCore::IDLNull, WebCore::IDLDOMString, WebCore::IDLUnrestrictedDouble> >::convert(JSC::ExecState&, WebCore::JSDOMGlobalObject&, WTF::Variant<decltype(nullptr), WTF::String, double> const&)::{lambda(auto:1&&)#1}<std::__1<long, 1l> >, WebCore::JSConverter<WebCore::IDLUnion<WebCore::IDLNull, WebCore::IDLDOMString, WebCore::IDLUnrestrictedDouble> >::convert(JSC::ExecState&, WebCore::JSDOMGlobalObject&, WTF::Variant<decltype(nullptr), WTF::String, double> const&)::{lambda(auto:1&&)#1}<std::__1<long, 2l> > >(WebCore::JSConverter<WebCore::IDLUnion<WebCore::IDLNull, WebCore::IDLDOMString, WebCore::IDLUnrestrictedDouble> >::convert(JSC::ExecState&, WebCore::JSDOMGlobalObject&, WTF::Variant<decltype(nullptr), WTF::String, double> const&)::{lambda(auto:1&&)#1}, brigand::type_<std::__1::integral_constant<long, 0l> >&&, WebCore::JSConverter<WebCore::IDLUnion<WebCore::IDLNull, WebCore::IDLDOMString, WebCore::IDLUnrestrictedDouble> >::convert(JSC::ExecState&, WebCore::JSDOMGlobalObject&, WTF::Variant<decltype(nullptr), WTF::String, double> const&)::{lambda(auto:1&&)#1}<std::__1<long, 1l> >&&, WebCore::JSConverter<WebCore::IDLUnion<WebCore::IDLNull, WebCore::IDLDOMString, WebCore::IDLUnrestrictedDouble> >::convert(JSC::ExecState&, WebCore::JSDOMGlobalObject&, WTF::Variant<decltype(nullptr), WTF::String, double> const&)::{lambda(auto:1&&)#1}<std::__1<long, 2l> >&&)");

    assert_type::<DemangledFunction>(&*object);

    let name = "for_each_args<WebCore::JSConverter<WebCore::IDLUnion<WebCore::IDLNull,WebCore::IDLDOMString,WebCore::IDLUnrestrictedDouble>>::convert(JSC::ExecState&,WebCore::JSDOMGlobalObject&,WTF::Variant<decltype(nullptr),WTF::String,double>const&)::{lambda(auto:1&&)#1},brigand::type_<std::integral_constant<long,0l>>,WebCore::JSConverter<WebCore::IDLUnion<WebCore::IDLNull,WebCore::IDLDOMString,WebCore::IDLUnrestrictedDouble>>::convert(JSC::ExecState&,WebCore::JSDOMGlobalObject&,WTF::Variant<decltype(nullptr),WTF::String,double>const&)::{lambda(auto:1&&)#1}<std<long,1l>>,WebCore::JSConverter<WebCore::IDLUnion<WebCore::IDLNull,WebCore::IDLDOMString,WebCore::IDLUnrestrictedDouble>>::convert(JSC::ExecState&,WebCore::JSDOMGlobalObject&,WTF::Variant<decltype(nullptr),WTF::String,double>const&)::{lambda(auto:1&&)#1}<std<long,2l>>>".to_string();
    assert_name(&*object, &name, &["brigand"]);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("WebCore::JSConverter<WebCore::IDLUnion<WebCore::IDLNull,WebCore::IDLDOMString,WebCore::IDLUnrestrictedDouble>>::convert(JSC::ExecState&,WebCore::JSDOMGlobalObject&,WTF::Variant<decltype(nullptr),WTF::String,double>const&)::{lambda(auto:1&&)#1} brigand::for_each_args<WebCore::JSConverter<WebCore::IDLUnion<WebCore::IDLNull,WebCore::IDLDOMString,WebCore::IDLUnrestrictedDouble>>::convert(JSC::ExecState&,WebCore::JSDOMGlobalObject&,WTF::Variant<decltype(nullptr),WTF::String,double>const&)::{lambda(auto:1&&)#1},brigand::type_<std::integral_constant<long,0l>>,WebCore::JSConverter<WebCore::IDLUnion<WebCore::IDLNull,WebCore::IDLDOMString,WebCore::IDLUnrestrictedDouble>>::convert(JSC::ExecState&,WebCore::JSDOMGlobalObject&,WTF::Variant<decltype(nullptr),WTF::String,double>const&)::{lambda(auto:1&&)#1}<std<long,1l>>,WebCore::JSConverter<WebCore::IDLUnion<WebCore::IDLNull,WebCore::IDLDOMString,WebCore::IDLUnrestrictedDouble>>::convert(JSC::ExecState&,WebCore::JSDOMGlobalObject&,WTF::Variant<decltype(nullptr),WTF::String,double>const&)::{lambda(auto:1&&)#1}<std<long,2l>>>(WebCore::JSConverter<WebCore::IDLUnion<WebCore::IDLNull,WebCore::IDLDOMString,WebCore::IDLUnrestrictedDouble>>::convert(JSC::ExecState&,WebCore::JSDOMGlobalObject&,WTF::Variant<decltype(nullptr),WTF::String,double>const&)::{lambda(auto:1&&)#1},brigand::type_<std::integral_constant<long,long>> &&,WebCore::JSConverter<WebCore::IDLUnion<WebCore::IDLNull,WebCore::IDLDOMString,WebCore::IDLUnrestrictedDouble>>::convert(JSC::ExecState&,WebCore::JSDOMGlobalObject&,WTF::Variant<decltype(nullptr),WTF::String,double>const&)::{lambda(auto:1&&)#1}<std<long,long>> &&,WebCore::JSConverter<WebCore::IDLUnion<WebCore::IDLNull,WebCore::IDLDOMString,WebCore::IDLUnrestrictedDouble>>::convert(JSC::ExecState&,WebCore::JSDOMGlobalObject&,WTF::Variant<decltype(nullptr),WTF::String,double>const&)::{lambda(auto:1&&)#1}<std<long,long>> &&)"), String::from(&signature));
}

#[test]
fn test_function_parameter_with_member_pointer() {
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: __ZN7WebCore22FontSelectionAlgorithm16filterCapabilityEPbMS0_KFNS0_14DistanceResultENS_25FontSelectionCapabilitiesEEMS3_NS_18FontSelectionRangeE
    //
    // Demangled: WebCore::FontSelectionAlgorithm::filterCapability(bool*, WebCore::FontSelectionAlgorithm::DistanceResult (WebCore::FontSelectionAlgorithm::*)(WebCore::FontSelectionCapabilities) const, WebCore::FontSelectionRange WebCore::FontSelectionCapabilities::*)
    //
    //
    // WebCore::FontSelectionAlgorithm::filterCapability
    // (
    // bool*,
    // WebCore::FontSelectionAlgorithm::DistanceResult (WebCore::FontSelectionAlgorithm::*)(WebCore::FontSelectionCapabilities) const,
    // WebCore::FontSelectionRange WebCore::FontSelectionCapabilities::*
    // )
    //
    // This demangled string introduces a new construct:
    //
    // FontSelectionRange FontSelectionCapabilities::*
    //
    // where the type is 'FontSelectionRange' which is a member of 'FontSelectionCapabilities'
    //
    let object = parse(&mut parser, "__ZN7WebCore22FontSelectionAlgorithm16filterCapabilityEPbMS0_KFNS0_14DistanceResultENS_25FontSelectionCapabilitiesEEMS3_NS_18FontSelectionRangeE", "WebCore::FontSelectionAlgorithm::filterCapability(bool*, WebCore::FontSelectionAlgorithm::DistanceResult (WebCore::FontSelectionAlgorithm::*)(WebCore::FontSelectionCapabilities) const, WebCore::FontSelectionRange WebCore::FontSelectionCapabilities::*)");

    assert_type::<DemangledFunction>(&*object);

    let name = "filterCapability".to_string();
    assert_name(&*object, &name, &["WebCore", "FontSelectionAlgorithm"]);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("undefined WebCore::FontSelectionAlgorithm::filterCapability(bool *,WebCore::FontSelectionAlgorithm::DistanceResult (*)(WebCore::FontSelectionCapabilities) const,WebCore::FontSelectionCapabilities::FontSelectionRange *)"), String::from(&signature));
}

#[test]
fn test_function_parameter_with_member_pointer_to_float() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Test to ensure proper handling of 'float AvoidBlockGoal::Definition::* const&'
    // which is a const reference to a floating point member of the class
    // AvoidBlockGoal::Definition
    //

    //
    //
    // Demangled:
    //
    // auto && JsonUtil::
    // addMember<std::shared_ptr<JsonUtil::JsonSchemaObjectNode<JsonUtil::EmptyClass,AvoidBlockGoal::Definition>>,AvoidBlockGoal::Definition,float>
    // (
    //
    // std::shared_ptr<JsonUtil::JsonSchemaObjectNode<JsonUtil::EmptyClass,AvoidBlockGoal::Definition>>,
    // float AvoidBlockGoal::Definition::*,
    // char const *,
    // float AvoidBlockGoal::Definition::* const&
    //
    // )
    //
    //
    let mangled = "_ZN8JsonUtil9addMemberISt10shared_ptrINS_20JsonSchemaObjectNodeINS_10EmptyClassEN14AvoidBlockGoal10DefinitionEEEES5_fEEODaT_MT0_T1_PKcRKSC_".to_string();
    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("auto && JsonUtil::addMember<std::shared_ptr<JsonUtil::JsonSchemaObjectNode<JsonUtil::EmptyClass,AvoidBlockGoal::Definition>>,AvoidBlockGoal::Definition,float>(std::shared_ptr<JsonUtil::JsonSchemaObjectNode<JsonUtil::EmptyClass,AvoidBlockGoal::Definition>>,AvoidBlockGoal::Definition::float *,char const *,AvoidBlockGoal::Definition::float *)"), String::from(&signature));
}

#[test]
fn test_function_parameter_with_multiple_parentheses() {
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: __ZN7WebCore12TextCodecICU14registerCodecsEPFvPKcON3WTF8FunctionIFNSt3__110unique_ptrINS_9TextCodecENS5_14default_deleteIS7_EEEEvEEEE
    //
    // Demangled: undefined WebCore::TextCodecICU::registerCodecs(void ()(char const *,WTF::Function<std::__1::unique_ptr<WebCore::TextCodec,std::__1::default_delete<WebCore::TextCodec>> ()> &&))
    //
    // The regression tested here revolves around this parameter:
    //
    // void ()(char const *,WTF::Function<std::__1::unique_ptr<WebCore::TextCodec,std::__1::default_delete<WebCore::TextCodec>> ()> &&
    //
    // (note the trailing '()' chars)
    //

    let object = parse(&mut parser, "__ZN7WebCore12TextCodecICU14registerCodecsEPFvPKcON3WTF8FunctionIFNSt3__110unique_ptrINS_9TextCodecENS5_14default_deleteIS7_EEEEvEEEE", "undefined WebCore::TextCodecICU::registerCodecs(void ()(char const *,WTF::Function<std::__1::unique_ptr<WebCore::TextCodec,std::__1::default_delete<WebCore::TextCodec>> ()> &&))");

    assert_type::<DemangledFunction>(&*object);

    let name = "registerCodecs".to_string();
    assert_name(&*object, &name, &["WebCore", "TextCodecICU"]);

    let signature = object.get_signature_formatted(false).to_string();

    assert_eq!(String::from("undefined WebCore::TextCodecICU::registerCodecs(void (*)(char const *,WTF::Function<std::unique_ptr<WebCore::TextCodec,std::default_delete<WebCore::TextCodec>> ()> &&))"), String::from(&signature));
}

#[test]
fn test_function_with_varargs_rvalue_parameter() {
    let mut parser = GnuDemanglerParser::new();
    // __ZN3WTF15__visit_helper2ILl1ELm1EJEE7__visitINS_7VisitorIZNKS_17TextBreakIterator9followingEjEUlRKT_E_JEEEJRKNS_7VariantIJNS_20TextBreakIteratorICUENS_19TextBreakIteratorCFEEEEEEENS_27__multi_visitor_return_typeIS5_JDpT0_EE6__typeERS5_DpOSH_
    //
    //
    // this demangled string introduces a new construct:
    //
    // (WTF::__multi_visitor_return_type&&)...
    //
    // where the above is a parameter to function, where the params look like:
    // (
    // WTF::Visitor<WTF::TextBreakIterator::following(unsigned int) const::{lambda(auto:1 const&)#1}>&,
    // (WTF::__multi_visitor_return_type&&)...
    // )
    //

    let object = parse(&mut parser, "__ZN3WTF15__visit_helper2ILl1ELm1EJEE7__visitINS_7VisitorIZNKS_17TextBreakIterator9followingEjEUlRKT_E_JEEEJRKNS_7VariantIJNS_20TextBreakIteratorICUENS_19TextBreakIteratorCFEEEEEEENS_27__multi_visitor_return_typeIS5_JDpT0_EE6__typeERS5_DpOSH_", "WTF::__multi_visitor_return_type<WTF::Visitor<WTF::TextBreakIterator::following(unsigned int) const::{lambda(auto:1 const&)#1}>, WTF::Variant<WTF::TextBreakIteratorICU, WTF::TextBreakIteratorCF> const&>::__type WTF::__visit_helper2<1l, 1ul>::__visit<WTF::Visitor<WTF::TextBreakIterator::following(unsigned int) const::{lambda(auto:1 const&)#1}>, WTF::Variant<WTF::TextBreakIteratorICU, WTF::TextBreakIteratorCF> const&>(WTF::Visitor<WTF::TextBreakIterator::following(unsigned int) const::{lambda(auto:1 const&)#1}>&, (WTF::__multi_visitor_return_type&&)...)");

    assert_type::<DemangledFunction>(&*object);

    let name = "__visit<WTF::Visitor<WTF::TextBreakIterator::following(unsigned_int)const::{lambda(auto:1_const&)#1}>,WTF::Variant<WTF::TextBreakIteratorICU,WTF::TextBreakIteratorCF>const&>".to_string();
    assert_name(&*object, &name, &["WTF", "__visit_helper2<1l,1ul>"]);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("WTF::__multi_visitor_return_type<WTF::Visitor<WTF::TextBreakIterator::following(unsigned_int)const::{lambda(auto:1_const&)#1}>,WTF::Variant<WTF::TextBreakIteratorICU,WTF::TextBreakIteratorCF>const&>::__type WTF::__visit_helper2<1l,1ul>::__visit<WTF::Visitor<WTF::TextBreakIterator::following(unsigned_int)const::{lambda(auto:1_const&)#1}>,WTF::Variant<WTF::TextBreakIteratorICU,WTF::TextBreakIteratorCF>const&>(WTF::Visitor<WTF::TextBreakIterator::following(unsigned_int) const::{lambda(auto:1 const&)#1}> &,WTF::__multi_visitor_return_type &&)"), String::from(&signature));
}

#[test]
fn test_operator_equals_excessively_templated() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "__ZN3WTF8FunctionIFvvEEaSIZN7WebCore9IDBClient24TransactionOperationImplIJRKNS4_18IDBObjectStoreInfoEEEC1ERNS4_14IDBTransactionEMSB_FvRKNS4_13IDBResultDataEEMSB_FvRNS5_20TransactionOperationES9_ES9_EUlvE_vEERS2_OT_", "WTF::Function<void ()>& WTF::Function<void ()>::operator=<WebCore::IDBClient::TransactionOperationImpl<WebCore::IDBObjectStoreInfo const&>::TransactionOperationImpl(WebCore::IDBTransaction&, void (WebCore::IDBTransaction::*)(WebCore::IDBResultData const&), void (WebCore::IDBTransaction::*)(WebCore::IDBClient::TransactionOperation&, WebCore::IDBObjectStoreInfo const&), WebCore::IDBObjectStoreInfo const&)::{lambda()#1}, void>(WebCore::IDBClient::TransactionOperationImpl<WebCore::IDBObjectStoreInfo const&>::TransactionOperationImpl(WebCore::IDBTransaction&, void (WebCore::IDBTransaction::*)(WebCore::IDBResultData const&), void (WebCore::IDBTransaction::*)(WebCore::IDBClient::TransactionOperation&, WebCore::IDBObjectStoreInfo const&), WebCore::IDBObjectStoreInfo const&)::{lambda()#1}&&)");

    assert_type::<DemangledFunction>(&*object);

    let name = "operator=".to_string();
    assert_name(&*object, &name, &["WTF", "Function<void()>"]);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("WTF::Function<void ()> & WTF::Function<void()>::operator=<WebCore::IDBClient::TransactionOperationImpl<WebCore::IDBObjectStoreInfo_const&>::TransactionOperationImpl(WebCore::IDBTransaction&,void(WebCore::IDBTransaction::*)(WebCore::IDBResultData_const&),void(WebCore::IDBTransaction::*)(WebCore::IDBClient::TransactionOperation&,WebCore::IDBObjectStoreInfo_const&),WebCore::IDBObjectStoreInfo_const&)::{lambda()#1},void>(WebCore::IDBClient::TransactionOperationImpl<WebCore::IDBObjectStoreInfo_const&>::TransactionOperationImpl(WebCore::IDBTransaction&,void(WebCore::IDBTransaction::*)(WebCore::IDBResultData_const&),void(WebCore::IDBTransaction::*)(WebCore::IDBClient::TransactionOperation&,WebCore::IDBObjectStoreInfo_const&),WebCore::IDBObjectStoreInfo_const&)::{lambda()#1} &&)"), String::from(&signature));
}

#[test]
fn test_operator_array_reference() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    let mangled = "_ZN12LayerDetails15RandomProviderTIZNKS_9LayerBase10initRandomEllEUlRljE_EclIiLm2EEET_RAT0__KS6_".to_string();

    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("int LayerDetails::RandomProviderT<LayerDetails::LayerBase::initRandom(long,long)const::{lambda(long&,unsigned_int)#1}>::operator()<int,2ul>(int const &[])"), String::from(&signature));
}

#[test]
fn test_lambda_with_templates() {
    let mut parser = GnuDemanglerParser::new();
    // {lambda(auto:1&&)#1}<NS1::NS2>>&&
    let object = parse(&mut parser, "_ZN3WTF6VectorINS_9RetainPtrI29AVAssetResourceLoadingRequestEELm0ENS_15CrashOnOverflowELm16ENS_10FastMallocEE17removeAllMatchingIZNS6_9removeAllIPS2_EEjRKT_EUlRKS3_E_EEjSC_m", "WebCore::Converter<WebCore::IDLUnion<WebCore::IDLDOMString, WebCore::IDLInterface<WebCore::CanvasGradient>, WebCore::IDLInterface<WebCore::CanvasPattern> > >::convert(JSC::ExecState&, JSC::JSValue)::{lambda(auto:1&&)#1} brigand::for_each_args<WebCore::Converter<WebCore::IDLUnion<WebCore::IDLDOMString, WebCore::IDLInterface<WebCore::CanvasGradient>, WebCore::IDLInterface<WebCore::CanvasPattern> > >::convert(JSC::ExecState&, JSC::JSValue)::{lambda(auto:1&&)#1}, brigand::type_<WebCore::IDLInterface<WebCore::CanvasGradient> >, WebCore::Converter<WebCore::IDLUnion<WebCore::IDLDOMString, WebCore::IDLInterface<WebCore::CanvasGradient>, WebCore::IDLInterface<WebCore::CanvasPattern> > >::convert(JSC::ExecState&, JSC::JSValue)::{lambda(auto:1&&)#1}<WebCore::IDLInterface<WebCore::CanvasPattern> > >(WebCore::Converter<WebCore::IDLUnion<WebCore::IDLDOMString, WebCore::IDLInterface<WebCore::CanvasGradient>, WebCore::IDLInterface<WebCore::CanvasPattern> > >::convert(JSC::ExecState&, JSC::JSValue)::{lambda(auto:1&&)#1}, brigand::type_<WebCore::IDLInterface<WebCore::CanvasGradient> >&&, WebCore::Converter<WebCore::IDLUnion<WebCore::IDLDOMString, WebCore::IDLInterface<WebCore::CanvasGradient>, WebCore::IDLInterface<WebCore::CanvasPattern> > >::convert(JSC::ExecState&, JSC::JSValue)::{lambda(auto:1&&)#1}<WebCore::IDLInterface<WebCore::CanvasPattern> >&&)");

    assert_type::<DemangledFunction>(&*object);

    let name = "for_each_args<WebCore::Converter<WebCore::IDLUnion<WebCore::IDLDOMString,WebCore::IDLInterface<WebCore::CanvasGradient>,WebCore::IDLInterface<WebCore::CanvasPattern>>>::convert(JSC::ExecState&,JSC::JSValue)::{lambda(auto:1&&)#1},brigand::type_<WebCore::IDLInterface<WebCore::CanvasGradient>>,WebCore::Converter<WebCore::IDLUnion<WebCore::IDLDOMString,WebCore::IDLInterface<WebCore::CanvasGradient>,WebCore::IDLInterface<WebCore::CanvasPattern>>>::convert(JSC::ExecState&,JSC::JSValue)::{lambda(auto:1&&)#1}<WebCore::IDLInterface<WebCore::CanvasPattern>>>".to_string();
    assert_name(&*object, &name, &["brigand"]);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("WebCore::Converter<WebCore::IDLUnion<WebCore::IDLDOMString,WebCore::IDLInterface<WebCore::CanvasGradient>,WebCore::IDLInterface<WebCore::CanvasPattern>>>::convert(JSC::ExecState&,JSC::JSValue)::{lambda(auto:1&&)#1} brigand::for_each_args<WebCore::Converter<WebCore::IDLUnion<WebCore::IDLDOMString,WebCore::IDLInterface<WebCore::CanvasGradient>,WebCore::IDLInterface<WebCore::CanvasPattern>>>::convert(JSC::ExecState&,JSC::JSValue)::{lambda(auto:1&&)#1},brigand::type_<WebCore::IDLInterface<WebCore::CanvasGradient>>,WebCore::Converter<WebCore::IDLUnion<WebCore::IDLDOMString,WebCore::IDLInterface<WebCore::CanvasGradient>,WebCore::IDLInterface<WebCore::CanvasPattern>>>::convert(JSC::ExecState&,JSC::JSValue)::{lambda(auto:1&&)#1}<WebCore::IDLInterface<WebCore::CanvasPattern>>>(WebCore::Converter<WebCore::IDLUnion<WebCore::IDLDOMString,WebCore::IDLInterface<WebCore::CanvasGradient>,WebCore::IDLInterface<WebCore::CanvasPattern>>>::convert(JSC::ExecState&,JSC::JSValue)::{lambda(auto:1&&)#1},brigand::type_<WebCore::IDLInterface<WebCore::CanvasGradient>> &&,WebCore::Converter<WebCore::IDLUnion<WebCore::IDLDOMString,WebCore::IDLInterface<WebCore::CanvasGradient>,WebCore::IDLInterface<WebCore::CanvasPattern>>>::convert(JSC::ExecState&,JSC::JSValue)::{lambda(auto:1&&)#1}<WebCore::IDLInterface<WebCore::CanvasPattern>> &&)"), String::from(&signature));
}

#[test]
fn test_function_with_lambda_parameter() {
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: _ZN3JSC9Structure3addILNS0_9ShouldPinE1EZNS_8JSObject35prepareToPutDirectWithoutTransitionERNS_2VMENS_12PropertyNameEjjPS0_EUlRKNS_24GCSafeConcurrentJSLockerEiiE_EEiS5_S6_jRKT0_
    //
    // Demangled: int
    // JSC::Structure::add<
    // (JSC::Structure::ShouldPin)1,
    // JSC::JSObject::prepareToPutDirectWithoutTransition(JSC::VM&, JSC::PropertyName, unsigned int, unsigned int, JSC::Structure*)::{lambda(JSC::GCSafeConcurrentJSLocker const&, int, int)#1}
    // >(
    // JSC::VM&, JSC::PropertyName,
    // unsigned int,
    // JSC::JSObject::prepareToPutDirectWithoutTransition(JSC::VM&, JSC::PropertyName, unsigned int, unsigned int, JSC::Structure*)::{lambda(JSC::GCSafeConcurrentJSLocker const&, int, int)#1} const&
    // )
    //
    //

    let object = parse(&mut parser, "_ZN3JSC9Structure3addILNS0_9ShouldPinE1EZNS_8JSObject35prepareToPutDirectWithoutTransitionERNS_2VMENS_12PropertyNameEjjPS0_EUlRKNS_24GCSafeConcurrentJSLockerEiiE_EEiS5_S6_jRKT0_", "int JSC::Structure::add<(JSC::Structure::ShouldPin)1, JSC::JSObject::prepareToPutDirectWithoutTransition(JSC::VM&, JSC::PropertyName, unsigned int, unsigned int, JSC::Structure*)::{lambda(JSC::GCSafeConcurrentJSLocker const&, int, int)#1}>(JSC::VM&, JSC::PropertyName, unsigned int, JSC::JSObject::prepareToPutDirectWithoutTransition(JSC::VM&, JSC::PropertyName, unsigned int, unsigned int, JSC::Structure*)::{lambda(JSC::GCSafeConcurrentJSLocker const&, int, int)#1} const&)");
    assert_type::<DemangledFunction>(&*object);

    let name = "add<(JSC::Structure::ShouldPin)1,JSC::JSObject::prepareToPutDirectWithoutTransition(JSC::VM&,JSC::PropertyName,unsigned_int,unsigned_int,JSC::Structure*)::{lambda(JSC::GCSafeConcurrentJSLocker_const&,int,int)#1}>".to_string();
    assert_name(&*object, &name, &["JSC", "Structure"]);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("int JSC::Structure::add<(JSC::Structure::ShouldPin)1,JSC::JSObject::prepareToPutDirectWithoutTransition(JSC::VM&,JSC::PropertyName,unsigned_int,unsigned_int,JSC::Structure*)::{lambda(JSC::GCSafeConcurrentJSLocker_const&,int,int)#1}>(JSC::VM &,JSC::PropertyName,unsigned int,JSC::JSObject::prepareToPutDirectWithoutTransition(JSC::VM&,JSC::PropertyName,unsigned_int,unsigned_int,JSC::Structure*)::{lambda(JSC::GCSafeConcurrentJSLocker const&, int, int)#1} const &)"), String::from(&signature));
}

#[test]
fn test_function_in_lambda_namespace() {
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: _ZZN12GrGLFunctionIFPKhjEEC1IZN13skia_bindings28CreateGLES2InterfaceBindingsEPN3gpu5gles214GLES2InterfaceEPNS6_14ContextSupportEE3$_0EET_ENUlPKvjE_8__invokeESF_j
    //
    // Demangled: GrGLFunction<unsigned char const* (unsigned int)>
    // ::
    // GrGLFunction<skia_bindings::CreateGLES2InterfaceBindings(gpu::gles2::GLES2Interface*, gpu::ContextSupport*)::$_0>(skia_bindings::CreateGLES2InterfaceBindings(gpu::gles2::GLES2Interface*, gpu::ContextSupport*)::$_0)
    // ::
    // {lambda(void const*, unsigned int)#1}
    // ::
    // __invoke(void const*, unsigned int)
    //

    let object = parse(&mut parser, "_ZZN12GrGLFunctionIFPKhjEEC1IZN13skia_bindings28CreateGLES2InterfaceBindingsEPN3gpu5gles214GLES2InterfaceEPNS6_14ContextSupportEE3$_0EET_ENUlPKvjE_8__invokeESF_j", "GrGLFunction<unsigned char const* (unsigned int)>::GrGLFunction<skia_bindings::CreateGLES2InterfaceBindings(gpu::gles2::GLES2Interface*, gpu::ContextSupport*)::$_0>(skia_bindings::CreateGLES2InterfaceBindings(gpu::gles2::GLES2Interface*, gpu::ContextSupport*)::$_0)::{lambda(void const*, unsigned int)#1}::__invoke(void const*, unsigned int)");
    assert_type::<DemangledFunction>(&*object);

    assert_name(&*object, "__invoke", &["GrGLFunction<unsigned_char_const*(unsigned_int)>", "GrGLFunction<skia_bindings::CreateGLES2InterfaceBindings(gpu::gles2::GLES2Interface*,gpu::ContextSupport*)::$_0>(skia_bindings::CreateGLES2InterfaceBindings(gpu::gles2::GLES2Interface*,gpu::ContextSupport*)::$_0)", "{lambda(void_const*,unsigned_int)#1}"]);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("undefined GrGLFunction<unsigned_char_const*(unsigned_int)>::GrGLFunction<skia_bindings::CreateGLES2InterfaceBindings(gpu::gles2::GLES2Interface*,gpu::ContextSupport*)::$_0>(skia_bindings::CreateGLES2InterfaceBindings(gpu::gles2::GLES2Interface*,gpu::ContextSupport*)::$_0)::{lambda(void_const*,unsigned_int)#1}::__invoke(void const *,unsigned int)"), String::from(&signature));
}

#[test]
fn test_function_with_lamba_with_unnamed_type() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: _ZN13SoloGimbalEKFUt_C2Ev
    //
    // Demangled: SoloGimbalEKF::{unnamed type#1}::SoloGimbalEKF()
    //
    let mangled = "_ZN13SoloGimbalEKFUt_C2Ev".to_string();
    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("undefined SoloGimbalEKF::{unnamed_type#1}::SoloGimbalEKF(void)"), String::from(&signature));
}

#[test]
fn test_function_with_lambda_wrapping_another_function_call() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: _Z11wrap_360_cdIiEDTcl8wrap_360fp_Lf42c80000EEET_
    //
    // Demangled: decltype (wrap_360({parm#1}, (float)[42c80000])) wrap_360_cd<int>(int)
    //
    // 'wrap_360_cd<int>(int)' is a function that takes an int and then passes that int along
    // with a constant value to 'wrap_360<int>' by using a lambda function.  It looks like
    // this:
    // auto wrap_360_cd<int>(int a) -> decltype(wrap_360(angle, 100.f))
    //
    // where the function is declared with this syntax:
    // auto identifier ( argument-declarations... ) -> return_type
    //

    let mangled = "_Z11wrap_360_cdIiEDTcl8wrap_360fp_Lf42c80000EEET_".to_string();
    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("undefined wrap_360_cd<int>(int)"), String::from(&signature));
}

#[test]
fn test_get_data_type_long_long() {
    let mut parser = GnuDemanglerParser::new();
    // the Java test passes a null data type manager: `long long` needs none
    let _ = DemangledDataType::new("fake", "fake", LONG_LONG).get_data_type(&DemangledTypeContext::default());
}

#[test]
fn test_rust_legacy_hash_is_ignored() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // Mangled: _ZN3std2io4Read11read_to_end17hb85a0f6802e14499E
    //
    // Demangled: std::io::Read::read_to_end::hb85a0f6802e14499
    //
    // Parsed: std::io::Read::read_to_end
    //
    // Legacy mangled rust symbols:
    // - start with _ZN
    // - end withe E or E.
    // - have a 16 digit hash that starts with 17h
    //
    let mangled = "_ZN3std2io4Read11read_to_end17hb85a0f6802e14499E".to_string();
    let demangled = demangle(&process, &mangled);

    assert_eq!(String::from(&demangled), String::from("std::io::Read::read_to_end::hb85a0f6802e14499"));

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledVariable>(&*object);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("std::io::Read::read_to_end"), String::from(&signature));
}

#[test]
fn test_template_parameter_obect_with_array_definition() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // mangled: _ZTAXtlN9envHelper13StringLiteralILm38EEEtlA38_cLc67ELc111ELc114ELc101ELc65ELc117ELc100ELc105ELc111ELc95ELc67ELc97ELc112ELc116ELc117ELc114ELc101ELc67ELc111ELc110ELc118ELc101ELc114ELc116ELc101ELc114ELc67ELc104ELc97ELc105ELc110ELc95ELc73ELc110ELc112ELc117ELc116EEEE
    //
    // demangled: template parameter object for envHelper::StringLiteral<38ul>{char [38]{(char)67, (char)111, (char)114, (char)101, (char)65, (char)117, (char)100, (char)105, (char)111, (char)95, (char)67, (char)97, (char)112, (char)116, (char)117, (char)114, (char)101, (char)67, (char)111, (char)110, (char)118, (char)101, (char)114, (char)116, (char)101, (char)114, (char)67, (char)104, (char)97, (char)105, (char)110, (char)95, (char)73, (char)110, (char)112, (char)117, (char)116}}
    //
    // Note: this object ends in a char array definition:
    //
    // ...{char [38]{(char)67, .... }}
    //

    let mangled = "_ZTAXtlN9envHelper13StringLiteralILm38EEEtlA38_cLc67ELc111ELc114ELc101ELc65ELc117ELc100ELc105ELc111ELc95ELc67ELc97ELc112ELc116ELc117ELc114ELc101ELc67ELc111ELc110ELc118ELc101ELc114ELc116ELc101ELc114ELc67ELc104ELc97ELc105ELc110ELc95ELc73ELc110ELc112ELc117ELc116EEEE".to_string();
    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledString>(&*object);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("template parameter object for envHelper::StringLiteral<38ul>"), String::from(&signature));
}

#[test]
fn test_allocator_traits_alocate_at_least() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // mangled: _ZNSt3__119__allocate_at_leastB7v160006INS_9allocatorINS_10unique_ptrIvN10applesauce4raii2v16detail23opaque_deletion_functorIPvXadL_Z27VPTimeFreqConverter_DisposeEEEEEEEEEENS_19__allocation_resultINS_16allocator_traitsIT_E7pointerEEERSE_m
    //
    // demangled: std::__1::__allocation_result<std::__1::allocator_traits<std::__1::allocator<std::__1::unique_ptr<void, applesauce::raii::v1::detail::opaque_deletion_functor<void*, &VPTimeFreqConverter_Dispose> > > >::pointer> std::__1::__allocate_at_least[abi:v160006]<std::__1::allocator<std::__1::unique_ptr<void, applesauce::raii::v1::detail::opaque_deletion_functor<void*, &VPTimeFreqConverter_Dispose> > > >(std::__1::allocator<std::__1::unique_ptr<void, applesauce::raii::v1::detail::opaque_deletion_functor<void*, &VPTimeFreqConverter_Dispose> > >&, unsigned long)
    //
    // Note: __allocate_at_least is a C++23 feature
    //

    let mangled = "_ZNSt3__119__allocate_at_leastB7v160006INS_9allocatorINS_10unique_ptrIvN10applesauce4raii2v16detail23opaque_deletion_functorIPvXadL_Z27VPTimeFreqConverter_DisposeEEEEEEEEEENS_19__allocation_resultINS_16allocator_traitsIT_E7pointerEEERSE_m".to_string();
    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    assert_name(&*object, "__allocate_at_least[abi:v160006]<std::allocator<std::unique_ptr<void,applesauce::raii::v1::detail::opaque_deletion_functor<void*,&VPTimeFreqConverter_Dispose>>>>", &["std"]);
    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("std::__allocation_result<std::allocator_traits<std::allocator<std::unique_ptr<void,applesauce::raii::v1::detail::opaque_deletion_functor<void*,&VPTimeFreqConverter_Dispose>>>>::pointer> std::__allocate_at_least[abi:v160006]<std::allocator<std::unique_ptr<void,applesauce::raii::v1::detail::opaque_deletion_functor<void*,&VPTimeFreqConverter_Dispose>>>>(std::allocator<std::unique_ptr<void,applesauce::raii::v1::detail::opaque_deletion_functor<void *,&VPTimeFreqConverter_Dispose>>> &,unsigned long)"), String::from(&signature));
}

#[test]
fn test_global_constructor() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // mangled: _GLOBAL__I_cyg_libc_stdio_altout
    //
    // demangled: global constructors keyed to cyg_libc_stdio_altout
    //
    // updated name: global.constructors.keyed.to.cyg_libc_stdio_altout
    //

    let mangled = "_GLOBAL__I_cyg_libc_stdio_altout".to_string();
    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    assert_eq!(String::from("global constructors keyed to cyg_libc_stdio_altout"), String::from(object.get_original_demangled()));
    assert_name(&*object, "global.constructors.keyed.to.cyg_libc_stdio_altout", &[]);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("undefined global.constructors.keyed.to.cyg_libc_stdio_altout(void)"), String::from(&signature));
}

#[test]
fn test_global_destructor() {
    let Some(process) = process(GnuDemanglerOptions::GNU_DEMANGLER_V2_41) else { return };
    let mut parser = GnuDemanglerParser::new();
    //
    // mangled: _GLOBAL__D_cyg_libc_stdio_altout
    //
    // demangled: global destructors keyed to cyg_libc_stdio_altout
    //
    // updated name: global.destructors.keyed.to.cyg_libc_stdio_altout
    //

    let mangled = "_GLOBAL__D_cyg_libc_stdio_altout".to_string();
    let demangled = demangle(&process, &mangled);

    let object = parse(&mut parser, &mangled, &demangled);
    assert_type::<DemangledFunction>(&*object);

    assert_eq!(String::from("global destructors keyed to cyg_libc_stdio_altout"), String::from(object.get_original_demangled()));
    assert_name(&*object, "global.destructors.keyed.to.cyg_libc_stdio_altout", &[]);

    let signature = object.get_signature_formatted(false).to_string();
    assert_eq!(String::from("undefined global.destructors.keyed.to.cyg_libc_stdio_altout(void)"), String::from(&signature));
}
