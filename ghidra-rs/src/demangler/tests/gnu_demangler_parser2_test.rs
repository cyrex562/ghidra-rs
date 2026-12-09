//! Port of `ghidra.app.util.demangler.GnuDemanglerParser2Test`: the name `GnuDemanglerParser`
//! gives to each operator and cast. The three tests that Java disables (`//@Test`, with an empty
//! expected name: `test1`, `test2`, `test5`) are not ported.

use super::gnu_test_support::{assert_name, parse};
use crate::demangler::demangled::Demangled;
use crate::demangler::demangled_object::DemangledObject;
use crate::demangler::gnu::GnuDemanglerParser;

#[test]
fn test3() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypeclEf", "OpTestType::operator()(float)");
    let name = object.get_name();
    assert_eq!(String::from("operator()"), String::from(&name));
}

#[test]
fn test4() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypeclEi", "OpTestType::operator()(int)");
    let name = object.get_name();
    assert_eq!(String::from("operator()"), String::from(&name));
}

#[test]
fn test6() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypecvPKcEv", "OpTestType::operator char const*()");
    let name = object.get_name();
    assert_eq!(String::from("operator.cast.to.char*"), String::from(&name));
}

#[test]
fn test7() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypedaEPv", "OpTestType::operator delete[](void*)");
    let name = object.get_name();
    assert_eq!(String::from("operator.delete[]"), String::from(&name));
}

#[test]
fn test8() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypedlEPv", "OpTestType::operator delete(void*)");
    let name = object.get_name();
    assert_eq!(String::from("operator.delete"), String::from(&name));
}

#[test]
fn test9() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypemIERKS_", "OpTestType::operator-=(OpTestType const&)");
    let name = object.get_name();
    assert_eq!(String::from("operator-="), String::from(&name));
}

#[test]
fn test10() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypemiERKS_", "OpTestType::operator-(OpTestType const&)");
    let name = object.get_name();
    assert_eq!(String::from("operator-"), String::from(&name));
}

#[test]
fn test11() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypemmEi", "OpTestType::operator--(int)");
    let name = object.get_name();
    assert_eq!(String::from("operator--"), String::from(&name));
}

#[test]
fn test12() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypemmEv", "OpTestType::operator--()");
    let name = object.get_name();
    assert_eq!(String::from("operator--"), String::from(&name));
}

#[test]
fn test13() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypenaEm", "OpTestType::operator new[](unsigned long)");
    let name = object.get_name();
    assert_eq!(String::from("operator.new[]"), String::from(&name));
}

#[test]
fn test14() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypenwEm", "OpTestType::operator new(unsigned long)");
    let name = object.get_name();
    assert_eq!(String::from("operator.new"), String::from(&name));
}

#[test]
fn test15() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypepLERKS_", "OpTestType::operator+=(OpTestType const&)");
    let name = object.get_name();
    assert_eq!(String::from("operator+="), String::from(&name));
}

#[test]
fn test16() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypeplERKS_", "OpTestType::operator+(OpTestType const&)");
    let name = object.get_name();
    assert_eq!(String::from("operator+"), String::from(&name));
}

#[test]
fn test17() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypeppEi", "OpTestType::operator++(int)");
    let name = object.get_name();
    assert_eq!(String::from("operator++"), String::from(&name));
}

#[test]
fn test18() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypeppEv", "OpTestType::operator++()");
    let name = object.get_name();
    assert_eq!(String::from("operator++"), String::from(&name));
}

#[test]
fn test_operator_new() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypenwEm", "OpTestType::operator new(unsigned long)");
    let name = object.get_name();
    assert_eq!(String::from("operator.new"), String::from(&name));
}

#[test]
fn test_operator_delete() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypedlEPv", "OpTestType::operator delete(void*)");
    let name = object.get_name();
    assert_eq!(String::from("operator.delete"), String::from(&name));
}

#[test]
fn test_operator_assignment() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator=()");
    let name = object.get_name();
    assert_eq!(String::from("operator="), String::from(&name));
}

#[test]
fn test_operator_right_shift() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator>>()");
    let name = object.get_name();
    assert_eq!(String::from("operator>>"), String::from(&name));
}

#[test]
fn test_operator_left_shift() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN11myContainerIiElsEi", "myContainer<int>::operator<<(int)");
    let name = object.get_name();
    assert_eq!(String::from("operator<<"), String::from(&name));
}

#[test]
fn test_operator_left_shift_templated() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN11myContainerIiElsIdEEbT_", "bool myContainer<int>::operator<< <double>(double)");
    let name = object.get_name();
    assert_eq!(String::from("operator<<"), String::from(&name));
    assert_eq!(String::from("bool myContainer<int>::operator<<<double>(double)"), String::from(object.get_signature()));
}

#[test]
fn test_operator_logical_not() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator!()");
    let name = object.get_name();
    assert_eq!(String::from("operator!"), String::from(&name));
}

#[test]
fn test_operator_equality() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator==()");
    let name = object.get_name();
    assert_eq!(String::from("operator=="), String::from(&name));
}

#[test]
fn test_operator_inequality() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator!=()");
    let name = object.get_name();
    assert_eq!(String::from("operator!="), String::from(&name));
}

#[test]
fn test_operator_array_subscript() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator[]()");
    let name = object.get_name();
    assert_eq!(String::from("operator[]"), String::from(&name));
}

#[test]
fn test_operator_type_cast() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypecvPKcEv", "OpTestType::operator char const*()");
    let name = object.get_name();
    assert_eq!(String::from("operator.cast.to.char*"), String::from(&name));
}

#[test]
fn test_operator_type_cast_with_namespace() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypecvN16NamespaceOpTest116NamespaceOpTest210CastToTypeEEv", "OpTestType::operator NamespaceOpTest1::NamespaceOpTest2::CastToType()");
    assert_name(&*object, "operator.cast.to.CastToType", &["OpTestType"]);
    assert_eq!(String::from("NamespaceOpTest1::NamespaceOpTest2::CastToType OpTestType::operator.cast.to.CastToType(void)"), String::from(object.get_signature()));
}

#[test]
fn test_operator_pointer_dereference() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator->()");
    let name = object.get_name();
    assert_eq!(String::from("operator->"), String::from(&name));
}

#[test]
fn test_operator_multiplication() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator*()");
    let name = object.get_name();
    assert_eq!(String::from("operator*"), String::from(&name));
}

#[test]
fn test_operator_prefix_increment() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypeppEv", "OpTestType::operator++()");
    let name = object.get_name();
    assert_eq!(String::from("operator++"), String::from(&name));
}

#[test]
fn test_operator_postfix_increment() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypeppEi", "OpTestType::operator++(int)");
    let name = object.get_name();
    assert_eq!(String::from("operator++"), String::from(&name));
}

#[test]
fn test_operator_prefix_decrement() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypemmEv", "OpTestType::operator--()");
    let name = object.get_name();
    assert_eq!(String::from("operator--"), String::from(&name));
}

#[test]
fn test_operator_postfix_decrement() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypemmEi", "OpTestType::operator--(int)");
    let name = object.get_name();
    assert_eq!(String::from("operator--"), String::from(&name));
}

#[test]
fn test_operator_subtraction() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypemiERKS_", "OpTestType::operator-(OpTestType const&)");
    let name = object.get_name();
    assert_eq!(String::from("operator-"), String::from(&name));
}

#[test]
fn test_operator_addition() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypeplERKS_", "OpTestType::operator+(OpTestType const&)");
    let name = object.get_name();
    assert_eq!(String::from("operator+"), String::from(&name));
}

#[test]
fn test_operator_address_of() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10SmallClassadEv", "SmallClass::operator&()");
    let name = object.get_name();
    assert_eq!(String::from("operator&"), String::from(&name));
}

#[test]
fn test_operator_pointer_to_member_selection() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator->*()");
    let name = object.get_name();
    assert_eq!(String::from("operator->*"), String::from(&name));
}

#[test]
fn test_operator_division() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator/()");
    let name = object.get_name();
    assert_eq!(String::from("operator/"), String::from(&name));
}

#[test]
fn test_operator_modulus() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator%()");
    let name = object.get_name();
    assert_eq!(String::from("operator%"), String::from(&name));
}

#[test]
fn test_operator_less_than() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN11myContainerIiEltEi", "myContainer<int>::operator<(int)");
    let name = object.get_name();
    assert_eq!(String::from("operator<"), String::from(&name));
}

#[test]
fn test_operator_less_than_templated() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZltI11myContainerIiEEbRKT_S4_", "bool operator< <myContainer<int> >(myContainer<int> const&, myContainer<int> const&)");
    let name = object.get_name();
    assert_eq!(String::from("operator<"), String::from(&name));
    assert_eq!(String::from("bool operator<<myContainer<int>>(myContainer<int> const &,myContainer<int> const &)"), String::from(object.get_signature()));
}

#[test]
fn test_operator_less_than_or_equal_to() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator<=()");
    let name = object.get_name();
    assert_eq!(String::from("operator<="), String::from(&name));
}

#[test]
fn test_operator_greater_than() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZgtRK10complex_ldS1_", "operator>(complex_ld const&, complex_ld const&)");
    let name = object.get_name();
    assert_eq!(String::from("operator>"), String::from(&name));
}

#[test]
fn test_operator_greater_than_or_equal_to() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator>=()");
    let name = object.get_name();
    assert_eq!(String::from("operator>="), String::from(&name));
}

#[test]
fn test_operator_comma() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator,()");
    let name = object.get_name();
    assert_eq!(String::from("operator,"), String::from(&name));
}

#[test]
fn test_operator_function_call() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypeclEf", "OpTestType::operator()(float)");
    let name = object.get_name();
    assert_eq!(String::from("operator()"), String::from(&name));
}

#[test]
fn test_operator_ones_complement() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator~()");
    let name = object.get_name();
    assert_eq!(String::from("operator~"), String::from(&name));
}

#[test]
fn test_operator_exclusive_or() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator^()");
    let name = object.get_name();
    assert_eq!(String::from("operator^"), String::from(&name));
}

#[test]
fn test_operator_bitwise_inclusive_or() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator|()");
    let name = object.get_name();
    assert_eq!(String::from("operator|"), String::from(&name));
}

#[test]
fn test_operator_logical_and() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator&&()");
    let name = object.get_name();
    assert_eq!(String::from("operator&&"), String::from(&name));
}

#[test]
fn test_operator_logical_or() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator||()");
    let name = object.get_name();
    assert_eq!(String::from("operator||"), String::from(&name));
}

#[test]
fn test_operator_multiplication_assignment() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator*=()");
    let name = object.get_name();
    assert_eq!(String::from("operator*="), String::from(&name));
}

#[test]
fn test_operator_addition_assignment() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypepLERKS_", "OpTestType::operator+=(OpTestType const&)");
    let name = object.get_name();
    assert_eq!(String::from("operator+="), String::from(&name));
}

#[test]
fn test_operator_subtraction_assignment() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypemIERKS_", "OpTestType::operator-=(OpTestType const&)");
    let name = object.get_name();
    assert_eq!(String::from("operator-="), String::from(&name));
}

#[test]
fn test_operator_division_assignment() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator/=()");
    let name = object.get_name();
    assert_eq!(String::from("operator/="), String::from(&name));
}

#[test]
fn test_operator_modulus_assignment() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator%=()");
    let name = object.get_name();
    assert_eq!(String::from("operator%="), String::from(&name));
}

#[test]
fn test_operator_right_shift_assignment() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator>>=()");
    let name = object.get_name();
    assert_eq!(String::from("operator>>="), String::from(&name));
}

#[test]
fn test_operator_left_shift_assignment() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator<<=()");
    let name = object.get_name();
    assert_eq!(String::from("operator<<="), String::from(&name));
}

#[test]
fn test_operator_bitwise_and_assignment() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator&=()");
    let name = object.get_name();
    assert_eq!(String::from("operator&="), String::from(&name));
}

#[test]
fn test_operator_bitwise_or_assignment() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator|=()");
    let name = object.get_name();
    assert_eq!(String::from("operator|="), String::from(&name));
}

#[test]
fn test_operator_exclusive_or_assignment() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "fake", "OpTestType::operator^=()");
    let name = object.get_name();
    assert_eq!(String::from("operator^="), String::from(&name));
}

#[test]
fn test_operator_new_array() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypenaEm", "OpTestType::operator new[](unsigned long)");
    let name = object.get_name();
    assert_eq!(String::from("operator.new[]"), String::from(&name));
}

#[test]
fn test_operator_delete_array() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_ZN10OpTestTypedaEPv", "OpTestType::operator delete[](void*)");
    let name = object.get_name();
    assert_eq!(String::from("operator.delete[]"), String::from(&name));
}

#[test]
fn test_operator_user_defined_literal() {
    let mut parser = GnuDemanglerParser::new();
    let object = parse(&mut parser, "_Zli5_initPKcm", "operator\"\" _init(char const*, unsigned long)");
    let name = object.get_name();
    assert_eq!(String::from("operator\"\"__init"), String::from(&name));
}
