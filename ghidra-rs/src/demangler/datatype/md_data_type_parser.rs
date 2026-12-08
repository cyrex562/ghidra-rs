//! Dispatch from a type code to the data type node to parse.
//!
//! Mirrors `mdemangler.datatype.MDDataTypeParser` (a class of static factory methods) as
//! `impl MdMang`.

use crate::demangler::md_exception::{MdException, MdResult};
use crate::demangler::md_mang::{MdMang, ProcessingMode};
use crate::demangler::md_parsable_item::*;

impl MdMang {
    /// Mirrors `MDDataTypeParser.determineAndParseDataType`.
    pub(crate) fn determine_and_parse_data_type(&mut self, is_highest: bool) -> MdResult<ItemId> {
        self.set_processing_mode(ProcessingMode::DefaultStandard);
        match self.try_parse_whole_data_type(is_highest, false) {
            Ok(dt) => Ok(dt),
            Err(e1) => {
                self.reset_state();
                self.set_processing_mode(ProcessingMode::Llvm);
                match self.try_parse_whole_data_type(is_highest, true) {
                    Ok(dt) => Ok(dt),
                    Err(e2) => Err(MdException::new(format!(
                        "Reason1: {}; Reason2: {}",
                        e1.message().trim(),
                        e2.message().trim()
                    ))),
                }
            }
        }
    }

    fn try_parse_whole_data_type(&mut self, is_highest: bool, llvm: bool) -> MdResult<ItemId> {
        self.push_context();
        if llvm {
            self.increment(); // skip the '.'
        } else if self.peek() == '.' {
            self.increment(); // skip the now-optional '.'
        }
        let dt = self.parse_data_type(is_highest)?;
        self.parse(dt)?;
        self.pop_context();
        Ok(dt)
    }

    /// Mirrors `MDDataTypeParser.parseDataType`.
    pub(crate) fn parse_data_type(&mut self, is_highest: bool) -> MdResult<ItemId> {
        let code = self.peek();
        match code {
            '?' => {
                self.increment();
                Ok(self.new_question_modifier_type())
            }
            'X' => {
                self.increment();
                Ok(self.new_void_type())
            }
            MdMang::DONE => Err(MdException::new(format!("Type code not expected: {code}"))),
            _ => self.parse_primary_data_type(is_highest),
        }
    }

    /// Mirrors `MDDataTypeParser.parsePrimaryDataType`.
    pub(crate) fn parse_primary_data_type(&mut self, is_highest: bool) -> MdResult<ItemId> {
        match self.peek() {
            'A' => {
                self.increment();
                Ok(self.new_reference_type(is_highest, false, false))
            }
            'B' => {
                self.increment();
                Ok(self.new_reference_type(is_highest, false, true))
            }
            MdMang::DONE => Err(MdException::new("PrimaryDataType: no data for type code")),
            _ => self.parse_basic_data_type(is_highest),
        }
    }

    /// Mirrors `MDDataTypeParser.parseSpecialExtendedType`.
    pub(crate) fn parse_special_extended_type(&mut self, is_highest: bool) -> MdResult<ItemId> {
        let code = self.get_and_increment();
        if code != '$' {
            return Err(MdException::new(format!("ExtendedType invalid character: {code}")));
        }
        let code = self.get_and_increment();
        match code {
            'A' => Ok(self.new_function_indirect_type()),
            'B' => Ok(self.new_pointer_ref_data_type()),
            'C' => Ok(self.new_data_reference_type()),
            'Q' => Ok(self.new_data_right_reference_type(is_highest, false, false)),
            'R' => Ok(self.new_data_right_reference_type(is_highest, false, true)),
            'T' => Ok(self.new_simple_type("MDStdNullPtrType", 3, "std::nullptr_t")),
            'Y' => Ok(self.new_data_type_node(
                "MDNamedUnspecifiedType",
                3,
                DataKind::NamedUnspecified { qualified_name: None },
                None,
            )),
            'V' => Ok(self.new_data_type_node("MDEmptyParameterType", 3, DataKind::EmptyParameter, None)),
            'Z' => Ok(self.new_data_type_node("MDEndParameterType", 3, DataKind::EndParameter, None)),
            _ => Err(MdException::new(format!("SpecialDataType: unrecognized code: {code}"))),
        }
    }

    fn simple_unsigned(&mut self, class_name: &'static str, name: &str) -> ItemId {
        let dt = self.new_simple_type(class_name, 1, name);
        self.data_type_set_unsigned(dt);
        dt
    }

    fn extended_unsigned(&mut self, class_name: &'static str, name: &str) -> ItemId {
        let dt = self.new_simple_type(class_name, 2, name);
        self.data_type_set_unsigned(dt);
        dt
    }

    /// Mirrors `MDDataTypeParser.parseBasicDataType`.
    pub(crate) fn parse_basic_data_type(&mut self, is_highest: bool) -> MdResult<ItemId> {
        let code = self.get_and_increment();
        let dt = match code {
            '?' => self.new_data_type_node("MDCustomType", 2, DataKind::Custom { qualified_name: None }, None),
            '$' => self.parse_special_extended_type(is_highest)?,
            'C' => {
                let dt = self.new_simple_type("MDCharDataType", 1, "char");
                self.data_type_set_signed(dt);
                dt
            }
            'D' => self.new_simple_type("MDCharDataType", 1, "char"),
            'E' => self.simple_unsigned("MDCharDataType", "char"),
            'F' => self.new_simple_type("MDShortDataType", 1, "short"),
            'G' => self.simple_unsigned("MDShortDataType", "short"),
            'H' => self.new_simple_type("MDIntDataType", 1, "int"),
            'I' => self.simple_unsigned("MDIntDataType", "int"),
            'J' => self.new_simple_type("MDLongDataType", 1, "long"),
            'K' => self.simple_unsigned("MDLongDataType", "long"),
            'L' => self.new_complex_type(ComplexTag::Plain, "MDComplexType", 1),
            'M' => self.new_simple_type("MDFloatDataType", 1, "float"),
            'N' => self.new_simple_type("MDDoubleDataType", 1, "double"),
            'O' => self.new_simple_type("MDLongDoubleDataType", 1, "long double"),
            'P' => self.new_pointer_type(is_highest, false, false),
            'Q' => self.new_pointer_type(is_highest, true, false),
            'R' => self.new_pointer_type(is_highest, false, true),
            'S' => self.new_pointer_type(is_highest, true, true),
            'T' => self.new_complex_type(ComplexTag::Union, "MDUnionType", 1),
            'U' => self.new_complex_type(ComplexTag::Struct, "MDStructType", 1),
            'V' => self.new_complex_type(ComplexTag::Class, "MDClassType", 1),
            'W' => self.new_complex_type(ComplexTag::Enum, "MDEnumType", 1),
            'X' => self.new_void_type(),
            'Y' => self.new_complex_type(ComplexTag::Cointerface, "MDCointerfaceType", 1),
            'Z' => self.new_simple_type("MDVarArgsType", 1, "..."),
            '_' => {
                let code = self.get_and_increment();
                match code {
                    '$' => self.new_data_type_node("MDW64Type", 2, DataKind::W64 { inner: None }, None),
                    'D' => self.new_simple_type("MDInt8DataType", 2, "__int8"),
                    'E' => self.extended_unsigned("MDInt8DataType", "__int8"),
                    'F' => self.new_simple_type("MDInt16DataType", 2, "__int16"),
                    'G' => self.extended_unsigned("MDInt16DataType", "__int16"),
                    'H' => self.new_simple_type("MDInt32DataType", 2, "__int32"),
                    'I' => self.extended_unsigned("MDInt32DataType", "__int32"),
                    'J' => self.new_simple_type("MDInt64DataType", 2, "__int64"),
                    'K' => self.extended_unsigned("MDInt64DataType", "__int64"),
                    'L' => self.new_simple_type("MDInt128DataType", 2, "__int128"),
                    'M' => self.extended_unsigned("MDInt128DataType", "__int128"),
                    'N' => self.new_simple_type("MDBoolDataType", 2, "bool"),
                    'O' => self.new_array_basic_type(),
                    'P' => self.new_simple_type("MDAutoDataType", 2, "auto"),
                    'Q' => self.new_simple_type("MDChar8DataType", 2, "char8_t"),
                    'R' => self.new_simple_type("MDAngleUnknownDataType", 2, "<unknown>"),
                    'S' => self.new_simple_type("MDChar16DataType", 2, "char16_t"),
                    'T' => self.new_simple_type("MDDecltypeAutoDataType", 2, "decltype(auto)"),
                    'U' => self.new_simple_type("MDChar32DataType", 2, "char32_t"),
                    'V' => self.new_simple_type("MDUnknownVExtendedDataType", 2, "UNKNOWN"),
                    'W' => self.new_simple_type("MDWcharDataType", 2, "wchar_t"),
                    'X' => self.new_complex_type(ComplexTag::Coclass, "MDCoclassType", 2),
                    'Y' => self.new_complex_type(ComplexTag::Cointerface, "MDCointerfaceType", 2),
                    '_' => {
                        let object = self.new_object_cpp(false);
                        self.parse(object)?;
                        let dt = self.new_plain_data_type();
                        let text = self.to_string_of(object);
                        self.data_mut(dt).name = text;
                        dt
                    }
                    MdMang::DONE => {
                        return Err(MdException::new("Extended BasicDataType: no data for type code"))
                    }
                    _ => {
                        return Err(MdException::new(format!(
                            "Extended BasicDataType: unrecognized code: {code}"
                        )))
                    }
                }
            }
            '@' => {
                let dt = self.new_void_type();
                if let DataKind::Void { printable } = &mut self.data_mut(dt).kind {
                    *printable = false;
                }
                dt
            }
            MdMang::DONE => return Err(MdException::new("BasicDataType: no data for type code")),
            _ => return Err(MdException::new(format!("BasicDataType: unrecognized code: {code}"))),
        };
        Ok(dt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demangle_type(m: &mut MdMang, s: &str) -> MdResult<String> {
        m.set_mangled_symbol(s);
        m.set_error_on_remaining_chars(true);
        let id = m.demangle_type()?;
        Ok(m.to_string_of(id))
    }

    #[test]
    fn basic_types() {
        let mut m = MdMang::new();
        assert_eq!(demangle_type(&mut m, "H").unwrap(), "int");
        assert_eq!(demangle_type(&mut m, "I").unwrap(), "unsigned int");
        assert_eq!(demangle_type(&mut m, "D").unwrap(), "char");
        assert_eq!(demangle_type(&mut m, "C").unwrap(), "signed char");
        assert_eq!(demangle_type(&mut m, "_N").unwrap(), "bool");
        assert_eq!(demangle_type(&mut m, "_K").unwrap(), "unsigned __int64");
        assert_eq!(demangle_type(&mut m, "X").unwrap(), "void");
    }

    #[test]
    fn invalid_type_code_reports_both_reasons() {
        let mut m = MdMang::new();
        let err = demangle_type(&mut m, "!").unwrap_err();
        assert!(err.message().starts_with("Reason1: "), "{err}");
        assert!(err.message().contains("Reason2: "), "{err}");
    }
}
