//! Port of `ghidra.app.util.bin.format.pe.PEx64UnwindInfoDataType`.
//!
//! The dynamic structure the PE loader lays over each `UNWIND_INFO` of an x86-64 `.pdata` entry:
//! its length depends on the number of unwind codes and on whether an exception handler or a
//! chained entry follows them.

use std::sync::Arc;

use crate::docking::settings::settings::Settings;
use crate::format::pe::pex64_unwind_info::UnwindCodeOpcode;
use crate::format::pe::pe_type_builder as tb;
use crate::program::model::data::array_data_type::ArrayDataType;
use crate::program::model::data::built_in_data_type::BuiltInDataType;
use crate::program::model::data::byte_data_type::ByteDataType;
use crate::program::model::data::composite::Composite;
use crate::program::model::data::data_organization_impl::DataOrganizationImpl;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::data_type_component::DataTypeComponent;
use crate::program::model::data::dynamic::Dynamic;
use crate::program::model::data::dynamic_data_type::DynamicDataType;
use crate::program::model::data::enum_::Enum;
use crate::program::model::data::enum_data_type::EnumDataType;
use crate::program::model::data::structure_data_type::StructureDataType;
use crate::program::model::data::unsigned_long_data_type::UnsignedLongDataType;
use crate::program::model::mem::MemBuffer;

const UNWIND_VERSION_FIELD_LENGTH: i32 = 0x03;
const UNWIND_FLAGS_FIELD_LENGTH: i32 = 0x05;
const UNWIND_FRAME_REGISTER_LENGTH: i32 = 0x04;
const UNWIND_FRAME_OFFSET_LENGTH: i32 = 0x04;
const UNWIND_OP_FIELD_LENGTH: i32 = 0x04;
const UNWIND_OP_INFO_FIELD_LENGTH: i32 = 0x04;

const UNW_FLAG_NHANDLER: i64 = 0x0;
const UNW_FLAG_EHANDLER: i64 = 0x1;
const UNW_FLAG_UHANDLER: i64 = 0x2;
const UNW_FLAG_CHAININFO: i64 = 0x4;

/// Port of `PEx64UnwindInfoDataType` (`PEx64_UnwindInfo`, a `DynamicDataType`).
///
/// Java keeps one `INSTANCE`; the type has no state, so any value is that instance.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PEx64UnwindInfoDataType;

impl PEx64UnwindInfoDataType {
    /// Port of `PEx64UnwindInfoDataType.INSTANCE`.
    pub fn instance() -> Self {
        PEx64UnwindInfoDataType
    }

    /// Port of `PEx64UnwindInfoDataType()`.
    pub fn new() -> Self {
        PEx64UnwindInfoDataType
    }

    /// Port of the private `getStructure(MemBuffer)`: the `UNWIND_INFO` structure for the bytes at
    /// the buffer, or `None` where Java's `MemoryAccessException` (or an invalid layout) ends it.
    fn get_structure(&self, buf: &dyn MemBuffer) -> Option<StructureDataType> {
        // `byte flags = (byte) (buf.getByte(0) >> UNWIND_VERSION_FIELD_LENGTH)`: Java's bytes
        // are signed, so the shift is arithmetic.
        let flags = i32::from((buf.get_byte(0).ok()? as i8) >> UNWIND_VERSION_FIELD_LENGTH) as i64;

        let mut st = tb::new_struct("UNWIND_INFO");
        st.set_packing_enabled(true);
        st.add_bit_field(tb::byte(), UNWIND_VERSION_FIELD_LENGTH, Some("Version".into()), None).ok()?;
        st.add_bit_field(Self::define_unwind_info_flags(), UNWIND_FLAGS_FIELD_LENGTH, Some("Flags".into()), None).ok()?;
        st.add_with_name(tb::byte(), Some("SizeOfProlog".into()), None).ok()?;
        st.add_with_name(tb::byte(), Some("CountOfUnwindCodes".into()), None).ok()?;
        st.add_bit_field(tb::byte(), UNWIND_FRAME_REGISTER_LENGTH, Some("FrameRegister".into()), None).ok()?;
        st.add_bit_field(tb::byte(), UNWIND_FRAME_OFFSET_LENGTH, Some("FrameOffset".into()), None).ok()?;

        // `int countOfUnwindCodes = buf.getByte(2)`: a signed byte
        let count_of_unwind_codes = i32::from(buf.get_byte(2).ok()? as i8);
        if count_of_unwind_codes > 0 {
            let unwind_info_array = ArrayDataType::new(Arc::new(Self::define_unwind_code_structure()?), count_of_unwind_codes).ok()?;
            st.add_with_name(Box::new(unwind_info_array), Some("UnwindCodes".into()), None).ok()?;
        }

        if Self::has_exception_handler(flags) || Self::has_unwind_handler(flags) {
            st.add_with_name(tb::ibo32(), Some("ExceptionHandler".into()), None).ok()?;
            if Self::has_unwind_handler(flags) {
                let exception_data = ArrayDataType::new(Arc::new(UnsignedLongDataType::new(None)), 0).ok()?;
                st.add_with_name(Box::new(exception_data), Some("ExceptionData".into()), None).ok()?;
            }
        } else if Self::has_chained_unwind_info(flags) {
            st.add_with_name(tb::ibo32(), Some("FunctionStartAddress".into()), None).ok()?;
            st.add_with_name(tb::ibo32(), Some("FunctionEndAddress".into()), None).ok()?;
            st.add_with_name(tb::ibo32(), Some("FunctionUnwindInfoAddress".into()), None).ok()?;
        }
        Some(st)
    }

    fn has_exception_handler(flags: i64) -> bool {
        (flags & UNW_FLAG_EHANDLER) == UNW_FLAG_EHANDLER
    }

    fn has_unwind_handler(flags: i64) -> bool {
        (flags & UNW_FLAG_UHANDLER) == UNW_FLAG_UHANDLER
    }

    fn has_chained_unwind_info(flags: i64) -> bool {
        (flags & UNW_FLAG_CHAININFO) == UNW_FLAG_CHAININFO
    }

    /// Port of the private `defineUnwindCodeStructure()`.
    fn define_unwind_code_structure() -> Option<StructureDataType> {
        let mut unwind_code = StructureDataType::new("UnwindCode", 0);
        unwind_code.set_packing_enabled(true);
        unwind_code.add_with_name(Box::new(ByteDataType::new(None)), Some("OffsetInProlog".into()), None).ok()?;
        unwind_code
            .add_bit_field(Self::define_unwind_op_code_enum(), UNWIND_OP_FIELD_LENGTH, Some("UnwindOpCode".into()), None)
            .ok()?;
        // UnwindOpInfo encoding varies with UnwindOpCode
        unwind_code
            .add_bit_field(tb::byte(), UNWIND_OP_INFO_FIELD_LENGTH, Some("UnwindOpInfo".into()), None)
            .ok()?;
        Some(unwind_code)
    }

    /// Port of the private `defineUnwindInfoFlags()`: the 1-byte `UNW_FLAGS` enum.
    fn define_unwind_info_flags() -> Box<dyn DataType> {
        let mut flags = EnumDataType::new("UNW_FLAGS", 1);
        flags.add("UNW_FLAG_NHANDLER", UNW_FLAG_NHANDLER);
        flags.add("UNW_FLAG_EHANDLER", UNW_FLAG_EHANDLER);
        flags.add("UNW_FLAG_UHANDLER", UNW_FLAG_UHANDLER);
        flags.add("UNW_FLAG_CHAININFO", UNW_FLAG_CHAININFO);
        Box::new(flags)
    }

    /// Port of the private `defineUnwindOpCodeEnum()`: the 1-byte `UNWIND_CODE_OPCODE` enum.
    fn define_unwind_op_code_enum() -> Box<dyn DataType> {
        let mut opcodes = EnumDataType::new("UNWIND_CODE_OPCODE", 1);
        for value in UnwindCodeOpcode::ALL {
            opcodes.add(&value.name(), i64::from(value.id()));
        }
        Box::new(opcodes)
    }
}

impl DataType for PEx64UnwindInfoDataType {
    fn get_name(&self) -> String {
        "PEx64_UnwindInfo".to_string()
    }

    /// A dynamic type has no length of its own.
    fn get_length(&self) -> i32 {
        -1
    }

    fn get_description(&self) -> String {
        "Dynamic structure for PE x86-64 Exception UNWIND_INFO".to_string()
    }

    fn get_mnemonic(&self, _settings: &dyn Settings) -> String {
        "UNWIND_INFO".to_string()
    }

    fn get_default_label_prefix(&self) -> Option<String> {
        Some("UNWIND_INFO".to_string())
    }

    fn get_representation(&self, _buf: &dyn MemBuffer, _settings: &dyn Settings, _length: i32) -> String {
        String::new()
    }

    fn get_value(
        &self,
        _buf: &dyn MemBuffer,
        _settings: &dyn Settings,
        _length: i32,
    ) -> Option<Box<dyn std::any::Any>> {
        None
    }

    fn is_equivalent(&self, dt: &dyn DataType) -> bool {
        dt.get_name() == self.get_name()
    }

    fn is_dynamic_type(&self) -> bool {
        true
    }

    fn as_dynamic(&self) -> Option<&dyn Dynamic> {
        Some(self)
    }

    fn as_dynamic_data_type(&self) -> Option<&dyn crate::program::model::data::dynamic_data_type::DynamicDataType> {
        Some(self)
    }
}

impl BuiltInDataType for PEx64UnwindInfoDataType {
    fn get_c_type_declaration(&self, _data_organization: Option<&DataOrganizationImpl>) -> Option<String> {
        None
    }

    fn set_default_settings(&mut self, _settings: &dyn Settings) {}
}

impl Dynamic for PEx64UnwindInfoDataType {
    fn get_dynamic_length(&self, buf: &dyn MemBuffer, max_length: i32) -> i32 {
        self.dynamic_length_from_components(buf, max_length)
    }

    fn get_replacement_base_type(&self) -> Box<dyn DataType> {
        self.default_replacement_base_type()
    }
}

impl DynamicDataType for PEx64UnwindInfoDataType {
    /// Port of `getAllComponents(MemBuffer)`.
    fn get_all_components(&self, buf: &dyn MemBuffer) -> Option<Vec<Option<Box<dyn DataTypeComponent>>>> {
        let st = self.get_structure(buf)?;
        Some(st.get_components().into_iter().map(Some).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::address::{Address, SpecialAddress};
    use crate::program::model::mem::MemoryAccessException;

    struct NoSettings;
    impl Settings for NoSettings {}

    struct Bytes(Vec<u8>);

    impl MemBuffer for Bytes {
        fn get_address(&self) -> Address {
            SpecialAddress::no_address()
        }
        fn get_byte(&self, offset: i32) -> Result<u8, MemoryAccessException> {
            usize::try_from(offset)
                .ok()
                .and_then(|i| self.0.get(i).copied())
                .ok_or_else(|| MemoryAccessException::new("out of range"))
        }
        fn get_bytes(&self, buf: &mut [u8], offset: i32) -> usize {
            let start = usize::try_from(offset).unwrap_or(usize::MAX);
            let n = self.0.len().saturating_sub(start).min(buf.len());
            buf[..n].copy_from_slice(&self.0[start..start + n]);
            n
        }
        fn is_big_endian(&self) -> bool {
            false
        }
    }

    fn len(bytes: Vec<u8>) -> i32 {
        PEx64UnwindInfoDataType::instance().get_dynamic_length(&Bytes(bytes), -1)
    }

    #[test]
    fn names_follow_java() {
        let dt = PEx64UnwindInfoDataType::instance();
        assert_eq!(dt.get_name(), "PEx64_UnwindInfo");
        assert_eq!(dt.get_mnemonic(&NoSettings), "UNWIND_INFO");
        assert_eq!(dt.get_default_label_prefix().as_deref(), Some("UNWIND_INFO"));
        assert_eq!(dt.get_length(), -1);
        assert!(dt.as_dynamic().is_some());
    }

    #[test]
    fn no_unwind_codes_and_no_handler_is_the_four_byte_header() {
        // version 1, flags 0, prolog 0, 0 codes, no frame register
        assert_eq!(len(vec![0x01, 0x00, 0x00, 0x00]), 4);
    }

    #[test]
    fn unwind_codes_follow_the_header_two_bytes_each() {
        // version 1, 3 unwind codes: 4 + 3 * 2
        assert_eq!(len(vec![0x01, 0x0a, 0x03, 0x00, 0, 0, 0, 0, 0, 0]), 10);
    }

    #[test]
    fn a_handler_is_aligned_to_four_bytes_after_an_odd_number_of_codes() {
        // flags EHANDLER (0x08 in the byte), one code: header 4 + code 2, handler aligned to 8
        assert_eq!(len(vec![0x09, 0x04, 0x01, 0x00, 0, 0, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd]), 12);
        // two codes: the handler is already aligned
        assert_eq!(len(vec![0x09, 0x04, 0x02, 0x00, 0, 0, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd]), 12);
    }

    #[test]
    fn an_unwind_handler_adds_a_zero_length_exception_data_array() {
        // flags UHANDLER (0x10), no codes: header 4 + handler 4
        assert_eq!(len(vec![0x11, 0x04, 0x00, 0x00, 0xaa, 0xbb, 0xcc, 0xdd]), 8);
    }

    #[test]
    fn chained_info_is_three_image_relative_offsets() {
        // flags CHAININFO (0x20), no codes: header 4 + 3 * 4
        assert_eq!(len(vec![0x21, 0x04, 0x00, 0x00, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0]), 16);
    }

    #[test]
    fn unreadable_memory_has_no_length() {
        assert_eq!(len(vec![]), -1);
        assert_eq!(len(vec![0x01, 0x00]), -1);
    }

    #[test]
    fn the_components_are_named_as_java_names_them() {
        let components = PEx64UnwindInfoDataType::instance()
            .get_all_components(&Bytes(vec![0x01, 0x0a, 0x02, 0x00, 0, 0, 0, 0]))
            .expect("components");
        let names: Vec<Option<String>> = components.iter().flatten().map(|c| c.get_field_name()).collect();
        assert_eq!(
            names,
            ["Version", "Flags", "SizeOfProlog", "CountOfUnwindCodes", "FrameRegister", "FrameOffset", "UnwindCodes"]
                .iter()
                .map(|s| Some((*s).to_string()))
                .collect::<Vec<_>>()
        );
    }
}
