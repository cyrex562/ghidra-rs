//! Port of `ghidra.app.plugin.exceptionhandlers.gcc.datatype.PcRelative31AddressDataType`.

use crate::docking::settings::format_settings_definition::FormatSettingsDefinition;
use crate::docking::settings::settings::Settings;
use crate::docking::settings::settings_definition::SettingsDefinition;
use crate::program::model::address::Address;
use crate::program::model::data::built_in::{
    built_in_data_type_methods, built_in_singleton, impl_built_in, same_class, BuiltInBase,
};
use crate::program::model::data::data_organization_impl::DataOrganizationImpl;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::data_type_manager::DataTypeManager;
use crate::program::model::data::padding_settings_definition::PaddingSettingsDefinition;
use crate::program::model::lang::decompiler_language::DecompilerLanguage;
use crate::program::model::mem::MemBuffer;

/// An address data type whose value is computed in relation to its location in memory: the
/// bottom 31 bits of the 4-byte field, sign extended from bit 30, added to the field's address.
///
/// Port of `PcRelative31AddressDataType` (`prel31`). Java's static `dataType` is
/// [`PcRelative31AddressDataType::data_type`]. Its settings are the format and padding settings.
#[derive(Debug, Clone)]
pub struct PcRelative31AddressDataType {
    base: BuiltInBase,
}

impl PcRelative31AddressDataType {
    /// Creates a PC relative address data type using the bottom 31 bits, bound to `dtm`'s data
    /// organization (`None` is the no-argument constructor).
    pub fn new(dtm: Option<&dyn DataTypeManager>) -> Self {
        Self { base: BuiltInBase::new(None, "prel31", dtm) }
    }

    fn c_type_declaration(&self, data_organization: Option<&DataOrganizationImpl>) -> Option<String> {
        crate::program::model::data::built_in::BuiltIn::built_in_get_c_type_declaration(self, data_organization)
    }

    /// `getBuiltInSettingsDefinitions`: `{ FORMAT, PADDING }`.
    fn built_in_settings_definitions(&self) -> Vec<Box<dyn SettingsDefinition>> {
        vec![Box::new(FormatSettingsDefinition::DEF), Box::new(PaddingSettingsDefinition::DEF)]
    }

    fn decompiler_display_name(&self, _language: DecompilerLanguage) -> String {
        self.base.name().to_string()
    }

    /// The address the field at the buffer's address holds: its bottom 31 bits, sign extended,
    /// from the field's own address (`getValue`).
    fn address_value(buf: &dyn MemBuffer) -> Option<Address> {
        let raw = buf.get_int(0).ok()?;
        // `ptr |= 0x80000000; (ptr << 1) >> 1` -- bit 30 is the sign of the 31-bit offset
        let ptr = raw | i32::MIN;
        let offset = (ptr << 1) >> 1;
        buf.get_address().add(i64::from(offset)).ok()
    }
}

built_in_singleton!(PcRelative31AddressDataType);
impl_built_in!(PcRelative31AddressDataType);

impl std::fmt::Display for PcRelative31AddressDataType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.base.name())
    }
}

impl DataType for PcRelative31AddressDataType {
    built_in_data_type_methods!();

    fn get_mnemonic(&self, _settings: &dyn Settings) -> String {
        self.base.name().to_string()
    }

    fn get_length(&self) -> i32 {
        4
    }

    fn get_description(&self) -> String {
        "PC-Relative address using bottom 31 bits".to_string()
    }

    /// The [`Address`] the field refers to, boxed as `Any`; `None` when it can't be read or
    /// the address is out of bounds.
    fn get_value(&self, buf: &dyn MemBuffer, _settings: &dyn Settings, _length: i32) -> Option<Box<dyn std::any::Any>> {
        Self::address_value(buf).map(|address| Box::new(address) as Box<dyn std::any::Any>)
    }

    fn get_value_class(&self, _settings: &dyn Settings) -> Option<std::any::TypeId> {
        Some(std::any::TypeId::of::<Address>())
    }

    fn get_representation(&self, buf: &dyn MemBuffer, _settings: &dyn Settings, _length: i32) -> String {
        match Self::address_value(buf) {
            Some(address) => address.format(false, 8),
            None => "??".to_string(),
        }
    }

    fn is_equivalent(&self, dt: &dyn DataType) -> bool {
        same_class(self, dt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::data::abstract_integer_data_type::test_support::LongSettings;
    use crate::program::model::data::built_in::BuiltIn;

    #[test]
    fn java_constants() {
        let dt = PcRelative31AddressDataType::instance();
        let s = LongSettings::default();
        assert_eq!(dt.get_name(), "prel31");
        assert_eq!(dt.get_length(), 4);
        assert_eq!(dt.get_description(), "PC-Relative address using bottom 31 bits");
        assert_eq!(dt.get_mnemonic(&s), "prel31");
        assert_eq!(dt.get_value_class(&s), Some(std::any::TypeId::of::<Address>()));
        // mutability, format and padding
        assert_eq!(dt.get_settings_definitions().len(), 3);
        assert!(dt.is_equivalent(&PcRelative31AddressDataType::new(None)));
        assert_eq!(dt.get_decompiler_display_name(DecompilerLanguage::CLanguage), "prel31");
    }
}
