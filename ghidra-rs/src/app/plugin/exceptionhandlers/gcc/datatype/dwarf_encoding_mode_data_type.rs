//! Port of `ghidra.app.plugin.exceptionhandlers.gcc.datatype.DwarfEncodingModeDataType`.

use crate::app::plugin::exceptionhandlers::gcc::dwarf_decoder_factory::get_decoder;
use crate::docking::settings::settings::Settings;
use crate::docking::settings::settings_definition::SettingsDefinition;
use crate::program::model::data::built_in::{
    built_in_data_type_methods, built_in_singleton, impl_built_in, same_class, BuiltInBase,
};
use crate::program::model::data::data_organization_impl::DataOrganizationImpl;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::data_type_manager::DataTypeManager;
use crate::program::model::lang::decompiler_language::DecompilerLanguage;
use crate::program::model::mem::MemBuffer;

/// A data type whose value is a particular Dwarf decoder: the one the byte it covers encodes.
///
/// Port of `DwarfEncodingModeDataType`. Java's static `dataType` is
/// [`DwarfEncodingModeDataType::data_type`]. The data type is `dwfenc`, one byte long, in the root
/// category; its value is the [`DwarfEHDecoder`](crate::app::plugin::exceptionhandlers::gcc::DwarfEHDecoder)
/// for the byte, and its representation that decoder's description.
#[derive(Debug, Clone)]
pub struct DwarfEncodingModeDataType {
    base: BuiltInBase,
}

impl DwarfEncodingModeDataType {
    /// Data type whose value indicates the type of Dwarf encoding used for other data, bound to
    /// `dtm`'s data organization (`None` is the no-argument constructor).
    pub fn new(dtm: Option<&dyn DataTypeManager>) -> Self {
        Self { base: BuiltInBase::new(None, "dwfenc", dtm) }
    }

    /// `BuiltIn.getCTypeDeclaration`'s default: the type has no C declaration of its own.
    fn c_type_declaration(&self, data_organization: Option<&DataOrganizationImpl>) -> Option<String> {
        crate::program::model::data::built_in::BuiltIn::built_in_get_c_type_declaration(self, data_organization)
    }

    fn built_in_settings_definitions(&self) -> Vec<Box<dyn SettingsDefinition>> {
        Vec::new()
    }

    fn decompiler_display_name(&self, _language: DecompilerLanguage) -> String {
        self.base.name().to_string()
    }
}

built_in_singleton!(DwarfEncodingModeDataType);
impl_built_in!(DwarfEncodingModeDataType);

impl std::fmt::Display for DwarfEncodingModeDataType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.base.name())
    }
}

impl DataType for DwarfEncodingModeDataType {
    built_in_data_type_methods!();

    fn get_mnemonic(&self, _settings: &dyn Settings) -> String {
        "dwfenc".to_string()
    }

    fn get_length(&self) -> i32 {
        1
    }

    fn get_description(&self) -> String {
        "DWARF value-encoding mode".to_string()
    }

    /// The decoder for the byte (`getValue`): a
    /// [`DwarfEHDecoder`](crate::app::plugin::exceptionhandlers::gcc::DwarfEHDecoder) boxed as `Any`;
    /// `None` when the byte can't be read.
    fn get_value(&self, buf: &dyn MemBuffer, _settings: &dyn Settings, _length: i32) -> Option<Box<dyn std::any::Any>> {
        let mode = buf.get_byte(0).ok()?;
        Some(Box::new(get_decoder(i32::from(mode))))
    }

    fn get_representation(&self, buf: &dyn MemBuffer, _settings: &dyn Settings, _length: i32) -> String {
        let mut bytes = [0u8; 1];
        if buf.get_bytes(&mut bytes, 0) != 1 {
            return "??".to_string();
        }
        get_decoder(i32::from(bytes[0])).to_string()
    }

    fn is_equivalent(&self, dt: &dyn DataType) -> bool {
        same_class(self, dt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::exceptionhandlers::gcc::{DwarfEHDecoder, DwarfEhDataApplicationMode, DwarfEhDataDecodeFormat};
    use crate::program::model::data::abstract_integer_data_type::test_support::{buf, LongSettings};
    use crate::program::model::data::built_in::BuiltIn;
    use crate::program::model::data::byte_data_type::ByteDataType;

    #[test]
    fn java_constants() {
        let dt = DwarfEncodingModeDataType::instance();
        let s = LongSettings::default();
        assert_eq!(dt.get_name(), "dwfenc");
        assert_eq!(dt.get_path_name(), "/dwfenc");
        assert_eq!(dt.get_length(), 1);
        assert_eq!(dt.get_description(), "DWARF value-encoding mode");
        assert_eq!(dt.get_mnemonic(&s), "dwfenc");
        assert!(dt.is_equivalent(&DwarfEncodingModeDataType::new(None)));
        assert!(!dt.is_equivalent(ByteDataType::instance().as_ref()));
        assert_eq!(dt.get_decompiler_display_name(DecompilerLanguage::CLanguage), "dwfenc");
    }

    #[test]
    fn the_value_is_the_decoder_of_the_byte() {
        let dt = DwarfEncodingModeDataType::new(None);
        let s = LongSettings::default();
        let value = dt.get_value(&buf(&[0x1b], false), &s, 1).unwrap();
        let decoder = value.downcast_ref::<DwarfEHDecoder>().unwrap();
        assert_eq!(decoder.get_data_format(), DwarfEhDataDecodeFormat::Sdata4);
        assert_eq!(decoder.get_data_application_mode(), DwarfEhDataApplicationMode::PcRel);
        assert!(dt.get_value(&buf(&[], false), &s, 1).is_none());
    }

    #[test]
    fn the_representation_describes_the_decoder() {
        let dt = DwarfEncodingModeDataType::new(None);
        let s = LongSettings::default();
        assert_eq!(dt.get_representation(&buf(&[0x1b], false), &s, 1), "DW_EH_PE_sdata4 | DW_EH_PE_pcrel");
        assert_eq!(dt.get_representation(&buf(&[0xff], false), &s, 1), "DW_EH_PE_omit | DW_EH_PE_omit");
        assert_eq!(dt.get_representation(&buf(&[], false), &s, 1), "??");
    }
}
