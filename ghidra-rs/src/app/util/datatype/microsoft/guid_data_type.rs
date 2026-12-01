//! Port of `ghidra.app.util.datatype.microsoft.GuidDataType`: the 16-byte `GUID` built-in data
//! type.
//!
//! # Departures from the Java class
//!
//! * Java names a GUID it finds in `GuidUtil`'s known-GUID tables (`GuidUtil.getKnownGuid`), which
//!   reads the data files of the running `Application`; no process-wide application exists here,
//!   so the display string is the GUID alone (what Java shows for a GUID it does not know), and
//!   the `GUID_NAME` setting is not consulted.
//! * The `Endian` settings definition is not consulted: the bytes are read in the buffer's byte
//!   order, which is what `EndianSettingsDefinition.isBigEndian` answers when the setting is
//!   the default.

use crate::docking::settings::settings::Settings;
use crate::program::model::data::data_type::DataType;
use crate::program::model::mem::MemBuffer;

/// Port of `GuidDataType.NAME`.
pub const NAME: &str = "GUID";
/// Port of `GuidDataType.SIZE`.
pub const SIZE: i32 = 16;
/// Port of `GuidDataType.ALIGNMENT`.
pub const ALIGNMENT: i32 = 4;

/// Port of `GuidDataType`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GuidDataType;

impl GuidDataType {
    /// Port of `GuidDataType()`.
    pub fn new() -> Self {
        GuidDataType
    }

    /// Port of the protected `getString(MemBuffer, Settings)`: the GUID as
    /// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, or `??` when the 16 bytes are not all in memory.
    pub fn get_string(&self, buf: &dyn MemBuffer) -> String {
        let mut bytes = [0u8; 16];
        if buf.get_bytes(&mut bytes, 0) != bytes.len() {
            return "??".to_string();
        }
        let big_endian = buf.is_big_endian();
        let mut data = [0u32; 4];
        for (i, word) in data.iter_mut().enumerate() {
            let chunk = [bytes[i * 4], bytes[i * 4 + 1], bytes[i * 4 + 2], bytes[i * 4 + 3]];
            *word = if big_endian { u32::from_be_bytes(chunk) } else { u32::from_le_bytes(chunk) };
        }
        let mut result = format!("{:08x}-", data[0]);
        result.push_str(&format!("{:04x}-", data[1] & 0xffff));
        result.push_str(&format!("{:04x}-", (data[1] >> 16) & 0xffff));
        for i in 0..4 {
            result.push_str(&format!("{:02x}", (data[2] >> (i * 8)) & 0xff));
            if i == 1 {
                result.push('-');
            }
        }
        for i in 0..4 {
            result.push_str(&format!("{:02x}", (data[3] >> (i * 8)) & 0xff));
        }
        result
    }
}

impl DataType for GuidDataType {
    fn get_name(&self) -> String {
        NAME.to_string()
    }

    fn get_mnemonic(&self, _settings: &dyn Settings) -> String {
        NAME.to_string()
    }

    fn get_length(&self) -> i32 {
        SIZE
    }

    fn get_alignment(&self) -> i32 {
        ALIGNMENT
    }

    fn get_description(&self) -> String {
        "16-byte Global Unique Identifier (GUID)".to_string()
    }

    fn get_value(
        &self,
        buf: &dyn MemBuffer,
        _settings: &dyn Settings,
        _length: i32,
    ) -> Option<Box<dyn std::any::Any>> {
        Some(Box::new(self.get_string(buf)))
    }

    fn get_representation(&self, buf: &dyn MemBuffer, _settings: &dyn Settings, _length: i32) -> String {
        self.get_string(buf)
    }

    fn get_default_label_prefix(&self) -> Option<String> {
        Some(NAME.to_string())
    }

    fn is_equivalent(&self, dt: &dyn DataType) -> bool {
        dt.get_name() == NAME && dt.get_length() == SIZE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::address::{Address, SpecialAddress};
    use crate::program::model::mem::MemoryAccessException;

    struct NoSettings;
    impl Settings for NoSettings {}

    struct Bytes(Vec<u8>, bool);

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
            self.1
        }
    }

    #[test]
    fn constants_match_java() {
        let dt = GuidDataType::new();
        assert_eq!(dt.get_name(), "GUID");
        assert_eq!(dt.get_length(), 16);
        assert_eq!(dt.get_alignment(), 4);
        assert_eq!(dt.get_mnemonic(&NoSettings), "GUID");
        assert_eq!(dt.get_default_label_prefix().as_deref(), Some("GUID"));
        assert_eq!(dt.get_description(), "16-byte Global Unique Identifier (GUID)");
    }

    #[test]
    fn a_little_endian_guid_prints_in_registry_order() {
        // {00112233-4455-6677-8899-aabbccddeeff}: Data1 and Data2/Data3 little endian, then bytes
        let bytes = vec![
            0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ];
        let dt = GuidDataType::new();
        assert_eq!(dt.get_representation(&Bytes(bytes, false), &NoSettings, 16), "00112233-4455-6677-8899-aabbccddeeff");
    }

    #[test]
    fn a_short_buffer_prints_as_question_marks() {
        let dt = GuidDataType::new();
        assert_eq!(dt.get_representation(&Bytes(vec![1, 2, 3], false), &NoSettings, 16), "??");
    }

    #[test]
    fn the_value_is_the_representation() {
        let dt = GuidDataType::new();
        let value = dt.get_value(&Bytes(vec![0; 16], false), &NoSettings, 16).unwrap();
        assert_eq!(value.downcast_ref::<String>().unwrap(), "00000000-0000-0000-0000-000000000000");
    }
}
