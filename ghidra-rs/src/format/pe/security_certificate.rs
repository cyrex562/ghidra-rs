//! Port of `ghidra.app.util.bin.format.pe.SecurityCertificate`.
//!
//! ```text
//! typedef struct _WIN_CERTIFICATE {
//!     DWORD dwLength;
//!     WORD  wRevision;
//!     WORD  wCertificateType;
//!     BYTE  bCertificate[ANYSIZE_ARRAY];
//! } WIN_CERTIFICATE, *LPWIN_CERTIFICATE;
//! ```

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::pe::pe_type_builder as tb;
use crate::program::model::data::data_type::DataType;

/// Port of `SecurityCertificate.NAME`.
pub const NAME: &str = "WIN_CERTIFICATE";
/// Port of `SecurityCertificate.WIN_CERT_REVISION_1_0`.
pub const WIN_CERT_REVISION_1_0: i32 = 0x0100;
/// Port of `SecurityCertificate.WIN_CERT_REVISION_2_0`.
pub const WIN_CERT_REVISION_2_0: i32 = 0x0200;
/// Port of `SecurityCertificate.WIN_CERT_TYPE_X509`.
pub const WIN_CERT_TYPE_X509: i32 = 0x0001;
/// Port of `SecurityCertificate.WIN_CERT_TYPE_PKCS_SIGNED_DATA`.
pub const WIN_CERT_TYPE_PKCS_SIGNED_DATA: i32 = 0x0002;
/// Port of `SecurityCertificate.WIN_CERT_TYPE_RESERVED_1`.
pub const WIN_CERT_TYPE_RESERVED_1: i32 = 0x0003;
/// Port of `SecurityCertificate.WIN_CERT_TYPE_PKCS1_SIGN`.
pub const WIN_CERT_TYPE_PKCS1_SIGN: i32 = 0x0009;

/// Port of `ghidra.app.util.bin.format.pe.SecurityCertificate`: one Authenticode certificate
/// entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityCertificate {
    dw_length: i32,
    w_revision: i16,
    w_certificate_type: i16,
    b_certificate: Vec<u8>,
}

impl SecurityCertificate {
    /// Port of `SecurityCertificate.read(BinaryReader, long, int)`. Returns `Ok(None)` when
    /// `size_limit` cannot hold a header, or when the declared length is below 8 or above the
    /// limit.
    pub fn read(reader: &BinaryReader, index: u64, size_limit: i32) -> io::Result<Option<Self>> {
        if size_limit < 8 {
            return Ok(None);
        }
        let mut reader = reader.clone_at(index);
        let dw_length = reader.read_next_int()?;
        let w_revision = reader.read_next_short()?;
        let w_certificate_type = reader.read_next_short()?;
        if dw_length < 8 || size_limit < dw_length {
            return Ok(None);
        }
        let cert_byte_count = (dw_length - 4 - 2 - 2) as usize;
        let b_certificate = reader.read_next_byte_array(cert_byte_count)?;
        Ok(Some(SecurityCertificate { dw_length, w_revision, w_certificate_type, b_certificate }))
    }

    /// Port of `getNumberOfBytesConsumed()`: the length rounded up to the 8-byte alignment of
    /// certificate entries.
    pub fn get_number_of_bytes_consumed(&self) -> i32 {
        (((self.dw_length as u32 as u64) + 7) & !7u64) as i32
    }

    /// Port of `getLength()`.
    pub fn get_length(&self) -> i32 {
        self.dw_length
    }

    /// Port of `getRevision()`.
    pub fn get_revision(&self) -> i32 {
        self.w_revision as i32
    }

    /// Port of `getType()`.
    pub fn get_type(&self) -> i32 {
        self.w_certificate_type as i32
    }

    /// Port of `getTypeAsString()`.
    pub fn get_type_as_string(&self) -> &'static str {
        match self.w_certificate_type as i32 {
            WIN_CERT_TYPE_X509 => "X.509",
            WIN_CERT_TYPE_PKCS_SIGNED_DATA => "PKCS Signed",
            WIN_CERT_TYPE_RESERVED_1 => "Reserved",
            _ => "Unknown Certificate Type",
        }
    }

    /// Port of `getData()`: the certificate bytes.
    pub fn get_data(&self) -> &[u8] {
        &self.b_certificate
    }
}

impl StructConverter for SecurityCertificate {
    /// Port of `toDataType()`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        let mut s = tb::new_struct(&format!("{NAME}_{}", self.dw_length));
        tb::add(&mut s, tb::dword(), "dwLength", None)?;
        tb::add(&mut s, tb::word(), "wRevision", None)?;
        tb::add(&mut s, tb::word(), "wCertificateType", Some(self.get_type_as_string()))?;
        if !self.b_certificate.is_empty() {
            tb::add(&mut s, tb::byte_array(self.b_certificate.len() as i32)?, "bCertificate", None)?;
        }
        tb::finish_struct(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(len: i32, revision: i16, ty: i16, payload: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&len.to_le_bytes());
        b.extend_from_slice(&revision.to_le_bytes());
        b.extend_from_slice(&ty.to_le_bytes());
        b.extend_from_slice(payload);
        b
    }

    #[test]
    fn reads_a_certificate() {
        let reader = BinaryReader::from_bytes(cert(13, 0x200, 2, &[1, 2, 3, 4, 5]), true);
        let c = SecurityCertificate::read(&reader, 0, 13).unwrap().unwrap();
        assert_eq!(c.get_length(), 13);
        assert_eq!(c.get_revision(), WIN_CERT_REVISION_2_0);
        assert_eq!(c.get_type(), WIN_CERT_TYPE_PKCS_SIGNED_DATA);
        assert_eq!(c.get_type_as_string(), "PKCS Signed");
        assert_eq!(c.get_data(), &[1, 2, 3, 4, 5]);
        assert_eq!(c.get_number_of_bytes_consumed(), 16);
    }

    #[test]
    fn header_only_certificate_has_no_payload() {
        let reader = BinaryReader::from_bytes(cert(8, 0x100, 1, &[]), true);
        let c = SecurityCertificate::read(&reader, 0, 8).unwrap().unwrap();
        assert!(c.get_data().is_empty());
        assert_eq!(c.get_type_as_string(), "X.509");
        assert_eq!(c.get_number_of_bytes_consumed(), 8);
    }

    #[test]
    fn rejects_undersized_limits_and_lengths() {
        let reader = BinaryReader::from_bytes(cert(13, 0x200, 2, &[0; 5]), true);
        assert!(SecurityCertificate::read(&reader, 0, 7).unwrap().is_none());
        assert!(SecurityCertificate::read(&reader, 0, 12).unwrap().is_none());

        let reader = BinaryReader::from_bytes(cert(4, 0x200, 2, &[0; 8]), true);
        assert!(SecurityCertificate::read(&reader, 0, 16).unwrap().is_none());
    }

    #[test]
    fn payload_past_the_end_is_an_error() {
        let reader = BinaryReader::from_bytes(cert(40, 0x200, 2, &[0; 4]), true);
        assert!(SecurityCertificate::read(&reader, 0, 40).is_err());
    }

    #[test]
    fn unknown_and_reserved_types_have_names() {
        let reader = BinaryReader::from_bytes(cert(8, 0x100, WIN_CERT_TYPE_RESERVED_1 as i16, &[]), true);
        assert_eq!(SecurityCertificate::read(&reader, 0, 8).unwrap().unwrap().get_type_as_string(), "Reserved");
        let reader = BinaryReader::from_bytes(cert(8, 0x100, WIN_CERT_TYPE_PKCS1_SIGN as i16, &[]), true);
        assert_eq!(
            SecurityCertificate::read(&reader, 0, 8).unwrap().unwrap().get_type_as_string(),
            "Unknown Certificate Type"
        );
        assert_eq!(WIN_CERT_REVISION_1_0, 0x100);
    }

    #[test]
    fn data_type_name_and_length() {
        let reader = BinaryReader::from_bytes(cert(12, 0x200, 2, &[9, 9, 9, 9]), true);
        let c = SecurityCertificate::read(&reader, 0, 12).unwrap().unwrap();
        let dt = c.to_data_type().unwrap();
        assert_eq!(dt.get_name(), "WIN_CERTIFICATE_12");
        assert_eq!(dt.get_length(), 12);
    }
}
