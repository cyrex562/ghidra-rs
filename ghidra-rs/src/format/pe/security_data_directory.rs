//! Port of `ghidra.app.util.bin.format.pe.SecurityDataDirectory`.
//!
//! The security directory is special: its `VirtualAddress` is a *file offset*, not an RVA, so
//! Java overrides `rvaToPointer()` to return it unchanged.
//!
//! **Markup not ported** (it clears the code units over the certificate table and lays the
//! `WIN_CERTIFICATE` structures down); **PE writing not ported** (`writeBytes`,
//! `updatePointers`). `parse` is complete.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::format::pe::data_directory::{directory_accessors, DataDirectoryBase};
use crate::format::pe::nt_header::{NTHeader, MAX_SANE_COUNT};
use crate::format::pe::security_certificate::SecurityCertificate;
use crate::util::msg::Msg;

const NAME: &str = "IMAGE_DIRECTORY_ENTRY_SECURITY";

/// Port of `ghidra.app.util.bin.format.pe.SecurityDataDirectory`.
#[derive(Debug, Clone)]
pub struct SecurityDataDirectory {
    base: DataDirectoryBase,
    certificates: Vec<SecurityCertificate>,
}

directory_accessors!(SecurityDataDirectory, NAME);

impl SecurityDataDirectory {
    /// Port of `SecurityDataDirectory(NTHeader, BinaryReader)`, which also runs
    /// `DataDirectory.processDataDirectory`.
    pub fn new(nt: &NTHeader, reader: &mut BinaryReader) -> io::Result<Self> {
        let base = DataDirectoryBase::read(reader)?;
        let mut directory = SecurityDataDirectory { base, certificates: Vec::new() };
        if directory.base.should_parse(nt, NAME, true) {
            directory.base.has_parsed = directory.parse(reader)?;
        }
        Ok(directory)
    }

    /// Port of `getCertificate()`.
    pub fn get_certificate(&self) -> &[SecurityCertificate] {
        &self.certificates
    }

    /// Port of `SecurityDataDirectory.parse()`.
    pub fn parse(&mut self, reader: &BinaryReader) -> io::Result<bool> {
        let mut list: Vec<SecurityCertificate> = Vec::new();

        if !reader.is_valid_index(self.base.virtual_address as i64 as u64) {
            Msg::warn("SecurityDataDirectory", &"Certificate address is not valid.");
            return Ok(false);
        }

        let mut cert_offset = self.base.virtual_address;
        let mut cert_size = self.base.size;

        if cert_offset as i64 + cert_size as i64 > reader.length()? as i64 {
            Msg::warn(
                "SecurityDataDirectory",
                &format!("Certificate length {cert_size} exceeds EOF."),
            );
            return Ok(false);
        }

        while cert_size > 0 && cert_size < MAX_SANE_COUNT {
            let Some(cert) = SecurityCertificate::read(reader, cert_offset as u64, cert_size)? else {
                return Ok(false);
            };
            let cert_bytes_used = cert.get_number_of_bytes_consumed();
            list.push(cert);
            cert_offset = cert_offset.wrapping_add(cert_bytes_used);
            cert_size = cert_size.wrapping_sub(cert_bytes_used);
        }

        self.certificates = list;
        Ok(true)
    }

    /// Port of `toBytes(DataConverter)`: the raw directory bytes (`VirtualAddress` is a file
    /// offset). Like Java, a read failure yields `size` zero bytes.
    pub fn to_bytes(&self, reader: &BinaryReader) -> Vec<u8> {
        match reader.read_byte_array(self.base.virtual_address as u64, self.base.size.max(0) as usize) {
            Ok(bytes) => bytes,
            Err(_) => vec![0u8; self.base.size.max(0) as usize],
        }
    }

    /// Port of the overridden `rvaToPointer()`: the `VirtualAddress` already is a file offset.
    pub fn rva_to_pointer(&self) -> i32 {
        self.base.virtual_address
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(len: i32, payload_len: usize) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&len.to_le_bytes());
        b.extend_from_slice(&0x200i16.to_le_bytes());
        b.extend_from_slice(&2i16.to_le_bytes());
        b.extend(std::iter::repeat(0xAB).take(payload_len));
        while b.len() % 8 != 0 {
            b.push(0);
        }
        b
    }

    fn directory(va: i32, size: i32) -> SecurityDataDirectory {
        SecurityDataDirectory {
            base: DataDirectoryBase { virtual_address: va, size, has_parsed: false },
            certificates: Vec::new(),
        }
    }

    #[test]
    fn parses_consecutive_aligned_certificates() {
        let mut file = vec![0u8; 0x20];
        file.extend(cert(13, 5));
        file.extend(cert(8, 0));
        let size = (file.len() - 0x20) as i32;
        let reader = BinaryReader::from_bytes(file, true);
        let mut d = directory(0x20, size);
        assert!(d.parse(&reader).unwrap());
        assert_eq!(d.get_certificate().len(), 2);
        assert_eq!(d.get_certificate()[0].get_data().len(), 5);
        assert_eq!(d.rva_to_pointer(), 0x20);
        assert_eq!(d.to_bytes(&reader).len(), size as usize);
    }

    #[test]
    fn address_outside_the_file_is_rejected() {
        let reader = BinaryReader::from_bytes(vec![0u8; 16], true);
        let mut d = directory(0x1000, 8);
        assert!(!d.parse(&reader).unwrap());
        let mut d = directory(-1, 8);
        assert!(!d.parse(&reader).unwrap());
    }

    #[test]
    fn length_past_eof_is_rejected() {
        let reader = BinaryReader::from_bytes(vec![0u8; 16], true);
        let mut d = directory(8, 64);
        assert!(!d.parse(&reader).unwrap());
    }

    #[test]
    fn malformed_certificate_fails_the_parse() {
        let mut file = cert(4, 4);
        file.resize(16, 0);
        let reader = BinaryReader::from_bytes(file, true);
        let mut d = directory(0, 16);
        assert!(!d.parse(&reader).unwrap());
        assert!(d.get_certificate().is_empty());
    }
}
