//! Port of `ghidra.app.util.bin.format.pdb.PdbInfoDotNet`: the newer style of pdb information (the
//! `RSDS` CodeView record), which uses a GUID to link the pdb to its binary.
//!
//! # Departures from the Java class
//!
//! * `GUID` (`ghidra.app.util.datatype.microsoft.GUID`) is not ported as a type; the record keeps
//!   the four fields `GUID(BinaryReader)` reads (`Data1`, `Data2`, `Data3`, `Data4`) and renders
//!   them as `GUID.toString()` does.
//! * `serializeToOptions` takes the options as `&mut dyn Options` (the Rust `Options` mutators
//!   need `&mut self`), so this type does not implement the
//!   [`PdbInfo`](crate::format::pdb::pdb_info::PdbInfo) trait, whose method takes `&dyn Options`.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::datatype::microsoft::guid_data_type::GuidDataType;
use crate::format::pdb::pdb_parser_constants::{PDB_AGE, PDB_FILE, PDB_GUID, PDB_VERSION};
use crate::format::pe::debug::debug_code_view_constants::{SIGNATURE_DOT_NET, VERSION_DOT_NET};
use crate::framework::options::options::Options;
use crate::program::model::data::category_path::CategoryPath;
use crate::program::model::data::composite::Composite;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::dword_data_type::DWordDataType;
use crate::program::model::data::string_data_type::StringDataType;
use crate::program::model::data::structure_data_type::StructureDataType;

/// `PdbInfoDotNet.MAGIC`: `SIGNATURE_DOT_NET << 16 | VERSION_DOT_NET`, i.e. `"RSDS"` read big
/// endian.
const MAGIC: u32 = SIGNATURE_DOT_NET << 16 | VERSION_DOT_NET;

/// Port of `PdbInfoDotNet`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdbInfoDotNet {
    magic: Vec<u8>,
    data1: i32,
    data2: i16,
    data3: i16,
    data4: [u8; 8],
    age: i32,
    pdb_name: String,
    pdb_path: String,
}

/// `FilenameUtils.getName`: the part after the last `/` or `\`.
fn file_name(path: &str) -> String {
    path.rsplit(['/', '\\']).next().unwrap_or("").to_string()
}

impl PdbInfoDotNet {
    /// Port of `PdbInfoDotNet.isMatch(BinaryReader, long)`: whether the pdb information at
    /// `offset` is a `PdbInfoDotNet` (by its signature).
    pub fn is_match(reader: &BinaryReader, offset: u64) -> io::Result<bool> {
        // read value out as big endian
        let value = reader.as_big_endian().read_int(offset)?;
        Ok(MAGIC == value as u32)
    }

    /// Port of `PdbInfoDotNet.read(BinaryReader, long)`.
    pub fn read(reader: &BinaryReader, offset: u64) -> io::Result<Self> {
        let mut reader = reader.clone_at(offset);
        let magic = reader.read_next_byte_array(4)?;
        let data1 = reader.read_next_int()?;
        let data2 = reader.read_next_short()?;
        let data3 = reader.read_next_short()?;
        let mut data4 = [0u8; 8];
        data4.copy_from_slice(&reader.read_next_byte_array(8)?);
        let age = reader.read_next_int()?;
        let pdb_path = reader.read_next_ascii_string()?;
        let pdb_name = file_name(&pdb_path);
        Ok(PdbInfoDotNet { magic, data1, data2, data3, data4, age, pdb_name, pdb_path })
    }

    /// Port of `PdbInfoDotNet.fromValues(String, int, GUID)`, the GUID given as its four fields.
    pub fn from_values(pdb_path: &str, age: i32, data1: i32, data2: i16, data3: i16, data4: [u8; 8]) -> Self {
        PdbInfoDotNet {
            magic: b"????".to_vec(),
            data1,
            data2,
            data3,
            data4,
            age,
            pdb_name: file_name(pdb_path),
            pdb_path: pdb_path.to_string(),
        }
    }

    /// Port of `GUID.toString()`: `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX` in upper case hex.
    pub fn guid_string(&self) -> String {
        let d = &self.data4;
        format!(
            "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            self.data1 as u32, self.data2 as u16, self.data3 as u16, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
        )
    }

    /// Port of `getAge()`.
    pub fn get_age(&self) -> i32 {
        self.age
    }

    /// Port of `getPdbName()`: the file name of the pdb.
    pub fn get_pdb_name(&self) -> &str {
        &self.pdb_name
    }

    /// Port of `getPdbPath()`.
    pub fn get_pdb_path(&self) -> &str {
        &self.pdb_path
    }

    /// Port of `isValid()`.
    pub fn is_valid(&self) -> bool {
        self.magic.len() == 4 && !self.pdb_name.trim().is_empty()
    }

    /// Port of `serializeToOptions(Options)`.
    pub fn serialize_to_options(&self, options: &mut dyn Options) {
        options.set_string(PDB_VERSION, &String::from_utf8_lossy(&self.magic));
        options.set_string(PDB_GUID, &self.guid_string());
        options.set_string(PDB_AGE, &format!("{:x}", self.age as u32));
        options.set_string(PDB_FILE, &self.pdb_name);
    }

    /// Port of `toDataType()`: the `DotNetPdbInfo` structure (in `/PDB`) -- the signature, the
    /// GUID, the age and the pdb path (without its terminator, when there is one).
    pub fn to_data_type(&self) -> Result<Box<dyn DataType>, String> {
        let mut s = StructureDataType::new("DotNetPdbInfo", 0);
        s.add_with_length_and_name(
            Box::new(StringDataType::new(None)),
            self.magic.len() as i32,
            Some("signature".into()),
            None,
        )?;
        s.add_with_name(Box::new(GuidDataType::new()), Some("guid".into()), None)?;
        s.add_with_name(Box::new(DWordDataType::new(None)), Some("age".into()), None)?;
        if !self.pdb_path.is_empty() {
            s.add_with_length_and_name(
                Box::new(StringDataType::new(None)),
                self.pdb_path.len() as i32,
                Some("pdbpath".into()),
                None,
            )?;
        }
        s.set_category_path(CategoryPath::parse("/PDB")?).map_err(|e| e.to_string())?;
        Ok(Box::new(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An `RSDS` record: GUID `{01020304-0506-0708-090a-0b0c0d0e0f10}`, age 0x1f, `C:\x\a.pdb`.
    fn record() -> Vec<u8> {
        let mut b = b"RSDS".to_vec();
        b.extend_from_slice(&0x0102_0304u32.to_le_bytes());
        b.extend_from_slice(&0x0506u16.to_le_bytes());
        b.extend_from_slice(&0x0708u16.to_le_bytes());
        b.extend_from_slice(&[9, 10, 11, 12, 13, 14, 15, 16]);
        b.extend_from_slice(&0x1fu32.to_le_bytes());
        b.extend_from_slice(b"C:\\x\\a.pdb\0");
        b
    }

    #[test]
    fn matches_only_the_rsds_signature() {
        let mut bytes = vec![0u8; 3];
        bytes.extend(record());
        let reader = BinaryReader::from_bytes(bytes.clone(), true);
        assert!(PdbInfoDotNet::is_match(&reader, 3).unwrap());
        assert!(!PdbInfoDotNet::is_match(&reader, 0).unwrap());
        bytes[3] = b'N';
        assert!(!PdbInfoDotNet::is_match(&BinaryReader::from_bytes(bytes, true), 3).unwrap());
    }

    #[test]
    fn reads_the_guid_age_and_path() {
        let reader = BinaryReader::from_bytes(record(), true);
        let info = PdbInfoDotNet::read(&reader, 0).unwrap();
        assert_eq!(info.guid_string(), "01020304-0506-0708-090A-0B0C0D0E0F10");
        assert_eq!(info.get_age(), 0x1f);
        assert_eq!(info.get_pdb_path(), "C:\\x\\a.pdb");
        assert_eq!(info.get_pdb_name(), "a.pdb");
        assert!(info.is_valid());
    }

    #[test]
    fn from_values_has_the_placeholder_signature_and_no_path_means_invalid() {
        let info = PdbInfoDotNet::from_values("dir/b.pdb", 2, 1, 2, 3, [0; 8]);
        assert_eq!(info.magic, b"????");
        assert_eq!(info.get_pdb_name(), "b.pdb");
        assert!(info.is_valid());
        assert!(!PdbInfoDotNet::from_values("", 2, 1, 2, 3, [0; 8]).is_valid());
    }

    #[test]
    fn the_data_type_is_the_dot_net_pdb_info_structure() {
        let reader = BinaryReader::from_bytes(record(), true);
        let info = PdbInfoDotNet::read(&reader, 0).unwrap();
        let dt = info.to_data_type().unwrap();
        assert_eq!(dt.get_name(), "DotNetPdbInfo");
        // 4 signature + 16 guid + 4 age + 10 path characters (no terminator)
        assert_eq!(dt.get_length(), 34);
        assert_eq!(dt.get_category_path().get_path(), "/PDB");
        // without a path, the structure stops after the age
        let bare = PdbInfoDotNet::from_values("", 0, 0, 0, 0, [0; 8]);
        assert_eq!(bare.to_data_type().unwrap().get_length(), 24);
    }
}
