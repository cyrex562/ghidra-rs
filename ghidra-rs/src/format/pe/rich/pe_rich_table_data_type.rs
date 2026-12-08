//! Port of `ghidra.app.util.bin.format.pe.rich.PERichTableDataType` and the small data types it
//! lays over a Rich header: `RichTableRecordDataType` (`MSRichRecord`),
//! `MSRichProductInfoDataType` (`ProductInfo`), `MSRichProductIDDataType`,
//! `MSRichProductBuildNumberDataType`, `RichObjectCountDataType`, and the three private
//! `BuiltIn`s of `PERichTableDataType` (`DanS Field`, `Signature Field`, `XOR Field`).
//!
//! `MSRichRecord` and `ProductInfo` are `StructureDataType` subclasses in Java whose overrides
//! only change `getValue`/`getMnemonic`/`getDescription` (UI text); here they are plain
//! structures with the same name, category, length and fields.

use std::sync::Arc;

use crate::docking::settings::settings::Settings;
use crate::format::pe::rich::comp_id::CompId;
use crate::format::pe::rich::rich_product_id_loader::StaticRichHeaderUtils;
use crate::format::pe::rich::RichHeaderRecord;
use crate::format::pe::rich_header::RichHeader;
use crate::format::pe::rich_table::RichTable;
use crate::program::model::data::built_in_data_type::BuiltInDataType;
use crate::program::model::data::category_path::CategoryPath;
use crate::program::model::data::composite::Composite;
use crate::program::model::data::data_organization_impl::DataOrganizationImpl;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::data_type_component::DataTypeComponent;
use crate::program::model::data::dword_data_type::DWordDataType;
use crate::program::model::data::dynamic::Dynamic;
use crate::program::model::data::dynamic_data_type::DynamicDataType;
use crate::program::model::data::read_only_data_type_component::ReadOnlyDataTypeComponent;
use crate::program::model::data::structure_data_type::StructureDataType;
use crate::program::model::mem::MemBuffer;
use crate::util::string_utilities::to_quoted_string_sized;

fn pe_category() -> CategoryPath {
    CategoryPath::parse("/PE").expect("static path is valid")
}

/// `StringUtilities.toQuotedString(bytes, 1)` of an int's little-endian bytes, as the `DanS` and
/// `Signature` fields print it.
fn quoted(value: i32) -> String {
    to_quoted_string_sized(&value.to_le_bytes(), 1)
}

/// Defines the `DataType` members shared by the single-purpose `/PE` data types below; each type
/// supplies `value` and `representation` inherent methods.
macro_rules! pe_leaf_type {
    ($ty:ident, $name:expr, $len:expr, $mnemonic:expr, $description:expr) => {
        impl DataType for $ty {
            fn get_name(&self) -> String {
                $name.to_string()
            }
            fn get_category_path(&self) -> CategoryPath {
                pe_category()
            }
            fn get_length(&self) -> i32 {
                $len
            }
            fn get_mnemonic(&self, _settings: &dyn Settings) -> String {
                $mnemonic.to_string()
            }
            fn get_description(&self) -> String {
                $description.to_string()
            }
            fn is_equivalent(&self, dt: &dyn DataType) -> bool {
                dt.get_name() == self.get_name()
            }
            fn get_value(
                &self,
                buf: &dyn MemBuffer,
                settings: &dyn Settings,
                length: i32,
            ) -> Option<Box<dyn std::any::Any>> {
                self.value(buf, settings, length)
            }
            fn get_representation(&self, buf: &dyn MemBuffer, settings: &dyn Settings, length: i32) -> String {
                self.representation(buf, settings, length)
            }
        }
    };
}

/// `PERichDanSDataType`: the XOR-decoded `DanS` signature.
struct DanSField {
    mask: i32,
}

impl DanSField {
    fn value(&self, buf: &dyn MemBuffer, _settings: &dyn Settings, _length: i32) -> Option<Box<dyn std::any::Any>> {
        Some(Box::new(buf.get_int(0).map(|v| v ^ self.mask).unwrap_or(0)))
    }
    fn representation(&self, buf: &dyn MemBuffer, _settings: &dyn Settings, _length: i32) -> String {
        quoted(buf.get_int(0).map(|v| v ^ self.mask).unwrap_or(0))
    }
}
pe_leaf_type!(DanSField, "DanS Field", 4, "", "");

/// `PERichSignatureDataType`: the `Rich` signature.
struct SignatureField;

impl SignatureField {
    fn value(&self, buf: &dyn MemBuffer, _settings: &dyn Settings, _length: i32) -> Option<Box<dyn std::any::Any>> {
        Some(Box::new(buf.get_int(0).unwrap_or(0)))
    }
    fn representation(&self, buf: &dyn MemBuffer, _settings: &dyn Settings, _length: i32) -> String {
        quoted(buf.get_int(0).unwrap_or(0))
    }
}
pe_leaf_type!(SignatureField, "Signature Field", 4, "", "");

/// `PERichXorDataType`: a padding dword XOR-decoded with the Rich mask.
struct XorField {
    mask: i32,
}

impl XorField {
    fn value(&self, buf: &dyn MemBuffer, _settings: &dyn Settings, _length: i32) -> Option<Box<dyn std::any::Any>> {
        Some(Box::new(buf.get_int(0).map(|v| v ^ self.mask).unwrap_or(0)))
    }
    fn representation(&self, buf: &dyn MemBuffer, _settings: &dyn Settings, _length: i32) -> String {
        buf.get_int(0).map(|v| (v ^ self.mask).to_string()).unwrap_or_else(|_| "0".to_string())
    }
}
pe_leaf_type!(XorField, "XOR Field", 4, "xorddw", "");

/// Port of `MSRichProductIDDataType`.
pub struct MsRichProductIdDataType {
    compid: CompId,
}

impl MsRichProductIdDataType {
    /// Port of `MSRichProductIDDataType(CompId)`.
    pub fn new(compid: CompId) -> Self {
        MsRichProductIdDataType { compid }
    }
    fn value(&self, _buf: &dyn MemBuffer, _settings: &dyn Settings, _length: i32) -> Option<Box<dyn std::any::Any>> {
        Some(Box::new(self.compid.product_id()))
    }
    fn representation(&self, _buf: &dyn MemBuffer, _settings: &dyn Settings, _length: i32) -> String {
        self.compid.product_description(&StaticRichHeaderUtils)
    }
}
pe_leaf_type!(MsRichProductIdDataType, "MSProductID", 2, "Product ID", "Product ID");

/// Port of `MSRichProductBuildNumberDataType`.
pub struct MsRichProductBuildNumberDataType {
    compid: CompId,
}

impl MsRichProductBuildNumberDataType {
    /// Port of `MSRichProductBuildNumberDataType(CompId)`.
    pub fn new(compid: CompId) -> Self {
        MsRichProductBuildNumberDataType { compid }
    }
    fn value(&self, _buf: &dyn MemBuffer, _settings: &dyn Settings, _length: i32) -> Option<Box<dyn std::any::Any>> {
        Some(Box::new(self.compid.build_number()))
    }
    fn representation(&self, _buf: &dyn MemBuffer, _settings: &dyn Settings, _length: i32) -> String {
        self.compid.build_number().to_string()
    }
}
pe_leaf_type!(MsRichProductBuildNumberDataType, "MSProductBuildNumber", 2, "xordw", "Product Build Number");

/// Port of `RichObjectCountDataType`.
pub struct RichObjectCountDataType {
    count: i32,
}

impl RichObjectCountDataType {
    /// Port of `RichObjectCountDataType(int)`.
    pub fn new(count: i32) -> Self {
        RichObjectCountDataType { count }
    }
    fn value(&self, _buf: &dyn MemBuffer, _settings: &dyn Settings, _length: i32) -> Option<Box<dyn std::any::Any>> {
        Some(Box::new(self.count))
    }
    fn representation(&self, _buf: &dyn MemBuffer, _settings: &dyn Settings, _length: i32) -> String {
        self.count.to_string()
    }
}
// Java's `getDescription()` is `null`; the empty description is its closest `String` form.
pe_leaf_type!(RichObjectCountDataType, "RichObjectCount", 4, "xorddw", "");

/// Port of `MSRichProductInfoDataType`: the 4-byte `ProductInfo` structure (`product`,
/// `buildNumber`).
pub fn ms_rich_product_info_data_type(compid: CompId) -> Result<Box<dyn DataType>, String> {
    let mut s = StructureDataType::new_in_category(pe_category(), "ProductInfo", 0);
    s.add_with_length_and_name(Box::new(MsRichProductIdDataType::new(compid)), 2, Some("product".into()), None)?;
    s.add_with_length_and_name(
        Box::new(MsRichProductBuildNumberDataType::new(compid)),
        2,
        Some("buildNumber".into()),
        None,
    )?;
    Ok(Box::new(s))
}

/// Port of `RichTableRecordDataType`: the 8-byte `MSRichRecord` structure (`productInfo`,
/// `objectCount`).
pub fn rich_table_record_data_type(record: &RichHeaderRecord) -> Result<Box<dyn DataType>, String> {
    let mut s = StructureDataType::new_in_category(pe_category(), "MSRichRecord", 0);
    s.add_with_length_and_name(
        ms_rich_product_info_data_type(record.get_comp_id())?,
        4,
        Some("productInfo".into()),
        None,
    )?;
    s.add_with_length_and_name(
        Box::new(RichObjectCountDataType::new(record.get_object_count())),
        4,
        Some("objectCount".into()),
        None,
    )?;
    Ok(Box::new(s))
}

/// Port of `PERichTableDataType` (`IMAGE_RICH_HEADER`, a `DynamicDataType`): the Rich header's
/// `DanS` signature, three XOR'd pads, one `MSRichRecord` per product, the `Rich` signature and
/// the mask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeRichTableDataType;

impl PeRichTableDataType {
    /// Port of `PERichTableDataType()`.
    pub fn new() -> Self {
        PeRichTableDataType
    }

    /// Port of `addComp(...)`: appends a read-only component and returns the next offset.
    fn add_comp(
        &self,
        data_type: Arc<dyn DataType>,
        length: i32,
        field_name: &str,
        comps: &mut Vec<Option<Box<dyn DataTypeComponent>>>,
        offset: i32,
        comment: Option<String>,
    ) -> i32 {
        let parent: Arc<dyn DynamicDataType> = Arc::new(*self);
        comps.push(Some(Box::new(ReadOnlyDataTypeComponent::new(
            data_type,
            parent,
            length,
            comps.len() as i32,
            offset,
            Some(field_name.to_string()),
            comment,
        ))));
        offset + length
    }
}

impl DataType for PeRichTableDataType {
    fn get_name(&self) -> String {
        RichHeader::NAME.to_string()
    }

    /// A dynamic type has no length of its own.
    fn get_length(&self) -> i32 {
        -1
    }

    fn get_description(&self) -> String {
        RichHeader::NAME.to_string()
    }

    fn get_mnemonic(&self, _settings: &dyn Settings) -> String {
        RichHeader::NAME.to_string()
    }

    fn get_representation(&self, _buf: &dyn MemBuffer, _settings: &dyn Settings, _length: i32) -> String {
        String::new()
    }

    fn get_value(&self, buf: &dyn MemBuffer, _settings: &dyn Settings, _length: i32) -> Option<Box<dyn std::any::Any>> {
        Some(Box::new(RichTable::new_from_mem_buffer(buf)))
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

impl BuiltInDataType for PeRichTableDataType {
    fn get_c_type_declaration(&self, _data_organization: Option<&DataOrganizationImpl>) -> Option<String> {
        None
    }

    fn set_default_settings(&mut self, _settings: &dyn Settings) {}
}

impl Dynamic for PeRichTableDataType {
    fn get_dynamic_length(&self, buf: &dyn MemBuffer, max_length: i32) -> i32 {
        self.dynamic_length_from_components(buf, max_length)
    }

    fn get_replacement_base_type(&self) -> Box<dyn DataType> {
        self.default_replacement_base_type()
    }
}

impl DynamicDataType for PeRichTableDataType {
    /// Port of `getAllComponents(MemBuffer)`.
    fn get_all_components(&self, buf: &dyn MemBuffer) -> Option<Vec<Option<Box<dyn DataTypeComponent>>>> {
        let table = RichTable::new_from_mem_buffer(buf);
        let mut comps: Vec<Option<Box<dyn DataTypeComponent>>> = Vec::new();
        let xor: Arc<dyn DataType> = Arc::new(XorField { mask: table.get_mask() });

        let mut offset = 0;
        offset = self.add_comp(Arc::new(DanSField { mask: table.get_mask() }), 4, "", &mut comps, offset, None);
        offset = self.add_comp(xor.clone(), 4, "__pad0", &mut comps, offset, None);
        offset = self.add_comp(xor.clone(), 4, "__pad1", &mut comps, offset, None);
        offset = self.add_comp(xor, 4, "__pad2", &mut comps, offset, None);

        let records = table.get_records();
        let mut product_field_name_width = 1;
        let mut num_recs = records.len();
        while num_recs > 10 {
            product_field_name_width += 1;
            num_recs /= 10;
        }

        for (i, record) in records.iter().enumerate() {
            let rec_type: Arc<dyn DataType> = Arc::from(rich_table_record_data_type(record).ok()?);
            let field_name = format!("product_{:0width$}", i, width = product_field_name_width);
            let comment = format!(
                "{}; {} {}",
                record.get_comp_id().to_display_string(&StaticRichHeaderUtils),
                record.get_object_count(),
                if record.get_object_count() == 1 { "Object" } else { "Objects" }
            );
            offset = self.add_comp(rec_type, 8, &field_name, &mut comps, offset, Some(comment));
        }

        offset = self.add_comp(Arc::new(SignatureField), 4, "signature", &mut comps, offset, None);
        self.add_comp(Arc::new(DWordDataType::new(None)), 4, "mask", &mut comps, offset, None);
        Some(comps)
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

    /// A Rich header of `records` `(compid, count)` pairs, XOR-encoded with `mask`, as the linker
    /// writes it: `DanS`, three zero pads, the records, `Rich`, the mask.
    fn rich_header(mask: u32, records: &[(u32, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut put = |v: u32, enc: bool| out.extend_from_slice(&(if enc { v ^ mask } else { v }).to_le_bytes());
        put(0x536e_6144, true);
        put(0, true);
        put(0, true);
        put(0, true);
        for &(compid, count) in records {
            put(compid, true);
            put(count, true);
        }
        put(0x6863_6952, false);
        put(mask, false);
        out
    }

    #[test]
    fn the_components_follow_the_rich_header_layout() {
        let bytes = rich_header(0x24c5_dc5c, &[(0x0001_0000, 3), (0x0104_0000 | 0x0042, 1)]);
        let dt = PeRichTableDataType::new();
        let comps = dt.get_all_components(&Bytes(bytes.clone())).expect("components");
        let names: Vec<String> = comps.iter().flatten().map(|c| c.get_field_name().unwrap_or_default()).collect();
        assert_eq!(names, ["", "__pad0", "__pad1", "__pad2", "product_0", "product_1", "signature", "mask"]);
        let offsets: Vec<i32> = comps.iter().flatten().map(|c| c.get_offset()).collect();
        assert_eq!(offsets, [0, 4, 8, 12, 16, 24, 32, 36]);
        assert_eq!(dt.get_dynamic_length(&Bytes(bytes), -1), 40);
    }

    #[test]
    fn the_product_field_names_widen_with_the_record_count() {
        let records: Vec<(u32, u32)> = (0..12).map(|i| (0x0001_0000 + i, 1)).collect();
        let comps = PeRichTableDataType::new().get_all_components(&Bytes(rich_header(0x1234_5678, &records))).unwrap();
        let names: Vec<String> = comps.iter().flatten().map(|c| c.get_field_name().unwrap_or_default()).collect();
        assert_eq!(names[4], "product_00");
        assert_eq!(names[15], "product_11");
    }

    #[test]
    fn a_buffer_without_a_rich_header_still_lays_out_the_empty_table() {
        // Java builds DanS, three pads, the signature and the mask for an invalid table too.
        assert_eq!(PeRichTableDataType::new().get_dynamic_length(&Bytes(vec![0; 64]), -1), 24);
    }

    #[test]
    fn names_follow_java() {
        let dt = PeRichTableDataType::new();
        assert_eq!(dt.get_name(), "IMAGE_RICH_HEADER");
        assert_eq!(dt.get_length(), -1);
        assert!(dt.as_dynamic().is_some());
    }

    #[test]
    fn record_structures_are_eight_and_four_bytes() {
        let record = RichHeaderRecord::new(0, 0x0104_0042, 7);
        let dt = rich_table_record_data_type(&record).unwrap();
        assert_eq!(dt.get_name(), "MSRichRecord");
        assert_eq!(dt.get_length(), 8);
        let info = ms_rich_product_info_data_type(record.get_comp_id()).unwrap();
        assert_eq!(info.get_name(), "ProductInfo");
        assert_eq!(info.get_length(), 4);
    }

    #[test]
    fn leaf_types_print_as_java_prints_them() {
        let compid = CompId::new(0x0104_0042);
        let buf = Bytes(vec![0; 4]);
        assert_eq!(MsRichProductBuildNumberDataType::new(compid).get_representation(&buf, &NoSettings, 2), "66");
        assert_eq!(RichObjectCountDataType::new(9).get_representation(&buf, &NoSettings, 4), "9");
        assert_eq!(XorField { mask: 5 }.get_representation(&Bytes(vec![6, 0, 0, 0]), &NoSettings, 4), "3");
        assert_eq!(SignatureField.get_representation(&Bytes(b"Rich".to_vec()), &NoSettings, 4), "\"Rich\"");
        assert_eq!(MsRichProductIdDataType::new(compid).get_length(), 2);
    }

    #[test]
    fn the_msvc_fixture_rich_header_is_104_bytes_of_ten_records() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pe/features-msvc-O0.exe");
        let file = std::fs::read(path).expect("the MSVC fixture");
        let dt = PeRichTableDataType::new();
        let buf = Bytes(file[0x80..].to_vec());
        assert_eq!(dt.get_dynamic_length(&buf, -1), 104);
        assert_eq!(dt.get_all_components(&buf).unwrap().len(), 4 + 10 + 2);
    }
}
