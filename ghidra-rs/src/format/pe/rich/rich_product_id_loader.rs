//! Port of `ghidra.app.util.bin.format.pe.rich.RichProductIdLoader` and
//! `ghidra.app.util.bin.format.pe.rich.RichHeaderUtils`.
//!
//! The product table is the release's `ms_pe_rich_products.xml` (module data file of the Base
//! feature), embedded in the crate like the other release data files. Java also merges a user
//! file `rich_ids.xml` found next to the user settings directory; this crate has no global
//! `Application`, so only the built-in table is read.

use std::collections::HashMap;
use std::sync::OnceLock;

use crate::format::pe::rich::ms_product_type::MsProductType;
use crate::format::pe::rich::RichProduct;
use crate::format::seam_stubs::RichHeaderUtils;
use crate::util::xml::non_threaded_xml_pull_parser_impl::NonThreadedXmlPullParserImpl;
use crate::util::xml::xml_element::XmlElement;
use crate::util::xml::xml_pull_parser::XmlPullParser;

const BUILT_IN: &str = include_str!("../../../../data/ms_pe_rich_products.xml");

/// Port of `RichProductIdLoader.resolveProductType(String)`.
pub fn resolve_product_type(tool_description: &str) -> MsProductType {
    let descr = tool_description.to_lowercase();
    if descr.contains("import") || tool_description == "IMP" {
        return MsProductType::Import;
    }
    if descr.contains("export") || tool_description == "EXP" {
        return MsProductType::Export;
    }
    if descr.contains("imp/exp") {
        return MsProductType::ImportExport;
    }
    if descr.contains("linker") {
        return MsProductType::Linker;
    }
    if tool_description.contains("link ") || tool_description == "LNK" {
        return MsProductType::Linker;
    }
    if descr.contains("masm") || tool_description == "ASM" {
        return MsProductType::Assembler;
    }
    if descr.contains("cvtres") || tool_description == "RES" {
        return MsProductType::CvtRes;
    }
    if descr.contains("c++ compiler") {
        return MsProductType::CxxCompiler;
    }
    if descr.contains("c compiler") {
        return MsProductType::CCompiler;
    }
    if tool_description == "C++" {
        return MsProductType::CxxCompiler;
    }
    if tool_description == "C" {
        return MsProductType::CCompiler;
    }
    MsProductType::Unknown
}

/// Port of `RichProductIdLoader.loadXMLFile(String, InputStream, Map)` /
/// `processProducts`: the `<product prodid= tool= name=/>` elements of `xml`, keyed by the
/// product's compid value. `Err` carries the message of Java's `XmlParseException`/`IOException`.
pub fn load_xml(name: &str, xml: &str) -> Result<HashMap<i32, RichProduct>, String> {
    let mut parser = NonThreadedXmlPullParserImpl::from_str(xml, name, None, false).map_err(|e| e.message().to_string())?;
    let mut store = HashMap::new();
    parser.next(); // skip root element start
    let mut element = parser.next();
    while !element.is_end() {
        let element_name = element.get_name().to_string();
        if element_name != "product" {
            return Err(format!("Unexpected element: {element_name}"));
        }
        let prodid = element.get_attribute("prodid").unwrap_or_default();
        let tool = element.get_attribute("tool").unwrap_or_default();
        let product_name = element.get_attribute("name").unwrap_or_default();
        let id = i32::from_str_radix(prodid.trim(), 16).map_err(|e| format!("bad prodid {prodid:?}: {e}"))?;
        let product = RichProduct::new(id, product_name, resolve_product_type(&tool));
        store.insert(product.get_compid().value(), product);
        element = parser.next(); // read end tag
        element = parser.next(); // advance to next start
    }
    Ok(store)
}

/// Port of `RichProductIdLoader.loadProductIdStore()` over the embedded built-in table.
pub fn load_product_id_store() -> HashMap<i32, RichProduct> {
    load_xml("ms_pe_rich_products.xml", BUILT_IN).unwrap_or_default()
}

/// Port of `RichHeaderUtils.getProduct(int)`: the product registered under `id`, loading the
/// table on first use.
pub fn get_product(id: i32) -> Option<RichProduct> {
    static RICH_IDS: OnceLock<HashMap<i32, RichProduct>> = OnceLock::new();
    RICH_IDS.get_or_init(load_product_id_store).get(&id).cloned()
}

/// `RichHeaderUtils` as the injectable form `CompId::product_description` takes.
#[derive(Debug, Clone, Copy, Default)]
pub struct StaticRichHeaderUtils;

impl RichHeaderUtils for StaticRichHeaderUtils {
    fn get_product(&self, id: i32) -> Option<RichProduct> {
        get_product(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_descriptions_resolve_as_java_resolves_them() {
        assert_eq!(resolve_product_type("C"), MsProductType::CCompiler);
        assert_eq!(resolve_product_type("C++"), MsProductType::CxxCompiler);
        assert_eq!(resolve_product_type("LNK"), MsProductType::Linker);
        assert_eq!(resolve_product_type("EXP"), MsProductType::Export);
        assert_eq!(resolve_product_type("IMP"), MsProductType::Import);
        assert_eq!(resolve_product_type("ASM"), MsProductType::Assembler);
        assert_eq!(resolve_product_type("RES"), MsProductType::CvtRes);
        assert_eq!(resolve_product_type("Microsoft Linker"), MsProductType::Linker);
        assert_eq!(resolve_product_type("masm"), MsProductType::Assembler);
        assert_eq!(resolve_product_type(""), MsProductType::Unknown);
    }

    #[test]
    fn load_xml_reads_products_keyed_by_prodid() {
        let xml = "<products><product name=\"VS2015 UPD3.1\" prodid=\"0104\" tool=\"C\" /><product name=\"x\" prodid=\"00ff\" tool=\"RES\" /></products>";
        let store = load_xml("t.xml", xml).unwrap();
        assert_eq!(store.len(), 2);
        let c = &store[&0x0104];
        assert_eq!(c.get_product_version(), "VS2015 UPD3.1");
        assert_eq!(c.get_product_type(), MsProductType::CCompiler);
        assert_eq!(store[&0xff].get_product_type(), MsProductType::CvtRes);
    }

    #[test]
    fn load_xml_rejects_unexpected_elements() {
        let err = load_xml("t.xml", "<products><bogus/></products>").unwrap_err();
        assert!(err.contains("Unexpected element: bogus"), "{err}");
    }

    #[test]
    fn the_built_in_table_has_the_release_products() {
        let store = load_product_id_store();
        // 167 products over 65 distinct prodids: later rows replace earlier ones, as in Java's `Map.put`.
        assert_eq!(store.len(), 65);
        assert_eq!(get_product(0x0001).unwrap().get_product_version(), "Unmarked objects");
        assert!(get_product(0x7fff_0000).is_none());
    }
}
