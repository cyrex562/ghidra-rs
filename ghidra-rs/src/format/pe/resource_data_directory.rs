//! Port of `ghidra.app.util.bin.format.pe.ResourceDataDirectory` -- the parsing half.
//!
//! **Partial.** `parse` reads the root resource directory through the ported
//! [`ResourceDirectory`], but that type's entries are still the
//! [`ResourceDirectoryEntry`](crate::format::seam_stubs::ResourceDirectoryEntry) seam (the real
//! `ResourceDirectoryEntry`/`ResourceDataEntry`/`ResourceDirectoryStringU` are unported), so the
//! tree is only walked one level. Consequently `getResources()`, `toString()`'s resource listing
//! and `markup(...)` (which also needs the `VS_VERSION_INFO` and resource data types) are not
//! ported, and this class stays `TODO` in `PORT_MANIFEST.tsv`.

use std::collections::HashSet;
use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::format::pe::data_directory::{directory_accessors, DataDirectoryBase};
use crate::format::pe::nt_header::NTHeader;
use crate::format::pe::resource::resource_directory::ResourceDirectory;

const NAME: &str = "IMAGE_DIRECTORY_ENTRY_RESOURCE";

/// Port of `ResourceDataDirectory.IMAGE_SIZEOF_RESOURCE_DIRECTORY_ENTRY`.
pub const IMAGE_SIZEOF_RESOURCE_DIRECTORY_ENTRY: i32 = 8;
/// Port of `ResourceDataDirectory.IMAGE_SIZEOF_RESOURCE_DIRECTORY`.
pub const IMAGE_SIZEOF_RESOURCE_DIRECTORY: i32 = 16;
/// Port of `ResourceDataDirectory.IMAGE_RESOURCE_NAME_IS_STRING`.
pub const IMAGE_RESOURCE_NAME_IS_STRING: i32 = 0x8000_0000_u32 as i32;
/// Port of `ResourceDataDirectory.IMAGE_RESOURCE_DATA_IS_DIRECTORY`.
pub const IMAGE_RESOURCE_DATA_IS_DIRECTORY: i32 = 0x8000_0000_u32 as i32;

/// Port of `ResourceDataDirectory.PREDEFINED_RESOURCE_NAMES`.
pub const PREDEFINED_RESOURCE_NAMES: [&str; 25] = [
    "0",
    "Cursor",
    "Bitmap",
    "Icon",
    "Menu",
    "Dialog",
    "StringTable",
    "FontDir",
    "Font",
    "Accelerator",
    "RC_Data",
    "MessageTable",
    "GroupCursor",
    "13",
    "GroupIcon",
    "15",
    "Version",
    "DialogInclude",
    "18",
    "PlugAndPlay",
    "VXD",
    "ANI_Cursor",
    "ANI_Icon",
    "HTML",
    "Manifest",
];

/// Port of `ResourceDataDirectory.RT_NOTDEFINED`.
pub const RT_NOTDEFINED: u8 = 0;
/// Port of `ResourceDataDirectory.RT_CURSOR`.
pub const RT_CURSOR: u8 = 1;
/// Port of `ResourceDataDirectory.RT_BITMAP`.
pub const RT_BITMAP: u8 = 2;
/// Port of `ResourceDataDirectory.RT_ICON`.
pub const RT_ICON: u8 = 3;
/// Port of `ResourceDataDirectory.RT_MENU`.
pub const RT_MENU: u8 = 4;
/// Port of `ResourceDataDirectory.RT_DIALOG`.
pub const RT_DIALOG: u8 = 5;
/// Port of `ResourceDataDirectory.RT_STRING`.
pub const RT_STRING: u8 = 6;
/// Port of `ResourceDataDirectory.RT_FONTDIR`.
pub const RT_FONTDIR: u8 = 7;
/// Port of `ResourceDataDirectory.RT_FONT`.
pub const RT_FONT: u8 = 8;
/// Port of `ResourceDataDirectory.RT_ACCELERATOR`.
pub const RT_ACCELERATOR: u8 = 9;
/// Port of `ResourceDataDirectory.RT_RCDATA`.
pub const RT_RCDATA: u8 = 10;
/// Port of `ResourceDataDirectory.RT_MESSAGETABLE`.
pub const RT_MESSAGETABLE: u8 = 11;
/// Port of `ResourceDataDirectory.RT_GROUP_CURSOR`.
pub const RT_GROUP_CURSOR: u8 = 12;
/// Port of `ResourceDataDirectory.RT_GROUP_ICON`.
pub const RT_GROUP_ICON: u8 = 14;
/// Port of `ResourceDataDirectory.RT_VERSION`.
pub const RT_VERSION: u8 = 16;
/// Port of `ResourceDataDirectory.RT_DLGINCLUDE`.
pub const RT_DLGINCLUDE: u8 = 17;
/// Port of `ResourceDataDirectory.RT_PLUGPLAY`.
pub const RT_PLUGPLAY: u8 = 19;
/// Port of `ResourceDataDirectory.RT_VXD`.
pub const RT_VXD: u8 = 20;
/// Port of `ResourceDataDirectory.RT_ANICURSOR`.
pub const RT_ANICURSOR: u8 = 21;
/// Port of `ResourceDataDirectory.RT_ANIICON`.
pub const RT_ANIICON: u8 = 22;
/// Port of `ResourceDataDirectory.RT_HTML`.
pub const RT_HTML: u8 = 23;
/// Port of `ResourceDataDirectory.RT_MANIFEST`.
pub const RT_MANIFEST: u8 = 24;

/// Port of `ResourceDataDirectory.getPeResourceProperty(String)`: the program-information option
/// name under which a PE version-info value is stored.
pub fn get_pe_resource_property(key: &str) -> String {
    format!("PE Property[{}]", key.replace('.', "_dot_"))
}

/// Port of `ghidra.app.util.bin.format.pe.ResourceDataDirectory`.
pub struct ResourceDataDirectory {
    base: DataDirectoryBase,
    root_directory: Option<ResourceDirectory>,
}

directory_accessors!(ResourceDataDirectory, NAME);

impl ResourceDataDirectory {
    /// Port of `ResourceDataDirectory(NTHeader, BinaryReader)`, which also runs
    /// `DataDirectory.processDataDirectory`.
    pub fn new(nt: &NTHeader, reader: &mut BinaryReader) -> io::Result<Self> {
        let base = DataDirectoryBase::read(reader)?;
        let mut directory = ResourceDataDirectory { base, root_directory: None };
        if directory.base.should_parse(nt, NAME, true) {
            directory.base.has_parsed = directory.parse(nt, reader)?;
        }
        Ok(directory)
    }

    /// Port of `getRootDirectory()`.
    pub fn get_root_directory(&self) -> Option<&ResourceDirectory> {
        self.root_directory.as_ref()
    }

    /// Port of `ResourceDataDirectory.parse()`. Java resets its static `directoryMap` in the
    /// constructor; the duplicate-directory set is a local here instead.
    pub fn parse(&mut self, nt: &NTHeader, reader: &BinaryReader) -> io::Result<bool> {
        let ptr = self.base.get_pointer(nt);
        if ptr < 0 {
            return Ok(false);
        }
        let resource_base = ptr as u64;
        let mut directory_map: HashSet<u64> = HashSet::new();
        self.root_directory = Some(ResourceDirectory::new(
            reader,
            ptr as u64,
            resource_base,
            true,
            nt,
            &mut directory_map,
        )?);
        Ok(true)
    }
}

impl std::fmt::Display for ResourceDataDirectory {
    /// Port of `toString()` without the resource listing (see the module documentation).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.base.has_parsed {
            writeln!(f, "\t\tResource Directory: [{}]", self.base.summary())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pe_resource_property_escapes_dots() {
        assert_eq!(get_pe_resource_property("FileVersion"), "PE Property[FileVersion]");
        assert_eq!(get_pe_resource_property("a.b.c"), "PE Property[a_dot_b_dot_c]");
    }

    #[test]
    fn predefined_names_line_up_with_type_ids() {
        assert_eq!(PREDEFINED_RESOURCE_NAMES[RT_ICON as usize], "Icon");
        assert_eq!(PREDEFINED_RESOURCE_NAMES[RT_VERSION as usize], "Version");
        assert_eq!(PREDEFINED_RESOURCE_NAMES[RT_MANIFEST as usize], "Manifest");
        assert_eq!(PREDEFINED_RESOURCE_NAMES[RT_GROUP_ICON as usize], "GroupIcon");
    }
}
