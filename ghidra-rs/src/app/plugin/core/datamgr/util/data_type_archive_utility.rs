//! Port of `ghidra.app.plugin.core.datamgr.util.DataTypeArchiveUtility`: which of the
//! distribution's built-in data type archives a program is given, and where they are.
//!
//! # Rust shape
//!
//! Java's `GHIDRA_ARCHIVES` is filled once, from `Application.findFilesByExtensionInApplication
//! (".gdt")`, over the modules of the running application. Here the application is a Ghidra
//! distribution directory (see
//! [`ghidra_distribution`](crate::app::plugin::processors::sleigh::sleigh_language_provider::ghidra_distribution)),
//! whose modules are the `Ghidra/<group>/<module>` directories, and [`ghidra_archives`] scans
//! each module's `data` directory.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::program::model::listing::Program;

/// `FileDataTypeManager.SUFFIX`.
const ARCHIVE_SUFFIX: &str = ".gdt";

/// `PeLoader.PE_NAME`.
pub const PE_NAME: &str = "Portable Executable (PE)";
/// `CoffLoader.COFF_NAME`.
pub const COFF_NAME: &str = "Common Object File Format (COFF)";
/// `MachoLoader.MACH_O_NAME`.
pub const MACH_O_NAME: &str = "Mac OS X Mach-O";

/// `archiveRemappings`: old archive names and the archive that replaces each.
pub fn remapped_archive_name(archive_name: &str) -> Option<&'static str> {
    match archive_name {
        "windows_vs12.gdt" => Some("windows_vs12_32.gdt"), // generic VisualStudio archive reference
        "windows_vs.gdt" => Some("windows_vs12_32.gdt"),   // generic VisualStudio archive reference
        "windows_VS9.gdt" => Some("windows_vs12_32.gdt"),  // archives have matching UniversalIDs
        "generic_C_lib.gdt" => Some("generic_clib.gdt"),   // generic C-library archive reference
        _ => None,
    }
}

/// The `data` directories of the modules of a distribution: `Ghidra/<group>/<module>/data`.
pub(crate) fn module_data_directories(distribution: &Path) -> Vec<PathBuf> {
    let mut directories = Vec::new();
    let Ok(groups) = std::fs::read_dir(distribution.join("Ghidra")) else { return directories };
    let mut groups: Vec<PathBuf> = groups.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
    groups.sort();
    for group in groups {
        let Ok(modules) = std::fs::read_dir(&group) else { continue };
        let mut modules: Vec<PathBuf> = modules.flatten().map(|e| e.path().join("data")).filter(|p| p.is_dir()).collect();
        modules.sort();
        directories.extend(modules);
    }
    directories
}

fn collect_archives(directory: &Path, archives: &mut BTreeMap<String, PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else { return };
    let mut entries: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_archives(&path, archives);
        } else if path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.ends_with(ARCHIVE_SUFFIX)) {
            let name = path.file_name().expect("a file has a name").to_string_lossy().into_owned();
            // the first archive of a name is the one kept (Java reports a duplicate as an error)
            archives.entry(name).or_insert(path);
        }
    }
}

/// `GHIDRA_ARCHIVES`: the built-in `.gdt` files of a distribution, by file name.
pub fn ghidra_archives(distribution: &Path) -> BTreeMap<String, PathBuf> {
    let mut archives = BTreeMap::new();
    for directory in module_data_directories(distribution) {
        collect_archives(&directory, &mut archives);
    }
    archives
}

/// `findArchiveFile`: the built-in archive named `archive_name` (with or without the `.gdt`
/// suffix), following the name remappings; `None` if the name is absolute or no such archive
/// exists.
pub fn find_archive_file(archives: &BTreeMap<String, PathBuf>, archive_name: &str) -> Option<PathBuf> {
    let mut archive_name = archive_name.to_string();
    // the remapping chain is finite (the table is), the bound only guards a cycle someone adds
    for _ in 0..=archives.len() + 8 {
        if !archive_name.ends_with(ARCHIVE_SUFFIX) {
            archive_name.push_str(ARCHIVE_SUFFIX);
        }
        let normalized = archive_name.replace('\\', "/");
        if normalized.contains(':') || normalized.starts_with('/') {
            return None;
        }
        // a relative path starts with "."; a bare name must match a whole path element
        let wanted = match normalized.strip_prefix('.') {
            Some(relative) => relative.to_string(),
            None => format!("/{normalized}"),
        };
        for path in archives.values() {
            let path_string = path.to_string_lossy().replace('\\', "/");
            if path_string.ends_with(&wanted) && path.exists() {
                return Some(path.clone());
            }
        }
        let remapped_key = wanted.strip_prefix('/').unwrap_or(&wanted).to_string();
        match remapped_archive_name(&remapped_key) {
            Some(remapped) => archive_name = remapped.to_string(),
            None => return None,
        }
    }
    None
}

/// `isVisualStudio`: a COFF program that has Visual Studio's linker or debug sections.
fn is_visual_studio(program: &dyn Program) -> bool {
    program
        .get_memory()
        .is_some_and(|memory| memory.get_block_by_name(".drectve").is_some() || memory.get_block_by_name(".debug$S").is_some())
}

/// `getArchiveList`: the names of the archives to apply to a program of the given executable
/// format whose default address space is `address_size` bits wide; `is_visual_studio_coff` says
/// whether a COFF program was built by Visual Studio.
pub fn archive_list_for(format: &str, address_size: i32, is_visual_studio_coff: bool) -> Vec<String> {
    if format == PE_NAME || (format == COFF_NAME && is_visual_studio_coff) {
        // Java has no win7/win10 archive to offer, only the vs12 ones
        return vec![if address_size == 64 { "windows_vs12_64" } else { "windows_vs12_32" }.to_string()];
    }
    if format == MACH_O_NAME {
        return vec!["mac_osx".to_string()];
    }
    if address_size == 64 {
        return vec!["generic_clib_64".to_string()];
    }
    // everyone else gets generic clib that was parsed as 32 bit wordsize
    vec!["generic_clib".to_string()]
}

/// `getArchiveList(Program)`.
pub fn archive_list(program: &dyn Program) -> Vec<String> {
    let format = program.get_executable_format();
    let address_size = program.get_language().map_or(32, |language| language.get_default_space().size());
    let visual_studio = format == COFF_NAME && is_visual_studio(program);
    archive_list_for(&format, address_size, visual_studio)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;

    #[test]
    fn archives_are_chosen_by_format_and_address_size() {
        assert_eq!(archive_list_for("Executable and Linking Format (ELF)", 64, false), ["generic_clib_64"]);
        assert_eq!(archive_list_for("Executable and Linking Format (ELF)", 32, false), ["generic_clib"]);
        assert_eq!(archive_list_for(PE_NAME, 64, false), ["windows_vs12_64"]);
        assert_eq!(archive_list_for(PE_NAME, 32, false), ["windows_vs12_32"]);
        assert_eq!(archive_list_for(COFF_NAME, 32, true), ["windows_vs12_32"]);
        // a COFF object that Visual Studio did not build gets the generic archive
        assert_eq!(archive_list_for(COFF_NAME, 32, false), ["generic_clib"]);
        assert_eq!(archive_list_for(MACH_O_NAME, 64, false), ["mac_osx"]);
    }

    #[test]
    fn old_archive_names_are_remapped() {
        assert_eq!(remapped_archive_name("windows_VS9.gdt"), Some("windows_vs12_32.gdt"));
        assert_eq!(remapped_archive_name("generic_C_lib.gdt"), Some("generic_clib.gdt"));
        assert_eq!(remapped_archive_name("generic_clib.gdt"), None);
    }

    #[test]
    fn find_archive_file_matches_whole_path_elements_and_follows_remappings() {
        let dir = std::env::temp_dir().join(format!("archive_utility_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let clib = dir.join("generic_clib.gdt");
        std::fs::write(&clib, b"x").unwrap();
        let mut archives = BTreeMap::new();
        archives.insert("generic_clib.gdt".to_string(), clib.clone());

        assert_eq!(find_archive_file(&archives, "generic_clib"), Some(clib.clone()));
        assert_eq!(find_archive_file(&archives, "generic_clib.gdt"), Some(clib.clone()));
        // an old name resolves through the remapping
        assert_eq!(find_archive_file(&archives, "generic_C_lib"), Some(clib.clone()));
        // a partial path element does not match
        assert_eq!(find_archive_file(&archives, "clib"), None);
        // absolute names are refused
        assert_eq!(find_archive_file(&archives, "/generic_clib"), None);
        assert_eq!(find_archive_file(&archives, "C:/generic_clib"), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_distribution_holds_the_generic_archives() {
        let Some(dist) = require_ghidra_distribution("the_distribution_holds_the_generic_archives") else { return };
        let archives = ghidra_archives(&dist);
        assert!(archives.contains_key("generic_clib.gdt"));
        assert!(archives.contains_key("generic_clib_64.gdt"));
        assert!(find_archive_file(&archives, "generic_clib_64").is_some());
    }
}
