//! Opening a static library (a Unix `ar` archive, `.a`, or a Microsoft `.lib`) for the shell.
//!
//! Stock Ghidra opens such a file as a file system (`CoffArchiveFileSystem`, which lists every member of
//! the archive but the two linker members `/` and the long names table `//`) and its headless analyzer
//! imports each member as a program of its own when told to recurse (`-recursive`); without it the archive
//! itself has no load spec and the import fails. [`import_archive`] does the recursive import: it lists
//! the members as the file system does ([`archive_members`]: file names as `FileSystemIndexHelper` makes
//! them unique, members with a leading `.` or an invalid character skipped as `HeadlessAnalyzer` skips
//! them), then imports each member's bytes with the importer of its format (ELF, PE, Mach-O or COFF) and
//! analyzes it as asked. A member no importer accepts (the short import members of a Microsoft import
//! library, for one) is reported with its error and does not stop the others, as stock logs
//! "Import failed for file" and goes on.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::rc::Rc;

use ghidra_rs::app::util::bin::byte_array_provider::ByteArrayProvider;
use ghidra_rs::app::util::bin::byte_provider::ByteProvider;
use ghidra_rs::format::coff::archive::coff_archive_header::CoffArchiveHeader;
use ghidra_rs::util::task::DummyMonitor;

use crate::program_import::{
    import_coff_bytes, import_elf_bytes, import_macho_bytes, import_pe_bytes, AnalysisMode, ImportedProgram,
};

/// One member of a static library, as the archive's file system lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveMember {
    /// The member's path inside the archive: its name with `\` as `/` and, when an earlier member has the
    /// same name, a `[n]` suffix (`n` is the file system's file count when the member was stored).
    pub path: String,
    /// The last component of [`path`](Self::path): the name of the program the member imports as.
    pub name: String,
    /// Size of the member's contents in bytes.
    pub size: u64,
    /// Offset of the contents in the archive file.
    pub offset: u64,
}

/// The outcome of importing one member.
#[derive(Debug)]
pub struct ImportedArchiveMember {
    /// The member.
    pub member: ArchiveMember,
    /// The imported and analyzed program, or why the member could not be imported.
    pub program: Result<ImportedProgram, String>,
}

/// Whether `bytes` start with the archive magic `!<arch>\n` (`CoffArchiveFileSystemFactory.probeStartBytes`).
pub fn is_archive(bytes: &[u8]) -> bool {
    bytes.starts_with(ghidra_rs::format::coff::archive::coff_archive_constants::MAGIC_BYTES)
}

/// `FileSystemIndexHelper`'s bookkeeping for the members it stores: the file count (the root counts as
/// one, every stored file and every directory made for a path counts as one more) and the names taken in
/// each directory.
struct Index {
    count: u64,
    dirs: HashSet<String>,
    taken: HashMap<String, HashSet<String>>,
}

impl Index {
    fn new() -> Self {
        Self { count: 1, dirs: HashSet::new(), taken: HashMap::new() }
    }

    /// `storeFile(path, getFileCount(), false, ...)`: the member's path as stored (a repeated name gets
    /// `[fileNum]`), where `fileNum` is the file count before this member.
    fn store(&mut self, path: &str) -> String {
        let file_num = self.count;
        let parts: Vec<&str> = path.split('/').collect();
        // `lookupParent` creates the directories the path names (empty components are skipped).
        let mut dir = String::new();
        for part in &parts[..parts.len() - 1] {
            if part.is_empty() {
                continue;
            }
            let child = format!("{dir}/{part}");
            if self.dirs.insert(child.clone()) {
                self.count += 1;
                self.taken.entry(dir.clone()).or_default().insert((*part).to_string());
            }
            dir = child;
        }
        let last = parts[parts.len() - 1];
        let taken = self.taken.entry(dir.clone()).or_default();
        let unique = if taken.contains(last) { format!("{last}[{file_num}]") } else { last.to_string() };
        taken.insert(unique.clone());
        self.count += 1;
        format!("{dir}/{unique}")
    }
}

/// `LocalFileSystem.isValidNameCharacter`.
fn is_valid_name_character(c: char) -> bool {
    !((c < ' ') || "/\\'`\"*:<>?|".contains(c) || (c as u32) > 255)
}

/// The members of the archive `bytes` as stock's `CoffArchiveFileSystem` lists them and the headless
/// importer would import them, in archive order (stock lists its hash map, in no useful order).
///
/// # Errors
/// Errors when `bytes` is not an archive or its headers are malformed.
pub fn archive_members(bytes: &[u8]) -> Result<Vec<ArchiveMember>, String> {
    let provider: Rc<dyn ByteProvider> = Rc::new(ByteArrayProvider::new(bytes.to_vec()));
    let header = CoffArchiveHeader::read(provider, &DummyMonitor)
        .map_err(|e| format!("bad archive: {e}"))?
        .ok_or_else(|| "not an archive".to_string())?;
    let mut index = Index::new();
    let mut members = Vec::new();
    for camh in header.archive_member_headers() {
        if !camh.is_coff() {
            continue;
        }
        // "replace stupid windows backslashes."
        let name = camh.name().replace('\\', "/");
        let path = index.store(&name);
        let leaf = path.rsplit('/').next().unwrap_or_default().to_string();
        if leaf.starts_with('.') || !leaf.chars().all(is_valid_name_character) {
            continue;
        }
        members.push(ArchiveMember { path, name: leaf, size: camh.size() as u64, offset: camh.payload_offset() as u64 });
    }
    Ok(members)
}

/// The contents of `member` in the archive `bytes`.
///
/// # Errors
/// Errors when the member lies outside the archive.
pub fn member_bytes<'a>(bytes: &'a [u8], member: &ArchiveMember) -> Result<&'a [u8], String> {
    let end = member.offset.checked_add(member.size).filter(|e| *e <= bytes.len() as u64);
    match end {
        Some(end) => Ok(&bytes[member.offset as usize..end as usize]),
        None => Err(format!("member {} lies outside the archive", member.path)),
    }
}

/// Imports one member's bytes with the importer of its format, as `Loader` selection does: an ELF, a PE,
/// a Mach-O or, failing those, a COFF object.
fn import_member(
    contents: &[u8],
    name: &str,
    shown: &str,
    dist: &Path,
    analysis: AnalysisMode,
) -> Result<ImportedProgram, String> {
    let bytes = contents.to_vec();
    if contents.starts_with(b"\x7fELF") {
        import_elf_bytes(bytes, name, shown, dist, analysis)
    }
    else if contents.starts_with(b"MZ") {
        import_pe_bytes(bytes, name, shown, dist, analysis, None)
    }
    else if [[0xfe, 0xed, 0xfa, 0xce], [0xfe, 0xed, 0xfa, 0xcf], [0xce, 0xfa, 0xed, 0xfe], [0xcf, 0xfa, 0xed, 0xfe]]
        .iter()
        .any(|magic| contents.starts_with(magic))
    {
        import_macho_bytes(bytes, name, shown, dist, analysis)
    }
    else {
        import_coff_bytes(bytes, name, shown, dist, analysis)
    }
}

/// Imports every member of the static library at `path` as a program of its own and analyzes it as
/// `analysis` says (stock's headless `-import <archive> -recursive`).
///
/// # Errors
/// Errors when the file cannot be read or is not an archive; a member that cannot be imported is an `Err`
/// in its [`ImportedArchiveMember::program`].
pub fn import_archive(path: &Path, dist: &Path, analysis: AnalysisMode) -> Result<Vec<ImportedArchiveMember>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    import_archive_bytes(&bytes, &path.display().to_string(), dist, analysis)
}

/// [`import_archive`] on the archive's bytes; `shown` is how the archive is spelled in messages.
pub fn import_archive_bytes(
    bytes: &[u8],
    shown: &str,
    dist: &Path,
    analysis: AnalysisMode,
) -> Result<Vec<ImportedArchiveMember>, String> {
    if !is_archive(bytes) {
        return Err(format!("not an archive: {shown}"));
    }
    let members = archive_members(bytes).map_err(|e| format!("{shown}: {e}"))?;
    Ok(members
        .into_iter()
        .map(|member| {
            let program = member_bytes(bytes, &member)
                .and_then(|contents| import_member(contents, &member.name, &format!("{shown}|{}", member.path), dist, analysis));
            ImportedArchiveMember { member, program }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(s: &str, len: usize) -> Vec<u8> {
        let mut v = s.as_bytes().to_vec();
        v.resize(len, b' ');
        v
    }

    fn member(name: &str, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend(field(name, 16));
        v.extend(field("0", 12));
        v.extend(field("0", 6));
        v.extend(field("0", 6));
        v.extend(field("100644", 8));
        v.extend(field(&payload.len().to_string(), 10));
        v.extend(b"`\n");
        v.extend(payload);
        if payload.len() % 2 == 1 {
            v.push(b'\n');
        }
        v
    }

    fn archive(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut ar = b"!<arch>\n".to_vec();
        for (n, p) in members {
            ar.extend(member(n, p));
        }
        ar
    }

    fn paths(bytes: &[u8]) -> Vec<String> {
        archive_members(bytes).unwrap().into_iter().map(|m| m.path).collect()
    }

    #[test]
    fn the_symbol_table_and_the_long_names_member_are_not_files() {
        let ar = archive(&[("/", b"\0\0\0\0"), ("//", b"a_long_member_name.o/\n"), ("a.o/", b"AAAA"), ("/0", b"BB")]);
        let members = archive_members(&ar).unwrap();
        assert_eq!(members.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(), ["a.o", "a_long_member_name.o"]);
        assert_eq!(members[0].size, 4);
        assert_eq!(member_bytes(&ar, &members[0]).unwrap(), b"AAAA");
        assert_eq!(member_bytes(&ar, &members[1]).unwrap(), b"BB");
    }

    #[test]
    fn a_repeated_name_gets_the_file_count_as_a_suffix() {
        // the root counts as file 1: the repeats are stored as files 2 and 4
        let ar = archive(&[("x.o/", b"1"), ("x.o/", b"2"), ("y.o/", b"3"), ("x.o/", b"4")]);
        assert_eq!(paths(&ar), ["/x.o", "/x.o[2]", "/y.o", "/x.o[4]"]);
    }

    #[test]
    fn backslashes_make_directories_and_the_program_is_named_after_the_last_part() {
        let ar = archive(&[("sub\\a.o/", b"1"), ("sub/a.o/", b"2")]);
        let members = archive_members(&ar).unwrap();
        // the directory `sub` is file 2 and `a.o` file 3, so the second `a.o` is stored as file 3
        assert_eq!(members.iter().map(|m| m.path.as_str()).collect::<Vec<_>>(), ["/sub/a.o", "/sub/a.o[3]"]);
        assert_eq!(members[0].name, "a.o");
        assert_eq!(members[1].name, "a.o[3]");
    }

    #[test]
    fn members_the_headless_importer_skips_are_not_listed() {
        let ar = archive(&[(".hidden.o/", b"1"), ("bad:name.o/", b"2"), ("ok.o/", b"3")]);
        assert_eq!(paths(&ar), ["/ok.o"]);
    }

    #[test]
    fn not_an_archive_is_an_error() {
        assert!(!is_archive(b"\x7fELF"));
        assert!(is_archive(b"!<arch>\n"));
        assert!(archive_members(b"\x7fELF\0\0\0\0\0").is_err());
        let err = import_archive_bytes(b"\x7fELF", "x.a", Path::new("/nonexistent"), AnalysisMode::None).unwrap_err();
        assert_eq!(err, "not an archive: x.a");
    }

    #[test]
    fn a_member_no_importer_accepts_is_reported_without_stopping_the_others() {
        let ar = archive(&[("a.o/", b"not an object file at all"), ("b.o/", b"\x7fELF")]);
        let out = import_archive_bytes(&ar, "t.a", Path::new("/nonexistent"), AnalysisMode::None).unwrap();
        assert_eq!(out.len(), 2);
        assert!(out[0].program.as_ref().unwrap_err().contains("not a COFF file: t.a|/a.o"));
        assert!(out[1].program.as_ref().unwrap_err().contains("not an ELF file: t.a|/b.o"));
    }

    #[test]
    fn a_member_outside_the_archive_is_an_error() {
        let m = ArchiveMember { path: "/a.o".into(), name: "a.o".into(), size: 10, offset: 5 };
        assert!(member_bytes(b"short", &m).is_err());
    }
}
