//! Access to the bytes of a binary image (`loadimage.hh` / `loadimage.cc`).
//!
//! [`LoadImage`] is the abstraction the decompiler uses over the many executable formats: given
//! an address range it returns the bytes that would be in memory once the executable is loaded.
//! In the Ghidra client setting the implementation (task D4) asks the program database; the only
//! implementation here is [`RawLoadImage`], a flat binary read from a file.
//!
//! # Shape
//!
//! `LoadImage` is a trait: implementations are supplied by the embedding program (a program
//! database, a raw file, a test fixture) - a real extension point. The C++ stateful symbol and
//! section cursors (`openSymbols`/`getNextSymbol`/`closeSymbols`, `openSectionInfo`/
//! `getNextSection`/`closeSectionInfo`) become iterator-returning methods. Their defaults are
//! empty, as in C++. `loadFill` takes `&self` as the C++ loader is reached through a `const`
//! architecture; [`RawLoadImage`] keeps its file behind a mutex for that.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::Mutex;

use thiserror::Error;

use super::address::{Address, RangeList};
use super::error::{CoreError, CoreResult};
use super::space::AddrSpace;

/// Indicates data was not available (`DataUnavailError`): a request for load image data could
/// not be met, usually because the range is not in the image.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct DataUnavailError(pub String);

impl From<DataUnavailError> for CoreError {
    fn from(e: DataUnavailError) -> Self {
        CoreError::LowLevel(e.0)
    }
}

/// A record indicating a function symbol: its address and name (`LoadImageFunc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadImageFunc {
    /// Start of function.
    pub address: Address,
    /// Name of function.
    pub name: String,
}

/// Boolean properties a section might have ([`LoadImageSection::flags`]).
pub mod section_flags {
    /// Not allocated in memory (debug info).
    pub const UNALLOC: u32 = 1;
    /// Uninitialized section.
    pub const NOLOAD: u32 = 2;
    /// Code only.
    pub const CODE: u32 = 4;
    /// Data only.
    pub const DATA: u32 = 8;
    /// Read only section.
    pub const READONLY: u32 = 16;
}

/// A record describing a section of bytes in the executable (`LoadImageSection`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadImageSection {
    /// Starting address of the section.
    pub address: Address,
    /// Number of bytes in the section.
    pub size: u64,
    /// Properties of the section, from [`section_flags`].
    pub flags: u32,
}

/// An interface into a particular binary executable image (`LoadImage`).
///
/// The bytes of the executable are accessed by the addresses where they would be loaded into
/// RAM. Properties other than the main data and instructions are not supposed to be queried
/// repeatedly: they are read once during initialization to populate the decompiler database.
pub trait LoadImage {
    /// The name of the load image, usually a file name (`getFileName`).
    fn file_name(&self) -> &str;

    /// Retrieve the bytes stored at `addr` when the executable is loaded into RAM, filling all
    /// of `buf` (`loadFill`).
    ///
    /// # Errors
    /// [`DataUnavailError`] if the range does not exist in the image or cannot be retrieved.
    fn load_fill(&self, buf: &mut [u8], addr: &Address) -> Result<(), DataUnavailError>;

    /// Get a string identifying the architecture the image runs on (`getArchType`). The format
    /// is up to the implementation but generally indicates operating system and processor.
    fn arch_type(&self) -> String;

    /// Apply a global offset to every load address of the image (`adjustVma`): the offset is
    /// added to the stored or default address of any byte queried. Most formats record their
    /// true load addresses, so this is mostly for raw binaries, whose first byte is otherwise
    /// at offset 0.
    fn adjust_vma(&mut self, adjust: i64);

    /// The function symbols of the image (`openSymbols`, `getNextSymbol`, `closeSymbols`).
    /// None by default.
    fn symbols(&self) -> Box<dyn Iterator<Item = LoadImageFunc> + '_> {
        Box::new(std::iter::empty())
    }

    /// The sections of bytes mapped by the image (`openSectionInfo`, `getNextSection`,
    /// `closeSectionInfo`). None by default.
    fn sections(&self) -> Box<dyn Iterator<Item = LoadImageSection> + '_> {
        Box::new(std::iter::empty())
    }

    /// Add every address range known to be read-only to `list` (`getReadonly`). Meant to be
    /// called once. Nothing is added by default.
    fn get_readonly(&self, _list: &mut RangeList) {}

    /// Allocate a buffer of `size` bytes and fill it from the image at `addr` (`load`).
    fn load(&self, size: usize, addr: &Address) -> Result<Vec<u8>, DataUnavailError> {
        let mut buf = vec![0u8; size];
        self.load_fill(&mut buf, addr)?;
        Ok(buf)
    }
}

/// A simple raw binary load image (`RawLoadImage`).
///
/// Bytes are read directly from a file. The address of each byte is determined by one value, the
/// *vma*, the address of the first byte of the file. There are no symbols or sections.
#[derive(Debug)]
pub struct RawLoadImage {
    filename: String,
    vma: u64,
    file: Mutex<Option<File>>,
    filesize: u64,
    space: Option<AddrSpace>,
}

impl RawLoadImage {
    /// A raw image of the named file, not yet opened (`RawLoadImage(f)`).
    pub fn new(filename: impl Into<String>) -> RawLoadImage {
        RawLoadImage {
            filename: filename.into(),
            vma: 0,
            file: Mutex::new(None),
            filesize: 0,
            space: None,
        }
    }

    /// Attach the image to the address space its bytes are mapped to (`attachToSpace`). The
    /// space supplies the word size for [`LoadImage::adjust_vma`] and the notation of error
    /// messages.
    pub fn attach_to_space(&mut self, space: &AddrSpace) {
        self.space = Some(space.clone());
    }

    /// Open the file for reading and recover its size (`open`).
    ///
    /// # Errors
    /// If the image is already open or the file cannot be opened.
    pub fn open(&mut self) -> CoreResult<()> {
        let slot = self.file.get_mut().map_err(|_| CoreError::low("loadimage lock poisoned"))?;
        if slot.is_some() {
            return Err(CoreError::low("loadimage is already open"));
        }
        let file = File::open(&self.filename).map_err(|_| {
            CoreError::low(format!("Unable to open raw image file: {}", self.filename))
        })?;
        self.filesize = file
            .metadata()
            .map_err(|_| CoreError::low(format!("Unable to open raw image file: {}", self.filename)))?
            .len();
        *slot = Some(file);
        Ok(())
    }

    /// The address of the first byte of the file.
    pub fn vma(&self) -> u64 {
        self.vma
    }

    /// The total number of bytes in the file (valid once opened).
    pub fn file_size(&self) -> u64 {
        self.filesize
    }

    fn unavailable(&self, size: usize, addr: &Address) -> DataUnavailError {
        let mut msg = format!("Unable to load {size} bytes at ");
        if let Some(spc) = &self.space {
            msg.push(spc.shortcut());
            // The offset prints in the space's own notation (word addressed spaces divide).
            let _ = spc.print_raw_local(&mut msg, addr.offset);
        } else {
            msg.push_str(&format!("0x{:x}", addr.offset));
        }
        DataUnavailError(msg)
    }
}

impl LoadImage for RawLoadImage {
    fn file_name(&self) -> &str {
        &self.filename
    }

    fn load_fill(&self, buf: &mut [u8], addr: &Address) -> Result<(), DataUnavailError> {
        let mut guard = self
            .file
            .lock()
            .map_err(|_| DataUnavailError("loadimage lock poisoned".to_string()))?;
        let mut curaddr = addr.offset.wrapping_sub(self.vma); // relative offset of first byte
        let mut offset = 0usize;
        let mut size = buf.len();
        while size > 0 {
            if curaddr >= self.filesize {
                if offset == 0 {
                    // Initial address not within file
                    break;
                }
                buf[offset..].fill(0); // Fill out the rest of the buffer with 0
                return Ok(());
            }
            let mut readsize = size as u64;
            if curaddr + readsize > self.filesize {
                readsize = self.filesize - curaddr; // Adjust to biggest possible read
            }
            let file = guard.as_mut().ok_or_else(|| self.unavailable(size, addr))?;
            file.seek(SeekFrom::Start(curaddr))
                .and_then(|_| file.read_exact(&mut buf[offset..offset + readsize as usize]))
                .map_err(|_| self.unavailable(size, addr))?;
            offset += readsize as usize;
            size -= readsize as usize;
            curaddr += readsize;
        }
        if size > 0 {
            return Err(self.unavailable(size, addr));
        }
        Ok(())
    }

    fn arch_type(&self) -> String {
        "unknown".to_string()
    }

    fn adjust_vma(&mut self, adjust: i64) {
        let word_size = self.space.as_ref().map_or(1, |s| s.word_size());
        let adjust = AddrSpace::address_to_byte_int(adjust, word_size);
        self.vma = self.vma.wrapping_add(adjust as u64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompiler::core::space::{space_flags, SpaceId};
    use std::io::Write;

    const RAM: SpaceId = SpaceId(2);

    fn ram_space(word_size: u32) -> AddrSpace {
        AddrSpace::processor("ram", false, 4, word_size, RAM, space_flags::HAS_PHYSICAL, 1, 1)
    }

    fn ram(off: u64) -> Address {
        Address::new(RAM, off)
    }

    /// A fixture image: `bytes` at address `base`.
    struct MemImage {
        base: u64,
        bytes: Vec<u8>,
    }

    impl LoadImage for MemImage {
        fn file_name(&self) -> &str {
            "mem"
        }
        fn load_fill(&self, buf: &mut [u8], addr: &Address) -> Result<(), DataUnavailError> {
            let start = addr.offset.wrapping_sub(self.base);
            let end = start.checked_add(buf.len() as u64);
            match end {
                Some(end) if end <= self.bytes.len() as u64 => {
                    buf.copy_from_slice(&self.bytes[start as usize..end as usize]);
                    Ok(())
                }
                _ => Err(DataUnavailError(format!("no data at 0x{:x}", addr.offset))),
            }
        }
        fn arch_type(&self) -> String {
            "test:LE:32".to_string()
        }
        fn adjust_vma(&mut self, adjust: i64) {
            self.base = self.base.wrapping_add(adjust as u64);
        }
    }

    #[test]
    fn trait_defaults_are_empty() {
        let img = MemImage { base: 0x1000, bytes: vec![1, 2, 3, 4] };
        assert_eq!(img.symbols().count(), 0);
        assert_eq!(img.sections().count(), 0);
        let mut ro = RangeList::new();
        img.get_readonly(&mut ro);
        assert!(ro.is_empty());
        assert_eq!(img.arch_type(), "test:LE:32");
        assert_eq!(img.file_name(), "mem");
    }

    #[test]
    fn load_allocates_and_fills() {
        let mut img = MemImage { base: 0x1000, bytes: (0u8..16).collect() };
        assert_eq!(img.load(4, &ram(0x1004)).unwrap(), vec![4, 5, 6, 7]);
        assert_eq!(img.load(0, &ram(0x1000)).unwrap(), Vec::<u8>::new());
        assert!(img.load(4, &ram(0x100e)).is_err());
        assert!(img.load(1, &ram(0xfff)).is_err());
        img.adjust_vma(0x10);
        assert_eq!(img.load(2, &ram(0x1010)).unwrap(), vec![0, 1]);
        let e: CoreError = img.load(1, &ram(0)).unwrap_err().into();
        assert!(e.to_string().starts_with("no data"));
    }

    fn write_temp(bytes: &[u8]) -> tempfile::NamedTempFile {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(bytes).unwrap();
        f.flush().unwrap();
        f
    }

    #[test]
    fn raw_image_reads_zero_fills_and_fails() {
        let data: Vec<u8> = (1u8..=10).collect();
        let f = write_temp(&data);
        let mut img = RawLoadImage::new(f.path().to_str().unwrap());
        img.attach_to_space(&ram_space(1));
        img.open().unwrap();
        assert_eq!(img.file_size(), 10);
        assert_eq!(img.arch_type(), "unknown");
        assert_eq!(img.file_name(), f.path().to_str().unwrap());

        assert_eq!(img.load(4, &ram(0)).unwrap(), vec![1, 2, 3, 4]);
        assert_eq!(img.load(10, &ram(0)).unwrap(), data);
        assert_eq!(img.load(2, &ram(8)).unwrap(), vec![9, 10]);
        // a read that runs past the end is zero filled
        assert_eq!(img.load(5, &ram(8)).unwrap(), vec![9, 10, 0, 0, 0]);
        // but starting outside the file is an error
        let err = img.load(1, &ram(10)).unwrap_err();
        assert_eq!(err.0, "Unable to load 1 bytes at  0x0000000a");
        let err = img.load(4, &ram(0x100)).unwrap_err();
        assert_eq!(err.0, "Unable to load 4 bytes at  0x00000100");
        // zero-length reads always succeed
        assert!(img.load(0, &ram(0x100)).unwrap().is_empty());
    }

    #[test]
    fn raw_image_adjust_vma() {
        let data: Vec<u8> = (1u8..=8).collect();
        let f = write_temp(&data);
        let mut img = RawLoadImage::new(f.path().to_str().unwrap());
        img.attach_to_space(&ram_space(1));
        img.open().unwrap();
        img.adjust_vma(0x1000);
        assert_eq!(img.vma(), 0x1000);
        assert_eq!(img.load(2, &ram(0x1002)).unwrap(), vec![3, 4]);
        assert!(img.load(2, &ram(2)).is_err());
        img.adjust_vma(-0x1000);
        assert_eq!(img.load(2, &ram(2)).unwrap(), vec![3, 4]);

        // a word addressed space scales the adjustment into bytes
        let mut img2 = RawLoadImage::new(f.path().to_str().unwrap());
        img2.attach_to_space(&ram_space(2));
        img2.open().unwrap();
        img2.adjust_vma(0x10);
        assert_eq!(img2.vma(), 0x20);
    }

    #[test]
    fn raw_image_open_errors() {
        let f = write_temp(&[1, 2, 3]);
        let mut img = RawLoadImage::new(f.path().to_str().unwrap());
        img.open().unwrap();
        assert_eq!(img.open().unwrap_err().to_string(), "loadimage is already open");

        let mut missing = RawLoadImage::new("/definitely/not/here.bin");
        assert_eq!(
            missing.open().unwrap_err().to_string(),
            "Unable to open raw image file: /definitely/not/here.bin"
        );
        // reading an unopened image fails cleanly
        let unopened = RawLoadImage::new("x");
        assert!(unopened.load(1, &ram(0)).is_err());
    }

    #[test]
    fn section_flag_values() {
        use section_flags::*;
        assert_eq!([UNALLOC, NOLOAD, CODE, DATA, READONLY], [1, 2, 4, 8, 16]);
        let sec = LoadImageSection { address: ram(0x400), size: 0x100, flags: CODE | READONLY };
        assert_eq!(sec.flags, 20);
        let func = LoadImageFunc { address: ram(0x400), name: "main".to_string() };
        assert_eq!(func.name, "main");
    }
}
