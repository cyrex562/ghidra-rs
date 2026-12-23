//! The Multi-Stream File container of a PDB (`ghidra.app.util.bin.format.pdb2.pdbreader.msf.Msf` and its
//! `Msf700` reading of the superblock, stream directory and stream pages), read whole into memory.
//!
//! # Rust shape
//!
//! Java reads pages on demand from a `RandomAccessFile` through `MsfStream` objects. A PDB is read once
//! and every stream the applier wants is wanted whole, so the container reads the file into one buffer
//! and [`MsfFile::stream`] gathers a stream's pages into a `Vec<u8>`.
//!
//! # Not ported
//!
//! The 2.00 container (`Msf200`) of PDBs written by Visual C++ 4 and earlier.

use crate::format::pdb2::pdbreader::pdb_exception::PdbException;

/// The 7.00 container's magic: `Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0`.
const MSF_700_MAGIC: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";

/// The stream size the directory gives a stream that does not exist (`MsfStream.NIL_STREAM_NUMBER` is the stream
/// number; this is the size, `-1` as unsigned).
const NIL_STREAM_SIZE: u32 = 0xffff_ffff;

/// A PDB's container: its streams, each the gathered bytes of the pages the directory lists.
#[derive(Debug, Clone, Default)]
pub struct MsfFile {
    streams: Vec<Vec<u8>>,
}

fn u32_at(data: &[u8], at: usize) -> Result<u32, PdbException> {
    data.get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| PdbException::new("PDB: MSF data ends before its structures do"))
}

impl MsfFile {
    /// Reads the container out of the bytes of a `.pdb` file.
    ///
    /// # Errors
    /// [`PdbException`] if the bytes are not a 7.00 container or its directory runs past the file.
    pub fn parse(data: &[u8]) -> Result<MsfFile, PdbException> {
        if data.len() < 56 || &data[..32] != MSF_700_MAGIC {
            return Err(PdbException::new("PDB: not a Multi-Stream File of version 7.00"));
        }
        let page_size = u32_at(data, 32)? as usize;
        let directory_size = u32_at(data, 44)? as usize;
        let block_map_page = u32_at(data, 52)? as usize;
        if page_size == 0 || !page_size.is_power_of_two() {
            return Err(PdbException::new(format!("PDB: invalid MSF page size {page_size}")));
        }
        let page = |number: usize| -> Result<&[u8], PdbException> {
            data.get(number * page_size..(number + 1) * page_size)
                .ok_or_else(|| PdbException::new(format!("PDB: MSF page {number} is past the end of the file")))
        };
        // the pages of the directory are listed in the pages that start at the block map page
        let directory_pages = directory_size.div_ceil(page_size);
        let list_pages = (directory_pages * 4).div_ceil(page_size);
        let mut listing = Vec::with_capacity(list_pages * page_size);
        for i in 0..list_pages {
            listing.extend_from_slice(page(block_map_page + i)?);
        }
        let mut directory = Vec::with_capacity(directory_pages * page_size);
        for i in 0..directory_pages {
            directory.extend_from_slice(page(u32_at(&listing, 4 * i)? as usize)?);
        }
        directory.truncate(directory_size);

        let stream_count = u32_at(&directory, 0)? as usize;
        let mut sizes = Vec::with_capacity(stream_count);
        for i in 0..stream_count {
            sizes.push(u32_at(&directory, 4 + 4 * i)?);
        }
        let mut at = 4 + 4 * stream_count;
        let mut streams = Vec::with_capacity(stream_count);
        for size in sizes {
            if size == NIL_STREAM_SIZE || size == 0 {
                streams.push(Vec::new());
                continue;
            }
            let pages = (size as usize).div_ceil(page_size);
            let mut bytes = Vec::with_capacity(pages * page_size);
            for i in 0..pages {
                bytes.extend_from_slice(page(u32_at(&directory, at + 4 * i)? as usize)?);
            }
            at += 4 * pages;
            bytes.truncate(size as usize);
            streams.push(bytes);
        }
        Ok(MsfFile { streams })
    }

    /// The bytes of stream `number`; empty for a stream that does not exist or is empty.
    pub fn stream(&self, number: usize) -> &[u8] {
        self.streams.get(number).map_or(&[], Vec::as_slice)
    }

    /// The number of streams the directory lists.
    pub fn number_of_streams(&self) -> usize {
        self.streams.len()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds a tiny 7.00 container with 512-byte pages holding the given streams.
    pub(crate) fn build_msf(streams: &[&[u8]]) -> Vec<u8> {
        let page = 512usize;
        // pages: 0 superblock, 1-2 free page maps, 3 block map, 4 directory, 5.. stream pages
        let mut pages: Vec<Vec<u8>> = vec![vec![0; page]; 5];
        let mut directory = Vec::new();
        directory.extend((streams.len() as u32).to_le_bytes());
        for s in streams {
            directory.extend((s.len() as u32).to_le_bytes());
        }
        for s in streams {
            for chunk in s.chunks(page) {
                let mut p = chunk.to_vec();
                p.resize(page, 0);
                directory.extend((pages.len() as u32).to_le_bytes());
                pages.push(p);
            }
        }
        assert!(directory.len() <= page);
        pages[4][..directory.len()].copy_from_slice(&directory);
        pages[3][..4].copy_from_slice(&4u32.to_le_bytes());
        let mut sb = Vec::new();
        sb.extend_from_slice(MSF_700_MAGIC);
        sb.extend((page as u32).to_le_bytes());
        sb.extend(1u32.to_le_bytes());
        sb.extend((pages.len() as u32).to_le_bytes());
        sb.extend((directory.len() as u32).to_le_bytes());
        sb.extend(0u32.to_le_bytes());
        sb.extend(3u32.to_le_bytes());
        pages[0][..sb.len()].copy_from_slice(&sb);
        pages.concat()
    }

    #[test]
    fn streams_are_gathered_from_their_pages() {
        let big: Vec<u8> = (0..1300u32).map(|i| i as u8).collect();
        let file = build_msf(&[b"", b"hello", &big]);
        let msf = MsfFile::parse(&file).unwrap();
        assert_eq!(msf.number_of_streams(), 3);
        assert!(msf.stream(0).is_empty());
        assert_eq!(msf.stream(1), b"hello");
        assert_eq!(msf.stream(2), big.as_slice());
        assert!(msf.stream(9).is_empty());
    }

    #[test]
    fn something_that_is_not_an_msf_is_refused() {
        assert!(MsfFile::parse(b"not a pdb at all, but long enough to hold a superblock header....").is_err());
        let mut file = build_msf(&[b"x"]);
        file.truncate(1000);
        assert!(MsfFile::parse(&file).is_err());
    }
}
