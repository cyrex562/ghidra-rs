//! Port of `ghidra.app.util.opinion.MachoLoader`: a loader for Mach-O files.
//!
//! # Departures from the Java class
//!
//! * The loader's language choice is `QueryOpinionService.query(MACH_O_NAME, magic, compiler)`
//!   over the processors' `.opinion` files. That service is not wired to the `.opinion` XML yet,
//!   so [`MachoLoader::find_supported_load_specs`] answers from the same opinions' Mach-O
//!   constraints for the processors this port builds ([`MACHO_OPINIONS`]: x86, x86-64, AARCH64 and
//!   AARCH64 ilp32) and returns [`MachoLoadSpec`]s instead of the generic `LoadSpec`.
//! * Library loading and reexports (`AbstractLibrarySupportLoader`'s library search, `reexport`,
//!   `lookupLibraryInFs`, `createLibraryByteProvider`), Universal Binary (`FatHeader`) unwrapping
//!   and the prelink / fileset builders (`MachoPrelinkProgramBuilder`) are not ported; a Universal
//!   Binary or prelink image yields no load spec / a load error.
//! * `load` takes the individual `ImporterSettings` fields Java reads as parameters, as
//!   [`PeLoader::load`](crate::app::util::opinion::pe_loader::PeLoader::load) does.

use std::io;
use std::rc::Rc;
use std::sync::Arc;

use crate::app::util::bin::byte_provider::ByteProvider;
use crate::app::util::importer::message_log::MessageLog;
use crate::app::util::memory_block_utils;
use crate::app::util::opinion::macho_prelink_utils::{is_macho_fileset, is_macho_prelink};
use crate::app::util::opinion::macho_program_builder::MachoProgramBuilder;
use crate::app::seam_stubs::Option as LoaderOption;
use crate::format::golang::go_constants::GOLANG_CSPEC_NAME;
use crate::format::golang::rtti::go_rtti_mapper::has_golang_sections;
use crate::format::macho::cpu_types::get_magic_string;
use crate::format::macho::mach_constants::is_magic;
use crate::format::macho::mach_header::MachHeader;
use crate::program::model::listing::Program;
use crate::util::task::TaskMonitor;

/// `MachoLoader.MACH_O_NAME`: the name of the Mach-O loader (the `loader` of the opinions).
pub const MACH_O_NAME: &str = "Mac OS X Mach-O";

/// `MachoLoader.MIN_BYTE_LENGTH`.
const MIN_BYTE_LENGTH: u64 = 4;

/// `MachoLoader.REEXPORT_OPTION_NAME`.
pub const REEXPORT_OPTION_NAME: &str = "Perform Reexports";

/// One Mach-O constraint of a processor's `.opinion` file: the primary key
/// ([`get_magic_string`] of the header), the secondary key (the detected compiler, if the
/// constraint has one), the language id and the compiler spec id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachoOpinion {
    /// `constraint/@primary`.
    pub primary: &'static str,
    /// `constraint/@secondary` (`None` when the constraint has none).
    pub secondary: Option<&'static str>,
    /// The language id (`processor:endian:size:variant` of the constraint).
    pub language: &'static str,
    /// `compilerSpecID` of the enclosing `<constraint loader="Mac OS X Mach-O">`.
    pub compiler_spec: &'static str,
}

/// The Mach-O constraints of `x86.opinion` and `AARCH64.opinion`.
pub const MACHO_OPINIONS: &[MachoOpinion] = &[
    MachoOpinion { primary: "7", secondary: None, language: "x86:LE:32:default", compiler_spec: "gcc" },
    MachoOpinion { primary: "16777223", secondary: None, language: "x86:LE:64:default", compiler_spec: "gcc" },
    MachoOpinion {
        primary: "16777228",
        secondary: None,
        language: "AARCH64:LE:64:AppleSilicon",
        compiler_spec: "default",
    },
    MachoOpinion {
        primary: "33554444",
        secondary: None,
        language: "AARCH64:LE:32:ilp32",
        compiler_spec: "default",
    },
    MachoOpinion {
        primary: "16777228",
        secondary: Some("golang"),
        language: "AARCH64:LE:64:AppleSilicon",
        compiler_spec: "golang",
    },
];

/// What `findSupportedLoadSpecs` answers for a Mach-O: the image base and the language and
/// compiler spec the opinions choose (Java's `LoadSpec` over a `QueryResult`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachoLoadSpec {
    /// The Mach-O's image base (`MachHeader.getImageBase`).
    pub image_base: i64,
    /// The language id, e.g. `x86:LE:64:default`.
    pub language: &'static str,
    /// The compiler spec id, e.g. `gcc`.
    pub compiler_spec: &'static str,
}

/// A loader for Mach-O files.
#[derive(Debug, Default, Clone, Copy)]
pub struct MachoLoader;

impl MachoLoader {
    /// A Mach-O loader.
    pub fn new() -> Self {
        MachoLoader
    }

    /// `MachoLoader.getName()`.
    pub fn get_name(&self) -> &'static str {
        MACH_O_NAME
    }

    /// `MachoLoader.findSupportedLoadSpecs(ByteProvider)`: a spec for every opinion matching the
    /// Mach-O's CPU type (and detected compiler). A Mach-O no opinion matches gets none here;
    /// Java adds a language-less, preferred spec for it, which this port cannot import.
    ///
    /// # Errors
    /// Java's `IOException` out of reading the provider.
    pub fn find_supported_load_specs(&self, provider: Rc<dyn ByteProvider>) -> io::Result<Vec<MachoLoadSpec>> {
        let mut load_specs = Vec::new();

        // Efficient check to fail fast
        if provider.length() < MIN_BYTE_LENGTH {
            return Ok(load_specs);
        }

        let magic_bytes = provider.read_bytes(0, 4)?;
        let magic = u32::from_le_bytes([magic_bytes[0], magic_bytes[1], magic_bytes[2], magic_bytes[3]]);
        if !is_magic(magic) {
            return Ok(load_specs);
        }
        // not a problem when the header does not parse, just don't add it
        let Ok(mut mach_header) = MachHeader::new(Rc::clone(&provider)) else { return Ok(load_specs) };
        let magic = get_magic_string(mach_header.get_cpu_type(), mach_header.get_cpu_sub_type());
        let compiler = Self::detect_compiler_name(&mut mach_header);
        for opinion in MACHO_OPINIONS {
            if opinion.primary == magic && (opinion.secondary.is_none() || opinion.secondary == compiler) {
                load_specs.push(MachoLoadSpec {
                    image_base: mach_header.get_image_base(),
                    language: opinion.language,
                    compiler_spec: opinion.compiler_spec,
                });
            }
        }
        // a more specific (compiler) opinion hides the general one for the same language
        if load_specs.iter().any(|s| s.compiler_spec == GOLANG_CSPEC_NAME) {
            load_specs.retain(|s| s.compiler_spec == GOLANG_CSPEC_NAME);
        }
        Ok(load_specs)
    }

    /// `MachoLoader.load(Program, ImporterSettings)`: the individual `ImporterSettings` fields Java
    /// reads are explicit parameters.
    ///
    /// # Errors
    /// Java's `IOException`: a prelink or fileset image (not supported), or whatever building the
    /// program fails with.
    pub fn load(
        &self,
        provider: Rc<dyn ByteProvider>,
        program: &Arc<dyn Program>,
        _options: &[Box<dyn LoaderOption>],
        log: &Arc<MessageLog>,
        monitor: &dyn TaskMonitor,
    ) -> io::Result<()> {
        if monitor.is_cancelled() {
            return Ok(());
        }
        let program: &dyn Program = program.as_ref();
        if let Some(db) = program.as_program_db() {
            db.set_executable_format(MACH_O_NAME);
        }

        let file_bytes = memory_block_utils::create_file_bytes(program, provider.as_ref(), monitor)
            .map_err(|e| io::Error::other(e.to_string()))?;

        // A Mach-O file may contain PRELINK information. If so, Java uses a special program
        // builder that knows how to deal with it.
        if is_macho_prelink(provider.as_ref()) || is_macho_fileset(provider.as_ref()) {
            return Err(io::Error::other("Mach-O prelink and fileset images are not supported"));
        }
        MachoProgramBuilder::build_program(program, provider, file_bytes, log, monitor)
    }

    /// `MachoLoader.detectCompilerName(MachHeader)`: a more specific compiler, if one can be
    /// detected from the Mach-O's section names.
    fn detect_compiler_name(mach_header: &mut MachHeader) -> Option<&'static str> {
        let segments = mach_header.parse_segments().ok()?;
        let section_names: Vec<String> =
            segments.iter().flat_map(|seg| seg.get_sections().iter().map(|s| s.get_section_name().to_owned())).collect();
        has_golang_sections(&section_names).then_some(GOLANG_CSPEC_NAME)
    }
}

#[cfg(test)]
mod tests;
