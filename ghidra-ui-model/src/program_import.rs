//! Opening a real ELF for the shell (`ghidra-qt --open`): ELF → language from
//! a compiled `.sla` of a local Ghidra distribution (user ruling 2026-10-02:
//! the dist `.sla` files may back tests and the dev app until the Rust sleigh
//! compiler produces them) → `ProgramDB` via the ported `ElfLoader` → a
//! memory snapshot for the listing.

use std::path::{Path, PathBuf};

use crate::code_unit_listing::{BlockHeader, InstructionSnapshot, OperandRef};
use crate::listing::MemoryBlockSnapshot;
use ghidra_rs::program::database::program_db::ProgramDB;
use std::sync::Arc;
use ghidra_rs::program::model::mem::memory_block_type::MemoryBlockType;

/// What the shell shows of an imported program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedProgram {
    /// File name.
    pub name: String,
    /// Language id, e.g. `x86:LE:64:default`.
    pub language: String,
    /// Address size in bits.
    pub address_bits: u32,
    /// Loaded-memory blocks for the listing.
    pub blocks: Vec<MemoryBlockSnapshot>,
    /// Block names in address order (Program Tree).
    pub block_names: Vec<String>,
    /// Each named block's start, parallel to `block_names`.
    pub block_starts: Vec<u64>,
    /// The symbol table in loaded memory, address order (Symbols pane).
    pub symbols: Vec<ImportedSymbol>,
    /// Each loaded block's `//` start header.
    pub block_headers: Vec<BlockHeader>,
    /// Decoded instructions (empty until the disassembler runs).
    pub instructions: Vec<crate::code_unit_listing::InstructionSnapshot>,
    /// Labels of referenced addresses without a symbol (SymbolManager's
    /// dynamic symbols: `LAB_`, `SUB_`, `DAT_`, `PTR_`...).
    pub dynamic_labels: Vec<crate::code_unit_listing::LabelSnapshot>,
    /// The open program behind this snapshot, for edits (none for fixtures).
    pub live: Option<LiveProgram>,
    /// The names of the analysis tasks the import ran, sorted (empty without
    /// analysis).
    pub analysis_tasks: Vec<String>,
    /// Wall-clock milliseconds each analysis task took in the import's run (the manager's
    /// per-task timing, `AutoAnalysisManager::get_task_time`), in `analysis_tasks` order.
    pub analysis_task_millis: Vec<(String, i64)>,
}

/// The open program an [`ImportedProgram`] was taken from. Equal only to
/// itself (the same program).
#[derive(Clone)]
pub struct LiveProgram(Arc<ProgramDB>);

impl LiveProgram {
    /// Wraps an open program.
    pub fn new(program: Arc<ProgramDB>) -> Self {
        Self(program)
    }

    /// The program.
    pub fn program(&self) -> &Arc<ProgramDB> {
        &self.0
    }
}

impl PartialEq for LiveProgram {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for LiveProgram {}

impl std::fmt::Debug for LiveProgram {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("LiveProgram").finish_non_exhaustive()
    }
}

/// The code units (instructions and defined data) starting in `start..=end`,
/// in address order.
pub fn instructions_in(
    program: &Arc<ProgramDB>,
    start: &ghidra_rs::program::model::address::Address,
    end: &ghidra_rs::program::model::address::Address,
) -> Vec<InstructionSnapshot> {
    use ghidra_rs::program::model::symbol::reference::Reference;
    // instructions and defined data (C5), in address order
    let mut summaries = program.instruction_summaries(start, end);
    summaries.extend(program.data_summaries(start, end));
    summaries.sort_by(|a, b| a.address.cmp(&b.address));
    let references: Vec<Vec<OperandRef>> = {
        let refs = program.get_reference_store();
        let refs = refs.read().unwrap_or_else(std::sync::PoisonError::into_inner);
        summaries
            .iter()
            .map(|u| {
                (0..u.operands.len() as i32)
                    .filter_map(|op| refs.primary_reference_from(&u.address, op))
                    .filter(|r| r.is_memory_reference())
                    .map(|r| OperandRef { op_index: r.operand_index(), to: r.to_address().offset() as u64 })
                    .collect()
            })
            .collect()
    };
    // CodeUnitFormat text (symbols, dynamic labels) where an operand has a
    // reference; plain text otherwise. No store lock is held here.
    summaries
        .into_iter()
        .zip(references)
        .map(|(u, references)| {
            let (operands, parts) = match references.is_empty() {
                true => (u.operand_text, u.operands),
                false => match program.operand_display(&u.address) {
                    Some(d) => (d.operand_field, d.operands),
                    None => (u.operand_text, u.operands),
                },
            };
            InstructionSnapshot {
                operand_starts: crate::code_unit_listing::operand_starts(&operands, &parts),
                references,
                start: u.address.offset() as u64,
                len: u32::try_from(u.length).unwrap_or(u32::MAX),
                mnemonic: u.mnemonic,
                operands,
            }
        })
        .collect()
}

/// The dynamic labels (Java `SymbolManager.getPrimarySymbol` on a referenced
/// address with no symbol) over the program's loaded memory.
pub fn dynamic_labels(program: &Arc<ProgramDB>) -> Vec<crate::code_unit_listing::LabelSnapshot> {
    use ghidra_rs::program::model::listing::Program;
    let Some(memory) = Program::get_memory(program.as_ref()) else { return Vec::new() };
    let ranges: Vec<_> = memory
        .get_block_handles()
        .iter()
        .filter_map(|h| h.read().ok().map(|b| (b.get_start(), b.get_end())))
        .filter(|(start, _)| start.space().is_loaded_memory_space())
        .collect();
    drop(memory);
    let targets: Vec<_> = {
        let refs = program.get_reference_store();
        let refs = refs.read().unwrap_or_else(std::sync::PoisonError::into_inner);
        ranges.iter().flat_map(|(start, end)| refs.destination_addresses(start, end).cloned().collect::<Vec<_>>()).collect()
    };
    dynamic_labels_of(program, targets)
}

/// The dynamic labels of those `targets` that are referenced and unnamed.
pub fn dynamic_labels_of(
    program: &Arc<ProgramDB>,
    targets: Vec<ghidra_rs::program::model::address::Address>,
) -> Vec<crate::code_unit_listing::LabelSnapshot> {
    use ghidra_rs::program::model::symbol::SymbolTable;
    let table = program.get_symbol_table();
    let table = table.read().unwrap_or_else(std::sync::PoisonError::into_inner);
    targets
        .into_iter()
        .filter_map(|a| {
            let s = table.get_primary_symbol(&a).ok().flatten()?;
            s.is_dynamic().then(|| crate::code_unit_listing::LabelSnapshot {
                address: a.offset() as u64,
                name: s.get_name().to_owned(),
                primary: true,
                id: 0,
            })
        })
        .collect()
}

/// Every instruction in the program's loaded memory, in address order.
pub fn snapshot_instructions(program: &Arc<ProgramDB>) -> Vec<InstructionSnapshot> {
    use ghidra_rs::program::model::listing::Program;
    let Some(memory) = Program::get_memory(program.as_ref()) else { return Vec::new() };
    let mut instructions: Vec<InstructionSnapshot> = memory
        .get_block_handles()
        .iter()
        .filter_map(|h| h.read().ok().map(|b| (b.get_start(), b.get_end())))
        .filter(|(start, _)| start.space().is_loaded_memory_space())
        .flat_map(|(start, end)| instructions_in(program, &start, &end))
        .collect();
    instructions.sort_by_key(|i| i.start);
    instructions
}

/// One symbol as the Symbols pane shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedSymbol {
    /// Name.
    pub name: String,
    /// Address offset.
    pub address: u64,
    /// Symbol type ("Label", "Function", ...).
    pub kind: String,
    /// Source ("Imported", "Analysis", ...).
    pub source: String,
    /// The address's primary symbol.
    pub primary: bool,
    /// The symbol's id in the program (0 for fixtures).
    pub id: i64,
}

/// The Ghidra distribution whose compiled languages back imports:
/// `$GHIDRA_RS_GHIDRA_DIST`, else the newest `tools/ghidra-dist/ghidra_*_PUBLIC`
/// (fetched by `scripts/fixtures/setup_ghidra.sh`); see
/// [`ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::ghidra_distribution`].
pub fn default_ghidra_dist() -> Option<PathBuf> {
    ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::ghidra_distribution()
}

/// The Source column text (Java `SourceType.getDisplayString`).
fn source_display(source: ghidra_rs::program::model::symbol::SourceType) -> String {
    source.display_string().to_owned()
}

/// (processor dir, .sla file, language id) for an ELF's class
/// (`EI_CLASS`: 1 = 32-bit, 2 = 64-bit), data encoding (`EI_DATA`: 1 = LE,
/// 2 = BE), `e_machine` and `e_flags` (ARM's `EF_ARM_BE8` bit selects the little-endian
/// instruction variant, as `ARM.opinion`'s secondary attribute does).
fn language_for(
    class: u8,
    data: u8,
    machine: u16,
    flags: u32,
) -> Result<(&'static str, &'static str, &'static str), String> {
    /// `EF_ARM_BE8`.
    const EF_ARM_BE8: u32 = 0x0080_0000;
    match (machine, class, data) {
        // ARM.opinion: ELF primary 40, size 32, variant v8, the default compiler spec
        (40, 1, 1) => Ok(("ARM", "ARM8_le.sla", "ARM:LE:32:v8")),
        (40, 1, 2) if flags & EF_ARM_BE8 != 0 => Ok(("ARM", "ARM8_le.sla", "ARM:LEBE:32:v8LEInstruction")),
        (40, 1, 2) => Ok(("ARM", "ARM8_be.sla", "ARM:BE:32:v8")),
        (62, 2, 1) => Ok(("x86", "x86-64.sla", "x86:LE:64:default")),
        (62, 1, _) => Err("unsupported ELF: 32-bit x86-64 (x32)".into()),
        (183, 2, 1) => Ok(("AARCH64", "AARCH64.sla", "AARCH64:LE:64:v8A")),
        (183, 2, 2) => Ok(("AARCH64", "AARCH64BE.sla", "AARCH64:BE:64:v8A")),
        (m @ (40 | 62 | 183), c, d) => Err(format!("unsupported ELF machine {m} (class {c}, data encoding {d})")),
        (m, _, _) => Err(format!("unsupported ELF machine {m}")),
    }
}

/// The entry points Ghidra's EntryPointAnalyzer disassembles: those inside an
/// executable block (`[start, end]` ranges), or all when no block is executable.
fn executable_entries(entries: &[u64], exec: &[(u64, u64)]) -> Vec<u64> {
    entries.iter().copied().filter(|&a| exec.is_empty() || exec.iter().any(|&(lo, hi)| lo <= a && a <= hi)).collect()
}

/// The compiler spec an ELF import uses among the language's: `gcc`, else `default` (what Ghidra's
/// ELF opinions pick for the languages imported here), else the first listed.
fn elf_compiler_spec(
    ids: &[ghidra_rs::program::model::lang::CompilerSpecID],
) -> ghidra_rs::program::model::lang::CompilerSpecID {
    ["gcc", "default"]
        .iter()
        .find_map(|want| ids.iter().find(|id| id.get_id_as_string() == *want))
        .or(ids.first())
        .cloned()
        .unwrap_or_else(|| ghidra_rs::program::model::lang::CompilerSpecID::new(Some("default")))
}

/// Whether an import runs auto-analysis after the load and the initial disassembly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AnalysisMode {
    /// Load and disassemble from the entry points only.
    #[default]
    None,
    /// Then run the default analyzers (`default_analyzers`) to completion.
    Default,
}

/// Imports the ELF at `path` using the compiled languages under `dist`, then analyzes it as
/// `analysis` says.
pub fn import_elf(path: &Path, dist: &Path, analysis: AnalysisMode) -> Result<ImportedProgram, String> {
    use ghidra_rs::app::seam_stubs::{new_string, Option as LoaderOption};
    use ghidra_rs::app::util::bin::byte_array_provider::ByteArrayProvider;
    use ghidra_rs::app::util::bin::byte_provider::ByteProvider;
    use ghidra_rs::app::util::importer::message_log::MessageLog;
    use ghidra_rs::app::util::opinion::elf_loader::ElfLoader;
    use ghidra_rs::app::util::opinion::elf_loader_options_factory::{
        IMAGE32_BASE_DEFAULT, IMAGE64_BASE_DEFAULT, IMAGE_BASE_OPTION_NAME,
    };
    use ghidra_rs::format::elf::elf_header::ElfHeader;
    use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::SleighLanguageProvider;
    use ghidra_rs::program::model::lang::LanguageID;
    use ghidra_rs::program::util::default_language_service::DefaultLanguageService;
    use ghidra_rs::program::model::listing::Program;
    use ghidra_rs::util::task::DummyMonitor;
    use std::rc::Rc;

    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if bytes.len() < 20 || bytes[..4] != *b"\x7fELF" {
        return Err(format!("not an ELF file: {}", path.display()));
    }
    let machine = if bytes[5] == 2 { u16::from_be_bytes([bytes[18], bytes[19]]) } else { u16::from_le_bytes([bytes[18], bytes[19]]) };
    // e_flags: after e_entry/e_phoff/e_shoff, at 36 (ELF32) or 48 (ELF64)
    let flags_at = if bytes[4] == 2 { 48 } else { 36 };
    let flags = bytes.get(flags_at..flags_at + 4).map_or(0, |f| {
        let raw = [f[0], f[1], f[2], f[3]];
        if bytes[5] == 2 { u32::from_be_bytes(raw) } else { u32::from_le_bytes(raw) }
    });
    let (processor, sla_file, language) = language_for(bytes[4], bytes[5], machine, flags)?;
    let sla = dist.join("Ghidra/Processors").join(processor).join("data/languages").join(sla_file);
    if !sla.is_file() {
        return Err(format!(
            "no compiled language {} (set GHIDRA_RS_GHIDRA_DIST to a Ghidra install)",
            sla.display()
        ));
    }
    // The language service applies the .ldefs/.pspec context and shares the
    // language, as the disassembler needs.
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(dist));
    let id = LanguageID::new(language).map_err(|e| format!("{language}: {e:?}"))?;
    let lang = service.get_sleigh_language(&id).map_err(|e| format!("{language}: {e:?}"))?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let db = Arc::new(ProgramDB::new(name.clone(), lang).map_err(|e| e.to_string())?);
    db.set_compiler_spec_id(elf_compiler_spec(&db.compatible_compiler_spec_ids()));
    db.set_executable_format(ghidra_rs::app::util::opinion::elf_loader::ELF_NAME);
    let loaded: Arc<dyn Program> = db.clone();

    // The image base Ghidra's ELF options pick (ElfLoaderOptionsFactory).
    let provider = || -> Rc<dyn ByteProvider> { Rc::new(ByteArrayProvider::new(bytes.clone())) };
    let probe = ElfHeader::new(provider(), None).map_err(|e| format!("bad ELF header: {e:?}"))?;
    let mut image_base = probe.find_image_base();
    if image_base == 0 && (probe.is_relocatable() || probe.is_shared_object()) {
        image_base = if bytes[4] == 2 { IMAGE64_BASE_DEFAULT } else { IMAGE32_BASE_DEFAULT };
    }
    let options: Vec<Box<dyn LoaderOption>> =
        vec![new_string(IMAGE_BASE_OPTION_NAME).value(Box::new(format!("{image_base:x}"))).build()];
    let log = Arc::new(MessageLog::new());
    ElfLoader::new()
        .load(provider(), &loaded, &options, &log, &DummyMonitor)
        .map_err(|e| format!("ELF load failed: {e}"))?;

    finish_import(db, loaded, name, language, analysis)
}

/// What `import_elf` and `import_pe` do once a loader has populated `db`: disassemble from the
/// external entry points (the start of Ghidra's auto-analysis), analyze as `analysis` says, and
/// snapshot the program for the shell. `loaded` is the loader's handle on the same program; it is
/// dropped before analysis so the program is exclusively ours.
fn finish_import(
    mut db: Arc<ProgramDB>,
    loaded: Arc<dyn ghidra_rs::program::model::listing::Program>,
    name: String,
    language: &str,
    analysis: AnalysisMode,
) -> Result<ImportedProgram, String> {
    use ghidra_rs::program::disassemble::disassembler::Disassembler;
    use ghidra_rs::program::model::listing::Program;
    use ghidra_rs::util::task::DummyMonitor;

    // Disassemble from the entry points (the start of Ghidra's auto-analysis).
    let entries: Vec<_> = loaded
        .get_symbol_table()
        .map(|t| t.get_external_entry_point_iterator().collect())
        .unwrap_or_default();
    let exec: Vec<(u64, u64)> = loaded
        .get_memory()
        .map(|m| {
            m.get_block_handles()
                .iter()
                .filter_map(|h| h.read().ok())
                .filter(|b| b.is_execute())
                .map(|b| (b.get_start().offset() as u64, b.get_end().offset() as u64))
                .collect()
        })
        .unwrap_or_default();
    let keep = executable_entries(&entries.iter().map(|a| a.offset() as u64).collect::<Vec<_>>(), &exec);
    let mut disassembler = Disassembler::get_program_disassembler(&db, Arc::new(DummyMonitor), None);
    for entry in entries.iter().filter(|a| keep.contains(&(a.offset() as u64))) {
        // errors stay local to their flow; the rest still disassembles
        let _ = disassembler.disassemble_program(&db, entry, None, true);
    }
    drop(disassembler);
    drop(loaded);

    let mut analysis_tasks = Vec::new();
    let mut analysis_task_millis = Vec::new();
    if analysis == AnalysisMode::Default {
        use ghidra_rs::app::plugin::core::analysis::auto_analysis::{analyze_program, default_analyzers};
        // the program is ours alone until the snapshot below: no loader or disassembler
        // handle outlives its call
        let exclusive = Arc::get_mut(&mut db).ok_or_else(|| "program is still shared after load".to_string())?;
        let manager =
            analyze_program(exclusive, default_analyzers(), &DummyMonitor).map_err(|e| e.to_string())?;
        analysis_tasks = manager.get_timed_tasks();
        analysis_task_millis = analysis_tasks.iter().map(|t| (t.clone(), manager.get_task_time(t))).collect();
    }
    let program: Arc<dyn Program> = db.clone();

    let memory = program.get_memory().ok_or_else(|| "program has no memory".to_string())?;
    let handles = memory.get_block_handles();
    let (address_bits, blocks) = crate::listing::snapshot_blocks(&handles);
    let mut block_headers: Vec<BlockHeader> = handles
        .iter()
        .filter_map(|h| h.read().ok())
        .filter(|b| b.get_start().space().is_loaded_memory_space())
        .map(|b| BlockHeader {
            start: b.get_start().offset() as u64,
            // Java names a mapped block's source; the type stands in for it here.
            name: match b.get_type() {
                MemoryBlockType::Default => b.get_name().to_owned(),
                t => format!("{} ({t})", b.get_name()),
            },
            comment: b.get_comment().unwrap_or("").to_owned(),
            space: b.get_start().space().name().to_owned(),
        })
        .collect();
    block_headers.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.name.cmp(&b.name)));
    let block_starts: Vec<(u64, String)> = handles
        .iter()
        .filter_map(|h| h.read().ok())
        .filter(|b| b.get_start().space().is_loaded_memory_space())
        .map(|b| (b.get_start().offset() as u64, b.get_name().to_owned()))
        .collect::<Vec<_>>();
    let (block_starts, block_names) = {
        let mut named = block_starts;
        named.sort();
        named.into_iter().unzip()
    };
    // Collect first: the display-name helper takes the symbol table itself.
    let mut defined = Vec::new();
    if let Some(table) = program.get_symbol_table() {
        let mut it = table.get_all_symbols(false);
        while let Some(sym) = it.next_symbol() {
            if sym.get_address().space().is_loaded_memory_space() {
                defined.push(sym);
            }
        }
    }
    use ghidra_rs::program::model::symbol::symbol_utilities::{DefaultSymbolUtilities, SymbolUtilities};
    let mut symbols: Vec<ImportedSymbol> = defined
        .iter()
        .map(|sym| ImportedSymbol {
            name: sym.get_name().to_owned(),
            address: sym.get_address().offset() as u64,
            kind: DefaultSymbolUtilities
                .get_symbol_type_display_name(program.as_ref(), sym.as_ref())
                .unwrap_or_else(|| sym.get_symbol_type().name().to_owned()),
            source: source_display(sym.get_source()),
            primary: sym.is_primary(),
            id: sym.get_id(),
        })
        .collect();
    symbols.sort_by(|a, b| a.address.cmp(&b.address).then_with(|| a.name.cmp(&b.name)));
    Ok(ImportedProgram {
        name,
        language: language.to_owned(),
        address_bits,
        blocks,
        block_names,
        block_starts,
        symbols,
        block_headers,
        instructions: snapshot_instructions(&db),
        dynamic_labels: dynamic_labels(&db),
        live: Some(LiveProgram::new(db.clone())),
        analysis_tasks,
        analysis_task_millis,
    })
}

/// (processor dir, .sla file, language id) for a PE's `Machine` and optional-header magic
/// (`pe64`: PE32+).
fn pe_language_for(machine: u16, pe64: bool) -> Result<(&'static str, &'static str, &'static str), String> {
    use ghidra_rs::format::pe::machine_constants::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386};
    match (machine, pe64) {
        (IMAGE_FILE_MACHINE_AMD64, true) => Ok(("x86", "x86-64.sla", "x86:LE:64:default")),
        (IMAGE_FILE_MACHINE_I386, false) => Ok(("x86", "x86.sla", "x86:LE:32:default")),
        (m, _) => Err(format!("unsupported PE machine {m:#x} (PE32+: {pe64})")),
    }
}

/// The compiler spec a PE import uses among the language's, as `x86.opinion` picks for a
/// `family` (`CompilerOpinion`'s secondary key): `clang` has its own, as do the Borland and Go
/// families; any other family (Visual Studio, GCC, unknown) is matched by the opinion's
/// family-less `windows` entry.
fn pe_compiler_spec(
    ids: &[ghidra_rs::program::model::lang::CompilerSpecID],
    family: &str,
) -> ghidra_rs::program::model::lang::CompilerSpecID {
    let preferred = match family {
        "clang" => "clangwindows",
        "borlandcpp" => "borlandcpp",
        "borlanddelphi" => "borlanddelphi",
        "golang" => "golang",
        _ => "windows",
    };
    [preferred, "windows"]
        .iter()
        .find_map(|want| ids.iter().find(|id| id.get_id_as_string() == *want))
        .or(ids.first())
        .cloned()
        .unwrap_or_else(|| ghidra_rs::program::model::lang::CompilerSpecID::new(Some("windows")))
}

/// Imports the PE at `path` using the compiled languages under `dist`, then analyzes it as
/// `analysis` says: the PE loader (`PeLoader`) builds the program -- header and section blocks,
/// import references, exports, TLS callbacks, `.pdata` functions and the entry point -- and the
/// rest is as for [`import_elf`].
pub fn import_pe(path: &Path, dist: &Path, analysis: AnalysisMode) -> Result<ImportedProgram, String> {
    import_pe_with_compiler_spec(path, dist, analysis, None)
}

/// As [`import_pe`], with the compiler spec of the language named by `compiler_spec` instead of the
/// one `x86.opinion` gives the compiler `CompilerOpinion` recognises (`None`).
pub fn import_pe_with_compiler_spec(
    path: &Path,
    dist: &Path,
    analysis: AnalysisMode,
    compiler_spec: Option<&str>,
) -> Result<ImportedProgram, String> {
    use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::SleighLanguageProvider;
    use ghidra_rs::app::util::bin::byte_array_provider::ByteArrayProvider;
    use ghidra_rs::app::util::bin::byte_provider::ByteProvider;
    use ghidra_rs::app::util::importer::message_log::MessageLog;
    use ghidra_rs::app::util::opinion::pe_loader::{CompilerOpinion, PeLoader, PE_NAME};
    use ghidra_rs::format::pe::portable_executable::{PortableExecutable, SectionLayout};
    use ghidra_rs::program::model::lang::LanguageID;
    use ghidra_rs::program::model::listing::Program;
    use ghidra_rs::program::util::default_language_service::DefaultLanguageService;
    use ghidra_rs::util::task::DummyMonitor;
    use std::rc::Rc;

    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if bytes.len() < 2 || bytes[..2] != *b"MZ" {
        return Err(format!("not a PE file: {}", path.display()));
    }
    let provider: Rc<dyn ByteProvider> = Rc::new(ByteArrayProvider::new(bytes));
    let pe = PortableExecutable::with_options(Rc::clone(&provider), SectionLayout::File, false, false)
        .map_err(|e| format!("bad PE header: {e}"))?;
    let nt = pe.get_nt_header().ok_or_else(|| format!("not a PE file: {}", path.display()))?;
    let (processor, sla_file, language) =
        pe_language_for(nt.get_file_header().get_machine() as u16, nt.get_optional_header().is64bit())?;
    let sla = dist.join("Ghidra/Processors").join(processor).join("data/languages").join(sla_file);
    if !sla.is_file() {
        return Err(format!(
            "no compiled language {} (set GHIDRA_RS_GHIDRA_DIST to a Ghidra install)",
            sla.display()
        ));
    }
    let family = CompilerOpinion::get_opinion(&pe, &provider).map_err(|e| format!("compiler opinion: {e}"))?.family();

    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(dist));
    let id = LanguageID::new(language).map_err(|e| format!("{language}: {e:?}"))?;
    let lang = service.get_sleigh_language(&id).map_err(|e| format!("{language}: {e:?}"))?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let db = Arc::new(ProgramDB::new(name.clone(), lang).map_err(|e| e.to_string())?);
    let compiler_spec_ids = db.compatible_compiler_spec_ids();
    let chosen = match compiler_spec {
        Some(name) => compiler_spec_ids
            .iter()
            .find(|id| id.get_id_as_string() == name)
            .cloned()
            .ok_or_else(|| format!("{language} has no compiler spec {name}"))?,
        None => pe_compiler_spec(&compiler_spec_ids, family),
    };
    db.set_compiler_spec_id(chosen);
    db.set_executable_format(PE_NAME);
    let loaded: Arc<dyn Program> = db.clone();

    let log = Arc::new(MessageLog::new());
    PeLoader::new()
        .load(provider, &loaded, &[], &log, &DummyMonitor)
        .map_err(|e| format!("PE load failed: {e}"))?;
    finish_import(db, loaded, name, language, analysis)
}

/// (processor dir, .sla file) of a language `import_macho` imports.
fn macho_sla_for(language: &str) -> Result<(&'static str, &'static str), String> {
    match language {
        "x86:LE:32:default" => Ok(("x86", "x86.sla")),
        "x86:LE:64:default" => Ok(("x86", "x86-64.sla")),
        "AARCH64:LE:64:AppleSilicon" => Ok(("AARCH64", "AARCH64_AppleSilicon.sla")),
        "AARCH64:LE:32:ilp32" => Ok(("AARCH64", "AARCH64_ilp32.sla")),
        other => Err(format!("unsupported Mach-O language {other}")),
    }
}

/// Imports the Mach-O at `path` using the compiled languages under `dist`, then analyzes it as
/// `analysis` says: the language and compiler spec are the ones the processors' `.opinion` files
/// give the Mach-O's CPU type (`x86:LE:64:default` with `gcc`, `AARCH64:LE:64:AppleSilicon` with
/// `default`, ...), `MachoLoader` builds the program -- segment and section blocks, the entry
/// point, symbols, exports, stubs and their external thunks, binds and relocations -- and the rest
/// is as for [`import_elf`].
pub fn import_macho(path: &Path, dist: &Path, analysis: AnalysisMode) -> Result<ImportedProgram, String> {
    use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::SleighLanguageProvider;
    use ghidra_rs::app::util::bin::byte_array_provider::ByteArrayProvider;
    use ghidra_rs::app::util::bin::byte_provider::ByteProvider;
    use ghidra_rs::app::util::importer::message_log::MessageLog;
    use ghidra_rs::app::util::opinion::macho_loader::{MachoLoader, MACH_O_NAME};
    use ghidra_rs::program::model::lang::{CompilerSpecID, LanguageID};
    use ghidra_rs::program::model::listing::Program;
    use ghidra_rs::program::util::default_language_service::DefaultLanguageService;
    use ghidra_rs::util::task::DummyMonitor;
    use std::rc::Rc;

    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let provider: Rc<dyn ByteProvider> = Rc::new(ByteArrayProvider::new(bytes));
    let loader = MachoLoader::new();
    let specs = loader.find_supported_load_specs(Rc::clone(&provider)).map_err(|e| format!("bad Mach-O header: {e}"))?;
    let spec = specs.first().ok_or_else(|| format!("not a supported Mach-O file: {}", path.display()))?;
    let language = spec.language;
    let (processor, sla_file) = macho_sla_for(language)?;
    let sla = dist.join("Ghidra/Processors").join(processor).join("data/languages").join(sla_file);
    if !sla.is_file() {
        return Err(format!(
            "no compiled language {} (set GHIDRA_RS_GHIDRA_DIST to a Ghidra install)",
            sla.display()
        ));
    }

    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(dist));
    let id = LanguageID::new(language).map_err(|e| format!("{language}: {e:?}"))?;
    let lang = service.get_sleigh_language(&id).map_err(|e| format!("{language}: {e:?}"))?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let db = Arc::new(ProgramDB::new(name.clone(), lang).map_err(|e| e.to_string())?);
    let compiler_spec_ids = db.compatible_compiler_spec_ids();
    let chosen = compiler_spec_ids
        .iter()
        .find(|id| id.get_id_as_string() == spec.compiler_spec)
        .cloned()
        .unwrap_or_else(|| CompilerSpecID::new(Some(spec.compiler_spec)));
    db.set_compiler_spec_id(chosen);
    db.set_executable_format(MACH_O_NAME);
    let loaded: Arc<dyn Program> = db.clone();

    let log = Arc::new(MessageLog::new());
    loader
        .load(provider, &loaded, &[], &log, &DummyMonitor)
        .map_err(|e| format!("Mach-O load failed: {e}"))?;
    finish_import(db, loaded, name, language, analysis)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str, bytes: &[u8]) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/tmp/program_import");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }

    #[test]
    fn sources_read_as_java_displays_them() {
        use ghidra_rs::program::model::symbol::SourceType;
        assert_eq!(source_display(SourceType::UserDefined), "User Defined");
        assert_eq!(source_display(SourceType::Imported), "Imported");
    }

    #[test]
    fn a_non_elf_file_is_refused() {
        let p = scratch("not-elf.bin", b"hello, world");
        let err = import_elf(&p, Path::new("/nonexistent"), AnalysisMode::None).unwrap_err();
        assert!(err.contains("not an ELF file"), "{err}");
        assert!(import_elf(Path::new("/nonexistent/x"), Path::new("/"), AnalysisMode::None).unwrap_err().contains("cannot read"));
    }

    #[test]
    fn an_unsupported_machine_is_refused_by_name() {
        let mut h = vec![0u8; 64];
        h[..4].copy_from_slice(b"\x7fELF");
        h[4] = 1; // ELFCLASS32
        h[5] = 1; // little-endian
        h[18] = 8; // EM_MIPS
        let err = import_elf(&scratch("mips.elf", &h), Path::new("/nonexistent"), AnalysisMode::None).unwrap_err();
        assert!(err.contains("unsupported ELF machine 8"), "{err}");
    }

    #[test]
    fn arm_elfs_need_the_arm_language_matching_their_endianness_and_be8_flag() {
        for (name, data, flags, sla) in [
            ("arm-le.elf", 1u8, 0u32, "ARM8_le.sla"),
            ("arm-be.elf", 2, 0, "ARM8_be.sla"),
            // EF_ARM_BE8: big-endian data with little-endian instructions (v8LEInstruction)
            ("arm-be8.elf", 2, 0x0080_0000, "ARM8_le.sla"),
        ] {
            let mut h = vec![0u8; 64];
            h[..4].copy_from_slice(b"\x7fELF");
            h[4] = 1; // ELFCLASS32
            h[5] = data;
            let machine = if data == 2 { 40u16.to_be_bytes() } else { 40u16.to_le_bytes() };
            h[18..20].copy_from_slice(&machine);
            let raw = if data == 2 { flags.to_be_bytes() } else { flags.to_le_bytes() };
            h[36..40].copy_from_slice(&raw);
            let err = import_elf(&scratch(name, &h), Path::new("/nonexistent-dist"), AnalysisMode::None).unwrap_err();
            assert!(err.contains(sla), "{name}: {err}");
        }
    }

    #[test]
    fn a_missing_language_names_the_sla_it_needs() {
        let mut h = vec![0u8; 64];
        h[..4].copy_from_slice(b"\x7fELF");
        h[4] = 2;
        h[5] = 1;
        h[18] = 62; // EM_X86_64
        let err = import_elf(&scratch("x64.elf", &h), Path::new("/nonexistent-dist"), AnalysisMode::None).unwrap_err();
        assert!(err.contains("x86-64.sla") && err.contains("GHIDRA_RS_GHIDRA_DIST"), "{err}");
    }

    fn header(class: u8, data: u8, machine: u16) -> Vec<u8> {
        let mut h = vec![0u8; 64];
        h[..4].copy_from_slice(b"\x7fELF");
        h[4] = class;
        h[5] = data;
        let m = if data == 2 { machine.to_be_bytes() } else { machine.to_le_bytes() };
        h[18..20].copy_from_slice(&m);
        h
    }

    #[test]
    fn big_endian_aarch64_needs_the_big_endian_language() {
        let err = import_elf(&scratch("a64be.elf", &header(2, 2, 183)), Path::new("/nonexistent-dist"), AnalysisMode::None).unwrap_err();
        assert!(err.contains("AARCH64BE.sla"), "{err}");
    }

    #[test]
    fn x32_and_big_endian_x86_64_are_refused() {
        let err = import_elf(&scratch("x32.elf", &header(1, 1, 62)), Path::new("/nonexistent-dist"), AnalysisMode::None).unwrap_err();
        assert!(err.contains("unsupported") && err.contains("x32"), "{err}");
        let err = import_elf(&scratch("x64be.elf", &header(2, 2, 62)), Path::new("/nonexistent-dist"), AnalysisMode::None).unwrap_err();
        assert!(err.contains("unsupported"), "{err}");
    }

    /// The checked-in `funcs-O0` fixture has `.eh_frame`, so the GCC exception analyzer applies:
    /// analysis on import runs it, and leaves the disassembly as it was.
    #[test]
    fn analysis_on_import_runs_the_default_analyzers_over_the_program() {
        let Some(dist) = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(
            "analysis_on_import_runs_the_default_analyzers_over_the_program",
        ) else {
            return;
        };
        let plain = import_elf(&funcs_fixture("funcs-O0"), &dist, AnalysisMode::None).unwrap();
        let analyzed = import_elf(&funcs_fixture("funcs-O0"), &dist, AnalysisMode::Default).unwrap();
        assert!(plain.analysis_tasks.is_empty());
        assert_eq!(
            analyzed.analysis_tasks,
            [
                "ASCII Strings",
                "Apply Data Archives",
                "Call-Fixup Installer",
                "Disassemble Entry Points",
                "ELF Scalar Operand References",
                "External Entry References",
                "Function Start Pre Search",
                "Function Start Search",
                "Function Start Search After Code",
                "Function Start Search After Data",
                "GCC Exception Handlers",
                "Non-Returning Functions - Discovered",
                "Non-Returning Functions - Known",
                "Reference",
                "Shared Return Calls",
                "Stack",
                "Subroutine References",
                "x86 Constant Reference Analyzer",
            ]
        );
        assert!(!plain.instructions.is_empty(), "the entry points were disassembled");
        // analysis only adds code (the code of the function symbols and what they call)
        assert!(analyzed.instructions.len() >= plain.instructions.len());
    }

    #[test]
    fn bin_ls_imports_with_its_blocks() {
        let Some(dist) = default_ghidra_dist() else { return };
        let Ok(bytes) = std::fs::read("/bin/ls") else { return };
        if bytes.len() < 64 || bytes[..4] != *b"\x7fELF" || bytes[18] != 62 {
            return;
        }
        let p = import_elf(Path::new("/bin/ls"), &dist, AnalysisMode::None).unwrap();
        assert_eq!((p.name.as_str(), p.language.as_str(), p.address_bits), ("ls", "x86:LE:64:default", 64));
        assert!(p.block_names.iter().any(|n| n == ".text"), "{:?}", p.block_names);
        assert_eq!(p.blocks.len(), p.block_names.len());
        assert_eq!(p.block_starts.len(), p.block_names.len());
        assert!(p.block_starts.windows(2).all(|w| w[0] <= w[1]));
        let text = p.block_names.iter().position(|n| n == ".text").unwrap();
        assert!(p.blocks.iter().any(|b| b.start == p.block_starts[text]));
        assert_eq!(p.block_headers.len(), p.block_names.len());
        let text_header = p.block_headers.iter().find(|h| h.name == ".text").expect(".text header");
        assert_eq!(text_header.space, "ram");
        assert!(!p.symbols.is_empty(), "ELF symbols are imported");
        assert!(p.symbols.iter().any(|s| s.source == "Imported"));
        // Java display names (SymbolUtilities.getSymbolTypeDisplayName / SourceType.getDisplayString)
        let known = ["Label", "Function", "Data Label", "Instruction Label", "External Data", "External Function", "Thunk Function"];
        assert!(p.symbols.iter().all(|s| known.contains(&s.kind.as_str())), "{:?}", p.symbols.iter().map(|s| &s.kind).collect::<std::collections::BTreeSet<_>>());
        assert!(p.symbols.windows(2).all(|w| w[0].address <= w[1].address));
        assert!(p.symbols.iter().all(|s| p.blocks.iter().any(|b| b.start <= s.address && s.address < b.start + b.len())));
        assert!(p.blocks.iter().all(|b| b.start >= 0x10_0000), "image base 0x100000");
    }

    #[test]
    fn only_entry_points_in_executable_blocks_are_disassembled() {
        let exec = [(0x1000, 0x1fff)];
        assert_eq!(executable_entries(&[0x1000, 0x5000, 0x1ff0], &exec), vec![0x1000, 0x1ff0]);
        // EntryPointAnalyzer: no executable block at all means no filtering
        assert_eq!(executable_entries(&[0x5000], &[]), vec![0x5000]);
    }

    #[test]
    fn bin_ls_is_disassembled_from_its_entry_point() {
        let Some(dist) = default_ghidra_dist() else { return };
        let Ok(bytes) = std::fs::read("/bin/ls") else { return };
        if bytes.len() < 64 || bytes[..4] != *b"\x7fELF" || bytes[4] != 2 || bytes[5] != 1 || bytes[18] != 62 {
            return;
        }
        let e_entry = u64::from_le_bytes(bytes[0x18..0x20].try_into().unwrap());
        let entry = if u16::from_le_bytes([bytes[16], bytes[17]]) == 3 { e_entry + 0x10_0000 } else { e_entry };
        let p = import_elf(Path::new("/bin/ls"), &dist, AnalysisMode::None).unwrap();
        assert!(p.instructions.len() >= 10, "{} instructions", p.instructions.len());
        assert!(p.instructions.windows(2).all(|w| w[0].start + u64::from(w[0].len) <= w[1].start));
        let live = p.live.as_ref().expect("the live program stays open");
        assert_eq!(snapshot_instructions(live.program()), p.instructions, "re-snapshot of the live program");
        // EntryPointAnalyzer: entry points intersect the executable blocks
        use ghidra_rs::program::model::listing::Program;
        let memory = Program::get_memory(live.program().as_ref()).unwrap();
        let exec: Vec<(u64, u64)> = memory
            .get_block_handles()
            .iter()
            .filter_map(|h| h.read().ok())
            .filter(|b| b.is_execute())
            .map(|b| (b.get_start().offset() as u64, b.get_end().offset() as u64))
            .collect();
        assert!(!exec.is_empty(), "the ELF loader marks code blocks executable");
        let is_instruction = |a: u64| {
            use ghidra_rs::program::model::lang::language::Language;
            let store = live.program().get_listing_store();
            let store = store.read().unwrap();
            store.instruction_at(&ghidra_rs::program::model::address::Address::new(live.program().get_language().get_default_space(), a as i64)).is_some()
        };
        let stray: Vec<u64> = p
            .instructions
            .iter()
            .map(|i| i.start)
            .filter(|&a| is_instruction(a) && !exec.iter().any(|&(lo, hi)| lo <= a && a <= hi))
            .collect();
        assert!(stray.is_empty(), "instructions outside executable blocks: {:x?}", &stray[..stray.len().min(5)]);
        // CodeManager's default references: _start's CALL [GOT] reads its slot
        let call = p
            .instructions
            .iter()
            .find(|i| i.mnemonic == "CALL" && (i.operands.contains('[') || i.operands.starts_with("0x")))
            .expect("a CALL through memory or to an address");
        assert!(call.references.iter().any(|r| r.op_index == 0), "{call:?}");
        assert!(p.instructions.iter().filter(|i| i.mnemonic == "PUSH" && !i.operands.contains('[')).all(|i| i.references.is_empty()));
        // CodeUnitFormat: referenced addresses read as symbols or dynamic labels
        assert!(
            p.instructions.iter().any(|i| ["LAB_", "SUB_", "DAT_"].iter().any(|d| i.operands.contains(d))),
            "operands show Ghidra's names"
        );
        assert!(p.instructions.iter().filter(|i| i.references.is_empty()).all(|i| !i.operands.contains("DAT_")));
        // defined data (C5): the GOT slot _start calls through is a pointer
        let slot = p.instructions.iter().find(|u| u.mnemonic == "addr" && u.operands.contains("__libc_start_main"));
        assert!(slot.is_some_and(|u| u.len == 8 && !u.references.is_empty()), "GOT pointer row: {slot:?}");
        // SymbolManager dynamic symbols label every referenced, unnamed address
        let slot_label = p.dynamic_labels.iter().find(|l| l.name.starts_with("PTR___libc_start_main_"));
        assert!(slot_label.is_some_and(|l| slot.is_some_and(|u| u.start == l.address)), "{slot_label:?}");
        assert!(p.dynamic_labels.iter().any(|l| l.name.starts_with("SUB_") || l.name.starts_with("LAB_")));
        let first = p.instructions.iter().find(|i| i.start == entry).expect("an instruction at the entry");
        if bytes.windows(4).any(|w| w == [0xf3, 0x0f, 0x1e, 0xfa]) && first.len == 4 {
            assert_eq!(first.mnemonic, "ENDBR64");
        }
    }

    fn funcs_fixture(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures/elf").join(name)
    }

    /// The checked-in `funcs-O0` fixture (`ghidra-rs/tests/fixtures/elf`) imports with its sections
    /// and function symbols as `readelf` lists them.
    #[test]
    fn funcs_o0_imports_with_its_blocks_and_symbols() {
        let Some(dist) = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(
            "funcs_o0_imports_with_its_blocks_and_symbols",
        ) else {
            return;
        };
        let p = import_elf(&funcs_fixture("funcs-O0"), &dist, AnalysisMode::None).unwrap();
        assert_eq!((p.name.as_str(), p.language.as_str(), p.address_bits), ("funcs-O0", "x86:LE:64:default", 64));
        // readelf -S funcs-O0
        for (name, start) in [(".init", 0x401000), (".plt", 0x401020), (".plt.sec", 0x401050), (".text", 0x401070), (".fini", 0x401328)] {
            let i = p.block_names.iter().position(|n| n == name).unwrap_or_else(|| panic!("no {name}: {:?}", p.block_names));
            assert_eq!(p.block_starts[i], start, "{name}");
        }
        assert_eq!(p.blocks.len(), p.block_names.len());
        assert!(p.block_starts.windows(2).all(|w| w[0] <= w[1]));
        // readelf -sW funcs-O0
        for (addr, name) in [(0x401156, "leaf_add"), (0x401171, "fact"), (0x4011a0, "triple"), (0x4011b6, "apply"), (0x401295, "main")] {
            let s = p.symbols.iter().find(|s| s.address == addr && s.name == name).unwrap_or_else(|| panic!("no {name}"));
            assert_eq!(s.source, "Imported");
        }
        assert!(p.symbols.windows(2).all(|w| w[0].address <= w[1].address));
    }

    /// The program's relocations as `(type, status, symbol-index value)` counts.
    fn relocation_counts(p: &ImportedProgram) -> std::collections::BTreeMap<(i32, i32), usize> {
        use ghidra_rs::program::model::reloc::RelocationTable;
        let db = p.live.as_ref().expect("the live program stays open").program();
        let store = db.get_relocation_store();
        let store = store.read().unwrap();
        let mut counts = std::collections::BTreeMap::new();
        for r in store.relocation_iter() {
            *counts.entry((r.type_(), r.status().value())).or_default() += 1;
        }
        counts
    }

    /// Every dynamic relocation of the x86-64 fixtures is recorded in the program's relocation
    /// table, as `ElfProgramBuilder.processRelocationTableEntries` does: the entries per type are
    /// those `readelf -r` lists (`.rela.dyn` + `.rela.plt`), all `APPLIED` (status value 5) --
    /// the `RELATIVE` ones with their original 8 bytes kept, the symbol-named ones with their
    /// symbol index and name.
    #[test]
    fn x86_64_dynamic_relocations_are_recorded_as_applied() {
        use ghidra_rs::program::model::reloc::RelocationTable;
        let Some(dist) = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(
            "x86_64_dynamic_relocations_are_recorded_as_applied",
        ) else {
            return;
        };
        // readelf -r: (R_X86_64_RELATIVE = 8, GLOB_DAT = 6, JUMP_SLOT = 7)
        for (fixture, relative, glob_dat, jump_slot) in [("funcs-O0", 0, 2, 2), ("funcs-O0-pie", 3, 5, 2), ("funcs-O2", 0, 2, 2)] {
            let p = import_elf(&funcs_fixture(fixture), &dist, AnalysisMode::None).unwrap();
            let mut expected = std::collections::BTreeMap::new();
            for (ty, n) in [(8, relative), (6, glob_dat), (7, jump_slot)] {
                if n > 0 {
                    expected.insert((ty, 5), n);
                }
            }
            assert_eq!(relocation_counts(&p), expected, "{fixture}");
        }
        let p = import_elf(&funcs_fixture("funcs-O0-pie"), &dist, AnalysisMode::None).unwrap();
        let db = p.live.as_ref().unwrap().program();
        let store = db.get_relocation_store();
        let store = store.read().unwrap();
        for r in store.relocation_iter() {
            assert_eq!(r.length(), 8, "{r:?}");
            match r.type_() {
                8 => assert_eq!((r.values(), r.symbol_name()), (&[0][..], Some("")), "{r:?}"),
                _ => {
                    assert_eq!(r.values().len(), 1);
                    assert!(r.values()[0] > 0 && r.symbol_name().is_some_and(|n| !n.is_empty()), "{r:?}");
                }
            }
        }
    }

    /// The AArch64 and Thumb fixtures' `.rela.plt`/`.rel.plt` jump slots are recorded as applied.
    #[test]
    fn arm_and_aarch64_jump_slots_are_recorded_as_applied() {
        let Some(dist) = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(
            "arm_and_aarch64_jump_slots_are_recorded_as_applied",
        ) else {
            return;
        };
        // readelf -r: four JUMP_SLOT entries each (R_AARCH64_JUMP_SLOT = 1026, R_ARM_JUMP_SLOT = 22)
        for (fixture, ty) in [("funcs-aarch64-O0", 1026), ("funcs-aarch64-O2", 1026), ("funcs-thumb-O0", 22), ("funcs-thumb-O2", 22)] {
            let p = import_elf(&funcs_fixture(fixture), &dist, AnalysisMode::None).unwrap();
            assert_eq!(relocation_counts(&p), std::collections::BTreeMap::from([((ty, 5), 4)]), "{fixture}");
        }
    }

    /// `funcs-O0` disassembled from its entry point (`readelf -h`: 0x401070): `_start`'s first
    /// instructions (`objdump -d`: endbr64; xor ebp,ebp; mov r9,rdx; pop rsi; ...) with the GOT call
    /// reading as Ghidra shows it.
    #[test]
    fn funcs_o0_is_disassembled_from_its_entry_point() {
        let Some(dist) = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(
            "funcs_o0_is_disassembled_from_its_entry_point",
        ) else {
            return;
        };
        let p = import_elf(&funcs_fixture("funcs-O0"), &dist, AnalysisMode::None).unwrap();
        let live = p.live.as_ref().expect("the live program stays open");
        assert_eq!(snapshot_instructions(live.program()), p.instructions, "re-snapshot of the live program");
        assert!(p.instructions.windows(2).all(|w| w[0].start + u64::from(w[0].len) <= w[1].start));
        // _start: 13 instructions, the last a HLT after the call between 0x401070 and 0x401096 per objdump
        let start: Vec<(u64, u32, &str)> =
            p.instructions.iter().filter(|i| (0x401070..0x401096).contains(&i.start)).map(|i| (i.start, u32::from(i.len), i.mnemonic.as_str())).collect();
        assert_eq!(
            start,
            vec![
                (0x401070, 4, "ENDBR64"),
                (0x401074, 2, "XOR"),
                (0x401076, 3, "MOV"),
                (0x401079, 1, "POP"),
                (0x40107a, 3, "MOV"),
                (0x40107d, 4, "AND"),
                (0x401081, 1, "PUSH"),
                (0x401082, 1, "PUSH"),
                (0x401083, 3, "XOR"),
                (0x401086, 2, "XOR"),
                (0x401088, 7, "MOV"),
                (0x40108f, 6, "CALL"),
                (0x401095, 1, "HLT"),
            ]
        );
        let call = p.instructions.iter().find(|i| i.start == 0x40108f).unwrap();
        assert_eq!(call.operands, "qword ptr [->__libc_start_main]");
        assert!(call.references.iter().any(|r| r.op_index == 0), "{call:?}");
    }

    /// The functions of an analyzed import, by entry: (name, body size, thunk, no-return).
    fn functions_of(p: &ImportedProgram) -> std::collections::BTreeMap<u64, (String, u64, bool, bool)> {
        use ghidra_rs::program::model::address::AddressSetView;
        let db = p.live.as_ref().expect("the live program stays open").program();
        let functions = db.get_function_store();
        let functions = functions.read().unwrap();
        let externals = db.get_external_store();
        let externals = externals.read().unwrap();
        let symbols = db.get_symbol_table();
        let symbols = symbols.read().unwrap();
        functions
            .functions()
            .map(|f| {
                let name = functions.function_name(f.id(), &symbols, &externals).unwrap();
                (f.entry().offset() as u64, (name, f.body().num_addresses(), f.is_thunk(), functions.has_no_return(f.id())))
            })
            .collect()
    }

    fn analyzed(test: &str, fixture: &str) -> Option<ImportedProgram> {
        let dist = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(test)?;
        Some(import_elf(&funcs_fixture(fixture), &dist, AnalysisMode::Default).unwrap())
    }

    /// `readelf -s` of `funcs-O0`: `<addr> <size> <name>` per function symbol.
    fn readelf_functions() -> Vec<(u64, u64, &'static str)> {
        include_str!("../../ghidra-rs/tests/fixtures/elf/funcs-O0.funcs.txt")
            .lines()
            .map(|line| {
                let mut fields = line.split_whitespace();
                let addr = u64::from_str_radix(fields.next().unwrap(), 16).unwrap();
                let size = fields.next().unwrap().parse().unwrap();
                (addr, size, fields.next().unwrap())
            })
            .collect()
    }

    /// Every function symbol `readelf` lists for `funcs-O0` is a function at that entry, with the
    /// symbol's name and, where the symbol has a size, a body of that size.
    #[test]
    fn analysis_creates_every_function_readelf_lists() {
        let Some(p) = analyzed("analysis_creates_every_function_readelf_lists", "funcs-O0") else { return };
        let functions = functions_of(&p);
        let expected = readelf_functions();
        assert_eq!(expected.len(), 15);
        for (addr, size, name) in expected {
            let (found, body, _, _) = functions.get(&addr).unwrap_or_else(|| panic!("no function at {addr:x} ({name}): {functions:x?}"));
            assert_eq!(found, name, "{addr:x}");
            if size != 0 {
                assert_eq!(*body, size, "{name}'s body");
            }
        }
    }

    /// The stubs in `.plt.sec` thunk the import's linkage function; the one for `exit` is
    /// no-return, so `die` (which ends in `call exit@plt`) ends at that call.
    #[test]
    fn plt_stubs_are_thunks_and_a_call_to_exit_ends_die() {
        let Some(p) = analyzed("plt_stubs_are_thunks_and_a_call_to_exit_ends_die", "funcs-O0") else { return };
        let functions = functions_of(&p);
        // objdump: 0x401050 <printf@plt>, 0x401060 <exit@plt>
        assert_eq!((functions[&0x401050].0.as_str(), functions[&0x401050].2), ("printf", true));
        assert_eq!((functions[&0x401060].0.as_str(), functions[&0x401060].2), ("exit", true));
        assert_eq!(functions[&0x401050].1, 10, "endbr64; bnd jmp [rip+x]");
        // `exit`'s linkage function (in the EXTERNAL block) is a thunk of the external `exit`,
        // which is flagged; the stub follows it, and printf's is not
        assert_eq!(functions[&0x405018], ("exit".to_string(), 1, true, true), "{functions:?}");
        assert!(!functions.values().any(|f| f.0 == "printf" && f.3));
        // die: 0x401263..0x401295 (readelf: size 50), the last instruction the call at 0x401290
        assert_eq!(functions[&0x401263].1, 50);
        let call = p.instructions.iter().find(|i| i.start == 0x401290).unwrap();
        assert_eq!((call.mnemonic.as_str(), call.len), ("CALL", 5));
        assert!(
            !p.instructions.iter().any(|i| i.start > 0x401290 && i.start < 0x401295),
            "nothing is disassembled between the call and main"
        );
    }

    /// `funcs-O2` has the same functions (the compiler inlined `triple` into a smaller one) and the
    /// entry point moved: `_start` is at 0x4010e0.
    #[test]
    fn analysis_creates_the_functions_of_the_optimized_build_too() {
        let Some(p) = analyzed("analysis_creates_the_functions_of_the_optimized_build_too", "funcs-O2") else { return };
        let functions = functions_of(&p);
        let names: Vec<&str> = functions.values().map(|f| f.0.as_str()).collect();
        for name in ["_start", "main", "leaf_add", "fact", "triple", "apply", "classify", "die", "_init", "_fini"] {
            assert!(names.contains(&name), "no {name}: {names:?}");
        }
        assert_eq!(functions[&0x4010e0].0, "_start");
        assert!(functions[&0x401060].2 && functions[&0x401060].0 == "exit", "the exit stub is a thunk");
        // die ends at its call to exit as well (35 bytes)
        let die = functions.values().find(|f| f.0 == "die").unwrap();
        assert_eq!(die.1, 35);
    }

    /// With no symbols to name functions, analysis finds what the entry point and the sections'
    /// own entries lead to -- `entry` (`_start`), `_DT_INIT` and `_DT_FINI`, and the imports --
    /// and the function start patterns find the rest, named by address.
    #[test]
    fn analysis_of_the_stripped_build_finds_the_functions_the_code_reaches() {
        let Some(p) = analyzed("analysis_of_the_stripped_build_finds_the_functions_the_code_reaches", "funcs-O0-stripped")
        else {
            return;
        };
        let functions = functions_of(&p);
        let named: std::collections::BTreeMap<u64, &str> = functions.iter().map(|(a, f)| (*a, f.0.as_str())).collect();
        assert_eq!(named[&0x401070], "entry");
        assert_eq!(named[&0x401000], "_DT_INIT");
        assert_eq!(named[&0x401328], "_DT_FINI");
        assert!(!named.values().any(|n| *n == "main" || *n == "leaf_add"), "{named:?}");

        // every direct call the disassembly found has a function at its destination (the computed
        // calls constant propagation resolves, such as `_init`'s call of `__gmon_start__` through
        // the GOT, are not direct)
        use ghidra_rs::program::model::symbol::Reference;
        let db = p.live.as_ref().unwrap().program();
        let mut calls = 0;
        for instruction in p.instructions.iter().filter(|i| i.mnemonic == "CALL") {
            let from = f_addr(db, instruction.start as i64);
            for reference in db
                .references_from(&from)
                .iter()
                .filter(|r| r.reference_type().is_call() && !r.reference_type().is_computed())
            {
                calls += 1;
                let to = reference.to_address().offset() as u64;
                assert!(functions.contains_key(&to), "no function at the call destination {to:x}: {named:?}");
            }
        }
        // the patterns found the program's own functions, and the reference analyzer found the code
        // whose address is taken (`main`, passed to `__libc_start_main`); every direct call that
        // code makes has a function at its destination (checked above)
        assert!(calls >= 9, "expected at least the nine direct calls main's code makes, found {calls}");
        assert!(named.values().any(|n| n.starts_with("FUN_")), "{named:?}");
    }

    fn f_addr(db: &Arc<ProgramDB>, offset: i64) -> ghidra_rs::program::model::address::Address {
        use ghidra_rs::program::model::lang::Language;
        ghidra_rs::program::model::address::Address::new(db.get_language().get_default_space(), offset)
    }

    /// Imports without analysis create the loader's functions only: one per function symbol.
    #[test]
    fn an_import_without_analysis_has_the_loaders_function_symbols() {
        let Some(dist) = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(
            "an_import_without_analysis_has_the_loaders_function_symbols",
        ) else {
            return;
        };
        let p = import_elf(&funcs_fixture("funcs-O0"), &dist, AnalysisMode::None).unwrap();
        let functions = functions_of(&p);
        for (addr, _, name) in readelf_functions() {
            assert_eq!(functions[&addr].0, name);
        }
        assert!(p.symbols.iter().any(|s| s.name == "main" && s.kind == "Function"));
    }

    /// Our default analysis of `fixture` as parity rows (see `ghidra_rs::..::analysis::parity`).
    fn parity_rows(test: &str, fixture: &str) -> Option<Vec<ghidra_rs::app::plugin::core::analysis::parity::FunctionRow>> {
        Some(parity_rows_of(&analyzed(test, fixture)?))
    }

    /// An analyzed import's functions as parity rows.
    fn parity_rows_of(p: &ImportedProgram) -> Vec<ghidra_rs::app::plugin::core::analysis::parity::FunctionRow> {
        let db = p.live.as_ref().expect("the live program stays open").program();
        let functions = db.get_function_store();
        let functions = functions.read().unwrap();
        let symbols = db.get_symbol_table();
        let symbols = symbols.read().unwrap();
        let externals = db.get_external_store();
        let externals = externals.read().unwrap();
        ghidra_rs::app::plugin::core::analysis::parity::rows_from_store(&functions, &symbols, &externals)
    }

    /// Every function stock Ghidra 12.2 finds in the unstripped builds (`-O0` static and PIE, `-O2`) is
    /// found by our default analysis with the same entry, name, thunk target (including the
    /// `external:N` id of an import's EXTERNAL function), no-return flag and body. That includes
    /// the weak NOTYPE imports (`__gmon_start__`, `_ITM_*TMCloneTable`), which Ghidra reaches only
    /// through constant propagation (`call rax` after a GOT load in `_init` / `*_tm_clones`) and
    /// the reference analyzer's computed-call handling.
    #[test]
    fn default_analysis_matches_stock_ghidra_on_unstripped_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_functions, parse_functions_tsv};
        // -O2: `die` is inferred no-return (FindNoReturnFunctionsAnalyzer), so `main`'s body
        // ends at the call, as in stock Ghidra.
        for fixture in ["funcs-O0", "funcs-O0-pie", "funcs-O2"] {
            let Some(ours) = parity_rows("default_analysis_matches_stock_ghidra_on_unstripped_builds", fixture) else { return };
            let golden_path = funcs_fixture(&format!("{fixture}.ghidra-functions.tsv"));
            let golden = parse_functions_tsv(&std::fs::read_to_string(&golden_path).unwrap()).unwrap();
            let ours: Vec<_> = ours.into_iter().filter(|f| golden.iter().any(|g| g.entry == f.entry)).collect();
            let diff = diff_functions(&golden, &ours);
            assert!(diff.is_empty(), "{fixture} differs from stock Ghidra:\n{diff}");
        }
    }

    /// The stripped build has no symbols, so what stock Ghidra finds beyond the entry points it
    /// finds with the function start patterns, the ELF loader's markup of the dynamic table
    /// (`_FINI_0`, `_INIT_0`: the `DT_INIT_ARRAY`/`DT_FINI_ARRAY` entries) and operand references.
    /// Ours finds exactly the same functions with the same names, thunk targets, no-return flags
    /// and bodies -- including `FUN_00401263`, whose body ends at its call to `exit` because the
    /// `Call-Fixup Installer` repairs the calls to the no-return `.plt.sec` stub once the stub is a
    /// function.
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_stripped_build() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_functions, parse_functions_tsv};
        let test = "default_analysis_matches_stock_ghidra_on_the_stripped_build";
        let Some(ours) = parity_rows(test, "funcs-O0-stripped") else { return };
        let golden_path = funcs_fixture("funcs-O0-stripped.ghidra-functions.tsv");
        let golden = parse_functions_tsv(&std::fs::read_to_string(&golden_path).unwrap()).unwrap();
        let diff = diff_functions(&golden, &ours);
        assert!(diff.is_empty(), "differs from stock Ghidra:
{diff}");
    }

    /// Our default analysis of `fixture` as call/jump reference rows.
    fn parity_calls(test: &str, fixture: &str) -> Option<Vec<ghidra_rs::app::plugin::core::analysis::parity::CallRow>> {
        Some(parity_calls_of(&analyzed(test, fixture)?))
    }

    /// An analyzed import's call/jump references as parity rows.
    fn parity_calls_of(p: &ImportedProgram) -> Vec<ghidra_rs::app::plugin::core::analysis::parity::CallRow> {
        let db = p.live.as_ref().expect("the live program stays open").program();
        let references = db.get_reference_store();
        let references = references.read().unwrap();
        ghidra_rs::app::plugin::core::analysis::parity::calls_from_store(&references)
    }

    /// Every call and jump reference stock Ghidra 12.2 records in the ELF builds (stripped too) is
    /// recorded by our default analysis with the same source, destination and reference type,
    /// and we record no other.
    #[test]
    fn default_analysis_calls_match_stock_ghidra_on_the_elf_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_calls, parse_calls_tsv};
        for fixture in ["funcs-O0", "funcs-O0-pie", "funcs-O2", "funcs-O0-stripped"] {
            let Some(ours) = parity_calls("default_analysis_calls_match_stock_ghidra_on_the_elf_builds", fixture) else { return };
            let golden_path = funcs_fixture(&format!("{fixture}.ghidra-calls.tsv"));
            let golden = parse_calls_tsv(&std::fs::read_to_string(&golden_path).unwrap()).unwrap();
            let (missing, extra) = diff_calls(&golden, &ours);
            assert!(missing.is_empty() && extra.is_empty(), "{fixture}: missing {missing:x?}, extra {extra:x?}");
        }
    }

    /// Prints the call/jump reference diff against stock Ghidra for every fixture (run with
    /// `--nocapture`).
    #[test]
    fn calls_parity_report_against_stock_ghidra() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_calls, parse_calls_tsv};
        for fixture in ["funcs-O0", "funcs-O2", "funcs-O0-pie", "funcs-O0-stripped"] {
            let Some(ours) = parity_calls("calls_parity_report_against_stock_ghidra", fixture) else { return };
            let golden_path = funcs_fixture(&format!("{fixture}.ghidra-calls.tsv"));
            let golden = parse_calls_tsv(&std::fs::read_to_string(&golden_path).unwrap()).unwrap();
            let (missing, extra) = diff_calls(&golden, &ours);
            eprintln!("==== {fixture} calls: golden {} ours {}", golden.len(), ours.len());
            for r in &missing {
                eprintln!("missing {:08x} -> {:08x} {}", r.from, r.to, r.ref_type);
            }
            for r in &extra {
                eprintln!("extra   {:08x} -> {:08x} {}", r.from, r.to, r.ref_type);
            }
        }
    }

    /// An analyzed import's defined data as parity rows.
    fn parity_data_of(p: &ImportedProgram) -> Vec<ghidra_rs::app::plugin::core::analysis::parity::DataRow> {
        ghidra_rs::app::plugin::core::analysis::parity::data_from_program(p.live.as_ref().expect("the live program stays open").program())
    }

    /// The golden rows our import lacks, counted by data type; a row in an overlay block (an
    /// address like `.strtab::000000f5`, a block Java makes in the OTHER space) is counted as
    /// `overlay <type>`.
    fn data_gap_summary(diff: &ghidra_rs::app::plugin::core::analysis::parity::DataDiff) -> Vec<(String, usize)> {
        let mut counts = std::collections::BTreeMap::new();
        for row in &diff.missing {
            let key = if row.address.contains("::") { format!("overlay {}", row.data_type) } else { row.data_type.clone() };
            *counts.entry(key).or_insert(0usize) += 1;
        }
        counts.into_iter().collect()
    }

    /// Every defined data item stock Ghidra 12.2 has is one our import has, at the same address
    /// with the same length and data type name, and we have no other: the rows in the ELF
    /// loader's OTHER-space overlay blocks (an address like `.strtab::000000f5`: the section
    /// headers in `_elfSectionHeaders`, `.symtab`, and the `.strtab`/`.shstrtab`/`.comment`
    /// strings) and the `.eh_frame_hdr`/`.eh_frame` structures of the GCC exception handler
    /// analyzer included.
    #[test]
    fn defined_data_matches_stock_ghidra() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_data, parse_data_tsv};
        for fixture in ["funcs-O0", "funcs-O2", "funcs-O0-pie", "funcs-O0-stripped"] {
            let Some(p) = analyzed("defined_data_matches_stock_ghidra", fixture) else { return };
            let golden = parse_data_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-data.tsv"))).unwrap()).unwrap();
            let diff = diff_data(&golden, &parity_data_of(&p));
            assert!(diff.is_empty(), "{fixture}: {diff}");
            assert!(golden.iter().any(|r| r.address.contains("::")), "{fixture}: the golden has overlay rows");
        }
    }

    /// Prints the defined-data diff against stock Ghidra for the x86-64 ELF fixtures (run with
    /// `--nocapture`).
    #[test]
    fn data_parity_report_against_stock_ghidra() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_data, parse_data_tsv};
        for fixture in ["funcs-O0", "funcs-O2", "funcs-O0-pie", "funcs-O0-stripped"] {
            let Some(p) = analyzed("data_parity_report_against_stock_ghidra", fixture) else { return };
            let ours = parity_data_of(&p);
            let golden = parse_data_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-data.tsv"))).unwrap()).unwrap();
            let diff = diff_data(&golden, &ours);
            eprintln!(
                "==== {fixture} data: golden {} ours {} missing {} extra {} mismatched {}\n{diff}",
                golden.len(),
                ours.len(),
                diff.missing.len(),
                diff.extra.len(),
                diff.mismatched.len()
            );
            eprintln!("---- {fixture} gap summary: {:?}", data_gap_summary(&diff));
        }
    }

    /// `funcs-aarch64-O0` (zig cc, `readelf -S`/`-l`/`-r`) imports as `AARCH64:LE:64:v8A` with its
    /// sections as blocks, the entry point disassembled, the `$x`/`$d` mapping symbols dropped
    /// (the extension keeps no program symbol for them but marks the `$x` addresses as code), and
    /// its four `R_AARCH64_JUMP_SLOT` relocations applied: each `.got.plt` slot holds the
    /// address of the import's function in the EXTERNAL block.
    #[test]
    fn aarch64_o0_imports_with_its_blocks_symbols_and_relocations() {
        use ghidra_rs::program::model::listing::Program;
        let test = "aarch64_o0_imports_with_its_blocks_symbols_and_relocations";
        let Some(dist) = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(test) else {
            return;
        };
        let p = import_elf(&funcs_fixture("funcs-aarch64-O0"), &dist, AnalysisMode::None).unwrap();
        assert_eq!((p.language.as_str(), p.address_bits), ("AARCH64:LE:64:v8A", 64));
        // readelf -S
        for (name, start) in [
            (".interp", 0x1000_2a8),
            (".dynsym", 0x1000_2e8),
            (".rela.plt", 0x1000_418),
            (".rodata", 0x1000_478),
            (".text", 0x1010_628),
            (".plt", 0x1010_970),
            (".dynamic", 0x1020_9d0),
            (".got", 0x1020_af0),
            (".got.plt", 0x1020_b08),
            (".data", 0x1030_b40),
        ] {
            let i = p.block_names.iter().position(|n| n == name).unwrap_or_else(|| panic!("no {name}: {:?}", p.block_names));
            assert_eq!(p.block_starts[i], start, "{name}");
        }
        // the entry point (readelf -h: 0x1010628) is code
        assert!(p.instructions.iter().any(|i| i.start == 0x1010628), "_start is disassembled");
        // readelf -s: `triple` is a local FUNC; the `$x`/`$d` mapping symbols are not kept
        assert!(p.symbols.iter().any(|s| s.name == "triple" && s.address == 0x10108d0));
        assert!(!p.symbols.iter().any(|s| s.name.starts_with("$x") || s.name.starts_with("$d")), "{:?}", p.symbols);
        let db = p.live.as_ref().unwrap().program();
        // the `$x` markers (.text at 0x1010628, 0x1010660, ...) are in the importer's CodeMap
        let code_map = db.address_set_property("CodeMap");
        use ghidra_rs::program::model::address::AddressSetView;
        assert!(code_map.num_addresses() >= 3, "{}", code_map.num_addresses());
        // readelf -r: .rela.plt entries at 0x1020b20..0x1020b38 are JUMP_SLOTs; each slot holds
        // the import's address in the EXTERNAL block (golden: external thunks at 0x1031000..)
        let memory = Program::get_memory(db.as_ref()).unwrap();
        let slots: Vec<u64> = (0..4i64)
            .map(|n| {
                let mut bytes = [0u8; 8];
                let at = f_addr(db, 0x1020b20 + 8 * n);
                assert_eq!(memory.get_bytes(&at, &mut bytes), 8);
                u64::from_le_bytes(bytes)
            })
            .collect();
        assert_eq!(slots, vec![0x1031000, 0x1031008, 0x1031010, 0x1031018]);
        // the loader's markup typed the slots as pointers
        for n in 0..4u64 {
            let row = p.instructions.iter().find(|i| i.start == 0x1020b20 + 8 * n).expect("a row for the slot");
            assert_eq!((row.mnemonic.as_str(), row.len), ("addr", 8), "{row:?}");
        }
    }

    /// Every function stock Ghidra 12.2 finds in the AArch64 builds is found by our default
    /// analysis with the same entry, name, thunk target (including each import's `external:N`
    /// id), no-return flag and body, and we find no other. The PLT entries are made thunks by
    /// `AARCH64PltThunkAnalyzer` before the code is disassembled, so a call to the no-return
    /// `exit` thunk does not fall through (which is what ends `die`'s body and, at -O2, marks
    /// `die` no-return); the `$x` mapping symbols' `CodeMap` markers are disassembled by
    /// `EntryPointAnalyzer`.
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_aarch64_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_functions, parse_functions_tsv};
        for fixture in ["funcs-aarch64-O0", "funcs-aarch64-O2"] {
            let Some(ours) = parity_rows("default_analysis_matches_stock_ghidra_on_the_aarch64_builds", fixture) else { return };
            let golden_path = funcs_fixture(&format!("{fixture}.ghidra-functions.tsv"));
            let golden = parse_functions_tsv(&std::fs::read_to_string(&golden_path).unwrap()).unwrap();
            assert_eq!(golden.len(), 19, "{fixture}: 11 functions of the program (PLT0 included), 8 thunks");
            let diff = diff_functions(&golden, &ours);
            assert!(diff.is_empty(), "{fixture} differs from stock Ghidra:\n{diff}");
        }
    }

    /// Every call and jump reference stock Ghidra 12.2 records in the AArch64 builds is recorded
    /// by our default analysis with the same source, destination and type, and we record no
    /// other -- the computed calls of the PLT stubs through their GOT slots and the junk target
    /// constant propagation reads out of the ELF header in `__libc_csu_init` included.
    #[test]
    fn default_analysis_calls_match_stock_ghidra_on_the_aarch64_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_calls, parse_calls_tsv};
        for fixture in ["funcs-aarch64-O0", "funcs-aarch64-O2"] {
            let Some(ours) = parity_calls("default_analysis_calls_match_stock_ghidra_on_the_aarch64_builds", fixture) else {
                return;
            };
            let golden_path = funcs_fixture(&format!("{fixture}.ghidra-calls.tsv"));
            let golden = parse_calls_tsv(&std::fs::read_to_string(&golden_path).unwrap()).unwrap();
            let (missing, extra) = diff_calls(&golden, &ours);
            assert!(missing.is_empty() && extra.is_empty(), "{fixture}: missing {missing:x?}, extra {extra:x?}");
        }
    }

    /// The `.plt` entries are thunk functions named for the import they reach; the section's
    /// first entry (`PLT0`, which jumps to the dynamic linker) is no import's thunk, and a call to the
    /// no-return `exit`/`abort` thunks ends the function that makes it.
    #[test]
    fn aarch64_plt_entries_are_thunks_to_the_imports() {
        let test = "aarch64_plt_entries_are_thunks_to_the_imports";
        let Some(p) = analyzed(test, "funcs-aarch64-O0") else { return };
        let functions = functions_of(&p);
        // golden: 0x1010990 __libc_start_main, 0x10109a0 abort (no-return), 0x10109b0 printf,
        // 0x10109c0 exit (no-return); each is 16 bytes and thunks the import's EXTERNAL function
        for (addr, name, no_return) in
            [(0x1010990, "__libc_start_main", false), (0x10109a0, "abort", true), (0x10109b0, "printf", false), (0x10109c0, "exit", true)]
        {
            assert_eq!(functions[&addr], (name.to_string(), 16, true, no_return), "{addr:x}");
        }
        // PLT0 is reached by no call: only the pattern analysis finds it
        assert_eq!(functions[&0x1010970].0, "FUN_01010970");
        assert!(!functions[&0x1010970].2);
        // die (0x10107f4..0x101081b) ends at its call to exit
        assert_eq!((functions[&0x10107f4].0.as_str(), functions[&0x10107f4].1), ("die", 0x28));
    }

    /// Prints the function and call diffs against stock Ghidra for the AArch64 fixtures (run
    /// with `--nocapture`).
    #[test]
    fn aarch64_parity_report_against_stock_ghidra() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_calls, diff_functions, parse_calls_tsv, parse_functions_tsv};
        for fixture in ["funcs-aarch64-O0", "funcs-aarch64-O2"] {
            let test = "aarch64_parity_report_against_stock_ghidra";
            let Some(ours) = parity_rows(test, fixture) else { return };
            let golden = parse_functions_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-functions.tsv"))).unwrap()).unwrap();
            eprintln!("==== {fixture} functions: golden {} ours {}\n{}", golden.len(), ours.len(), diff_functions(&golden, &ours));
            let Some(ours) = parity_calls(test, fixture) else { return };
            let golden = parse_calls_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-calls.tsv"))).unwrap()).unwrap();
            let (missing, extra) = diff_calls(&golden, &ours);
            eprintln!("==== {fixture} calls: golden {} ours {}", golden.len(), ours.len());
            for r in &missing {
                eprintln!("missing {:08x} -> {:08x} {}", r.from, r.to, r.ref_type);
            }
            for r in &extra {
                eprintln!("extra   {:08x} -> {:08x} {}", r.from, r.to, r.ref_type);
            }
        }
    }

    /// Prints the function and call diffs against stock Ghidra for the 32-bit ARM fixtures (run
    /// with `--nocapture`).
    #[test]
    fn thumb_parity_report_against_stock_ghidra() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_calls, diff_functions, parse_calls_tsv, parse_functions_tsv};
        for fixture in ["funcs-thumb-O2", "funcs-thumb-O0"] {
            let test = "thumb_parity_report_against_stock_ghidra";
            let Some(ours) = parity_rows(test, fixture) else { return };
            let golden = parse_functions_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-functions.tsv"))).unwrap()).unwrap();
            eprintln!("==== {fixture} functions: golden {} ours {}\n{}", golden.len(), ours.len(), diff_functions(&golden, &ours));
            let Some(ours) = parity_calls(test, fixture) else { return };
            let golden = parse_calls_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-calls.tsv"))).unwrap()).unwrap();
            let (missing, extra) = diff_calls(&golden, &ours);
            eprintln!("==== {fixture} calls: golden {} ours {}", golden.len(), ours.len());
            for r in &missing {
                eprintln!("missing {:08x} -> {:08x} {}", r.from, r.to, r.ref_type);
            }
            for r in &extra {
                eprintln!("extra   {:08x} -> {:08x} {}", r.from, r.to, r.ref_type);
            }
        }
    }

    /// What stock Ghidra 12.2 does to the 32-bit ARM builds that ours does not (every other
    /// function, thunk, no-return flag, body and call/jump reference matches). The differences are
    /// pinned exactly so an improvement and a regression both fail:
    ///
    /// * **DWARF** (`DWARFAnalyzer`): zig's statically linked compiler runtime carries debug
    ///   info, which stock Ghidra applies, naming a function with its DWARF name -- the last
    ///   `.`-separated component of the mangled symbol (`compiler_rt.count0bits.__clzsi2_arm32`
    ///   is `__clzsi2_arm32`). Ours does the same except for the functions the loader gave a
    ///   namespaced name and the DWARF name could not replace (the `-O0` name differences are
    ///   exactly those); the DWARF no-return attribute marks the `__chk_fail` and
    ///   `__gnu_thumb1_case_*` functions.
    /// * **`DecompilerSwitchAnalyzer`** (needs the native decompiler): the `add pc,r0,r1` jump
    ///   tables of `-O0` code are resolved only by stock, so the code reached through them (and
    ///   its calls and jumps) is missing from the bodies and references of the functions that
    ///   hold them.
    ///
    /// The `-O2` `die` (no-return) and the PLT stubs' computed jump to the import
    /// (`COMPUTED_CALL`) once differed too; both come from `CreateThunkFunctionCmd`'s
    /// `resolveComputableFlow`, which makes the stub's flow reference when the thunk is created,
    /// ahead of the ARM constant propagation. The no-return `exit` thunk is then known when
    /// `FindNoReturnFunctionsAnalyzer` looks at `die`, and the propagation rerun that the
    /// `CALL_RETURN` override triggers finds the reference already there.
    struct ThumbGap<'a> {
        golden_functions: Vec<ghidra_rs::app::plugin::core::analysis::parity::FunctionRow>,
        diff: ghidra_rs::app::plugin::core::analysis::parity::FunctionDiff,
        missing_calls: Vec<ghidra_rs::app::plugin::core::analysis::parity::CallRow>,
        extra_calls: Vec<ghidra_rs::app::plugin::core::analysis::parity::CallRow>,
        program: &'a ImportedProgram,
    }

    fn thumb_gap<'a>(p: &'a ImportedProgram, fixture: &str) -> ThumbGap<'a> {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            calls_from_store, diff_calls, diff_functions, parse_calls_tsv, parse_functions_tsv, rows_from_store,
        };
        let db = p.live.as_ref().expect("the live program stays open").program();
        let ours = {
            let functions = db.get_function_store();
            let functions = functions.read().unwrap();
            let symbols = db.get_symbol_table();
            let symbols = symbols.read().unwrap();
            let externals = db.get_external_store();
            let externals = externals.read().unwrap();
            rows_from_store(&functions, &symbols, &externals)
        };
        let golden_functions =
            parse_functions_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-functions.tsv"))).unwrap()).unwrap();
        let diff = diff_functions(&golden_functions, &ours);
        let our_calls = calls_from_store(&db.get_reference_store().read().unwrap());
        let golden_calls =
            parse_calls_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-calls.tsv"))).unwrap()).unwrap();
        let (missing_calls, extra_calls) = diff_calls(&golden_calls, &our_calls);
        ThumbGap { golden_functions, diff, missing_calls, extra_calls, program: p }
    }

    impl ThumbGap<'_> {
        /// The mismatches of one kind, as `(entry, mismatch)`.
        fn mismatches<T>(
            &self,
            pick: impl Fn(&ghidra_rs::app::plugin::core::analysis::parity::Mismatch) -> Option<T>,
        ) -> Vec<(u64, T)> {
            self.diff.mismatched.iter().flat_map(|(entry, ms)| ms.iter().filter_map(&pick).map(|m| (*entry, m))).collect()
        }

        /// Asserts that every name mismatch is a DWARF name: the golden name is the last
        /// `.`-separated component of a loader symbol at the function's entry, and ours is a
        /// loader symbol there too. Returns how many there are.
        fn assert_names_are_dwarf_names(&self) -> usize {
            use ghidra_rs::app::plugin::core::analysis::parity::Mismatch;
            let names = self.mismatches(|m| match m {
                Mismatch::Name { golden, ours } => Some((golden.clone(), ours.clone())),
                _ => None,
            });
            for (entry, (golden, ours)) in &names {
                let at: Vec<&str> =
                    self.program.symbols.iter().filter(|s| s.address == *entry).map(|s| s.name.as_str()).collect();
                assert!(at.contains(&ours.as_str()), "{entry:x}: our name {ours} is not a symbol there: {at:?}");
                assert!(
                    at.iter().any(|n| n.rsplit('.').next() == Some(golden.as_str())),
                    "{entry:x}: golden name {golden} is not the DWARF name of a symbol there: {at:?}"
                );
            }
            names.len()
        }

        /// Asserts that, for the body mismatches, ours is a strict part of the golden body (the
        /// code that is missing is the code behind a jump table), and returns their entries.
        fn assert_bodies_are_missing_code_only(&self) -> Vec<u64> {
            use ghidra_rs::app::plugin::core::analysis::parity::Mismatch;
            let bodies = self.mismatches(|m| match m {
                Mismatch::Body { golden, ours } => Some((golden.clone(), ours.clone())),
                _ => None,
            });
            let inside = |(lo, hi): (u64, u64), ranges: &[(u64, u64)]| ranges.iter().any(|&(a, b)| a <= lo && hi <= b);
            for (entry, (golden, ours)) in &bodies {
                assert!(ours.iter().all(|r| inside(*r, golden)), "{entry:x}: our body {ours:x?} is not inside {golden:x?}");
                assert_ne!(golden, ours);
            }
            bodies.into_iter().map(|(entry, _)| entry).collect()
        }

        /// The entry of the golden function whose body holds `address`.
        fn golden_function_containing(&self, address: u64) -> Option<u64> {
            self.golden_functions.iter().find(|f| f.body.iter().any(|&(lo, hi)| lo <= address && address <= hi)).map(|f| f.entry)
        }
    }

    /// `funcs-thumb-O2` (zig cc, ARM code): the functions, thunks, bodies and references stock
    /// Ghidra finds are all found; the one difference is pinned (see [`ThumbGap`]).
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_thumb_o2_build_except_pinned_gaps() {
        use ghidra_rs::app::plugin::core::analysis::parity::{CallRow, Mismatch};
        let Some(p) = analyzed("default_analysis_matches_stock_ghidra_on_the_thumb_o2_build_except_pinned_gaps", "funcs-thumb-O2")
        else {
            return;
        };
        let gap = thumb_gap(&p, "funcs-thumb-O2");
        assert_eq!(gap.golden_functions.len(), 17, "9 functions of the program, 4 PLT thunks, 4 external thunks");
        assert!(gap.diff.missing.is_empty() && gap.diff.extra.is_empty(), "{}", gap.diff);
        // `die` ends in a call to the no-return `exit`: it is no-return here as in stock
        assert!(gap.mismatches(|m| matches!(m, Mismatch::NoReturn { .. }).then_some(())).is_empty(), "{}", gap.diff);
        // the DWARF import names every function as stock does
        assert_eq!(gap.assert_names_are_dwarf_names(), 0);
        assert!(gap.diff.mismatched.is_empty(), "{}", gap.diff);
        // every call/jump reference matches, including the PLT stubs' `ldr pc,[ip,#..]!` through
        // the import's GOT slot (`COMPUTED_CALL`: the thunk analysis places it before the
        // constant propagation, whose rerun then leaves it alone)
        assert_eq!(gap.missing_calls, Vec::<CallRow>::new());
        assert_eq!(gap.extra_calls, Vec::<CallRow>::new());
    }

    /// `funcs-thumb-O0`: 448 functions (zig's compiler runtime included); every one is found with
    /// its thunk flag, thunk target and external id; the differences are pinned (see [`ThumbGap`]).
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_thumb_o0_build_except_pinned_gaps() {
        use ghidra_rs::app::plugin::core::analysis::parity::{CallRow, Mismatch};
        // the functions whose body stock extends through a jump table (`add pc,r0,r1`)
        const JUMP_TABLE_FUNCTIONS: [u64; 32] = [
            0x27c70, 0x349a8, 0x34c90, 0x351d0, 0x35570, 0x372c8, 0x37890, 0x37bc0, 0x46b18, 0x46e10, 0x470a0, 0x47340, 0x51ea0,
            0x52a70, 0x53630, 0x53b10, 0x53f90, 0x5447c, 0x5514c, 0x55eb0, 0x563f0, 0x568d0, 0x56de4, 0x57808, 0x58100, 0x585d4,
            0x5898c, 0x58de0, 0x59ae0, 0x5a5b4, 0x5ab6c, 0x5afc8,
        ];
        let Some(p) = analyzed("default_analysis_matches_stock_ghidra_on_the_thumb_o0_build_except_pinned_gaps", "funcs-thumb-O0")
        else {
            return;
        };
        let gap = thumb_gap(&p, "funcs-thumb-O0");
        assert_eq!(gap.golden_functions.len(), 448);
        assert!(gap.diff.missing.is_empty() && gap.diff.extra.is_empty(), "{}", gap.diff);
        // no thunk flag, thunk target or external id differs
        assert!(
            gap.diff
                .mismatched
                .values()
                .flatten()
                .all(|m| matches!(m, Mismatch::Name { .. } | Mismatch::NoReturn { .. } | Mismatch::Body { .. })),
            "{}",
            gap.diff
        );
        assert_eq!(gap.assert_names_are_dwarf_names(), 47, "the functions the DWARF import leaves with their loader name");
        // the DWARF no-return attribute (`__chk_fail`, the `__gnu_thumb1_case_*` helpers) is imported
        assert!(gap.mismatches(|m| matches!(m, Mismatch::NoReturn { .. }).then_some(())).is_empty());
        assert_eq!(gap.assert_bodies_are_missing_code_only(), JUMP_TABLE_FUNCTIONS);

        // the PLT stubs' references (0x5eab8.. to 0x7f000..) match: as at -O2, no extra ones
        assert_eq!(gap.extra_calls, Vec::<CallRow>::new());
        let stub_calls: Vec<CallRow> = Vec::new();
        // every other missing reference is behind a jump table: the table's computed jumps (some
        // of them in functions whose body ours matches, as the targets are reached otherwise),
        // and the calls and jumps of the code only the table reaches, in a function whose body
        // stock extends
        let behind_tables: Vec<&CallRow> = gap.missing_calls.iter().filter(|r| !stub_calls.contains(r)).collect();
        assert_eq!(behind_tables.len(), 313, "the references behind the jump tables");
        let (table_jumps, code_behind): (Vec<_>, Vec<_>) = behind_tables.into_iter().partition(|r| r.ref_type == "COMPUTED_JUMP");
        assert_eq!(table_jumps.len(), 155);
        for r in &code_behind {
            let entry = gap.golden_function_containing(r.from).unwrap_or_else(|| panic!("{r:x?} is in no golden function"));
            assert!(JUMP_TABLE_FUNCTIONS.contains(&entry), "{r:x?} is in {entry:x}, whose body matches");
        }
        assert_eq!(code_behind.len(), 158);
    }

    /// `funcs-thumb-O2` (zig cc, `readelf -S`/`-r`) imports as `ARM:LE:32:v8` with its sections as
    /// blocks, the entry point disassembled, the `$a`/`$d` mapping symbols dropped (the extension
    /// keeps no program symbol for them but marks the `$a` addresses as code and sets `TMode` to
    /// ARM mode there), and its four `R_ARM_JUMP_SLOT` relocations applied: each `.got.plt` slot
    /// holds the address of the import's function in the EXTERNAL block.
    #[test]
    fn thumb_o2_imports_with_the_arm_language_its_blocks_symbols_and_relocations() {
        use ghidra_rs::program::model::address::AddressSetView;
        use ghidra_rs::program::model::lang::Language;
        use ghidra_rs::program::model::listing::{Program, ProgramContext};
        let test = "thumb_o2_imports_with_the_arm_language_its_blocks_symbols_and_relocations";
        let Some(dist) = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(test) else {
            return;
        };
        let p = import_elf(&funcs_fixture("funcs-thumb-O2"), &dist, AnalysisMode::None).unwrap();
        assert_eq!((p.language.as_str(), p.address_bits), ("ARM:LE:32:v8", 32));
        // readelf -S
        for (name, start) in [(".interp", 0x10174), (".dynsym", 0x101b0), (".rel.plt", 0x10310), (".text", 0x20360), (".plt", 0x20570), (".dynamic", 0x305d0), (".got", 0x30660), (".got.plt", 0x30664)] {
            let i = p.block_names.iter().position(|n| n == name).unwrap_or_else(|| panic!("no {name}: {:?}", p.block_names));
            assert_eq!(p.block_starts[i], start, "{name}");
        }
        // the entry point (readelf -h: 0x20360) is code
        assert!(p.instructions.iter().any(|i| i.start == 0x20360), "_start is disassembled");
        // readelf -s: `triple` is a local FUNC; the `$a`/`$d` mapping symbols are not kept
        assert!(p.symbols.iter().any(|s| s.name == "triple" && s.address == 0x20554));
        assert!(p.symbols.iter().any(|s| s.name == "main" && s.address == 0x204d4));
        assert!(!p.symbols.iter().any(|s| s.name.starts_with("$a") || s.name.starts_with("$d")), "{:?}", p.symbols);
        let db = p.live.as_ref().unwrap().program();
        // the 11 `$a` markers of the symbol table are in the importer's CodeMap
        let code_map = db.address_set_property("CodeMap");
        assert_eq!(code_map.num_addresses(), 11);
        assert!(code_map.contains(&f_addr(db, 0x20360)) && code_map.contains(&f_addr(db, 0x205c0)));
        // ... and each is ARM mode (TMode 0)
        {
            let context = db.get_program_context_store();
            let context = context.read().unwrap();
            let tmode = context.get_register("TMode").expect("the ARM language has TMode");
            for at in [0x20360, 0x203b0, 0x20570, 0x20590] {
                assert_eq!(context.get_value(&tmode, &f_addr(db, at), false), Some(0), "TMode at {at:x}");
            }
        }
        // readelf -r: .rel.plt entries at 0x30670..0x3067c are JUMP_SLOTs; each slot holds the
        // import's address in the EXTERNAL block (golden: external thunks at 0x31000..)
        let memory = Program::get_memory(db.as_ref()).unwrap();
        let slots: Vec<u32> = (0..4i64)
            .map(|n| {
                let mut bytes = [0u8; 4];
                assert_eq!(memory.get_bytes(&f_addr(db, 0x30670 + 4 * n), &mut bytes), 4);
                u32::from_le_bytes(bytes)
            })
            .collect();
        assert_eq!(slots, vec![0x31000, 0x31004, 0x31008, 0x3100c]);
        // the loader's markup typed the slots as pointers
        for n in 0..4u64 {
            let row = p.instructions.iter().find(|i| i.start == 0x30670 + 4 * n).expect("a row for the slot");
            assert_eq!((row.mnemonic.as_str(), row.len), ("addr", 4), "{row:?}");
        }
    }

    /// The `.plt` stubs are thunk functions named for the import they reach (the section's first
    /// entry, `PLT0`, is reached by no call and is no function), and a call to the no-return
    /// `exit`/`abort` thunks ends the function that makes it; the ARM constant reference analyzer
    /// (not the generic one) runs.
    #[test]
    fn thumb_plt_entries_are_thunks_to_the_imports() {
        let test = "thumb_plt_entries_are_thunks_to_the_imports";
        let Some(p) = analyzed(test, "funcs-thumb-O2") else { return };
        let functions = functions_of(&p);
        // golden: 0x20590 __libc_start_main, 0x205a0 abort (no-return), 0x205b0 printf, 0x205c0
        // exit (no-return); each is 12 bytes and thunks the import's EXTERNAL function
        for (addr, name, no_return) in
            [(0x20590, "__libc_start_main", false), (0x205a0, "abort", true), (0x205b0, "printf", false), (0x205c0, "exit", true)]
        {
            assert_eq!(functions[&addr], (name.to_string(), 12, true, no_return), "{addr:x}");
        }
        assert!(!functions.contains_key(&0x20570), "PLT0 is no function");
        assert!(p.analysis_tasks.iter().any(|t| t == "ARM Constant Reference Analyzer"), "{:?}", p.analysis_tasks);
        assert!(!p.analysis_tasks.iter().any(|t| t == "Basic Constant Reference Analyzer"), "{:?}", p.analysis_tasks);
        // `die` (0x204ac..0x204cf) ends at its call to `exit`
        assert_eq!((functions[&0x204ac].0.as_str(), functions[&0x204ac].1), ("die", 0x24));
    }

    /// Prints the full diff against stock Ghidra for every fixture (run with `--nocapture`); the
    /// known gaps are listed in docs/superpowers/plans/2026-11-29-slice1-function-analysis.md.
    #[test]
    fn parity_report_against_stock_ghidra() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_functions, parse_functions_tsv};
        for fixture in ["funcs-O0", "funcs-O2", "funcs-O0-pie", "funcs-O0-stripped"] {
            let Some(ours) = parity_rows("parity_report_against_stock_ghidra", fixture) else { return };
            let golden_path = funcs_fixture(&format!("{fixture}.ghidra-functions.tsv"));
            let golden = parse_functions_tsv(&std::fs::read_to_string(&golden_path).unwrap()).unwrap();
            eprintln!("==== {fixture}
{}", diff_functions(&golden, &ours));
        }
    }

    /// Our default analysis of `fixture` as frame rows (see `analysis::parity::frames_from_store`).
    fn parity_frames(test: &str, fixture: &str) -> Option<Vec<ghidra_rs::app::plugin::core::analysis::parity::FrameRow>> {
        let p = analyzed(test, fixture)?;
        let db = p.live.as_ref().expect("the live program stays open").program();
        Some(ghidra_rs::app::plugin::core::analysis::parity::frames_from_store(db))
    }

    /// Stack frames (calling convention, purge, local size, stack variables with their sizes and
    /// default names) match stock Ghidra 12.2 exactly on the stripped build and on every function
    /// of the unstripped builds but one: `_init`, which stock Ghidra gives the `__stdcall`
    /// convention when it applies the archive signature of `init` to it (the stripped build has no
    /// such name and no such difference). Applying the signature now sets `_init`'s stack purge of
    /// 0 as stock Ghidra does; where the convention comes from is not known (the archive's
    /// definition has an unknown calling convention), so that one difference is pinned: if it
    /// closes or anything else opens, this test fails.
    #[test]
    fn default_analysis_frames_match_stock_ghidra_except_the_init_calling_convention() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_frames, parse_frames_tsv, FrameMismatch};
        let test = "default_analysis_frames_match_stock_ghidra_except_the_init_calling_convention";
        for (fixture, init_entry) in
            [("funcs-O0", Some(0x401000u64)), ("funcs-O2", Some(0x401000)), ("funcs-O0-pie", Some(0x101000)), ("funcs-O0-stripped", None)]
        {
            let Some(ours) = parity_frames(test, fixture) else { return };
            let golden_path = funcs_fixture(&format!("{fixture}.ghidra-frames.tsv"));
            let golden = parse_frames_tsv(&std::fs::read_to_string(&golden_path).unwrap()).unwrap();
            let diff = diff_frames(&golden, &ours);
            assert!(diff.missing.is_empty() && diff.extra.is_empty(), "{fixture}:\n{diff}");
            match init_entry {
                Some(entry) => {
                    assert_eq!(diff.mismatched.len(), 1, "{fixture}:\n{diff}");
                    assert_eq!(
                        diff.mismatched[&entry],
                        vec![FrameMismatch::CallingConvention { golden: "__stdcall".into(), ours: "unknown".into() }],
                        "{fixture}"
                    );
                }
                None => assert!(diff.is_empty(), "{fixture}:\n{diff}"),
            }
        }
    }

    /// Prints the stack-frame diff against stock Ghidra for every fixture (run with
    /// `--nocapture`).
    #[test]
    fn frames_parity_report_against_stock_ghidra() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_frames, parse_frames_tsv};
        for fixture in ["funcs-O0", "funcs-O2", "funcs-O0-pie", "funcs-O0-stripped"] {
            let Some(ours) = parity_frames("frames_parity_report_against_stock_ghidra", fixture) else { return };
            let golden_path = funcs_fixture(&format!("{fixture}.ghidra-frames.tsv"));
            let golden = parse_frames_tsv(&std::fs::read_to_string(&golden_path).unwrap()).unwrap();
            eprintln!("==== {fixture} frames: golden {} ours {}", golden.len(), ours.len());
            eprintln!("{}", diff_frames(&golden, &ours));
        }
    }

    // ---- DWARF (the `gcc -g` builds) ----

    /// The ELF loader cannot make memory blocks of the non-loaded `.debug_*` sections of a
    /// `gcc -g` build (that needs overlay spaces), but the program keeps the file's bytes, in
    /// which the DWARF analyzer finds them.
    #[test]
    fn the_imported_dwarf_build_is_recognized_as_having_dwarf_in_its_file_bytes() {
        use ghidra_rs::format::dwarf::dwarf_program::DWARFProgram;
        let test = "the_imported_dwarf_build_is_recognized_as_having_dwarf_in_its_file_bytes";
        let Some(dist) = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(test) else {
            return;
        };
        let p = import_elf(&funcs_fixture("funcs-O0-g"), &dist, AnalysisMode::None).unwrap();
        let db: &ProgramDB = p.live.as_ref().expect("the live program stays open").program();
        assert!(DWARFProgram::is_dwarf(db));
        let plain = import_elf(&funcs_fixture("funcs-O0"), &dist, AnalysisMode::None).unwrap();
        let plain_db: &ProgramDB = plain.live.as_ref().expect("the live program stays open").program();
        assert!(!DWARFProgram::is_dwarf(plain_db), "the build without -g has no DWARF");
    }

    /// The functions that stock Ghidra's frames and prototypes give a calling convention that
    /// ours lack: the ones with a `.debug_info` signature, and `_init` (whose archive signature
    /// stock Ghidra gives `__stdcall`). Per fixture: `(fixture, entries)`.
    const DWARF_BUILDS: [(&str, [u64; 8]); 2] = [
        ("funcs-O0-g", [0x401000, 0x401156, 0x401171, 0x4011a0, 0x4011b6, 0x4011d6, 0x401263, 0x401295]),
        ("funcs-O2-g", [0x401000, 0x401070, 0x4011d0, 0x4011e0, 0x4011f0, 0x401220, 0x401230, 0x401250]),
    ];

    /// With the DWARF analyzer, functions (entry, name, thunk target, no-return flag, body) and
    /// call/jump references match stock Ghidra 12.2 exactly on both `gcc -g` builds -- including
    /// `die` being no-return from its `DW_AT_noreturn` at `-O0`, where the build without debug
    /// information has it returning.
    #[test]
    fn default_analysis_functions_and_calls_match_stock_ghidra_on_the_dwarf_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_calls, diff_functions, parse_calls_tsv, parse_functions_tsv};
        let test = "default_analysis_functions_and_calls_match_stock_ghidra_on_the_dwarf_builds";
        for (fixture, _) in DWARF_BUILDS {
            let Some(p) = analyzed(test, fixture) else { return };
            assert!(p.analysis_tasks.iter().any(|t| t == "DWARF"), "{fixture}: {:?}", p.analysis_tasks);
            let golden = parse_functions_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-functions.tsv"))).unwrap())
                .unwrap();
            let ours: Vec<_> = parity_rows_of(&p).into_iter().filter(|f| golden.iter().any(|g| g.entry == f.entry)).collect();
            let diff = diff_functions(&golden, &ours);
            assert!(diff.is_empty(), "{fixture} functions differ from stock Ghidra:\n{diff}");
            let golden_calls =
                parse_calls_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-calls.tsv"))).unwrap()).unwrap();
            let (missing, extra) = diff_calls(&golden_calls, &parity_calls_of(&p));
            assert!(missing.is_empty() && extra.is_empty(), "{fixture}: missing {missing:x?}, extra {extra:x?}");
        }
    }

    /// Function signatures (name, `IMPORTED` source, prototype) of the `gcc -g` builds -- the
    /// parameter names and types, `char * *`, the `_func_int_int *` of a function pointer and the
    /// `noreturn` of `die` -- match stock Ghidra 12.2 on every function but for one thing: stock
    /// Ghidra also gives each of the DWARF functions (and `_init`) the `__stdcall` calling
    /// convention, which comes from its decompiler-based calling convention analysis (the DWARF
    /// import itself leaves the convention unset) and is not ported. Pinned to exactly those
    /// entries: if the convention comes in, or anything else differs, this fails.
    #[test]
    fn default_analysis_signatures_match_stock_ghidra_on_the_dwarf_builds_except_the_calling_convention() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_signatures, parse_signatures_tsv, SignatureMismatch};
        let test = "default_analysis_signatures_match_stock_ghidra_on_the_dwarf_builds_except_the_calling_convention";
        for (fixture, convention_entries) in DWARF_BUILDS {
            let Some(ours) = parity_signatures(test, fixture) else { return };
            let golden = parse_signatures_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-signatures.tsv"))).unwrap())
                .unwrap();
            let diff = diff_signatures(&golden, &ours);
            assert!(diff.missing.is_empty() && diff.extra.is_empty(), "{fixture}:\n{diff}");
            let expected: std::collections::BTreeMap<String, Vec<SignatureMismatch>> = golden
                .iter()
                .filter(|row| convention_entries.contains(&u64::from_str_radix(&row.entry, 16).unwrap_or(u64::MAX)))
                .map(|row| {
                    assert!(row.prototype.contains(" __stdcall "), "{fixture}: {row:?}");
                    (
                        row.entry.clone(),
                        vec![SignatureMismatch::Prototype {
                            golden: row.prototype.clone(),
                            ours: row.prototype.replacen(" __stdcall ", " ", 1),
                        }],
                    )
                })
                .collect();
            assert_eq!(expected.len(), 8, "{fixture}");
            assert_eq!(diff.mismatched, expected, "{fixture}:\n{diff}");
        }
    }

    /// Stack frames (purge, local size, and the stack variables: the spilled parameters as
    /// `<name>_local`, and `sum`) of the `gcc -g` builds match stock Ghidra 12.2 on every function,
    /// but for the `__stdcall` convention stock Ghidra also sets on the DWARF functions and `_init`
    /// (see the signatures test). Pinned to exactly those entries.
    #[test]
    fn default_analysis_frames_match_stock_ghidra_on_the_dwarf_builds_except_the_calling_convention() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_frames, parse_frames_tsv, FrameMismatch};
        let test = "default_analysis_frames_match_stock_ghidra_on_the_dwarf_builds_except_the_calling_convention";
        for (fixture, convention_entries) in DWARF_BUILDS {
            let Some(ours) = parity_frames(test, fixture) else { return };
            let golden = parse_frames_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-frames.tsv"))).unwrap()).unwrap();
            let diff = diff_frames(&golden, &ours);
            assert!(diff.missing.is_empty() && diff.extra.is_empty(), "{fixture}:\n{diff}");
            let expected: std::collections::BTreeMap<u64, Vec<FrameMismatch>> = convention_entries
                .iter()
                .filter(|entry| golden.iter().any(|g| g.entry == **entry && g.calling_convention == "__stdcall"))
                .map(|entry| (*entry, vec![FrameMismatch::CallingConvention { golden: "__stdcall".into(), ours: "unknown".into() }]))
                .collect();
            assert_eq!(expected.len(), 8, "{fixture}");
            assert_eq!(diff.mismatched, expected, "{fixture}:\n{diff}");
        }
    }

    /// Prints the function, signature and frame diffs against stock Ghidra for the `gcc -g`
    /// builds (run with `--nocapture`).
    #[test]
    fn dwarf_parity_report_against_stock_ghidra() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_frames, diff_functions, diff_signatures, frames_from_store, parse_frames_tsv, parse_functions_tsv,
            parse_signatures_tsv, signatures_from_program,
        };
        for (fixture, _) in DWARF_BUILDS {
            let Some(p) = analyzed("dwarf_parity_report_against_stock_ghidra", fixture) else { return };
            let read = |ext: &str| std::fs::read_to_string(funcs_fixture(&format!("{fixture}.{ext}"))).unwrap();
            let db = p.live.as_ref().unwrap().program();
            eprintln!("==== {fixture} functions");
            let golden = parse_functions_tsv(&read("ghidra-functions.tsv")).unwrap();
            eprintln!("{}", diff_functions(&golden, &parity_rows_of(&p)));
            eprintln!("==== {fixture} signatures");
            let golden = parse_signatures_tsv(&read("ghidra-signatures.tsv")).unwrap();
            eprintln!("{}", diff_signatures(&golden, &signatures_from_program(db)));
            eprintln!("==== {fixture} frames");
            let golden = parse_frames_tsv(&read("ghidra-frames.tsv")).unwrap();
            eprintln!("{}", diff_frames(&golden, &frames_from_store(db)));
        }
    }

    // ---- PE ----

    fn pe_fixture(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures/pe").join(name)
    }

    fn analyzed_pe(test: &str, fixture: &str, analysis: AnalysisMode) -> Option<ImportedProgram> {
        let dist = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(test)?;
        Some(import_pe(&pe_fixture(fixture), &dist, analysis).unwrap())
    }

    /// Prints the function and call/jump diffs against stock Ghidra for the PE fixtures (run with
    /// `--nocapture`).
    #[test]
    fn pe_parity_report_against_stock_ghidra() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_calls, diff_functions, parse_calls_tsv, parse_functions_tsv};
        for fixture in ["funcs-O0.exe", "funcs-O2.exe"] {
            let Some(p) = analyzed_pe("pe_parity_report_against_stock_ghidra", fixture, AnalysisMode::Default) else { return };
            let golden = parse_functions_tsv(&std::fs::read_to_string(pe_fixture(&format!("{fixture}.ghidra-functions.tsv"))).unwrap()).unwrap();
            let ours = parity_rows_of(&p);
            eprintln!("==== {fixture}: golden {} functions, ours {}\n{}", golden.len(), ours.len(), diff_functions(&golden, &ours));
            let golden_calls = parse_calls_tsv(&std::fs::read_to_string(pe_fixture(&format!("{fixture}.ghidra-calls.tsv"))).unwrap()).unwrap();
            let our_calls = parity_calls_of(&p);
            let (missing, extra) = diff_calls(&golden_calls, &our_calls);
            eprintln!("==== {fixture} calls: golden {} ours {}, missing {} extra {}", golden_calls.len(), our_calls.len(), missing.len(), extra.len());
            for r in &missing {
                eprintln!("missing {:08x} -> {}{:08x} {}", r.from, if r.to_external { "external:" } else { "" }, r.to, r.ref_type);
            }
            for r in &extra {
                eprintln!("extra   {:08x} -> {}{:08x} {}", r.from, if r.to_external { "external:" } else { "" }, r.to, r.ref_type);
            }
        }
    }

    /// Prints the defined-data and stack-frame diffs against stock Ghidra for the PE fixtures (run
    /// with `--nocapture`).
    #[test]
    fn pe_data_and_frames_parity_report_against_stock_ghidra() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_data, diff_frames, frames_from_store, parse_data_tsv, parse_frames_tsv,
        };
        for fixture in ["funcs-O0.exe", "funcs-O2.exe"] {
            let Some(p) = analyzed_pe("pe_data_and_frames_parity_report_against_stock_ghidra", fixture, AnalysisMode::Default) else {
                return;
            };
            let golden = parse_data_tsv(&std::fs::read_to_string(pe_fixture(&format!("{fixture}.ghidra-data.tsv"))).unwrap()).unwrap();
            let ours = parity_data_of(&p);
            let diff = diff_data(&golden, &ours);
            eprintln!(
                "==== {fixture} data: golden {} ours {} missing {} extra {} mismatched {}
{diff}",
                golden.len(),
                ours.len(),
                diff.missing.len(),
                diff.extra.len(),
                diff.mismatched.len()
            );
            eprintln!("---- {fixture} data gap summary: {:?}", data_gap_summary(&diff));
            let db = p.live.as_ref().unwrap().program();
            let golden = parse_frames_tsv(&std::fs::read_to_string(pe_fixture(&format!("{fixture}.ghidra-frames.tsv"))).unwrap()).unwrap();
            let ours = frames_from_store(db);
            eprintln!("==== {fixture} frames: golden {} ours {}
{}", golden.len(), ours.len(), diff_frames(&golden, &ours));
        }
    }

    /// `funcs-O0.exe` (x86-64 PE32+, zig cc / MinGW-w64) imports with the blocks of its headers
    /// (`funcs-O0.exe.headers.txt`), the loader's `.pdata` functions, the labels the loader gives the
    /// entry point and the TLS callbacks, and code disassembled from those entry points.
    #[test]
    fn funcs_o0_exe_imports_with_its_blocks_entry_point_and_pdata_functions() {
        let Some(p) = analyzed_pe(
            "funcs_o0_exe_imports_with_its_blocks_entry_point_and_pdata_functions",
            "funcs-O0.exe",
            AnalysisMode::None,
        ) else {
            return;
        };
        assert_eq!((p.name.as_str(), p.language.as_str(), p.address_bits), ("funcs-O0.exe", "x86:LE:64:default", 64));
        // the headers block and the section table of the headers file
        let expected = [
            ("Headers", 0x1_4000_0000_u64),
            (".text", 0x1_4000_1000),
            (".rdata", 0x1_4002_a000),
            (".buildid", 0x1_4003_6000),
            (".data", 0x1_4003_7000),
            (".pdata", 0x1_4003_9000),
            (".tls", 0x1_4003_b000),
            (".reloc", 0x1_4003_c000),
        ];
        let blocks: Vec<(&str, u64)> = p.block_names.iter().map(String::as_str).zip(p.block_starts.iter().copied()).collect();
        assert_eq!(blocks, expected);
        // the Program Tree reads the same
        assert_eq!(p.blocks.len(), p.block_names.len());

        // the entry point and the TLS callbacks are named by the loader (Imported), the other
        // `.pdata` functions by address
        for (address, name) in [(0x1_4000_15f0_u64, "entry"), (0x1_4000_1670, "tls_callback_0"), (0x1_4000_1700, "tls_callback_1")] {
            let s = p.symbols.iter().find(|s| s.address == address && s.name == name).unwrap_or_else(|| panic!("no {name}"));
            assert_eq!((s.kind.as_str(), s.source.as_str()), ("Function", "Imported"), "{name}");
        }
        let functions = functions_of(&p);
        // `.pdata` has 502 entries (exception_entries in the headers file)
        assert_eq!(functions.len(), 502);
        assert_eq!(functions[&0x1_4000_1000].0, "FUN_140001000");
        assert_eq!(functions[&0x1_4000_15f0].0, "entry");

        // code was disassembled from the external entry points: the entry point and both callbacks
        for address in [0x1_4000_15f0_u64, 0x1_4000_1670, 0x1_4000_1700] {
            assert!(p.instructions.iter().any(|i| i.start == address), "no instruction at {address:x}");
        }
        // an import's IAT slot reads as the pointer to its external function: `_set_new_mode` is the
        // first import, its slot the first entry of the import address table (0x33738)
        let slot = p.instructions.iter().find(|u| u.start == 0x1_4003_3738).expect("the first IAT slot is defined data");
        assert_eq!((slot.mnemonic.as_str(), slot.len), ("addr", 8), "{slot:?}");
    }

    /// The functions of `funcs-O0.exe` with a `switch` through a jump table (a `JMP reg` the
    /// decompiler-based switch analysis resolves): our body lacks the case blocks.
    const PE_SWITCH_FUNCTIONS_O0: [u64; 34] = [
                    0x1_4000_10a0, 0x1_4000_1a60, 0x1_4000_cf80, 0x1_4000_d200, 0x1_4000_d7c0, 0x1_4000_da20,
                    0x1_4000_e780, 0x1_4000_ece0, 0x1_4000_ef20, 0x1_4001_72f0, 0x1_4001_7580, 0x1_4001_7850,
                    0x1_4001_7a20, 0x1_4001_fc00, 0x1_4002_0020, 0x1_4002_0510, 0x1_4002_08f0, 0x1_4002_0c90,
                    0x1_4002_10c0, 0x1_4002_1560, 0x1_4002_1b00, 0x1_4002_1f30, 0x1_4002_2320, 0x1_4002_2720,
                    0x1_4002_2d10, 0x1_4002_31a0, 0x1_4002_3630, 0x1_4002_3a00, 0x1_4002_3e20, 0x1_4002_4520,
                    0x1_4002_4b50, 0x1_4002_5080, 0x1_4002_54d0, 0x1_4002_8900,
    ];

    /// The same for `funcs-O2.exe`.
    const PE_SWITCH_FUNCTIONS_O2: [u64; 33] = [
                    0x1_4000_1a60, 0x1_4000_cf40, 0x1_4000_d1c0, 0x1_4000_d780, 0x1_4000_d9e0, 0x1_4000_e740,
                    0x1_4000_eca0, 0x1_4000_eee0, 0x1_4001_72b0, 0x1_4001_7540, 0x1_4001_7810, 0x1_4001_79e0,
                    0x1_4001_fbc0, 0x1_4001_ffe0, 0x1_4002_04d0, 0x1_4002_08b0, 0x1_4002_0c50, 0x1_4002_1080,
                    0x1_4002_1520, 0x1_4002_1ac0, 0x1_4002_1ef0, 0x1_4002_22e0, 0x1_4002_26e0, 0x1_4002_2cd0,
                    0x1_4002_3160, 0x1_4002_35f0, 0x1_4002_39c0, 0x1_4002_3de0, 0x1_4002_44e0, 0x1_4002_4b10,
                    0x1_4002_5040, 0x1_4002_5490, 0x1_4002_88c0,
    ];

    /// The default analysis of `funcs-O0.exe`/`funcs-O2.exe` against the stock Ghidra 12.2 goldens
    /// (`*.ghidra-functions.tsv`, `*.ghidra-calls.tsv`): every one of the 532 functions (502 `.pdata`
    /// functions, 29 import thunks and the `entry`... one) is found, none other, with the same names,
    /// thunk targets (the `external:N` ids of the imports) and no-return flags, except
    ///
    /// * the functions with a `switch` through a jump table, whose cases stock Ghidra reaches with
    ///   the decompiler-based switch analysis (not ported): our body lacks the case blocks, and the
    ///   `COMPUTED_JUMP`/jump/call references out of them are missing.
    ///
    /// (Flow after calls of the no-return import thunks, and the functions that only call them,
    /// used to differ too; the Call-Fixup Installer's no-return repair closed both. The empty
    /// categories stay pinned so a regression in either fails.)
    ///
    /// They are pinned exactly, so any other difference, or closing one of these, fails.
    #[test]
    fn pe_default_analysis_matches_stock_ghidra_but_for_switches_and_flow_after_no_return_calls() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_functions, parse_calls_tsv, parse_functions_tsv, Mismatch,
        };
        // (fixture, body one byte too long, body one byte too long and missing case blocks,
        //  body missing case blocks, golden no-return, missing calls by type)
        type Pinned = (
            &'static str,
            Vec<u64>,
            Vec<u64>,
            Vec<u64>,
            Vec<u64>,
            Vec<(&'static str, usize)>,
        );
        let pinned: Vec<Pinned> = vec![
            (
                "funcs-O0.exe",
                vec![],
                vec![],
                PE_SWITCH_FUNCTIONS_O0.to_vec(),
                vec![],
                vec![
                    ("COMPUTED_CALL", 10),
                    ("COMPUTED_JUMP", 163),
                    ("CONDITIONAL_JUMP", 20),
                    ("UNCONDITIONAL_CALL", 64),
                    ("UNCONDITIONAL_JUMP", 111),
                ],
            ),
            (
                "funcs-O2.exe",
                vec![],
                vec![],
                PE_SWITCH_FUNCTIONS_O2.to_vec(),
                vec![],
                vec![
                    ("COMPUTED_CALL", 10),
                    ("COMPUTED_JUMP", 156),
                    ("CONDITIONAL_JUMP", 20),
                    ("UNCONDITIONAL_CALL", 64),
                    ("UNCONDITIONAL_JUMP", 104),
                ],
            ),
        ];
        for (fixture, one_byte_long, one_byte_long_and_blocks, blocks_only, golden_no_return, missing_calls) in pinned {
            let Some(p) = analyzed_pe(
                "pe_default_analysis_matches_stock_ghidra_but_for_switches_and_flow_after_no_return_calls",
                fixture,
                AnalysisMode::Default,
            ) else {
                return;
            };
            let golden = parse_functions_tsv(&std::fs::read_to_string(pe_fixture(&format!("{fixture}.ghidra-functions.tsv"))).unwrap())
                .unwrap();
            let ours = parity_rows_of(&p);
            let diff = diff_functions(&golden, &ours);
            assert_eq!(golden.len(), 532, "{fixture}");
            assert!(diff.missing.is_empty(), "{fixture}: functions only stock Ghidra has:\n{diff}");
            assert!(diff.extra.is_empty(), "{fixture}: functions stock Ghidra does not have:\n{diff}");

            let (mut long, mut long_and_blocks, mut blocks, mut no_return) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
            for (entry, mismatches) in &diff.mismatched {
                for mismatch in mismatches {
                    match mismatch {
                        Mismatch::NoReturn { golden: true, ours: false } => no_return.push(*entry),
                        Mismatch::Body { golden, ours } => {
                            let covered = |r: &(u64, u64)| golden.iter().any(|g| g.0 <= r.0 && r.1 <= g.1);
                            let same_but_last = golden.len() == ours.len()
                                && golden[..golden.len() - 1] == ours[..ours.len() - 1]
                                && ours[ours.len() - 1] == (golden[golden.len() - 1].0, golden[golden.len() - 1].1 + 1);
                            if same_but_last {
                                long.push(*entry);
                            } else if ours.iter().all(covered) {
                                blocks.push(*entry);
                            } else if ours.split_last().is_some_and(|(last, rest)| {
                                rest.iter().all(covered) && last.0 >= golden[golden.len() - 1].0 && last.1 == golden[golden.len() - 1].1 + 1
                            }) {
                                long_and_blocks.push(*entry);
                            } else {
                                panic!("{fixture}: unexplained body difference at {entry:x}:\n{diff}");
                            }
                        }
                        other => panic!("{fixture}: unexplained difference at {entry:x}: {other:?}\n{diff}"),
                    }
                }
            }
            assert_eq!(long, one_byte_long, "{fixture}: body one byte too long");
            assert_eq!(long_and_blocks, one_byte_long_and_blocks, "{fixture}: body one byte too long and missing case blocks");
            assert_eq!(blocks, blocks_only, "{fixture}: body missing case blocks");
            assert_eq!(no_return, golden_no_return, "{fixture}: no-return functions not discovered");

            // the references: nothing extra, and what is missing leaves the functions that differ
            // or is a jump table's
            let golden_calls =
                parse_calls_tsv(&std::fs::read_to_string(pe_fixture(&format!("{fixture}.ghidra-calls.tsv"))).unwrap()).unwrap();
            let (missing, extra) = diff_calls(&golden_calls, &parity_calls_of(&p));
            assert!(extra.is_empty(), "{fixture}: references stock Ghidra does not have: {extra:x?}");
            let mut by_type: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
            for row in &missing {
                *by_type.entry(row.ref_type.as_str()).or_default() += 1;
                let function = golden
                    .iter()
                    .find(|f| f.body.iter().any(|&(lo, hi)| lo <= row.from && row.from <= hi))
                    .unwrap_or_else(|| panic!("{fixture}: missing reference from outside every function: {row:?}"));
                // a switch whose cases the function's body reaches by other flows still lacks the
                // jump table's references
                assert!(
                    diff.mismatched.contains_key(&function.entry) || row.ref_type == "COMPUTED_JUMP",
                    "{fixture}: {:x} -> {:x} {} is missing from a function that matches",
                    row.from,
                    row.to,
                    row.ref_type
                );
            }
            assert_eq!(by_type.into_iter().collect::<Vec<_>>(), missing_calls, "{fixture}: missing references by type");
        }
    }

    /// The stack frames of `funcs-O0.exe`/`funcs-O2.exe` against the stock Ghidra 12.2 goldens
    /// (`*.ghidra-frames.tsv`): the same 503 functions, and every purge, local size and stack
    /// variable matches except
    ///
    /// * the calling convention of every function: stock Ghidra's decompiler-based "Call
    ///   Convention ID" analysis (`DecompilerParallelConventionAnalysisCmd`) gives each
    ///   `__fastcall`, where the convention stays unknown here (the decompiler is not ported);
    /// * the stack parameter `param_5` (offset 40, 8 bytes, from a `[RBP + 0x60]` read of the
    ///   fifth argument) that stock Ghidra's decompiler-based parameter analysis adds to ten
    ///   functions; ours has every other variable of those;
    /// * the functions with a `switch` through a jump table, whose case blocks (and the stack
    ///   variables and frame size they imply) are reached only by the decompiler-based switch
    ///   analysis: sixteen functions miss variables, and thirteen of them a smaller local size.
    ///
    /// They are pinned exactly, so any other difference, or closing one of these, fails.
    #[test]
    fn pe_frames_match_stock_ghidra_but_for_decompiler_results() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_frames, parse_frames_tsv, FrameMismatch};
        // (fixture, switch functions, switch functions with a smaller local size, param_5 functions)
        type Pinned = (&'static str, &'static [u64], Vec<(u64, i32, i32)>, Vec<u64>);
        let pinned: Vec<Pinned> = vec![
            (
                "funcs-O0.exe",
                &PE_SWITCH_FUNCTIONS_O0,
                vec![
                    (0x1_4002_0020, 256, 208),
                    (0x1_4002_0510, 96, 64),
                    (0x1_4002_08f0, 96, 64),
                    (0x1_4002_0c90, 96, 64),
                    (0x1_4002_10c0, 144, 128),
                    (0x1_4002_1560, 272, 224),
                    (0x1_4002_1b00, 96, 64),
                    (0x1_4002_1f30, 96, 64),
                    (0x1_4002_2320, 96, 64),
                    (0x1_4002_2720, 336, 272),
                    (0x1_4002_2d10, 192, 136),
                    (0x1_4002_3e20, 320, 256),
                    (0x1_4002_4520, 288, 256),
                ],
                vec![
                    0x1_4000_1720, 0x1_4000_1930, 0x1_4000_8a80, 0x1_4001_8450, 0x1_4001_8e70, 0x1_4001_9c50,
                    0x1_4001_a7d0, 0x1_4001_ae90, 0x1_4001_b2d0, 0x1_4002_7040,
                ],
            ),
            (
                "funcs-O2.exe",
                &PE_SWITCH_FUNCTIONS_O2,
                vec![
                    (0x1_4001_ffe0, 256, 208),
                    (0x1_4002_04d0, 96, 64),
                    (0x1_4002_08b0, 96, 64),
                    (0x1_4002_0c50, 96, 64),
                    (0x1_4002_1080, 144, 128),
                    (0x1_4002_1520, 272, 224),
                    (0x1_4002_1ac0, 96, 64),
                    (0x1_4002_1ef0, 96, 64),
                    (0x1_4002_22e0, 96, 64),
                    (0x1_4002_26e0, 336, 272),
                    (0x1_4002_2cd0, 192, 136),
                    (0x1_4002_3de0, 320, 256),
                    (0x1_4002_44e0, 288, 256),
                ],
                vec![
                    0x1_4000_1720, 0x1_4000_1930, 0x1_4000_8a40, 0x1_4001_8410, 0x1_4001_8e30, 0x1_4001_9c10,
                    0x1_4001_a790, 0x1_4001_ae50, 0x1_4001_b290, 0x1_4002_7000,
                ],
            ),
        ];
        let param_5 = ghidra_rs::app::plugin::core::analysis::parity::FrameVariableRow {
            offset: 40,
            length: 8,
            name: "param_5".to_string(),
        };
        for (fixture, switch_functions, local_sizes, param_5_functions) in pinned {
            let Some(p) = analyzed_pe("pe_frames_match_stock_ghidra_but_for_decompiler_results", fixture, AnalysisMode::Default)
            else {
                return;
            };
            let golden =
                parse_frames_tsv(&std::fs::read_to_string(pe_fixture(&format!("{fixture}.ghidra-frames.tsv"))).unwrap()).unwrap();
            assert_eq!(golden.len(), 503, "{fixture}");
            let ours = ghidra_rs::app::plugin::core::analysis::parity::frames_from_store(p.live.as_ref().unwrap().program());
            let diff = diff_frames(&golden, &ours);
            assert!(diff.missing.is_empty() && diff.extra.is_empty(), "{fixture}:
{diff}");

            let (mut conventions, mut sizes, mut switch_variables, mut params) = (0, Vec::new(), Vec::new(), Vec::new());
            for (entry, mismatches) in &diff.mismatched {
                for mismatch in mismatches {
                    match mismatch {
                        FrameMismatch::CallingConvention { golden, ours } if golden == "__fastcall" && ours == "unknown" => {
                            conventions += 1
                        }
                        FrameMismatch::LocalSize { golden, ours } => sizes.push((*entry, *golden, *ours)),
                        FrameMismatch::Variables { golden, ours } => {
                            let only_param_5 = golden.iter().filter(|v| !ours.contains(v)).eq([&param_5])
                                && ours.iter().all(|v| golden.contains(v));
                            if only_param_5 {
                                params.push(*entry);
                            } else {
                                switch_variables.push(*entry);
                            }
                        }
                        other => panic!("{fixture}: unexplained difference at {entry:x}: {other:?}"),
                    }
                }
            }
            assert_eq!(conventions, golden.len(), "{fixture}: every function's calling convention");
            assert_eq!(sizes, local_sizes, "{fixture}: smaller local sizes");
            assert_eq!(params, param_5_functions, "{fixture}: functions missing param_5");
            // the other variable differences are in switch functions, all of which have the
            // smaller-size ones among them
            assert_eq!(switch_variables.len(), 16, "{fixture}: switch functions missing variables");
            assert!(switch_variables.iter().all(|f| switch_functions.contains(f)), "{fixture}: {switch_variables:x?}");
            assert!(sizes.iter().all(|(f, ..)| switch_variables.contains(f)), "{fixture}");
        }
    }

    /// The defined data of `funcs-O0.exe`/`funcs-O2.exe` against the stock Ghidra 12.2 goldens
    /// (`*.ghidra-data.tsv`): we define nothing stock Ghidra does not, and every row of the
    /// golden is ours with the same length and data type (the PE headers, `.pdata` entries and
    /// their `PEx64_UnwindInfo`, the import tables, the TLS directory, and the Thread Environment
    /// Block the `TEBAnalyzer` lays down at `0xff00000000`) except
    ///
    /// * `uint`: the 4-byte entries of the jump tables of the `switch` functions, which stock
    ///   Ghidra's decompiler-based switch analysis finds (the decompiler is not ported; the
    ///   same functions are pinned in `pe_default_analysis_matches_stock_ghidra_but_for_...`);
    /// * `string`: the seven error messages of the C runtime that nothing references directly are
    ///   defined by the "ASCII Strings" analyzer (`StringsAnalyzer`), as stock Ghidra does;
    ///   what remains is a string that code references (`14002a373`), which the golden has one
    ///   pad byte longer (the analyzer leaves a string that exists as it is);
    /// * `undefined8`, `undefined4` and `undefined *` rows (and the `undefined4`/`undefined1` that
    ///   stock Ghidra splits `1400334b0`'s `undefined8` into): data that only code in the `switch`
    ///   case blocks references, and two pointers in the table at `14002a0f0`/`140037048` that
    ///   stock Ghidra types as `pointer` where we leave the `undefined8` the constant
    ///   propagation made;
    /// * `DotNetPdbInfo`: the CodeView record of the debug directory (`DebugCodeView`'s markup,
    ///   which needs `PdbInfoDotNet`, is not ported); and with it unmarked, the "ASCII Strings"
    ///   analyzer defines the 16 bytes of its PDB path (`funcs-O2.pdb`, which the string model
    ///   scores -4.81 against a threshold of -4.88; `funcs-O0.pdb` scores -4.98, so is not
    ///   defined) as a `string`, the one row we have that stock Ghidra does not.
    ///
    /// They are pinned exactly, so any other difference, or closing one of these, fails.
    #[test]
    fn pe_defined_data_matches_stock_ghidra_but_for_the_pinned_gaps() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_data, parse_data_tsv};
        // (fixture, rows with another length or type: address, golden, ours; missing rows by type;
        // rows only we have: address, length and type)
        type Pinned = (
            &'static str,
            [(&'static str, &'static str, &'static str); 5],
            Vec<(String, usize)>,
            &'static [(&'static str, &'static str)],
        );
        let gaps = |uint: usize| -> Vec<(String, usize)> {
            [
                ("DotNetPdbInfo", 1),
                ("uint", uint),
                ("undefined *", 2),
                ("undefined4", 1),
                ("undefined8", 6),
            ]
            .iter()
            .map(|(t, n)| (t.to_string(), *n))
            .collect()
        };
        let pinned: Vec<Pinned> = vec![
            (
                "funcs-O0.exe",
                [
                    ("14002a0f0", "8 pointer", "8 undefined8"),
                    ("14002a373", "29 string", "28 string"),
                    ("1400334b0", "4 undefined4", "8 undefined8"),
                    ("1400334b8", "1 undefined1", "8 undefined8"),
                    ("140037048", "8 pointer", "8 undefined8"),
                ],
                gaps(163),
                &[],
            ),
            (
                "funcs-O2.exe",
                [
                    ("14002a110", "8 pointer", "8 undefined8"),
                    ("14002a393", "29 string", "28 string"),
                    ("1400334d0", "4 undefined4", "8 undefined8"),
                    ("1400334d8", "1 undefined1", "8 undefined8"),
                    ("140037048", "8 pointer", "8 undefined8"),
                ],
                gaps(156),
                &[("140036050", "16 string")],
            ),
        ];
        for (fixture, mismatched, missing, extra) in pinned {
            let Some(p) = analyzed_pe("pe_defined_data_matches_stock_ghidra_but_for_the_pinned_gaps", fixture, AnalysisMode::Default)
            else {
                return;
            };
            let golden =
                parse_data_tsv(&std::fs::read_to_string(pe_fixture(&format!("{fixture}.ghidra-data.tsv"))).unwrap()).unwrap();
            let diff = diff_data(&golden, &parity_data_of(&p));
            let extra_rows: Vec<(String, String)> =
                diff.extra.iter().map(|r| (r.address.clone(), format!("{} {}", r.length, r.data_type))).collect();
            let expected_extra: Vec<(String, String)> =
                extra.iter().map(|(a, t)| (a.to_string(), t.to_string())).collect();
            assert_eq!(extra_rows, expected_extra, "{fixture}: rows only we have");
            let ours: Vec<(String, String, String)> = diff
                .mismatched
                .iter()
                .map(|(address, (g, o))| {
                    (address.clone(), format!("{} {}", g.length, g.data_type), format!("{} {}", o.length, o.data_type))
                })
                .collect();
            let expected: Vec<(String, String, String)> =
                mismatched.iter().map(|(a, g, o)| (a.to_string(), g.to_string(), o.to_string())).collect();
            assert_eq!(ours, expected, "{fixture}: rows with another length or type");
            assert_eq!(data_gap_summary(&diff), missing, "{fixture}: rows only stock Ghidra has");
        }
    }

    /// The default analysis of a Clang PE runs the `TEBAnalyzer`: a `tdb` block of `0x1850` bytes
    /// at `0xff00000000` (the 64-bit default), read/write and artificial, holding its own address
    /// in the `Self` field, with a label and data for each field of the Windows 7 layout, and
    /// `GS_OFFSET` set to the block's address over the executable blocks.
    #[test]
    fn the_default_analysis_of_a_clang_pe_lays_down_the_thread_environment_block() {
        use ghidra_rs::program::model::lang::Language;
        use ghidra_rs::program::model::listing::{Program, ProgramContext};
        let test = "the_default_analysis_of_a_clang_pe_lays_down_the_thread_environment_block";
        let Some(p) = analyzed_pe(test, "funcs-O0.exe", AnalysisMode::Default) else { return };
        let db = p.live.as_ref().unwrap().program();
        let memory = Program::get_memory(db.as_ref()).unwrap();
        let block = memory.get_block_by_name("tdb").expect("the tdb block");
        assert_eq!((block.get_start().offset(), block.get_size()), (0xff_0000_0000, 0x1850));
        assert!(block.is_write() && block.is_artificial() && block.is_initialized());
        // `Self` (offset 0x30) holds the block's address
        let mut bytes = [0u8; 8];
        assert_eq!(memory.get_bytes(&f_addr(db, 0xff_0000_0030), &mut bytes), 8);
        assert_eq!(u64::from_le_bytes(bytes), 0xff_0000_0000);
        // a typed field with a label
        let row = parity_data_of(&p);
        let field = |offset: &str| row.iter().find(|r| r.address == offset).map(|r| (r.length, r.data_type.clone()));
        assert_eq!(field("ff00000030"), Some((8, "void *64".to_string())));
        assert_eq!(field("ff00000040"), Some((16, "CLIENT_ID".to_string())));
        assert_eq!(field("ff00001480"), Some((512, "void *64[64]".to_string())));
        for (address, name) in [(0xff_0000_0030, "Self"), (0xff_0000_0060, "ProcessEnvironmentBlock")] {
            assert!(p.symbols.iter().any(|s| s.address == address && s.name == name), "no {name}");
        }
        // the segment base is the TEB over the executable blocks (`.text`)
        let gs = Program::get_language(db.as_ref()).and_then(|l| l.get_register_by_name("GS_OFFSET")).expect("GS_OFFSET");
        let context = db.get_program_context_store();
        let context = context.read().unwrap();
        assert_eq!(context.get_value(&gs, &f_addr(db, 0x1_4000_1000), false), Some(0xff_0000_0000));
    }

    /// The `windows` compiler spec (what `x86.opinion` gives a Visual Studio or GCC build; the
    /// fixtures' Clang family gets `clangwindows`) is the one with function-start patterns
    /// (`patternconstraints.xml`: `x86-64win_patterns.xml`). With it the patterns run over the PE
    /// image and, as the fixture's functions are all `.pdata`, find nothing the goldens lack.
    #[test]
    fn the_windows_compiler_spec_runs_the_pe_function_start_patterns_without_changing_the_functions() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_functions, parse_functions_tsv};
        let test = "the_windows_compiler_spec_runs_the_pe_function_start_patterns_without_changing_the_functions";
        let Some(dist) = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(test)
        else {
            return;
        };
        let p = import_pe_with_compiler_spec(&pe_fixture("funcs-O0.exe"), &dist, AnalysisMode::Default, Some("windows")).unwrap();
        let db = p.live.as_ref().unwrap().program();
        assert_eq!(ghidra_rs::program::model::listing::Program::get_compiler_spec_id(db.as_ref()).unwrap().get_id_as_string(), "windows");
        assert!(p.analysis_tasks.iter().any(|t| t.contains("Function Start")), "{:?}", p.analysis_tasks);
        let golden =
            parse_functions_tsv(&std::fs::read_to_string(pe_fixture("funcs-O0.exe.ghidra-functions.tsv")).unwrap()).unwrap();
        let diff = diff_functions(&golden, &parity_rows_of(&p));
        assert!(diff.missing.is_empty() && diff.extra.is_empty(), "{diff}");
    }

    /// Our default analysis of `fixture` as signature rows (see
    /// `analysis::parity::signatures_from_program`).
    fn parity_signatures(
        test: &str,
        fixture: &str,
    ) -> Option<Vec<ghidra_rs::app::plugin::core::analysis::parity::SignatureRow>> {
        let p = analyzed(test, fixture)?;
        let db = p.live.as_ref().expect("the live program stays open").program();
        Some(ghidra_rs::app::plugin::core::analysis::parity::signatures_from_program(db))
    }

    /// Function signatures (name, signature source, prototype with calling convention) match
    /// stock Ghidra 12.2 on every function of the x86-64 ELF builds -- `printf`, `exit` and the
    /// other imports through their thunks, and `_init`'s `EVP_PKEY_CTX * ctx` -- except for one
    /// thing: stock Ghidra also gives `_init` the `__stdcall` convention. Where that comes from is
    /// not in the data type archive (its definition of `init` has an unknown calling convention)
    /// nor in `ApplyFunctionSignatureCmd`, so it is pinned: if it closes or anything else opens,
    /// this test fails. The stripped build has no `_init` symbol and matches exactly.
    #[test]
    fn default_analysis_signatures_match_stock_ghidra_on_the_x86_64_elf_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_signatures, parse_signatures_tsv, SignatureMismatch};
        for (fixture, init_entry) in [
            ("funcs-O0", Some("00401000")),
            ("funcs-O2", Some("00401000")),
            ("funcs-O0-pie", Some("00101000")),
            ("funcs-O0-stripped", None),
        ] {
            let Some(ours) = parity_signatures("default_analysis_signatures_match_stock_ghidra_on_the_x86_64_elf_builds", fixture)
            else {
                return;
            };
            let golden_path = funcs_fixture(&format!("{fixture}.ghidra-signatures.tsv"));
            let golden = parse_signatures_tsv(&std::fs::read_to_string(&golden_path).unwrap()).unwrap();
            let diff = diff_signatures(&golden, &ours);
            assert!(diff.missing.is_empty() && diff.extra.is_empty(), "{fixture}:\n{diff}");
            match init_entry {
                Some(entry) => {
                    assert_eq!(diff.mismatched.len(), 1, "{fixture}:\n{diff}");
                    assert_eq!(
                        diff.mismatched[entry],
                        vec![SignatureMismatch::Prototype {
                            golden: "int __stdcall _init(EVP_PKEY_CTX * ctx)".into(),
                            ours: "int _init(EVP_PKEY_CTX * ctx)".into(),
                        }],
                        "{fixture}"
                    );
                }
                None => assert!(diff.is_empty(), "{fixture}:\n{diff}"),
            }
        }
    }

    /// The AArch64 builds: every signature matches (the data type archive's `printf`, `exit`,
    /// `abort` and their thunks and externals; the DWARF import's `__libc_csu_init` and
    /// `__libc_csu_fini`) but for the `__cdecl` calling convention stock gives `__libc_csu_init`
    /// (the decompiler-based analysis sets it; the DWARF import does not). Pinned.
    #[test]
    fn default_analysis_signatures_match_stock_ghidra_on_the_aarch64_builds_except_the_csu_functions() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_signatures, parse_signatures_tsv, SignatureMismatch};
        for (fixture, csu_init, csu_fini) in
            [("funcs-aarch64-O0", "010108ec", "01010960"), ("funcs-aarch64-O2", "010107a4", "01010818")]
        {
            let test = "default_analysis_signatures_match_stock_ghidra_on_the_aarch64_builds_except_the_csu_functions";
            let Some(ours) = parity_signatures(test, fixture) else { return };
            let golden_path = funcs_fixture(&format!("{fixture}.ghidra-signatures.tsv"));
            let golden = parse_signatures_tsv(&std::fs::read_to_string(&golden_path).unwrap()).unwrap();
            let diff = diff_signatures(&golden, &ours);
            assert!(diff.missing.is_empty() && diff.extra.is_empty(), "{fixture}:\n{diff}");
            assert_eq!(diff.mismatched.len(), 1, "{fixture}:\n{diff}");
            assert_eq!(
                diff.mismatched[csu_init],
                vec![SignatureMismatch::Prototype {
                    golden: "void __cdecl __libc_csu_init(int argc, char * * argv, char * * envp)".into(),
                    ours: "void __libc_csu_init(int argc, char * * argv, char * * envp)".into(),
                }],
                "{fixture}"
            );
            assert!(!diff.mismatched.contains_key(csu_fini), "{fixture}: the DWARF import gives __libc_csu_fini its signature");
        }
    }

    /// Prints the function-signature diff against stock Ghidra for every ELF fixture, x86-64 and
    /// AArch64 (run with `--nocapture`).
    #[test]
    fn signatures_parity_report_against_stock_ghidra() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_signatures, parse_signatures_tsv};
        for fixture in
            ["funcs-O0", "funcs-O2", "funcs-O0-pie", "funcs-O0-stripped", "funcs-aarch64-O0", "funcs-aarch64-O2"]
        {
            let Some(ours) = parity_signatures("signatures_parity_report_against_stock_ghidra", fixture) else { return };
            let golden_path = funcs_fixture(&format!("{fixture}.ghidra-signatures.tsv"));
            let golden = parse_signatures_tsv(&std::fs::read_to_string(&golden_path).unwrap()).unwrap();
            eprintln!("==== {fixture} signatures: golden {} ours {}", golden.len(), ours.len());
            eprintln!("{}", diff_signatures(&golden, &ours));
        }
    }

    fn macho_fixture(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures/macho").join(name)
    }

    fn analyzed_macho(test: &str, fixture: &str, analysis: AnalysisMode) -> Option<ImportedProgram> {
        let dist = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(test)?;
        Some(import_macho(&macho_fixture(fixture), &dist, analysis).unwrap())
    }

    /// Prints the function and call/jump diffs against stock Ghidra for the Mach-O fixtures (run
    /// with `--nocapture`).
    #[test]
    fn macho_parity_report_against_stock_ghidra() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_calls, diff_functions, parse_calls_tsv, parse_functions_tsv};
        for fixture in ["funcs-x86_64-O0", "funcs-x86_64-O2", "funcs-arm64-O0", "funcs-arm64-O2"] {
            let Some(p) = analyzed_macho("macho_parity_report_against_stock_ghidra", fixture, AnalysisMode::Default) else { return };
            let golden = parse_functions_tsv(&std::fs::read_to_string(macho_fixture(&format!("{fixture}.ghidra-functions.tsv"))).unwrap()).unwrap();
            let ours = parity_rows_of(&p);
            eprintln!("==== {fixture}: golden {} functions, ours {}
{}", golden.len(), ours.len(), diff_functions(&golden, &ours));
            let golden_calls = parse_calls_tsv(&std::fs::read_to_string(macho_fixture(&format!("{fixture}.ghidra-calls.tsv"))).unwrap()).unwrap();
            let our_calls = parity_calls_of(&p);
            let (missing, extra) = diff_calls(&golden_calls, &our_calls);
            eprintln!("==== {fixture} calls: golden {} ours {}, missing {} extra {}", golden_calls.len(), our_calls.len(), missing.len(), extra.len());
            for r in &missing {
                eprintln!("missing {:08x} -> {}{:08x} {}", r.from, if r.to_external { "external:" } else { "" }, r.to, r.ref_type);
            }
            for r in &extra {
                eprintln!("extra   {:08x} -> {}{:08x} {}", r.from, if r.to_external { "external:" } else { "" }, r.to, r.ref_type);
            }
        }
    }

    /// The default analysis of the four Mach-O fixtures (`funcs.c` built by `zig cc` for x86-64 and
    /// arm64 at `-O0`/`-O2`) against the stock Ghidra 12.2 goldens (`*.ghidra-functions.tsv`,
    /// `*.ghidra-calls.tsv`): every function (the `entry` main, the program's functions, and the
    /// `_exit`/`_printf` stub thunks to their external functions with the same `external:N` ids),
    /// body, no-return flag and call/jump reference matches exactly, except
    ///
    /// * `funcs-x86_64-O0`'s `_classify` (0x100001650): its `switch` goes through a jump table, whose
    ///   cases stock Ghidra reaches with the decompiler-based switch analysis (not ported). Our body
    ///   lacks the case blocks (`0x100001678..0x1000016b6`) and so do the 14 references out of them:
    ///   the 7 `COMPUTED_JUMP`s of the table jump and the 7 jumps from the cases to the join.
    ///
    /// They are pinned exactly, so any other difference, or closing this one, fails.
    #[test]
    fn macho_default_analysis_matches_stock_ghidra_but_for_the_x86_o0_switch() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_functions, parse_calls_tsv, parse_functions_tsv, Mismatch,
        };
        for fixture in ["funcs-x86_64-O0", "funcs-x86_64-O2", "funcs-arm64-O0", "funcs-arm64-O2"] {
            let Some(p) = analyzed_macho(
                "macho_default_analysis_matches_stock_ghidra_but_for_the_x86_o0_switch",
                fixture,
                AnalysisMode::Default,
            ) else {
                return;
            };
            let golden = parse_functions_tsv(&std::fs::read_to_string(macho_fixture(&format!("{fixture}.ghidra-functions.tsv"))).unwrap()).unwrap();
            let diff = diff_functions(&golden, &parity_rows_of(&p));
            assert!(diff.missing.is_empty(), "{fixture}: functions only stock Ghidra has:
{diff}");
            assert!(diff.extra.is_empty(), "{fixture}: functions stock Ghidra does not have:
{diff}");

            let golden_calls = parse_calls_tsv(&std::fs::read_to_string(macho_fixture(&format!("{fixture}.ghidra-calls.tsv"))).unwrap()).unwrap();
            let (missing, extra) = diff_calls(&golden_calls, &parity_calls_of(&p));
            assert!(extra.is_empty(), "{fixture}: references stock Ghidra does not have: {extra:x?}");

            if fixture != "funcs-x86_64-O0" {
                assert!(diff.mismatched.is_empty(), "{fixture}: functions that differ:
{diff}");
                assert!(missing.is_empty(), "{fixture}: references only stock Ghidra has: {missing:x?}");
                continue;
            }
            assert_eq!(diff.mismatched.len(), 1, "{fixture}:
{diff}");
            let mismatches = &diff.mismatched[&0x1_0000_1650];
            assert_eq!(mismatches.len(), 1, "{fixture}: {mismatches:?}");
            match &mismatches[0] {
                Mismatch::Body { golden, ours } => {
                    assert_eq!(golden, &[(0x1_0000_1650, 0x1_0000_16c2)]);
                    assert_eq!(ours, &[(0x1_0000_1650, 0x1_0000_1677), (0x1_0000_16b7, 0x1_0000_16c2)]);
                }
                other => panic!("{fixture}: unexpected difference {other:?}"),
            }
            let mut by_type: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
            for row in &missing {
                *by_type.entry(row.ref_type.as_str()).or_default() += 1;
                assert!((0x1_0000_1650..=0x1_0000_16c2).contains(&row.from), "{fixture}: {row:x?} is outside _classify");
            }
            assert_eq!(by_type.into_iter().collect::<Vec<_>>(), [("COMPUTED_JUMP", 7), ("UNCONDITIONAL_JUMP", 7)]);
        }
    }

    /// Every defined data item stock Ghidra 12.2 has is one our Mach-O import has, at the same
    /// address with the same length and data type name, and we have no other, on all four
    /// fixtures -- the load commands' own markup (`LoadCommand.markup`: the dyld info rebase,
    /// bind and export opcodes and strings, the `nlist` symbol table and its strings, the
    /// indirect symbol table, the function starts' `uleb128`s, the data-in-code entry, the code
    /// signature's `CS_SuperBlob`, `CS_CodeDirectory` and hash array), the header, the sections,
    /// the `__cstring` strings (and the one-byte string in the alignment padding that Java's
    /// block splits leave inside the `__cstring` block), the pointer sections and the chained
    /// fixups all included -- but for one difference, which is pinned exactly (so closing it, or
    /// any other difference, fails):
    ///
    /// * `funcs-x86_64-O0`'s `_classify` (0x100001650) `switch` goes through a jump table at
    ///   0x1000016c4, whose seven 4-byte entries stock Ghidra turns into `uint` data with the
    ///   decompiler-based switch analysis (not ported); the same switch is why the function body
    ///   differs in `macho_default_analysis_matches_stock_ghidra_but_for_the_x86_o0_switch`.
    #[test]
    fn macho_defined_data_matches_stock_ghidra_but_for_the_x86_o0_switch_table() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_data, parse_data_tsv};
        for fixture in ["funcs-x86_64-O0", "funcs-x86_64-O2", "funcs-arm64-O0", "funcs-arm64-O2"] {
            let Some(p) = analyzed_macho(
                "macho_defined_data_matches_stock_ghidra_but_for_the_x86_o0_switch_table",
                fixture,
                AnalysisMode::Default,
            ) else {
                return;
            };
            let golden = parse_data_tsv(&std::fs::read_to_string(macho_fixture(&format!("{fixture}.ghidra-data.tsv"))).unwrap()).unwrap();
            assert!(golden.iter().any(|r| r.data_type == "nlist"), "{fixture}: the golden has the load commands' markup");
            let diff = diff_data(&golden, &parity_data_of(&p));
            assert!(diff.extra.is_empty(), "{fixture}: data stock Ghidra does not have: {:?}", diff.extra);
            assert!(diff.mismatched.is_empty(), "{fixture}: data that differs: {:?}", diff.mismatched);
            if fixture != "funcs-x86_64-O0" {
                assert!(diff.missing.is_empty(), "{fixture}: data only stock Ghidra has: {:?}", diff.missing);
                continue;
            }
            let missing: Vec<(&str, u32, &str)> =
                diff.missing.iter().map(|r| (r.address.as_str(), r.length, r.data_type.as_str())).collect();
            assert_eq!(
                missing,
                [
                    ("1000016c4", 4, "uint"),
                    ("1000016c8", 4, "uint"),
                    ("1000016cc", 4, "uint"),
                    ("1000016d0", 4, "uint"),
                    ("1000016d4", 4, "uint"),
                    ("1000016d8", 4, "uint"),
                    ("1000016dc", 4, "uint"),
                ],
                "{fixture}"
            );
        }
    }

    /// Prints the defined-data diff against stock Ghidra for the Mach-O fixtures (run with
    /// `--nocapture`); `macho_defined_data_matches_stock_ghidra_but_for_the_x86_o0_switch_table`
    /// pins it.
    #[test]
    fn macho_data_parity_report_against_stock_ghidra() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_data, parse_data_tsv};
        for fixture in ["funcs-x86_64-O0", "funcs-x86_64-O2", "funcs-arm64-O0", "funcs-arm64-O2"] {
            let Some(p) = analyzed_macho("macho_data_parity_report_against_stock_ghidra", fixture, AnalysisMode::Default) else {
                return;
            };
            let golden = parse_data_tsv(&std::fs::read_to_string(macho_fixture(&format!("{fixture}.ghidra-data.tsv"))).unwrap()).unwrap();
            let diff = diff_data(&golden, &parity_data_of(&p));
            eprintln!(
                "==== {fixture} data: golden {}, missing {} extra {} mismatched {}",
                golden.len(),
                diff.missing.len(),
                diff.extra.len(),
                diff.mismatched.len()
            );
            eprintln!("gap by type: {:?}", data_gap_summary(&diff));
            for r in diff.extra.iter().take(10) {
                eprintln!("extra {r:?}");
            }
            for (address, (golden, ours)) in &diff.mismatched {
                eprintln!("mismatched {address}: golden {} {} / ours {} {}", golden.length, golden.data_type, ours.length, ours.data_type);
            }
            for r in diff.missing.iter().take(12) {
                eprintln!("missing {r:?}");
            }
        }
    }

    /// The "ASCII Strings" analyzer defines nothing in the Mach-O fixtures that stock Ghidra does
    /// not, and leaves the marked-up load commands alone: before the dyld info was marked up it
    /// laid `string`s over the symbol names inside the bind opcodes; now that `LoadCommand.markup`
    /// claims those bytes (`bind_opcode`/`uleb128`), no row is extra or mismatched.
    #[test]
    fn macho_strings_analyzer_leaves_the_marked_up_dyld_info_alone() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_data, parse_data_tsv};
        for fixture in ["funcs-x86_64-O0", "funcs-x86_64-O2", "funcs-arm64-O0", "funcs-arm64-O2"] {
            let Some(p) = analyzed_macho("macho_strings_analyzer_leaves_the_marked_up_dyld_info_alone", fixture, AnalysisMode::Default)
            else {
                return;
            };
            let golden = parse_data_tsv(&std::fs::read_to_string(macho_fixture(&format!("{fixture}.ghidra-data.tsv"))).unwrap()).unwrap();
            let diff = diff_data(&golden, &parity_data_of(&p));
            assert!(diff.extra.is_empty(), "{fixture}: {diff}");
            assert!(diff.mismatched.is_empty(), "{fixture}: {diff}");
            assert!(
                diff.missing.iter().all(|r| r.data_type != "string"),
                "{fixture}: every golden string is found: {diff}"
            );
        }
    }
}
