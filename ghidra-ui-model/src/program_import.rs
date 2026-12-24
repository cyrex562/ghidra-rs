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
        // x86.opinion: EM_386 (3), size 32, little-endian: variant default, compiler spec gcc
        (3, 1, 1) => Ok(("x86", "x86.sla", "x86:LE:32:default")),
        (62, 1, _) => Err("unsupported ELF: 32-bit x86-64 (x32)".into()),
        (183, 2, 1) => Ok(("AARCH64", "AARCH64.sla", "AARCH64:LE:64:v8A")),
        (183, 2, 2) => Ok(("AARCH64", "AARCH64BE.sla", "AARCH64:BE:64:v8A")),
        // MIPS.opinion: ELF primary 8 (EM_MIPS), size 32, variant default; the secondary `e_flags` rows
        // for MIPS32 r1/r2 with the o32 ABI (what zig and gcc emit) select the default compiler spec
        (8, 1, 1) => Ok(("MIPS", "mips32le.sla", "MIPS:LE:32:default")),
        (8, 1, 2) => Ok(("MIPS", "mips32be.sla", "MIPS:BE:32:default")),
        // MIPS.opinion: ELF primary 8, size 64, variant default (MIPS64 with the n64 ABI)
        (8, 2, 1) => Ok(("MIPS", "mips64le.sla", "MIPS:LE:64:default")),
        (8, 2, 2) => Ok(("MIPS", "mips64be.sla", "MIPS:BE:64:default")),
        // RISCV.opinion: EM_RISCV, 64-bit little-endian, variant default (the lp64d build of the language)
        (243, 2, 1) => Ok(("RISCV", "riscv.lp64d.sla", "RISCV:LE:64:default")),
        // PowerPC.opinion: EM_PPC (20), size 32 matches every PowerPC 32-bit variant of the endianness, all with the
        // `default` compiler spec, so they are all "preferred" and the loader takes the first of a `HashSet<QueryResult>`
        // (ElfLoader.findSupportedLoadSpecs, LoadSpecChooser.CHOOSE_THE_FIRST_PREFERRED). For big-endian that is the
        // e500 family, as the stock 12.2 headless import of the PowerPC fixtures reports; 64-bit-wide registers.
        (20, 1, 2) => Ok(("PowerPC", "ppc_32_e500_be.sla", "PowerPC:BE:32:e500")),
        // EM_PPC64 (21), size 64, little-endian (ELFv2): the same "first preferred" rule picks the altivec A2 variant
        // (`ppc_64_isa_altivec_le.sla`), as the stock 12.2 headless import of the PowerPC 64 fixtures reports.
        (21, 2, 1) => Ok(("PowerPC", "ppc_64_isa_altivec_le.sla", "PowerPC:LE:64:A2ALT")),
        // big-endian (ELFv1, function descriptors in `.opd`): likewise `PowerPC:BE:64:A2ALT` (`ppc_64_isa_altivec_be.sla`)
        (21, 2, 2) => Ok(("PowerPC", "ppc_64_isa_altivec_be.sla", "PowerPC:BE:64:A2ALT")),
        // loongarch.opinion: EM_LOONGARCH (258), little-endian; e_flags' low three bits (the ABI) select the variant:
        // 1 and 3 are lp64d / ilp32d-or-f, 2 is lp64f (the table lists 32-bit 1 and 2 as ilp32f, 3 as ilp32d)
        (258, 2, 1) if flags & 7 == 2 => Ok(("Loongarch", "loongarch64_f32.sla", "Loongarch:LE:64:lp64f")),
        (258, 2, 1) if matches!(flags & 7, 1 | 3) => Ok(("Loongarch", "loongarch64_f64.sla", "Loongarch:LE:64:lp64d")),
        (258, 1, 1) if matches!(flags & 7, 1 | 2) => Ok(("Loongarch", "loongarch32_f32.sla", "Loongarch:LE:32:ilp32f")),
        (258, 1, 1) if flags & 7 == 3 => Ok(("Loongarch", "loongarch32_f64.sla", "Loongarch:LE:32:ilp32d")),
        // Sparc.opinion: EM_SPARCV9 (43), size 64, big-endian; SparcV9.ldefs has one 64-bit language (compiler spec `default`)
        // EM_SPARC (2) and EM_SPARC32PLUS (18), size 32, big-endian: the single 32-bit language of SparcV9.ldefs
        (2 | 18, 1, 2) => Ok(("Sparc", "SparcV9_32.sla", "sparc:BE:32:default")),
        (43, 2, 2) => Ok(("Sparc", "SparcV9_64.sla", "sparc:BE:64:default")),
        (m @ (2 | 3 | 8 | 18 | 20 | 21 | 40 | 43 | 62 | 183 | 243 | 258), c, d) => Err(format!("unsupported ELF machine {m} (class {c}, data encoding {d})")),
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
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    import_elf_bytes(bytes, &file_name_of(path), &path.display().to_string(), dist, analysis)
}

/// The file name of `path` (empty when it has none), as the imported program is named.
fn file_name_of(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// [`import_elf`] on the file's bytes: `name` names the program and `shown` is how the file is
/// spelled in error messages (an archive member has no path of its own).
pub fn import_elf_bytes(
    bytes: Vec<u8>,
    name: &str,
    shown: &str,
    dist: &Path,
    analysis: AnalysisMode,
) -> Result<ImportedProgram, String> {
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

    if bytes.len() < 20 || bytes[..4] != *b"\x7fELF" {
        return Err(format!("not an ELF file: {shown}"));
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
    let name = name.to_string();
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
    // With the default analysis the "Disassemble Entry Points" analyzer does this, as in Java: its
    // `reAnalyzeAll` then meets a program with no instructions and queues no code-defined set (a
    // whole-memory one would hand the constant propagation every padding gap as a start).
    if analysis != AnalysisMode::Default {
        for entry in entries.iter().filter(|a| keep.contains(&(a.offset() as u64))) {
            // errors stay local to their flow; the rest still disassembles
            let _ = disassembler.disassemble_program(&db, entry, None, true);
        }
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
    use ghidra_rs::format::pe::machine_constants::{
        IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_ARMNT,
        IMAGE_FILE_MACHINE_I386,
    };
    match (machine, pe64) {
        (IMAGE_FILE_MACHINE_AMD64, true) => Ok(("x86", "x86-64.sla", "x86:LE:64:default")),
        (IMAGE_FILE_MACHINE_I386, false) => Ok(("x86", "x86.sla", "x86:LE:32:default")),
        // AARCH64.opinion `Portable Executable (PE)` 43620; ARM.opinion 448, 450, 452 (all `ARM:LE:32:v8`)
        (IMAGE_FILE_MACHINE_ARM64, true) => Ok(("AARCH64", "AARCH64.sla", "AARCH64:LE:64:v8A")),
        (IMAGE_FILE_MACHINE_ARM | 0x1c2 | IMAGE_FILE_MACHINE_ARMNT, false) => Ok(("ARM", "ARM8_le.sla", "ARM:LE:32:v8")),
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
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    import_pe_bytes(bytes, &file_name_of(path), &path.display().to_string(), dist, analysis, compiler_spec)
}

/// [`import_pe_with_compiler_spec`] on the file's bytes (see [`import_elf_bytes`] for `name` and `shown`).
pub fn import_pe_bytes(
    bytes: Vec<u8>,
    name: &str,
    shown: &str,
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

    if bytes.len() < 2 || bytes[..2] != *b"MZ" {
        return Err(format!("not a PE file: {shown}"));
    }
    let provider: Rc<dyn ByteProvider> = Rc::new(ByteArrayProvider::new(bytes));
    let pe = PortableExecutable::with_options(Rc::clone(&provider), SectionLayout::File, false, false)
        .map_err(|e| format!("bad PE header: {e}"))?;
    let nt = pe.get_nt_header().ok_or_else(|| format!("not a PE file: {shown}"))?;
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
    let name = name.to_string();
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
    // the PDB analyzer looks for the program's PDB beside the file it was imported from
    db.set_executable_path(shown);
    finish_import(db, loaded, name, language, analysis)
}

/// (processor dir, .sla file, language id) for a COFF file's machine (`CoffFileHeader.getMachine()`), as the
/// `x86.opinion` entries of the (MS) COFF loader give: x86 `332` and x86-64 `-31132` (`0x8664`).
fn coff_language_for(machine: u16) -> Result<(&'static str, &'static str, &'static str), String> {
    use ghidra_rs::format::coff::coff_machine_type::{
        IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_ARMNT,
        IMAGE_FILE_MACHINE_I386,
    };
    match machine {
        IMAGE_FILE_MACHINE_AMD64 => Ok(("x86", "x86-64.sla", "x86:LE:64:default")),
        IMAGE_FILE_MACHINE_I386 => Ok(("x86", "x86.sla", "x86:LE:32:default")),
        // AARCH64.opinion `MS Common Object File Format (COFF)` -21916 (0xaa64); ARM.opinion 448 `v8`, 450/452 `v8T` (Thumb)
        IMAGE_FILE_MACHINE_ARM64 => Ok(("AARCH64", "AARCH64.sla", "AARCH64:LE:64:v8A")),
        IMAGE_FILE_MACHINE_ARM => Ok(("ARM", "ARM8_le.sla", "ARM:LE:32:v8")),
        0x1c2 | IMAGE_FILE_MACHINE_ARMNT => Ok(("ARM", "ARM8_le.sla", "ARM:LE:32:v8T")),
        m => Err(format!("unsupported COFF machine {m:#x}")),
    }
}

/// Imports the COFF file (an object file, `.obj`/`.o`) at `path` using the compiled languages under `dist`, then
/// analyzes it as `analysis` says: `MSCoffLoader` (a file with a `.drectve` or `.debug$S` section, as Visual
/// Studio and zig write them; compiler spec `windows`) or `CoffLoader` (any other; `gcc`) builds the program --
/// section blocks, symbols, the `EXTERNAL` block, relocations and the header markup -- and the rest is as for
/// [`import_elf`].
pub fn import_coff(path: &Path, dist: &Path, analysis: AnalysisMode) -> Result<ImportedProgram, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    import_coff_bytes(bytes, &file_name_of(path), &path.display().to_string(), dist, analysis)
}

/// [`import_coff`] on the file's bytes (see [`import_elf_bytes`] for `name` and `shown`).
pub fn import_coff_bytes(
    bytes: Vec<u8>,
    name: &str,
    shown: &str,
    dist: &Path,
    analysis: AnalysisMode,
) -> Result<ImportedProgram, String> {
    use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::SleighLanguageProvider;
    use ghidra_rs::app::util::bin::byte_array_provider::ByteArrayProvider;
    use ghidra_rs::app::util::bin::byte_provider::ByteProvider;
    use ghidra_rs::app::util::importer::message_log::MessageLog;
    use ghidra_rs::app::util::opinion::coff_loader::loader_for;
    use ghidra_rs::format::coff::coff_file_header::CoffFileHeader;
    use ghidra_rs::program::model::lang::LanguageID;
    use ghidra_rs::program::model::listing::Program;
    use ghidra_rs::program::util::default_language_service::DefaultLanguageService;
    use ghidra_rs::util::task::DummyMonitor;
    use std::rc::Rc;

    let provider: Rc<dyn ByteProvider> = Rc::new(ByteArrayProvider::new(bytes));
    let mut header = CoffFileHeader::from_byte_provider(Rc::clone(&provider))
        .map_err(|e| format!("not a COFF file: {shown}: {e}"))?;
    header.parse_section_headers().map_err(|e| format!("bad COFF section headers: {e}"))?;
    let (processor, sla_file, language) = coff_language_for(header.machine() as u16)?;
    let sla = dist.join("Ghidra/Processors").join(processor).join("data/languages").join(sla_file);
    if !sla.is_file() {
        return Err(format!(
            "no compiled language {} (set GHIDRA_RS_GHIDRA_DIST to a Ghidra install)",
            sla.display()
        ));
    }
    let loader = loader_for(&header);

    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(dist));
    let id = LanguageID::new(language).map_err(|e| format!("{language}: {e:?}"))?;
    let lang = service.get_sleigh_language(&id).map_err(|e| format!("{language}: {e:?}"))?;
    let name = name.to_string();
    let db = Arc::new(ProgramDB::new(name.clone(), lang).map_err(|e| e.to_string())?);
    // x86.opinion: "MS Common Object File Format (COFF)" -> windows, "Common Object File Format (COFF)" -> gcc
    let wanted = if loader.is_microsoft_format() { "windows" } else { "gcc" };
    let ids = db.compatible_compiler_spec_ids();
    db.set_compiler_spec_id(
        ids.iter()
            .find(|id| id.get_id_as_string() == wanted)
            .or(ids.first())
            .cloned()
            .unwrap_or_else(|| ghidra_rs::program::model::lang::CompilerSpecID::new(Some(wanted))),
    );
    let loaded: Arc<dyn Program> = db.clone();

    let log = Arc::new(MessageLog::new());
    loader
        .load(provider, &loaded, &[], &log, &DummyMonitor)
        .map_err(|e| format!("COFF load failed: {e}"))?;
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
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    import_macho_bytes(bytes, &file_name_of(path), &path.display().to_string(), dist, analysis)
}

/// [`import_macho`] on the file's bytes (see [`import_elf_bytes`] for `name` and `shown`).
pub fn import_macho_bytes(
    bytes: Vec<u8>,
    name: &str,
    shown: &str,
    dist: &Path,
    analysis: AnalysisMode,
) -> Result<ImportedProgram, String> {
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

    let provider: Rc<dyn ByteProvider> = Rc::new(ByteArrayProvider::new(bytes));
    let loader = MachoLoader::new();
    let specs = loader.find_supported_load_specs(Rc::clone(&provider)).map_err(|e| format!("bad Mach-O header: {e}"))?;
    let spec = specs.first().ok_or_else(|| format!("not a supported Mach-O file: {shown}"))?;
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
    let name = name.to_string();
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

/// Imports the file at `path` as one program, choosing the loader by the file's leading bytes the way the
/// `LoaderService` opinions do for a single file: ELF (`\x7fELF`), PE (`MZ`), Mach-O (thin `feedface`/`feedfacf`
/// and their byte-swapped forms, or a fat/universal `cafebabe` image), then an MS or plain COFF object whose
/// machine type some compiled language covers. See [`import_file_bytes`].
pub fn import_file(path: &Path, dist: &Path, analysis: AnalysisMode) -> Result<ImportedProgram, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    import_file_bytes(bytes, &file_name_of(path), &path.display().to_string(), dist, analysis)
}

/// [`import_file`] on the file's bytes (see [`import_elf_bytes`] for `name` and `shown`).
///
/// # Errors
/// An `ar` archive (`!<arch>\n`) is not a program: stock opens its members as separate programs
/// (`archive_import::import_archive`), so this reports it as an archive. Bytes that no loader recognises are
/// reported as an unrecognized format; any loader's own error is passed through.
pub fn import_file_bytes(
    bytes: Vec<u8>,
    name: &str,
    shown: &str,
    dist: &Path,
    analysis: AnalysisMode,
) -> Result<ImportedProgram, String> {
    const MACHO_MAGICS: [[u8; 4]; 6] = [
        [0xfe, 0xed, 0xfa, 0xce],
        [0xfe, 0xed, 0xfa, 0xcf],
        [0xce, 0xfa, 0xed, 0xfe],
        [0xcf, 0xfa, 0xed, 0xfe],
        // fat/universal, big endian and its byte-swapped form (FatHeader FAT_MAGIC / FAT_CIGAM)
        [0xca, 0xfe, 0xba, 0xbe],
        [0xbe, 0xba, 0xfe, 0xca],
    ];
    if bytes.starts_with(b"!<arch>\n") {
        Err(format!(
            "{shown} is an archive (static library), not a single program: import its members one at a time"
        ))
    } else if bytes.starts_with(b"\x7fELF") {
        import_elf_bytes(bytes, name, shown, dist, analysis)
    } else if bytes.starts_with(b"MZ") {
        import_pe_bytes(bytes, name, shown, dist, analysis, None)
    } else if MACHO_MAGICS.iter().any(|m| bytes.starts_with(m)) {
        import_macho_bytes(bytes, name, shown, dist, analysis)
    } else if bytes.len() >= 20 && coff_language_for(u16::from_le_bytes([bytes[0], bytes[1]])).is_ok() {
        // COFF has no magic number: its first field is the machine type, the last opinion to be tried
        import_coff_bytes(bytes, name, shown, dist, analysis)
    } else {
        Err(format!("unrecognized file format: {shown}"))
    }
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
        h[18] = 20; // EM_PPC
        let err = import_elf(&scratch("ppc.elf", &h), Path::new("/nonexistent"), AnalysisMode::None).unwrap_err();
        assert!(err.contains("unsupported ELF machine 20"), "{err}");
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
                "Call Convention ID",
                "Call-Fixup Installer",
                "Create Address Tables",
                "Data Reference",
                // the first run finds a thunk that does not return holding a computed jump (a PLT
                // stub, say) and restarts the analysis (`restartRemainingLater`) later
                "Decompiler Switch Analysis",
                "Decompiler Switch Analysis - One Time",
                "Demangler GNU",
                // the GCC exception analyzer asks for disassembly at the start of each FDE's range
                // that is no function (the `.plt` stubs), as the 12.2 release's `FrameDescriptionEntry`
                // does through `AutoAnalysisManager.disassemble`
                "Disassemble",
                "Disassemble Entry Points",
                "ELF Scalar Operand References",
                "External Entry References",
                "Function ID",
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
                "Variadic Function Signature Override",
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

        ghidra_rs::app::decompiler::decomp_interface::deterministic_decompile_limits();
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
        ghidra_rs::app::decompiler::decomp_interface::deterministic_decompile_limits();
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
    ///
    /// The `add pc,r0,r1` jump tables of `-O0` code, which only stock Ghidra's decompiler-based
    /// switch analysis used to resolve (so the code reached through them, and its calls and jumps,
    /// was missing from the bodies and references of the 32 functions that hold them), are
    /// recovered by the ported `DecompilerSwitchAnalyzer`: every body and reference matches.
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
    }

    /// `funcs-thumb-O2` (zig cc, ARM code): the functions, thunks, bodies and references stock
    /// Ghidra finds are all found, with the names it gives them (see [`ThumbGap`]).
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_thumb_o2_build() {
        use ghidra_rs::app::plugin::core::analysis::parity::{CallRow, Mismatch};
        let Some(p) = analyzed("default_analysis_matches_stock_ghidra_on_the_thumb_o2_build", "funcs-thumb-O2")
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
    /// its thunk flag, thunk target, external id, no-return flag and body, and every call/jump
    /// reference matches, the `add pc,r0,r1` jump tables of the 32 functions that switch included
    /// (the `DecompilerSwitchAnalyzer` recovers them); the one difference is pinned (see
    /// [`ThumbGap`]).
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_thumb_o0_build_except_dwarf_names() {
        use ghidra_rs::app::plugin::core::analysis::parity::{CallRow, Mismatch};
        let Some(p) = analyzed("default_analysis_matches_stock_ghidra_on_the_thumb_o0_build_except_dwarf_names", "funcs-thumb-O0")
        else {
            return;
        };
        let gap = thumb_gap(&p, "funcs-thumb-O0");
        assert_eq!(gap.golden_functions.len(), 448);
        assert!(gap.diff.missing.is_empty() && gap.diff.extra.is_empty(), "{}", gap.diff);
        // only names differ: no thunk flag, thunk target, external id, no-return flag or body
        assert!(gap.diff.mismatched.values().flatten().all(|m| matches!(m, Mismatch::Name { .. })), "{}", gap.diff);
        assert_eq!(gap.assert_names_are_dwarf_names(), 0, "the functions the DWARF import leaves with their loader name (47 before S7-E1: the DWARF reader lost the DIEs after a signed i64::MIN constant)");
        assert_eq!(gap.diff.mismatched.len(), 0, "{}", gap.diff);

        // every call/jump reference matches: the PLT stubs' (0x5eab8.. to 0x7f000..), the jump
        // tables' computed jumps, and the calls and jumps of the code only the tables reach
        assert_eq!(gap.missing_calls, Vec::<CallRow>::new());
        assert_eq!(gap.extra_calls, Vec::<CallRow>::new());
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
    /// default names) match stock Ghidra 12.2 exactly on every function of the x86-64 ELF builds.
    /// `_init`'s `__stdcall` is the "Call Convention ID" analysis's: applying the archive signature
    /// of `init` gives it a typed parameter and leaves its convention unknown, which the decompiler
    /// analysis then settles.
    #[test]
    fn default_analysis_frames_match_stock_ghidra_on_the_x86_64_elf_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_frames, parse_frames_tsv};
        let test = "default_analysis_frames_match_stock_ghidra_on_the_x86_64_elf_builds";
        for fixture in ["funcs-O0", "funcs-O2", "funcs-O0-pie", "funcs-O0-stripped"] {
            let Some(ours) = parity_frames(test, fixture) else { return };
            let golden_path = funcs_fixture(&format!("{fixture}.ghidra-frames.tsv"));
            let golden = parse_frames_tsv(&std::fs::read_to_string(&golden_path).unwrap()).unwrap();
            let diff = diff_frames(&golden, &ours);
            assert!(diff.is_empty(), "{fixture}:\n{diff}");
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
    /// `noreturn` of `die` -- and, with them, the `__stdcall` calling convention stock Ghidra gives
    /// the DWARF functions and `_init` (the DWARF import leaves the convention unset; the
    /// decompiler-based "Call Convention ID" analysis sets it, as these functions have typed
    /// parameters) match stock Ghidra 12.2 on every function.
    #[test]
    fn default_analysis_signatures_match_stock_ghidra_on_the_dwarf_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_signatures, parse_signatures_tsv};
        let test = "default_analysis_signatures_match_stock_ghidra_on_the_dwarf_builds";
        for (fixture, _) in DWARF_BUILDS {
            let Some(ours) = parity_signatures(test, fixture) else { return };
            let golden = parse_signatures_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-signatures.tsv"))).unwrap())
                .unwrap();
            let diff = diff_signatures(&golden, &ours);
            assert!(diff.missing.is_empty() && diff.extra.is_empty() && diff.mismatched.is_empty(), "{fixture}:\n{diff}");
        }
    }

    /// Stack frames (calling convention, purge, local size, and the stack variables: the spilled
    /// parameters as `<name>_local`, and `sum`) of the `gcc -g` builds match stock Ghidra 12.2 on
    /// every function, the `__stdcall` of the DWARF functions and `_init` included (see the
    /// signatures test).
    #[test]
    fn default_analysis_frames_match_stock_ghidra_on_the_dwarf_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_frames, parse_frames_tsv};
        let test = "default_analysis_frames_match_stock_ghidra_on_the_dwarf_builds";
        for (fixture, _) in DWARF_BUILDS {
            let Some(ours) = parity_frames(test, fixture) else { return };
            let golden = parse_frames_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-frames.tsv"))).unwrap()).unwrap();
            let diff = diff_frames(&golden, &ours);
            assert!(diff.is_empty(), "{fixture}:\n{diff}");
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

        ghidra_rs::app::decompiler::decomp_interface::deterministic_decompile_limits();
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

    /// The default analysis of `funcs-O0.exe`/`funcs-O2.exe` against the stock Ghidra 12.2 goldens
    /// (`*.ghidra-functions.tsv`, `*.ghidra-calls.tsv`): every one of the 532 functions (502 `.pdata`
    /// functions, 29 import thunks and the `entry`... one) is found, none other, with the same names,
    /// thunk targets (the `external:N` ids of the imports), no-return flags and bodies, and every
    /// call/jump reference (5053 at `-O0`, 5040 at `-O2`) matches, nothing more.
    ///
    /// That includes the functions with a `switch` through a jump table (34 at `-O0`, 33 at `-O2`),
    /// whose case blocks, and the `COMPUTED_JUMP`/jump/call references out of them, only stock
    /// Ghidra's decompiler-based switch analysis reached: the ported `DecompilerSwitchAnalyzer`
    /// recovers them. (Flow after calls of the no-return import thunks, and the functions that
    /// only call them, used to differ too; the Call-Fixup Installer's no-return repair closed both.)
    #[test]
    fn pe_default_analysis_matches_stock_ghidra() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_calls, diff_functions, parse_calls_tsv, parse_functions_tsv};
        // (fixture, call/jump references)
        for (fixture, calls) in [("funcs-O0.exe", 5053), ("funcs-O2.exe", 5040)] {
            let Some(p) = analyzed_pe("pe_default_analysis_matches_stock_ghidra", fixture, AnalysisMode::Default) else { return };
            let golden = parse_functions_tsv(&std::fs::read_to_string(pe_fixture(&format!("{fixture}.ghidra-functions.tsv"))).unwrap())
                .unwrap();
            assert_eq!(golden.len(), 532, "{fixture}");
            let diff = diff_functions(&golden, &parity_rows_of(&p));
            assert!(diff.missing.is_empty(), "{fixture}: functions only stock Ghidra has:
{diff}");
            assert!(diff.extra.is_empty(), "{fixture}: functions stock Ghidra does not have:
{diff}");
            assert!(diff.mismatched.is_empty(), "{fixture}: functions that differ:
{diff}");

            let golden_calls =
                parse_calls_tsv(&std::fs::read_to_string(pe_fixture(&format!("{fixture}.ghidra-calls.tsv"))).unwrap()).unwrap();
            assert_eq!(golden_calls.len(), calls, "{fixture}");
            let (missing, extra) = diff_calls(&golden_calls, &parity_calls_of(&p));
            assert!(extra.is_empty(), "{fixture}: references stock Ghidra does not have: {extra:x?}");
            assert!(missing.is_empty(), "{fixture}: references only stock Ghidra has: {missing:x?}");
        }
    }

    /// The stack frames of `funcs-O0.exe`/`funcs-O2.exe` against the stock Ghidra 12.2 goldens
    /// (`*.ghidra-frames.tsv`): the same 503 functions, and every purge, local size and stack
    /// variable matches -- the functions with a `switch` through a jump table included, whose case
    /// blocks (and the stack variables and frame size they imply) the `DecompilerSwitchAnalyzer`
    /// reaches, and the stack parameter `param_5` (offset 40, 8 bytes, from a `[RBP + 0x60]` read
    /// of the fifth argument) that "Decompiler Parameter ID" gives ten functions -- and the calling
    /// convention of every function ("Decompiler Parameter ID" commits `__fastcall` to all 503, as
    /// stock Ghidra does: its decompiler sends no syntax tree, so `hasInconsistentResults` finds no
    /// `in_` input to leave a function alone for).
    ///
    /// The pins below are ceilings on what may still differ: the functions left alone (and so the
    /// ones whose `param_5` is missing) are none; any other difference fails.
    #[test]
    fn pe_frames_match_stock_ghidra_but_for_decompiler_parameter_results() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_frames, parse_frames_tsv, FrameMismatch};
        // (fixture, functions with `param_5` that Parameter ID leaves alone, functions it leaves alone)
        type Pinned = (&'static str, Vec<u64>, usize);
        let pinned: Vec<Pinned> = vec![("funcs-O0.exe", vec![], 0), ("funcs-O2.exe", vec![], 0)];
        let param_5 = ghidra_rs::app::plugin::core::analysis::parity::FrameVariableRow {
            offset: 40,
            length: 8,
            name: "param_5".to_string(),
        };
        for (fixture, param_5_functions, uncommitted_functions) in pinned {
            let Some(p) =
                analyzed_pe("pe_frames_match_stock_ghidra_but_for_decompiler_parameter_results", fixture, AnalysisMode::Default)
            else {
                return;
            };
            let golden =
                parse_frames_tsv(&std::fs::read_to_string(pe_fixture(&format!("{fixture}.ghidra-frames.tsv"))).unwrap()).unwrap();
            assert_eq!(golden.len(), 503, "{fixture}");
            let ours = ghidra_rs::app::plugin::core::analysis::parity::frames_from_store(p.live.as_ref().unwrap().program());
            let diff = diff_frames(&golden, &ours);
            assert!(diff.missing.is_empty() && diff.extra.is_empty(), "{fixture}:\n{diff}");

            let (mut unknown_conventions, mut params) = (Vec::new(), Vec::new());
            for (entry, mismatches) in &diff.mismatched {
                for mismatch in mismatches {
                    match mismatch {
                        FrameMismatch::CallingConvention { golden, ours } if golden == "__fastcall" && ours == "unknown" => {
                            unknown_conventions.push(*entry)
                        }
                        FrameMismatch::Variables { golden, ours }
                            if golden.iter().filter(|v| !ours.contains(v)).eq([&param_5])
                                && ours.iter().all(|v| golden.contains(v)) =>
                        {
                            params.push(*entry)
                        }
                        other => panic!("{fixture}: unexplained difference at {entry:x}: {other:?}"),
                    }
                }
            }
            // "Decompiler Parameter ID" commits the calling convention and the stack parameters of
            // every function whose decompile leaves no input it cannot match to a parameter
            let mut uncommitted: Vec<u64> = {
                let functions = p.live.as_ref().unwrap().program().get_function_store();
                let functions = functions.read().unwrap();
                functions
                    .functions()
                    .filter(|f| !f.is_thunk() && !f.is_external())
                    .filter(|f| f.own_signature_source() != ghidra_rs::program::model::symbol::SourceType::Analysis)
                    .map(|f| f.entry().offset() as u64)
                    .collect()
            };
            uncommitted.sort_unstable();
            assert_eq!(unknown_conventions, uncommitted, "{fixture}: the functions Parameter ID left with an unknown convention");
            assert_eq!(uncommitted.len(), uncommitted_functions, "{fixture}: functions Parameter ID left alone");
            assert_eq!(params, param_5_functions, "{fixture}: functions missing param_5");
            assert!(params.iter().all(|f| uncommitted.contains(f)), "{fixture}: param_5 missing from a committed function");
        }
    }

    /// The defined data of `funcs-O0.exe`/`funcs-O2.exe` against the stock Ghidra 12.2 goldens
    /// (`*.ghidra-data.tsv`): we define nothing stock Ghidra does not, and every row of the
    /// golden is ours with the same length and data type (the PE headers, `.pdata` entries and
    /// their `PEx64_UnwindInfo`, the import tables, the TLS directory, the `IMAGE_DEBUG_DIRECTORY`
    /// and its `DotNetPdbInfo` CodeView record, the pointers the "Data Reference" analyzer finds
    /// in the pointer tables, the Thread Environment Block the `TEBAnalyzer` lays down at
    /// `0xff00000000`, and the `uint` entries of the jump tables of the `switch` functions, laid
    /// down by the `DecompilerSwitchAnalyzer`; the `undefined4`/`undefined8` rows and the `string`
    /// of the C runtime failure message that differed while the case blocks were not code match
    /// now that they are), and the two 8-byte `undefined *` rows in `.data`, at `0x140037028` and
    /// `0x140037030` (the same addresses on `-O2`). Those two are what the `Create Address Tables`
    /// analyzer (`AddressTableAnalyzer`) makes of a run of two pointers into the image that
    /// nothing references; they were the two rows missing here until it was ported (slice 9, D3).
    ///
    /// The comparison is exact: any difference fails.
    #[test]
    fn pe_defined_data_matches_stock_ghidra() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_data, parse_data_tsv};
        for fixture in ["funcs-O0.exe", "funcs-O2.exe"] {
            let Some(p) =
                analyzed_pe("pe_defined_data_matches_stock_ghidra", fixture, AnalysisMode::Default)
            else {
                return;
            };
            let golden =
                parse_data_tsv(&std::fs::read_to_string(pe_fixture(&format!("{fixture}.ghidra-data.tsv"))).unwrap()).unwrap();
            let diff = diff_data(&golden, &parity_data_of(&p));
            assert!(diff.extra.is_empty(), "{fixture}: rows only we have: {:?}", diff.extra);
            assert!(diff.mismatched.is_empty(), "{fixture}: rows with another length or type: {:?}", diff.mismatched);
            assert!(diff.missing.is_empty(), "{fixture}: rows only stock Ghidra has: {:?}", diff.missing);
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
    /// other imports through their thunks, and `_init`'s `EVP_PKEY_CTX * ctx` with the `__stdcall`
    /// that the "Call Convention ID" analysis gives it (the archive's definition of `init` has an
    /// unknown calling convention).
    #[test]
    fn default_analysis_signatures_match_stock_ghidra_on_the_x86_64_elf_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_signatures, parse_signatures_tsv};
        for fixture in ["funcs-O0", "funcs-O2", "funcs-O0-pie", "funcs-O0-stripped"] {
            let Some(ours) = parity_signatures("default_analysis_signatures_match_stock_ghidra_on_the_x86_64_elf_builds", fixture)
            else {
                return;
            };
            let golden_path = funcs_fixture(&format!("{fixture}.ghidra-signatures.tsv"));
            let golden = parse_signatures_tsv(&std::fs::read_to_string(&golden_path).unwrap()).unwrap();
            let diff = diff_signatures(&golden, &ours);
            assert!(diff.is_empty(), "{fixture}:\n{diff}");
        }
    }

    /// The AArch64 builds: every signature matches (the data type archive's `printf`, `exit`,
    /// `abort` and their thunks and externals; the DWARF import's `__libc_csu_init` and
    /// `__libc_csu_fini`), the `__cdecl` stock gives `__libc_csu_init` included: the "Call
    /// Convention ID" analysis sets it.
    #[test]
    fn default_analysis_signatures_match_stock_ghidra_on_the_aarch64_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_signatures, parse_signatures_tsv};
        for fixture in ["funcs-aarch64-O0", "funcs-aarch64-O2"] {
            let test = "default_analysis_signatures_match_stock_ghidra_on_the_aarch64_builds";
            let Some(ours) = parity_signatures(test, fixture) else { return };
            let golden_path = funcs_fixture(&format!("{fixture}.ghidra-signatures.tsv"));
            let golden = parse_signatures_tsv(&std::fs::read_to_string(&golden_path).unwrap()).unwrap();
            let diff = diff_signatures(&golden, &ours);
            assert!(diff.is_empty(), "{fixture}:\n{diff}");
        }
    }

    /// The Thumb `funcs-thumb-O0` build: every signature matches, the four `__aeabi_fix*ti` wrappers included
    /// (a `__stdcall` with a dynamic-storage `__return_storage_ptr__`, `docs/decompiler-shapes.md`, "E2").
    #[test]
    fn default_analysis_signatures_match_stock_ghidra_on_the_thumb_o0_build() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_signatures, parse_signatures_tsv};
        let test = "default_analysis_signatures_match_stock_ghidra_on_the_thumb_o0_build";
        let Some(ours) = parity_signatures(test, "funcs-thumb-O0") else { return };
        let golden_path = funcs_fixture("funcs-thumb-O0.ghidra-signatures.tsv");
        let golden = parse_signatures_tsv(&std::fs::read_to_string(&golden_path).unwrap()).unwrap();
        let diff = diff_signatures(&golden, &ours);
        assert!(diff.is_empty(), "funcs-thumb-O0:\n{diff}");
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

    /// Every checked-in Mach-O fixture.
    const MACHO_ALL: [&str; 15] = [
        "funcs-x86_64-O0", "funcs-x86_64-O2", "funcs-arm64-O0", "funcs-arm64-O2",
        "shapes-x86_64-O0", "shapes-x86_64-O2", "shapes-arm64-O0", "shapes-arm64-O2", "classes-arm64-O2",
        // slice 24 round 13, MO: MH_OBJECT, MH_DYLIB, a universal (fat) file, and classes for x86-64
        "shapes-x86_64-O2.o", "shapes-arm64-O2.o", "libshapes-x86_64-O2.dylib", "libshapes-arm64-O2.dylib",
        "shapes-universal-O2", "classes-x86_64-O2",
    ];

    fn macho_fixture(name: &str) -> PathBuf {

        ghidra_rs::app::decompiler::decomp_interface::deterministic_decompile_limits();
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
        for fixture in MACHO_ALL {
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

    /// The default analysis of the nine Mach-O fixtures (`funcs.c` and `shapes.c` built by `zig cc` for x86-64 and
    /// arm64 at `-O0`/`-O2`, and `classes.cpp` for arm64 at `-O2`, whose libc++ and demangler make 582 functions, 5421
    /// references and 41 `__stubs` thunks, switch jump tables with byte offsets among them) against the stock Ghidra 12.2 goldens (`*.ghidra-functions.tsv`,
    /// `*.ghidra-calls.tsv`): every function (the `entry` main, the program's functions, and the
    /// `_exit`/`_printf` stub thunks to their external functions with the same `external:N` ids),
    /// body, no-return flag and call/jump reference matches exactly. That includes `_classify`
    /// (0x100001650) of `funcs-x86_64-O0`, whose `switch` goes through a jump table: the
    /// `DecompilerSwitchAnalyzer` recovers its seven cases (`0x100001678..0x1000016b6`), the 7
    /// `COMPUTED_JUMP`s of the table jump and the 7 jumps from the cases to the join.
    #[test]
    fn macho_default_analysis_matches_stock_ghidra() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_functions, parse_calls_tsv, parse_functions_tsv,
        };
        for fixture in MACHO_ALL {
            let Some(p) = analyzed_macho("macho_default_analysis_matches_stock_ghidra", fixture, AnalysisMode::Default) else {
                return;
            };
            let golden = parse_functions_tsv(&std::fs::read_to_string(macho_fixture(&format!("{fixture}.ghidra-functions.tsv"))).unwrap()).unwrap();
            let diff = diff_functions(&golden, &parity_rows_of(&p));
            assert!(diff.missing.is_empty(), "{fixture}: functions only stock Ghidra has:\n{diff}");
            assert!(diff.extra.is_empty(), "{fixture}: functions stock Ghidra does not have:\n{diff}");
            assert!(diff.mismatched.is_empty(), "{fixture}: functions that differ:\n{diff}");

            let golden_calls = parse_calls_tsv(&std::fs::read_to_string(macho_fixture(&format!("{fixture}.ghidra-calls.tsv"))).unwrap()).unwrap();
            let (missing, extra) = diff_calls(&golden_calls, &parity_calls_of(&p));
            assert!(extra.is_empty(), "{fixture}: references stock Ghidra does not have: {extra:x?}");
            assert!(missing.is_empty(), "{fixture}: references only stock Ghidra has: {missing:x?}");
        }
    }

    /// Every defined data item stock Ghidra 12.2 has is one our Mach-O import has, at the same
    /// address with the same length and data type name, and we have no other, on all nine
    /// fixtures -- the load commands' own markup (`LoadCommand.markup`: the dyld info rebase,
    /// bind and export opcodes and strings, the `nlist` symbol table and its strings, the
    /// indirect symbol table, the function starts' `uleb128`s, the data-in-code entry, the code
    /// signature's `CS_SuperBlob`, `CS_CodeDirectory` and hash array), the header, the sections,
    /// the `__cstring` strings (and the one-byte string in the alignment padding that Java's
    /// block splits leave inside the `__cstring` block), the pointer sections and the chained
    /// fixups all included. That includes the jump table of `funcs-x86_64-O0`'s `_classify`
    /// (0x100001650) `switch`, at 0x1000016c4: the seven 4-byte entries are `uint` data, laid down
    /// by the `DecompilerSwitchAnalyzer` as stock Ghidra's decompiler-based switch analysis does.
    #[test]
    fn macho_defined_data_matches_stock_ghidra() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_data, parse_data_tsv};
        for fixture in MACHO_ALL {
            let Some(p) = analyzed_macho("macho_defined_data_matches_stock_ghidra", fixture, AnalysisMode::Default) else {
                return;
            };
            let golden = parse_data_tsv(&std::fs::read_to_string(macho_fixture(&format!("{fixture}.ghidra-data.tsv"))).unwrap()).unwrap();
            // an object file's header lives in the `HEADER` overlay block, and its symbol table is not loaded
            assert!(
                golden.iter().any(|r| r.data_type == "nlist" || (fixture.ends_with(".o") && r.address.starts_with("header::") && r.data_type == "mach_header")),
                "{fixture}: the golden has the load commands' markup"
            );
            if fixture == "funcs-x86_64-O0" {
                let table = golden.iter().filter(|r| r.data_type == "uint" && r.address.starts_with("1000016")).count();
                assert_eq!(table, 7, "{fixture}: the golden has the jump table of `_classify`");
            }
            let diff = diff_data(&golden, &parity_data_of(&p));
            assert!(diff.extra.is_empty(), "{fixture}: data stock Ghidra does not have: {:?}", diff.extra);
            assert!(diff.mismatched.is_empty(), "{fixture}: data that differs: {:?}", diff.mismatched);
            assert!(diff.missing.is_empty(), "{fixture}: data only stock Ghidra has: {:?}", diff.missing);
        }
    }

    /// Prints the defined-data diff against stock Ghidra for the Mach-O fixtures (run with
    /// `--nocapture`); `macho_defined_data_matches_stock_ghidra`
    /// pins it.
    #[test]
    fn macho_data_parity_report_against_stock_ghidra() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_data, parse_data_tsv};
        for fixture in MACHO_ALL {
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
        for fixture in MACHO_ALL {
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

    /// Slice 24 round 13, MO: the stack frames and the signatures of the Mach-O object files (`MH_OBJECT`, whose
    /// relocations the 12.2 `MachoRelocationHandler`s apply), the dylibs, the universal binary (which stock imports
    /// as its first slice, x86-64) and `classes.cpp` for x86-64 match stock Ghidra's goldens, as do their
    /// functions and calls (counted here as the golden has them).
    #[test]
    fn macho_frames_and_signatures_match_stock_ghidra_on_objects_dylibs_and_universal() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_frames, diff_functions, diff_signatures, frames_from_store, parse_calls_tsv, parse_frames_tsv,
            parse_functions_tsv, parse_signatures_tsv, signatures_from_program,
        };
        // (fixture, functions with thunks, calls, frames, signatures) of the golden files
        let pins = [
            ("shapes-x86_64-O2.o", 39, 113, 34, 44),
            ("shapes-arm64-O2.o", 39, 101, 34, 44),
            ("libshapes-x86_64-O2.dylib", 39, 118, 34, 44),
            ("libshapes-arm64-O2.dylib", 39, 111, 34, 44),
            ("shapes-universal-O2", 39, 118, 34, 44),
            ("classes-x86_64-O2", 580, 5296, 542, 640),
        ];
        for (fixture, n_functions, n_calls, n_frames, n_signatures) in pins {
            let Some(p) = analyzed_macho("macho_frames_and_signatures_match_stock_ghidra_on_objects_dylibs_and_universal", fixture, AnalysisMode::Default)
            else {
                return;
            };
            let read = |ext: &str| std::fs::read_to_string(macho_fixture(&format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
            let golden = parse_functions_tsv(&read("functions")).unwrap();
            assert_eq!(golden.len(), n_functions, "{fixture}");
            assert!(diff_functions(&golden, &parity_rows_of(&p)).is_empty(), "{fixture}: functions differ");
            let golden = parse_calls_tsv(&read("calls")).unwrap();
            assert_eq!(golden.len(), n_calls, "{fixture}");
            let (missing, extra) = diff_calls(&golden, &parity_calls_of(&p));
            assert!(missing.is_empty() && extra.is_empty(), "{fixture}: missing {missing:x?}, extra {extra:x?}");
            let db = p.live.as_ref().expect("the live program stays open").program();
            let golden = parse_frames_tsv(&read("frames")).unwrap();
            assert_eq!(golden.len(), n_frames, "{fixture}");
            let diff = diff_frames(&golden, &frames_from_store(db));
            assert!(diff.is_empty(), "{fixture} frames differ from stock Ghidra:\n{diff}");
            let golden = parse_signatures_tsv(&read("signatures")).unwrap();
            assert_eq!(golden.len(), n_signatures, "{fixture}");
            let diff = diff_signatures(&golden, &signatures_from_program(db));
            assert!(diff.is_empty(), "{fixture} signatures differ from stock Ghidra:\n{diff}");
        }
    }

    // ---- MIPS32 (slice 22, task M) ----

    /// What differs between our analysis of a MIPS32 fixture and stock Ghidra's goldens.
    struct MipsGap {
        /// Functions missing, extra or with a differing property.
        functions: (usize, usize, usize),
        missing_calls: Vec<ghidra_rs::app::plugin::core::analysis::parity::CallRow>,
        extra_calls: Vec<ghidra_rs::app::plugin::core::analysis::parity::CallRow>,
        /// Data rows missing, extra or differing.
        data: (usize, usize, usize),
        /// Frame entries missing, extra or differing.
        frames: (usize, usize, usize),
        /// Signatures missing, extra or differing.
        signatures: (usize, usize, usize),
        data_report: String,
        /// The frame and signature diffs, for failure messages.
        frame_report: String,
    }

    fn mips_gap(p: &ImportedProgram, fixture: &str) -> MipsGap {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_data, diff_frames, diff_signatures, frames_from_store, parse_data_tsv, parse_frames_tsv, parse_signatures_tsv,
            signatures_from_program,
        };
        let gap = thumb_gap(p, fixture);
        let db = p.live.as_ref().expect("the live program stays open").program();
        let golden = parse_data_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-data.tsv"))).unwrap()).unwrap();
        let data = diff_data(&golden, &parity_data_of(p));
        let golden = parse_frames_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-frames.tsv"))).unwrap()).unwrap();
        let frames = diff_frames(&golden, &frames_from_store(db));        let golden =
            parse_signatures_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-signatures.tsv"))).unwrap()).unwrap();
        let signatures = diff_signatures(&golden, &signatures_from_program(db));
        MipsGap {
            functions: (gap.diff.missing.len(), gap.diff.extra.len(), gap.diff.mismatched.len()),
            missing_calls: gap.missing_calls,
            extra_calls: gap.extra_calls,
            data: (data.missing.len(), data.extra.len(), data.mismatched.len()),
            frames: (frames.missing.len(), frames.extra.len(), frames.mismatched.len()),
            signatures: (signatures.missing.len(), signatures.extra.len(), signatures.mismatched.len()),
            data_report: data.to_string(),
            frame_report: format!("frames: {frames}\nsignatures: {signatures}"),
        }
    }

    /// `funcs-mips-O0` (MIPS32 PIC, zig cc): every function, body, call and jump, data row, frame and signature matches
    /// stock. The `jr` jump tables resolve through the `DecompilerSwitchAnalyzer`, the GOT slots are filled by
    /// `MIPS_ElfExtension` and `gp`/`t9` are tracked by the MIPS constant propagation (see `docs/decompiler-shapes.md`,
    /// "M: MIPS32").
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_mips_o0_build() {
        let test = "default_analysis_matches_stock_ghidra_on_the_mips_o0_build";
        let Some(p) = analyzed(test, "funcs-mips-O0") else { return };
        let gap = mips_gap(&p, "funcs-mips-O0");
        assert_eq!(gap.functions, (0, 0, 0));
        assert_eq!(gap.missing_calls, vec![]);
        assert_eq!(gap.extra_calls, vec![]);
        assert_eq!(gap.data, (0, 0, 0), "{}", gap.data_report);
        assert_eq!(gap.frames, (0, 0, 0));
        assert_eq!(gap.signatures, (0, 0, 0));
    }

    /// `funcs-mips-O2`: functions, calls, data, frames and signatures all match stock.
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_mips_o2_build() {
        let test = "default_analysis_matches_stock_ghidra_on_the_mips_o2_build";
        let Some(p) = analyzed(test, "funcs-mips-O2") else { return };
        let gap = mips_gap(&p, "funcs-mips-O2");
        assert_eq!(gap.functions, (0, 0, 0));
        assert_eq!(gap.missing_calls, vec![]);
        assert_eq!(gap.extra_calls, vec![]);
        assert_eq!(gap.data, (0, 0, 0), "{}", gap.data_report);
        assert_eq!(gap.frames, (0, 0, 0));
        assert_eq!(gap.signatures, (0, 0, 0));
    }

    /// `shapes-mips-O2` (zig's compiler-rt included): functions, calls and jumps, data rows (the `.debug_pubnames` pointer
    /// the Reference analyzer makes from the section header table's reference), frames (the delay-slot store of
    /// `__umoddi3`'s call and `__udivmoddi4`'s stack parameter `maybe_rem`) and signatures all match stock.
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_mips_shapes_o2_build() {
        let test = "default_analysis_matches_stock_ghidra_on_the_mips_shapes_o2_build";
        let Some(p) = analyzed(test, "shapes-mips-O2") else { return };
        let gap = mips_gap(&p, "shapes-mips-O2");
        assert_eq!(
            (gap.functions, gap.missing_calls.len(), gap.extra_calls.len(), gap.data, gap.frames, gap.signatures),
            ((0, 0, 0), 0, 0, (0, 0, 0), (0, 0, 0), (0, 0, 0)),
            "{} {:?} {:?}",
            gap.data_report,
            gap.missing_calls,
            gap.extra_calls
        );
    }

    /// `funcs-mips64-O2` (MIPS64r2, n64 ABI, PIC): functions, calls, data, frames and signatures against stock.
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_mips64_funcs_o2_build() {
        let test = "default_analysis_matches_stock_ghidra_on_the_mips64_funcs_o2_build";
        let Some(p) = analyzed(test, "funcs-mips64-O2") else { return };
        let gap = mips_gap(&p, "funcs-mips64-O2");
        assert_eq!(
            (gap.functions, gap.missing_calls.len(), gap.extra_calls.len(), gap.data, gap.frames, gap.signatures),
            ((0, 0, 0), 0, 0, (0, 0, 0), (0, 0, 0), (0, 0, 0)),
            "{} {:?} {:?} {}",
            gap.data_report,
            gap.missing_calls,
            gap.extra_calls,
            gap.frame_report
        );
    }

    /// `shapes-mips64-O2`: functions, calls, data, frames and signatures against stock.
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_mips64_shapes_o2_build() {
        let test = "default_analysis_matches_stock_ghidra_on_the_mips64_shapes_o2_build";
        let Some(p) = analyzed(test, "shapes-mips64-O2") else { return };
        let gap = mips_gap(&p, "shapes-mips64-O2");
        assert_eq!(
            (gap.functions, gap.missing_calls.len(), gap.extra_calls.len(), gap.data, gap.frames, gap.signatures),
            ((0, 0, 0), 0, 0, (0, 0, 0), (0, 0, 0), (0, 0, 0)),
            "{} {:?} {:?} {}",
            gap.data_report,
            gap.missing_calls,
            gap.extra_calls,
            gap.frame_report
        );
    }

    /// `shapes-mips-O0` (zig's compiler-rt included). Its Call Convention ID analysis meets `__udivei4`, which the
    /// decompiler never settles on (stock's does not either, see `docs/decompiler-shapes.md`, "S: the shapes-mips-O0
    /// decompile loop"); the analysis stops that decompile at its 60 second timeout, as Java does, and finishes. Measured
    /// against stock (slice 24): every function, call, data row and frame matches (round 3 A: the
    /// constant-propagation flows skip a start an earlier flow already covered, in Java's `HashSet` order, so the
    /// 1-byte `DAT_0009b9a8` stock lacks is gone; round 3 C: `MipsPreAnalyzer` pairs the unaligned `lwl`/`lwr` and
    /// `swl`/`swr`, so `tanx` and `__divxc3` get stock's 6+2 byte locals instead of 4+4). Signatures
    /// match on an idle machine (0 differ since P's custom-storage hidden return and M's o32 joined-storage parameters);
    /// a debug build's decompile of `tanx` takes 60 to 90 seconds, so `DecompInterface` scales its timeouts by 3 in debug
    /// builds (`TIMEOUT_SCALE`; before that, load made `tanx` time out and lose its `__stdcall`, one frame and one
    /// signature differing). The signature count stays pinned as the range 0..=2. The other numbers are exact on every run.
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_mips_shapes_o0_build_up_to_the_pinned_gap() {
        let test = "default_analysis_matches_stock_ghidra_on_the_mips_shapes_o0_build_up_to_the_pinned_gap";
        let Some(p) = analyzed(test, "shapes-mips-O0") else { return };
        let gap = mips_gap(&p, "shapes-mips-O0");
        assert_eq!(
            (gap.functions, gap.missing_calls.len(), gap.extra_calls.len(), gap.data, gap.frames),
            ((0, 0, 0), 0, 0, (0, 0, 0), (0, 0, 0)),
            "{} {:?} {:?}\n{}",
            gap.data_report,
            gap.missing_calls,
            gap.extra_calls,
            gap.frame_report
        );
        let (missing, extra, differing) = gap.signatures;
        assert!(
            (missing, extra) == (0, 0) && (0..=2).contains(&differing),
            "signatures (missing, extra, differing) = {:?}",
            gap.signatures
        );
    }

    // ---- RISC-V 64 (slice 22, task R): `funcs.c` and `shapes.c` built by `zig cc -target riscv64-linux-gnu` ----

    const RISCV64_FIXTURES: [&str; 4] = ["funcs-riscv64-O0", "funcs-riscv64-O2", "shapes-riscv64-O0", "shapes-riscv64-O2"];

    /// Prints the function, call, data, frame and signature diffs against stock Ghidra for the RISC-V 64 fixtures
    /// (run with `--nocapture`).
    #[test]
    fn riscv64_parity_report_against_stock_ghidra() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_data, diff_frames, diff_functions, diff_signatures, parse_calls_tsv, parse_data_tsv, parse_frames_tsv,
            parse_functions_tsv, parse_signatures_tsv,
        };
        for fixture in RISCV64_FIXTURES {
            let test = "riscv64_parity_report_against_stock_ghidra";
            let Some(p) = analyzed(test, fixture) else { return };
            let read = |ext: &str| std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
            let golden = parse_functions_tsv(&read("functions")).unwrap();
            let ours = parity_rows_of(&p);
            eprintln!("==== {fixture} functions: golden {} ours {}\n{}", golden.len(), ours.len(), diff_functions(&golden, &ours));
            let golden = parse_calls_tsv(&read("calls")).unwrap();
            let ours = parity_calls_of(&p);
            let (missing, extra) = diff_calls(&golden, &ours);
            eprintln!("==== {fixture} calls: golden {} ours {}", golden.len(), ours.len());
            for r in &missing {
                eprintln!("missing {:08x} -> {:08x} {}", r.from, r.to, r.ref_type);
            }
            for r in &extra {
                eprintln!("extra   {:08x} -> {:08x} {}", r.from, r.to, r.ref_type);
            }
            let golden = parse_data_tsv(&read("data")).unwrap();
            let ours = parity_data_of(&p);
            let diff = diff_data(&golden, &ours);
            eprintln!(
                "==== {fixture} data: golden {} ours {} missing {} extra {} mismatched {}\n{diff}",
                golden.len(),
                ours.len(),
                diff.missing.len(),
                diff.extra.len(),
                diff.mismatched.len()
            );
            let db = p.live.as_ref().expect("the live program stays open").program();
            let golden = parse_frames_tsv(&read("frames")).unwrap();
            let ours = ghidra_rs::app::plugin::core::analysis::parity::frames_from_store(db);
            eprintln!("==== {fixture} frames: golden {} ours {}\n{}", golden.len(), ours.len(), diff_frames(&golden, &ours));
            let golden = parse_signatures_tsv(&read("signatures")).unwrap();
            let ours = ghidra_rs::app::plugin::core::analysis::parity::signatures_from_program(db);
            eprintln!("==== {fixture} signatures: golden {} ours {}\n{}", golden.len(), ours.len(), diff_signatures(&golden, &ours));
        }
    }

    /// Every function, thunk, call and jump reference, stack frame and signature stock Ghidra 12.2
    /// finds in the RISC-V 64 builds is found by our default analysis, with the same entry, name
    /// (`FUN_ram_...`, as the language has two physical spaces so addresses show `ram:`), body,
    /// frame and prototype; we find no other.
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_riscv64_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_frames, diff_functions, diff_signatures, parse_calls_tsv, parse_frames_tsv, parse_functions_tsv,
            parse_signatures_tsv,
        };
        // (functions with thunks, calls, frames, signatures) of the golden files
        let counts = [(17, 39, 14, 20), (17, 20, 14, 20), (54, 204, 47, 61), (51, 113, 45, 57)];
        for (fixture, (n_functions, n_calls, n_frames, n_signatures)) in RISCV64_FIXTURES.into_iter().zip(counts) {
            let Some(p) = analyzed("default_analysis_matches_stock_ghidra_on_the_riscv64_builds", fixture) else { return };
            let read = |ext: &str| std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
            let golden = parse_functions_tsv(&read("functions")).unwrap();
            assert_eq!(golden.len(), n_functions, "{fixture}");
            let diff = diff_functions(&golden, &parity_rows_of(&p));
            assert!(diff.is_empty(), "{fixture} functions differ from stock Ghidra:\n{diff}");
            let golden = parse_calls_tsv(&read("calls")).unwrap();
            assert_eq!(golden.len(), n_calls, "{fixture}");
            let (missing, extra) = diff_calls(&golden, &parity_calls_of(&p));
            assert!(missing.is_empty() && extra.is_empty(), "{fixture}: missing {missing:x?}, extra {extra:x?}");
            let db = p.live.as_ref().expect("the live program stays open").program();
            let golden = parse_frames_tsv(&read("frames")).unwrap();
            assert_eq!(golden.len(), n_frames, "{fixture}");
            let diff = diff_frames(&golden, &ghidra_rs::app::plugin::core::analysis::parity::frames_from_store(db));
            assert!(diff.is_empty(), "{fixture} frames differ from stock Ghidra:\n{diff}");
            let golden = parse_signatures_tsv(&read("signatures")).unwrap();
            assert_eq!(golden.len(), n_signatures, "{fixture}");
            let diff = diff_signatures(&golden, &ghidra_rs::app::plugin::core::analysis::parity::signatures_from_program(db));
            assert!(diff.is_empty(), "{fixture} signatures differ from stock Ghidra:\n{diff}");
        }
    }

    /// The defined data of the RISC-V 64 builds: all match stock Ghidra row for row (an improvement and a
    /// regression both fail). The `double` constants once typed as 8-byte `pointer`s and the 9-byte `?washer`
    /// string were one cause: a pointer value of `0x3fd0...` aliased the `$d` symbol at address 0 in the symbol
    /// index (48-bit address keys). The 7-byte string `%s=%d\n` at `010005b0` of `shapes-O2` was another:
    /// `log_value` ends in a tail `jr` into a PLT stub that is no function, and `RISCVAddressAnalyzer` flows
    /// constants unrestricted (`flowConstants(flowStart, null, ...)`), so the flow follows the jump into the stub,
    /// where the stub's own jump to the imported `printf` is a call whose parameter `a0` gets its reference.
    #[test]
    fn default_analysis_data_matches_stock_ghidra_on_the_riscv64_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_data, parse_data_tsv};
        // (golden rows, missing, extra, mismatched)
        let pins = [(278, 0, 0, 0), (254, 0, 0, 0), (608, 0, 0, 0), (587, 0, 0, 0)];
        for (fixture, (rows, missing, extra, mismatched)) in RISCV64_FIXTURES.into_iter().zip(pins) {
            let Some(p) = analyzed("default_analysis_data_matches_stock_ghidra_on_the_riscv64_builds", fixture) else { return };
            let golden = parse_data_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-data.tsv"))).unwrap()).unwrap();
            assert_eq!(golden.len(), rows, "{fixture}");
            let diff = diff_data(&golden, &parity_data_of(&p));
            assert_eq!((diff.missing.len(), diff.extra.len(), diff.mismatched.len()), (missing, extra, mismatched), "{fixture}: {diff}");
        }
    }

    // ---- PowerPC 32 big-endian (slice 23, task W): `funcs.c` and `shapes.c` built by `zig cc -target powerpc-linux-musleabihf` ----

    const PPC_FIXTURES: [&str; 4] = ["funcs-ppc-O0", "funcs-ppc-O2", "shapes-ppc-O0", "shapes-ppc-O2"];

    /// Every function, thunk, call and jump reference, stack frame and signature stock Ghidra 12.2 finds in the
    /// PowerPC 32 big-endian builds (imported as `PowerPC:BE:32:e500`, as stock imports them) is found by our default
    /// analysis, with the same entry, name, body, frame and signature; we find no other. The signature diffs are
    /// pinned at zero (the musl `FILE`/`mbstate_t` DWARF conflict types and the `HIDDENRET_PTRPARAM` return piece,
    /// `u128 * __fixunsdfti`, once differed; both match since slice 24).
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_ppc_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_frames, diff_functions, diff_signatures, parse_calls_tsv, parse_frames_tsv, parse_functions_tsv,
            parse_signatures_tsv,
        };
        // (functions with thunks, calls, frames, signatures) of the golden files
        let counts = [(780, 10852, 780, 780), (56, 776, 56, 56), (811, 11019, 811, 811), (104, 1065, 104, 104)];
        // signature rows that differ: (missing, extra, mismatched)
        let signature_pins = [(0, 0, 0), (0, 0, 0), (0, 0, 0), (0, 0, 0)];
        for ((fixture, (n_functions, n_calls, n_frames, n_signatures)), pin) in PPC_FIXTURES.into_iter().zip(counts).zip(signature_pins) {
            let Some(p) = analyzed("default_analysis_matches_stock_ghidra_on_the_ppc_builds", fixture) else { return };
            let read = |ext: &str| std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
            let golden = parse_functions_tsv(&read("functions")).unwrap();
            assert_eq!(golden.len(), n_functions, "{fixture}");
            let diff = diff_functions(&golden, &parity_rows_of(&p));
            assert!(diff.is_empty(), "{fixture} functions differ from stock Ghidra:\n{diff}");
            let golden = parse_calls_tsv(&read("calls")).unwrap();
            assert_eq!(golden.len(), n_calls, "{fixture}");
            let (missing, extra) = diff_calls(&golden, &parity_calls_of(&p));
            assert!(missing.is_empty() && extra.is_empty(), "{fixture}: missing {missing:x?}, extra {extra:x?}");
            let db = p.live.as_ref().expect("the live program stays open").program();
            let golden = parse_frames_tsv(&read("frames")).unwrap();
            assert_eq!(golden.len(), n_frames, "{fixture}");
            let diff = diff_frames(&golden, &ghidra_rs::app::plugin::core::analysis::parity::frames_from_store(db));
            assert!(diff.is_empty(), "{fixture} frames differ from stock Ghidra:\n{diff}");
            let golden = parse_signatures_tsv(&read("signatures")).unwrap();
            assert_eq!(golden.len(), n_signatures, "{fixture}");
            let diff = diff_signatures(&golden, &ghidra_rs::app::plugin::core::analysis::parity::signatures_from_program(db));
            assert_eq!((diff.missing.len(), diff.extra.len(), diff.mismatched.len()), pin, "{fixture} signatures: {diff}");
        }
    }

    /// The defined data of the PowerPC 32 builds differs from stock Ghidra by the rows pinned here, so an
    /// improvement and a regression both fail: all four builds match exactly (round 3 A: the constant-propagation
    /// flows skip a start an earlier flow covered, in Java's `HashSet` order, which removed the 4-byte `undefined4` at -O0 that
    /// ours made where stock has an `undefined2`).
    #[test]
    fn default_analysis_data_matches_stock_ghidra_on_the_ppc_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_data, parse_data_tsv};
        // (golden rows, missing, extra, mismatched)
        let pins = [(7624, 0, 0, 0), (683, 0, 0, 0), (7902, 0, 0, 0), (1128, 0, 0, 0)];
        for (fixture, (rows, missing, extra, mismatched)) in PPC_FIXTURES.into_iter().zip(pins) {
            let Some(p) = analyzed("default_analysis_data_matches_stock_ghidra_on_the_ppc_builds", fixture) else { return };
            let golden = parse_data_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-data.tsv"))).unwrap()).unwrap();
            assert_eq!(golden.len(), rows, "{fixture}");
            let diff = diff_data(&golden, &parity_data_of(&p));
            assert_eq!((diff.missing.len(), diff.extra.len(), diff.mismatched.len()), (missing, extra, mismatched), "{fixture}: {diff}");
        }
    }
    // ---- 32-bit x86 ELF (slice 24, task I): `funcs.c` and `shapes.c` built by `zig cc -target x86-linux-gnu` ----

    const I386_FIXTURES: [&str; 4] = ["funcs-i386-O0", "funcs-i386-O2", "shapes-i386-O0", "shapes-i386-O2"];

    /// Every function, thunk, call and jump reference, stack frame and signature stock Ghidra 12.2 finds in the
    /// 32-bit x86 builds (imported as `x86:LE:32:default:gcc`, as stock imports them) is found by our default
    /// analysis; the signature rows that differ are pinned (an improvement and a regression both fail).
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_i386_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_frames, diff_functions, diff_signatures, parse_calls_tsv, parse_frames_tsv, parse_functions_tsv,
            parse_signatures_tsv,
        };
        // (functions with thunks, calls, frames, signatures) of the golden files
        let counts = [(18, 44, 12, 21), (18, 30, 12, 21), (61, 183, 41, 71), (57, 152, 41, 65)];
        // signature rows that differ: (missing, extra, mismatched)
        let signature_pins = [(0, 0, 0), (0, 0, 0), (0, 0, 0), (0, 0, 0)];
        for ((fixture, (n_functions, n_calls, n_frames, n_signatures)), pin) in I386_FIXTURES.into_iter().zip(counts).zip(signature_pins) {
            let Some(p) = analyzed("default_analysis_matches_stock_ghidra_on_the_i386_builds", fixture) else { return };
            let read = |ext: &str| std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
            let golden = parse_functions_tsv(&read("functions")).unwrap();
            assert_eq!(golden.len(), n_functions, "{fixture}");
            let diff = diff_functions(&golden, &parity_rows_of(&p));
            assert!(diff.is_empty(), "{fixture} functions differ from stock Ghidra:\n{diff}");
            let golden = parse_calls_tsv(&read("calls")).unwrap();
            assert_eq!(golden.len(), n_calls, "{fixture}");
            let (missing, extra) = diff_calls(&golden, &parity_calls_of(&p));
            assert!(missing.is_empty() && extra.is_empty(), "{fixture}: missing {missing:x?}, extra {extra:x?}");
            let db = p.live.as_ref().expect("the live program stays open").program();
            let golden = parse_frames_tsv(&read("frames")).unwrap();
            assert_eq!(golden.len(), n_frames, "{fixture}");
            let diff = diff_frames(&golden, &ghidra_rs::app::plugin::core::analysis::parity::frames_from_store(db));
            assert!(diff.is_empty(), "{fixture} frames differ from stock Ghidra:\n{diff}");
            let golden = parse_signatures_tsv(&read("signatures")).unwrap();
            assert_eq!(golden.len(), n_signatures, "{fixture}");
            let diff = diff_signatures(&golden, &ghidra_rs::app::plugin::core::analysis::parity::signatures_from_program(db));
            assert_eq!((diff.missing.len(), diff.extra.len(), diff.mismatched.len()), pin, "{fixture} signatures: {diff}");
        }
    }

    /// The defined data of the 32-bit x86 builds against stock Ghidra's, with the differing rows pinned.
    #[test]
    fn default_analysis_data_matches_stock_ghidra_on_the_i386_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_data, parse_data_tsv};
        // (golden rows, missing, extra, mismatched)
        let pins = [(195, 0, 0, 0), (179, 0, 0, 0), (498, 0, 0, 0), (472, 0, 0, 0)];
        for (fixture, (rows, missing, extra, mismatched)) in I386_FIXTURES.into_iter().zip(pins) {
            let Some(p) = analyzed("default_analysis_data_matches_stock_ghidra_on_the_i386_builds", fixture) else { return };
            let golden = parse_data_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-data.tsv"))).unwrap()).unwrap();
            assert_eq!(golden.len(), rows, "{fixture}");
            let diff = diff_data(&golden, &parity_data_of(&p));
            assert_eq!((diff.missing.len(), diff.extra.len(), diff.mismatched.len()), (missing, extra, mismatched), "{fixture}: {diff}");
        }
    }

    // ---- ELF shared libraries (slice 24 round 8, task L): `shapes.c` built `-shared -fPIC` (ET_DYN, no entry point) ----

    const SHARED_LIB_FIXTURES: [&str; 3] = ["libshapes-O0.so", "libshapes-O2.so", "libshapes-aarch64-O2.so"];

    /// Every function, thunk, call and jump reference, stack frame and signature stock Ghidra 12.2 finds in the
    /// shared libraries (x86-64 and AArch64, loaded at the 64-bit ET_DYN image base 0x100000) is found by our default
    /// analysis; the differing signature rows are pinned (an improvement and a regression both fail).
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_shared_libraries() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_frames, diff_functions, diff_signatures, parse_calls_tsv, parse_frames_tsv, parse_functions_tsv,
            parse_signatures_tsv,
        };
        // (functions with thunks, calls, frames, signatures) of the golden files
        let counts = [(93, 226, 41, 104), (91, 188, 41, 101), (79, 140, 37, 84)];
        // signature rows that differ: (missing, extra, mismatched)
        let signature_pins = [(0, 0, 0), (0, 0, 0), (0, 0, 0)];
        for ((fixture, (n_functions, n_calls, n_frames, n_signatures)), pin) in SHARED_LIB_FIXTURES.into_iter().zip(counts).zip(signature_pins) {
            let Some(p) = analyzed("default_analysis_matches_stock_ghidra_on_the_shared_libraries", fixture) else { return };
            let read = |ext: &str| std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
            let golden = parse_functions_tsv(&read("functions")).unwrap();
            assert_eq!(golden.len(), n_functions, "{fixture}");
            let diff = diff_functions(&golden, &parity_rows_of(&p));
            assert!(diff.is_empty(), "{fixture} functions differ from stock Ghidra:\n{diff}");
            let golden = parse_calls_tsv(&read("calls")).unwrap();
            assert_eq!(golden.len(), n_calls, "{fixture}");
            let (missing, extra) = diff_calls(&golden, &parity_calls_of(&p));
            assert!(missing.is_empty() && extra.is_empty(), "{fixture}: missing {missing:x?}, extra {extra:x?}");
            let db = p.live.as_ref().expect("the live program stays open").program();
            let golden = parse_frames_tsv(&read("frames")).unwrap();
            assert_eq!(golden.len(), n_frames, "{fixture}");
            let diff = diff_frames(&golden, &ghidra_rs::app::plugin::core::analysis::parity::frames_from_store(db));
            assert!(diff.is_empty(), "{fixture} frames differ from stock Ghidra:\n{diff}");
            let golden = parse_signatures_tsv(&read("signatures")).unwrap();
            assert_eq!(golden.len(), n_signatures, "{fixture}");
            let diff = diff_signatures(&golden, &ghidra_rs::app::plugin::core::analysis::parity::signatures_from_program(db));
            assert_eq!((diff.missing.len(), diff.extra.len(), diff.mismatched.len()), pin, "{fixture} signatures: {diff}");
        }
    }

    /// The defined data of the shared libraries against stock Ghidra's, with the differing rows pinned.
    #[test]
    fn default_analysis_data_matches_stock_ghidra_on_the_shared_libraries() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_data, parse_data_tsv};
        // (golden rows, missing, extra, mismatched)
        let pins = [(579, 0, 0, 0), (524, 0, 0, 0), (455, 0, 0, 0)];
        for (fixture, (rows, missing, extra, mismatched)) in SHARED_LIB_FIXTURES.into_iter().zip(pins) {
            let Some(p) = analyzed("default_analysis_data_matches_stock_ghidra_on_the_shared_libraries", fixture) else { return };
            let golden = parse_data_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-data.tsv"))).unwrap()).unwrap();
            assert_eq!(golden.len(), rows, "{fixture}");
            let diff = diff_data(&golden, &parity_data_of(&p));
            assert_eq!((diff.missing.len(), diff.extra.len(), diff.mismatched.len()), (missing, extra, mismatched), "{fixture}: {diff}");
        }
    }

    // ---- ELF relocatable objects (slice 24 round 8, task O): `funcs.c` and `shapes.c` built with `-c` ----

    const REL_FIXTURES: [&str; 18] = [
        "funcs-O0.o",
        "funcs-O2.o",
        "shapes-O0.o",
        "shapes-O2.o",
        "shapes-aarch64-O2.o",
        "shapes-pic-O2.o",
        "shapes-i386-O2.o",
        "shapes-riscv64-O2.o",
        "shapes-ppc-O2.o",
        "shapes-arm-O2.o",
        "shapes-thumb-O2.o",
        "shapes-mips-O2.o",
        "sda-ppc-O2.o",
        "shapes-ppc64le-O2.o",
        "shapes-mips64-O2.o",
        "shapes-loongarch64-O2.o",
        "shapes-sparc64-O2.o",
        "shapes-sparc-O2.o",
    ];


    /// The relocations of the ARM, Thumb and MIPS32 objects as applied at import (without analysis).
    fn imported_object(test: &str, fixture: &str) -> Option<ImportedProgram> {
        let dist = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(test)?;
        Some(import_elf(&funcs_fixture(fixture), &dist, AnalysisMode::None).unwrap())
    }

    fn object_bytes(p: &ImportedProgram, at: i64, n: usize) -> Vec<u8> {
        use ghidra_rs::program::model::listing::Program;
        let program: &dyn Program = &**p.live.as_ref().unwrap().program();
        let memory = program.get_memory().unwrap();
        let address = program.get_image_base().unwrap().space().address(at);
        let mut bytes = vec![0u8; n];
        assert_eq!(memory.get_bytes(&address, &mut bytes), n, "{at:x}");
        bytes
    }

    fn object_word(p: &ImportedProgram, at: i64) -> u32 {
        u32::from_le_bytes(object_bytes(p, at, 4).try_into().unwrap())
    }

    /// The address of the EXTERNAL-block `strcmp` the relocations of the objects point at.
    fn external_strcmp(p: &ImportedProgram) -> i64 {
        use ghidra_rs::program::model::listing::Program;
        let program: &dyn Program = &**p.live.as_ref().unwrap().program();
        let table = program.get_symbol_table().unwrap();
        table.get_symbols_by_name("strcmp").unwrap().first().unwrap().get_address().offset()
    }

    /// `R_ARM_CALL` at .text+0xf0 (`bl strcmp`): `(S + A - P) >> 2` in the low 24 bits of the instruction.
    #[test]
    fn arm_call_relocation_is_applied_at_import() {
        let Some(p) = imported_object("arm_call_relocation_is_applied_at_import", "shapes-arm-O2.o") else { return };
        let target = external_strcmp(&p);
        let site = 0x10000 + 0xf0;
        // the REL addend is the instruction's own -2 words (PC bias), applied by the extraction
        let expected = 0xeb00_0000 | (((target - site - 8) >> 2) as u32 & 0x00ff_ffff);
        assert_eq!(object_word(&p, site), expected);
    }

    /// `R_ARM_THM_CALL` at .text+0xae (`bl strcmp`): the two Thumb halfwords carry `S + A - P` as S/I1/I2/imm10/imm11.
    #[test]
    fn thumb_call_relocation_is_applied_at_import() {
        let Some(p) = imported_object("thumb_call_relocation_is_applied_at_import", "shapes-thumb-O2.o") else { return };
        let target = external_strcmp(&p);
        let site = 0x10000 + 0xae;
        let b = object_bytes(&p, site, 4);
        let (high, low) = (i64::from(u16::from_le_bytes([b[0], b[1]])), i64::from(u16::from_le_bytes([b[2], b[3]])));
        let s = (high >> 10) & 1;
        let i1 = 1 - (((low >> 13) & 1) ^ s);
        let i2 = 1 - (((low >> 11) & 1) ^ s);
        let imm = ((s << 24) | (i1 << 23) | (i2 << 22) | ((high & 0x3ff) << 12) | ((low & 0x7ff) << 1)) - (s << 25);
        assert_eq!(high & 0xf800, 0xf000);
        assert_eq!(imm, target - site - 4);
    }

    /// `R_MIPS_JALR` against an import becomes `jal <import>`; the `R_MIPS_CALL16` before it holds the import's
    /// entry of the section GOT (`%got.text`) as an offset from gp = GOT + 0x7ff0.
    #[test]
    fn mips_jalr_becomes_jal_and_call16_uses_the_section_got() {
        use ghidra_rs::program::model::listing::Program;
        let Some(p) = imported_object("mips_jalr_becomes_jal_and_call16_uses_the_section_got", "shapes-mips-O2.o") else { return };
        // the JALR made `strcmp`'s external function linkage (a thunk whose symbol is the external function's), so
        // the label lookup of the ARM tests does not apply: the thunk is at 0x12004 in the golden
        let target = 0x12004;
        assert_eq!(object_word(&p, 0x10000 + 0x1e0), 0x0c00_0000 | ((target >> 2) as u32 & 0x03ff_ffff));
        let program: &dyn Program = &**p.live.as_ref().unwrap().program();
        let memory = program.get_memory().unwrap();
        let handle = memory.get_block_handles().into_iter().find(|h| h.read().unwrap().get_name() == "%got.text").expect("section GOT block");
        let (start, size) = {
            let b = handle.read().unwrap();
            (b.get_start().offset(), b.get_size() as i64)
        };
        let entry = start + 0x7ff0 + i64::from((object_word(&p, 0x10000 + 0x1d4) & 0xffff) as u16 as i16);
        assert!(entry >= start && entry < start + size, "{entry:x} in {start:x}+{size:x}");
        assert_eq!(object_word(&p, entry), target as u32);
    }

    /// The four `R_PPC_EMB_SDA21` relocations of `sda-ppc-O2.o` (`bump`: `lwz`/`stw` of `g_count`, `lwz` of
    /// `g_limit`, `stw` of `g_zero`), applied at import as `PowerPC_ElfRelocationHandler` does: the instruction word
    /// keeps its top 11 bits, takes the base register (`r13` for `.sdata`/`.sbss`, `r2` for `.sdata2`) in the RA field
    /// and `symbol - base` in the low 16 bits. The bases are the labels `_SDA_BASE_` (start of `.sdata`..`.sbss`) and
    /// `_SDA2_BASE_` (start of `.sdata2`) the context creates, and each is the `r13` / `r2` context value of the code.
    #[test]
    fn ppc_emb_sda21_relocations_are_applied_at_import() {
        use ghidra_rs::program::model::listing::Program;
        let Some(p) = imported_object("ppc_emb_sda21_relocations_are_applied_at_import", "sda-ppc-O2.o") else { return };
        let program: &dyn Program = &**p.live.as_ref().unwrap().program();
        let table = program.get_symbol_table().unwrap();
        let address_of = |name: &str| table.get_symbols_by_name(name).unwrap().first().unwrap_or_else(|| panic!("{name}")).get_address().offset();
        let (sda, sda2) = (address_of("_SDA_BASE_"), address_of("_SDA2_BASE_"));
        let (count, zero, limit) = (address_of("g_count"), address_of("g_zero"), address_of("g_limit"));
        // `.sdata` is the first block of the small-data range, `.sdata2` has a range of its own
        assert_eq!((sda, sda2), (count, limit));
        let word = |at: i64| u32::from_be_bytes(object_bytes(&p, at, 4).try_into().unwrap());
        // lwz r4,0(0) / stw r4,0(0) / lwz r5,0(0) / stw r3,0(0), each rewritten
        assert_eq!(word(0x10000), 0x8080_0000 | (13 << 16) | ((count - sda) as u32 & 0xffff));
        assert_eq!(word(0x10008), 0x9080_0000 | (13 << 16) | ((count - sda) as u32 & 0xffff));
        assert_eq!(word(0x1000c), 0x80a0_0000 | (2 << 16) | ((limit - sda2) as u32 & 0xffff));
        assert_eq!(word(0x10014), 0x9060_0000 | (13 << 16) | ((zero - sda) as u32 & 0xffff));
        assert_eq!(word(0x10000), 0x808d_0000);
        assert_eq!(word(0x10014), 0x906d_0000 | (zero - sda) as u32);
        let context = program.get_program_context().expect("a program context");
        let text = program.get_image_base().unwrap().space().address(0x10000);
        for (register, base) in [("r13", sda), ("r2", sda2)] {
            let reg = context.get_register(register).unwrap();
            assert_eq!(context.get_value(&reg, &text, false), Some(i128::from(base)), "{register}");
        }
    }

    /// `GHIDRA_RS_REL_ONLY=<substring>` restricts the relocatable-object tests to the fixtures whose name contains it.
    fn rel_fixture_selected(fixture: &str) -> bool {
        std::env::var("GHIDRA_RS_REL_ONLY").map_or(true, |only| fixture.contains(&only))
    }

    /// Functions, calls, frames and signatures of the ET_REL objects against stock Ghidra 12.2; the signature rows
    /// that differ are pinned (an improvement and a regression both fail).
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_relocatable_objects() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_frames, diff_functions, diff_signatures, parse_calls_tsv, parse_frames_tsv, parse_functions_tsv,
            parse_signatures_tsv,
        };
        // (functions with thunks, calls, frames, signatures) of the golden files
        let counts = [
            (9, 32, 7, 11),
            (9, 12, 7, 11),
            (43, 134, 36, 50),
            (42, 98, 36, 48),
            (41, 103, 36, 46),
            (42, 98, 36, 48),
            (43, 122, 36, 50),
            (41, 102, 36, 46),
            (43, 108, 36, 50),
            (43, 91, 36, 50),
            (43, 92, 36, 50),
            (43, 95, 36, 50),
            (1, 0, 1, 1),
            (55, 108, 36, 60),
            (41, 85, 36, 46),
            (78, 107, 78, 78),
            (79, 107, 79, 79),
            (81, 99, 81, 81),
        ];
        // signature rows that differ: (missing, extra, mismatched)
        let signature_pins = [(0, 0, 0); 18];
        for ((fixture, (n_functions, n_calls, n_frames, n_signatures)), pin) in REL_FIXTURES.into_iter().zip(counts).zip(signature_pins) {
            if !rel_fixture_selected(fixture) {
                continue;
            }
            let Some(p) = analyzed("default_analysis_matches_stock_ghidra_on_the_relocatable_objects", fixture) else { return };
            let read = |ext: &str| std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
            let golden = parse_functions_tsv(&read("functions")).unwrap();
            assert_eq!(golden.len(), n_functions, "{fixture}");
            let diff = diff_functions(&golden, &parity_rows_of(&p));
            assert!(diff.is_empty(), "{fixture} functions differ from stock Ghidra:\n{diff}");
            let golden = parse_calls_tsv(&read("calls")).unwrap();
            assert_eq!(golden.len(), n_calls, "{fixture}");
            let (missing, extra) = diff_calls(&golden, &parity_calls_of(&p));
            assert!(missing.is_empty() && extra.is_empty(), "{fixture}: missing {missing:x?}, extra {extra:x?}");
            let db = p.live.as_ref().expect("the live program stays open").program();
            let golden = parse_frames_tsv(&read("frames")).unwrap();
            assert_eq!(golden.len(), n_frames, "{fixture}");
            let diff = diff_frames(&golden, &ghidra_rs::app::plugin::core::analysis::parity::frames_from_store(db));
            assert!(diff.is_empty(), "{fixture} frames differ from stock Ghidra:\n{diff}");
            let golden = parse_signatures_tsv(&read("signatures")).unwrap();
            assert_eq!(golden.len(), n_signatures, "{fixture}");
            let diff = diff_signatures(&golden, &ghidra_rs::app::plugin::core::analysis::parity::signatures_from_program(db));
            assert_eq!((diff.missing.len(), diff.extra.len(), diff.mismatched.len()), pin, "{fixture} signatures: {diff}");
        }
    }

    /// The two `R_X86_64_REX_GOTPCRELX` loads of `shapes-pic-O2.o` are relaxed `mov` -> `lea` as
    /// `X86_64_ElfRelocationHandler` does: each logs a 2-byte artificial `APPLIED_OTHER` entry at the opcode and is
    /// itself applied (4 bytes).
    #[test]
    fn gotpcrelx_loads_are_relaxed_with_artificial_relocation_entries() {
        use ghidra_rs::program::model::listing::Program;
        use ghidra_rs::program::model::reloc::{RelocationStatus, RelocationTable};
        let Some(p) = analyzed("gotpcrelx_loads_are_relaxed_with_artificial_relocation_entries", "shapes-pic-O2.o") else { return };
        let db = p.live.as_ref().expect("the live program stays open").program();
        let table = db.get_relocation_table().expect("relocation table");
        let all: Vec<_> = table.relocation_iter().collect();
        let artificial: Vec<_> = all.iter().filter(|r| r.status() == RelocationStatus::AppliedOther).collect();
        assert_eq!(artificial.len(), 2);
        assert!(artificial.iter().all(|r| r.length() == 2 && r.type_() == 0));
        let gotpcrelx: Vec<_> = all.iter().filter(|r| r.type_() == 42).collect();
        assert_eq!(gotpcrelx.len(), 2);
        assert!(gotpcrelx.iter().all(|r| r.status() == RelocationStatus::Applied && r.length() == 4));
    }

    /// The defined data of the relocatable objects against stock Ghidra's, with the differing rows pinned.
    #[test]
    fn default_analysis_data_matches_stock_ghidra_on_the_relocatable_objects() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_data, parse_data_tsv};
        // (golden rows, missing, extra, mismatched)
        let pins = [
            (84, 0, 0, 0),
            (78, 0, 0, 0),
            (325, 0, 0, 0),
            (297, 0, 0, 0),
            (271, 0, 0, 0),
            (299, 0, 0, 0),
            (345, 0, 0, 0),
            (413, 0, 0, 0),
            (328, 0, 0, 0),
            (154, 0, 0, 0),
            (153, 0, 0, 0),
            (454, 0, 0, 0),
            (20, 0, 0, 0),
            (261, 0, 0, 0),
            (422, 0, 0, 0),
            (385, 0, 0, 0),
            (360, 0, 0, 0),
            (336, 0, 0, 0),
        ];
        for (fixture, (rows, missing, extra, mismatched)) in REL_FIXTURES.into_iter().zip(pins) {
            if !rel_fixture_selected(fixture) {
                continue;
            }
            let Some(p) = analyzed("default_analysis_data_matches_stock_ghidra_on_the_relocatable_objects", fixture) else { return };
            let golden = parse_data_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-data.tsv"))).unwrap()).unwrap();
            assert_eq!(golden.len(), rows, "{fixture}");
            let diff = diff_data(&golden, &parity_data_of(&p));
            assert_eq!((diff.missing.len(), diff.extra.len(), diff.mismatched.len()), (missing, extra, mismatched), "{fixture}: {diff}");
        }
    }

    // ---- PowerPC 64 little-endian, ELFv2 (slice 24 round 10, task P): `funcs.c` and `shapes.c` built by `zig cc -target powerpc64le-linux-musl` ----

    const PPC64LE_FIXTURES: [&str; 2] = ["funcs-ppc64le-O2", "shapes-ppc64le-O2"];

    /// Every function, thunk, call and jump reference, stack frame and signature stock Ghidra 12.2 finds in the
    /// PowerPC 64 little-endian builds (imported as `PowerPC:LE:64:A2ALT`, as stock imports them) against ours; the
    /// signature rows that differ are pinned (an improvement and a regression both fail).
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_ppc64le_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_frames, diff_functions, diff_signatures, parse_calls_tsv, parse_frames_tsv, parse_functions_tsv,
            parse_signatures_tsv,
        };
        // (functions with thunks, calls, frames, signatures) of the golden files
        let counts = [(86, 596, 53, 86), (156, 843, 99, 156)];
        // signature rows that differ: (missing, extra, mismatched)
        let signature_pins = [(0, 0, 0), (0, 0, 0)];
        for ((fixture, (n_functions, n_calls, n_frames, n_signatures)), pin) in PPC64LE_FIXTURES.into_iter().zip(counts).zip(signature_pins) {
            let Some(p) = analyzed("default_analysis_matches_stock_ghidra_on_the_ppc64le_builds", fixture) else { return };
            let read = |ext: &str| std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
            let golden = parse_functions_tsv(&read("functions")).unwrap();
            assert_eq!(golden.len(), n_functions, "{fixture}");
            let diff = diff_functions(&golden, &parity_rows_of(&p));
            assert!(diff.is_empty(), "{fixture} functions differ from stock Ghidra:\n{diff}");
            let golden = parse_calls_tsv(&read("calls")).unwrap();
            assert_eq!(golden.len(), n_calls, "{fixture}");
            let (missing, extra) = diff_calls(&golden, &parity_calls_of(&p));
            assert!(missing.is_empty() && extra.is_empty(), "{fixture}: missing {missing:x?}, extra {extra:x?}");
            let db = p.live.as_ref().expect("the live program stays open").program();
            let golden = parse_frames_tsv(&read("frames")).unwrap();
            assert_eq!(golden.len(), n_frames, "{fixture}");
            let diff = diff_frames(&golden, &ghidra_rs::app::plugin::core::analysis::parity::frames_from_store(db));
            assert!(diff.is_empty(), "{fixture} frames differ from stock Ghidra:\n{diff}");
            let golden = parse_signatures_tsv(&read("signatures")).unwrap();
            assert_eq!(golden.len(), n_signatures, "{fixture}");
            let diff = diff_signatures(&golden, &ghidra_rs::app::plugin::core::analysis::parity::signatures_from_program(db));
            assert_eq!((diff.missing.len(), diff.extra.len(), diff.mismatched.len()), pin, "{fixture} signatures: {diff}");
        }
    }

    /// The defined data of the PowerPC 64 little-endian builds against stock Ghidra's, with the differing rows pinned.
    #[test]
    fn default_analysis_data_matches_stock_ghidra_on_the_ppc64le_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_data, parse_data_tsv};
        // (golden rows, missing, extra, mismatched)
        let pins = [(637, 0, 0, 0), (998, 0, 0, 0)];
        for (fixture, (rows, missing, extra, mismatched)) in PPC64LE_FIXTURES.into_iter().zip(pins) {
            let Some(p) = analyzed("default_analysis_data_matches_stock_ghidra_on_the_ppc64le_builds", fixture) else { return };
            let golden = parse_data_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-data.tsv"))).unwrap()).unwrap();
            assert_eq!(golden.len(), rows, "{fixture}");
            let diff = diff_data(&golden, &parity_data_of(&p));
            assert_eq!((diff.missing.len(), diff.extra.len(), diff.mismatched.len()), (missing, extra, mismatched), "{fixture}: {diff}");
        }
    }

    // ---- Big-endian 64-bit (slice 24 round 11, task B): MIPS64 n64 (`zig cc -target mips64-linux-gnuabi64`) and PowerPC 64
    // ELFv1 (`powerpc64-linux-musl -mabi=elfv1`: function descriptors in `.opd`), executables and ET_REL objects ----

    /// Per fixture: (golden functions, calls, frames, signatures, data rows) and the pinned
    /// (functions, missing calls, extra calls, data, frames, signatures) difference counts against stock Ghidra 12.2.
    type BigEndian64Pin = (&'static str, [usize; 5], [usize; 8]);

    const BE64_FIXTURES: [BigEndian64Pin; 6] = [
        ("funcs-mips64be-O2", [13, 17, 10, 16, 182], [0; 8]),
        ("shapes-mips64be-O2", [45, 100, 39, 51, 527], [0; 8]),
        ("shapes-mips64be-O2.o", [41, 85, 36, 46, 422], [0; 8]),
        ("funcs-ppc64-O2", [78, 595, 78, 78, 675], [0; 8]),
        ("shapes-ppc64-O2", [137, 842, 137, 137, 1143], [0; 8]),
        ("shapes-ppc64-O2.o", [41, 108, 36, 46, 372], [0; 8]),
    ];

    /// The functions (with thunks), calls, frames, signatures and data of the big-endian 64-bit builds against stock;
    /// the differences are pinned (an improvement and a regression both fail).
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_big_endian_64_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_data, diff_frames, diff_functions, diff_signatures, frames_from_store, parse_calls_tsv,
            parse_data_tsv, parse_frames_tsv, parse_functions_tsv, parse_signatures_tsv, signatures_from_program,
        };
        let mut failures = Vec::new();
        for (fixture, counts, pin) in BE64_FIXTURES {
            let Some(p) = analyzed("default_analysis_matches_stock_ghidra_on_the_big_endian_64_builds", fixture) else { return };
            let read = |ext: &str| std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
            let db = p.live.as_ref().expect("the live program stays open").program();
            let golden = parse_functions_tsv(&read("functions")).unwrap();
            assert_eq!(golden.len(), counts[0], "{fixture} functions");
            let functions = diff_functions(&golden, &parity_rows_of(&p));
            let golden = parse_calls_tsv(&read("calls")).unwrap();
            assert_eq!(golden.len(), counts[1], "{fixture} calls");
            let (missing, extra) = diff_calls(&golden, &parity_calls_of(&p));
            let golden = parse_frames_tsv(&read("frames")).unwrap();
            assert_eq!(golden.len(), counts[2], "{fixture} frames");
            let frames = diff_frames(&golden, &frames_from_store(db));
            let golden = parse_signatures_tsv(&read("signatures")).unwrap();
            assert_eq!(golden.len(), counts[3], "{fixture} signatures");
            let signatures = diff_signatures(&golden, &signatures_from_program(db));
            let golden = parse_data_tsv(&read("data")).unwrap();
            assert_eq!(golden.len(), counts[4], "{fixture} data");
            let data = diff_data(&golden, &parity_data_of(&p));
            let gap = [
                functions.missing.len() + functions.extra.len() + functions.mismatched.len(),
                missing.len(),
                extra.len(),
                data.missing.len() + data.extra.len() + data.mismatched.len(),
                frames.missing.len() + frames.extra.len() + frames.mismatched.len(),
                signatures.missing.len() + signatures.extra.len() + signatures.mismatched.len(),
                0,
                0,
            ];
            if gap != pin {
                failures.push(format!(
                    "{fixture}: {gap:?} != {pin:?}\nfunctions: {functions}\ncalls missing {missing:x?} extra {extra:x?}\ndata: {data}\nframes: {frames}\nsignatures: {signatures}"
                ));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n=====\n"));
    }

    // ---- COFF relocatable objects (slice 24 round 10, task C): `shapes.c` built with `zig cc -c` ----

    const COFF_FIXTURES: [&str; 2] = ["shapes-O2.obj", "shapes-x86-O2.obj"];

    fn analyzed_coff(test: &str, fixture: &str, analysis: AnalysisMode) -> Option<ImportedProgram> {
        let dist = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(test)?;
        Some(import_coff(&pe_fixture(fixture), &dist, analysis).unwrap())
    }

    /// The functions (with the thunks), calls, frames, signatures and data of the COFF objects are exactly stock
    /// Ghidra 12.2's (`MSCoffLoader`: the sections are fake-linked from `0x2000`, the section symbols are not
    /// loaded, so a relocation against one fails with "missing required symbol" as in stock, and the 8-byte slots
    /// of the undefined symbols sit in the EXTERNAL block). Pins: golden rows per category.
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_coff_objects() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_data, diff_frames, diff_functions, diff_signatures, frames_from_store,
            parse_calls_tsv, parse_data_tsv, parse_frames_tsv, parse_functions_tsv, parse_signatures_tsv,
            signatures_from_program,
        };
        // (functions, calls, frames, signatures, data rows)
        let pins = [(40, 109, 34, 46, 110), (41, 103, 33, 49, 122)];
        for (fixture, pin) in COFF_FIXTURES.into_iter().zip(pins) {
            let Some(p) = analyzed_coff("default_analysis_matches_stock_ghidra_on_the_coff_objects", fixture, AnalysisMode::Default) else { return };
            let read = |ext: &str| std::fs::read_to_string(pe_fixture(&format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
            let golden = parse_functions_tsv(&read("functions")).unwrap();
            let diff = diff_functions(&golden, &parity_rows_of(&p));
            assert!(diff.is_empty(), "{fixture}: functions differ from stock: {diff}");
            let functions = golden.len();
            let golden = parse_calls_tsv(&read("calls")).unwrap();
            let (missing, extra) = diff_calls(&golden, &parity_calls_of(&p));
            assert!(missing.is_empty() && extra.is_empty(), "{fixture}: calls missing {missing:x?} extra {extra:x?}");
            let calls = golden.len();
            let db = p.live.as_ref().unwrap().program();
            let golden = parse_frames_tsv(&read("frames")).unwrap();
            let diff = diff_frames(&golden, &frames_from_store(db));
            assert!(diff.is_empty(), "{fixture}: frames differ from stock: {diff}");
            let frames = golden.len();
            let golden = parse_signatures_tsv(&read("signatures")).unwrap();
            let diff = diff_signatures(&golden, &signatures_from_program(db));
            assert!(diff.is_empty(), "{fixture}: signatures differ from stock: {diff}");
            let signatures = golden.len();
            let golden = parse_data_tsv(&read("data")).unwrap();
            let diff = diff_data(&golden, &parity_data_of(&p));
            assert!(diff.is_empty(), "{fixture}: data differs from stock: {diff}");
            assert_eq!((functions, calls, frames, signatures, golden.len()), pin, "{fixture}: golden row counts");
        }
    }

    /// The relocations of a COFF object are applied at import: the call in `log_value` of the x86-64 object is a
    /// REL32 to the thunk of `printf`, and the table has an entry (status, type, symbol) for it.
    #[test]
    fn coff_relocations_are_applied_and_recorded_at_import() {
        let Some(p) = analyzed_coff("coff_relocations_are_applied_and_recorded_at_import", "shapes-O2.obj", AnalysisMode::None) else { return };
        use ghidra_rs::program::model::listing::Program;
        use ghidra_rs::program::model::reloc::{RelocationStatus, RelocationTable};
        let db = p.live.as_ref().expect("the live program stays open").program();
        let table = db.get_relocation_table().expect("relocation table");
        let all: Vec<_> = table.relocation_iter().collect();
        assert!(!all.is_empty(), "the object has relocations");
        let applied = all.iter().filter(|r| r.status() == RelocationStatus::Applied).count();
        let failed = all.iter().filter(|r| r.status() == RelocationStatus::Failure).count();
        // stock: the 141 relocations against section symbols fail with "missing required symbol"
        assert_eq!(failed, 141);
        assert!(applied > 0);
    }

    // ---- LoongArch64 (slice 24 round 11, task L): `funcs.c` and `shapes.c` built by `zig cc -target loongarch64-linux-gnu` ----

    const LOONGARCH64_FIXTURES: [&str; 2] = ["funcs-loongarch64-O2", "shapes-loongarch64-O2"];

    /// Pins the per-category parity measurement against stock Ghidra for the LoongArch64 fixtures:
    /// (golden rows, our rows) per category, all five diffs empty. Both sides have identical row counts.
    #[test]
    fn loongarch64_parity_report_against_stock_ghidra() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_data, diff_frames, diff_functions, diff_signatures, parse_calls_tsv, parse_data_tsv, parse_frames_tsv,
            parse_functions_tsv, parse_signatures_tsv,
        };
        // (functions, calls, data, frames, signatures) row counts, golden == ours
        let pins = [(16, 20, 168, 12, 20), (51, 123, 485, 44, 58)];
        for (fixture, (n_fn, n_calls, n_data, n_frames, n_sigs)) in LOONGARCH64_FIXTURES.into_iter().zip(pins) {
            let test = "loongarch64_parity_report_against_stock_ghidra";
            let Some(p) = analyzed(test, fixture) else { return };
            let read = |ext: &str| std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
            let golden = parse_functions_tsv(&read("functions")).unwrap();
            let ours = parity_rows_of(&p);
            assert_eq!((golden.len(), ours.len()), (n_fn, n_fn), "{fixture} functions");
            assert!(diff_functions(&golden, &ours).is_empty(), "{fixture} functions");
            let golden = parse_calls_tsv(&read("calls")).unwrap();
            let ours = parity_calls_of(&p);
            assert_eq!((golden.len(), ours.len()), (n_calls, n_calls), "{fixture} calls");
            let (missing, extra) = diff_calls(&golden, &ours);
            assert!(missing.is_empty() && extra.is_empty(), "{fixture} calls: missing {missing:x?}, extra {extra:x?}");
            let golden = parse_data_tsv(&read("data")).unwrap();
            let ours = parity_data_of(&p);
            assert_eq!((golden.len(), ours.len()), (n_data, n_data), "{fixture} data");
            let diff = diff_data(&golden, &ours);
            assert_eq!((diff.missing.len(), diff.extra.len(), diff.mismatched.len()), (0, 0, 0), "{fixture} data: {diff}");
            let db = p.live.as_ref().expect("the live program stays open").program();
            let golden = parse_frames_tsv(&read("frames")).unwrap();
            let ours = ghidra_rs::app::plugin::core::analysis::parity::frames_from_store(db);
            assert_eq!((golden.len(), ours.len()), (n_frames, n_frames), "{fixture} frames");
            assert!(diff_frames(&golden, &ours).is_empty(), "{fixture} frames");
            let golden = parse_signatures_tsv(&read("signatures")).unwrap();
            let ours = ghidra_rs::app::plugin::core::analysis::parity::signatures_from_program(db);
            assert_eq!((golden.len(), ours.len()), (n_sigs, n_sigs), "{fixture} signatures");
            assert!(diff_signatures(&golden, &ours).is_empty(), "{fixture} signatures");
        }
    }

    /// Every function, thunk, call and jump reference, stack frame and signature stock Ghidra 12.2 finds in the
    /// LoongArch64 builds (imported as `Loongarch:LE:64:lp64d`) is found by our default analysis, with the same entry,
    /// name, body, frame and prototype; we find no other. Before the `JUMP_SLOT` relocations were applied the PLT
    /// stubs' computed calls went to the lazy-binding entry `PLT0`, which became a bogus function.
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_loongarch64_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_frames, diff_functions, diff_signatures, parse_calls_tsv, parse_frames_tsv, parse_functions_tsv,
            parse_signatures_tsv,
        };
        // (functions with thunks, calls, frames, signatures) of the golden files
        let counts = [(16, 20, 12, 20), (51, 123, 44, 58)];
        for (fixture, (n_functions, n_calls, n_frames, n_signatures)) in LOONGARCH64_FIXTURES.into_iter().zip(counts) {
            let Some(p) = analyzed("default_analysis_matches_stock_ghidra_on_the_loongarch64_builds", fixture) else { return };
            let read = |ext: &str| std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
            let golden = parse_functions_tsv(&read("functions")).unwrap();
            assert_eq!(golden.len(), n_functions, "{fixture}");
            let diff = diff_functions(&golden, &parity_rows_of(&p));
            assert!(diff.is_empty(), "{fixture} functions differ from stock Ghidra:\n{diff}");
            let golden = parse_calls_tsv(&read("calls")).unwrap();
            assert_eq!(golden.len(), n_calls, "{fixture}");
            let (missing, extra) = diff_calls(&golden, &parity_calls_of(&p));
            assert!(missing.is_empty() && extra.is_empty(), "{fixture}: missing {missing:x?}, extra {extra:x?}");
            let db = p.live.as_ref().expect("the live program stays open").program();
            let golden = parse_frames_tsv(&read("frames")).unwrap();
            assert_eq!(golden.len(), n_frames, "{fixture}");
            let diff = diff_frames(&golden, &ghidra_rs::app::plugin::core::analysis::parity::frames_from_store(db));
            assert!(diff.is_empty(), "{fixture} frames differ from stock Ghidra:\n{diff}");
            let golden = parse_signatures_tsv(&read("signatures")).unwrap();
            assert_eq!(golden.len(), n_signatures, "{fixture}");
            let diff = diff_signatures(&golden, &ghidra_rs::app::plugin::core::analysis::parity::signatures_from_program(db));
            assert!(diff.is_empty(), "{fixture} signatures differ from stock Ghidra:\n{diff}");
        }
    }

    /// The defined data of the LoongArch64 builds matches stock Ghidra's row for row.
    #[test]
    fn default_analysis_data_matches_stock_ghidra_on_the_loongarch64_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_data, parse_data_tsv};
        // (golden rows, missing, extra, mismatched)
        let pins = [(168, 0, 0, 0), (485, 0, 0, 0)];
        for (fixture, (rows, missing, extra, mismatched)) in LOONGARCH64_FIXTURES.into_iter().zip(pins) {
            let Some(p) = analyzed("default_analysis_data_matches_stock_ghidra_on_the_loongarch64_builds", fixture) else { return };
            let golden = parse_data_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-data.tsv"))).unwrap()).unwrap();
            assert_eq!(golden.len(), rows, "{fixture}");
            let diff = diff_data(&golden, &parity_data_of(&p));
            assert_eq!((diff.missing.len(), diff.extra.len(), diff.mismatched.len()), (missing, extra, mismatched), "{fixture}: {diff}");
        }
    }

    /// `Loongarch_ElfRelocationHandler` applies only the data relocations: `R_LARCH_64` of the `.data.rel.ro`
    /// tables is resolved, while the instruction-patching types (`CALL36` (id 110, named `CALL32` by Ghidra), `PCALA_*`, `32_PCREL`) are recorded as
    /// unsupported and leave the object code untouched (the original bytes stay in the table).
    #[test]
    fn loongarch_instruction_relocations_are_unsupported_and_data_relocations_apply() {
        use ghidra_rs::program::model::listing::Program;
        use ghidra_rs::program::model::reloc::{RelocationStatus, RelocationTable};
        let Some(p) = imported_object("loongarch_instruction_relocations_are_unsupported_and_data_relocations_apply", "shapes-loongarch64-O2.o") else {
            return;
        };
        let db = p.live.as_ref().expect("the live program stays open").program();
        let table = db.get_relocation_table().expect("relocation table");
        let all: Vec<_> = table.relocation_iter().collect();
        // R_LARCH_64 (2) is applied with 8 bytes; R_LARCH_CALL36 (110), PCALA_HI20 (71), 32_PCREL (99) are not
        let by_type = |ty: i32| all.iter().filter(|r| r.type_() == ty).collect::<Vec<_>>();
        assert!(!by_type(2).is_empty());
        assert!(by_type(2).iter().all(|r| r.status() == RelocationStatus::Applied && r.length() == 8));
        for ty in [110, 71, 99] {
            assert!(!by_type(ty).is_empty(), "type {ty}");
            assert!(by_type(ty).iter().all(|r| r.status() == RelocationStatus::Unsupported), "type {ty}");
        }
    }

    /// `EM_LOONGARCH` imports as the language `loongarch.opinion` picks from `e_flags`' ABI bits.
    #[test]
    fn loongarch_elf_machine_selects_the_language_by_abi() {
        assert_eq!(language_for(2, 1, 258, 0x43).unwrap().2, "Loongarch:LE:64:lp64d");
        assert_eq!(language_for(2, 1, 258, 0x42).unwrap().2, "Loongarch:LE:64:lp64f");
        assert_eq!(language_for(1, 1, 258, 0x43).unwrap().2, "Loongarch:LE:32:ilp32d");
        assert_eq!(language_for(1, 1, 258, 0x41).unwrap().2, "Loongarch:LE:32:ilp32f");
        assert!(language_for(2, 1, 258, 0x40).is_err());
    }

    // ---- SPARC V9 64-bit, big-endian (slice 24 round 11, task K): `funcs.c` and `shapes.c` built by `zig cc -target sparc64-linux-gnu` ----

    const SPARC64_FIXTURES: [&str; 2] = ["funcs-sparc64-O2", "shapes-sparc64-O2"];

    /// Every function, thunk, call and jump reference, stack frame and signature stock Ghidra 12.2 finds in the SPARC
    /// V9 builds (imported as `sparc:BE:64:default`, as `Sparc.opinion` selects for `EM_SPARCV9`) against ours.
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_sparc64_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_frames, diff_functions, diff_signatures, parse_calls_tsv, parse_frames_tsv, parse_functions_tsv,
            parse_signatures_tsv,
        };
        // (functions with thunks, calls, frames, signatures) of the golden files
        let counts = [(510, 5524, 478, 526), (542, 5618, 506, 560)];
        // signature rows that differ: (missing, extra, mismatched)
        let signature_pins = [(0, 0, 0), (0, 0, 0)];
        for ((fixture, (n_functions, n_calls, n_frames, n_signatures)), pin) in SPARC64_FIXTURES.into_iter().zip(counts).zip(signature_pins) {
            let Some(p) = analyzed("default_analysis_matches_stock_ghidra_on_the_sparc64_builds", fixture) else { return };
            let read = |ext: &str| std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
            let golden = parse_functions_tsv(&read("functions")).unwrap();
            assert_eq!(golden.len(), n_functions, "{fixture}");
            let diff = diff_functions(&golden, &parity_rows_of(&p));
            assert!(diff.is_empty(), "{fixture} functions differ from stock Ghidra:\n{diff}");
            let golden = parse_calls_tsv(&read("calls")).unwrap();
            assert_eq!(golden.len(), n_calls, "{fixture}");
            let (missing, extra) = diff_calls(&golden, &parity_calls_of(&p));
            assert!(missing.is_empty() && extra.is_empty(), "{fixture}: missing {missing:x?}, extra {extra:x?}");
            let db = p.live.as_ref().expect("the live program stays open").program();
            let golden = parse_frames_tsv(&read("frames")).unwrap();
            assert_eq!(golden.len(), n_frames, "{fixture}");
            let diff = diff_frames(&golden, &ghidra_rs::app::plugin::core::analysis::parity::frames_from_store(db));
            assert!(diff.is_empty(), "{fixture} frames differ from stock Ghidra:\n{diff}");
            let golden = parse_signatures_tsv(&read("signatures")).unwrap();
            assert_eq!(golden.len(), n_signatures, "{fixture}");
            let diff = diff_signatures(&golden, &ghidra_rs::app::plugin::core::analysis::parity::signatures_from_program(db));
            assert_eq!((diff.missing.len(), diff.extra.len(), diff.mismatched.len()), pin, "{fixture} signatures: {diff}");
        }
    }

    /// The defined data of the SPARC V9 builds against stock Ghidra's, with the differing rows pinned.
    #[test]
    fn default_analysis_data_matches_stock_ghidra_on_the_sparc64_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{diff_data, parse_data_tsv};
        // (golden rows, missing, extra, mismatched)
        let pins = [(6415, 0, 0, 0), (6762, 0, 0, 0)];
        for (fixture, (rows, missing, extra, mismatched)) in SPARC64_FIXTURES.into_iter().zip(pins) {
            let Some(p) = analyzed("default_analysis_data_matches_stock_ghidra_on_the_sparc64_builds", fixture) else { return };
            let golden = parse_data_tsv(&std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-data.tsv"))).unwrap()).unwrap();
            assert_eq!(golden.len(), rows, "{fixture}");
            let diff = diff_data(&golden, &parity_data_of(&p));
            assert_eq!((diff.missing.len(), diff.extra.len(), diff.mismatched.len()), (missing, extra, mismatched), "{fixture}: {diff}");
        }
    }

    /// `SPARC64_ElfRelocationHandler.relocate` on the dynamic relocations of the executable: every `R_SPARC_JMP_SLOT`
    /// (the `.rela.plt` entries point into the `.plt` itself) writes the seven-instruction `sethi`/`or`/`sllx`/`jmpl`
    /// stub that makes the PLT entry a thunk, and is recorded as an 8-byte application.
    #[test]
    fn sparc64_jmp_slot_relocations_write_the_plt_stubs() {
        use ghidra_rs::program::model::listing::Program;
        use ghidra_rs::program::model::reloc::{RelocationStatus, RelocationTable};
        let Some(p) = imported_object("sparc64_jmp_slot_relocations_write_the_plt_stubs", "funcs-sparc64-O2") else { return };
        let db = p.live.as_ref().expect("the live program stays open").program();
        let table = db.get_relocation_table().expect("relocation table");
        let all: Vec<_> = table.relocation_iter().collect();
        let slots: Vec<_> = all.iter().filter(|r| r.type_() == 21).collect();
        assert_eq!(slots.len(), 16, "the 16 PLT entries of the executable");
        assert!(slots.iter().all(|r| r.status() == RelocationStatus::Applied && r.length() == 8));
        // each stub: sethi %hi(..),%g1 ; sethi ..,%g5 ; or %g1,..,%g1 ; or %g5,..,%g5 ; sllx %g1,32,%g1 ; jmpl %g1+%g5 ; nop
        for r in slots {
            let at = r.address().offset();
            let word = |i: i64| u32::from_be_bytes(object_bytes(&p, at + 4 * i, 4).try_into().unwrap());
            assert_eq!(word(0) & 0xffc0_0000, 0x0300_0000, "sethi %g1 at {at:x}");
            assert_eq!(word(1) & 0xffc0_0000, 0x0b00_0000, "sethi %g5 at {at:x}");
            assert_eq!(word(2) & 0xffff_fc00, 0x8210_6000, "or %g1 at {at:x}");
            assert_eq!(word(3) & 0xffff_fc00, 0x8a11_6000, "or %g5 at {at:x}");
            assert_eq!([word(4), word(5), word(6)], [0x8328_7020, 0x81c0_4005, 0x0100_0000]);
        }
    }

    /// The relocations of the SPARC object: `DISP32` and `64` are applied, the PLT/GOT forms the 12.2 handler does not
    /// list (`WPLT30`, `GOT10`, `GOT22`) are unsupported and bookmarked as unhandled, and `PC10`/`PC22` against the
    /// section-local string symbols fail (the symbol is not loaded).
    #[test]
    fn sparc64_object_relocations_are_applied_or_reported_unhandled() {
        use ghidra_rs::program::model::listing::Program;
        use ghidra_rs::program::model::reloc::RelocationTable;
        let Some(p) = imported_object("sparc64_object_relocations_are_applied_or_reported_unhandled", "shapes-sparc64-O2.o") else { return };
        let db = p.live.as_ref().expect("the live program stays open").program();
        let table = db.get_relocation_table().expect("relocation table");
        let mut by_type = std::collections::BTreeMap::<(i32, String), usize>::new();
        for r in table.relocation_iter() {
            *by_type.entry((r.type_(), format!("{:?}", r.status()))).or_default() += 1;
        }
        assert_eq!(
            by_type.into_iter().collect::<Vec<_>>(),
            vec![
                ((6, "Applied".to_string()), 40),
                ((13, "Unsupported".to_string()), 27),
                ((15, "Unsupported".to_string()), 27),
                ((16, "Failure".to_string()), 10),
                ((17, "Failure".to_string()), 10),
                ((18, "Unsupported".to_string()), 43),
                ((32, "Applied".to_string()), 3),
            ]
        );
    }

    /// `SPARC_ElfRelocationHandler` on the 32-bit (`EM_SPARC`, imported as `sparc:BE:32:default`) object: `R_SPARC_32` (3)
    /// and `R_SPARC_DISP32` (6) are applied with 4 bytes; `WPLT30` (18), `GOT10` (13) and `GOT22` (15) are not in the
    /// handler's list and are unsupported; `PC10`/`PC22` against the section-local string symbols fail.
    #[test]
    fn sparc32_object_relocations_are_applied_or_reported_unhandled() {
        use ghidra_rs::program::model::listing::Program;
        use ghidra_rs::program::model::reloc::RelocationTable;
        let Some(p) = imported_object("sparc32_object_relocations_are_applied_or_reported_unhandled", "shapes-sparc-O2.o") else { return };
        let db = p.live.as_ref().expect("the live program stays open").program();
        let table = db.get_relocation_table().expect("relocation table");
        let mut by_type = std::collections::BTreeMap::<(i32, String), usize>::new();
        for r in table.relocation_iter() {
            *by_type.entry((r.type_(), format!("{:?}", r.status()))).or_default() += 1;
        }
        assert_eq!(
            by_type.into_iter().collect::<Vec<_>>(),
            vec![
                ((3, "Applied".to_string()), 7),
                ((6, "Applied".to_string()), 36),
                ((13, "Unsupported".to_string()), 24),
                ((15, "Unsupported".to_string()), 24),
                ((16, "Failure".to_string()), 10),
                ((17, "Failure".to_string()), 10),
                ((18, "Unsupported".to_string()), 45),
            ]
        );
    }

    // ---- PowerPC switch recovery (slice 24 round 12, task R): `switches.c` (dense switches that compile to `bctr` jump tables) ----

    type PpcSwitchPin = (&'static str, [usize; 5], [usize; 8]);

    /// (fixture, golden rows [functions, calls, frames, signatures, data], gap to stock).
    const PPC_SWITCH_FIXTURES: [PpcSwitchPin; 4] = [
        ("switches-ppc-O0", [788, 10937, 788, 788, 7734], [0; 8]),
        ("switches-ppc-O2", [64, 869, 64, 64, 792], [0; 8]),
        ("switches-ppc64le-O2", [95, 590, 61, 95, 686], [0; 8]),
        ("switches-ppc64-O2", [86, 589, 86, 86, 745], [0; 8]),
    ];

    /// `switches.c` built for PowerPC 32 (-O0, -O2), PowerPC 64 little-endian and PowerPC 64 big-endian: every
    /// function, call/jump reference, frame, signature and data row against stock Ghidra 12.2. The switches
    /// compile to `lwzx`/`mtctr`/`bctr` jump tables, the path of `PowerPCAddressAnalyzer.recoverSwitches`.
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_ppc_switch_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_data, diff_frames, diff_functions, diff_signatures, frames_from_store, parse_calls_tsv,
            parse_data_tsv, parse_frames_tsv, parse_functions_tsv, parse_signatures_tsv, signatures_from_program,
        };
        let mut failures = Vec::new();
        for (fixture, counts, pin) in PPC_SWITCH_FIXTURES {
            let Some(p) = analyzed("default_analysis_matches_stock_ghidra_on_the_ppc_switch_builds", fixture) else { return };
            let read = |ext: &str| std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
            let db = p.live.as_ref().expect("the live program stays open").program();
            let golden = parse_functions_tsv(&read("functions")).unwrap();
            assert_eq!(golden.len(), counts[0], "{fixture} functions");
            let functions = diff_functions(&golden, &parity_rows_of(&p));
            let golden = parse_calls_tsv(&read("calls")).unwrap();
            assert_eq!(golden.len(), counts[1], "{fixture} calls");
            let (missing, extra) = diff_calls(&golden, &parity_calls_of(&p));
            let golden = parse_frames_tsv(&read("frames")).unwrap();
            assert_eq!(golden.len(), counts[2], "{fixture} frames");
            let frames = diff_frames(&golden, &frames_from_store(db));
            let golden = parse_signatures_tsv(&read("signatures")).unwrap();
            assert_eq!(golden.len(), counts[3], "{fixture} signatures");
            let signatures = diff_signatures(&golden, &signatures_from_program(db));
            let golden = parse_data_tsv(&read("data")).unwrap();
            assert_eq!(golden.len(), counts[4], "{fixture} data");
            let data = diff_data(&golden, &parity_data_of(&p));
            let gap = [
                functions.missing.len() + functions.extra.len() + functions.mismatched.len(),
                missing.len(),
                extra.len(),
                data.missing.len() + data.extra.len() + data.mismatched.len(),
                frames.missing.len() + frames.extra.len() + frames.mismatched.len(),
                signatures.missing.len() + signatures.extra.len() + signatures.mismatched.len(),
                0,
                0,
            ];
            if gap != pin {
                failures.push(format!(
                    "{fixture}: {gap:?} != {pin:?}\nfunctions: {functions}\ncalls missing {missing:x?} extra {extra:x?}\ndata: {data}\nframes: {frames}\nsignatures: {signatures}"
                ));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n=====\n"));
    }

    // ---- DWARF builds (slice 24 round 13, task DW): `shapes.c` / `classes.cpp` built with `-g` ----

    /// The `-g` builds of `shapes.c` and `classes.cpp`: x86-64 (gcc), AArch64 and i386 (`zig cc`, whose static libc++ and
    /// compiler runtime carry no debug information, so the DWARF covers the program's own functions only).
    const DW_FIXTURES: [&str; 10] = [
        "shapes-O0-g",
        "shapes-O2-g",
        "classes-O0-g",
        "classes-O2-g",
        "shapes-aarch64-O0-g",
        "shapes-aarch64-O2-g",
        "classes-aarch64-O2-g",
        "shapes-i386-O0-g",
        "shapes-i386-O2-g",
        "classes-i386-O2-g",
    ];

    /// Golden row counts (functions, calls, frames, signatures, data) and the differing rows of each of
    /// [`DW_FIXTURES`] (see `default_analysis_matches_stock_ghidra_on_the_dw_builds`).
    const DW_PINS: [((usize, usize, usize, usize, usize), (usize, usize, usize), (usize, usize), (usize, usize, usize)); 10] = [
        ((60, 158, 43, 69, 488), (0, 0, 0), (0, 0), (0, 0, 0)),
        ((58, 120, 43, 66, 437), (0, 0, 0), (0, 0), (0, 0, 0)),
        ((230, 594, 183, 255, 2061), (0, 0, 0), (0, 0), (0, 0, 0)),
        ((77, 200, 33, 100, 625), (0, 0, 0), (0, 0), (0, 0, 0)),
        ((56, 214, 40, 64, 510), (0, 0, 0), (0, 0), (0, 0, 0)),
        ((54, 115, 40, 61, 442), (0, 0, 0), (0, 0), (0, 0, 0)),
        ((564, 6256, 504, 594, 8697), (0, 0, 0), (0, 0), (0, 0, 0)),
        ((59, 179, 39, 69, 469), (0, 0, 0), (0, 0), (0, 0, 0)),
        ((55, 146, 39, 63, 445), (0, 0, 0), (0, 0), (0, 0, 0)),
        ((556, 6549, 499, 585, 8008), (0, 0, 0), (0, 0), (0, 0, 0)),
    ];

    /// Every function, call, frame, signature and data row stock Ghidra 12.2 finds in the `-g` builds of `shapes.c`
    /// and `classes.cpp` (x86-64, AArch64, i386; the zig `classes` builds carry the DWARF of libc++abi and libunwind
    /// too) is found by our default analysis, with the parameters, locals and types the DWARF analyzer gives them.
    /// The rows that differ are pinned (an improvement and a regression both fail): none, the i386 `classes` build's
    /// computed call included (the calls of a function whose DWARF signature has no storage of its return clear the
    /// return register, and the constants the allocation call's stale `EAX` carried no longer reach the vtable store). The two structures of one name in
    /// libunwind's headers (`_Unwind_Exception.conflict`) and the `pointer` typedef the `char *` of `__base_10_u32`
    /// is cached under are stock's.
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_dw_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_data, diff_frames, diff_functions, diff_signatures, frames_from_store, parse_calls_tsv, parse_data_tsv,
            parse_frames_tsv, parse_functions_tsv, parse_signatures_tsv, signatures_from_program,
        };
        // (functions, calls, frames, signatures, data rows) of the golden files, then the differing rows:
        // functions (missing, extra, mismatched), calls (missing, extra), signatures (missing, extra, mismatched)
        type Pin = ((usize, usize, usize, usize, usize), (usize, usize, usize), (usize, usize), (usize, usize, usize));
        let pins: [Pin; 10] = DW_PINS;
        for (fixture, (counts, functions_pin, calls_pin, signatures_pin)) in DW_FIXTURES.into_iter().zip(pins) {
            let Some(p) = analyzed("default_analysis_matches_stock_ghidra_on_the_dw_builds", fixture) else { return };
            let read = |ext: &str| std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
            let db = p.live.as_ref().expect("the live program stays open").program();
            let golden = parse_functions_tsv(&read("functions")).unwrap();
            assert_eq!(golden.len(), counts.0, "{fixture} functions");
            let diff = diff_functions(&golden, &parity_rows_of(&p));
            assert_eq!((diff.missing.len(), diff.extra.len(), diff.mismatched.len()), functions_pin, "{fixture} functions: {diff}");
            let golden = parse_calls_tsv(&read("calls")).unwrap();
            assert_eq!(golden.len(), counts.1, "{fixture} calls");
            let (missing, extra) = diff_calls(&golden, &parity_calls_of(&p));
            assert_eq!((missing.len(), extra.len()), calls_pin, "{fixture}: missing {missing:x?}, extra {extra:x?}");
            let golden = parse_frames_tsv(&read("frames")).unwrap();
            assert_eq!(golden.len(), counts.2, "{fixture} frames");
            let diff = diff_frames(&golden, &frames_from_store(db));
            assert!(diff.is_empty(), "{fixture} frames differ from stock Ghidra:\n{diff}");
            let golden = parse_signatures_tsv(&read("signatures")).unwrap();
            assert_eq!(golden.len(), counts.3, "{fixture} signatures");
            let diff = diff_signatures(&golden, &signatures_from_program(db));
            assert_eq!((diff.missing.len(), diff.extra.len(), diff.mismatched.len()), signatures_pin, "{fixture} signatures: {diff}");
            let golden = parse_data_tsv(&read("data")).unwrap();
            assert_eq!(golden.len(), counts.4, "{fixture} data");
            let diff = diff_data(&golden, &parity_data_of(&p));
            assert!(diff.is_empty(), "{fixture} data differs from stock Ghidra: {diff}");
        }
    }

    // ---- Windows on ARM (slice 24 round 13, task WA): AArch64 (ARM64) and Thumb-2 (ARMNT) PE images and COFF objects ----

    /// (fixture, is a COFF object, [golden rows: functions, calls, frames, signatures, data],
    /// [differing: functions, calls missing, calls extra, data, frames, signatures]).
    type WindowsArmPin = (&'static str, bool, [usize; 5], [usize; 6]);

    /// Measured against the goldens (round 13 WA, round 14 TB). The AArch64 DLL, both objects and the Thumb executables are
    /// exactly stock's. What differs is pinned: AArch64 executables (one extra import-stub function, `fflush`, that
    /// stock makes a plain jump target); the Thumb DLL's `main` and `atexit` (stock's `__stdcall` from the data type
    /// archive, which ours does not apply).
    const WINDOWS_ARM_FIXTURES: [WindowsArmPin; 8] = [
        ("funcs-arm64-O2.exe", false, [501, 4716, 471, 540, 1070], [0; 6]),
        ("shapes-arm64-O2.exe", false, [530, 4806, 499, 570, 1098], [0; 6]),
        ("shapes-arm64-O2.dll", false, [511, 4782, 495, 536, 1120], [0; 6]),
        ("shapes-arm64-O2.obj", true, [39, 104, 34, 44, 115], [0; 6]),
        ("funcs-armt-O2.exe", false, [371, 5394, 359, 402, 2051], [0; 6]),
        ("shapes-armt-O2.exe", false, [425, 5655, 396, 464, 2161], [0; 6]),
        ("shapes-armt-O2.dll", false, [403, 5632, 389, 427, 2133], [0; 6]),
        ("shapes-armt-O2.obj", true, [40, 115, 33, 47, 129], [0; 6]),
    ];

    /// The functions (with thunks), calls, frames, signatures and data of the Windows-on-ARM builds
    /// (`zig cc -target aarch64-windows-gnu` / `thumb-windows-gnu`) against stock Ghidra 12.2; the differences are
    /// pinned (an improvement and a regression both fail).
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_windows_arm_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_data, diff_frames, diff_functions, diff_signatures, frames_from_store, parse_calls_tsv,
            parse_data_tsv, parse_frames_tsv, parse_functions_tsv, parse_signatures_tsv, signatures_from_program,
        };
        let mut failures = Vec::new();
        for (fixture, coff, counts, pin) in WINDOWS_ARM_FIXTURES {
            let test = "default_analysis_matches_stock_ghidra_on_the_windows_arm_builds";
            let p = if coff {
                analyzed_coff(test, fixture, AnalysisMode::Default)
            } else {
                analyzed_pe(test, fixture, AnalysisMode::Default)
            };
            let Some(p) = p else { return };
            let read = |ext: &str| std::fs::read_to_string(pe_fixture(&format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
            let db = p.live.as_ref().expect("the live program stays open").program();
            let golden = parse_functions_tsv(&read("functions")).unwrap();
            let n_functions = golden.len();
            let functions = diff_functions(&golden, &parity_rows_of(&p));
            let golden = parse_calls_tsv(&read("calls")).unwrap();
            let n_calls = golden.len();
            let (missing, extra) = diff_calls(&golden, &parity_calls_of(&p));
            let golden = parse_frames_tsv(&read("frames")).unwrap();
            let n_frames = golden.len();
            let frames = diff_frames(&golden, &frames_from_store(db));
            let golden = parse_signatures_tsv(&read("signatures")).unwrap();
            let n_signatures = golden.len();
            let signatures = diff_signatures(&golden, &signatures_from_program(db));
            let golden = parse_data_tsv(&read("data")).unwrap();
            let n_data = golden.len();
            let data = diff_data(&golden, &parity_data_of(&p));
            let gap = [
                functions.missing.len() + functions.extra.len() + functions.mismatched.len(),
                missing.len(),
                extra.len(),
                data.missing.len() + data.extra.len() + data.mismatched.len(),
                frames.missing.len() + frames.extra.len() + frames.mismatched.len(),
                signatures.missing.len() + signatures.extra.len() + signatures.mismatched.len(),
            ];
            let have = [n_functions, n_calls, n_frames, n_signatures, n_data];
            if gap != pin || have != counts {
                failures.push(format!(
                    "{fixture}: rows {have:?} (pinned {counts:?}), gap {gap:?} (pinned {pin:?})\nfunctions: {functions}\ncalls missing {missing:x?} extra {extra:x?}\ndata: {data}\nframes: {frames}\nsignatures: {signatures}"
                ));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n=====\n"));
    }

    // ---- Stack parameters past the register set (slice 24 round 14, task X7): `stackargs.c` ----

    /// (fixture, is a PE image, golden rows [functions, calls, frames, signatures, data], gap to stock [functions, calls
    /// missing, calls extra, data, frames, signatures]).
    type StackArgsPin = (&'static str, bool, [usize; 5], [usize; 6]);

    const STACK_ARGS_FIXTURES: [StackArgsPin; 6] = [
        ("stackargs-O2-g", false, [17, 17, 14, 19, 187], [0; 6]),
        ("stackargs-aarch64-O2-g", false, [15, 14, 11, 17, 200], [0; 6]),
        ("stackargs-cxx-O2", false, [17, 17, 14, 19, 177], [0; 6]),
        ("stackargs-cxx-aarch64-O2", false, [15, 14, 11, 17, 191], [0; 6]),
        ("stackargs-cxx-O2.dll", true, [505, 4986, 492, 527, 1700], [0; 6]),
        ("stackargs-cxx-arm64-O2.dll", true, [481, 4680, 467, 504, 980], [0; 6]),
    ];

    /// `stackargs.c` (functions of 10 and 11 integer or double arguments, a mix, small integer types and 16-byte
    /// structures by value, so the arguments overflow the registers of System V x86-64, Win64 and AArch64), built with
    /// DWARF (`-g`), and as C++ whose demangled signatures `ApplyFunctionSignatureCmd` applies, against stock
    /// Ghidra 12.2: the calling convention's prototype model (`ParamListStandard.assignMap`) puts the overflow on the
    /// stack, as parameters of the frame at the offsets stock gives them (and gives a by-value structure of a class the
    /// demangler knows only by name, a zero-length type, and every parameter after it no storage).
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_stack_argument_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_data, diff_frames, diff_functions, diff_signatures, frames_from_store, parse_calls_tsv,
            parse_data_tsv, parse_frames_tsv, parse_functions_tsv, parse_signatures_tsv, signatures_from_program,
        };
        let mut failures = Vec::new();
        for (fixture, pe, counts, pin) in STACK_ARGS_FIXTURES {
            let test = "default_analysis_matches_stock_ghidra_on_the_stack_argument_builds";
            let p = if pe { analyzed_pe(test, fixture, AnalysisMode::Default) } else { analyzed(test, fixture) };
            let Some(p) = p else { return };
            let read = |ext: &str| {
                let path = if pe { pe_fixture(&format!("{fixture}.ghidra-{ext}.tsv")) } else { funcs_fixture(&format!("{fixture}.ghidra-{ext}.tsv")) };
                std::fs::read_to_string(path).unwrap()
            };
            let db = p.live.as_ref().expect("the live program stays open").program();
            let golden = parse_functions_tsv(&read("functions")).unwrap();
            assert_eq!(golden.len(), counts[0], "{fixture} functions");
            let functions = diff_functions(&golden, &parity_rows_of(&p));
            let golden = parse_calls_tsv(&read("calls")).unwrap();
            assert_eq!(golden.len(), counts[1], "{fixture} calls");
            let (missing, extra) = diff_calls(&golden, &parity_calls_of(&p));
            let golden = parse_frames_tsv(&read("frames")).unwrap();
            assert_eq!(golden.len(), counts[2], "{fixture} frames");
            let frames = diff_frames(&golden, &frames_from_store(db));
            let golden = parse_signatures_tsv(&read("signatures")).unwrap();
            assert_eq!(golden.len(), counts[3], "{fixture} signatures");
            let signatures = diff_signatures(&golden, &signatures_from_program(db));
            let golden = parse_data_tsv(&read("data")).unwrap();
            assert_eq!(golden.len(), counts[4], "{fixture} data");
            let data = diff_data(&golden, &parity_data_of(&p));
            let gap = [
                functions.missing.len() + functions.extra.len() + functions.mismatched.len(),
                missing.len(),
                extra.len(),
                data.missing.len() + data.extra.len() + data.mismatched.len(),
                frames.missing.len() + frames.extra.len() + frames.mismatched.len(),
                signatures.missing.len() + signatures.extra.len() + signatures.mismatched.len(),
            ];
            if gap != pin {
                failures.push(format!(
                    "{fixture}: {gap:?} != {pin:?}\nfunctions: {functions}\ncalls missing {missing:x?} extra {extra:x?}\ndata: {data}\nframes: {frames}\nsignatures: {signatures}"
                ));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n=====\n"));
    }

    // ---- PDB debug info for PE (slice 24 round 14, task PD): shapes.c linked with -g -gcodeview, PDB beside the image ----

    const PDB_FIXTURES: [WindowsArmPin; 4] = [
        // the three shapes builds are exact
        ("shapes-pdb-O2.exe", false, [574, 5154, 534, 614, 1905], [0; 6]),
        ("shapes-pdb-x86-O2.exe", false, [575, 4943, 545, 615, 2443], [0; 6]),
        ("shapes-pdb-arm64-O2.exe", false, [681, 5075, 640, 722, 1105], [0; 6]),
        // classes.cpp (round 15, task PX): C++ classes, vftables and libc++ types out of the PDB
        ("classes-pdb-O2.exe", false, [1420, 13076, 1328, 1512, 8236], [0, 0, 0, 2, 0, 0]),
    ];

    /// The functions, calls, frames, signatures and data of the PE images linked with CodeView debug info and a `.pdb`
    /// beside them (slice 24 round 14, task PD), against stock Ghidra 12.2 with its PDB analyzer applying that PDB; the
    /// differences are pinned (an improvement and a regression both fail).
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_pdb_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_data, diff_frames, diff_functions, diff_signatures, frames_from_store, parse_calls_tsv,
            parse_data_tsv, parse_frames_tsv, parse_functions_tsv, parse_signatures_tsv, signatures_from_program,
        };
        let mut failures = Vec::new();
        for (fixture, coff, counts, pin) in PDB_FIXTURES {
            if std::env::var("GHIDRA_RS_PDB_ONLY").is_ok_and(|only| !fixture.contains(&only)) {
                continue;
            }
            let test = "default_analysis_matches_stock_ghidra_on_the_pdb_builds";
            let p = if coff {
                analyzed_coff(test, fixture, AnalysisMode::Default)
            } else {
                analyzed_pe(test, fixture, AnalysisMode::Default)
            };
            let Some(p) = p else { return };
            let read = |ext: &str| std::fs::read_to_string(pe_fixture(&format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
            let db = p.live.as_ref().expect("the live program stays open").program();
            let golden = parse_functions_tsv(&read("functions")).unwrap();
            let n_functions = golden.len();
            let functions = diff_functions(&golden, &parity_rows_of(&p));
            let golden = parse_calls_tsv(&read("calls")).unwrap();
            let n_calls = golden.len();
            let (missing, extra) = diff_calls(&golden, &parity_calls_of(&p));
            let golden = parse_frames_tsv(&read("frames")).unwrap();
            let n_frames = golden.len();
            let frames = diff_frames(&golden, &frames_from_store(db));
            let golden = parse_signatures_tsv(&read("signatures")).unwrap();
            let n_signatures = golden.len();
            let signatures = diff_signatures(&golden, &signatures_from_program(db));
            let golden = parse_data_tsv(&read("data")).unwrap();
            let n_data = golden.len();
            let data = diff_data(&golden, &parity_data_of(&p));
            let gap = [
                functions.missing.len() + functions.extra.len() + functions.mismatched.len(),
                missing.len(),
                extra.len(),
                data.missing.len() + data.extra.len() + data.mismatched.len(),
                frames.missing.len() + frames.extra.len() + frames.mismatched.len(),
                signatures.missing.len() + signatures.extra.len() + signatures.mismatched.len(),
            ];
            let have = [n_functions, n_calls, n_frames, n_signatures, n_data];
            if gap != pin || have != counts {
                failures.push(format!(
                    "{fixture}: rows {have:?} (pinned {counts:?}), gap {gap:?} (pinned {pin:?})\nfunctions: {functions}\ncalls missing {missing:x?} extra {extra:x?}\ndata: {data}\nframes: {frames}\nsignatures: {signatures}"
                ));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n=====\n"));
    }

    /// The PDB beside the image is applied only when its GUID and age are the CodeView record's (`LocalSymbolStore.
    /// hasSymbolFileInfoMatch`): the i386 build's PDB under the x86-64 image's PDB name is not applied, no signature
    /// is imported, and the same image beside its own PDB has it applied (slice 24 round 15, task PX).
    #[test]
    fn a_pdb_of_another_build_is_not_applied_to_the_image() {
        use ghidra_rs::format::pdb::pdb_parser_constants::PDB_LOADED;
        use ghidra_rs::program::model::symbol::SourceType;
        let test = "a_pdb_of_another_build_is_not_applied_to_the_image";
        let Some(dist) = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(test) else { return };
        let directory = std::env::temp_dir().join(format!("px_pdb_mismatch_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::copy(pe_fixture("shapes-pdb-O2.exe"), directory.join("shapes-pdb-O2.exe")).unwrap();
        let imported_signatures = |p: &ImportedProgram| {
            let db = p.live.as_ref().expect("the live program stays open").program();
            let functions = db.get_function_store();
            let functions = functions.read().unwrap();
            functions.functions().filter(|f| functions.signature_source(f.id()) == SourceType::Imported).count()
        };
        // no PDB beside the image: the signatures that do not come from a PDB
        let bare = import_pe(&directory.join("shapes-pdb-O2.exe"), &dist, AnalysisMode::Default).unwrap();
        assert!(!bare.live.as_ref().unwrap().program().is_program_info_flag_set(PDB_LOADED));
        let baseline = imported_signatures(&bare);
        drop(bare);
        std::fs::copy(pe_fixture("shapes-pdb-x86-O2.pdb"), directory.join("shapes-pdb-O2.pdb")).unwrap();
        let wrong = import_pe(&directory.join("shapes-pdb-O2.exe"), &dist, AnalysisMode::Default).unwrap();
        let db = wrong.live.as_ref().unwrap().program();
        assert!(!db.is_program_info_flag_set(PDB_LOADED), "a PDB of another GUID was applied");
        assert_eq!(imported_signatures(&wrong), baseline, "a signature came from a PDB of another build");
        drop(wrong);
        std::fs::copy(pe_fixture("shapes-pdb-O2.pdb"), directory.join("shapes-pdb-O2.pdb")).unwrap();
        let right = import_pe(&directory.join("shapes-pdb-O2.exe"), &dist, AnalysisMode::Default).unwrap();
        assert!(right.live.as_ref().unwrap().program().is_program_info_flag_set(PDB_LOADED));
        assert!(imported_signatures(&right) > baseline + 100, "the PDB of the build gives the signatures");
        let _ = std::fs::remove_dir_all(&directory);
    }

    // ---- 32-bit ARM and i386 breadth (slice 24 round 14, task A32) ----
    //
    // ARM-mode (`-marm`) and real Thumb-2 executables of `funcs.c`/`shapes.c`, ARM/Thumb-2/i386 shared libraries of
    // `shapes.c`, and `features.c`/`classes.cpp` at -O2 for ARM and i386 (see `build.sh`, "task A32").

    /// `(fixture, [functions, calls, frames, signatures, data] golden rows, [function, missing call, extra call, data,
    /// frame, signature] differences against stock Ghidra)`.
    const A32_FIXTURES: [(&str, [usize; 5], [usize; 6]); 13] = [
        ("funcs-arm-O0", [17, 33, 9, 21, 2290], [0; 6]),
        ("funcs-arm-O2", [17, 19, 9, 21, 2285], [0; 6]),
        ("shapes-arm-O0", [57, 201, 45, 63, 2441], [0; 6]),
        ("shapes-arm-O2", [55, 155, 44, 61, 2412], [0; 6]),
        ("funcs-thumb2-O2", [17, 19, 9, 21, 2284], [0; 6]),
        ("shapes-thumb2-O2", [57, 157, 44, 63, 2412], [0; 6]),
        ("libshapes-arm-O2.so", [82, 183, 43, 86, 2585], [0; 6]),
        ("libshapes-thumb2-O2.so", [84, 185, 43, 88, 2585], [0; 6]),
        ("libshapes-i386-O2.so", [83, 206, 37, 90, 526], [0; 6]),
        ("features-arm-O2", [80, 162, 64, 88, 2621], [0; 6]),
        ("features-i386-O2", [71, 196, 55, 79, 717], [0; 6]),
        ("classes-arm-O2", [550, 5486, 510, 570, 11295], [0; 6]),
        ("classes-i386-O2", [556, 6549, 499, 585, 8003], [0; 6]),
    ];

    /// The default analysis against stock Ghidra 12.2 on the A32 fixtures: functions, calls, data, frames and
    /// signatures, each difference count pinned (an improvement and a regression both fail).
    #[test]
    fn default_analysis_matches_stock_ghidra_on_the_a32_builds() {
        use ghidra_rs::app::plugin::core::analysis::parity::{
            diff_calls, diff_data, diff_frames, diff_functions, diff_signatures, frames_from_store, parse_calls_tsv,
            parse_data_tsv, parse_frames_tsv, parse_functions_tsv, parse_signatures_tsv, signatures_from_program,
        };
        let mut failures = Vec::new();
        for (fixture, counts, pin) in A32_FIXTURES {
            if std::env::var("GHIDRA_RS_A32_ONLY").is_ok_and(|only| !fixture.contains(&only)) {
                continue;
            }
            let Some(p) = analyzed("default_analysis_matches_stock_ghidra_on_the_a32_builds", fixture) else { return };
            let read = |ext: &str| std::fs::read_to_string(funcs_fixture(&format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
            let db = p.live.as_ref().expect("the live program stays open").program();
            let golden = parse_functions_tsv(&read("functions")).unwrap();
            let n_functions = golden.len();
            let functions = diff_functions(&golden, &parity_rows_of(&p));
            let golden = parse_calls_tsv(&read("calls")).unwrap();
            let n_calls = golden.len();
            let (missing, extra) = diff_calls(&golden, &parity_calls_of(&p));
            let golden = parse_frames_tsv(&read("frames")).unwrap();
            let n_frames = golden.len();
            let frames = diff_frames(&golden, &frames_from_store(db));
            let golden = parse_signatures_tsv(&read("signatures")).unwrap();
            let n_signatures = golden.len();
            let signatures = diff_signatures(&golden, &signatures_from_program(db));
            let golden = parse_data_tsv(&read("data")).unwrap();
            let n_data = golden.len();
            let data = diff_data(&golden, &parity_data_of(&p));
            let gap = [
                functions.missing.len() + functions.extra.len() + functions.mismatched.len(),
                missing.len(),
                extra.len(),
                data.missing.len() + data.extra.len() + data.mismatched.len(),
                frames.missing.len() + frames.extra.len() + frames.mismatched.len(),
                signatures.missing.len() + signatures.extra.len() + signatures.mismatched.len(),
            ];
            let have = [n_functions, n_calls, n_frames, n_signatures, n_data];
            if gap != pin || have != counts {
                failures.push(format!(
                    "{fixture}: rows {have:?} (pinned {counts:?}), gap {gap:?} (pinned {pin:?})\nfunctions: {functions}\ncalls missing {missing:x?} extra {extra:x?}\ndata: {data}\nframes: {frames}\nsignatures: {signatures}"
                ));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n=====\n"));
    }
}

#[cfg(test)]
mod import_file_tests {
    use super::*;

    fn fixture(dir: &str, name: &str) -> PathBuf {

        ghidra_rs::app::decompiler::decomp_interface::deterministic_decompile_limits();
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures").join(dir).join(name)
    }

    /// The language `import_file` gives the fixture (`None` when no Ghidra distribution is installed).
    fn language_of(dir: &str, name: &str, test: &str) -> Option<String> {
        let dist = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(test)?;
        Some(import_file(&fixture(dir, name), &dist, AnalysisMode::None).unwrap().language)
    }

    #[test]
    fn opens_an_elf() {
        if let Some(l) = language_of("elf", "funcs-O0", "opens_an_elf") {
            assert_eq!(l, "x86:LE:64:default");
        }
    }

    #[test]
    fn opens_a_pe_on_arm64() {
        if let Some(l) = language_of("pe", "funcs-arm64-O2.exe", "opens_a_pe_on_arm64") {
            assert!(l.starts_with("AARCH64:LE:64"), "{l}");
        }
    }

    #[test]
    fn opens_a_thin_mach_o() {
        if let Some(l) = language_of("macho", "shapes-x86_64-O2", "opens_a_thin_mach_o") {
            assert_eq!(l, "x86:LE:64:default");
        }
    }

    #[test]
    fn opens_a_universal_mach_o() {
        let bytes = std::fs::read(fixture("macho", "shapes-universal-O2")).unwrap();
        assert_eq!(bytes[..4], [0xca, 0xfe, 0xba, 0xbe]);
        if let Some(l) = language_of("macho", "shapes-universal-O2", "opens_a_universal_mach_o") {
            assert!(l.starts_with("x86:") || l.starts_with("AARCH64:"), "{l}");
        }
    }

    #[test]
    fn opens_an_ms_coff_object() {
        if let Some(l) = language_of("pe", "shapes-x86-O2.obj", "opens_an_ms_coff_object") {
            assert_eq!(l, "x86:LE:32:default");
        }
    }

    #[test]
    fn an_archive_is_refused_as_a_single_program() {
        let err = import_file(&fixture("pe", "libshapes-x86_64.lib"), Path::new("/nonexistent"), AnalysisMode::None).unwrap_err();
        assert!(err.contains("is an archive"), "{err}");
        assert!(err.contains("libshapes-x86_64.lib"), "{err}");
    }

    #[test]
    fn an_unknown_format_is_refused() {
        let nowhere = Path::new("/nonexistent");
        let err = import_file_bytes(b"hello, world, this is text".to_vec(), "t", "t.txt", nowhere, AnalysisMode::None).unwrap_err();
        assert!(err.contains("unrecognized file format"), "{err}");
        let err = import_file_bytes(vec![0x4d], "t", "short", nowhere, AnalysisMode::None).unwrap_err();
        assert!(err.contains("unrecognized file format"), "{err}");
    }

    #[test]
    fn a_missing_file_is_an_error() {
        let err = import_file(Path::new("/nonexistent/x"), Path::new("/"), AnalysisMode::None).unwrap_err();
        assert!(err.contains("cannot read"), "{err}");
    }
}
