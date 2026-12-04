//! Port of `ghidra.program.util.ExternalSymbolResolver` from the Ghidra 12.2 release (the
//! `orig_src` snapshot predates three of its guards; see `docs/release-java-sync.md`).
//!
//! Moves dangling external function symbols found in the `EXTERNAL/UNKNOWN` library
//! ([`UNKNOWN`]) into the library that publishes a symbol of that name: for each library the
//! program lists (in the external manager's search order) that has an associated program path, the
//! library's program is opened from the project and every still-unresolved external function whose
//! (original imported) name is an *external entry point* of that program is moved into the library.
//!
//! The release's three guards, relative to the snapshot:
//!
//! * the log skips the [`UNKNOWN`] library;
//! * a library with no program is not searched (`extLib.libProgram != null`);
//! * the symbol is looked up in the *library's* program, not in the importing one
//!   (`isExportedSymbol(extLib.libProgram, ..)`), and a `null` program is not exporting anything.
//!
//! # Rust shape
//!
//! A concrete Java class with a constructor and no subclasses: a `struct`. `Closeable` becomes
//! [`ExternalSymbolResolver::close`], which Rust also runs when the value drops. Java pins each
//! program it opens by registering the resolver as a consumer and releases the consumers in
//! `close()`; here a library program is an `Arc<dyn Program>` the resolver owns, so dropping it is
//! the release. The inner class `ProgramSymbolResolver` is [`ProgramSymbolResolver`] and its inner
//! `ExtLibInfo` is [`ExtLibInfo`]; they reach back into the resolver for the shared program cache
//! and problem map, so the resolver drives them (`&mut self` methods taking an index) instead of
//! the nested classes holding a reference to it.
//!
//! The two `addProgramToFixup` overloads become [`ExternalSymbolResolver::add_program_to_fixup`]
//! (a borrowed `Program`, whose path is its domain file's) and
//! [`ExternalSymbolResolver::add_loaded_program_to_fixup`] (a `Loaded`, whose path is the loader's
//! folder path plus name). A `Throwable` problem is a [`LibraryProblem`]: an `IOException`
//! message or a `VersionException`.
//!
//! # What the crate models, and what it does not
//!
//! * External libraries and locations live in a `ProgramDB`'s `ExternalStore` (an arena keyed by
//!   [`ExtLocId`], not `Symbol` objects), so a "symbol id" is an [`ExtLocId`] and
//!   `Symbol.setNamespace(library)` is `ExternalStore::move_location_to_library`. A program that
//!   is not a `ProgramDB` has no external store: it has no unresolved external functions.
//! * `ProgramDB` does not model transactions (there is no undo stack), so the
//!   `openTransaction("Resolve External Symbols")` around the moves is not reproduced.
//! * Opening a library goes through [`ProjectData::get_file`] and
//!   [`DomainFile::get_domain_object`]; the opened object is turned into a program with
//!   [`DomainObject::as_program`] (Java's `instanceof Program`). The crate has no `ProjectData`
//!   backed by project storage yet; callers supply the implementation.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use crate::app::util::opinion::loaded::Loaded;
use crate::framework::model::domain_file::OpenDomainObjectError;
use crate::framework::model::{DomainFile, DomainObjectConsumer, ProjectData};
use crate::program::database::external::ExtLocId;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::listing::library::UNKNOWN;
use crate::program::model::listing::Program;
use crate::program::model::symbol::SourceType;
use crate::util::exception::{CancelledException, VersionException};
use crate::util::task::TaskMonitor;
use crate::util::Msg;

/// Why a program could not be queued by [`ExternalSymbolResolver::add_program_to_fixup`] or
/// [`ExternalSymbolResolver::add_loaded_program_to_fixup`]. Java's overloads throw
/// `NullPointerException` and `ClassCastException` here.
#[derive(Debug, thiserror::Error)]
pub enum AddProgramError {
    /// The program has no domain file, so it has no project path (`program.getDomainFile()`).
    #[error("program has no domain file")]
    NoDomainFile,
    /// The loaded domain object is not a program.
    #[error("loaded object {0} is not a program")]
    NotAProgram(String),
}

/// What went wrong opening an external library: Java stores the `Throwable` in
/// `problemLibraries`, and only an `IOException` or a `VersionException` is ever stored.
#[derive(Debug, Clone)]
pub enum LibraryProblem {
    /// An `IOException`, with its message.
    Io(String),
    /// A `VersionException` from opening the library's file.
    Version(VersionException),
}

impl LibraryProblem {
    /// `ExtLibInfo.getProblemMessage()`: the release's wording for a version problem, else the
    /// exception's message.
    fn message(&self) -> String {
        match self {
            LibraryProblem::Version(ve) => {
                let version_type = match ve.version_indicator() {
                    VersionException::NEWER_VERSION => " newer",
                    VersionException::OLDER_VERSION => "n older",
                    _ => "n unknown",
                };
                let upgrade_msg = if ve.is_upgradable() { " (upgrade is possible)" } else { "" };
                format!("skipped: file was created with a{version_type} version of Ghidra{upgrade_msg}")
            }
            LibraryProblem::Io(message) => message.clone(),
        }
    }
}

/// A program the resolver works on: shared (opened from the project, or a loaded program) or
/// borrowed from the caller (the analyzer's own program).
#[derive(Clone)]
enum ProgramHandle<'a> {
    Shared(Arc<dyn Program>),
    Borrowed(&'a dyn Program),
}

impl ProgramHandle<'_> {
    fn program(&self) -> &dyn Program {
        match self {
            ProgramHandle::Shared(p) => &**p,
            ProgramHandle::Borrowed(p) => *p,
        }
    }
}

/// Inner class `ExtLibInfo`: one external library dependency of a program being fixed.
struct ExtLibInfo<'a> {
    /// `lib.getName()`.
    name: String,
    /// `lib.getAssociatedProgramPath()`.
    path: Option<String>,
    /// The library's program, `None` if it has no path or could not be opened.
    lib_program: Option<ProgramHandle<'a>>,
    /// Names of the symbols this library resolved.
    resolved_symbols: Vec<String>,
    problem: Option<LibraryProblem>,
}

/// Inner class `ProgramSymbolResolver`: a program that needs its external symbols fixed.
struct ProgramSymbolResolver<'a> {
    program: ProgramHandle<'a>,
    program_path: String,
    external_symbol_count: usize,
    unresolved_external_function_ids: Vec<ExtLocId>,
    ext_libs: Vec<ExtLibInfo<'a>>,
}

impl<'a> ProgramSymbolResolver<'a> {
    fn new(program: ProgramHandle<'a>, program_path: String) -> Self {
        ProgramSymbolResolver {
            program,
            program_path,
            external_symbol_count: 0,
            unresolved_external_function_ids: Vec::new(),
            ext_libs: Vec::new(),
        }
    }

    fn resolved_symbol_count(&self) -> usize {
        self.external_symbol_count - self.unresolved_external_function_ids.len()
    }

    fn has_some_libraries_configured(&self) -> bool {
        self.ext_libs.iter().any(|l| l.problem.is_some() || l.path.is_some())
    }

    /// `ProgramSymbolResolver.log`.
    fn log(&self, logger: &mut dyn FnMut(&str), short_summary: bool) {
        let unresolved = self.unresolved_external_function_ids.len();
        let changed = unresolved != self.external_symbol_count;
        if self.ext_libs.is_empty() && self.external_symbol_count == 0 {
            return;
        } else if !changed && !self.has_some_libraries_configured() {
            logger(&format!(
                "Resolving External Symbols of [{}] - {} unresolved symbols, no external libraries configured - skipping",
                self.program_path, self.external_symbol_count
            ));
            return;
        }

        logger(&format!(
            "Resolving External Symbols of [{}]{}",
            self.program_path,
            if short_summary { " - Summary" } else { "" }
        ));
        logger(&format!(
            "\t{} external symbols resolved, {} remain unresolved",
            self.resolved_symbol_count(),
            unresolved
        ));
        for ext_lib in &self.ext_libs {
            if ext_lib.name == UNKNOWN {
                continue;
            }
            let lib_path = ext_lib.path.as_deref();
            let logged_lib_path = lib_path.unwrap_or("missing");
            if let Some(problem) = &ext_lib.problem {
                logger(&format!("\t[{}] -> {}, {}", ext_lib.name, logged_lib_path, problem.message()));
            } else if lib_path.is_some() {
                logger(&format!(
                    "\t[{}] -> {}, {} new symbols resolved",
                    ext_lib.name,
                    logged_lib_path,
                    ext_lib.resolved_symbols.len()
                ));
            } else {
                logger(&format!("\t[{}] -> {}", ext_lib.name, logged_lib_path));
            }
            if !short_summary {
                for symbol_name in &ext_lib.resolved_symbols {
                    logger(&format!("\t\t[{symbol_name}]"));
                }
            }
        }
        if !short_summary && changed && unresolved != 0 {
            logger(&format!("\tUnresolved remaining {unresolved}:"));
            if let Some(db) = self.program.program().as_program_db() {
                let store = db.get_external_store();
                let store = store.read().unwrap_or_else(|p| p.into_inner());
                for id in &self.unresolved_external_function_ids {
                    let name = store.display_name(*id).unwrap_or_default();
                    logger(&format!("\t\t[{name}]"));
                }
            }
        }
    }

    /// `getUnresolvedExternalFunctionIds`: every external function in the `EXTERNAL/UNKNOWN`
    /// library whose source is not `DEFAULT`.
    fn get_unresolved_external_function_ids(db: &ProgramDB) -> Vec<ExtLocId> {
        let store = db.get_external_store();
        let store = store.read().unwrap_or_else(|p| p.into_inner());
        if store.library_named(UNKNOWN).is_none() {
            return Vec::new();
        }
        store
            .locations_in_library(UNKNOWN)
            .filter(|l| l.is_function() && l.source() != SourceType::Default)
            .map(|l| l.id())
            .collect()
    }
}

/// `ExternalSymbolResolver.isExportedSymbol`: whether `program` publishes a label or function of
/// this name (in the global namespace) that is an external entry point. No program publishes
/// nothing.
fn is_exported_symbol(program: Option<&dyn Program>, name: &str) -> bool {
    let Some(program) = program else { return false };
    let Some(symbol_table) = program.get_symbol_table() else { return false };
    let Ok(symbols) = symbol_table.get_label_or_function_symbols(name) else { return false };
    symbols
        .iter()
        .any(|s| symbol_table.is_external_entry_point(&s.get_address()).unwrap_or(false))
}

/// Moves dangling external function symbols from the `EXTERNAL/UNKNOWN` library into the library
/// of the program that publishes a matching symbol. See the module documentation.
pub struct ExternalSymbolResolver<'a> {
    project_data: Option<Box<dyn ProjectData>>,
    monitor: &'a dyn TaskMonitor,
    /// The identity under which this resolver opens library files (`this` in Java).
    consumer: DomainObjectConsumer,
    programs_to_fix: Vec<ProgramSymbolResolver<'a>>,
    loaded_programs: HashMap<String, ProgramHandle<'a>>,
    problem_libraries: HashMap<String, LibraryProblem>,
}

impl<'a> ExternalSymbolResolver<'a> {
    /// `ExternalSymbolResolver(ProjectData, TaskMonitor)`. With no project data, no library can
    /// be opened beyond the programs queued for fixing.
    pub fn new(project_data: Option<Box<dyn ProjectData>>, monitor: &'a dyn TaskMonitor) -> Self {
        ExternalSymbolResolver {
            project_data,
            monitor,
            consumer: Arc::new("ExternalSymbolResolver"),
            programs_to_fix: Vec::new(),
            loaded_programs: HashMap::new(),
            problem_libraries: HashMap::new(),
        }
    }

    /// `addProgramToFixup(Program)`: queues a program that is fully persisted to the project (it
    /// has a domain file) to be fixed by [`fix_unresolved_external_symbols`](Self::fix_unresolved_external_symbols).
    ///
    /// # Errors
    /// [`AddProgramError::NoDomainFile`] if the program has no domain file.
    pub fn add_program_to_fixup(&mut self, program: &'a dyn Program) -> Result<(), AddProgramError> {
        let program_path = program.get_domain_file().ok_or(AddProgramError::NoDomainFile)?.get_pathname();
        let handle = ProgramHandle::Borrowed(program);
        self.programs_to_fix.push(ProgramSymbolResolver::new(handle.clone(), program_path.clone()));
        self.loaded_programs.insert(program_path, handle);
        Ok(())
    }

    /// `addProgramToFixup(Loaded<Program>)`: queues a loaded program, whose project path is the
    /// loader's folder path plus its name.
    ///
    /// # Errors
    /// [`AddProgramError::NotAProgram`] if the loaded domain object is not a program.
    pub fn add_loaded_program_to_fixup(&mut self, loaded: &dyn Loaded) -> Result<(), AddProgramError> {
        let program = loaded
            .domain_object()
            .as_program()
            .ok_or_else(|| AddProgramError::NotAProgram(loaded.get_name()))?;
        let program_path = format!("{}{}", loaded.get_project_folder_path(), loaded.get_name());
        let handle = ProgramHandle::Shared(program);
        self.programs_to_fix.push(ProgramSymbolResolver::new(handle.clone(), program_path.clone()));
        self.loaded_programs.insert(program_path, handle);
        Ok(())
    }

    /// `hasProblemLibraries()`: whether opening any external library failed.
    pub fn has_problem_libraries(&self) -> bool {
        !self.problem_libraries.is_empty()
    }

    /// `close()`: releases every program the resolver holds and forgets the queued programs.
    pub fn close(&mut self) {
        self.programs_to_fix.clear();
        self.loaded_programs.clear();
    }

    /// `fixUnresolvedExternalSymbols()`: resolves the unresolved external symbols of each queued
    /// program.
    ///
    /// # Errors
    /// [`CancelledException`] if the monitor is cancelled.
    pub fn fix_unresolved_external_symbols(&mut self) -> Result<(), CancelledException> {
        let mut programs = std::mem::take(&mut self.programs_to_fix);
        let result = programs.iter_mut().try_for_each(|psr| self.resolve_external_symbols(psr));
        self.programs_to_fix = programs;
        result
    }

    /// `logInfo(Consumer<String>, boolean)`: reports the libraries and symbols the fixup found.
    pub fn log_info(&self, logger: &mut dyn FnMut(&str), short_summary: bool) {
        for psr in &self.programs_to_fix {
            psr.log(logger, short_summary);
        }
    }

    /// `getLibraryProgram(String)`: the library program at a project path, from the cache or
    /// opened from the project; `None` if it is not found or could not be opened.
    ///
    /// # Errors
    /// [`CancelledException`] if opening is cancelled.
    fn get_library_program(&mut self, lib_path: &str) -> Result<Option<ProgramHandle<'a>>, CancelledException> {
        if let Some(program) = self.loaded_programs.get(lib_path) {
            return Ok(Some(program.clone()));
        }
        if self.project_data.is_some() && !self.problem_libraries.contains_key(lib_path) {
            let lib_df = self.project_data.as_ref().and_then(|pd| pd.get_file(lib_path));
            if let Some(program) = self.open_library_file(lib_df, lib_path)? {
                self.loaded_programs.insert(lib_path.to_string(), program.clone());
                return Ok(Some(program));
            }
        }
        Ok(None)
    }

    /// `openLibraryFile(DomainFile, String)`: opens a library binary, recording a problem (and
    /// answering `None`) if it is missing, unreadable, or not a program.
    fn open_library_file(
        &mut self,
        lib_df: Option<Box<dyn DomainFile>>,
        lib_path: &str,
    ) -> Result<Option<ProgramHandle<'a>>, CancelledException> {
        let Some(lib_df) = lib_df else {
            self.problem_libraries
                .insert(lib_path.to_string(), LibraryProblem::Io(format!("Dangling external path: {lib_path}")));
            return Ok(None);
        };
        match lib_df.get_domain_object(self.consumer.clone(), false, false, self.monitor) {
            Ok(mut lib_do) => match lib_do.as_program() {
                Some(program) => Ok(Some(ProgramHandle::Shared(program))),
                None => {
                    lib_do.release(self.consumer.clone());
                    self.problem_libraries.insert(
                        lib_path.to_string(),
                        LibraryProblem::Io(format!("Referenced external program is not a program: {lib_path}")),
                    );
                    Ok(None)
                }
            },
            Err(OpenDomainObjectError::Cancelled(c)) => Err(c),
            Err(OpenDomainObjectError::Io(e)) => {
                self.problem_libraries.insert(lib_path.to_string(), LibraryProblem::Io(e.to_string()));
                Ok(None)
            }
            Err(OpenDomainObjectError::Version(ve)) => {
                self.problem_libraries.insert(lib_path.to_string(), LibraryProblem::Version(ve));
                Ok(None)
            }
        }
    }

    /// `ProgramSymbolResolver.resolveExternalSymbols`.
    fn resolve_external_symbols(&mut self, psr: &mut ProgramSymbolResolver<'a>) -> Result<(), CancelledException> {
        let program = psr.program.clone();
        let Some(db) = program.program().as_program_db() else {
            psr.unresolved_external_function_ids = Vec::new();
            psr.external_symbol_count = 0;
            return Ok(());
        };
        psr.unresolved_external_function_ids = ProgramSymbolResolver::get_unresolved_external_function_ids(db);
        psr.external_symbol_count = psr.unresolved_external_function_ids.len();
        if psr.unresolved_external_function_ids.is_empty() {
            return Ok(());
        }

        psr.ext_libs = self.get_libs_to_search(db)?;
        for ext_lib_index in 0..psr.ext_libs.len() {
            self.monitor.check_cancelled()?;
            if psr.ext_libs[ext_lib_index].lib_program.is_some() {
                self.resolve_symbols_to_library(db, psr, ext_lib_index)?;
            }
        }
        Ok(())
    }

    /// `getLibsToSearch`: the program's external libraries in the external manager's search
    /// order, each with its library program and any problem opening it.
    fn get_libs_to_search(&mut self, db: &ProgramDB) -> Result<Vec<ExtLibInfo<'a>>, CancelledException> {
        let libraries: Vec<(String, Option<String>)> = {
            let store = db.get_external_store();
            let store = store.read().unwrap_or_else(|p| p.into_inner());
            store.libraries().map(|l| (l.name().to_string(), l.path().map(str::to_string))).collect()
        };
        let mut result = Vec::with_capacity(libraries.len());
        for (name, path) in libraries {
            let lib_program = match &path {
                Some(path) => self.get_library_program(path)?,
                None => None,
            };
            let problem = match (&lib_program, &path) {
                (None, Some(path)) => self.problem_libraries.get(path).cloned(),
                _ => None,
            };
            result.push(ExtLibInfo { name, path, lib_program, resolved_symbols: Vec::new(), problem });
        }
        Ok(result)
    }

    /// `resolveSymbolsToLibrary`: moves the unresolved functions from `EXTERNAL/UNKNOWN` into the
    /// library if the library's program publishes a symbol with a matching name.
    fn resolve_symbols_to_library(
        &self,
        db: &ProgramDB,
        psr: &mut ProgramSymbolResolver<'a>,
        ext_lib_index: usize,
    ) -> Result<(), CancelledException> {
        let store = db.get_external_store();
        let ext_lib = &mut psr.ext_libs[ext_lib_index];
        let lib_handle = ext_lib.lib_program.clone();
        let lib_program = lib_handle.as_ref().map(ProgramHandle::program);
        let mut remaining = Vec::with_capacity(psr.unresolved_external_function_ids.len());
        for id in std::mem::take(&mut psr.unresolved_external_function_ids) {
            self.monitor.check_cancelled()?;
            let ext_loc_name = {
                let store = store.read().unwrap_or_else(|p| p.into_inner());
                match store.location(id) {
                    Some(loc) if loc.is_function() => Some(
                        loc.original_imported_name().or_else(|| loc.label()).map(str::to_string),
                    ),
                    _ => None,
                }
            };
            let Some(ext_loc_name) = ext_loc_name else {
                Msg::error(
                    "ExternalSymbolResolver",
                    &"Concurrent modification of symbol table while resolving external symbols",
                );
                continue;
            };
            let exported = ext_loc_name.as_deref().is_some_and(|name| is_exported_symbol(lib_program, name));
            if exported {
                let moved = {
                    let mut store = store.write().unwrap_or_else(|p| p.into_inner());
                    let name = store.display_name(id).unwrap_or_default();
                    store.move_location_to_library(id, &ext_lib.name).map(|()| name)
                };
                match moved {
                    Ok(name) => {
                        ext_lib.resolved_symbols.push(name);
                        continue;
                    }
                    Err(e) => Msg::error(
                        "ExternalSymbolResolver",
                        &format!(
                            "Error setting external symbol namespace for {}: {e}",
                            ext_loc_name.as_deref().unwrap_or_default()
                        ),
                    ),
                }
            }
            remaining.push(id);
        }
        psr.unresolved_external_function_ids = remaining;
        Ok(())
    }
}

impl fmt::Debug for ExternalSymbolResolver<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalSymbolResolver")
            .field("programs_to_fix", &self.programs_to_fix.len())
            .field("loaded_programs", &self.loaded_programs.len())
            .field("problem_libraries", &self.problem_libraries.len())
            .finish()
    }
}

/// Test doubles for a project holding library programs, shared with the analyzer's tests.
#[cfg(test)]
pub(crate) mod test_support {
    use std::any::TypeId;
    use std::collections::HashMap;
    use std::sync::Arc;

    use crate::app::util::opinion::loaded::{Loaded, SaveError};
    use crate::filesystem::gfilesystem::fsrl::Fsrl;
    use crate::framework::model::domain_file::OpenDomainObjectError;
    use crate::framework::model::{
        DomainFile, DomainFolder, DomainObject, DomainObjectConsumer, Project, ProjectData,
    };
    use crate::program::database::program_db::{tests::test_program, ProgramDB};
    use crate::program::model::address::Address;
    use crate::program::model::listing::{ManagerGuard, Program};
    use crate::program::model::symbol::{SourceType, SymbolTable};
    use crate::util::exception::VersionException;
    use crate::util::task::TaskMonitor;

    /// What opening a project file does.
    #[derive(Clone)]
    pub(crate) enum FileSpec {
        /// Opens as this program.
        Program(TestProgram),
        /// Opens as a domain object that is not a program.
        NotProgram,
        /// Fails with a version exception.
        Version(VersionException),
        /// Fails with an I/O error of this message.
        Io(String),
    }

    /// The files of a project, by path.
    pub(crate) type Files = Arc<HashMap<String, FileSpec>>;

    /// A program in a project: a shared `ProgramDB` that knows its project path.
    #[derive(Clone)]
    pub(crate) struct TestProgram {
        pub(crate) db: Arc<ProgramDB>,
        pub(crate) path: Option<String>,
        pub(crate) files: Files,
        pub(crate) format: String,
    }

    impl TestProgram {
        /// An unsaved program (no domain file).
        pub(crate) fn unsaved() -> Self {
            let (db, _) = test_program();
            TestProgram { db: Arc::new(db), path: None, files: Files::default(), format: String::new() }
        }

        /// A program saved at `path` in a project that holds `files`.
        pub(crate) fn saved(path: &str, files: Files) -> Self {
            TestProgram { path: Some(path.to_string()), files, ..Self::unsaved() }
        }

        pub(crate) fn at(&self, offset: i64) -> Address {
            let space = crate::program::model::lang::Language::get_default_space(&*self.db.get_language());
            Address::new(space, offset)
        }

        /// Gives the program a label at `offset` that is an external entry point: a published symbol.
        pub(crate) fn export(&self, offset: i64, name: &str) {
            let symbols = self.db.get_symbol_table();
            let mut symbols = symbols.write().unwrap();
            symbols.create_label(&self.at(offset), name, SourceType::Imported).unwrap();
            symbols.add_external_entry_point(&self.at(offset)).unwrap();
        }

        /// A label that is not an entry point: not published.
        pub(crate) fn label_only(&self, offset: i64, name: &str) {
            let symbols = self.db.get_symbol_table();
            symbols.write().unwrap().create_label(&self.at(offset), name, SourceType::Imported).unwrap();
        }

        /// The name of the library the external location labelled `label` is in.
        pub(crate) fn library_of(&self, label: &str) -> Option<String> {
            let store = self.db.get_external_store();
            let store = store.read().unwrap();
            let loc = store.locations().find(|l| l.label() == Some(label))?;
            let name = store.libraries().find(|l| l.id() == loc.library()).map(|l| l.name().to_string());
            name
        }
    }

    struct Folder(Files);
    struct File {
        path: String,
        spec: Option<FileSpec>,
        files: Files,
    }
    struct Data(Files);

    impl ProjectData for Data {
        fn get_file(&self, path: &str) -> Option<Box<dyn DomainFile>> {
            self.0.get(path).map(|spec| {
                Box::new(File { path: path.into(), spec: Some(spec.clone()), files: self.0.clone() })
                    as Box<dyn DomainFile>
            })
        }
    }

    impl DomainFolder for Folder {
        fn get_project_data(&self) -> Box<dyn ProjectData> {
            Box::new(Data(self.0.clone()))
        }
    }

    impl DomainFile for File {
        fn get_pathname(&self) -> String {
            self.path.clone()
        }

        fn get_parent(&self) -> Option<Box<dyn DomainFolder>> {
            Some(Box::new(Folder(self.files.clone())))
        }

        fn get_domain_object(
            &self,
            _consumer: DomainObjectConsumer,
            _ok_to_upgrade: bool,
            _ok_to_recover: bool,
            _monitor: &dyn TaskMonitor,
        ) -> Result<Box<dyn DomainObject>, OpenDomainObjectError> {
            match self.spec.clone().expect("a spec") {
                FileSpec::Program(program) => Ok(Box::new(program)),
                FileSpec::NotProgram => Ok(Box::new(NotAProgram)),
                FileSpec::Version(ve) => Err(OpenDomainObjectError::Version(ve)),
                FileSpec::Io(message) => Err(OpenDomainObjectError::Io(std::io::Error::other(message))),
            }
        }
    }

    /// A domain object that is not a program.
    struct NotAProgram;
    impl DomainObject for NotAProgram {}

    /// The project data of a project holding `files`.
    pub(crate) fn project_data(files: &Files) -> Box<dyn ProjectData> {
        Box::new(Data(files.clone()))
    }

    impl DomainObject for TestProgram {
        fn get_domain_file(&self) -> Option<Box<dyn DomainFile>> {
            self.path.as_ref().map(|path| {
                Box::new(File { path: path.clone(), spec: None, files: self.files.clone() }) as Box<dyn DomainFile>
            })
        }

        fn as_program(&self) -> Option<Arc<dyn Program>> {
            Some(Arc::new(self.clone()))
        }
    }

    impl Program for TestProgram {
        fn get_name(&self) -> String {
            self.path.clone().unwrap_or_default()
        }

        fn get_language_id(&self) -> String {
            Program::get_language_id(&*self.db)
        }

        fn as_program_db(&self) -> Option<&ProgramDB> {
            Some(&self.db)
        }

        fn get_symbol_table(&self) -> Option<ManagerGuard<'_, dyn SymbolTable>> {
            Program::get_symbol_table(&*self.db)
        }

        fn get_executable_format(&self) -> String {
            self.format.clone()
        }
    }

    /// A loaded program (or non-program) named `name` in the project folder `folder`.
    pub(crate) struct MockLoaded {
        pub(crate) object: Box<dyn DomainObject>,
        pub(crate) name: String,
        pub(crate) folder: String,
    }

    impl Loaded for MockLoaded {
        fn domain_object(&self) -> &dyn DomainObject {
            &*self.object
        }
        fn domain_object_mut(&mut self) -> &mut dyn DomainObject {
            &mut *self.object
        }
        fn domain_object_type(&self) -> TypeId {
            TypeId::of::<TestProgram>()
        }
        fn get_name(&self) -> String {
            self.name.clone()
        }
        fn fsrl(&self) -> Option<&Fsrl> {
            None
        }
        fn get_project(&self) -> Option<&dyn Project> {
            None
        }
        fn get_project_folder_path(&self) -> &str {
            &self.folder
        }
        fn store_project_folder_path(&mut self, project_root_path: String) {
            self.folder = project_root_path;
        }
        fn mirror_fs_layout(&self) -> bool {
            false
        }
        fn loaded_consumer(&self) -> Option<&DomainObjectConsumer> {
            None
        }
        fn saved_domain_file(&self) -> Option<&dyn DomainFile> {
            None
        }
        fn store_saved_domain_file(&mut self, _domain_file: Option<Box<dyn DomainFile>>) {}
        fn mirror(&mut self, _monitor: &dyn TaskMonitor) -> Result<Box<dyn DomainFile>, SaveError> {
            Err(SaveError::Io(std::io::Error::other("not saved")))
        }
    }

    impl MockLoaded {
        pub(crate) fn program(program: TestProgram, name: &str, folder: &str) -> Self {
            MockLoaded { object: Box::new(program), name: name.into(), folder: folder.into() }
        }

        pub(crate) fn not_a_program(name: &str) -> Self {
            MockLoaded { object: Box::new(NotAProgram), name: name.into(), folder: "/".into() }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{self, FileSpec, Files, MockLoaded, TestProgram};
    use super::*;
    use crate::program::model::symbol::SourceType;
    use crate::util::task::DummyMonitor;

    fn files(entries: Vec<(&str, FileSpec)>) -> Files {
        Arc::new(entries.into_iter().map(|(p, s)| (p.to_string(), s)).collect())
    }

    /// The importing program: unknown external functions `names`, libraries `libs` (name, path).
    fn importer(files: Files, names: &[&str], libs: &[(&str, Option<&str>)]) -> TestProgram {
        let program = TestProgram::saved("/app", files);
        for (name, path) in libs {
            program.db.set_external_path(name, *path, false).unwrap();
        }
        for name in names {
            program.db.add_ext_function(None, name, SourceType::Imported).unwrap();
        }
        program
    }

    fn library(path: &str, exports: &[&str], hidden: &[&str]) -> (String, TestProgram) {
        let lib = TestProgram::saved(path, Files::default());
        for (i, name) in exports.iter().enumerate() {
            lib.export(0x1000 + 0x10 * i as i64, name);
        }
        for (i, name) in hidden.iter().enumerate() {
            lib.label_only(0x2000 + 0x10 * i as i64, name);
        }
        (path.to_string(), lib)
    }

    fn run(esr: &mut ExternalSymbolResolver<'_>, short: bool) -> Vec<String> {
        esr.fix_unresolved_external_symbols().unwrap();
        let mut lines = Vec::new();
        esr.log_info(&mut |s| lines.push(s.to_string()), short);
        lines
    }

    #[test]
    fn a_function_the_library_exports_moves_into_the_library_and_the_rest_stay() {
        let (path, libc) = library("/libs/libc", &["puts"], &["hidden"]);
        let project = files(vec![(&path, FileSpec::Program(libc))]);
        let app = importer(project.clone(), &["puts", "hidden", "missing"], &[("libc.so.6", Some("/libs/libc"))]);
        let monitor = DummyMonitor;
        let mut esr = ExternalSymbolResolver::new(Some(test_support::project_data(&project)), &monitor);
        esr.add_program_to_fixup(&app).unwrap();
        let lines = run(&mut esr, false);

        assert_eq!(app.library_of("puts").as_deref(), Some("libc.so.6"));
        // a label that is not an external entry point is not published
        assert_eq!(app.library_of("hidden").as_deref(), Some(UNKNOWN));
        assert_eq!(app.library_of("missing").as_deref(), Some(UNKNOWN));
        assert!(!esr.has_problem_libraries());
        assert_eq!(
            lines,
            [
                "Resolving External Symbols of [/app]",
                "\t1 external symbols resolved, 2 remain unresolved",
                "\t[libc.so.6] -> /libs/libc, 1 new symbols resolved",
                "\t\t[puts]",
                "\tUnresolved remaining 2:",
                "\t\t[hidden]",
                "\t\t[missing]",
            ]
        );
    }

    #[test]
    fn the_short_summary_leaves_out_symbol_names() {
        let (path, libc) = library("/libs/libc", &["puts"], &[]);
        let project = files(vec![(&path, FileSpec::Program(libc))]);
        let app = importer(project.clone(), &["puts", "missing"], &[("libc.so.6", Some("/libs/libc"))]);
        let monitor = DummyMonitor;
        let mut esr = ExternalSymbolResolver::new(Some(test_support::project_data(&project)), &monitor);
        esr.add_program_to_fixup(&app).unwrap();
        assert_eq!(
            run(&mut esr, true),
            [
                "Resolving External Symbols of [/app] - Summary",
                "\t1 external symbols resolved, 1 remain unresolved",
                "\t[libc.so.6] -> /libs/libc, 1 new symbols resolved",
            ]
        );
    }

    #[test]
    fn the_original_imported_name_is_what_the_library_must_export() {
        let (path, libc) = library("/libs/libc", &["puts@GLIBC_2.2"], &[]);
        let project = files(vec![(&path, FileSpec::Program(libc))]);
        let app = importer(project.clone(), &["puts@GLIBC_2.2"], &[("libc.so.6", Some("/libs/libc"))]);
        // renaming an imported location keeps the name it was imported as
        {
            let store = app.db.get_external_store();
            let mut store = store.write().unwrap();
            let id = store.locations().next().unwrap().id();
            store.set_label(id, "puts", SourceType::UserDefined).unwrap();
        }
        let monitor = DummyMonitor;
        let mut esr = ExternalSymbolResolver::new(Some(test_support::project_data(&project)), &monitor);
        esr.add_program_to_fixup(&app).unwrap();
        run(&mut esr, false);
        assert_eq!(app.library_of("puts").as_deref(), Some("libc.so.6"));
    }

    #[test]
    fn the_symbol_is_looked_up_in_the_librarys_program_not_the_importing_one() {
        // the importing program itself publishes "puts"; the library does not
        let (path, libc) = library("/libs/libc", &["other"], &[]);
        let project = files(vec![(&path, FileSpec::Program(libc))]);
        let app = importer(project.clone(), &["puts"], &[("libc.so.6", Some("/libs/libc"))]);
        app.export(0x1000, "puts");
        let monitor = DummyMonitor;
        let mut esr = ExternalSymbolResolver::new(Some(test_support::project_data(&project)), &monitor);
        esr.add_program_to_fixup(&app).unwrap();
        run(&mut esr, false);
        assert_eq!(app.library_of("puts").as_deref(), Some(UNKNOWN));
    }

    #[test]
    fn a_library_with_no_program_is_not_searched_and_unknown_is_not_logged() {
        let project = files(vec![]);
        let app = importer(project.clone(), &["puts"], &[("libc.so.6", None)]);
        app.export(0x1000, "puts");
        let monitor = DummyMonitor;
        let mut esr = ExternalSymbolResolver::new(Some(test_support::project_data(&project)), &monitor);
        esr.add_program_to_fixup(&app).unwrap();
        let lines = run(&mut esr, false);
        assert_eq!(app.library_of("puts").as_deref(), Some(UNKNOWN));
        // no library has a path or a problem: nothing is configured
        assert_eq!(
            lines,
            ["Resolving External Symbols of [/app] - 1 unresolved symbols, no external libraries configured - skipping"]
        );
        assert!(!lines.iter().any(|l| l.contains(UNKNOWN)));
    }

    #[test]
    fn the_first_library_in_search_order_that_exports_the_name_wins() {
        let (p1, first) = library("/libs/a", &["puts"], &[]);
        let (p2, second) = library("/libs/b", &["puts", "write"], &[]);
        let project = files(vec![(&p1, FileSpec::Program(first)), (&p2, FileSpec::Program(second))]);
        let app = importer(
            project.clone(),
            &["puts", "write"],
            &[("liba.so", Some("/libs/a")), ("libb.so", Some("/libs/b"))],
        );
        let monitor = DummyMonitor;
        let mut esr = ExternalSymbolResolver::new(Some(test_support::project_data(&project)), &monitor);
        esr.add_program_to_fixup(&app).unwrap();
        run(&mut esr, false);
        assert_eq!(app.library_of("puts").as_deref(), Some("liba.so"));
        assert_eq!(app.library_of("write").as_deref(), Some("libb.so"));
    }

    #[test]
    fn libraries_that_cannot_be_opened_are_problems_with_the_release_messages() {
        let project = files(vec![
            ("/libs/notprog", FileSpec::NotProgram),
            (
                "/libs/new",
                FileSpec::Version(VersionException::with_version_indicator(VersionException::NEWER_VERSION, false)),
            ),
            (
                "/libs/old",
                FileSpec::Version(VersionException::with_version_indicator(VersionException::OLDER_VERSION, true)),
            ),
            ("/libs/bad", FileSpec::Io("disk on fire".to_string())),
        ]);
        let app = importer(
            project.clone(),
            &["puts"],
            &[
                ("gone.so", Some("/libs/gone")),
                ("notprog.so", Some("/libs/notprog")),
                ("new.so", Some("/libs/new")),
                ("old.so", Some("/libs/old")),
                ("bad.so", Some("/libs/bad")),
            ],
        );
        let monitor = DummyMonitor;
        let mut esr = ExternalSymbolResolver::new(Some(test_support::project_data(&project)), &monitor);
        esr.add_program_to_fixup(&app).unwrap();
        let lines = run(&mut esr, true);
        assert!(esr.has_problem_libraries());
        assert_eq!(
            lines,
            [
                "Resolving External Symbols of [/app] - Summary",
                "\t0 external symbols resolved, 1 remain unresolved",
                "\t[gone.so] -> /libs/gone, Dangling external path: /libs/gone",
                "\t[notprog.so] -> /libs/notprog, Referenced external program is not a program: /libs/notprog",
                "\t[new.so] -> /libs/new, skipped: file was created with a newer version of Ghidra",
                "\t[old.so] -> /libs/old, skipped: file was created with an older version of Ghidra (upgrade is possible)",
                "\t[bad.so] -> /libs/bad, disk on fire",
            ]
        );
    }

    #[test]
    fn a_version_problem_of_unknown_kind_is_worded_unknown() {
        let problem =
            LibraryProblem::Version(VersionException::with_version_indicator(VersionException::UNKNOWN_VERSION, false));
        assert_eq!(problem.message(), "skipped: file was created with an unknown version of Ghidra");
    }

    #[test]
    fn a_problem_library_is_reported_by_every_library_that_names_it() {
        let project = files(vec![("/libs/bad", FileSpec::Io("nope".into()))]);
        let app = importer(project.clone(), &["a", "b"], &[("one.so", Some("/libs/bad")), ("two.so", Some("/libs/bad"))]);
        let monitor = DummyMonitor;
        let mut esr = ExternalSymbolResolver::new(Some(test_support::project_data(&project)), &monitor);
        esr.add_program_to_fixup(&app).unwrap();
        let lines = run(&mut esr, true);
        assert_eq!(lines.iter().filter(|l| l.ends_with(", nope")).count(), 2);
        assert_eq!(esr.problem_libraries.len(), 1);
    }

    #[test]
    fn without_project_data_only_the_queued_programs_are_libraries() {
        let lib = TestProgram::saved("/libs/libc", Files::default());
        lib.export(0x1000, "puts");
        let app = importer(Files::default(), &["puts"], &[("libc.so.6", Some("/libs/libc"))]);
        let monitor = DummyMonitor;
        let mut esr = ExternalSymbolResolver::new(None, &monitor);
        esr.add_program_to_fixup(&app).unwrap();
        esr.add_program_to_fixup(&lib).unwrap();
        run(&mut esr, false);
        // the queued program at the library's path is the library program; no project is needed
        assert_eq!(app.library_of("puts").as_deref(), Some("libc.so.6"));
        assert!(!esr.has_problem_libraries());
    }

    #[test]
    fn functions_with_default_source_are_not_unresolved_symbols() {
        let project = Files::default();
        let app = importer(project.clone(), &[], &[]);
        let at = app.at(0x4000);
        app.db.external_function_for_address(&at).unwrap();
        let monitor = DummyMonitor;
        let mut esr = ExternalSymbolResolver::new(Some(test_support::project_data(&project)), &monitor);
        esr.add_program_to_fixup(&app).unwrap();
        assert!(run(&mut esr, false).is_empty());
    }

    #[test]
    fn a_program_with_no_domain_file_cannot_be_queued() {
        let monitor = DummyMonitor;
        let mut esr = ExternalSymbolResolver::new(None, &monitor);
        let program = TestProgram::unsaved();
        assert!(matches!(esr.add_program_to_fixup(&program), Err(AddProgramError::NoDomainFile)));
    }

    #[test]
    fn a_loaded_program_is_queued_under_its_folder_path_and_name() {
        let (path, libc) = library("/out/libc", &["puts"], &[]);
        let project = files(vec![(&path, FileSpec::Program(libc))]);
        let app = importer(project.clone(), &["puts"], &[("libc.so.6", Some("/out/libc"))]);
        let loaded = MockLoaded::program(app.clone(), "prog", "/imports/");
        let monitor = DummyMonitor;
        let mut esr = ExternalSymbolResolver::new(Some(test_support::project_data(&project)), &monitor);
        esr.add_loaded_program_to_fixup(&loaded).unwrap();
        let lines = run(&mut esr, true);
        assert_eq!(lines[0], "Resolving External Symbols of [/imports/prog] - Summary");
        assert_eq!(app.library_of("puts").as_deref(), Some("libc.so.6"));
        assert!(matches!(
            esr.add_loaded_program_to_fixup(&MockLoaded::not_a_program("blob")),
            Err(AddProgramError::NotAProgram(name)) if name == "blob"
        ));
    }

    #[test]
    fn cancellation_stops_the_fixup_and_close_forgets_the_programs() {
        struct Cancelled;
        impl TaskMonitor for Cancelled {
            fn is_cancelled(&self) -> bool {
                true
            }
            fn set_show_progress_value(&self, _show: bool) {}
            fn set_message(&self, _message: &str) {}
            fn get_message(&self) -> String {
                String::new()
            }
            fn set_progress(&self, _value: i64) {}
            fn initialize(&self, _max: i64) {}
            fn set_maximum(&self, _max: i64) {}
            fn get_maximum(&self) -> i64 {
                0
            }
            fn set_indeterminate(&self, _indeterminate: bool) {}
            fn is_indeterminate(&self) -> bool {
                false
            }
            fn check_cancelled(&self) -> Result<(), CancelledException> {
                Err(CancelledException::new("cancelled"))
            }
            fn increment_progress(&self, _amount: i64) {}
            fn get_progress(&self) -> i64 {
                -1
            }
            fn cancel(&self) {}
            fn add_cancelled_listener(&self, _listener: Box<dyn crate::util::task::CancelledListener>) {}
            fn remove_cancelled_listener(&self, _listener: &dyn crate::util::task::CancelledListener) {}
            fn set_cancel_enabled(&self, _enabled: bool) {}
            fn is_cancel_enabled(&self) -> bool {
                true
            }
            fn clear_cancelled(&self) {}
        }
        let (path, libc) = library("/libs/libc", &["puts"], &[]);
        let project = files(vec![(&path, FileSpec::Program(libc))]);
        let app = importer(project.clone(), &["puts"], &[("libc.so.6", Some("/libs/libc"))]);
        let monitor = Cancelled;
        let mut esr = ExternalSymbolResolver::new(Some(test_support::project_data(&project)), &monitor);
        esr.add_program_to_fixup(&app).unwrap();
        assert!(esr.fix_unresolved_external_symbols().is_err());
        assert_eq!(app.library_of("puts").as_deref(), Some(UNKNOWN));
        esr.close();
        let mut lines = Vec::new();
        esr.log_info(&mut |s| lines.push(s.to_string()), false);
        assert!(lines.is_empty());
    }
}
