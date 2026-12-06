//! The program's external store: the concrete half of Java's `ExternalManagerDB` that holds the
//! external libraries and external locations of a `ProgramDB`, on arenas of records named by
//! `Copy` ids ([`LibraryId`], [`ExtLocId`]).
//!
//! # Design decision: names live here, not in the symbol manager
//!
//! Java stores a library as a `LibrarySymbol` and an external location as a `CodeSymbol` or
//! `FunctionSymbol` at an address of `AddressSpace.EXTERNAL_SPACE`, so the symbol table is where a
//! library or location is looked up by name. The Rust `SymbolManagerDB` has no external address
//! space and keeps its records in memory-address tables, so external symbols are **not** written
//! into it. A library's name and path and a location's label, original imported name and source
//! are fields of the records in this store, and the lookups `ExternalManagerDB` makes through the
//! symbol manager (`getLibrarySymbol`, `getSymbols(label, library)`,
//! `getExternalSymbolByOriginalImportName`, `getExternalSymbolByMemoryAddress`) are indexes
//! here. An external function is a [`FunctionRecord`](super::super::function::FunctionRecord) in
//! the function store whose `external` field names its location; its name is the location's label.
//!
//! # External addresses
//!
//! `SymbolManagerDB.getNextExternalSymbolAddress` hands out `EXTERNAL_SPACE` offsets 1, 2, 3, ...
//! in creation order; stock Ghidra prints them as `external:00000001`. Every location here is given
//! the next such offset (its [`ExternalLocation::ext_addr`]), and [`ExternalStore::external_address`]
//! makes the matching [`Address`] in a process-wide `EXTERNAL` space of type
//! [`AddressSpaceType::External`], which is the entry point of the location's function.
//!
//! # What of `ExternalManagerDB` is here
//!
//! `addExtLocation` / `addExtFunction` (the library form: reserved-name and blank-label handling,
//! the address checks, the reuse rules of `getExtLocation` with `findMatchingLocationByName` and
//! `findMatchingLocationByAddress`, relabelling a reused location), `addExternalLibraryName`,
//! `setExternalPath` (with `LibrarySymbol.validateExternalPath`), `getExternalLibraryPath`,
//! `contains`, `getLibraries`, `getExternalLibraryNames`, `getExternalLibrary`,
//! `getLibraryOrdinal`, `getExternalLocations(library, label)` and its `getUnique...` form,
//! `getExtLocation(externalAddr)`, and `getExternalLocations(memoryAddress)` /
//! `getExternalLocations(libraryName)`.
//!
//! Not here: namespaced labels (`lib::ns::name`), removal and renaming of libraries and
//! locations, data types and the change events Java fires through the program.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use crate::program::model::address::{Address, AddressFactory, AddressSpace, AddressSpaceType};
use crate::program::model::listing::library::UNKNOWN as UNKNOWN_LIBRARY;
use crate::program::model::symbol::symbol_utilities::SymbolUtilities;
use crate::program::model::symbol::SourceType;
use crate::util::exception::InvalidInputException;

/// Names a library in an [`ExternalStore`]: assigned in creation order and never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LibraryId(u32);

/// Names an external location in an [`ExternalStore`]: assigned in creation order and never
/// reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExtLocId(u32);

/// One external library (`LibraryDB` over a `LibrarySymbol`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalLibrary {
    id: LibraryId,
    name: String,
    path: Option<String>,
    source: SourceType,
}

impl ExternalLibrary {
    /// The record's key in its store.
    pub fn id(&self) -> LibraryId {
        self.id
    }

    /// The library's name (`Library.getName`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The project path of the program the library is associated with
    /// (`Library.getAssociatedProgramPath`).
    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    /// The library symbol's source.
    pub fn source(&self) -> SourceType {
        self.source
    }
}

/// One external location (`ExternalLocationDB` over its symbol). It is a value: a copy taken
/// before a change does not see the change (re-query by [`ExternalLocation::id`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalLocation {
    id: ExtLocId,
    library: LibraryId,
    label: Option<String>,
    original_imported_name: Option<String>,
    mem_addr: Option<Address>,
    source: SourceType,
    function: Option<crate::program::database::function::FunctionId>,
    ext_addr: u32,
    /// The namespace the location's symbol is in below its library (`getParentNameSpace`): the
    /// id of a namespace of the symbol table, `None` for the library itself.
    namespace: Option<i64>,
}

impl ExternalLocation {
    /// The record's key in its store.
    pub fn id(&self) -> ExtLocId {
        self.id
    }

    /// The library the location is in (`getParentNameSpace` for an unnamespaced label).
    pub fn library(&self) -> LibraryId {
        self.library
    }

    /// The label, or `None` for a location known only by its address (a DEFAULT-source location,
    /// whose Java symbol is named after the address; see [`ExternalStore::display_name`]).
    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    /// `getOriginalImportedName`.
    pub fn original_imported_name(&self) -> Option<&str> {
        self.original_imported_name.as_deref()
    }

    /// The address of the location in the external program (`getAddress`), if it is known.
    pub fn mem_addr(&self) -> Option<&Address> {
        self.mem_addr.as_ref()
    }

    /// `getSource`.
    pub fn source(&self) -> SourceType {
        self.source
    }

    /// The function created for the location (`getFunction`), if it is one.
    pub fn function(&self) -> Option<crate::program::database::function::FunctionId> {
        self.function
    }

    /// `isFunction`.
    pub fn is_function(&self) -> bool {
        self.function.is_some()
    }

    /// The id of the namespace of the symbol table the location lies in (a class or namespace of
    /// a demangled name, such as `std` for `std::__throw_length_error`), `None` when it is in its
    /// library directly (`getParentNameSpace`).
    pub fn namespace_id(&self) -> Option<i64> {
        self.namespace
    }

    /// The offset of the location in the `EXTERNAL` space (`getExternalSpaceAddress`): 1, 2, 3, ...
    /// in creation order.
    pub fn ext_addr(&self) -> u32 {
        self.ext_addr
    }
}

/// Why an external library or location could not be added or changed.
#[derive(thiserror::Error, Debug, PartialEq)]
pub enum ExternalError {
    /// Java's `InvalidInputException`, with Java's message.
    #[error(transparent)]
    InvalidInput(#[from] InvalidInputException),
    /// Java's `IllegalArgumentException`, with Java's message.
    #[error("{0}")]
    IllegalArgument(String),
}

fn invalid(msg: impl Into<String>) -> ExternalError {
    ExternalError::InvalidInput(InvalidInputException::with_message(msg))
}

struct Names;
impl SymbolUtilities for Names {}

/// The process-wide `EXTERNAL` address space (`AddressSpace.EXTERNAL_SPACE`).
fn external_space() -> &'static Arc<AddressSpace> {
    static SPACE: OnceLock<Arc<AddressSpace>> = OnceLock::new();
    SPACE.get_or_init(|| AddressSpace::new("EXTERNAL", 32, 1, AddressSpaceType::External, 0))
}

/// The program's external libraries and locations.
#[derive(Debug, Default)]
pub struct ExternalStore {
    next_library: u32,
    next_location: u32,
    next_ext_addr: u32,
    libraries: BTreeMap<LibraryId, ExternalLibrary>,
    /// Library order (`getLibrarySymbolList`): `<EXTERNAL>` is always first, the rest in creation
    /// order.
    order: Vec<LibraryId>,
    locations: BTreeMap<ExtLocId, ExternalLocation>,
}

impl ExternalStore {
    /// An empty store: no libraries (`<EXTERNAL>` is created when first needed) and no locations.
    pub fn new() -> Self {
        Self { next_ext_addr: 1, ..Self::default() }
    }

    /// The address in the `EXTERNAL` space at `ext_addr`: the entry point of a location's
    /// function (`ExternalLocation.getExternalSpaceAddress`).
    pub fn external_address(ext_addr: u32) -> Address {
        Address::new(external_space().clone(), i64::from(ext_addr))
    }

    // ---- libraries -------------------------------------------------------------------------

    /// `getExternalLibrary`: the library called `name`.
    pub fn library_named(&self, name: &str) -> Option<&ExternalLibrary> {
        self.libraries.values().find(|l| l.name == name)
    }

    /// The library with this id.
    pub fn library(&self, id: LibraryId) -> Option<&ExternalLibrary> {
        self.libraries.get(&id)
    }

    /// `contains(libraryName)`.
    pub fn contains(&self, library_name: &str) -> bool {
        self.library_named(library_name).is_some()
    }

    /// `getLibraries`: the libraries in ordinal order (`<EXTERNAL>` first).
    pub fn libraries(&self) -> impl Iterator<Item = &ExternalLibrary> + '_ {
        self.order.iter().map(|id| &self.libraries[id])
    }

    /// `getExternalLibraryNames`.
    pub fn library_names(&self) -> Vec<String> {
        self.libraries().map(|l| l.name.clone()).collect()
    }

    /// `getExternalLibraryPath`.
    pub fn library_path(&self, library_name: &str) -> Option<&str> {
        self.library_named(library_name).and_then(|l| l.path.as_deref())
    }

    /// `getLibraryOrdinal`: the library's position in [`ExternalStore::libraries`], -1 when there
    /// is no such library.
    pub fn library_ordinal(&self, library_name: &str) -> i32 {
        self.libraries().position(|l| l.name == library_name).map_or(-1, |i| i as i32)
    }

    /// `addExternalLibraryName`: the library called `name`, created (with `source`) when there
    /// is none. `<EXTERNAL>` is placed first, any other library last.
    ///
    /// # Errors
    /// [`ExternalError::InvalidInput`] for an invalid name ("Symbol name ..."), and
    /// [`ExternalError::IllegalArgument`] for a DEFAULT source, which a library symbol cannot
    /// have.
    pub fn add_library(&mut self, name: &str, source: SourceType) -> Result<LibraryId, ExternalError> {
        if let Some(existing) = self.library_named(name) {
            return Ok(existing.id);
        }
        Names.validate_name(Some(name))?;
        if source == SourceType::Default {
            return Err(ExternalError::IllegalArgument("Invalid source type for a library symbol".to_string()));
        }
        let id = LibraryId(self.next_library);
        self.next_library += 1;
        self.libraries.insert(id, ExternalLibrary { id, name: name.to_string(), path: None, source });
        if name == UNKNOWN_LIBRARY {
            self.order.insert(0, id);
        } else {
            self.order.push(id);
        }
        Ok(id)
    }

    /// `setExternalPath`: associates `path` with the library `name`, creating the library when
    /// there is none (as USER_DEFINED when `user_defined`, else IMPORTED). `None` clears the
    /// path. Setting a path on `<EXTERNAL>` is ignored, as Java does (it logs a warning).
    ///
    /// # Errors
    /// [`ExternalError::InvalidInput`] "Absolute path must begin with '/'" for a path that does
    /// not, or for an invalid library name.
    pub fn set_external_path(
        &mut self,
        name: &str,
        path: Option<&str>,
        user_defined: bool,
    ) -> Result<(), ExternalError> {
        if name == UNKNOWN_LIBRARY {
            return Ok(());
        }
        if let Some(path) = path {
            if !path.starts_with('/') {
                return Err(invalid("Absolute path must begin with '/'"));
            }
        }
        let source = if user_defined { SourceType::UserDefined } else { SourceType::Imported };
        let id = self.add_library(name, source)?;
        self.libraries.get_mut(&id).expect("library just added").path = path.map(str::to_string);
        Ok(())
    }

    // ---- locations -------------------------------------------------------------------------

    /// The location with this id.
    pub fn location(&self, id: ExtLocId) -> Option<&ExternalLocation> {
        self.locations.get(&id)
    }

    /// Every location in creation order (so by [`ExternalLocation::ext_addr`]).
    pub fn locations(&self) -> impl Iterator<Item = &ExternalLocation> + '_ {
        self.locations.values()
    }

    /// `getExternalLocations(libraryName)`: the locations of one library, in creation order;
    /// empty for an unknown library.
    pub fn locations_in_library<'a>(&'a self, library_name: &str) -> impl Iterator<Item = &'a ExternalLocation> + 'a {
        let library = self.library_named(library_name).map(|l| l.id);
        self.locations.values().filter(move |l| Some(l.library) == library)
    }

    /// `getExternalLocations(memoryAddress)`: the locations whose address in the external program
    /// is `addr`.
    pub fn locations_at_memory_address<'a>(&'a self, addr: &'a Address) -> impl Iterator<Item = &'a ExternalLocation> + 'a {
        self.locations.values().filter(move |l| l.mem_addr.as_ref() == Some(addr))
    }

    /// `getExtLocation(externalAddr)`: the location at an address of the `EXTERNAL` space.
    ///
    /// # Errors
    /// [`ExternalError::IllegalArgument`] "Expected external address" for any other address.
    pub fn location_at(&self, external_addr: &Address) -> Result<Option<&ExternalLocation>, ExternalError> {
        if !external_addr.is_external_address() {
            return Err(ExternalError::IllegalArgument("Expected external address".to_string()));
        }
        Ok(self.locations.values().find(|l| i64::from(l.ext_addr) == external_addr.offset()))
    }

    /// `getExternalLocations(libraryName, label)`: the locations in the library whose label or
    /// original imported name is `label`, in creation order. A named library that does not exist
    /// gives none; a blank name searches every library (Java's `null` namespace).
    pub fn find_locations(&self, library_name: Option<&str>, label: &str) -> Vec<&ExternalLocation> {
        let library = match library_name.filter(|n| !n.trim().is_empty()) {
            Some(name) => match self.library_named(name) {
                Some(l) => Some(l.id),
                None => return Vec::new(),
            },
            None => None,
        };
        self.locations
            .values()
            .filter(|l| library.is_none_or(|lib| l.library == lib))
            .filter(|l| l.label.as_deref() == Some(label) || l.original_imported_name.as_deref() == Some(label))
            .collect()
    }

    /// `getUniqueExternalLocation`: the one location [`ExternalStore::find_locations`] finds, or
    /// `None` when it finds none or several.
    pub fn unique_location(&self, library_name: Option<&str>, label: &str) -> Option<&ExternalLocation> {
        match self.find_locations(library_name, label).as_slice() {
            [only] => Some(only),
            _ => None,
        }
    }

    /// The name of a location's symbol: its label, or for an address-only location the default
    /// external name of its address in the external program (`EXT_FUN_<addr>` for a function,
    /// `EXT_<addr>` otherwise), as `ExternalManagerDB.getDefaultExternalName` makes it.
    pub fn display_name(&self, id: ExtLocId) -> Option<String> {
        let loc = self.locations.get(&id)?;
        if let Some(label) = &loc.label {
            return Some(label.clone());
        }
        let addr = loc.mem_addr.as_ref()?;
        Some(if loc.function.is_some() {
            Names.get_default_external_function_name(addr)
        } else {
            Names.get_default_external_name(addr, None)
        })
    }

    /// `ExternalManagerDB.addExtLocation(libraryName, label, addr, source)` and, with the
    /// function created by the caller, `addExtFunction`: finds the location these arguments
    /// describe or makes a new one, always reusing an existing match
    /// (`reuseExisting = true`).
    ///
    /// `library` `None` is `<EXTERNAL>`. A blank `label`, or one that is a reserved default
    /// external name (`EXT_...` for an address of `factory`), means "no label": the location is
    /// then DEFAULT-source and needs `mem_addr`. The library is created with `source` (ANALYSIS
    /// when `source` is DEFAULT).
    ///
    /// A match is, in order: a location of the library whose label or original imported name is
    /// `label` and whose address is `mem_addr` (or, when `mem_addr` is given and none matches, one
    /// with no address; when it is not given, one with no address first, else the last found);
    /// failing that, for a label-less request, a location at `mem_addr` in any library. A match
    /// whose label differs from a given `label` is relabelled. The returned flag is true when
    /// the location is new.
    ///
    /// # Errors
    /// [`ExternalError::InvalidInput`]: "Either an external label or address is required";
    /// "Invalid memory address: <addr>" for an address that is not loaded memory; "Memory address
    /// not defined for program: <addr>" for one whose space `factory` lacks; an invalid label.
    pub fn add_location(
        &mut self,
        library: Option<&str>,
        label: Option<&str>,
        mem_addr: Option<&Address>,
        source: SourceType,
        factory: &dyn AddressFactory,
    ) -> Result<(ExtLocId, bool), ExternalError> {
        // checkExternalLabel
        let label = label.filter(|l| !l.trim().is_empty() && !Names.is_reserved_external_default_name(l, factory));
        if label.is_none() && mem_addr.is_none() {
            return Err(invalid("Either an external label or address is required"));
        }
        let library_source = if library.is_none() { SourceType::Analysis } else { source_or_analysis(source) };
        let source = if label.is_none() { SourceType::Default } else { source };

        let library_id = self.add_library(library.unwrap_or(UNKNOWN_LIBRARY), library_source)?;
        if let Some(addr) = mem_addr {
            if !addr.is_loaded_memory_address() {
                return Err(invalid(format!("Invalid memory address: {addr}")));
            }
            let space = addr.space();
            if factory.get_address_space_by_name(space.name()).as_ref() != Some(space) {
                return Err(invalid(format!("Memory address not defined for program: {addr}")));
            }
        }

        if let Some(found) = self.find_match(library_id, label, mem_addr) {
            if let Some(label) = label {
                if self.locations[&found].label.as_deref() != Some(label) {
                    self.set_label(found, label, source)?;
                }
            }
            return Ok((found, false));
        }

        if let Some(label) = label {
            Names.validate_name(Some(label))?;
        }
        let id = ExtLocId(self.next_location);
        self.next_location += 1;
        let ext_addr = self.next_ext_addr;
        self.next_ext_addr += 1;
        self.locations.insert(
            id,
            ExternalLocation {
                id,
                library: library_id,
                label: label.map(str::to_string),
                original_imported_name: None,
                mem_addr: mem_addr.cloned(),
                source,
                function: None,
                ext_addr,
                namespace: None,
            },
        );
        Ok((id, true))
    }

    /// `ExternalLocationDB.setLabel(label, source)` for an unnamespaced label, with
    /// `saveOriginalNameIfNeeded`: a label that was IMPORTED and is replaced by a non-default name
    /// is remembered as the original imported name.
    ///
    /// # Errors
    /// [`ExternalError::InvalidInput`] for an invalid label or an unknown location.
    pub fn set_label(&mut self, id: ExtLocId, label: &str, source: SourceType) -> Result<(), ExternalError> {
        Names.validate_name(Some(label))?;
        let loc = self.locations.get_mut(&id).ok_or_else(|| invalid("external location not found"))?;
        // setName: a new label equal to the original imported name is IMPORTED again
        let source = if loc.original_imported_name.as_deref() == Some(label) { SourceType::Imported } else { source };
        if loc.original_imported_name.as_deref() == Some(label) {
            loc.original_imported_name = None;
        } else if source != SourceType::Default
            && loc.source == SourceType::Imported
            && loc.original_imported_name.is_none()
        {
            loc.original_imported_name = loc.label.clone();
        }
        loc.label = Some(label.to_string());
        loc.source = source;
        Ok(())
    }

    /// `ExternalLocationDB.setName(library, label, source)`: moves the location into the library
    /// called `library` (created with `source` if there is none) and gives it `label`, as the
    /// Mach-O loader does when a bind says which dylib a symbol comes from.
    ///
    /// # Errors
    /// [`ExternalError::InvalidInput`] for an unknown location, an invalid label or library name.
    pub fn set_location_library(
        &mut self,
        id: ExtLocId,
        library: &str,
        label: &str,
        source: SourceType,
    ) -> Result<(), ExternalError> {
        if !self.locations.contains_key(&id) {
            return Err(invalid("external location not found"));
        }
        let library_id = self.add_library(library, source)?;
        self.set_label(id, label, source)?;
        self.locations.get_mut(&id).expect("checked above").library = library_id;
        Ok(())
    }

    /// `Symbol.setNamespace(library)` on an external location's symbol: moves the location into
    /// the existing library called `library`, keeping its label, source and original imported
    /// name. (Function symbols allow duplicate names, so a same-named location already in the
    /// library is no conflict.)
    ///
    /// # Errors
    /// [`ExternalError::InvalidInput`] for an unknown location or a library the store lacks.
    pub fn move_location_to_library(&mut self, id: ExtLocId, library: &str) -> Result<(), ExternalError> {
        let library_id = self.library_named(library).map(|l| l.id).ok_or_else(|| invalid("external library not found"))?;
        let loc = self.locations.get_mut(&id).ok_or_else(|| invalid("external location not found"))?;
        loc.library = library_id;
        Ok(())
    }

    /// `ExternalLocationDB.setName(namespace, label, source)`'s namespace: the location moves into
    /// the namespace `namespace` of the symbol table (`None`: its library).
    ///
    /// # Errors
    /// [`ExternalError::InvalidInput`] for an unknown location.
    pub fn set_location_namespace(&mut self, id: ExtLocId, namespace: Option<i64>) -> Result<(), ExternalError> {
        let loc = self.locations.get_mut(&id).ok_or_else(|| invalid("external location not found"))?;
        loc.namespace = namespace;
        Ok(())
    }

    /// Records the function created for a location (`ExternalLocationDB.createFunction`). The
    /// function store makes the function; this keeps the link.
    pub(crate) fn set_function(&mut self, id: ExtLocId, function: crate::program::database::function::FunctionId) {
        if let Some(loc) = self.locations.get_mut(&id) {
            loc.function = Some(function);
        }
    }

    /// `ExternalManagerDB.getExtLocation(library, label, addr, reuseExisting = true)`.
    fn find_match(&self, library: LibraryId, label: Option<&str>, mem_addr: Option<&Address>) -> Option<ExtLocId> {
        // findMatchingLocationByName: the label matches the label or original imported name
        if let Some(label) = label {
            let candidates: Vec<&ExternalLocation> = self
                .locations
                .values()
                .filter(|l| {
                    l.library == library
                        && (l.label.as_deref() == Some(label) || l.original_imported_name.as_deref() == Some(label))
                })
                .collect();
            if !candidates.is_empty() {
                match mem_addr {
                    Some(addr) => {
                        let exact = candidates.iter().find(|l| l.mem_addr.as_ref() == Some(addr));
                        let blank = candidates.iter().find(|l| l.mem_addr.is_none());
                        if let Some(found) = exact.or(blank) {
                            return Some(found.id);
                        }
                    }
                    None => {
                        let blank = candidates.iter().find(|l| l.mem_addr.is_none());
                        return blank.or(candidates.last()).map(|l| l.id);
                    }
                }
            }
            return None;
        }
        // findMatchingLocationByAddress: a label-less request; reuseExisting accepts any label
        let addr = mem_addr?;
        self.locations.values().find(|l| l.mem_addr.as_ref() == Some(addr)).map(|l| l.id)
    }
}

fn source_or_analysis(source: SourceType) -> SourceType {
    if source == SourceType::Default {
        SourceType::Analysis
    } else {
        source
    }
}

#[cfg(test)]
mod tests;
