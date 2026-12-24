//! Port of `ghidra.app.decompiler.DecompInterface`, as an in-process driver.
//!
//! Java's class starts a native `decompile` process and talks to it over a pipe, answering its
//! queries (`DecompileCallback`) from the open `Program`. The Rust core
//! (`decompiler::core`) runs in the same process, directly over a [`ProgramDB`] through
//! [`ProgramDbDecompilerProgram`]; there is no protocol and no XML round trip. What Java encodes
//! and the process decodes (the function's prototype, the jump tables) is built here as values,
//! and what the process encodes and `DecompileResults` decodes (the `HighFunction`) is read from
//! the finished `Funcdata`.
//!
//! Per decompile the interface builds an `Architecture` over the program, a type factory, a
//! `Database` whose global scope is the program-backed scope (`ScopeGhidra`), and the action
//! database for the options; nothing is shared between two decompiles. (Java keeps one process,
//! and the process keeps one `Architecture`; `Architecture` here borrows the program wrapper, so
//! the interface owns the wrapper and rebuilds the architecture, which is cheap next to the
//! decompile.)
//!
//! The prototype of the function, and of every callee its calls are to, comes from the program as
//! `FunctionPrototype.grabFromFunction` and `HighFunction.encode` have it: the calling
//! convention is locked when the function names one; when the signature's source is not
//! `DEFAULT`, the parameter types are locked (a zero-parameter signature locks "void"), and the
//! return type is locked unless it is `undefined`. The program model keeps a signature as
//! types and names only, and assigns storage from the calling convention, as Java's
//! dynamic-storage parameters do; so does this driver.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Multiplier applied to every decompile timeout. Java's timeout kills a native C++ process that decompiles a
/// function in well under a second; here the same decompile runs in-process, and an unoptimised build is 10 to 50
/// times slower than a release one. Under load a decompile that stock finishes in seconds (the `tanx` of
/// `shapes-mips-O0` takes 60 to 90 seconds in a debug build) would hit the 60 second wall clock and change the
/// analysis result from run to run. Debug builds, which exist for development and tests, therefore wait three
/// times as long (180 seconds leaves `tanx` a wide margin); a decompile that never settles (`__udivei4`) still
/// ends at the limit, and release builds keep Java's limit exactly.
/// The work, in action checks (one per member action and one per rule application), that a decompile may do for each
/// second of its timeout. The timeout of Java's `DecompInterface` limits a native process, so a decompile that stock
/// cannot finish in the time (`sqlite3VdbeExec` of `sqlite-O2.exe` in Decompiler Switch Analysis, which the golden
/// records as `process: timeout`) must not finish here either, whatever the speed of this build and host: a wall clock
/// alone lets a debug build, whose limit is scaled up, recover a jump table that stock never saw. A release build
/// makes about 1.5 million checks a second; the function above needs 119 million (the 60 second limit allows 75
/// million), while the largest decompile of the ELF fixtures needs under half of that.
const WORK_PER_SECOND: u64 = 1_250_000;

const DEFAULT_TIMEOUT_SCALE: u32 = if cfg!(debug_assertions) { 3 } else { 1 };

/// Name of the environment variable that replaces [`DEFAULT_TIMEOUT_SCALE`] (a positive integer, read once). A test
/// of a program whose biggest function decompiles in tens of seconds in a release build (`sqlite3VdbeExec` of the
/// SQLite fixture, 29 s) needs more than three times the limit in a debug build, which is about nine times slower.
pub const TIMEOUT_SCALE_ENV: &str = "GHIDRA_RS_DECOMPILE_TIMEOUT_SCALE";

/// The multiplier of every decompile timeout: [`TIMEOUT_SCALE_ENV`] when it holds a positive integer, else
/// [`DEFAULT_TIMEOUT_SCALE`].
fn timeout_scale() -> u32 {
    static SCALE: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *SCALE.get_or_init(|| {
        std::env::var(TIMEOUT_SCALE_ENV).ok().and_then(|v| v.trim().parse::<u32>().ok()).filter(|s| *s > 0).unwrap_or(DEFAULT_TIMEOUT_SCALE)
    })
}

/// Name of the environment variable that turns the wall clock off (read once): when it is `1`, only the work limit
/// ([`WORK_PER_SECOND`] checks for each second of the timeout) and the monitor's cancel stop a decompile. The work
/// limit counts action checks, so the analysis result no longer depends on how busy the machine is; tests that compare
/// with stock set it (see [`deterministic_decompile_limits`]). Unset, or any other value, keeps the wall clock.
pub const WORK_LIMIT_ONLY_ENV: &str = "GHIDRA_RS_DECOMPILE_WORK_LIMIT_ONLY";

/// Whether a value of [`WORK_LIMIT_ONLY_ENV`] asks for the work limit alone: exactly `1` (surrounding blanks allowed).
fn parse_work_limit_only(value: Option<&str>) -> bool {
    value.is_some_and(|v| v.trim() == "1")
}

/// Set by [`deterministic_decompile_limits`]; separate from the environment variable so that a decompile that ran
/// earlier in the process (and so already read the variable) cannot leave later calls on the wall clock.
static FORCED_WORK_LIMIT_ONLY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether the wall clock is off for this process: [`deterministic_decompile_limits`] was called, or
/// [`WORK_LIMIT_ONLY_ENV`] (read once) is `1`.
fn work_limit_only() -> bool {
    static ONLY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    FORCED_WORK_LIMIT_ONLY.load(std::sync::atomic::Ordering::Relaxed)
        || *ONLY.get_or_init(|| parse_work_limit_only(std::env::var(WORK_LIMIT_ONLY_ENV).ok().as_deref()))
}

/// Makes every later decompile of this process stop on the work limit alone, as [`WORK_LIMIT_ONLY_ENV`]`=1` does.
/// Call it first in a test that compares analysis or decompiler output with stock, before any decompile, so a loaded
/// machine cannot make the wall clock fire before the work limit does. Cheap and idempotent.
pub fn deterministic_decompile_limits() {
    FORCED_WORK_LIMIT_ONLY.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// What stops a decompile besides the monitor: a wall-clock limit and a work limit, each absent when the timeout is
/// zero (and the wall clock also when [`WORK_LIMIT_ONLY_ENV`] is on).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DecompileLimits {
    wall: Option<Duration>,
    work: Option<u64>,
}

impl DecompileLimits {
    /// The limits of a decompile with `timeout_secs` seconds, the wall clock scaled by `scale`.
    fn new(timeout_secs: i32, scale: u32, work_only: bool) -> Self {
        let timed = timeout_secs > 0;
        DecompileLimits {
            wall: (timed && !work_only).then(|| Duration::from_secs(timeout_secs as u64) * scale),
            work: timed.then(|| timeout_secs as u64 * WORK_PER_SECOND),
        }
    }

    /// Whether the wall clock has run out after `elapsed`.
    fn wall_expired(&self, elapsed: Duration) -> bool {
        self.wall.is_some_and(|l| elapsed >= l)
    }
}

use crate::app::decompiler::decompile_options::DecompileOptions;
use crate::app::plugin::core::string::variadic::format_string_parser::{fabricated_typedef_base, FormatTypeSizes};
use crate::app::decompiler::call_overrides::{get_first_var_arg, read_overrides};
use crate::app::decompiler::decompile_results::{
    CallOpInput, DecompileResults, DecompileStatus, GlobalSymbolUse, HighFunctionResults, PcodeCallOp, RecoveredPrototype,
    RecoveredVariable, VariableStorage,
};
use crate::decompiler::core::action::ActionError;
use crate::decompiler::core::actions::{run_root_until, standard_database};
use crate::decompiler::core::address::{Address as CoreAddress, BitRange};
use crate::decompiler::core::arch::{Architecture, ProgramDbDecompilerProgram};
use crate::decompiler::core::database::{Database, FuncId, GhidraEnv, SymbolKind};
use crate::decompiler::core::comment::{comment_type, CommentDatabase};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::flow::{FlowCallee, FlowFunctions};
use crate::decompiler::core::fspec::{piece_flags, FuncProto, ParameterPieces, PrototypePieces, ProtoEnvMut};
use crate::decompiler::opcodes::op_code::OpCode;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::jumptable::NO_LABEL;
use crate::app::decompiler::clang_markup::ClangMarkup;
use crate::app::decompiler::clang_token_group::ClangTokenGroup;
use crate::app::decompiler::decompiled_function::DecompiledFunction;
use crate::app::decompiler::markup_refs::MarkupRefs;
use crate::app::decompiler::pretty_printer::PrettyPrinter;
use crate::decompiler::core::print::PrintC;
use crate::program::model::pcode::PackedDecode;
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::types::{
    BuiltinKind, DatatypeKind, Metatype, ProgramDataOrganization, TypeBitField, TypeDesc, TypeEnvironment, TypeFactory, TypeId,
};
use crate::program::database::function::{CommittedStorage, StorageVarnode, StoredSignature};
use crate::program::database::ProgramDB;
use crate::program::model::lang::compiler_spec::CompilerSpec;
use crate::program::model::lang::prototype_model::UNKNOWN_EXTRAPOP;
use crate::program::model::listing::function::{INVALID_STACK_DEPTH_CHANGE, UNKNOWN_STACK_DEPTH_CHANGE};
use crate::program::model::address::{Address, AddressSpace};
use crate::program::model::data::function_definition_value::{
    CompositeValue, FunctionDefinitionValue, NamedTypeDefinition, NamedTypeKind, SignatureDataType,
    UNKNOWN_CALLING_CONVENTION,
};
use crate::program::model::data::named_type_store::{CategorizedTypes, NamedTypeStore};
use crate::program::model::pcode::jump_table::LoadTable;
use crate::program::model::pcode::JumpTable;
use crate::program::model::symbol::{IllegalCharCppTransformer, NameTransformer, SourceType};
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

/// The simplification styles of the core: the roots of the action database that Java's
/// `setSimplificationStyle` accepts (`decompile`, `normalize`, `firstpass`, `register`, `paramid`,
/// `jumptable`).
pub const SIMPLIFICATION_STYLES: [&str; 6] = ["decompile", "normalize", "firstpass", "register", "paramid", "jumptable"];

/// The entry in the jump-table recovery of an `UndefinedFunction`: Java names it with the
/// address.
fn undefined_function_name(entry: &Address) -> String {
    format!("UndefinedFunction_{:08x}", entry.offset() as u64)
}

/// The in-process decompiler over one open program (`DecompInterface`).
pub struct DecompInterface<'p> {
    program: Option<&'p ProgramDB>,
    wrapper: Option<ProgramDbDecompilerProgram<'p>>,
    options: DecompileOptions,
    style: String,
    jump_loads: bool,
    print_c_code: bool,
    send_syntax_tree: bool,
    last_message: Option<String>,
    /// The float extension joins of the decompiler session: the process behind a Java `DecompInterface` keeps its
    /// architecture, and so the joins its functions made, from one function to the next, until the program is
    /// closed. The goldens of stock Ghidra are made that way, so the variables in a float extension join (the
    /// `float` and `double` use of `ST0` on x86) are numbered in the order that the session met the joins.
    joins: Mutex<Option<crate::decompiler::core::JoinState>>,
    /// The names of the function definitions that the types of the program's defined data name (a function pointer's
    /// target, also inside a structure or an array), found on the first function decompiled after a program was
    /// opened. `TypeFactoryGhidra.findById` has Java describe such a type with its `<prototype>` whenever the
    /// decompiler meets it in a data symbol; the data symbols of a function are not known beforehand, so each
    /// run gives the type factory the prototypes of all of them.
    code_definitions: Mutex<Option<Arc<Vec<String>>>>,
}

impl Default for DecompInterface<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'p> DecompInterface<'p> {
    /// An interface with no program open, with the default options and the `decompile` style.
    pub fn new() -> Self {
        DecompInterface {
            program: None,
            wrapper: None,
            options: DecompileOptions::new(),
            style: "decompile".to_string(),
            jump_loads: false,
            print_c_code: false,
            send_syntax_tree: true,
            last_message: None,
            joins: Mutex::new(None),
            code_definitions: Mutex::new(None),
        }
    }

    /// `openProgram`: prepare to decompile functions of `program`. False, with
    /// [`get_last_message`](Self::get_last_message) saying why, if the program's language cannot be
    /// given to the decompiler.
    pub fn open_program(&mut self, program: &'p ProgramDB) -> bool {
        self.close_program();
        match ProgramDbDecompilerProgram::new(program) {
            Ok(w) => {
                self.program = Some(program);
                self.wrapper = Some(w);
                self.last_message = None;
                true
            }
            Err(e) => {
                self.last_message = Some(e.to_string());
                false
            }
        }
    }

    /// `closeProgram`.
    pub fn close_program(&mut self) {
        self.program = None;
        self.wrapper = None;
        *self.joins.get_mut().unwrap_or_else(|e| e.into_inner()) = None;
        *self.code_definitions.get_mut().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// `getProgram`.
    pub fn get_program(&self) -> Option<&'p ProgramDB> {
        self.program
    }

    /// `dispose`: close the program. The interface can be reused with another `open_program`.
    pub fn dispose(&mut self) {
        self.close_program();
    }

    /// `getLastMessage`: why the last `open_program` or `set_*` failed.
    pub fn get_last_message(&self) -> Option<&str> {
        self.last_message.as_deref()
    }

    /// `getSimplificationStyle`.
    pub fn get_simplification_style(&self) -> &str {
        &self.style
    }

    /// `setSimplificationStyle`: choose the root action, one of [`SIMPLIFICATION_STYLES`]. False,
    /// with the message set, for any other name.
    pub fn set_simplification_style(&mut self, style: &str) -> bool {
        if SIMPLIFICATION_STYLES.contains(&style) {
            self.style = style.to_string();
            self.last_message = None;
            true
        } else {
            self.last_message = Some(format!("Unknown simplification style: {style}"));
            false
        }
    }

    /// `toggleJumpLoads`: record the structure of the jump tables (their load tables) while
    /// recovering them, so that [`JumpTable::get_load_tables`] is filled.
    pub fn toggle_jump_loads(&mut self, val: bool) -> bool {
        self.jump_loads = val;
        true
    }

    /// `toggleCCode`: print the function as C after a decompile with the `decompile` style, for
    /// [`DecompileResults::get_c_code`]. Java's interface prints by default; here it is off until
    /// asked for, because the analyzers only read the recovered facts and printing costs time and
    /// is one more way for a decompile to fail.
    pub fn toggle_c_code(&mut self, val: bool) -> bool {
        self.print_c_code = val;
        true
    }

    /// `toggleSyntaxTree`: whether the results carry the syntax tree and its high-level variables
    /// (`<ast>` and `<highlist>` of the core's output; on by default). With it off the symbols of
    /// the results have no `HighVariable`, so nothing that looks at a symbol's variable, such as
    /// `DecompilerParameterIdCmd.hasInconsistentResults`, finds anything.
    pub fn toggle_syntax_tree(&mut self, val: bool) -> bool {
        self.send_syntax_tree = val;
        true
    }

    /// `setOptions`.
    pub fn set_options(&mut self, options: DecompileOptions) -> bool {
        self.options = options;
        true
    }

    /// `getOptions`.
    pub fn get_options(&self) -> &DecompileOptions {
        &self.options
    }

    /// `decompileFunction`, for the function that starts at `entry`, or for an
    /// `UndefinedFunction` when the program has none there. `timeout_secs` of zero or less means
    /// no limit; at the limit the actions stop (the in-process stand-in for Java killing the decompiler
    /// process) and the decompile is reported as timed out with no results. The monitor is checked before
    /// the decompile starts, at every check of the actions while it runs (a cancel from another thread stops the
    /// run, as Java's cancel kills the decompiler process) and after it ends.
    pub fn decompile_function_at(
        &self,
        entry: &Address,
        timeout_secs: i32,
        monitor: &dyn TaskMonitor,
    ) -> DecompileResults {
        let (Some(program), Some(wrapper)) = (self.program, self.wrapper.as_ref()) else {
            return DecompileResults::failed(
                DecompileStatus::FailedToStart,
                Some(entry.clone()),
                String::new(),
                false,
                "No program has been opened".to_string(),
            );
        };
        if monitor.is_cancelled() {
            return DecompileResults::failed(
                DecompileStatus::Cancelled,
                Some(entry.clone()),
                String::new(),
                false,
                "Decompile cancelled".to_string(),
            );
        }
        let started = Instant::now();
        // The Java side kills the decompiler process when the timeout runs out; the actions stop at the deadline
        let limits = DecompileLimits::new(timeout_secs, timeout_scale(), work_limit_only());
        let deadline = limits.wall.map(|l| started + l);
        let work_limit = limits.work;
        let facts = function_facts(program, entry);
        let undefined = facts.is_none();
        let name = facts.as_ref().map_or_else(|| undefined_function_name(entry), |f| f.name.clone());
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            self.run(program, wrapper, entry, &name, facts.as_ref(), deadline, work_limit, &|| monitor.is_cancelled())
        }));
        let fail = |message: String| {
            DecompileResults::failed(DecompileStatus::Failed, Some(entry.clone()), name.clone(), undefined, message)
        };
        let result = match outcome {
            Ok(Ok(done)) => Ok(done),
            Ok(Err(message)) => Err(message),
            Err(payload) => Err(format!(
                "Decompiler error: {}",
                payload
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
                    .unwrap_or_else(|| "panic".to_string())
            )),
        };
        if monitor.is_cancelled() {
            return DecompileResults::failed(
                DecompileStatus::Cancelled,
                Some(entry.clone()),
                name,
                undefined,
                "Decompile cancelled".to_string(),
            );
        }
        // the actions stop with `Cancelled` for the deadline, the work limit or the monitor; the monitor was handled above
        let ran_out_of_work = matches!(&result, Err(m) if *m == ActionError::Cancelled.to_string());
        if ran_out_of_work || limits.wall_expired(started.elapsed()) {
            return DecompileResults::failed(
                DecompileStatus::TimedOut,
                Some(entry.clone()),
                name,
                undefined,
                "Decompile timeout".to_string(),
            );
        }
        match result {
            Ok((high, message, c_code)) => {
                let results = DecompileResults::completed(entry.clone(), name, undefined, high, message);
                match c_code {
                    Some((printed, markup)) => results.with_c_code(printed, markup),
                    None => results,
                }
            }
            Err(message) => fail(message),
        }
    }

    /// Build the decompiler's world and run the root over one function.
    fn run(
        &self,
        program: &ProgramDB,
        wrapper: &ProgramDbDecompilerProgram<'p>,
        entry: &Address,
        name: &str,
        facts: Option<&FunctionFacts>,
        deadline: Option<Instant>,
        work_limit: Option<u64>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<RunOutput, String> {
        let low = |e: CoreError| e.to_string();
        wrapper.set_function_entry(entry); // `DecompileCallback.setFunction`
        let addr = wrapper
            .to_address(entry)
            .ok_or_else(|| format!("The decompiler has no address space for {}", entry.space().name()))?;
        let mut arch = Architecture::from_program(wrapper).map_err(low)?;
        if let Some(joins) = self.joins.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            arch.spaces_mut().restore_join_state(joins);
        }
        arch.set_readonly_propagate(self.options.read_only);
        arch.set_max_jumptable_size(self.options.max_jump_table_entries);
        // `maxinstruction`: flow reads the architecture's limit (`glb->max_instructions`)
        arch.set_max_instructions(self.options.max_instructions());
        arch.set_nan_ignore_all(self.options.nan_ignore == crate::app::decompiler::decompile_options::NanIgnore::All);
        arch.set_split_datatype_config(self.options.split_config());
        // `protoeval`: `default` is the default model itself, not the compiler specification's
        // `<eval_current_prototype>` merge of models
        if let Some(model) = self.options.proto_eval_model() {
            crate::decompiler::core::arch::OptionDatabase::set(&mut arch, None, "protoeval", model, "", "").map_err(low)?;
        }
        // `TypeFactoryGhidra`: the core types are the ones the program's Java side names, from its
        // data organization, not the standalone `int4` / `xunknown8` list
        let org = ProgramTypes {
            org: wrapper.data_organization().map_err(low)?,
            named: program.named_type_definitions(),
            data_types: program.program_data_types(),
            building: Arc::default(),
            protos: Arc::default(),
        };
        let mut types = TypeFactory::new(TypeEnvironment::from_spaces(arch.spaces()).map_err(low)?);
        // `decodeDataOrganization`: the alignments of the primitives are the data organization's `<size_alignment_map>`
        // (a 16 byte integer is aligned to 16 bytes on AArch64, so it takes an even pair of registers), the default
        // map only when it lists none
        if !org.size_alignment.is_empty() {
            types.set_size_alignment_entries(&org.size_alignment).map_err(low)?;
        }
        types.setup_sizes();
        types.setup_program_core_types(&org.org).map_err(low)?;

        // The global scope is the program's: ScopeGhidra over the whole of the global ranges
        let mut db = Database::new(false);
        let glb = db.new_program_scope().map_err(low)?;
        // `Architecture::init` ends with `fillinReadOnlyFromLoader`: the read-only ranges of the
        // loader and of the compiler specification's `<readonly>` go into the property database
        arch.fill_in_read_only_from_loader(&mut db);
        arch.fill_in_volatile(&mut db);
        for r in arch.global_ranges().iter() {
            db.add_range(glb, r.space, r.first, r.last);
        }
        db.set_current_function(glb, Some(addr)).map_err(low)?;
        let symbol = if facts.is_some() {
            let mut genv = GhidraEnv { program: wrapper, spaces: arch.spaces(), types: &mut types };
            db.ghidra_query_function(&mut genv, glb, &addr).map_err(low)?
        } else {
            None
        };
        let size = symbol
            .and_then(|s| match *db.symbol(s).kind() {
                SymbolKind::Function { consume_size, .. } => Some(consume_size),
                _ => None,
            })
            .unwrap_or(0);

        let funcs = Arc::new(ProgramFunctions::new(program, wrapper, &arch, org.clone())?);
        let mut adb = standard_database(&arch, funcs, self.options.flow_options(self.jump_loads)).map_err(|e| e.to_string())?;
        self.apply_group_options(&mut adb);

        let mut env = ProtoEnvMut::new(&mut arch, &mut db, &mut types);
        for name in self.code_definition_names(program, wrapper).iter() {
            if let Some(NamedTypeDefinition::FunctionDefinition(def)) = org.named.get_or_by_name("", name) {
                function_definition_code(def, &mut env, &org).map_err(low)?;
            }
        }
        // `FunctionSymbol::getFunction`: the function's scope hangs from the scope of its symbol (the
        // namespace of a method), which the printer resolves names against
        let function_scope = symbol.map_or(glb, |s| env.db.symbol(s).scope());
        let mut fd = Funcdata::new(FuncId::default(), name, name, function_scope, addr, symbol, size, &mut env).map_err(low)?;
        if let Some(facts) = facts {
            apply_facts(fd.func_proto_mut(), facts, &mut env, &org).map_err(low)?;
            install_local_variables(&fd, facts, &mut env, &org).map_err(low)?;
            isolate_locked_parameters(&fd, &mut env);
            install_call_overrides(program, wrapper, entry, &mut fd, &mut env, &org).map_err(low)?;
            // `Funcdata::decode` ends with `localmap->resetLocalWindow()`, after `<prototype>` has set the
            // function's model: the scope's mapped window is that of the program's calling convention, not
            // of the default model the shell was built with
            fd.reset_local_window(&mut env).map_err(low)?;
        }
        let report = run_root_until(&mut adb, &self.style, &mut fd, &mut env, deadline, work_limit, Some(cancelled)).map_err(|e| e.to_string())?;
        let c_code = if self.print_c_code && self.style == "decompile" {
            Some(print_c(&mut fd, &mut env, wrapper, &addr).map_err(low)?)
        } else {
            None
        };
        let mut high = high_function_results(&mut fd, &mut env, wrapper, self.send_syntax_tree).map_err(low)?;
        if let Some(sig) = facts.and_then(|f| f.signature.as_ref()) {
            high.stored_hidden_return = stored_return_is_hidden(sig, &mut env, &org).map_err(low)?;
        }
        *self.joins.lock().unwrap_or_else(|e| e.into_inner()) = Some(env.arch.spaces().join_state());
        let mut messages: Vec<String> = report.messages;
        messages.extend(fd.warnings().iter().filter(|w| !w.header).map(|w| w.text.clone()));
        let message = if messages.is_empty() { None } else { Some(messages.join("\n")) };
        Ok((high, message, c_code))
    }

    /// The names of the function definitions that the data types of the program's defined data name (see the field).
    fn code_definition_names(&self, program: &ProgramDB, wrapper: &ProgramDbDecompilerProgram<'p>) -> Arc<Vec<String>> {
        let mut cached = self.code_definitions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(names) = &*cached {
            return names.clone();
        }
        fn collect(desc: &TypeDesc, names: &mut std::collections::BTreeSet<String>) {
            match desc {
                TypeDesc::Code { name: Some(n) } => {
                    names.insert(n.clone());
                }
                TypeDesc::Pointer { target, .. } | TypeDesc::Typedef { target, .. } => collect(target, names),
                TypeDesc::Array { element, .. } => collect(element, names),
                TypeDesc::Struct { fields, .. } | TypeDesc::Union { fields, .. } => {
                    for f in fields {
                        collect(&f.ty, names);
                    }
                }
                _ => {}
            }
        }
        let mut names = std::collections::BTreeSet::new();
        let mut seen = std::collections::HashSet::new();
        {
            let listing = program.get_listing_store();
            let listing = listing.read().unwrap_or_else(|e| e.into_inner());
            for d in listing.defined_data() {
                let dt = d.data_type();
                let length = d.length() as i32;
                if seen.insert((dt.get_name(), dt.get_category_path().get_path(), length)) {
                    if let Some(desc) = wrapper.describe_data_type(&**dt, length) {
                        collect(&desc, &mut names);
                    }
                }
            }
        }
        let names = Arc::new(names.into_iter().collect::<Vec<_>>());
        *cached = Some(names.clone());
        names
    }

    /// The options that switch groups of actions and rules of the current root
    /// (`<currentaction>` options).
    fn apply_group_options(&self, adb: &mut crate::decompiler::core::action::ActionDatabase) {
        let style = self.style.as_str();
        for (group, on) in [
            ("conditionalexe", self.options.predicate),
            ("unreachable", self.options.eliminate_unreachable),
            ("doubleprecis", self.options.simplify_double_precision),
        ] {
            if on {
                adb.add_to_group(style, group);
            } else {
                adb.remove_from_group(style, group);
            }
        }
    }
}

/// What one decompile produces: the recovered facts, the warnings, and the signature and C text
/// when C printing was on.
type RunOutput = (HighFunctionResults, Option<String>, Option<(DecompiledFunction, ClangTokenGroup)>);

/// Print the decompiled function as C: its signature and the whole function, and the markup of
/// the function decoded into tokens. The program's comments (pre and plate) are shown as C++ does
/// through `CommentDatabaseGhidra`.
fn print_c(
    fd: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    wrapper: &ProgramDbDecompilerProgram<'_>,
    entry: &CoreAddress,
) -> CoreResult<(DecompiledFunction, ClangTokenGroup)> {
    let mut printer = PrintC::new(&*env.arch, &*env.types);
    // the signature is printed by the core and cleaned there; the markup is cleaned again by the
    // `PrettyPrinter` below, which does nothing to a name that is already legal
    printer.lang.emit.set_name_transform(Some(|name| {
        NameTransformer::simplify(&IllegalCharCppTransformer, name).into_owned()
    }));
    let mut comments = CommentDatabase::new_program();
    let filter = (printer.lang.instr_comment_type | printer.lang.head_comment_type) & 0xf;
    // the function's own warnings (`Funcdata::warning` / `warningHeader`) are comments of the
    // architecture's comment database in C++: `/* WARNING: ... */` in the header or at the op.
    // They are added while the function is analysed, before the printer's first query makes the
    // program's comments (`CommentDatabaseGhidra::fillCache`) join them, so a warning sorts ahead
    // of the function's own plate comment
    for w in fd.warnings() {
        let tp = if w.header { comment_type::WARNINGHEADER } else { comment_type::WARNING };
        comments.add_comment_no_duplicate(tp, *entry, w.addr, &w.text);
    }
    comments.fill_cache(wrapper, entry, filter)?;
    printer.set_comments(comments);
    let mut cx = fd.op_context(env);
    let signature = printer.function_signature(&mut cx)?;
    let markup = printer.doc_function_markup(&mut cx)?;
    let refs = MarkupRefs::read(fd, env, wrapper);
    let decoder = PackedDecode::new(wrapper.address_factory(), markup);
    let tree = ClangMarkup::build_clang_tree(&decoder, &refs)
        .map_err(|e| CoreError::low(format!("the decompiler's markup could not be read: {e}")))?;
    // `getDecompiledFunction` prints the markup tree through `PrettyPrinter` with an
    // `IllegalCharCppTransformer`. Its text starts with the line break of the function header and ends
    // with a blank line; the C here has never had the first and ends with one line break.
    let printed = PrettyPrinter::without_function(&tree, Some(Box::new(IllegalCharCppTransformer))).print();
    let c = format!("{}\n", printed.c().replace("\r\n", "\n").trim_matches('\n'));
    Ok((DecompiledFunction::new(signature, c), tree))
}

// ---- the program's view of a function ------------------------------------------------------

/// What the program says of one function that the decompiler is told (`FunctionPrototype
/// .grabFromFunction`).
#[derive(Clone, Debug)]
pub(crate) struct FunctionFacts {
    pub(crate) name: String,
    pub(crate) no_return: bool,
    /// The call-fixup of the compiler spec that replaces calls to the function (`Function.getCallFixup`).
    pub(crate) call_fixup: Option<String>,
    pub(crate) inline: bool,
    pub(crate) convention: Option<String>,
    pub(crate) signature: Option<StoredSignature>,
    /// The signature's source is not `DEFAULT`: the types are locked.
    pub(crate) signature_set: bool,
    /// The local variables of the function (`Function.getLocalVariables`): those of the stack frame,
    /// then those stored in registers.
    pub(crate) locals: Vec<LocalFact>,
    /// The storage the signature was committed with (a function whose storage is custom has it
    /// different from the calling convention's).
    pub(crate) storage: Option<CommittedStorage>,
    /// The stack the callee pops after a call, as `FunctionPrototype.grabFromFunction` sends it
    /// (`extrapop`): its purge and the model's stack shift when the purge is known, else the
    /// calling convention's own.
    pub(crate) extra_pop: i32,
}

/// Where a local variable is stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LocalStorage {
    /// In the stack frame, at this stack offset.
    Stack(i32),
    /// In another address space (a register): its name and the offset in it, and the offset from
    /// the function's entry from which the variable lives there (`Variable.getFirstUseOffset`).
    Space { space: String, offset: u64, first_use_offset: i32 },
}

/// A local variable of the function as `LocalSymbolMap.grabFromFunction` sends it: named
/// (name-locked, whatever the name), and type-locked when its data type is not `undefined`.
#[derive(Clone, Debug)]
pub(crate) struct LocalFact {
    /// The variable's name (a default `local_<hex>` name too).
    pub(crate) name: String,
    /// The variable's storage.
    pub(crate) storage: LocalStorage,
    /// The size in bytes.
    pub(crate) length: i32,
    /// The data type's name, `None` for `undefined`.
    pub(crate) data_type: Option<String>,
}

/// The function that starts at `entry` in the program's function manager.
pub(crate) fn function_facts(program: &ProgramDB, entry: &Address) -> Option<FunctionFacts> {
    // read before the function store is held: `function_name_at` takes its lock too, and a thread that asks
    // for a read lock it already holds waits behind a writer that is queued, as a committing worker of the
    // parallel parameter-ID analysis is
    let function_name = program.function_name_at(entry).unwrap_or_default();
    let store = program.get_function_store();
    let store = store.read().unwrap_or_else(|p| p.into_inner());
    let rec = store.function_at(entry)?;
    let id = rec.id();
    let convention = store.calling_convention_of(id).map(str::to_string);
    // the `this` auto-parameter of a method is a parameter of the prototype the decompiler is given
    let (this, this_class) = {
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
        (store.this_parameter(id, &symbols), store.this_class(id, &symbols))
    };
    let mut signature = store.signature(id).cloned();
    if let Some(mut this) = this {
        // `FunctionDB.getParameters` makes the structure of the class (`findOrCreateClassStruct`):
        // the parameter points at the structure of the class as the store holds it
        if let (Some((parent_namespace, class_name)), SignatureDataType::Pointer { target: Some(target), .. }) =
            (this_class, &mut this.data_type)
        {
            if let (Some(found), SignatureDataType::Named { category, .. }) =
                (program.find_or_create_class_structure(&parent_namespace, &class_name), &mut **target)
            {
                *category = found;
            }
        }
        if let Some(signature) = signature.as_mut() {
            signature.parameters.insert(0, this);
        }
    }
    let extra_pop = {
        let spec = program.basic_compiler_spec();
        let model = spec.as_ref().and_then(|spec| {
            convention
                .as_deref()
                .and_then(|name| spec.get_calling_convention(name))
                .or_else(|| spec.get_default_calling_convention())
        });
        let purge = store.stack_purge_size(id).unwrap_or(UNKNOWN_STACK_DEPTH_CHANGE);
        match model {
            Some(model) if purge != UNKNOWN_STACK_DEPTH_CHANGE && purge != INVALID_STACK_DEPTH_CHANGE => purge + model.get_stackshift(),
            Some(model) => model.get_extrapop(),
            None => UNKNOWN_EXTRAPOP,
        }
    };
    let frame = rec.frame();
    let geometry = program.frame_geometry(convention.as_deref());
    let frame_data_type = |t: &crate::program::database::function::FrameDataType| match t {
        crate::program::database::function::FrameDataType::Undefined => None,
        crate::program::database::function::FrameDataType::Defined(name) => Some(name.clone()),
    };
    let locals = frame
        .variables()
        .iter()
        .filter(|v| !v.is_parameter())
        .map(|v| LocalFact {
            name: frame.variable_name(v, &geometry),
            storage: LocalStorage::Stack(v.offset()),
            length: v.length(),
            data_type: frame_data_type(v.data_type()),
        })
        .chain(store.storage_locals(id).iter().map(|v| LocalFact {
            name: v.name.clone(),
            storage: LocalStorage::Space {
                space: v.storage.space.clone(),
                offset: v.storage.offset,
                first_use_offset: v.first_use_offset,
            },
            length: v.storage.size as i32,
            data_type: frame_data_type(&v.data_type),
        }))
        .collect();
    Some(FunctionFacts {
        name: function_name,
        no_return: store.has_no_return(id),
        call_fixup: store.call_fixup(id).map(str::to_string),
        inline: rec.is_inline(),
        convention,
        signature,
        signature_set: store.signature_source(id) != SourceType::Default,
        locals,
        storage: store.committed_storage(id).cloned(),
        extra_pop,
    })
}

/// Give a prototype what the program knows of its function: no-return and inline flags, the
/// calling convention (locked when named), and, when a signature has been applied, its types
/// with the locks `FunctionPrototype` sets.
///
/// A signature with a type the decompiler cannot be given (a structure, union, enum or typedef
/// *by value*: the program model keeps those by name only, with no size or body) is left
/// unapplied: the prototype keeps the model and is recovered from the data-flow. Built-in types
/// (`long`, `ulong`, `short`, ... by the program's data organization), pointers and arrays are
/// all applied; see `resolve_type`.
pub(crate) fn apply_facts(
    proto: &mut FuncProto,
    facts: &FunctionFacts,
    env: &mut FuncEnvMut<'_, '_>,
    org: &ProgramTypes,
) -> CoreResult<()> {
    apply_facts_to_proto(proto, facts, env, org)?;
    // `FunctionPrototype.encodePrototype` sends `extrapop` and `FuncProto::decode` keeps it over
    // the model's (`updateAllTypes` above resets it to the model's)
    if facts.extra_pop != UNKNOWN_EXTRAPOP {
        proto.set_extra_pop(facts.extra_pop);
    }
    Ok(())
}

fn apply_facts_to_proto(
    proto: &mut FuncProto,
    facts: &FunctionFacts,
    env: &mut FuncEnvMut<'_, '_>,
    org: &ProgramTypes,
) -> CoreResult<()> {
    proto.set_no_return(facts.no_return);
    proto.set_inline(facts.inline);
    // `<inject>name</inject>` of the prototype: calls to the function are replaced by the call-fixup's
    // p-code (and the prototype is in-lined, as `FuncProto::decode` does)
    if let Some(name) = facts.call_fixup.as_deref() {
        let id = env
            .arch
            .inject_library()
            .payload_id(crate::decompiler::core::inject::InjectKind::CallFixup, name)
            .ok_or_else(|| CoreError::low(format!("Unknown injection: {name}")))?;
        proto.set_inject_id(id);
    }
    let named = facts
        .convention
        .as_deref()
        .filter(|n| *n != UNKNOWN_CALLING_CONVENTION)
        .and_then(|n| env.arch.model_by_name(n));
    let signature = facts.signature.as_ref().filter(|_| facts.signature_set);
    if named.is_none() && signature.is_none() {
        return Ok(());
    }
    // `FuncProto::decode` of `model="unknown"` (the name `getCallingConventionName` gives a function
    // whose convention was never set) makes an `UnknownProtoModel`: it behaves as the default model
    // but `isModelUnknown`, which `ActionPrototypeWarnings` reports for a locked prototype
    let model = match named {
        Some(model) => model,
        None if facts.convention.as_deref().map_or(true, |n| n == UNKNOWN_CALLING_CONVENTION) => {
            match env.arch.model_by_name(UNKNOWN_CALLING_CONVENTION) {
                Some(model) => model,
                None => env.arch.create_unknown_model(UNKNOWN_CALLING_CONVENTION)?,
            }
        }
        None => env.arch.default_model().ok_or_else(|| CoreError::low("Architecture has no default prototype"))?,
    };
    if proto.store().is_none() {
        let void = env.types.get_type_void()?;
        proto.set_internal(model, void, env.arch);
    }
    proto.set_model(Some(model), env.arch);
    if named.is_some() {
        proto.set_model_lock(true);
    }
    let Some(sig) = signature else { return Ok(()) };

    // `ParamListStandard.assignAddress` assigns no storage to a zero-length structure or union, to
    // `DataType.DEFAULT` or to a typedef of it (what a demangled type the program does not know
    // is), and `assignMap` then leaves every later parameter unassigned. A function whose return
    // storage is unassigned is sent with an unlocked `void` output
    // (`FunctionPrototype.grabFromFunction`), and one whose parameter storage is invalid has only
    // the parameters before it sent, with their types unlocked (`LocalSymbolMap.grabFromFunction`:
    // "Can only send down a partial prototype").
    let output_assigned = !has_no_storage(&sig.return_type, &org.named);
    let out = match &sig.return_type {
        _ if !output_assigned => Some(env.types.get_type_void()?),
        SignatureDataType::Default => Some(env.types.get_type_void()?),
        t => resolve_type(t, env, org)?,
    };
    let mut intypes = Vec::with_capacity(sig.parameters.len());
    let mut inputs_assigned = true;
    for p in &sig.parameters {
        if has_no_storage(&p.data_type, &org.named) {
            inputs_assigned = false;
            break;
        }
        match resolve_type(&p.data_type, env, org)? {
            Some(t) => intypes.push(t),
            None => return Ok(()),
        }
    }
    let Some(outtype) = out else { return Ok(()) };
    let innames = sig.parameters.iter().take(intypes.len()).map(|p| p.name.clone()).collect();
    let pieces = PrototypePieces {
        model: Some(model),
        name: String::new(),
        outtype,
        intypes,
        innames,
        first_var_arg_slot: if sig.has_var_args { sig.parameters.len() as i32 } else { -1 },
    };
    // a function committed with custom storage (what the decompiler's own recovery stores for a `float10` in `ST0`)
    // is sent with the stored locations, so its floats are measured by length; one whose signature was applied
    // from outside (a PDB) has the model assign the types as the data type manager has them, a 16-byte `float10`
    // going through the hidden return pointer
    let unpad_floats = facts.storage.as_ref().is_some_and(|s| s.custom);
    update_all_types_by_length(proto, &pieces, env, unpad_floats)?;
    // the function's `__return_storage_ptr__` auto-parameter names its hidden return pointer
    proto.rename_hidden_return("__return_storage_ptr__", env)?;
    // the client merges the pieces the model joined (`ParameterPieces.mergeSequence`): `s0:4,s1:4,s2:2`
    // of a 10-byte float is `q0:10` to the decompiler
    proto.merge_joins_as_client(env)?;
    // a parameter whose data-type is a typedef (of a float) is sent to the decompiler without the
    // float extension the model gave it (`MappedEntry.encode`)
    proto.unjoin_float_extensions(
        &|i| sig.parameters.get(i).is_some_and(|p| matches!(p.data_type, SignatureDataType::Named { kind: NamedTypeKind::Typedef, .. })),
        env,
    )?;
    if inputs_assigned {
        if let Some(storage) = facts.storage.as_ref() {
            if sig.has_var_args {
                // the storage of a variadic function is the model's (the fixed parameters are named by position), but
                // the function still has custom variable storage, which `FunctionPrototype.encodePrototype` sends
                if storage.custom {
                    proto.mark_custom_storage();
                }
            } else {
                apply_committed_storage(proto, storage, &sig.parameters, env)?;
            }
        }
        proto.set_input_lock(true, env);
        // `FunctionPrototype.encodePrototype` sends a parameter with a name as name-locked
        proto.set_input_name_locks(env);
    } else {
        // `LocalSymbolMap.grabFromFunction`: a partial prototype sends the parameters before the
        // one with invalid storage with their types unlocked, and still name-locked when the name is
        // user-defined (the `this` of a method keeps its name)
        proto.set_input_name_locks_where(env, |i| {
            sig.parameters.get(i).is_some_and(|p| !p.name.starts_with("param_") && !p.name.starts_with("local_"))
        });
    }
    if output_assigned && !matches!(sig.return_type, SignatureDataType::Default) {
        proto.set_output_lock(true, env);
    }
    Ok(())
}

/// Does `ParamListStandard.assignAddress` give a parameter or return value of this type no
/// storage: the default data type, a typedef whose base type is the default data type, or a
/// structure or union of zero length (what a demangled class the program has no definition of
/// is)?
fn has_no_storage(sig: &SignatureDataType, named: &NamedTypeStore) -> bool {
    let mut current = sig;
    for _ in 0..32 {
        match current {
            SignatureDataType::Default => return true,
            SignatureDataType::Named { kind: NamedTypeKind::Typedef, category, name } => match named.get_or_by_name(category, name) {
                Some(NamedTypeDefinition::Typedef { target, .. }) => current = target,
                _ => return false,
            },
            // the bare name of a composite (how a recovered prototype is committed back) is that composite
            SignatureDataType::BuiltIn(name) => {
                return matches!(
                    named.get_by_name(name),
                    Some(NamedTypeDefinition::Structure(v) | NamedTypeDefinition::Union(v)) if v.length == 0
                );
            }
            SignatureDataType::Named { kind: NamedTypeKind::Structure | NamedTypeKind::Union, category, name } => {
                return matches!(
                    named.get_or_by_name(category, name),
                    Some(NamedTypeDefinition::Structure(v) | NamedTypeDefinition::Union(v)) if v.length == 0
                );
            }
            _ => return false,
        }
    }
    false
}

/// The address in the architecture's spaces of a stored storage varnode; `None` for a space the
/// architecture does not have.
fn storage_address(storage: &StorageVarnode, env: &FuncEnvMut<'_, '_>) -> Option<CoreAddress> {
    let space = env.arch.spaces().space_by_name(&storage.space)?;
    Some(CoreAddress::new(space, storage.offset))
}

/// A function whose program record carries storage the calling convention would not have assigned
/// to its signature is a *custom storage* function to `FunctionPrototype.grabFromFunction`
/// (`Function.hasCustomVariableStorage`): the decompiler is given the stored locations of the
/// parameters and of the return value instead of the model's. Here that is decided by comparing
/// the stored storage with what `update_all_types` just assigned.
fn apply_committed_storage(
    proto: &mut FuncProto,
    storage: &CommittedStorage,
    parameters: &[crate::program::model::data::function_definition_value::ParameterValue],
    env: &mut FuncEnvMut<'_, '_>,
) -> CoreResult<()> {
    let Some(inputs) = storage.inputs.iter().map(|s| storage_address(s, env)).collect::<Option<Vec<_>>>() else {
        return Ok(());
    };
    let output = match &storage.output {
        Some(s) => match storage_address(s, env) {
            Some(addr) => Some(addr),
            None => return Ok(()),
        },
        None => None,
    };
    // `MappedEntry.encode`: a float parameter whose storage is larger than its type (a SIMD register) is sent with
    // a logical size, unless its type is a typedef of a float (not an `AbstractFloatDataType`)
    let sizes: Vec<Option<u32>> = storage
        .inputs
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let typedef = parameters.get(i).is_some_and(|p| matches!(p.data_type, SignatureDataType::Named { kind: NamedTypeKind::Typedef, .. }));
            (!typedef).then_some(s.size)
        })
        .collect();
    proto.set_custom_storage_sized(output, &inputs, &sizes, env)?;
    if storage.custom {
        // `FunctionPrototype.encodePrototype` sends `custom` whenever the function has custom
        // variable storage, whether or not the model would have assigned the same locations
        proto.mark_custom_storage();
    }
    Ok(())
}

/// The function's local variables as the local scope has them after `HighFunction.encode`
/// (`LocalSymbolMap.grabFromFunction` and `ScopeLocal::decode`): each is a name-locked symbol at its
/// storage (a variable outside the stack is used only from `entry + firstUseOffset`: the symbol's
/// use-limit is that one address), type-locked when its data type is not `undefined`; the name-locked ones whose
/// type is not locked turn into name recommendations (`collectNameRecs`), which name a variable the
/// decompiler creates at that storage. A data type the decompiler cannot be given by name leaves
/// the symbol unlocked in type.
fn install_local_variables(
    fd: &Funcdata,
    facts: &FunctionFacts,
    env: &mut FuncEnvMut<'_, '_>,
    org: &ProgramTypes,
) -> CoreResult<()> {
    let (Some(scope), Some(stack)) = (fd.scope_local(), env.arch.stack_space()) else { return Ok(()) };
    if facts.locals.is_empty() {
        return Ok(());
    }
    let mask = env.arch.spaces().space(stack).wrap_offset(u64::MAX);
    for local in &facts.locals {
        let (addr, usepoint) = match &local.storage {
            LocalStorage::Stack(offset) => {
                (CoreAddress::new(stack, (*offset as i64 as u64) & mask), CoreAddress::invalid())
            }
            LocalStorage::Space { space, offset, first_use_offset } => {
                let Some(space) = env.arch.spaces().space_by_name(space) else { continue };
                // `dbFunction.getEntryPoint().addWrap(local.getFirstUseOffset())`
                let entry = fd.address();
                let code = env.arch.spaces().space(entry.space);
                let first_use = code.wrap_offset(entry.offset.wrapping_add(*first_use_offset as i64 as u64));
                (CoreAddress::new(space, *offset), CoreAddress::new(entry.space, first_use))
            }
        };
        let defined = match &local.data_type {
            Some(name) => resolve_type(&frame_signature_type(name, &org.named), env, org)?,
            None => None,
        };
        let ct = match defined {
            Some(t) if env.types.get(t).size() == local.length => t,
            _ => {
                if local.length > 8 {
                    let byte = env.types.get_base(1, Metatype::Unknown)?;
                    env.types.get_type_array(local.length, byte)?
                } else {
                    env.types.get_base(local.length, Metatype::Unknown)?
                }
            }
        };
        let type_locked = defined.is_some_and(|t| t == ct);
        let entry = env.db.add_symbol_at(scope, &local.name, ct, &addr, &usepoint, env.arch.spaces(), env.types)?;
        let sym = env.db.entry(entry).symbol();
        let lock = crate::decompiler::core::ir::varnode_flags::NAMELOCK
            | if type_locked { crate::decompiler::core::ir::varnode_flags::TYPELOCK } else { 0 };
        env.db.set_attribute(sym, lock, env.types);
        if type_locked {
            // `HighSymbol.isIsolated` is its type lock, sent as `merge="false"`
            env.db.symbols[sym].set_isolated(true, env.types);
        }
    }
    env.db.collect_name_recs(scope, env.types)?;
    Ok(())
}

/// What the program tells the decompiler about its data types: the data organization, and the
/// bodies of the named types its signatures only name (the program's data type store).
#[derive(Clone)]
pub(crate) struct ProgramTypes {
    org: ProgramDataOrganization,
    named: Arc<NamedTypeStore>,
    /// The named structures, unions, enums and typedefs of the data the program holds (what the
    /// data was resolved with into the program's data type manager, e.g. the loader's headers).
    data_types: Arc<CategorizedTypes<Arc<dyn crate::program::model::data::data_type::DataType>>>,
    /// The structures and unions whose fields are being described (a field may point back to the
    /// type that holds it).
    building: Arc<std::sync::Mutex<Vec<String>>>,
    /// The prototypes of the code data-types built so far in this run, which a code data-type
    /// names by [`ProtoId`](crate::decompiler::core::types::ProtoId) (its index): what
    /// `TypeCode::getPrototype` reads for a function pointer.
    protos: Arc<std::sync::Mutex<Vec<FuncProto>>>,
}

impl std::ops::Deref for ProgramTypes {
    type Target = ProgramDataOrganization;

    fn deref(&self) -> &ProgramDataOrganization {
        &self.org
    }
}

/// The type-locked parameter symbols are *isolated*: `HighSymbol.isIsolated` is its type lock and
/// `HighSymbol.encodeHeader` sends `merge="false"` for it (`Symbol::decodeHeader` sets `isolate`),
/// so `Merge::mergeTestAdjacent` never speculatively merges a variable with the parameter.
fn isolate_locked_parameters(fd: &Funcdata, env: &mut FuncEnvMut<'_, '_>) {
    let Some(scope) = fd.scope_local() else { return };
    let mut index = 0;
    while let Some(sym) = env.db.scope(scope).category_symbol(i32::from(crate::decompiler::core::database::category::FUNCTION_PARAMETER), index) {
        if env.db.symbol(sym).is_type_locked() {
            env.db.symbols[sym].set_isolated(true, env.types);
        }
        index += 1;
    }
}

/// The named type of the store that a path name (`/DWARF/string/pointer`, see [`SignatureDataType::path_name`])
/// is: its category, name and definition. A name can hold `/` (`operator/`), so the path is split at each `/`
/// from the right until the store has a type there.
fn named_by_path<'a>(path: &str, named: &'a NamedTypeStore) -> Option<(String, String, &'a NamedTypeDefinition)> {
    if !path.starts_with('/') {
        return None;
    }
    let mut end = path.len();
    while let Some(at) = path[..end].rfind('/') {
        let category = if at == 0 { "/" } else { &path[..at] };
        let name = &path[at + 1..];
        if let Some(definition) = named.get(category, name) {
            return Some((category.to_string(), name.to_string(), definition));
        }
        end = at;
    }
    None
}

/// The signature value of a stack variable's data-type name: a built-in, a pointer to one
/// (`char *`, `char * *`), an array of one (`int[5]`), or a named type of the program's data type store.
fn frame_signature_type(name: &str, named: &NamedTypeStore) -> SignatureDataType {
    // an array's name is its element's with the dimensions after it: `int[5]`, `char *[4]`, `int[3][4]`
    // (as `SignatureDataType::display_name` prints them: the innermost dimension first)
    if let (Some(open), true) = (name.find('['), name.ends_with(']')) {
        let dimensions: Option<Vec<i32>> = name[open..]
            .split('[')
            .skip(1)
            .map(|dimension| dimension.strip_suffix(']').and_then(|count| count.parse::<i32>().ok()))
            .collect();
        if let Some(dimensions) = dimensions {
            let element = frame_signature_type(name[..open].trim_end(), named);
            return dimensions.into_iter().fold(element, |element, count| SignatureDataType::Array { element: Box::new(element), count });
        }
    }
    match name.strip_suffix(" *") {
        Some(target) => {
            SignatureDataType::Pointer { target: Some(Box::new(frame_signature_type(target, named))), length: 0 }
        }
        None => match named_by_path(name, named).or_else(|| {
            // a name alone, or a path the store does not hold: the type of the name (the last part of a path)
            let bare = if name.starts_with('/') { name.rsplit('/').next().unwrap_or(name) } else { name };
            named.find_by_name(bare).map(|(category, definition)| (category.to_string(), bare.to_string(), definition))
        }) {
            // a name the program's data type store defines is that named type
            Some((category, name, definition)) => {
                let kind = match definition {
                    NamedTypeDefinition::Typedef { .. } => NamedTypeKind::Typedef,
                    NamedTypeDefinition::FunctionDefinition(_) => NamedTypeKind::FunctionDefinition,
                    NamedTypeDefinition::Structure(_) => NamedTypeKind::Structure,
                    NamedTypeDefinition::Union(_) => NamedTypeKind::Union,
                    NamedTypeDefinition::Enum { .. } => NamedTypeKind::Enum,
                };
                SignatureDataType::Named { kind, category, name }
            }
            None => SignatureDataType::BuiltIn(name.to_string()),
        },
    }
}

/// The decompiler's data-type for a type of a signature, as `PcodeDataTypeManager.encodeType` has
/// the decompiler build it: a built-in by its name and the data organization's size, a pointer
/// (`encodePointer`: no target is `undefined`, a function definition target is `code`), an array.
///
/// `None` for a type the decompiler cannot be given: a named structure, union, typedef, enum or
/// function definition *by value* (the program model keeps those by name only, so there is no
/// size or body to encode), a bad type, a built-in whose size depends on its use. A named
/// *pointee* is described to the decompiler as an incomplete type of that name, which prints
/// as the name.
fn resolve_type(
    sig: &SignatureDataType,
    env: &mut FuncEnvMut<'_, '_>,
    org: &ProgramTypes,
) -> CoreResult<Option<TypeId>> {
    Ok(match sig {
        SignatureDataType::Default => Some(env.types.get_program_builtin(&org.default_type())?),
        SignatureDataType::Bad => None,
        SignatureDataType::Named { kind: NamedTypeKind::Typedef, category, name } => match org.named.find_or_by_name(category, name) {
            // the program's data type store knows the typedef's target (`encodeTypedef`); the typedef
            // is the type of its category and name, as a database data type is by its own id
            Some((filed_under, NamedTypeDefinition::Typedef { target, .. })) => match resolve_type(target, env, org)? {
                Some(base) if env.types.get(base).name() == name => Some(base),
                Some(base) => {
                    let id = crate::decompiler::core::types::datatype::hash_data_type_path(filed_under, name);
                    Some(env.types.get_typedef(base, name, id, 0).unwrap_or(base))
                }
                None => None,
            },
            _ => None,
        },
        // a structure, union or enum the program's data type store defines (`encodeStructure`,
        // `encodeUnion`, `encodeEnum`)
        SignatureDataType::Named {
            kind: NamedTypeKind::Structure | NamedTypeKind::Union | NamedTypeKind::Enum,
            category,
            name,
        } => describe_composite(category, name, env, org)?,
        SignatureDataType::Named { .. } => None,
        SignatureDataType::BuiltIn(name) => match builtin_type(name, env, org)? {
            Some(t) => Some(t),
            None => match program_data_type("", name, env, org)? {
                Some(t) => Some(t),
                // a typedef the decompiler's own recovered prototype names (`PEXCEPTION_RECORD`,
                // committed back by Parameter ID as the bare name) that the program's data type
                // store defines: `encodeTypedef` describes it as that typedef
                None if matches!(org.named.get_by_name(name), Some(NamedTypeDefinition::Typedef { .. })) => resolve_type(
                    &SignatureDataType::Named { kind: NamedTypeKind::Typedef, category: String::new(), name: name.clone() },
                    env,
                    org,
                )?,
                // a structure, union or enum the decompiler's recovered prototype names the same way (a class
                // `basic_string<...>` a parameter points at, committed back as the bare name) that the store defines:
                // `findById` has Java describe it in full, so it is complete and not an incomplete name
                None if matches!(
                    org.named.get_by_name(name),
                    Some(NamedTypeDefinition::Structure(_) | NamedTypeDefinition::Union(_) | NamedTypeDefinition::Enum { .. })
                ) =>
                {
                    describe_composite("", name, env, org)?
                }
                None => None,
            },
        },
        SignatureDataType::Pointer { target, length } => {
            let pointee = match target {
                // `ptrto == null`: a pointer to `DefaultDataType`
                None => env.types.get_program_builtin(&org.default_type())?,
                Some(t) => match &**t {
                    // a pointer to a function definition points at the named code type
                    // (`encodeFunctionDefinition`)
                    SignatureDataType::Named { kind: NamedTypeKind::FunctionDefinition, category, name } => {
                        match org.named.get_or_by_name(category, name) {
                            Some(NamedTypeDefinition::FunctionDefinition(def)) => function_definition_code(def, env, org)?,
                            _ => env.types.get_type_code()?,
                        }
                    }
                    // a pointer to a typedef of a function definition: the typedef has the
                    // function definition's length of -1, which `encodePointer` replaces by
                    // `Undefined1DataType` (only a `FunctionDefinition` itself may have no size),
                    // so the pointer is to `undefined1`, named `pu...` and not after the typedef
                    SignatureDataType::Named { kind: NamedTypeKind::Typedef, category, name } if typedef_has_no_length(category, name, org) => {
                        match builtin_type("undefined1", env, org)? {
                            Some(p) => p,
                            None => env.types.get_program_builtin(&org.default_type())?,
                        }
                    }
                    SignatureDataType::Named { kind: NamedTypeKind::Typedef, category, name } => {
                        match resolve_type(t, env, org)? {
                            Some(p) => p,
                            None => incomplete_named(env, org, category, name)?,
                        }
                    }
                    SignatureDataType::Named { category, name, .. } => match describe_composite(category, name, env, org)? {
                        Some(p) => p,
                        None => incomplete_named(env, org, category, name)?,
                    },
                    t => match resolve_type(t, env, org)? {
                        Some(p) => p,
                        // a name the data organization does not know is a type of the program
                        // (`IMAGE_SECTION_HEADER`): described to the decompiler as an incomplete
                        // type of that name, which prints as the name
                        None => match t {
                            SignatureDataType::BuiltIn(name) if !name.is_empty() => incomplete_named(env, org, "", name)?,
                            // a pointer to a type the program cannot describe: an opaque byte
                            _ => env.types.get_program_builtin(&org.default_type())?,
                        },
                    },
                },
            };
            let size = if *length > 0 { *length } else { env.arch.pointer_size() as i32 };
            let ws = env.arch.spaces().space(env.arch.default_code_space()).word_size();
            Some(env.types.get_type_pointer(size, pointee, ws)?)
        }
        SignatureDataType::Array { element, count } => match resolve_type(element, env, org)? {
            Some(e) if *count > 0 => Some(env.types.get_type_array(*count, e)?),
            _ => None,
        },
    })
}

/// The code data-type of a function definition: `encodeFunctionDefinition` sends a `<type
/// metatype="code">` of the definition's name with the `<prototype>` of
/// `new FunctionPrototype(type, cspec, voidInputIsVarargs)`, and `decodeCode` makes a stub of that
/// name, decodes the prototype (which may name the stub again) and attaches it. A prototype whose
/// types or storage the decompiler cannot be given leaves the code type without one.
fn function_definition_code(def: &FunctionDefinitionValue, env: &mut FuncEnvMut<'_, '_>, org: &ProgramTypes) -> CoreResult<TypeId> {
    let code = env.types.get_type_code_stub(&def.name)?;
    if !env.types.get(code).is_incomplete() {
        return Ok(code);
    }
    let key = format!("function definition {}/{}", def.category, def.name);
    {
        let mut building = org.building.lock().unwrap_or_else(|p| p.into_inner());
        if building.iter().any(|n| *n == key) {
            return Ok(code); // the prototype names its own code type
        }
        building.push(key.clone());
    }
    let built = override_proto(def, -1, true, env, org);
    {
        let mut building = org.building.lock().unwrap_or_else(|p| p.into_inner());
        building.retain(|n| *n != key);
    }
    let (proto_ref, flags) = match built? {
        Some(proto) => {
            let summary = proto.summary(&env.view());
            let mut protos = org.protos.lock().unwrap_or_else(|p| p.into_inner());
            let id = crate::decompiler::core::types::ProtoId(protos.len() as u32);
            protos.push(proto);
            // `decodeCode`: a `<prototype>` implies a variable length
            (Some(crate::decompiler::core::types::ProtoRef { id, summary }), crate::decompiler::core::types::datatype::type_flags::VARIABLE_LENGTH)
        }
        None => (None, 0),
    };
    env.types.set_prototype(proto_ref, code, flags)?;
    Ok(code)
}

/// Whether the typedef `name`, through other typedefs, is a typedef of a function definition. The
/// length of a `TypeDef` is its base type's (`TypedefDataType.getLength`) and a
/// `FunctionDefinition` has the length -1, so such a typedef has no size.
fn typedef_has_no_length(category: &str, name: &str, org: &ProgramTypes) -> bool {
    let (mut category, mut name) = (category, name);
    // a typedef chain is short; the bound only guards against a cycle in a corrupt archive
    for _ in 0..64 {
        match org.named.get_or_by_name(category, name) {
            Some(NamedTypeDefinition::Typedef { target, .. }) => match target {
                SignatureDataType::Named { kind: NamedTypeKind::FunctionDefinition, .. } => return true,
                SignatureDataType::Named { kind: NamedTypeKind::Typedef, category: next_category, name: next } => {
                    category = next_category;
                    name = next;
                }
                _ => return false,
            },
            _ => return false,
        }
    }
    false
}

fn struct_named(env: &mut FuncEnvMut<'_, '_>, org: &ProgramTypes, category: &str, name: &str) -> CoreResult<TypeId> {
    let id = composite_id(org, category, name);
    match composite_named(env, name, id, Metatype::Struct) {
        Some(t) => Ok(t),
        None => env.types.get_type_struct_with_id(name, id),
    }
}

/// The id the decompiler tells the structure or union `name` of `category` by: the hash of the name, unless
/// the program's store holds structures or unions of that name in more than one category (`/stat.h/stat64` of
/// an archive and the `stat64` its DWARF describes), which are different types of the decompiler as of
/// different database ids (`PcodeDataTypeManager.getDataTypeId`), so a pointer to one passed for a pointer
/// to the other is cast.
fn composite_id(org: &ProgramTypes, category: &str, name: &str) -> u64 {
    let composites =
        org.named.find_data_types(name).iter().filter(|(_, d)| matches!(d, NamedTypeDefinition::Structure(_) | NamedTypeDefinition::Union(_))).count();
    if composites > 1 {
        if let Some((filed_under, _)) = org.named.find_or_by_name(category, name) {
            return crate::decompiler::core::types::datatype::hash_data_type_path(filed_under, name);
        }
    }
    crate::decompiler::core::types::datatype::hash_name(name)
}

/// The structure or union (`metatype`) of that name the type factory already has, not a typedef
/// of one of that name: the one `getTypeStruct`/`getTypeUnion` makes (its id as given) when the
/// factory has it, else, for the id of the bare name, the first type of the name.
fn composite_named(env: &FuncEnvMut<'_, '_>, name: &str, id: u64, metatype: Metatype) -> Option<TypeId> {
    let is_composite = |t: TypeId| env.types.get(t).metatype() == metatype && env.types.get(t).typedef().is_none();
    let by_id = env.types.find_by_id(name, id, 0).filter(|&t| is_composite(t));
    if id != crate::decompiler::core::types::datatype::hash_name(name) {
        return by_id;
    }
    by_id.or_else(|| env.types.find_by_name(name).filter(|&t| is_composite(t)))
}

/// The incomplete type a pointer to the named type `name` points at when the program cannot
/// describe the type itself (`getTypeStruct`/`getTypeUnion` of the name): the structure or union
/// the decompiler already has under that name, else a new incomplete union if the program's
/// named types define the name as one and a new incomplete structure otherwise. A pointee named
/// by only its name (a parameter's `_RTL_RUN_ONCE *`) must agree with the definition the archive's
/// signatures give the same name, or `findAdd` finds "a different definition of the type".
fn incomplete_named(env: &mut FuncEnvMut<'_, '_>, org: &ProgramTypes, category: &str, name: &str) -> CoreResult<TypeId> {
    let id = composite_id(org, category, name);
    let found = if id == crate::decompiler::core::types::datatype::hash_name(name) {
        env.types.find_by_name(name)
    } else {
        env.types.find_by_id(name, id, 0)
    };
    match found {
        Some(t) if matches!(env.types.get(t).metatype(), Metatype::Struct | Metatype::Union) => Ok(t),
        _ => match org.named.get_or_by_name(category, name) {
            Some(NamedTypeDefinition::Union(_)) => union_named(env, org, category, name),
            _ => struct_named(env, org, category, name),
        },
    }
}

/// As [`struct_named`], for a union.
fn union_named(env: &mut FuncEnvMut<'_, '_>, org: &ProgramTypes, category: &str, name: &str) -> CoreResult<TypeId> {
    let id = composite_id(org, category, name);
    match composite_named(env, name, id, Metatype::Union) {
        Some(t) => Ok(t),
        None => env.types.get_type_union_with_id(name, id),
    }
}

/// A structure, union or enum of the program's data type store as the decompiler is given it
/// (`PcodeDataTypeManager.encodeStructure`, `encodeUnion`, `encodeEnum`): the named type with its
/// size and its defined components or named values. A structure that is being described
/// (reached again through a pointer in one of its own fields) is left incomplete, which prints
/// as its name. `None` when the store defines no such type.
fn describe_composite(category: &str, name: &str, env: &mut FuncEnvMut<'_, '_>, org: &ProgramTypes) -> CoreResult<Option<TypeId>> {
    let filed_under = org.named.find_or_by_name(category, name).map_or("", |(filed_under, _)| filed_under);
    let from_dwarf = filed_under.starts_with("/DWARF");
    match org.named.get_or_by_name(category, name) {
        Some(NamedTypeDefinition::Structure(value)) => {
            let id = struct_named(env, org, category, name)?;
            complete_composite(id, name, value, false, from_dwarf, env, org)?;
            Ok(Some(id))
        }
        Some(NamedTypeDefinition::Union(value)) => {
            let id = union_named(env, org, category, name)?;
            complete_composite(id, name, value, true, from_dwarf, env, org)?;
            Ok(Some(id))
        }
        Some(NamedTypeDefinition::Enum { length, signed, values }) => {
            let values = values.iter().map(|(n, v)| (n.clone(), *v)).collect();
            Ok(Some(env.types.get_type_enum_with(name, *length, *signed, values)?))
        }
        _ => program_data_type(category, name, env, org),
    }
}

/// A named type of the program's data (`DataTypeManager.getDataType(name)` of what the data was
/// resolved with: a structure, union, enum or typedef) as `PcodeDataTypeManager.encodeType`
/// describes it to the decompiler. `None` when the program holds no type of that name.
fn program_data_type(category: &str, name: &str, env: &mut FuncEnvMut<'_, '_>, org: &ProgramTypes) -> CoreResult<Option<TypeId>> {
    let Some(dt) = org.data_types.get_or_by_name(category, name) else { return Ok(None) };
    let desc = crate::decompiler::core::arch::describe_with_organization(&org.org, Some(&*org.named), &**dt, dt.get_length());
    let ws = env.arch.spaces().space(env.arch.default_code_space()).word_size();
    Ok(Some(env.types.get_program_type(&desc, ws)?))
}

/// The fields of an incomplete structure or union (`TypeStruct::decodeFields`: a field out of
/// offset order or overlapping the one before it is left out, a field of a type the decompiler
/// cannot be given is left out, the size and alignment are the archive's). The overlap is reported as the type's
/// warning (`/* WARNING: Struct ...: ignoring overlapping field */`) for the DWARF importer's structures, whose
/// components are the ones Java's `encodeStructure` sends; the loaders' header types are laid out for another pointer
/// size than the program's, and stay as they were.
fn complete_composite(
    id: TypeId,
    name: &str,
    value: &CompositeValue,
    is_union: bool,
    report_overlaps: bool,
    env: &mut FuncEnvMut<'_, '_>,
    org: &ProgramTypes,
) -> CoreResult<()> {
    if !env.types.get(id).is_incomplete() {
        return Ok(());
    }
    {
        let mut building = org.building.lock().unwrap_or_else(|p| p.into_inner());
        if building.iter().any(|n| n == name) {
            return Ok(());
        }
        building.push(name.to_string());
    }
    let mut fields = Vec::new();
    let mut bitfields: Vec<TypeBitField> = Vec::new();
    let mut end = 0;
    let mut warning = String::new();
    let name_of_type = env.types.get(id).name().to_string();
    let big_endian = env.types.environment().big_endian;
    for component in &value.components {
        let Some(ty) = resolve_type(&component.data_type, env, org)? else { continue };
        if env.types.get(ty).metatype() == Metatype::Void {
            continue;
        }
        if let (Some(bit_field), false) = (component.bit_field, is_union) {
            // `encodeCompositeFields` sends a bit-field component as `<bitfield>` (name, ordinal, byte
            // offset, bit offset of the least significant bit, bit size, base type) and
            // `TypeStruct::decodeFields` takes it: an integer base type, in order, not overlapping
            // the field before it except another bit-field's bits, inside the structure; a field
            // of whole bytes becomes an ordinary field of its minimal container.
            let name = match &component.field_name {
                Some(n) => n.clone(),
                None => format!("field{}_0x{:x}", component.ordinal, component.offset),
            };
            let meta = env.types.get(ty).metatype();
            if !matches!(meta, Metatype::Int | Metatype::Uint | Metatype::Bool | Metatype::EnumInt | Metatype::EnumUint) {
                continue;
            }
            let mut bits = BitRange::new(
                component.offset,
                (bit_field.bit_offset + bit_field.bit_size + 7) / 8,
                bit_field.bit_offset,
                bit_field.bit_size,
                big_endian,
            );
            if bits.byte_offset < end {
                let overlaps = match bitfields.last() {
                    None => true,
                    Some(prev) => prev.bits.overlap_test(&bits) != -1,
                };
                if overlaps {
                    continue;
                }
            }
            end = bits.byte_offset + bits.byte_size;
            if end > value.length {
                continue;
            }
            if bits.is_byte_range() {
                bits.minimize_container();
                let mut field_type = ty;
                if env.types.get(field_type).size() != bits.byte_size {
                    let meta = if matches!(meta, Metatype::Int | Metatype::Uint) { meta } else { Metatype::Unknown };
                    field_type = env.types.get_base(bits.byte_size, meta)?;
                }
                fields.push(crate::decompiler::core::types::datatype::TypeField::new(
                    bits.byte_offset,
                    bits.byte_offset,
                    &name,
                    field_type,
                ));
            } else {
                bitfields.push(TypeBitField { name, ty, bits, ident: component.ordinal });
            }
            continue;
        }
        if !is_union {
            // the decoder throws out an overlapping field and rejects one past the end
            if component.offset < end {
                // `TypeStruct::decodeFields` keeps the first such field's name in the type's warning
                let name = component.field_name.as_deref().unwrap_or_default();
                warning = if warning.is_empty() {
                    format!("Struct \"{name_of_type}\": ignoring overlapping field \"{name}\"")
                } else {
                    format!("Struct \"{name_of_type}\": ignoring multiple overlapping fields")
                };
                continue;
            }
            if component.offset + env.types.get(ty).size() > value.length {
                continue;
            }
            end = component.offset + env.types.get(ty).size();
        }
        let field_name = match &component.field_name {
            Some(n) => n.clone(),
            None if is_union => format!("field{}", component.ordinal),
            None => format!("field{}_0x{:x}", component.ordinal, component.offset),
        };
        let ident = if is_union { component.ordinal } else { component.offset };
        fields.push(crate::decompiler::core::types::datatype::TypeField::new(ident, component.offset, &field_name, ty));
    }
    org.building.lock().unwrap_or_else(|p| p.into_inner()).retain(|n| n != name);
    // a type the archive gives no size (`encodeStructure` sends an empty structure as one byte)
    let size = value.length.max(1);
    // the archive's alignment, or the largest of the fields' (`TypeStruct::decodeFields`)
    let alignment = fields.iter().map(|f| env.types.get(f.ty).alignment()).fold(value.alignment.max(1), i32::max);
    if is_union {
        env.types.set_fields_union(fields, id, size, alignment, 0)?;
    } else {
        let flags = if bitfields.is_empty() { 0 } else { crate::decompiler::core::types::type_flags::HAS_BITFIELDS };
        env.types.set_fields_struct(fields, bitfields, id, size, alignment, flags)?;
        if report_overlaps && !warning.is_empty() {
            env.types.insert_warning(id, warning)?;
        }
    }
    // `decodeTypeNoRef` ends by completing the typedefs made over this composite while it was still
    // incomplete (a field that points back at the type through its typedef)
    env.types.resolve_incomplete_typedefs()
}

/// A built-in type of Ghidra's data-type manager by name: the core type of that name, else the
/// type `encodeType` makes of it (`long` on a program where `int` took its size, ...).
fn builtin_type(name: &str, env: &mut FuncEnvMut<'_, '_>, org: &ProgramTypes) -> CoreResult<Option<TypeId>> {
    if name == "void" {
        return Ok(Some(env.types.get_type_void()?));
    }
    if let Some(t) = env.types.find_by_name(name) {
        return Ok(Some(t));
    }
    let Some(t) = org.builtin(name) else { return Ok(None) };
    debug_assert!(t.kind != BuiltinKind::Void);
    Ok(Some(env.types.get_program_builtin(&t)?))
}

/// The `CALL` ops of the function in sequence-number order, as `HighFunction.getPcodeOps` yields
/// them to `PcodeFunctionParser`: the call-site address, the target (input 0) and the addresses of
/// the arguments (inputs 1 and up).
fn call_ops(fd: &Funcdata, env: &FuncEnvMut<'_, '_>, wrapper: &ProgramDbDecompilerProgram<'_>) -> Vec<PcodeCallOp> {
    let ir = &fd.graph.ir;
    let spaces = env.view().arch.spaces();
    let mut calls: Vec<_> = fd
        .ops_alive()
        .filter(|&id| ir.obank[id].code() == OpCode::CpuiCall)
        .filter_map(|id| {
            let op = &ir.obank[id];
            let site = wrapper.to_model_address(&op.addr())?;
            // input 0 is a `fspec` varnode that stands for the call's specification; `PcodeOp::encode`
            // writes the entry address of the callee instead
            let target = match fd.get_call_specs(id, spaces).and_then(|spec| fd.call_spec(spec)) {
                Some(spec) => wrapper.to_model_address(spec.entry_address()),
                None => op.input(0).and_then(|v| wrapper.to_model_address(&ir.vbank[v].addr())),
            };
            let arguments = (1..op.num_input())
                .filter_map(|slot| op.input(slot))
                .map(|v| CallOpInput { is_constant: ir.vbank[v].is_constant(), offset: ir.vbank[v].addr().offset })
                .collect();
            Some((op.seq_num(), PcodeCallOp { site, target, arguments }))
        })
        .collect();
    calls.sort_by_key(|(seq, _)| *seq);
    calls.into_iter().map(|(_, call)| call).collect()
}

/// `HighFunction.grabOverrides` and the `<override>` of `HighFunction.encode`: the function's
/// call-site prototype overrides go into the function's override table, where `FuncCallSpecs` finds
/// them (`Override::applyPrototype`). An override whose types the decompiler cannot be given is left
/// out, and the call keeps its callee's prototype.
fn install_call_overrides(
    program: &ProgramDB,
    wrapper: &ProgramDbDecompilerProgram<'_>,
    entry: &Address,
    fd: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    org: &ProgramTypes,
) -> CoreResult<()> {
    let id = {
        let store = program.get_function_store();
        let store = store.read().unwrap_or_else(|p| p.into_inner());
        store.function_at(entry).map(|f| f.id())
    };
    let Some(id) = id else { return Ok(()) };
    for (callsite, signature) in read_overrides(program, id) {
        let Some(addr) = wrapper.to_address(&callsite) else { continue };
        let first_var_arg = get_first_var_arg(program, &callsite);
        let built = override_proto(&signature, first_var_arg, false, env, org)?;
        if let Some(proto) = built {
            fd.override_mut().insert_proto_override(addr, proto);
        }
    }
    Ok(())
}

/// Whether a return type can need a hidden return pointer: a structure, union or array, or a scalar
/// wider than 8 bytes (through typedefs), the types a calling convention may return in memory; the model
/// is asked only for those.
fn may_return_in_memory(sig: &SignatureDataType, named: &NamedTypeStore) -> bool {
    let mut current = sig;
    for _ in 0..32 {
        match current {
            SignatureDataType::Array { .. } => return true,
            SignatureDataType::Named { kind: NamedTypeKind::Structure | NamedTypeKind::Union, .. } => return true,
            SignatureDataType::Named { kind: NamedTypeKind::Typedef, category, name } => match named.get_or_by_name(category, name) {
                Some(NamedTypeDefinition::Typedef { target, .. }) => current = target,
                _ => return false,
            },
            SignatureDataType::BuiltIn(name) => {
                return is_wide_scalar_name(name)
                    || matches!(named.get_by_name(name), Some(NamedTypeDefinition::Structure(_) | NamedTypeDefinition::Union(_)));
            }
            _ => return false,
        }
    }
    false
}

/// Whether a built-in scalar's name says it is wider than 8 bytes: the 16-byte integers (`int16`/`uint16`, displayed
/// `i128`/`u128`), `float10`, `float16`, and `undefined9` to `undefined16`. The 32-bit models return those through a
/// hidden pointer (`u128 *__return_storage_ptr__` on ARM).
fn is_wide_scalar_name(name: &str) -> bool {
    if matches!(name, "int16" | "uint16" | "i128" | "u128" | "float10" | "float16") {
        return true;
    }
    name.strip_prefix("undefined").and_then(|n| n.parse::<u32>().ok()).is_some_and(|n| n > 8)
}

/// Whether each stored signature of `signatures` returns its value through a hidden return pointer under the
/// default calling convention (the auto-parameter `PrototypeModel.getStorageLocations` adds, which the
/// function store has no model to find). One decompiler architecture answers for all of them, built only
/// when a return type could need the pointer. Every answer is `false` when the program has no decompiler
/// language.
pub(crate) fn hidden_return_pointers(program: &ProgramDB, signatures: &[&StoredSignature]) -> Vec<bool> {
    hidden_return_kinds(program, signatures).into_iter().map(|kind| kind != HiddenReturn::None).collect()
}

/// How a return value reaches the caller when the model returns it through a hidden pointer
/// (`ParamListStandardOut.assignMap`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HiddenReturn {
    /// The value is returned in registers or the signature returns nothing.
    None,
    /// `HIDDENRET_PTRPARAM`: the return piece is a pointer to the type, assigned the model's return register
    /// (PowerPC: `u128 *` in `r3`).
    Pointer,
    /// `HIDDENRET_SPECIALREG_VOID`: the return piece is `void` (ARM, AArch64).
    Void,
}

/// [`hidden_return_pointers`] with the kind of hidden return the model assigns.
pub(crate) fn hidden_return_kinds(program: &ProgramDB, signatures: &[&StoredSignature]) -> Vec<HiddenReturn> {
    let mut answers = vec![HiddenReturn::None; signatures.len()];
    let named = program.named_type_definitions();
    if !signatures.iter().any(|sig| may_return_in_memory(&sig.return_type, &named)) {
        return answers;
    }
    let mut probe = || -> CoreResult<()> {
        let wrapper = ProgramDbDecompilerProgram::new(program)?;
        let mut arch = Architecture::from_program(&wrapper)?;
        let org = ProgramTypes {
            org: wrapper.data_organization()?,
            named: named.clone(),
            data_types: program.program_data_types(),
            building: Arc::default(),
            protos: Arc::default(),
        };
        let mut types = TypeFactory::new(TypeEnvironment::from_spaces(arch.spaces())?);
        types.setup_sizes();
        types.setup_program_core_types(&org.org)?;
        let mut db = Database::new(false);
        let mut env = ProtoEnvMut::new(&mut arch, &mut db, &mut types);
        for (answer, sig) in answers.iter_mut().zip(signatures) {
            if may_return_in_memory(&sig.return_type, &named) {
                *answer = stored_return_hidden_kind(sig, &mut env, &org)?;
            }
        }
        Ok(())
    };
    if probe().is_err() {
        answers.iter_mut().for_each(|a| *a = HiddenReturn::None);
    }
    answers
}

/// What the default calling convention's model assigns one formal parameter of a stored signature.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParameterStorageFact {
    /// Passed by pointer (the `pointermax` / `convert_to_ptr` rules of `ParamListStandard.assignAddress`,
    /// `ParameterPieces.indirectstorage`): `Parameter.getDataType` is then a pointer to the formal type.
    pub indirect: bool,
    /// The stack storage `(offset, length)` of a parameter the model puts on the stack.
    pub stack: Option<(i32, i32)>,
    /// The varnodes of the parameter's storage (`VariableStorage.getVarnodes`): one, or the pieces of
    /// compound storage in the model's order. Empty when no storage could be assigned.
    pub varnodes: Vec<StorageVarnode>,
    /// Set on a hidden return pointer that follows the `this` pointer (`thisbeforeretpointer`, the Windows
    /// `__thiscall` models): `this` takes the first slot and the return pointer the second.
    pub follows_this: bool,
}

/// The types `ParamListStandard.assignAddress` returns `NO_ASSIGNMENT` for: `DataType.isZeroLength` (a structure or union
/// with no length and no components), the default data type, or a typedef of either.
fn is_unassignable_type(data_type: &SignatureDataType, named: &NamedTypeStore, depth: u32) -> bool {
    if depth > 32 {
        return false;
    }
    match data_type {
        SignatureDataType::Default => true,
        SignatureDataType::Named { kind: NamedTypeKind::Typedef, category, name } => match named.find_or_by_name(category, name) {
            Some((_, NamedTypeDefinition::Typedef { target, .. })) => is_unassignable_type(target, named, depth + 1),
            _ => false,
        },
        SignatureDataType::Named { kind: NamedTypeKind::Structure | NamedTypeKind::Union, category, name } => {
            matches!(
                named.get_or_by_name(category, name),
                Some(NamedTypeDefinition::Structure(c) | NamedTypeDefinition::Union(c)) if c.length == 0 && c.components.is_empty()
            )
        }
        _ => false,
    }
}

/// What the default calling convention assigns each formal parameter of `signature`, one entry per
/// parameter (`PrototypeModel.getStorageLocations`). Every entry is the default when the program has no
/// decompiler language or a type has no decompiler form (storage cannot be assigned).
pub(crate) fn parameter_storage_facts(program: &ProgramDB, signature: &StoredSignature) -> Vec<ParameterStorageFact> {
    if signature.parameters.is_empty() {
        return Vec::new();
    }
    parameter_storage_facts_with_hidden_return(program, signature, None).1
}

/// [`parameter_storage_facts`] and, when the return value goes through a hidden pointer, what the model assigns the
/// `__return_storage_ptr__` auto-parameter (`HIDDENRETPARM`; its stack place on 32-bit x86). The prototype model is
/// the one named `convention` when the program's compiler spec has one of that name, else the default one.
pub(crate) fn parameter_storage_facts_with_hidden_return(
    program: &ProgramDB,
    signature: &StoredSignature,
    convention: Option<&str>,
) -> (Option<ParameterStorageFact>, Vec<ParameterStorageFact>) {
    let none = (None, vec![ParameterStorageFact::default(); signature.parameters.len()]);
    let named = program.named_type_definitions();
    // `ParamListStandard.assignAddress` assigns nothing to a zero-length type (an empty structure, such as the
    // placeholder the demangler files an unknown class under), to the default data type or to a typedef of it (the
    // demangler's `signed`), and `assignMap` stops at the first parameter it assigns nothing to: that parameter and
    // those after it have no storage
    if let Some(stop) = signature.parameters.iter().position(|p| is_unassignable_type(&p.data_type, &named, 0)) {
        let mut assigned = signature.clone();
        assigned.parameters.truncate(stop);
        let (hidden, mut facts) = parameter_storage_facts_with_hidden_return(program, &assigned, convention);
        facts.resize(signature.parameters.len(), ParameterStorageFact::default());
        return (hidden, facts);
    }
    let probe = || -> CoreResult<(Option<ParameterStorageFact>, Vec<ParameterStorageFact>)> {
        let none = (None, vec![ParameterStorageFact::default(); signature.parameters.len()]);
        let wrapper = ProgramDbDecompilerProgram::new(program)?;
        let mut arch = Architecture::from_program(&wrapper)?;
        let org = ProgramTypes {
            org: wrapper.data_organization()?,
            named: named.clone(),
            data_types: program.program_data_types(),
            building: Arc::default(),
            protos: Arc::default(),
        };
        let mut types = TypeFactory::new(TypeEnvironment::from_spaces(arch.spaces())?);
        types.setup_sizes();
        types.setup_program_core_types(&org.org)?;
        let mut db = Database::new(false);
        let mut env = ProtoEnvMut::new(&mut arch, &mut db, &mut types);
        let Some(model) = convention.and_then(|c| env.arch.model_by_name(c)).or_else(|| env.arch.default_model()) else {
            return Ok(none);
        };
        let outtype = match &signature.return_type {
            SignatureDataType::Default => env.types.get_type_void()?,
            t => match resolve_type(t, &mut env, &org)? {
                Some(t) => t,
                None => return Ok(none),
            },
        };
        let mut intypes = Vec::with_capacity(signature.parameters.len());
        for parameter in &signature.parameters {
            match resolve_type(&parameter.data_type, &mut env, &org)? {
                Some(t) => intypes.push(t),
                None => return Ok(none),
            }
        }
        let pieces = PrototypePieces {
            model: Some(model),
            name: String::new(),
            outtype,
            intypes,
            innames: signature.parameters.iter().map(|p| p.name.clone()).collect(),
            first_var_arg_slot: if signature.has_var_args { signature.parameters.len() as i32 } else { -1 },
        };
        let mut assigned = Vec::new();
        match env.arch.assign_parameter_storage(model, env.types, &pieces, &mut assigned, true) {
            Ok(()) => {}
            Err(CoreError::ParamUnassigned(_)) => return Ok(none),
            Err(e) => return Err(e),
        }
        // the formal parameters are the last pieces, after the return value and any auto-parameters
        let formal = assigned.len().saturating_sub(signature.parameters.len());
        let stack = env.arch.stack_space();
        let mask = stack.map(|stack| env.arch.spaces().space(stack).wrap_offset(u64::MAX));
        let hidden_index = assigned.iter().enumerate().skip(1).find(|(_, p)| p.flags & piece_flags::HIDDENRETPARM != 0).map(|(i, _)| i);
        // `thisbeforeretpointer` swapped the markup of the first two slots: `this` is slot 1, the pointer slot 2
        let follows_this = hidden_index == Some(2) && assigned[1].flags & piece_flags::ISTHIS != 0;
        let formal = if hidden_index.is_some() { 2.min(assigned.len()) } else { formal };
        let mut facts = Vec::with_capacity(signature.parameters.len() + 1);
        for (index, piece) in assigned.iter().enumerate() {
            let parameter_slot = if follows_this {
                index == 1 || index >= 3
            } else {
                index >= formal && index < formal + signature.parameters.len()
            };
            if Some(index) != hidden_index && !parameter_slot {
                continue;
            }
            let length = piece.ty.map_or(0, |t| env.types.get(t).size());
            // `VariableStorage.getStackOffset`: the stack varnode of simple storage, or of compound (joined) storage
            // whose first or last varnode is a stack one (o32 splits a 16-byte integer into `Stack[0x10]:8,a3:4,a2:4`)
            let stack_offset = stack.and_then(|stack| {
                if piece.addr.space == stack {
                    return Some(piece.addr.offset);
                }
                if !piece.addr.is_join(env.arch.spaces()) {
                    return None;
                }
                let record = env.arch.spaces().find_join(piece.addr.offset).ok()?;
                let (first, last) = (record.pieces().first()?, record.pieces().last()?);
                [first, last].into_iter().find(|v| v.space == stack).map(|v| v.offset)
            });
            let varnodes = if piece.addr.is_join(env.arch.spaces()) {
                match env.arch.spaces().find_join(piece.addr.offset) {
                    Ok(record) => record
                        .pieces()
                        .iter()
                        .map(|v| StorageVarnode {
                            space: env.arch.spaces().space(v.space).name().to_string(),
                            offset: v.offset,
                            size: v.size,
                        })
                        .collect(),
                    Err(_) => Vec::new(),
                }
            } else {
                vec![StorageVarnode {
                    space: env.arch.spaces().space(piece.addr.space).name().to_string(),
                    offset: piece.addr.offset,
                    size: length.max(0) as u32,
                }]
            };
            facts.push(ParameterStorageFact {
                follows_this: follows_this && Some(index) == hidden_index,
                varnodes,
                indirect: piece.flags & piece_flags::INDIRECTSTORAGE != 0,
                stack: match (mask, stack_offset) {
                    (Some(mask), Some(stack_offset)) if length > 0 => {
                        // a stack offset is signed in the space's width
                        let offset = if stack_offset > mask >> 1 { stack_offset.wrapping_sub(mask).wrapping_sub(1) as i64 } else { stack_offset as i64 };
                        Some((offset as i32, length))
                    }
                    _ => None,
                },
            });
        }
        let hidden = hidden_index.map(|_| facts.remove(if follows_this { 1 } else { 0 }));
        facts.resize(signature.parameters.len(), ParameterStorageFact::default());
        Ok((hidden, facts))
    };
    probe().unwrap_or(none)
}

/// The storage the default calling convention's model assigns the auto-parameters of a function and each formal
/// parameter of `signature`: the `__return_storage_ptr__` of a return through a hidden pointer, the `this` of a
/// `__thiscall` function (`None` when it is not one), and the formal parameters, which follow them (so on the stack,
/// 32-bit x86, they sit after them).
pub(crate) struct AutoStorage {
    pub hidden_return: Option<ParameterStorageFact>,
    pub this: Option<ParameterStorageFact>,
    pub formals: Vec<ParameterStorageFact>,
}

pub(crate) fn storage_facts_with_this(program: &ProgramDB, signature: &crate::program::database::function::StoredSignature, thiscall: bool, convention: Option<&str>) -> AutoStorage {
    let mut with_this = signature.clone();
    if thiscall {
        with_this.parameters.insert(
            0,
            crate::program::model::data::function_definition_value::ParameterValue {
                name: "this".to_string(),
                data_type: crate::program::model::data::function_definition_value::SignatureDataType::Pointer {
                    target: None,
                    length: crate::program::model::listing::program::Program::get_default_pointer_size(program),
                },
                comment: None,
            },
        );
    }
    let (hidden_return, mut facts) = if with_this.parameters.is_empty() {
        (None, Vec::new())
    } else {
        parameter_storage_facts_with_hidden_return(program, &with_this, convention)
    };
    let this = thiscall.then(|| facts.remove(0));
    AutoStorage { hidden_return, this, formals: facts }
}

/// `FunctionDB.setCallingConvention` on a function with dynamic parameter storage: the parameters the convention's model
/// puts on the stack are the parameters of the function's frame (the `__return_storage_ptr__` and `this`
/// auto-parameters first, then the formal parameters, each named as the stored signature names it). A function with
/// custom storage keeps what it has. `signature_source` is the source of the function's signature (which the caller may have
/// set aside while it decompiled): none (`DEFAULT`) means analysis found the parameters, so they are left alone unless an
/// importer placed them.
pub(crate) fn relayout_stack_parameters(
    program: &ProgramDB,
    functions: &mut crate::program::database::function::function_store::FunctionStore,
    id: crate::program::database::function::FunctionId,
    signature_source: crate::program::model::symbol::SourceType,
) {
    use crate::program::database::function::function_frame::{FrameDataType, StackVariable, StackVariableKind};
    use crate::program::model::symbol::SourceType;
    if functions.committed_storage(id).is_some() {
        return;
    }
    let Some(signature) = functions.signature(id).cloned() else { return };
    // only the stack parameters an importer placed (the DWARF analyzer's dynamic storage) are laid out again for
    // the new convention: a function analysis found no such parameter for keeps its frame
    let placed_by_an_importer = functions
        .frame_mut(id)
        .is_some_and(|frame| frame.variables().iter().any(|v| v.is_parameter() && v.source() == SourceType::Imported));
    // or that a signature applied with a source of its own (`ApplyFunctionSignatureCmd`, the demangler's) gave the
    // function: its formal parameters have dynamic storage, assigned afresh by whichever convention the function takes
    let signature_applied = signature_source != SourceType::Default;
    if !placed_by_an_importer && !signature_applied {
        return;
    }
    let convention = functions.calling_convention_of(id).map(str::to_string);
    let thiscall = convention.as_deref() == Some("__thiscall");
    let storage = storage_facts_with_this(program, &signature, thiscall, convention.as_deref());
    let mut stack_params = Vec::new();
    let mut push = |place: Option<(i32, i32)>, name: &str, type_name: String| {
        let Some((offset, length)) = place else { return };
        let mut variable =
            StackVariable::new(StackVariableKind::Parameter, offset, length, FrameDataType::Defined(type_name), SourceType::Imported);
        variable.set_name(Some(name.to_string()), SourceType::Imported);
        stack_params.push(variable);
    };
    let this_first = storage.hidden_return.as_ref().is_some_and(|f| f.follows_this);
    if this_first {
        push(storage.this.and_then(|f| f.stack), "this", "pointer".to_string());
        push(storage.hidden_return.and_then(|f| f.stack), "__return_storage_ptr__", "pointer".to_string());
    } else {
        push(storage.hidden_return.and_then(|f| f.stack), "__return_storage_ptr__", "pointer".to_string());
        push(storage.this.and_then(|f| f.stack), "this", "pointer".to_string());
    }
    for (parameter, fact) in signature.parameters.iter().zip(&storage.formals) {
        push(fact.stack, &parameter.name, parameter.data_type.display_name());
    }
    if let Some(frame) = functions.frame_mut(id) {
        frame.replace_parameters(stack_params);
    }
}

/// Whether the return type of the program's stored signature needs a hidden return pointer under the
/// default calling convention: the model gives the function an auto-parameter
/// (`PrototypeModel.getStorageLocations` with auto-parameters, as `FunctionVariables` loads them).
/// A return type the decompiler cannot be given or that has no storage has none.
fn stored_return_hidden_kind(
    signature: &StoredSignature,
    env: &mut FuncEnvMut<'_, '_>,
    org: &ProgramTypes,
) -> CoreResult<HiddenReturn> {
    if has_no_storage(&signature.return_type, &org.named) {
        return Ok(HiddenReturn::None);
    }
    let Some(model) = env.arch.default_model() else { return Ok(HiddenReturn::None) };
    let outtype = match &signature.return_type {
        SignatureDataType::Default => env.types.get_type_void()?,
        t => match resolve_type(t, env, org)? {
            Some(t) => t,
            None => return Ok(HiddenReturn::None),
        },
    };
    let pieces = PrototypePieces {
        model: Some(model),
        name: String::new(),
        outtype,
        intypes: Vec::new(),
        innames: Vec::new(),
        first_var_arg_slot: -1,
    };
    let mut assigned = Vec::new();
    match env.arch.assign_parameter_storage(model, env.types, &pieces, &mut assigned, true) {
        Ok(()) => {}
        Err(CoreError::ParamUnassigned(_)) => return Ok(HiddenReturn::None),
        Err(e) => return Err(e),
    }
    if !assigned.iter().skip(1).any(|p| p.flags & piece_flags::HIDDENRETPARM != 0) {
        return Ok(HiddenReturn::None);
    }
    // the return piece of a hidden return is the pointer to the type, or `void` for `HIDDENRET_SPECIALREG_VOID`
    let void = env.types.get_type_void()?;
    Ok(if assigned.first().is_some_and(|p| p.ty == Some(void)) { HiddenReturn::Void } else { HiddenReturn::Pointer })
}

/// Whether the model returns the stored signature's value through a hidden pointer.
fn stored_return_is_hidden(
    signature: &StoredSignature,
    env: &mut FuncEnvMut<'_, '_>,
    org: &ProgramTypes,
) -> CoreResult<bool> {
    Ok(stored_return_hidden_kind(signature, env, org)? != HiddenReturn::None)
}

/// The prototype of a call-site override: `new FunctionPrototype(sig, cspec, false)` as
/// `encodePrototype(encoder, dtmanage, firstVarArg)` writes it, restored as `FuncProto::decode`
/// restores it. The model is the signature's calling convention (the default one for `default` or
/// none, a placeholder copy of it for a name the specification does not know, as `unknown`), locked;
/// the return type and every parameter are type-locked and every named parameter name-locked;
/// the signature's own `...` and `noreturn` are the prototype's; parameters take their storage from
/// the model, told which is the first variable argument. `None` when a type of the signature cannot
/// be given to the decompiler (see `resolve_override_type`) or storage cannot be assigned.
fn override_proto(
    signature: &FunctionDefinitionValue,
    first_var_arg: i32,
    void_is_varargs: bool,
    env: &mut FuncEnvMut<'_, '_>,
    org: &ProgramTypes,
) -> CoreResult<Option<FuncProto>> {
    let name = signature.calling_convention.as_str();
    let model = if name.is_empty() || name == "default" {
        env.arch.default_model()
    } else {
        match env.arch.model_by_name(name) {
            Some(model) => Some(model),
            None => Some(env.arch.create_unknown_model(name)?),
        }
    };
    let model = model.ok_or_else(|| CoreError::low("Architecture has no default prototype"))?;

    let outtype = match resolve_override_type(&signature.return_type, env, org)? {
        Some(t) => t,
        None => return Ok(None),
    };
    let mut intypes = Vec::with_capacity(signature.parameters.len());
    for p in &signature.parameters {
        match resolve_override_type(&p.data_type, env, org)? {
            Some(t) => intypes.push(t),
            None => return Ok(None),
        }
    }
    let pieces = PrototypePieces {
        model: Some(model),
        name: String::new(),
        outtype,
        intypes,
        innames: signature.parameters.iter().map(|p| p.name.clone()).collect(),
        first_var_arg_slot: first_var_arg,
    };
    let mut assigned = Vec::new();
    match env.arch.assign_parameter_storage(model, env.types, &pieces, &mut assigned, true) {
        Ok(()) => {}
        Err(CoreError::ParamUnassigned(_)) => return Ok(None),
        Err(e) => return Err(e),
    }
    if assigned.is_empty() {
        return Ok(None);
    }

    let mut proto = FuncProto::new();
    let void = env.types.get_type_void()?;
    proto.set_internal(model, void, env.arch);
    proto.set_model(Some(model), env.arch);
    proto.set_model_lock(true);
    // `FunctionPrototype(FunctionSignature, cspec, voidimpliesdotdotdot)`
    proto.set_dotdotdot(signature.has_var_args || (void_is_varargs && signature.parameters.is_empty()));
    proto.set_no_return(signature.has_no_return);

    // the return value: its storage is the model's, its data-type is locked
    let output = ParameterPieces { flags: assigned[0].flags | piece_flags::TYPELOCK, ..assigned[0].clone() };
    proto.set_output(&output)?;
    proto.set_output_lock(true, env);
    let mut j = 0;
    for i in 1..assigned.len() {
        if assigned[i].flags & piece_flags::HIDDENRETPARM != 0 {
            let hidden = ParameterPieces { flags: assigned[i].flags | piece_flags::TYPELOCK, ..assigned[i].clone() };
            proto.set_param(i - 1, "rethidden", &hidden, env)?;
            continue; // increment i but not j
        }
        let name = signature.parameters.get(j).map(|p| p.name.as_str()).unwrap_or_default();
        let named = if name.is_empty() { 0 } else { piece_flags::NAMELOCK };
        let piece = ParameterPieces { flags: piece_flags::TYPELOCK | named, ..assigned[i].clone() };
        proto.set_param(i - 1, name, &piece, env)?;
        j += 1;
    }
    if signature.parameters.is_empty() {
        proto.set_input_lock(true, env); // "void" is locked
    }
    Ok(Some(proto))
}

/// A type of an override signature as the decompiler has it: those `resolve_type` knows, and the
/// typedefs `FormatStringParser` fabricates when the program defines none of that name (`size_t`,
/// `ptrdiff_t`, `intmax_t`, `uintmax_t`: [`fabricated_typedef_base`]), which
/// `PcodeDataTypeManager.encodeType` sends as the typedef's base type.
fn resolve_override_type(
    sig: &SignatureDataType,
    env: &mut FuncEnvMut<'_, '_>,
    org: &ProgramTypes,
) -> CoreResult<Option<TypeId>> {
    let sizes = FormatTypeSizes { pointer_size: org.pointer_size, int_size: org.int_size, long_size: org.long_size };
    let base_of = |t: &SignatureDataType| match t {
        // only a typedef the program does not define is fabricated; a program's own `size_t` stays a typedef
        SignatureDataType::Named { kind: NamedTypeKind::Typedef, category, name } if org.named.get_or_by_name(category, name).is_none() => {
            fabricated_typedef_base(name, &sizes)
        }
        _ => None,
    };
    match sig {
        SignatureDataType::Pointer { target: Some(target), length } => match base_of(target) {
            Some(base) => {
                let pointee = SignatureDataType::Pointer { target: Some(Box::new(base)), length: *length };
                resolve_type(&pointee, env, org)
            }
            None => resolve_type(sig, env, org),
        },
        _ => match base_of(sig) {
            Some(base) => resolve_type(&base, env, org),
            None => resolve_type(sig, env, org),
        },
    }
}

/// The other functions of the program, from its function manager (`Scope::queryFunction` of the
/// program scope, `FunctionSymbol::getFunction`): name, no-return, inline and the prototype.
struct ProgramFunctions {
    program: Arc<ProgramDB>,
    code_space: SpaceId,
    model_space: Arc<AddressSpace>,
    org: ProgramTypes,
}

impl ProgramFunctions {
    fn new(
        program: &ProgramDB,
        wrapper: &ProgramDbDecompilerProgram<'_>,
        arch: &Architecture<'_>,
        org: ProgramTypes,
    ) -> Result<Self, String> {
        let code_space = arch.default_code_space();
        let model_space = wrapper
            .to_model_address(&CoreAddress::new(code_space, 0))
            .map(|a| Arc::clone(a.space()))
            .ok_or_else(|| "The default code space has no program space".to_string())?;
        Ok(ProgramFunctions { program: Arc::new(program.shared_handle()), code_space, model_space, org })
    }
}

impl ProgramFunctions {
    /// The callee at the program address `model`: the facts of the function there, as the
    /// decompiler is given them (`HighFunction.grabFromFunction`).
    fn callee_at(&self, env: &mut FuncEnvMut<'_, '_>, addr: &CoreAddress, model: &Address) -> CoreResult<Option<FlowCallee>> {
        let Some(facts) = function_facts(&self.program, model) else { return Ok(None) };
        let mut proto = FuncProto::new();
        if let Err(error) = apply_facts(&mut proto, &facts, env, &self.org) {
            // `DecompileProcess` catches ANY exception a query generates (`HighFunction.grabFromFunction`
            // and the encoding of the prototype included), logs it with `Msg.error("Unexpected
            // Exception: ...")` and hands it down to the decompiler, which fails the query
            Msg::error("DecompileProcess", &format!("Unexpected Exception: {error}"));
            return Err(error);
        }
        Ok(Some(FlowCallee { id: FuncId::default(), address: *addr, display_name: facts.name, proto }))
    }

    /// [`callee_at`](Self::callee_at), or the shell of the external reference `label` when the program
    /// has no function at `target`. `DecompileCallback.getExternalRef` answers a reference whose location
    /// has no function with a `HighFunctionShellSymbol` (the reference's label at the slot), which the
    /// decompiler caches as a function of that name with no prototype; a later `queryFunction` of the slot
    /// finds the cached shell.
    fn callee_or_shell(
        &self,
        env: &mut FuncEnvMut<'_, '_>,
        addr: &CoreAddress,
        target: &Address,
        label: Option<String>,
    ) -> CoreResult<Option<FlowCallee>> {
        match (self.callee_at(env, addr, target)?, label) {
            (Some(callee), _) => Ok(Some(callee)),
            (None, Some(label)) => Ok(Some(shell_callee(addr, label))),
            (None, None) => Ok(None),
        }
    }

    /// The program address of a decompiler address of the code space.
    fn model_address(&self, addr: &CoreAddress) -> Option<Address> {
        (addr.space == self.code_space).then(|| {
            Address::new(
                Arc::clone(&self.model_space),
                (addr.offset as i64).wrapping_mul(self.model_space.unit_size() as i64),
            )
        })
    }
}

impl FlowFunctions for ProgramFunctions {
    fn query_function(&self, env: &mut FuncEnvMut<'_, '_>, addr: &CoreAddress) -> CoreResult<Option<FlowCallee>> {
        let Some(model) = self.model_address(addr) else { return Ok(None) };
        // the function symbol an external reference resolved to is cached at the slot's address
        // (`ScopeGhidra::resolveExternalRefFunction`), so a call to the slot finds it there
        let (target, label) = match crate::decompiler::core::arch::external_reference_of(&self.program, &model) {
            Some((to, label)) => (to, Some(label)),
            None => (model, None),
        };
        // `Scope::queryFunction`: the callee's function symbol, in the scope of its namespace, comes
        // into the cache, which is where the printer finds the namespace path of a call
        if let Some(global) = env.db.global_scope() {
            env.fetch_function(global, addr)?;
        }
        self.callee_or_shell(env, addr, &target, label)
    }

    /// `Scope::queryExternalRefFunction`: the function an external reference slot (a pointer data
    /// item whose primary reference is external) stands for
    /// (`DecompileCallback.getExternalRef`: `listing.getFunctionAt(extRef.getToAddress())`), with
    /// the symbol at the slot's address.
    fn query_pointer_prototype(&self, id: crate::decompiler::core::types::ProtoId) -> Option<FuncProto> {
        let protos = self.org.protos.lock().unwrap_or_else(|p| p.into_inner());
        protos.get(id.0 as usize).cloned()
    }

    fn query_external_ref_function(&self, env: &mut FuncEnvMut<'_, '_>, addr: &CoreAddress) -> CoreResult<Option<FlowCallee>> {
        let Some(model) = self.model_address(addr) else { return Ok(None) };
        let (target, label) = match crate::decompiler::core::arch::external_reference_of(&self.program, &model) {
            Some((to, label)) => (to, Some(label)),
            None => (model, None),
        };
        self.callee_or_shell(env, addr, &target, label)
    }
}

/// The function an external reference stands for when the program has none at the external location
/// (`HighFunctionShellSymbol`): its label as the name, and a prototype with nothing locked, so the
/// call takes its parameters from the call site.
fn shell_callee(slot: &CoreAddress, label: String) -> FlowCallee {
    FlowCallee { id: FuncId::default(), address: *slot, display_name: label, proto: FuncProto::new() }
}

// ---- reading the results -------------------------------------------------------------------

/// What the analysis commands read of the decompiled function.
fn high_function_results(
    fd: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    wrapper: &ProgramDbDecompilerProgram<'_>,
    send_syntax_tree: bool,
) -> CoreResult<HighFunctionResults> {
    let mut jump_tables = Vec::new();
    for jt in fd.jump_tables() {
        if !jt.is_recovered() {
            continue;
        }
        let Some(switch) = wrapper.to_model_address(jt.op_address()) else { continue };
        let mut cases = Vec::with_capacity(jt.num_entries());
        let mut labels = Vec::new();
        for i in 0..jt.num_entries() {
            let Some(dest) = wrapper.to_model_address(&jt.address_by_index(i)) else { continue };
            cases.push(dest);
            if jt.is_labelled() {
                let lab = jt.label_by_index(i);
                if lab != NO_LABEL {
                    labels.push(lab as i32);
                }
            }
        }
        let loads = jt
            .load_points()
            .iter()
            .filter_map(|lp| wrapper.to_model_address(&lp.addr).map(|a| LoadTable::new(a, lp.size, lp.num)))
            .collect();
        jump_tables.push(JumpTable::from_recovered(switch, cases, labels, loads, jt.display_format() as i32));
    }

    let prototype = recovered_prototype(fd, env, wrapper)?;
    // the symbols' variables come from `<highlist>`, which the core writes with the syntax tree
    // (`Funcdata::encode`); without it no symbol has a `HighVariable`
    let unknown_register_inputs = if send_syntax_tree { unknown_register_inputs(fd, env)? } else { Vec::new() };
    let global_symbols = global_symbols(fd, env, wrapper)?;
    let call_ops = call_ops(fd, env, wrapper);
    Ok(HighFunctionResults { jump_tables, prototype, unknown_register_inputs, global_symbols, call_ops, stored_hidden_return: false })
}

/// The symbols of the program's global scope that the function's variables are bound to
/// (`HighFunction.getGlobalSymbolMap`): the name and the address of each.
fn global_symbols(
    fd: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    wrapper: &ProgramDbDecompilerProgram<'_>,
) -> CoreResult<Vec<GlobalSymbolUse>> {
    let view = env.view();
    let Some(global) = view.db.global_scope() else { return Ok(Vec::new()) };
    let ids: Vec<_> = fd.highs.ids().collect();
    let mut found: Vec<GlobalSymbolUse> = Vec::new();
    for h in ids {
        if fd.highs[h].num_instances() == 0 {
            continue;
        }
        let Some(sym) = fd.high_symbol(&view, h)? else { continue };
        let symbol = view.db.symbol(sym);
        if symbol.scope() != global || matches!(symbol.kind(), SymbolKind::Function { .. }) {
            continue;
        }
        let rep = fd.highs.name_representative(h, &fd.graph.ir.vbank, view.arch.spaces())?;
        let addr = fd.graph.ir.vbank[rep].addr();
        let Some(address) = wrapper.to_model_address(&addr) else { continue };
        let name = symbol.name().to_string();
        if !found.iter().any(|g| g.name == name && g.address == address) {
            found.push(GlobalSymbolUse { name, address });
        }
    }
    Ok(found)
}

fn storage_of(
    env: &FuncEnvMut<'_, '_>,
    wrapper: &ProgramDbDecompilerProgram<'_>,
    addr: CoreAddress,
    size: i32,
) -> VariableStorage {
    use crate::decompiler::core::space_manager::RegisterLookup;
    let spc = env.arch.spaces().space(addr.space);
    let register = if spc.name() == "register" {
        wrapper.get_register_name(addr.space, addr.offset, size)
    } else {
        None
    };
    VariableStorage {
        space: spc.name().to_string(),
        offset: addr.offset,
        size: size.max(0) as u32,
        register,
        address: wrapper.to_model_address(&addr),
    }
}

/// The name of a data-type as a signature prints it: a pointer and an array, which the core does
/// not name, are `T *` and `T[n]` of their target's name.
fn type_display_name(types: &TypeFactory, ty: TypeId) -> String {
    let t = types.get(ty);
    match t.kind() {
        // A typedef of a pointer or an array (`LPCRITICAL_SECTION`) is a pointer (array) of the
        // typedef's name (`TypeFactory::getTypedef` clones the target and names the clone):
        // `PcodeDataTypeManager.decodeDataType` finds the program's typedef by that name.
        DatatypeKind::Pointer(_) | DatatypeKind::PointerRel(_) | DatatypeKind::Array(_)
            if t.typedef().is_some() && !t.name().is_empty() =>
        {
            t.name().to_string()
        }
        DatatypeKind::Pointer(p) => format!("{} *", type_display_name(types, p.ptrto)),
        DatatypeKind::PointerRel(r) => format!("{} *", type_display_name(types, r.ptr.ptrto)),
        DatatypeKind::Array(a) => format!("{}[{}]", type_display_name(types, a.arrayof), a.arraysize),
        // An anonymous atomic type (`TypeFactory::getBase(size, metatype)`, such as the 10 bytes of an
        // x87 value) has no name; `PcodeDataTypeManager.decodeDataType` then decodes it from its
        // metatype and size, which is what the core names `int4`, `uint8`, `float10`, `undefined10` spell.
        DatatypeKind::Base if t.name().is_empty() => match t.metatype() {
            Metatype::Int => format!("int{}", t.size()),
            Metatype::Uint => format!("uint{}", t.size()),
            Metatype::Float => format!("float{}", t.size()),
            Metatype::Unknown => format!("undefined{}", t.size()),
            _ => String::new(),
        },
        _ => t.name().to_string(),
    }
}

/// `FuncProto::update_all_types` with the storage Java's `ParamListStandard` assigns
/// (`FunctionPrototype.grabFromFunction` sends it): a primitive is measured by its length, so a
/// `float10` returned in `ST0` is not padded to 16 bytes and sent to the pointer-sized hidden
/// return of the decompiler's own assignment.
fn update_all_types_by_length(
    proto: &mut FuncProto,
    pieces: &PrototypePieces,
    env: &mut FuncEnvMut<'_, '_>,
    unpad_floats: bool,
) -> CoreResult<()> {
    let mut unpadded = Vec::new();
    for ty in std::iter::once(pieces.outtype).chain(pieces.intypes.iter().copied()) {
        let (size, align_size, is_float) = {
            let t = env.types.get(ty);
            (t.size(), t.align_size(), t.metatype() == Metatype::Float)
        };
        if unpad_floats && is_float && align_size > size {
            unpadded.push((ty, env.types.set_align_size(ty, size)));
        }
    }
    let updated = proto.update_all_types(pieces, env);
    for (ty, align_size) in unpadded.into_iter().rev() {
        env.types.set_align_size(ty, align_size);
    }
    updated
}

/// `HighFunctionDBUtil.commitParamsToDatabase` switches the function to custom storage when the
/// storage the calling convention assigns to the committed types (`FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS`)
/// is not the storage the decompiler recovered. Does it, for these types (`None` is `void`)?
fn custom_storage_required(
    proto: &FuncProto,
    env: &mut FuncEnvMut<'_, '_>,
    output: Option<(TypeId, CoreAddress)>,
    inputs: &[(TypeId, CoreAddress)],
) -> CoreResult<bool> {
    let Some(model) = proto.model() else { return Ok(false) };
    let void = env.types.get_type_void()?;
    let mut scratch = FuncProto::new();
    scratch.set_internal(model, void, env.arch);
    let pieces = PrototypePieces {
        model: Some(model),
        name: String::new(),
        outtype: output.map_or(void, |(ty, _)| ty),
        intypes: inputs.iter().map(|(ty, _)| *ty).collect(),
        innames: vec![String::new(); inputs.len()],
        first_var_arg_slot: if proto.is_dotdotdot() { inputs.len() as i32 } else { -1 },
    };
    // the storage the model assigns to the types as they are: a `float10` is 16 bytes with the
    // `windows` alignment map and cannot be placed in `ST0`, which Java's dynamic storage cannot either
    scratch.update_all_types(&pieces, env)?;
    let view = env.view();
    let pe = view.params();
    if scratch.num_params(view.db) != inputs.len() {
        return Ok(true);
    }
    for (i, (_, addr)) in inputs.iter().enumerate() {
        match scratch.param(i, &view) {
            Some(p) if p.address(pe) == *addr => {}
            _ => return Ok(true),
        }
    }
    if let (Some((_, addr)), Some(out)) = (output, scratch.output()) {
        if out.address(pe) != addr {
            return Ok(true);
        }
    }
    Ok(false)
}

fn recovered_prototype(
    fd: &Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    wrapper: &ProgramDbDecompilerProgram<'_>,
) -> CoreResult<RecoveredPrototype> {
    let view = env.view();
    let pe = view.params();
    let proto = fd.func_proto();
    let variable = |name: &str, ty: TypeId, addr: CoreAddress, size: i32| {
        let t = view.types.get(ty);
        RecoveredVariable {
            name: name.to_string(),
            storage: storage_of(env, wrapper, addr, size),
            data_type_name: type_display_name(view.types, ty),
            data_type_size: t.size(),
        }
    };
    let mut params = Vec::new();
    for i in 0..proto.num_params(view.db) {
        let Some(p) = proto.param(i, &view) else { continue };
        params.push(variable(p.name(pe), p.ty(pe), p.address(pe), p.size(pe)));
    }
    let return_value = proto.output().and_then(|o| {
        if view.types.get(o.ty(pe)).metatype() == Metatype::Void {
            None
        } else {
            Some(variable("", o.ty(pe), o.address(pe), o.size(pe)))
        }
    });
    // the types as the decompiler recovered them, and as `undefined<size>` (`useDataTypes` off)
    let mut typed_out = None;
    let mut untyped_out = None;
    if let Some(o) = proto.output() {
        if view.types.get(o.ty(pe)).metatype() != Metatype::Void {
            typed_out = Some((o.ty(pe), o.address(pe)));
            untyped_out = Some((o.size(pe), o.address(pe)));
        }
    }
    let mut typed_in = Vec::new();
    let mut untyped_in = Vec::new();
    for i in 0..proto.num_params(view.db) {
        let Some(p) = proto.param(i, &view) else { continue };
        typed_in.push((p.ty(pe), p.address(pe)));
        untyped_in.push((p.size(pe), p.address(pe)));
    }
    let calling_convention = proto.model_name(&view).map(str::to_string);
    let (input_locked, output_locked, model_locked) = (proto.is_input_locked(&view), proto.is_output_locked(&view), proto.is_model_locked());
    let (has_var_args, no_return, extra_pop, input_errors) = (proto.is_dotdotdot(), proto.is_no_return(), proto.extra_pop(), proto.has_input_errors());
    let custom_storage = custom_storage_required(proto, env, typed_out, &typed_in)?;
    let mut undefined = |size: i32, env: &mut FuncEnvMut<'_, '_>| -> CoreResult<TypeId> {
        if size > 8 {
            let byte = env.types.get_base(1, Metatype::Unknown)?;
            env.types.get_type_array(size, byte)
        } else {
            env.types.get_base(size.max(1), Metatype::Unknown)
        }
    };
    let untyped_out = match untyped_out {
        Some((size, addr)) => Some((undefined(size, env)?, addr)),
        None => None,
    };
    let mut untyped_types = Vec::with_capacity(untyped_in.len());
    for (size, addr) in &untyped_in {
        untyped_types.push((undefined(*size, env)?, *addr));
    }
    let custom_storage_untyped = custom_storage_required(proto, env, untyped_out, &untyped_types)?;
    Ok(RecoveredPrototype {
        calling_convention,
        params,
        return_value,
        input_locked,
        output_locked,
        model_locked,
        has_var_args,
        no_return,
        extra_pop,
        input_errors,
        custom_storage,
        custom_storage_untyped,
    })
}

/// The `in_` register symbols of the function (`DecompilerParameterIdCmd.hasInconsistentResults`).
fn unknown_register_inputs(fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<Vec<String>> {
    let view = env.view();
    let ids: Vec<_> = fd.highs.ids().collect();
    let mut names = Vec::new();
    for h in ids {
        if fd.highs[h].num_instances() == 0 {
            continue;
        }
        let Some(sym) = fd.high_symbol(&view, h)? else { continue };
        let name = view.db.symbol(sym).name();
        if !name.starts_with("in_") || name == "in_FS_OFFSET" {
            continue;
        }
        let rep = fd.highs.name_representative(h, &fd.graph.ir.vbank, view.arch.spaces())?;
        let space = fd.graph.ir.vbank[rep].addr().space;
        if view.arch.spaces().space(space).name() == "register" {
            names.push(name.to_string());
        }
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The helper turns the switch on for the whole process, whether or not the variable was read before.
    #[test]
    fn the_helper_turns_the_work_limit_only_switch_on() {
        deterministic_decompile_limits();
        deterministic_decompile_limits();
        assert!(work_limit_only());
    }

    #[test]
    fn work_limit_only_is_on_for_exactly_one() {
        assert!(parse_work_limit_only(Some("1")));
        assert!(parse_work_limit_only(Some(" 1 ")));
        assert!(!parse_work_limit_only(None));
        assert!(!parse_work_limit_only(Some("")));
        assert!(!parse_work_limit_only(Some("0")));
        assert!(!parse_work_limit_only(Some("true")));
        assert!(!parse_work_limit_only(Some("11")));
    }

    /// With the switch on a decompile whose wall-clock deadline would already have passed (a zero scaled deadline)
    /// is not timed out by the clock, and its work limit is unchanged; off, the clock still fires.
    #[test]
    fn work_limit_only_drops_the_wall_clock_and_keeps_the_work_limit() {
        let long = Duration::from_secs(3600);
        let clocked = DecompileLimits::new(60, 0, false);
        assert_eq!(clocked.wall, Some(Duration::ZERO));
        assert!(clocked.wall_expired(Duration::ZERO));
        let only = DecompileLimits::new(60, 0, true);
        assert_eq!(only.wall, None);
        assert!(!only.wall_expired(long));
        assert_eq!(only.work, Some(60 * WORK_PER_SECOND));
        assert_eq!(only.work, clocked.work);
        assert_eq!(DecompileLimits::new(60, 3, false).wall, Some(Duration::from_secs(180)));
        assert_eq!(DecompileLimits::new(0, 3, false), DecompileLimits { wall: None, work: None });
        assert_eq!(DecompileLimits::new(0, 3, true), DecompileLimits { wall: None, work: None });
    }

    /// `ParamListStandard.assignAddress` assigns nothing to a zero-length structure (the demangler's placeholder for a
    /// class it knows by name), the default data type, or a typedef of either; a structure with a length, or a
    /// built-in, is assigned.
    #[test]
    fn unassignable_types_are_the_zero_length_and_default_ones() {
        use crate::program::model::data::function_definition_value::CompositeValue;
        let mut named = NamedTypeStore::default();
        named.insert("/Demangler", "Prec", NamedTypeDefinition::Structure(CompositeValue { length: 0, alignment: 1, components: Vec::new() }));
        named.insert("/Demangler", "Pair", NamedTypeDefinition::Structure(CompositeValue { length: 16, alignment: 8, components: Vec::new() }));
        named.insert("/Demangler", "signed", NamedTypeDefinition::Typedef { target: SignatureDataType::Default, length: 1 });
        named.insert(
            "/Demangler",
            "PrecAlias",
            NamedTypeDefinition::Typedef {
                target: SignatureDataType::Named { kind: NamedTypeKind::Structure, category: "/Demangler".to_string(), name: "Prec".to_string() },
                length: 1,
            },
        );
        let structure = |name: &str| SignatureDataType::Named { kind: NamedTypeKind::Structure, category: "/Demangler".to_string(), name: name.to_string() };
        let typedef = |name: &str| SignatureDataType::Named { kind: NamedTypeKind::Typedef, category: "/Demangler".to_string(), name: name.to_string() };
        assert!(is_unassignable_type(&structure("Prec"), &named, 0));
        assert!(is_unassignable_type(&typedef("signed"), &named, 0));
        assert!(is_unassignable_type(&typedef("PrecAlias"), &named, 0));
        assert!(is_unassignable_type(&SignatureDataType::Default, &named, 0));
        assert!(!is_unassignable_type(&structure("Pair"), &named, 0));
        assert!(!is_unassignable_type(&SignatureDataType::BuiltIn("long".to_string()), &named, 0));
        assert!(!is_unassignable_type(&structure("Unknown"), &named, 0));
    }

    #[test]
    fn a_typedef_of_a_pointer_is_named_by_the_typedef() {
        use crate::decompiler::core::types::CoreTypeSet;
        let mut f = TypeFactory::new(TypeEnvironment {
            big_endian: false,
            default_size: 8,
            default_data_addr_size: 8,
            stack_pointer_size: Some(8),
            far_pointer: None,
            max_basetype_size: 10,
        });
        f.setup_sizes();
        f.setup_core_types(CoreTypeSet::Sleigh).unwrap();
        let int4 = f.find_by_name("int4").unwrap();
        let ptr = f.get_type_pointer(8, int4, 1).unwrap();
        assert_eq!(type_display_name(&f, ptr), "int4 *");
        // `LPCRITICAL_SECTION`: `getTypedef` clones the pointer under the typedef's name
        let td = f.get_typedef(ptr, "LPINT", 0, 0).unwrap();
        assert_eq!(type_display_name(&f, td), "LPINT");
        let to_td = f.get_type_pointer(8, td, 1).unwrap();
        assert_eq!(type_display_name(&f, to_td), "LPINT *");
    }

    /// A stack variable's data-type name that ends in dimensions is an array of the type before them (`int[5]`,
    /// `char *[4]`), so a local array is sent to the decompiler as the array it is, not as bytes.
    #[test]
    fn a_stack_variables_array_type_name_is_an_array_of_its_element() {
        let named = NamedTypeStore::new();
        let builtin = |name: &str| SignatureDataType::BuiltIn(name.to_string());
        assert_eq!(
            frame_signature_type("int[5]", &named),
            SignatureDataType::Array { element: Box::new(builtin("int")), count: 5 }
        );
        let pointer = SignatureDataType::Pointer { target: Some(Box::new(builtin("char"))), length: 0 };
        assert_eq!(frame_signature_type("char *[4]", &named), SignatureDataType::Array { element: Box::new(pointer), count: 4 });
        // the dimensions are printed innermost first
        assert_eq!(
            frame_signature_type("int[4][3]", &named),
            SignatureDataType::Array {
                element: Box::new(SignatureDataType::Array { element: Box::new(builtin("int")), count: 4 }),
                count: 3
            }
        );
        assert_eq!(frame_signature_type("int", &named), builtin("int"));
    }

    /// A stack variable holds its type by path name, so one of several typedefs of a name (the `pointer` of each class
    /// of a C++ program) is the type it has; a bare name is the type `find_by_name` chooses.
    #[test]
    fn a_stack_variables_path_name_names_the_type_of_that_category() {
        let mut named = NamedTypeStore::new();
        let typedef = |target: &str| NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn(target.to_string()), length: 8 };
        named.insert("/DWARF/a.h", "pointer", typedef("long"));
        named.insert("/DWARF/b.h/std", "pointer", typedef("char"));
        named.insert("/DWARF/b.h/std", "operator/", typedef("int"));
        let typedef_named = |category: &str, name: &str| SignatureDataType::Named {
            kind: NamedTypeKind::Typedef,
            category: category.to_string(),
            name: name.to_string(),
        };
        let a = typedef_named("/DWARF/a.h", "pointer");
        let b = typedef_named("/DWARF/b.h/std", "pointer");
        assert_eq!(a.path_name(), "/DWARF/a.h/pointer");
        assert_eq!(frame_signature_type(&a.path_name(), &named), a);
        assert_eq!(frame_signature_type(&b.path_name(), &named), b);
        // under a pointer, and with a `/` in the name
        let pointer = SignatureDataType::Pointer { target: Some(Box::new(a.clone())), length: 0 };
        assert_eq!(frame_signature_type(&pointer.path_name(), &named), pointer);
        let division = typedef_named("/DWARF/b.h/std", "operator/");
        assert_eq!(frame_signature_type(&division.path_name(), &named), division);
        // a path the store does not hold is the type of its last name
        assert_eq!(frame_signature_type("/gone/pointer", &named), b);
    }

    /// On 32-bit x86 the `this` of a `__thiscall` function is an auto-parameter of the model (in `ECX`) and not one of
    /// the formal parameters, and a hidden return pointer is placed on the stack before the formal parameters
    /// (`PrototypeModel.getStorageLocations` with the auto-parameters).
    #[test]
    fn the_auto_parameters_come_before_the_formal_stack_parameters_on_i386() {
        use crate::app::plugin::core::analysis::test_support::{program_of_language, Block};
        use crate::program::model::data::function_definition_value::ParameterValue;
        let test = "the_auto_parameters_come_before_the_formal_stack_parameters_on_i386";
        let Some(program) = program_of_language(test, "x86:LE:32:default", &[Block { name: ".text", start: 0x1000, bytes: &[0; 16], execute: true }])
        else {
            return;
        };
        let int = || SignatureDataType::BuiltIn("int".to_string());
        let parameter = |name: &str| ParameterValue { name: name.to_string(), data_type: int(), comment: None };
        let signature = StoredSignature {
            return_type: int(),
            parameters: ["a", "b"].into_iter().map(parameter).collect(),
            has_var_args: false,
        };
        let stack = |f: &ParameterStorageFact| f.stack;
        let plain = storage_facts_with_this(&program, &signature, false, Some("__cdecl"));
        assert!(plain.this.is_none() && plain.hidden_return.is_none());
        assert_eq!(plain.formals.iter().map(stack).collect::<Vec<_>>(), [Some((4, 4)), Some((8, 4))]);
        // the explicit `this` of a `__thiscall` function is the model's own `this` (in `ECX`), not a formal parameter,
        // so the formal parameters are the first stack words
        let this = storage_facts_with_this(&program, &signature, true, Some("__thiscall"));
        assert_eq!(this.this.as_ref().map(stack), Some(None));
        assert_eq!(this.formals.iter().map(stack).collect::<Vec<_>>(), [Some((4, 4)), Some((8, 4))]);
        // a function that returns a structure by value has a hidden return pointer, which is placed before the
        // formal parameters
        let by_value = StoredSignature {
            return_type: SignatureDataType::Array { element: Box::new(int()), count: 8 },
            parameters: signature.parameters.clone(),
            has_var_args: false,
        };
        let hidden = storage_facts_with_this(&program, &by_value, false, Some("__cdecl"));
        if let Some(hidden_return) = &hidden.hidden_return {
            let hidden_offset = hidden_return.stack.expect("the hidden return pointer is on the stack").0;
            assert!(hidden.formals.iter().all(|f| f.stack.is_some_and(|(offset, _)| offset > hidden_offset)));
        }
    }

    /// `FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS` on MIPS o32: `a0` to `a3` carry the first four words, the
    /// fifth is at offset 16 of the stack (what `maybe_rem` of compiler-rt's `__udivmoddi4` is).
    #[test]
    fn the_calling_convention_puts_the_fifth_mips_word_parameter_on_the_stack() {
        use crate::app::plugin::core::analysis::test_support::{program_of_language, Block};
        use crate::program::model::data::function_definition_value::ParameterValue;
        let test = "the_calling_convention_puts_the_fifth_mips_word_parameter_on_the_stack";
        let Some(program) = program_of_language(test, "MIPS:LE:32:default", &[Block { name: ".text", start: 0x1000, bytes: &[0; 16], execute: true }])
        else {
            return;
        };
        let parameter = |name: &str| ParameterValue { name: name.to_string(), data_type: SignatureDataType::BuiltIn("int".to_string()), comment: None };
        let signature = StoredSignature {
            return_type: SignatureDataType::BuiltIn("int".to_string()),
            parameters: ["a", "b", "c", "d", "e"].into_iter().map(parameter).collect(),
            has_var_args: false,
        };
        let facts = parameter_storage_facts(&program, &signature);
        let slots: Vec<_> = facts.iter().map(|f| f.stack).collect();
        assert_eq!(slots, vec![None, None, None, None, Some((16, 4))]);
        assert!(facts.iter().all(|f| !f.indirect));

        let few = StoredSignature { parameters: vec![parameter("a")], ..signature };
        // a parameter in a register: nothing on the stack, and its storage is that register (`a0`, offset 0x10)
        assert_eq!(
            parameter_storage_facts(&program, &few),
            vec![ParameterStorageFact {
                indirect: false,
                stack: None,
                varnodes: vec![StorageVarnode { space: "register".to_string(), offset: 0x10, size: 4 }],
                follows_this: false,
            }]
        );
        // the fifth word is on the stack: its varnode is the stack slot
        assert_eq!(facts[4].varnodes, vec![StorageVarnode { space: "stack".to_string(), offset: 16, size: 4 }]);
    }

    /// `VariableStorage.getStackOffset` of compound storage: o32 puts a 16-byte integer that follows a word parameter in
    /// `Stack[0x10]:8,a3:4,a2:4` (a join whose first varnode is on the stack), which stock's frame lists as a 16-byte stack
    /// parameter at offset 16 (`__negti2`'s `a`). Alone it takes all four argument registers and has no stack part.
    #[test]
    fn a_wide_mips_parameter_that_spills_to_the_stack_is_a_stack_parameter_of_its_full_length() {
        use crate::app::plugin::core::analysis::test_support::{program_of_language, Block};
        use crate::program::model::data::function_definition_value::ParameterValue;
        let test = "a_wide_mips_parameter_that_spills_to_the_stack_is_a_stack_parameter_of_its_full_length";
        let Some(program) = program_of_language(test, "MIPS:LE:32:default", &[Block { name: ".text", start: 0x1000, bytes: &[0; 16], execute: true }])
        else {
            return;
        };
        let parameter = |name: &str, ty: &str| ParameterValue { name: name.to_string(), data_type: SignatureDataType::BuiltIn(ty.to_string()), comment: None };
        let signature = |parameters: Vec<ParameterValue>| StoredSignature { return_type: SignatureDataType::BuiltIn("int".to_string()), parameters, has_var_args: false };
        let alone = parameter_storage_facts(&program, &signature(vec![parameter("a", "int16")]));
        assert_eq!(alone.iter().map(|f| f.stack).collect::<Vec<_>>(), vec![None]);
        let after_a_word = parameter_storage_facts(&program, &signature(vec![parameter("n", "int"), parameter("a", "int16")]));
        assert_eq!(after_a_word.iter().map(|f| f.stack).collect::<Vec<_>>(), vec![None, Some((16, 16))]);
        assert!(after_a_word.iter().all(|f| !f.indirect));
        let ptr = SignatureDataType::Pointer { target: Some(Box::new(SignatureDataType::BuiltIn("int".to_string()))), length: 4 };
        let mut p3 = parameter("o", "int");
        p3.data_type = ptr;
        let behind = parameter_storage_facts(&program, &signature(vec![parameter("n", "int"), parameter("a", "int16"), p3]));
        assert_eq!(behind.iter().map(|f| f.stack).collect::<Vec<_>>(), vec![None, Some((16, 16)), Some((24, 4))]);
    }

    #[test]
    fn a_return_wider_than_eight_bytes_may_need_the_hidden_pointer_and_an_int_does_not() {
        let named = NamedTypeStore::new();
        for wide in ["u128", "i128", "uint16", "int16", "float16", "float10", "undefined12"] {
            assert!(may_return_in_memory(&SignatureDataType::BuiltIn(wide.to_string()), &named), "{wide}");
        }
        for narrow in ["int", "u32", "uint", "double", "undefined8", "undefined4", "char", "void"] {
            assert!(!may_return_in_memory(&SignatureDataType::BuiltIn(narrow.to_string()), &named), "{narrow}");
        }
    }

    /// What a program with no data organization of interest tells the decompiler: `named` bodies.
    fn program_types(named: Vec<(&str, NamedTypeDefinition)>) -> ProgramTypes {
        ProgramTypes {
            org: ProgramDataOrganization {
                char_size: 1,
                char_signed: true,
                wide_char_size: 2,
                short_size: 2,
                int_size: 4,
                long_size: 4,
                long_long_size: 8,
                float_size: 4,
                double_size: 8,
                long_double_size: 8,
                pointer_size: 8,
                size_alignment: Vec::new(),
            },
            named: Arc::new({
                let mut store = NamedTypeStore::new();
                for (name, definition) in named {
                    store.insert("/", name, definition);
                }
                store
            }),
            data_types: Arc::default(),
            building: Arc::default(),
            protos: Arc::default(),
        }
    }

    #[test]
    fn a_pointee_named_by_its_name_reuses_the_union_the_decompiler_already_has() {
        // `_RTL_RUN_ONCE`: the archive's signatures define it as a union, and a parameter that
        // points at it by name only must agree, or `findAdd` finds "a different definition"
        use crate::decompiler::core::fspec::tests::funcproto::{toy, World};
        let toy = toy();
        let mut world = World::new(&toy);
        let org = program_types(Vec::new());
        let mut env = world.env();
        let existing = env.types.get_type_union("_RTL_RUN_ONCE").unwrap();
        let found = incomplete_named(&mut env, &org, "", "_RTL_RUN_ONCE").unwrap();
        assert_eq!(found, existing);
        assert_eq!(env.types.get(found).metatype(), Metatype::Union);
    }

    #[test]
    fn a_pointee_named_by_its_name_reuses_the_structure_the_decompiler_already_has() {
        use crate::decompiler::core::fspec::tests::funcproto::{toy, World};
        let toy = toy();
        let mut world = World::new(&toy);
        let org = program_types(Vec::new());
        let mut env = world.env();
        let existing = env.types.get_type_struct("IMAGE_SECTION_HEADER").unwrap();
        assert_eq!(incomplete_named(&mut env, &org, "", "IMAGE_SECTION_HEADER").unwrap(), existing);
    }

    #[test]
    fn a_pointee_the_program_defines_as_a_union_is_an_incomplete_union() {
        // no type of the name yet: the program's named types say what it is going to be
        use crate::decompiler::core::fspec::tests::funcproto::{toy, World};
        use crate::program::model::data::function_definition_value::CompositeValue;
        let toy = toy();
        let mut world = World::new(&toy);
        let composite = CompositeValue { length: 8, alignment: 8, components: Vec::new() };
        let org = program_types(vec![
            ("_RTL_RUN_ONCE", NamedTypeDefinition::Union(composite.clone())),
            ("_LIST_ENTRY", NamedTypeDefinition::Structure(composite)),
        ]);
        let mut env = world.env();
        let union = incomplete_named(&mut env, &org, "", "_RTL_RUN_ONCE").unwrap();
        assert_eq!(env.types.get(union).metatype(), Metatype::Union);
        let structure = incomplete_named(&mut env, &org, "", "_LIST_ENTRY").unwrap();
        assert_eq!(env.types.get(structure).metatype(), Metatype::Struct);
        // a name nobody defines is an incomplete structure
        let unknown = incomplete_named(&mut env, &org, "", "_UNKNOWN").unwrap();
        assert_eq!(env.types.get(unknown).metatype(), Metatype::Struct);
    }

    /// `stat64` of an archive (`/stat.h`) and the `stat64` of the program's DWARF are two structures of the program's data type
    /// manager, so two types of the decompiler (stock casts a pointer to one passed for a pointer to the other); a name held in
    /// one category only stays the one type `getTypeStruct` makes.
    #[test]
    fn structures_of_one_name_in_two_categories_are_two_types_of_the_decompiler() {
        use crate::decompiler::core::fspec::tests::funcproto::{toy, World};
        use crate::program::model::data::function_definition_value::CompositeValue;
        let toy = toy();
        let mut world = World::new(&toy);
        let composite = CompositeValue { length: 144, alignment: 8, components: Vec::new() };
        let mut org = program_types(vec![("only_once", NamedTypeDefinition::Structure(composite.clone()))]);
        let mut store = NamedTypeStore::new();
        store.insert("/", "only_once", NamedTypeDefinition::Structure(composite.clone()));
        store.insert("/stat.h", "stat64", NamedTypeDefinition::Structure(composite.clone()));
        store.insert("/DWARF/bits/struct_stat.h", "stat64", NamedTypeDefinition::Structure(composite));
        org.named = Arc::new(store);
        let mut env = world.env();
        let archive = incomplete_named(&mut env, &org, "/stat.h", "stat64").unwrap();
        let dwarf = incomplete_named(&mut env, &org, "/DWARF/bits/struct_stat.h", "stat64").unwrap();
        assert_ne!(archive, dwarf);
        assert_eq!(incomplete_named(&mut env, &org, "/stat.h", "stat64").unwrap(), archive);
        assert_eq!(incomplete_named(&mut env, &org, "/DWARF/bits/struct_stat.h", "stat64").unwrap(), dwarf);
        let once = incomplete_named(&mut env, &org, "/", "only_once").unwrap();
        assert_eq!(env.types.get_type_struct("only_once").unwrap(), once);
    }

    /// `encodeCompositeFields` sends a bit-field component as `<bitfield>` and `TypeStruct::decodeFields` takes it: bit-fields
    /// that share a byte stay bit-fields of the structure, in that byte, next to the ordinary fields.
    #[test]
    fn bit_field_components_become_the_structures_bit_fields() {
        use crate::decompiler::core::fspec::tests::funcproto::{toy, World};
        use crate::program::model::data::function_definition_value::{BitFieldValue, ComponentValue, CompositeValue};
        let int = || SignatureDataType::BuiltIn("int".into());
        let component = |ordinal, offset, name: &str, length, bit_field| ComponentValue {
            ordinal,
            offset,
            field_name: Some(name.into()),
            data_type: int(),
            length,
            bit_field,
        };
        let composite = CompositeValue {
            length: 8,
            alignment: 4,
            components: vec![
                component(0, 0, "whole", 4, None),
                component(1, 4, "lo", 1, Some(BitFieldValue { bit_offset: 0, bit_size: 3 })),
                component(2, 4, "hi", 1, Some(BitFieldValue { bit_offset: 3, bit_size: 5 })),
                // a field of whole bytes is an ordinary field; one that does not fit in the structure is dropped
                component(3, 5, "mid", 1, Some(BitFieldValue { bit_offset: 0, bit_size: 8 })),
                component(4, 7, "past", 1, Some(BitFieldValue { bit_offset: 4, bit_size: 8 })),
            ],
        };
        let org = program_types(vec![("BF", NamedTypeDefinition::Structure(composite))]);
        let toy = toy();
        let mut world = World::new(&toy);
        let mut env = world.env();
        let bf = SignatureDataType::Named { kind: NamedTypeKind::Structure, category: "/".into(), name: "BF".into() };
        let ty = resolve_type(&bf, &mut env, &org).unwrap().unwrap();
        let data = env.types.get(ty).as_struct().unwrap().clone();
        assert!(env.types.get(ty).has_bitfields());
        let bits: Vec<_> = data.bitfields.iter().map(|b| (b.name.as_str(), b.bits.byte_offset, b.bits.least_sig_bit, b.bits.num_bits)).collect();
        assert_eq!(bits, vec![("lo", 4, 0, 3), ("hi", 4, 3, 5)]);
        let fields: Vec<_> = data.fields.iter().map(|f| (f.name.as_str(), f.offset)).collect();
        assert_eq!(fields, vec![("whole", 0), ("mid", 5)]);
    }

    /// A structure with a field that points back at it through its typedef (`FILE` of `_IO_FILE`'s `prev`): the typedef
    /// is made while the structure is still incomplete and takes its fields when the structure is complete
    /// (`resolveIncompleteTypedefs` at the end of `decodeTypeNoRef`), so a pointer to the typedef has fields to offer.
    #[test]
    fn a_typedef_made_over_an_incomplete_structure_gets_its_fields() {
        use crate::decompiler::core::fspec::tests::funcproto::{toy, World};
        use crate::program::model::data::function_definition_value::{ComponentValue, CompositeValue};
        let named = |kind, name: &str| SignatureDataType::Named { kind, category: "/".into(), name: name.into() };
        let field = |ordinal, offset, name: &str, data_type| ComponentValue {
            ordinal,
            offset,
            field_name: Some(name.into()),
            data_type,
            length: 4,
            bit_field: None,
        };
        let node = CompositeValue {
            length: 8,
            alignment: 4,
            components: vec![
                field(0, 0, "value", SignatureDataType::BuiltIn("int".into())),
                field(
                    1,
                    4,
                    "next",
                    SignatureDataType::Pointer { target: Some(Box::new(named(NamedTypeKind::Typedef, "NODE"))), length: 4 },
                ),
            ],
        };
        let org = program_types(vec![
            ("_NODE", NamedTypeDefinition::Structure(node)),
            ("NODE", NamedTypeDefinition::Typedef { target: named(NamedTypeKind::Structure, "_NODE"), length: 8 }),
        ]);
        let toy = toy();
        let mut world = World::new(&toy);
        let mut env = world.env();
        let ty = resolve_type(&named(NamedTypeKind::Typedef, "NODE"), &mut env, &org).unwrap().unwrap();
        assert_eq!(env.types.get(ty).name(), "NODE");
        let fields: Vec<_> = env.types.get(ty).as_struct().unwrap().fields.iter().map(|f| (f.name.clone(), f.offset)).collect();
        assert_eq!(fields, vec![("value".to_string(), 0), ("next".to_string(), 4)]);
        assert!(env.types.incomplete_typedefs().is_empty());
    }

    /// `PEXCEPTION_ROUTINE` (`windows_vs12_64.gdt`) is a typedef of a pointer to the typedef
    /// `EXCEPTION_ROUTINE` of the function definition of that name. The typedef has the function
    /// definition's length of -1, so `encodePointer` makes the pointer one to `undefined1`: a
    /// variable of the type is named `puVar`, not `pEVar` after the typedef's name.
    #[test]
    fn a_pointer_to_a_typedef_of_a_function_definition_points_at_undefined1() {
        use crate::decompiler::core::fspec::tests::funcproto::{toy, World};
        let named = |kind, name: &str| SignatureDataType::Named { kind, category: "/winnt.h".into(), name: name.into() };
        let routine = || named(NamedTypeKind::Typedef, "EXCEPTION_ROUTINE");
        let org = program_types(vec![
            ("EXCEPTION_ROUTINE", NamedTypeDefinition::Typedef { target: named(NamedTypeKind::FunctionDefinition, "EXCEPTION_ROUTINE"), length: 0 }),
            (
                "PEXCEPTION_ROUTINE",
                NamedTypeDefinition::Typedef {
                    target: SignatureDataType::Pointer { target: Some(Box::new(routine())), length: -1 },
                    length: -1,
                },
            ),
        ]);
        assert!(typedef_has_no_length("/", "EXCEPTION_ROUTINE", &org));
        assert!(!typedef_has_no_length("/", "PEXCEPTION_ROUTINE", &org), "a typedef of a pointer has a size");
        let toy = toy();
        let mut world = World::new(&toy);
        let mut env = world.env();
        let ty = resolve_type(&named(NamedTypeKind::Typedef, "PEXCEPTION_ROUTINE"), &mut env, &org).unwrap().unwrap();
        assert_eq!(env.types.get(ty).name(), "PEXCEPTION_ROUTINE");
        let mut base = String::new();
        env.types.print_name_base(ty, &mut base).unwrap();
        assert_eq!(base, "pu");
    }

    /// `/DWARF/size_t` (a typedef of the DWARF) and `/stddef.h/size_t` (the data type archive's) are two data types
    /// of the program, each with an id of its own, so the decompiler makes two types of them and never merges a
    /// variable of one with a variable of the other (`__cxa_demangle`'s `size_t *N` and `strlen`'s `size_t`).
    #[test]
    fn typedefs_of_one_name_in_two_categories_are_two_decompiler_types() {
        use crate::decompiler::core::fspec::tests::funcproto::{toy, World};
        let typedef = || NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn("int".into()), length: 4 };
        let mut org = program_types(Vec::new());
        org.named = Arc::new({
            let mut store = NamedTypeStore::new();
            store.insert("/DWARF", "size_t", typedef());
            store.insert("/stddef.h", "size_t", typedef());
            store
        });
        let named = |category: &str| SignatureDataType::Named { kind: NamedTypeKind::Typedef, category: category.into(), name: "size_t".into() };
        let toy = toy();
        let mut world = World::new(&toy);
        let mut env = world.env();
        let dwarf = resolve_type(&named("/DWARF"), &mut env, &org).unwrap().unwrap();
        let header = resolve_type(&named("/stddef.h"), &mut env, &org).unwrap().unwrap();
        assert_ne!(dwarf, header);
        assert_eq!((env.types.get(dwarf).name(), env.types.get(header).name()), ("size_t", "size_t"));
        // each is found again, not made twice
        assert_eq!(resolve_type(&named("/DWARF"), &mut env, &org).unwrap().unwrap(), dwarf);
        assert_eq!(resolve_type(&named("/stddef.h"), &mut env, &org).unwrap().unwrap(), header);
        // a pointer to one is not a pointer to the other
        let pointer = |category: &str| SignatureDataType::Pointer { target: Some(Box::new(named(category))), length: 8 };
        let to_dwarf = resolve_type(&pointer("/DWARF"), &mut env, &org).unwrap().unwrap();
        let to_header = resolve_type(&pointer("/stddef.h"), &mut env, &org).unwrap().unwrap();
        assert_ne!(to_dwarf, to_header);
    }

    /// The DWARF typedef `string` of `basic_string<...>` and the demangler's structure `std::string` are two types of
    /// the name: a pointer to the structure is not a pointer to the typedef (stock prints `(string *)&local`), and
    /// describing either again finds the type made, however many times.
    #[test]
    fn a_structure_is_not_the_typedef_of_its_name() {
        use crate::decompiler::core::fspec::tests::funcproto::{toy, World};
        use crate::program::model::data::function_definition_value::CompositeValue;
        let body = |length| NamedTypeDefinition::Structure(CompositeValue { length, alignment: 1, components: Vec::new() });
        let mut org = program_types(Vec::new());
        org.named = Arc::new({
            let mut store = NamedTypeStore::new();
            store.insert("/DWARF/string.h/std/__1", "basic_string", body(24));
            store.insert(
                "/DWARF/string.h/std/__1",
                "string",
                NamedTypeDefinition::Typedef {
                    target: SignatureDataType::Named {
                        kind: NamedTypeKind::Structure,
                        category: "/DWARF/string.h/std/__1".into(),
                        name: "basic_string".into(),
                    },
                    length: 24,
                },
            );
            store.insert("/Demangler/std", "string", body(1));
            store
        });
        let typedef = SignatureDataType::Named { kind: NamedTypeKind::Typedef, category: "/DWARF/string.h/std/__1".into(), name: "string".into() };
        let demangled = SignatureDataType::Named { kind: NamedTypeKind::Structure, category: "/Demangler/std".into(), name: "string".into() };
        let toy = toy();
        let mut world = World::new(&toy);
        let mut env = world.env();
        let typedef_type = resolve_type(&typedef, &mut env, &org).unwrap().unwrap();
        assert!(env.types.get(typedef_type).typedef().is_some());
        for _ in 0..2 {
            let structure = resolve_type(&demangled, &mut env, &org).unwrap().unwrap();
            assert_ne!(structure, typedef_type);
            assert!(env.types.get(structure).typedef().is_none());
            assert_eq!(env.types.get(structure).metatype(), Metatype::Struct);
            assert_eq!(env.types.get(structure).size(), 1);
            assert_eq!(resolve_type(&typedef, &mut env, &org).unwrap().unwrap(), typedef_type);
        }
    }

    /// A recovered prototype is committed back with the bare name of a class (`basic_string<...> *`). The program's store defines the
    /// class as an empty structure, which `encodeStructure` sends as one byte, so a pointer to the name points at a *complete*
    /// structure of one byte (pointer arithmetic on it is byte arithmetic), not at an incomplete name.
    #[test]
    fn a_bare_class_name_is_described_as_the_complete_structure() {
        use crate::decompiler::core::fspec::tests::funcproto::{toy, World};
        use crate::program::model::data::function_definition_value::CompositeValue;
        let empty = CompositeValue { length: 0, alignment: 1, components: Vec::new() };
        let org = program_types(vec![("basic_string<char>", NamedTypeDefinition::Structure(empty))]);
        let toy = toy();
        let mut world = World::new(&toy);
        let mut env = world.env();
        let name = SignatureDataType::BuiltIn("basic_string<char>".into());
        let pointer = SignatureDataType::Pointer { target: Some(Box::new(name.clone())), length: 8 };
        let ptr = resolve_type(&pointer, &mut env, &org).unwrap().unwrap();
        let DatatypeKind::Pointer(p) = env.types.get(ptr).kind() else { panic!("not a pointer") };
        let pointee = p.ptrto;
        assert_eq!(env.types.get(pointee).metatype(), Metatype::Struct);
        assert_eq!(env.types.get(pointee).size(), 1);
        assert!(!env.types.get(pointee).is_incomplete());
        // by value it has no storage: the signature is not applied
        let by_value = SignatureDataType::BuiltIn("basic_string<char>".into());
        assert!(has_no_storage(&by_value, &org.named));
        assert!(!has_no_storage(&pointer, &org.named));
        // a name nobody defines stays an unresolved built-in
        assert!(resolve_type(&SignatureDataType::BuiltIn("nonsense".into()), &mut env, &org).unwrap().is_none());
    }

    /// `__uint64` (`unsigned __int64` of the Microsoft demangler) is a typedef of `uint64_t`, an 8-byte unsigned integer: a signature
    /// that returns it is given to the decompiler by value, and a pointer to it points at the typedef.
    #[test]
    fn the_demangler_typedef_of_a_fixed_size_integer_is_given_to_the_decompiler() {
        use crate::decompiler::core::fspec::tests::funcproto::{toy, World};
        let org = program_types(vec![(
            "__uint64",
            NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn("uint64_t".into()), length: 8 },
        )]);
        let toy = toy();
        let mut world = World::new(&toy);
        let mut env = world.env();
        let typedef = SignatureDataType::Named { kind: NamedTypeKind::Typedef, category: String::new(), name: "__uint64".into() };
        let ty = resolve_type(&typedef, &mut env, &org).unwrap().unwrap();
        assert_eq!(env.types.get(ty).name(), "__uint64");
        assert_eq!((env.types.get(ty).size(), env.types.get(ty).metatype()), (8, Metatype::Uint));
        let pointer = SignatureDataType::Pointer { target: Some(Box::new(typedef)), length: 8 };
        let ptr = resolve_type(&pointer, &mut env, &org).unwrap().unwrap();
        assert_eq!(type_display_name(&env.types, ptr), "__uint64 *");
    }

    #[test]
    fn an_external_reference_without_a_function_is_a_shell_named_by_its_label() {
        let slot = CoreAddress::new(SpaceId(3), 0x1400697d8);
        let callee = shell_callee(&slot, "GetCurrentThreadId".to_string());
        assert_eq!(callee.display_name, "GetCurrentThreadId");
        assert!(callee.address == slot);
        assert!(callee.proto.store().is_none(), "a shell has no prototype");
    }

    #[test]
    fn simplification_styles_are_checked() {
        let mut d = DecompInterface::new();
        assert_eq!(d.get_simplification_style(), "decompile");
        assert!(d.set_simplification_style("normalize"));
        assert_eq!(d.get_simplification_style(), "normalize");
        assert!(!d.set_simplification_style("nonsense"));
        assert_eq!(d.get_simplification_style(), "normalize");
        assert!(d.get_last_message().unwrap().contains("nonsense"));
    }

    #[test]
    fn storage_is_not_assigned_to_zero_length_composites_or_the_default_type() {
        use crate::program::model::data::function_definition_value::CompositeValue;
        let composite = |length| CompositeValue { length, alignment: 1, components: Vec::new() };
        let named = |kind, name: &str| SignatureDataType::Named { kind, category: "/Demangler".into(), name: name.into() };
        let mut types = NamedTypeStore::new();
        types.insert("/Demangler", "empty", NamedTypeDefinition::Structure(composite(0)));
        types.insert("/Demangler", "empty_union", NamedTypeDefinition::Union(composite(0)));
        types.insert("/Demangler", "sized", NamedTypeDefinition::Structure(composite(12)));
        types.insert("/Demangler", "tag", NamedTypeDefinition::Typedef { target: SignatureDataType::Default, length: 1 });
        types.insert("/Demangler", "tag2", NamedTypeDefinition::Typedef { target: named(NamedTypeKind::Typedef, "tag"), length: 1 });
        types.insert("/Demangler", "word", NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn("int".into()), length: 4 });
        // the same name in another category is another type: the one of the signature's category counts
        types.insert("/", "sized", NamedTypeDefinition::Structure(composite(0)));
        assert!(!has_no_storage(&named(NamedTypeKind::Structure, "sized"), &types));
        assert!(has_no_storage(&SignatureDataType::Default, &types));
        assert!(has_no_storage(&named(NamedTypeKind::Structure, "empty"), &types));
        assert!(has_no_storage(&named(NamedTypeKind::Union, "empty_union"), &types));
        assert!(has_no_storage(&named(NamedTypeKind::Typedef, "tag"), &types));
        assert!(has_no_storage(&named(NamedTypeKind::Typedef, "tag2"), &types), "a typedef of a typedef of the default type");
        assert!(!has_no_storage(&named(NamedTypeKind::Structure, "sized"), &types));
        assert!(!has_no_storage(&named(NamedTypeKind::Typedef, "word"), &types));
        assert!(!has_no_storage(&named(NamedTypeKind::Typedef, "unknown"), &types));
        assert!(!has_no_storage(&SignatureDataType::BuiltIn("int".into()), &types));
        // a pointer to an empty class (`this`) is an ordinary pointer
        let ptr = SignatureDataType::Pointer { target: Some(Box::new(named(NamedTypeKind::Structure, "empty"))), length: 8 };
        assert!(!has_no_storage(&ptr, &types));
    }

    #[test]
    fn options_round_trip() {
        let mut d = DecompInterface::new();
        let mut o = DecompileOptions::new();
        o.set_eliminate_unreachable(false);
        assert!(d.set_options(o.clone()));
        assert_eq!(d.get_options(), &o);
        assert!(d.toggle_jump_loads(true));
    }

    #[test]
    fn without_a_program_the_decompiler_fails_to_start() {
        use crate::program::model::address::AddressSpace;
        let d = DecompInterface::new();
        let space = AddressSpace::new("ram", 64, 1, crate::program::model::address::AddressSpaceType::Ram, 0);
        let r = d.decompile_function_at(&Address::new(space, 0x1000), 0, &crate::util::task::DummyMonitor);
        assert!(r.failed_to_start());
        assert!(!r.decompile_completed());
        assert!(r.get_error_message().unwrap().contains("No program"));
        assert!(r.high_function().is_none());
    }

    /// `FunctionPrototype.grabFromFunction` reads `Function.getCallFixup`: the prototype handed to the
    /// decompiler is in-lined by the compiler spec's call-fixup of that name, so its calls are
    /// replaced by the fixup's p-code.
    #[test]
    fn a_functions_call_fixup_is_what_the_decompiler_is_told() {
        use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
        let code = [0xc3u8; 0x40];
        let Some(program) =
            x86_program("a_functions_call_fixup_is_what_the_decompiler_is_told", &[Block { name: "text", start: 0x1000, bytes: &code, execute: true }])
        else {
            return;
        };
        let entry = at(&program, 0x1000);
        let body = crate::program::model::address::AddressSet::from_start_end(entry.clone(), entry.clone());
        program
            .create_function("__security_check_cookie", &entry, &body, crate::program::model::symbol::SourceType::UserDefined)
            .unwrap();
        let id = crate::app::plugin::core::analysis::test_support::function(&program, 0x1000).unwrap().id();
        assert_eq!(function_facts(&program, &entry).unwrap().call_fixup, None);
        assert!(program.get_function_store().write().unwrap().set_call_fixup(id, Some("security_check_cookie")));
        let facts = function_facts(&program, &entry).unwrap();
        assert_eq!(facts.call_fixup.as_deref(), Some("security_check_cookie"));
    }

    /// `LocalSymbolMap.grabFromFunction`: a local variable in a register is sent as a name-locked
    /// symbol at its storage, used from `entry + firstUseOffset`; the function's facts carry its
    /// storage and first-use offset after the stack-frame locals.
    #[test]
    fn a_register_local_is_a_fact_with_its_storage_and_first_use_offset() {
        use crate::app::plugin::core::analysis::test_support::{at, function, x86_program, Block};
        use crate::program::database::function::{FrameDataType, StorageLocal};
        let code = [0x31u8, 0xc0, 0xc3];
        let Some(program) = x86_program(
            "a_register_local_is_a_fact_with_its_storage_and_first_use_offset",
            &[Block { name: "text", start: 0x1000, bytes: &code, execute: true }],
        ) else {
            return;
        };
        let entry = at(&program, 0x1000);
        let body = crate::program::model::address::AddressSet::from_start_end(entry.clone(), at(&program, 0x1002));
        program.create_function("f", &entry, &body, crate::program::model::symbol::SourceType::UserDefined).unwrap();
        let id = function(&program, 0x1000).unwrap().id();
        let local = StorageLocal {
            name: "counter".to_string(),
            data_type: FrameDataType::Defined("int".to_string()),
            storage: StorageVarnode { space: "register".to_string(), offset: 0x30, size: 4 },
            first_use_offset: 2,
            source: SourceType::Imported,
        };
        assert!(program.get_function_store().write().unwrap().add_storage_local(id, local));
        let facts = function_facts(&program, &entry).unwrap();
        let [fact] = facts.locals.as_slice() else { panic!("{:?}", facts.locals) };
        assert_eq!(fact.name, "counter");
        assert_eq!(fact.storage, LocalStorage::Space { space: "register".to_string(), offset: 0x30, first_use_offset: 2 });
        assert_eq!((fact.length, fact.data_type.as_deref()), (4, Some("int")));

        // the decompiler is given the symbol: a type-locked local that nothing uses is still declared
        let mut decompiler = DecompInterface::new();
        decompiler.toggle_c_code(true);
        assert!(decompiler.open_program(&program));
        let results = decompiler.decompile_function_at(&entry, 60, &crate::util::task::DummyMonitor);
        let c = results.get_c_code().unwrap_or_else(|| panic!("{:?}", results.get_error_message())).to_string();
        assert!(c.contains("int counter;"), "{c}");
    }

    #[test]
    fn a_frame_variable_type_name_the_program_defines_is_that_named_type() {
        let mut named = NamedTypeStore::new();
        named.insert(
            "/",
            "c_longdouble",
            NamedTypeDefinition::Typedef { target: SignatureDataType::BuiltIn("double".to_string()), length: 8 },
        );
        assert!(matches!(
            frame_signature_type("c_longdouble", &named),
            SignatureDataType::Named { kind: NamedTypeKind::Typedef, name, .. } if name == "c_longdouble"
        ));
        match frame_signature_type("c_longdouble *", &named) {
            SignatureDataType::Pointer { target: Some(t), .. } => {
                assert!(matches!(*t, SignatureDataType::Named { kind: NamedTypeKind::Typedef, .. }));
            }
            other => panic!("not a pointer: {other:?}"),
        }
        // a name the program does not define is a built-in
        assert!(matches!(frame_signature_type("int", &named), SignatureDataType::BuiltIn(_)));
    }

    #[test]
    fn a_frame_variable_type_name_is_a_built_in_or_a_pointer_to_one() {
        assert!(matches!(frame_signature_type("int", &Default::default()), SignatureDataType::BuiltIn(n) if n == "int"));
        match frame_signature_type("char * *", &Default::default()) {
            SignatureDataType::Pointer { target: Some(inner), .. } => match *inner {
                SignatureDataType::Pointer { target: Some(base), .. } => {
                    assert!(matches!(*base, SignatureDataType::BuiltIn(n) if n == "char"));
                }
                other => panic!("not a pointer: {other:?}"),
            },
            other => panic!("not a pointer: {other:?}"),
        }
    }

    /// `FunctionPrototype.grabFromFunction`: the `extrapop` sent for a function is its purge plus the model's stack shift when the purge is known (a
    /// `__thiscall` that returns with `ret 8` pops 12 with its return address), else the model's own.
    #[test]
    fn the_extrapop_of_a_function_is_its_purge_and_the_models_stack_shift() {
        use crate::app::plugin::core::analysis::test_support::{at, program_of_language, Block};
        use crate::program::model::address::AddressSet;
        let Some(program) = program_of_language(
            "the_extrapop_of_a_function_is_its_purge_and_the_models_stack_shift",
            "x86:LE:32:default",
            &[Block { name: ".text", start: 0x1000, bytes: &[0xc2, 0x08, 0x00], execute: true }],
        ) else {
            return;
        };
        let entry = at(&program, 0x1000);
        let body = AddressSet::from_start_end(entry.clone(), at(&program, 0x1002));
        program.create_function("f", &entry, &body, SourceType::Default).unwrap();
        let extra_pop = |convention: Option<&str>, purge: i32| {
            {
                let functions = program.get_function_store();
                let mut functions = functions.write().unwrap();
                let id = functions.function_at(&entry).unwrap().id();
                functions.set_calling_convention(id, convention);
                functions.set_stack_purge_size(id, purge);
            }
            function_facts(&program, &entry).unwrap().extra_pop
        };
        assert_eq!(extra_pop(Some("__thiscall"), 8), 12);
        assert_eq!(extra_pop(Some("__stdcall"), 0), 4);
        assert_eq!(extra_pop(Some("__cdecl"), 0), 4);
        // an unknown purge is the model's extrapop, which `__cdecl` has and `__thiscall` has not
        assert_eq!(extra_pop(Some("__cdecl"), UNKNOWN_STACK_DEPTH_CHANGE), 4);
        assert_eq!(extra_pop(Some("__thiscall"), UNKNOWN_STACK_DEPTH_CHANGE), UNKNOWN_EXTRAPOP);
        assert_eq!(extra_pop(Some("__thiscall"), INVALID_STACK_DEPTH_CHANGE), UNKNOWN_EXTRAPOP);
    }
}
