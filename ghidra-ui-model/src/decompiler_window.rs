//! The Decompiler window (Java `DecompilerProvider`, `DecompilerPanel`, `ClangLayoutController`): the C of
//! the function at the current location as styled lines.
//!
//! [`DecompilerText`] turns the decompiler's markup (`DecompileResults::get_c_code_markup`, printed into
//! lines by `PrettyPrinter`) into [`StyledRun`]s: each token takes its theme color id from
//! `DecompileOptions` (`syntax_color_id`), a function name takes the layout controller's function color,
//! and a token with an address is a link.
//!
//! # Links
//!
//! * `addr:<hex>` is the address of the token's p-code op (a click moves the current location there);
//! * `goto:<callee>` is a function name in a direct call, `<callee>` the entry of the called function
//!   (a double click goes there). When the token also has an address, the link is
//!   `goto:<callee>@<address>` so that a single click can still move the location to the call.
//!
//! All numbers are lower-case hex without a prefix. Indentation is a plain run.

use ghidra_rs::app::decompiler::decompile_options::{syntax_color_id, BACKGROUND_COLOR_ID, EXTERNAL_FUNCTION_COLOR_ID};
use ghidra_rs::app::decompiler::{clang_token, ClangToken, ClangTokenKind, DecompInterface, DecompileOptions, DecompileResults, PrettyPrinter};
use ghidra_rs::docking::ProviderId;
use ghidra_rs::program::database::ProgramDB;
use ghidra_rs::program::model::address::Address;
use ghidra_rs::util::exception::CancelledException;
use ghidra_rs::util::task::{CancelledListener, TaskMonitor};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::demo_tool::NEXT_TASK;
use crate::events::{UiEvent, UiEventQueue};
use crate::program_import::LiveProgram;
use crate::view_models::{StyledRun, TextModel};

/// The theme color id of a call to a function of the program (`SymbolInspector`'s color of a function
/// symbol, which `ClangLayoutController.getFunctionColor` uses for a function that is not external).
pub const FUNCTION_COLOR_ID: &str = "color.fg.listing.function.name";
/// The theme color id of a call to a thunk of the program (`SymbolInspector`'s color of a thunk).
pub const THUNK_COLOR_ID: &str = "color.fg.listing.function.name.thunk";
/// The theme color id of an error message (`DecompileOptions.getErrorColor`).
pub const ERROR_COLOR_ID: &str = "color.fg.decompiler.error";
/// The theme color id of the window's background, for a renderer to paint (`DecompileOptions`).
pub const BACKGROUND: &str = BACKGROUND_COLOR_ID;

/// What `ClangLayoutController.getFunctionColor` sees of the function a name token stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Callee {
    /// A function of the program.
    Function,
    /// A thunk of the program.
    Thunk,
    /// An external function, or a thunk of one: all of them one color.
    External,
    /// No function (`isValidFunction` is false): the token takes `syntaxColor[FUNCTION_COLOR]`, which
    /// is unset, so the error color.
    Invalid,
}

/// The lines of the Decompiler window: styled runs, built once, handed out one line at a time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DecompilerText {
    lines: Vec<Vec<StyledRun>>,
    /// The entry of the function shown, if the text is a decompile.
    entry: Option<u64>,
}

impl DecompilerText {
    /// The text of a decompile, without a program to look the called functions up in: every function
    /// name is a call to a function of the program.
    pub fn from_results(results: &DecompileResults) -> Self {
        Self::build(results, &|_| Callee::Function)
    }

    /// The text of a decompile of a function of `program`: a function name is colored by what it calls
    /// (an external function, or a thunk of one, in the external function color).
    pub fn from_results_in(results: &DecompileResults, program: &ProgramDB) -> Self {
        Self::build(results, &|entry| classify(program, entry))
    }

    /// A message in place of C (`EmptyDecompileData`, `DecompileData.getErrorMessage`): one run per
    /// line, in the error color when `error`, else in the toolkit's text color.
    pub fn message(text: &str, error: bool) -> Self {
        let color = error.then(|| ERROR_COLOR_ID.to_owned());
        let lines = text.split('\n').map(|l| vec![StyledRun { text: l.to_owned(), color_id: color.clone(), ..StyledRun::default() }]).collect();
        Self { lines, entry: None }
    }

    /// The entry point of the function shown, `None` for a message.
    pub fn function_entry(&self) -> Option<u64> {
        self.entry
    }

    /// The text of line `index` as one string (indentation and tokens), empty when out of range.
    pub fn line_text(&self, index: usize) -> String {
        self.lines.get(index).map(|runs| runs.iter().map(|r| r.text.as_str()).collect()).unwrap_or_default()
    }

    fn build(results: &DecompileResults, callee: &dyn Fn(&Address) -> Callee) -> Self {
        let Some(markup) = results.get_c_code_markup() else {
            return Self::message(results.get_error_message().unwrap_or("Unknown Error"), true);
        };
        let printer = PrettyPrinter::without_function(markup, None);
        let mut lines = Vec::with_capacity(printer.get_lines().len());
        for line in printer.get_lines() {
            let mut runs = Vec::with_capacity(line.get_num_tokens() + 1);
            let indent = line.get_indent_string();
            if !indent.is_empty() {
                runs.push(StyledRun::plain(indent));
            }
            for token in line.get_all_tokens() {
                runs.push(run_of(token.as_ref(), callee));
            }
            lines.push(runs);
        }
        Self { lines, entry: results.function_entry().map(|a| a.offset() as u64) }
    }
}

impl TextModel for DecompilerText {
    fn line_count(&self) -> usize {
        self.lines.len()
    }

    fn line(&self, index: usize) -> Vec<StyledRun> {
        self.lines.get(index).cloned().unwrap_or_default()
    }
}

/// A [`DecompilerText`] shared between the window and the controller that swaps it.
#[derive(Clone, Default)]
pub struct SharedDecompilerText(Arc<Mutex<DecompilerText>>);

impl SharedDecompilerText {
    /// Shares `text`.
    pub fn new(text: DecompilerText) -> Self {
        Self(Arc::new(Mutex::new(text)))
    }

    fn lock(&self) -> MutexGuard<'_, DecompilerText> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Replaces the text every holder shows.
    pub fn set(&self, text: DecompilerText) {
        *self.lock() = text;
    }

    /// The entry of the function shown, `None` for a message.
    pub fn function_entry(&self) -> Option<u64> {
        self.lock().function_entry()
    }

    /// The text of line `index`, empty when out of range.
    pub fn line_text(&self, index: usize) -> String {
        self.lock().line_text(index)
    }
}

impl TextModel for SharedDecompilerText {
    fn line_count(&self) -> usize {
        self.lock().line_count()
    }

    fn line(&self, index: usize) -> Vec<StyledRun> {
        self.lock().line(index)
    }
}

/// The run of one token: its text, theme color and link.
fn run_of(token: &dyn ClangToken, callee: &dyn Fn(&Address) -> Callee) -> StyledRun {
    let site = token.get_min_address().map(|a| a.offset() as u64);
    let mut run = StyledRun { text: token.get_text().to_owned(), ..StyledRun::default() };
    run.link = site.map(|a| format!("addr:{a:x}"));
    if token.kind() == ClangTokenKind::FuncName {
        match token.callee_entry() {
            Some(entry) => {
                let target = entry.offset() as u64;
                run.color_id = Some(function_color(callee(&entry)).to_owned());
                run.link = Some(match site {
                    Some(site) => format!("goto:{target:x}@{site:x}"),
                    None => format!("goto:{target:x}"),
                });
            }
            // the name in the function's own prototype (`DecompilerUtils.getFunction`: `parent instanceof
            // ClangFuncProto`) takes the color of the function, whatever its text says
            None if in_prototype(token) => run.color_id = Some(function_color(Callee::Function).to_owned()),
            None => run.color_id = Some(function_color(Callee::Invalid).to_owned()),
        }
        return run;
    }
    // `ClangLayoutController.getTokenColor`: the syntax color, the error color when it has none
    run.color_id = Some(syntax_color_id(token.get_syntax_type()).unwrap_or_else(|| syntax_color_id(clang_token::ERROR_COLOR).unwrap_or(ERROR_COLOR_ID)).to_owned());
    run
}

/// Whether a function-name token is the name in the function's own prototype. The Rust markup tree keeps
/// no parent links, so this is `DecompilerUtils.getFunction`'s other test turned round: a name that belongs
/// to a `ClangStatement` stands for a p-code op (the call), and the name in a `ClangFuncProto` for none.
fn in_prototype(token: &dyn ClangToken) -> bool {
    token.get_pcode_op().is_none()
}

fn function_color(callee: Callee) -> &'static str {
    match callee {
        Callee::Function => FUNCTION_COLOR_ID,
        Callee::Thunk => THUNK_COLOR_ID,
        Callee::External => EXTERNAL_FUNCTION_COLOR_ID,
        Callee::Invalid => ERROR_COLOR_ID,
    }
}

/// `DecompilerUtils.getFunction` then `getFunctionColor`: the function at `entry` (an external one
/// through a thunk too).
fn classify(program: &ProgramDB, entry: &Address) -> Callee {
    let store = program.get_function_store();
    let store = store.read().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(function) = store.function_at(entry) else { return Callee::Invalid };
    if function.is_external() {
        return Callee::External;
    }
    if !function.is_thunk() {
        return Callee::Function;
    }
    // `getThunkedFunction(true)`: follow the chain to the end
    let (mut id, mut hops) = (function.thunk_target(), 0);
    while let Some(next) = id.filter(|_| hops < 32) {
        if store.is_external(next) {
            return Callee::External;
        }
        id = store.function(next).and_then(|f| f.thunk_target());
        hops += 1;
    }
    Callee::Thunk
}

// ---- following the location ------------------------------------------------------------------

/// The domain object id of the program in `UiEvent::LocationChanged` (the tool shows one program).
pub const PROGRAM_OBJECT: u64 = 1;

/// Java's default `Decompiler Timeout (secs)` option.
pub const DEFAULT_TIMEOUT_SECS: i32 = 30;

/// What the session does for a clicked link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkAction {
    /// Nothing to do.
    None,
    /// Move the current location to the address (a click; no history entry).
    Location(u64),
    /// Go to the address (a double click on a function name; the history gets an entry, so Back works).
    GoTo(u64),
}

/// A provider that turns a clicked text link into navigation (see [`crate::UiSession::text_link_activated`]).
pub trait TextLinkHandler: Send {
    /// A link of a run was clicked (`double_click` false) or double-clicked.
    fn link_activated(&mut self, link: &str, double_click: bool) -> LinkAction;
}

/// A [`TaskMonitor`] a controller cancels from another thread.
struct CancelFlag(AtomicBool);

impl TaskMonitor for CancelFlag {
    fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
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
        true
    }
    fn check_cancelled(&self) -> Result<(), CancelledException> {
        if self.is_cancelled() {
            return Err(CancelledException::default());
        }
        Ok(())
    }
    fn increment_progress(&self, _amount: i64) {}
    fn get_progress(&self) -> i64 {
        -1
    }
    fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }
    fn add_cancelled_listener(&self, _listener: Box<dyn CancelledListener>) {}
    fn remove_cancelled_listener(&self, _listener: &dyn CancelledListener) {}
    fn set_cancel_enabled(&self, _enabled: bool) {}
    fn is_cancel_enabled(&self) -> bool {
        true
    }
    fn clear_cancelled(&self) {
        self.0.store(false, Ordering::Release);
    }
}

/// One decompile request (Java `DecompileRunnable`).
struct Job {
    task: u64,
    entry: u64,
    cancel: Arc<CancelFlag>,
    /// Cleared by the worker when the decompile failed, so that the same function decompiles again
    /// when the location returns to it (`DecompileData.contains` is false without results).
    ok: Arc<AtomicBool>,
}

/// What the worker needs to run a [`Job`].
struct Request {
    job: Job,
    options: DecompileOptions,
    timeout_secs: i32,
}

/// The controller of the Decompiler window (Java `DecompilerController` and `DecompilerManager`):
/// follows the current location, decompiles the function there on a worker thread, and swaps the text
/// the window shows. One worker runs at a time; a newer request cancels the older ones, whose results
/// are dropped.
pub struct DecompilerController {
    program: LiveProgram,
    events: UiEventQueue,
    text: SharedDecompilerText,
    /// The provider showing the text; `0` until [`Self::set_provider`] (no provider has id 0).
    provider: Arc<AtomicU64>,
    requests: Sender<Request>,
    /// The function shown, or being decompiled: what a location in it needs no new decompile of.
    current: Option<Job>,
    options: DecompileOptions,
    timeout_secs: i32,
    last_task: Option<u64>,
}

/// A [`DecompilerController`] shared between the listing's location listener, the edit actions and the
/// session. Cheap to clone. Calls lock the controller for their duration only; none of them waits for
/// the worker.
#[derive(Clone)]
pub struct DecompilerHandle(Arc<Mutex<DecompilerController>>);

impl DecompilerHandle {
    fn lock(&self) -> MutexGuard<'_, DecompilerController> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The text the window shows (hand it to `ViewModelBox::Text`).
    pub fn text(&self) -> SharedDecompilerText {
        self.lock().text.clone()
    }

    /// Tells the controller which provider shows the text, so that it can post `ViewChanged`.
    pub fn set_provider(&self, provider: ProviderId) {
        self.lock().set_provider(provider);
    }

    /// [`DecompilerController::location_changed`].
    pub fn location_changed(&self, address: u64) {
        self.lock().location_changed(address);
    }

    /// [`DecompilerController::domain_changed`].
    pub fn domain_changed(&self) {
        self.lock().domain_changed();
    }

    /// [`DecompilerController::link_activated`].
    pub fn link_activated(&self, link: &str, double_click: bool) -> LinkAction {
        self.lock().link_activated(link, double_click)
    }

    /// [`DecompilerController::set_options`].
    pub fn set_options(&self, options: DecompileOptions) {
        self.lock().set_options(options);
    }

    /// [`DecompilerController::set_timeout_secs`].
    pub fn set_timeout_secs(&self, secs: i32) {
        self.lock().set_timeout_secs(secs);
    }

    /// The id of the last task started (its `TaskDone` ends the decompile), if any.
    pub fn last_task(&self) -> Option<u64> {
        self.lock().last_task
    }
}

impl TextLinkHandler for DecompilerHandle {
    fn link_activated(&mut self, link: &str, double_click: bool) -> LinkAction {
        DecompilerHandle::link_activated(self, link, double_click)
    }
}

impl DecompilerController {
    /// A controller for `program` (Java `DecompilerController` of the provider): the window starts out
    /// saying `No Function`. The worker thread opens the program in a `DecompInterface` once and keeps
    /// it, as `Decompiler` does, and ends when the last handle is dropped.
    pub fn handle(program: LiveProgram, events: UiEventQueue) -> DecompilerHandle {
        let text = SharedDecompilerText::new(DecompilerText::message(NO_FUNCTION, false));
        let provider = Arc::new(AtomicU64::new(0));
        let (requests, receiver) = std::sync::mpsc::channel();
        let worker = Worker { program: program.program().clone(), text: text.clone(), events: events.clone(), provider: provider.clone() };
        std::thread::Builder::new().name("decompiler".into()).spawn(move || worker.run(receiver)).expect("the decompiler thread starts");
        DecompilerHandle(Arc::new(Mutex::new(Self {
            program,
            events,
            text,
            provider,
            requests,
            current: None,
            options: DecompileOptions::new(),
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            last_task: None,
        })))
    }

    /// Tells the controller which provider shows the text.
    pub fn set_provider(&mut self, provider: ProviderId) {
        self.provider.store(provider.0, Ordering::Release);
    }

    /// The options of later decompiles (Java `setOptions`). The function shown stays as it is.
    pub fn set_options(&mut self, options: DecompileOptions) {
        self.options = options;
    }

    /// The seconds after which a decompile gives up (zero or less: no limit).
    pub fn set_timeout_secs(&mut self, secs: i32) {
        self.timeout_secs = secs;
    }

    /// The current location is `address` (a listing cursor move, Java `locationChanged`). In the
    /// function being shown, or being decompiled, nothing happens; in another function that function is
    /// decompiled and any decompile in flight is cancelled; outside any function the window says
    /// `No Function` and nothing is decompiled.
    pub fn location_changed(&mut self, address: u64) {
        let Some(entry) = self.function_containing(address) else {
            if let Some(job) = self.current.take() {
                job.cancel.cancel();
            }
            if self.text.function_entry().is_some() || self.text.line_text(0) != NO_FUNCTION {
                self.text.set(DecompilerText::message(NO_FUNCTION, false));
                self.view_changed();
            }
            return;
        };
        if self.current.as_ref().is_some_and(|j| j.entry == entry && j.ok.load(Ordering::Acquire)) {
            return;
        }
        self.start(entry);
    }

    /// The program changed (an edit): the function shown decompiles again, and the old text stays up
    /// until the new one is ready (Java `DecompilerController.refreshDisplay`).
    pub fn domain_changed(&mut self) {
        if let Some(entry) = self.current.as_ref().map(|j| j.entry) {
            self.start(entry);
        }
    }

    /// A link of the window was clicked (see the module docs for their forms). A click on an address
    /// (the call of a function name too) moves the current location there, which posts
    /// `UiEvent::LocationChanged`; a double click on a function name goes to the function.
    pub fn link_activated(&mut self, link: &str, double_click: bool) -> LinkAction {
        let hex = |s: &str| u64::from_str_radix(s, 16).ok();
        let location = |this: &mut Self, address: u64| {
            this.events.post(UiEvent::LocationChanged { object: PROGRAM_OBJECT, address });
            LinkAction::Location(address)
        };
        if let Some(rest) = link.strip_prefix("goto:") {
            let (callee, site) = match rest.split_once('@') {
                Some((callee, site)) => (hex(callee), hex(site)),
                None => (hex(rest), None),
            };
            return match (double_click, callee, site) {
                (true, Some(callee), _) => LinkAction::GoTo(callee),
                (false, _, Some(site)) => location(self, site),
                _ => LinkAction::None,
            };
        }
        match link.strip_prefix("addr:").and_then(hex) {
            Some(address) => location(self, address),
            None => LinkAction::None,
        }
    }

    /// The id of the last task started.
    pub fn last_task(&self) -> Option<u64> {
        self.last_task
    }

    fn function_containing(&self, address: u64) -> Option<u64> {
        use ghidra_rs::program::model::lang::language::Language;
        let program = self.program.program();
        let at = Address::new(program.get_language().get_default_space(), address as i64);
        let store = program.get_function_store();
        let store = store.read().unwrap_or_else(std::sync::PoisonError::into_inner);
        let function = store.function_containing(&at)?;
        (!function.is_external()).then(|| function.entry().offset() as u64)
    }

    /// Cancels what is running and queues a decompile of the function at `entry`.
    fn start(&mut self, entry: u64) {
        if let Some(old) = self.current.take() {
            old.cancel.cancel();
        }
        let task = NEXT_TASK.fetch_add(1, Ordering::Relaxed);
        let job = Job { task, entry, cancel: Arc::new(CancelFlag(AtomicBool::new(false))), ok: Arc::new(AtomicBool::new(true)) };
        let request = Request {
            job: Job { task, entry, cancel: job.cancel.clone(), ok: job.ok.clone() },
            options: self.options.clone(),
            timeout_secs: self.timeout_secs,
        };
        self.events.set_task_kind(task, crate::events::TaskKind::Decompile);
        self.events.post(UiEvent::TaskProgress { task, message: format!("Decompiling function at {entry:x}..."), progress: 0, maximum: 0 });
        self.last_task = Some(task);
        self.current = Some(job);
        if self.requests.send(request).is_err() {
            // the worker is gone (it panicked outside a decompile): say so rather than wait for it
            self.text.set(DecompilerText::message("The decompiler stopped", true));
            self.events.post(UiEvent::TaskDone { task, cancelled: false, error: Some("The decompiler stopped".into()) });
            self.view_changed();
        }
    }

    fn view_changed(&self) {
        let provider = self.provider.load(Ordering::Acquire);
        if provider != 0 {
            self.events.post(UiEvent::ViewChanged(provider));
        }
    }
}

const NO_FUNCTION: &str = "No Function";

/// The worker thread: one `DecompInterface` over the program, requests one at a time.
struct Worker {
    program: Arc<ProgramDB>,
    text: SharedDecompilerText,
    events: UiEventQueue,
    provider: Arc<AtomicU64>,
}

impl Worker {
    fn run(self, requests: Receiver<Request>) {
        let mut iface = DecompInterface::new();
        let opened = iface.open_program(&self.program);
        let open_error = iface.get_last_message().map(str::to_owned);
        iface.toggle_c_code(true);
        let mut options = DecompileOptions::new();
        while let Ok(request) = requests.recv() {
            let Request { job, options: wanted, timeout_secs } = request;
            if job.cancel.is_cancelled() {
                self.events.post(UiEvent::TaskDone { task: job.task, cancelled: true, error: None });
                continue;
            }
            if wanted != options {
                iface.set_options(wanted.clone());
                options = wanted;
            }
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if !opened {
                    return Err(open_error.clone().unwrap_or_else(|| "The decompiler could not open the program".into()));
                }
                let at = {
                    use ghidra_rs::program::model::lang::language::Language;
                    Address::new(self.program.get_language().get_default_space(), job.entry as i64)
                };
                let results = iface.decompile_function_at(&at, timeout_secs, job.cancel.as_ref());
                if results.is_cancelled() {
                    return Ok(None);
                }
                match results.get_c_code_markup() {
                    Some(_) if results.decompile_completed() => Ok(Some(DecompilerText::from_results_in(&results, &self.program))),
                    _ => Err(results.get_error_message().unwrap_or("Unknown Error").to_owned()),
                }
            }));
            let outcome = outcome.unwrap_or_else(|payload| {
                Err(payload
                    .downcast_ref::<&str>()
                    .map(|m| (*m).to_owned())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "the decompiler panicked".into()))
            });
            // a newer request (or a move out of the function) may have cancelled this one meanwhile
            let cancelled = job.cancel.is_cancelled();
            match outcome {
                Ok(Some(text)) if !cancelled => self.show(text),
                Err(message) if !cancelled => {
                    job.ok.store(false, Ordering::Release);
                    self.show(DecompilerText::message(&message, true));
                }
                _ => {}
            }
            self.events.post(UiEvent::TaskDone { task: job.task, cancelled, error: None });
        }
    }

    fn show(&self, text: DecompilerText) {
        self.text.set(text);
        let provider = self.provider.load(Ordering::Acquire);
        if provider != 0 {
            self.events.post(UiEvent::ViewChanged(provider));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghidra_rs::app::decompiler::{DecompInterface, DecompileOptions};
    use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
    use ghidra_rs::decompiler::core::address::Address as CoreAddress;
    use ghidra_rs::decompiler::core::arch::{Architecture, ProgramDbDecompilerProgram};
    use ghidra_rs::util::task::DummyMonitor;
    use std::path::{Path, PathBuf};

    use crate::program_import::{import_elf, AnalysisMode};

    fn fixtures() -> PathBuf {

        ghidra_rs::app::decompiler::decomp_interface::deterministic_decompile_limits();
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures")
    }

    fn code_address(program: &ProgramDB, offset: u64) -> Address {
        let decomp = ProgramDbDecompilerProgram::new(program).unwrap();
        let code = Architecture::from_program(&decomp).unwrap().default_code_space();
        decomp.to_model_address(&CoreAddress::new(code, offset)).unwrap()
    }

    /// `(entry, name, C text)` of the golden C of a fixture, in entry order.
    fn golden_c(dir: &Path) -> Vec<(u64, String, String)> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            let file = path.file_name().unwrap().to_string_lossy().to_string();
            let Some(stem) = file.strip_suffix(".c") else { continue };
            let (entry, name) = stem.split_once('_').unwrap();
            let text = std::fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
            out.push((u64::from_str_radix(entry, 16).unwrap(), name.to_string(), text));
        }
        out.sort();
        out
    }

    /// The text without the blank lines around it and without trailing blanks (as `decompiler_c_output`).
    fn trimmed(text: &str) -> String {
        text.trim_matches('\n').lines().map(str::trim_end).collect::<Vec<_>>().join("\n")
    }

    /// The functions of `funcs-O2` whose C is exactly stock's (`O2_MUST_MATCH` of `decompiler_c_output`).
    const EXACT: [&str; 14] = [
        "_start",
        "_dl_relocate_static_pie",
        "deregister_tm_clones",
        "register_tm_clones",
        "__do_global_dtors_aux",
        "triple",
        "leaf_add",
        "apply",
        "classify",
        "die",
        "_fini",
        "main",
        "fact",
        "_init",
    ];

    fn imported() -> Option<(crate::program_import::ImportedProgram, PathBuf)> {
        let dist = require_ghidra_distribution("decompiler_window")?;
        let imported = import_elf(&fixtures().join("elf/funcs-O2"), &dist, AnalysisMode::Default).unwrap();
        Some((imported, dist))
    }

    /// Decompiles each of `entries` as the goldens were made (`decompiler_c_output::compare_fixture`).
    fn decompile(program: &ProgramDB, entry: u64) -> DecompileResults {
        let mut iface = DecompInterface::new();
        let mut options = DecompileOptions::new();
        options.set_proto_eval_model("default");
        assert!(iface.set_options(options));
        assert!(iface.open_program(program));
        assert!(iface.toggle_c_code(true));
        iface.decompile_function_at(&code_address(program, entry), 0, &DummyMonitor)
    }

    #[test]
    fn the_decompiler_window_shows_stocks_c() {
        let Some((imported, _)) = imported() else { return };
        let program = imported.live.as_ref().expect("a live program").program();
        let gold = golden_c(&fixtures().join("elf/funcs-O2.ghidra-c"));
        let mut iface = DecompInterface::new();
        let mut options = DecompileOptions::new();
        options.set_proto_eval_model("default");
        assert!(iface.set_options(options));
        assert!(iface.open_program(program));
        assert!(iface.toggle_c_code(true));
        let mut checked = 0;
        for (entry, name, stock) in &gold {
            if !EXACT.contains(&name.as_str()) {
                continue;
            }
            let results = iface.decompile_function_at(&code_address(program, *entry), 0, &DummyMonitor);
            assert!(results.decompile_completed(), "{name}: {:?}", results.get_error_message());
            for text in [DecompilerText::from_results(&results), DecompilerText::from_results_in(&results, program)] {
                let shown: Vec<String> = (0..text.line_count()).map(|i| text.line(i).iter().map(|r| r.text.as_str()).collect::<String>()).collect();
                assert_eq!(trimmed(&shown.join("\n")), trimmed(stock), "{name}");
                assert_eq!(text.function_entry(), Some(*entry), "{name}");
            }
            checked += 1;
        }
        assert_eq!(checked, EXACT.len(), "a golden function is missing");
    }

    #[test]
    fn the_styles_of_main_follow_the_tokens() {
        let Some((imported, _)) = imported() else { return };
        let program = imported.live.as_ref().expect("a live program").program();
        let gold = golden_c(&fixtures().join("elf/funcs-O2.ghidra-c"));
        let (entry, _, _) = gold.iter().find(|(_, n, _)| n == "main").expect("main");
        let results = decompile(program, *entry);
        let text = DecompilerText::from_results_in(&results, program);
        let runs: Vec<StyledRun> = (0..text.line_count()).flat_map(|i| text.line(i)).collect();

        let ret = runs.iter().find(|r| r.text == "return").expect("a return");
        assert_eq!(ret.color_id.as_deref(), Some("color.fg.decompiler.keyword"));

        // a call: a goto link to the callee's entry, carrying the call's address, in a function color
        let call = runs.iter().find(|r| r.link.as_deref().is_some_and(|l| l.starts_with("goto:"))).expect("a call");
        let link = call.link.as_deref().unwrap();
        let (callee, site) = link["goto:".len()..].split_once('@').expect("the call site");
        let callee = u64::from_str_radix(callee, 16).unwrap();
        u64::from_str_radix(site, 16).expect("a hex call site");
        let store = program.get_function_store();
        let store = store.read().unwrap();
        let target = store.function_at(&code_address(program, callee)).expect("the callee is a function");
        let expected = if target.is_external() || target.thunk_target().is_some_and(|t| store.is_external(t)) {
            EXTERNAL_FUNCTION_COLOR_ID
        } else {
            FUNCTION_COLOR_ID
        };
        assert!(call.color_id.as_deref() == Some(expected) || call.color_id.as_deref() == Some(THUNK_COLOR_ID), "{call:?}");

        // every run with an address has an addr: (or goto:) link, every link parses
        let addresses = runs.iter().filter(|r| r.link.is_some()).count();
        assert!(addresses > 0, "no links at all");
        for r in runs.iter().filter(|r| r.link.is_some()) {
            let link = r.link.as_deref().unwrap();
            let (kind, rest) = link.split_once(':').unwrap();
            assert!(kind == "addr" || kind == "goto", "{link}");
            for part in rest.split('@') {
                u64::from_str_radix(part, 16).unwrap_or_else(|_| panic!("bad link {link}"));
            }
        }
        // the indentation of a nested line is a plain run
        assert!(runs.iter().any(|r| r.link.is_none() && r.color_id.is_none() && r.text.chars().all(|c| c == ' ') && !r.text.is_empty()));
    }

    #[test]
    fn a_message_is_one_run_per_line_in_the_error_color_when_it_is_one() {
        let ok = DecompilerText::message("No Function", false);
        assert_eq!((ok.line_count(), ok.line_text(0)), (1, "No Function".to_owned()));
        assert_eq!(ok.line(0), vec![StyledRun::plain("No Function")]);
        assert_eq!(ok.function_entry(), None);
        let bad = DecompilerText::message("Decompile timeout\nsecond line", true);
        assert_eq!(bad.line_count(), 2);
        assert_eq!(bad.line(1)[0].color_id.as_deref(), Some("color.fg.decompiler.error"));
        assert!(bad.line(2).is_empty(), "out of range is empty");
    }

    #[test]
    fn a_huge_text_hands_out_a_line_without_rebuilding() {
        let big = DecompilerText { lines: (0..300_000).map(|i| vec![StyledRun::plain(format!("line {i}"))]).collect(), entry: Some(1) };
        assert_eq!(big.line_count(), 300_000);
        let shared = SharedDecompilerText::new(big);
        let start = std::time::Instant::now();
        for i in (0..300_000).step_by(7) {
            assert_eq!(shared.line(i)[0].text, format!("line {i}"));
        }
        // one clone of one line each: a rebuild per line would take minutes
        assert!(start.elapsed() < std::time::Duration::from_secs(5), "{:?}", start.elapsed());
    }

    // ---- the controller ------------------------------------------------------------------------

    use crate::events::UiEvent;

    /// A live `funcs-O2` import with a controller over it and its events.
    struct Rig {
        imported: crate::program_import::ImportedProgram,
        handle: DecompilerHandle,
        events: UiEventQueue,
        seen: Vec<UiEvent>,
        gold: Vec<(u64, String, String)>,
    }

    impl Rig {
        fn new() -> Option<Self> {
            let (imported, _) = imported()?;
            let (events, _wake) = UiEventQueue::new();
            let handle = DecompilerController::handle(imported.live.clone().expect("a live program"), events.clone());
            handle.set_provider(ProviderId(7));
            // the goldens were made with the specification's default prototype model
            let mut options = DecompileOptions::new();
            options.set_proto_eval_model("default");
            handle.set_options(options);
            let gold = golden_c(&fixtures().join("elf/funcs-O2.ghidra-c"));
            Some(Self { imported, handle, events, seen: Vec::new(), gold })
        }

        fn entry(&self, name: &str) -> u64 {
            self.gold.iter().find(|(_, n, _)| n == name).unwrap_or_else(|| panic!("no {name}")).0
        }

        fn stock(&self, name: &str) -> String {
            trimmed(&self.gold.iter().find(|(_, n, _)| n == name).unwrap().2)
        }

        fn shown(&self) -> String {
            let text = self.handle.text();
            trimmed(&(0..text.line_count()).map(|i| text.line_text(i)).collect::<Vec<_>>().join("\n"))
        }

        /// Events until the task `last_task` ends (all events seen so far kept in `seen`).
        fn wait(&mut self) {
            let task = self.handle.last_task().expect("a task was started");
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(240);
            loop {
                self.seen.extend(self.events.drain());
                if self.seen.iter().any(|e| matches!(e, UiEvent::TaskDone { task: t, .. } if *t == task)) {
                    return;
                }
                assert!(std::time::Instant::now() < deadline, "no TaskDone for {task}: {:?}", self.seen);
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }

        fn cancelled(&self) -> usize {
            self.seen.iter().filter(|e| matches!(e, UiEvent::TaskDone { cancelled: true, .. })).count()
        }
    }

    #[test]
    fn moving_into_a_function_shows_its_c_and_tells_the_view() {
        let Some(mut rig) = Rig::new() else { return };
        assert_eq!(rig.shown(), "No Function", "nothing decompiled before a location");
        rig.handle.location_changed(rig.entry("fact") + 1);
        rig.wait();
        assert_eq!(rig.shown(), rig.stock("fact"));
        assert_eq!(rig.handle.text().function_entry(), Some(rig.entry("fact")));
        assert!(rig.seen.iter().any(|e| *e == UiEvent::ViewChanged(7)), "{:?}", rig.seen);
        assert!(matches!(rig.seen.first(), Some(UiEvent::TaskProgress { .. })), "{:?}", rig.seen);
        // the task is registered as a decompile, whatever its progress message says
        let Some(UiEvent::TaskProgress { task, .. }) = rig.seen.first() else { unreachable!() };
        assert_eq!(rig.events.finish_task(*task), crate::events::TaskKind::Decompile);
        assert_eq!(rig.events.finish_task(*task), crate::events::TaskKind::Plain, "forgotten once finished");

        // another address of the same function decompiles nothing again
        let task = rig.handle.last_task();
        rig.handle.location_changed(rig.entry("fact") + 2);
        assert_eq!(rig.handle.last_task(), task);
        rig.handle.location_changed(rig.entry("main"));
        rig.wait();
        assert_eq!(rig.shown(), rig.stock("main"));
    }

    #[test]
    fn outside_a_function_the_window_says_so_and_starts_no_task() {
        let Some(mut rig) = Rig::new() else { return };
        let data = rig.imported.block_names.iter().position(|n| n == ".data").expect(".data");
        let address = rig.imported.block_starts[data];
        rig.handle.location_changed(address);
        assert_eq!(rig.handle.last_task(), None, "no task for data");
        assert_eq!(rig.shown(), "No Function");
        assert!(!rig.events.drain().iter().any(|e| matches!(e, UiEvent::TaskProgress { .. })));

        // from a function back out of it
        rig.handle.location_changed(rig.entry("main"));
        rig.wait();
        assert_eq!(rig.shown(), rig.stock("main"));
        rig.handle.location_changed(address);
        assert_eq!(rig.shown(), "No Function");
        assert_eq!(rig.handle.text().function_entry(), None);
        assert!(rig.events.drain().iter().any(|e| *e == UiEvent::ViewChanged(7)));
    }

    #[test]
    fn a_fast_walk_shows_only_the_last_function_and_cancels_the_stale_ones() {
        let Some(mut rig) = Rig::new() else { return };
        let (a, b, c) = (rig.entry("main"), rig.entry("classify"), rig.entry("fact"));
        rig.handle.location_changed(a);
        rig.handle.location_changed(b);
        rig.handle.location_changed(c);
        rig.wait();
        // the worker may still be finishing the cancelled ones when the last one is done
        std::thread::sleep(std::time::Duration::from_millis(50));
        rig.seen.extend(rig.events.drain());
        assert_eq!(rig.shown(), rig.stock("fact"));
        assert!(rig.cancelled() >= 1, "no stale decompile was cancelled: {:?}", rig.seen);
        let done = rig.seen.iter().filter(|e| matches!(e, UiEvent::TaskDone { .. })).count();
        assert_eq!(done, 3, "every request ends with a TaskDone: {:?}", rig.seen);
    }

    /// A controller over the entry-point-only import of `sqlite-O2`, with a function at `sqlite3Select`: the biggest
    /// decompile in the committed fixtures that a test can start without the analysis of the whole program. It makes
    /// 6,792,793 action checks (3.6 s in a release build; a debug build takes many times that).
    struct SqliteSelect {
        imported: crate::program_import::ImportedProgram,
        handle: DecompilerHandle,
        events: UiEventQueue,
        seen: Vec<UiEvent>,
    }

    const SQLITE3_SELECT: u64 = 0x46f7f0;

    impl SqliteSelect {
        fn new() -> Option<Self> {
            use ghidra_rs::program::model::address::AddressSet;
            use ghidra_rs::program::model::symbol::SourceType;
            let dist = require_ghidra_distribution("decompiler_window sqlite3Select")?;
            let imported = import_elf(&fixtures().join("elf/sqlite-O2"), &dist, AnalysisMode::None).unwrap();
            let live = imported.live.clone().expect("a live program");
            let at = code_address(live.program(), SQLITE3_SELECT);
            // the symbol table may have given the function already; the entry-point-only import has no body for it
            let known = live.program().get_function_store().read().unwrap().function_at(&at).is_some();
            if !known {
                let mut body = AddressSet::new();
                body.add_range(&at, &at);
                live.program().create_function("sqlite3Select", &at, &body, SourceType::Analysis).expect("a function at the entry");
            }
            let (events, _wake) = UiEventQueue::new();
            let handle = DecompilerController::handle(live, events.clone());
            handle.set_provider(ProviderId(7));
            Some(Self { imported, handle, events, seen: Vec::new() })
        }

        /// Drains events until the task `task` ends.
        fn wait_for(&mut self, task: u64, limit: std::time::Duration) {
            let started = std::time::Instant::now();
            while !self.seen.iter().any(|e| matches!(e, UiEvent::TaskDone { task: t, .. } if *t == task)) {
                self.seen.extend(self.events.drain());
                assert!(started.elapsed() < limit, "no TaskDone for {task} in {limit:?}: {:?}", self.seen);
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
    }

    #[test]
    fn a_running_decompile_is_cancelled_at_once_not_run_to_the_end() {
        let Some(mut rig) = SqliteSelect::new() else { return };
        rig.handle.location_changed(SQLITE3_SELECT);
        let task = rig.handle.last_task().expect("a decompile started");
        // let the worker get deep into it (the whole decompile takes 3.6 s in a release build, minutes in a debug one)
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert!(!rig.events.drain().iter().any(|e| matches!(e, UiEvent::TaskDone { .. })), "the decompile was already over");
        // the cursor leaves the function: the decompile is cancelled, and ends at its next action check
        let data = rig.imported.block_names.iter().position(|n| n == ".data").expect(".data");
        let moved = std::time::Instant::now();
        rig.handle.location_changed(rig.imported.block_starts[data]);
        rig.wait_for(task, std::time::Duration::from_secs(120));
        let ended_after = moved.elapsed();
        assert!(rig.seen.iter().any(|e| matches!(e, UiEvent::TaskDone { task: t, cancelled: true, .. } if *t == task)), "{:?}", rig.seen);
        // it stops at the next action check; one action can take a while between checks, ten times as long in a debug build
        let limit = std::time::Duration::from_millis(if cfg!(debug_assertions) { 15_000 } else { 1_500 });
        assert!(ended_after < limit, "the cancelled decompile ran on for {ended_after:?}");
        assert_eq!(rig.handle.text().line_text(0), "No Function");
    }

    #[test]
    fn a_decompile_that_does_more_work_than_its_timeout_allows_shows_the_timeout_in_the_error_color() {
        // `sqlite3Select` makes 6,792,793 action checks (a release build makes about 1.3 million a second, so it takes
        // 3.6 s there); a timeout of one second allows 1,250,000 of them (`WORK_PER_SECOND`), so it times out whatever
        // the build or the host, as stock's does.
        let Some(mut rig) = SqliteSelect::new() else { return };
        rig.handle.set_timeout_secs(1);
        rig.handle.location_changed(SQLITE3_SELECT);
        let task = rig.handle.last_task().expect("a decompile started");
        rig.wait_for(task, std::time::Duration::from_secs(600));
        let text = rig.handle.text();
        assert_eq!(text.line_text(0), "Decompile timeout");
        assert_eq!(text.line(0)[0].color_id.as_deref(), Some("color.fg.decompiler.error"), "{:?}", text.line(0));
        assert_eq!(text.function_entry(), None, "no function is shown after a failure");
        assert!(rig.seen.iter().any(|e| *e == UiEvent::ViewChanged(7)), "{:?}", rig.seen);
        assert!(rig.seen.iter().any(|e| matches!(e, UiEvent::TaskDone { cancelled: false, .. })), "a timeout is not a cancel: {:?}", rig.seen);
    }

    #[test]
    fn a_failed_decompile_shows_its_message_in_the_error_color_and_retries_later() {
        let Some(mut rig) = Rig::new() else { return };
        let mut options = DecompileOptions::new();
        options.set_proto_eval_model("default");
        options.set_max_instructions(1);
        rig.handle.set_options(options);
        rig.handle.location_changed(rig.entry("main"));
        rig.wait();
        let text = rig.handle.text();
        assert_ne!(text.line_text(0), "No Function");
        assert_eq!(text.line(0)[0].color_id.as_deref(), Some("color.fg.decompiler.error"), "{:?}", text.line(0));
        assert_eq!(text.function_entry(), None);

        // a failed function decompiles again when the location returns to it
        let mut options = DecompileOptions::new();
        options.set_proto_eval_model("default");
        rig.handle.set_options(options);
        let failed = rig.handle.last_task();
        rig.handle.location_changed(rig.entry("main") + 1);
        assert_ne!(rig.handle.last_task(), failed, "no retry");
        rig.wait();
        assert_eq!(rig.shown(), rig.stock("main"));
    }

    #[test]
    fn an_edit_decompiles_the_function_again_and_the_text_has_the_new_name() {
        use crate::program_edit::EditableProgram;
        let Some(mut rig) = Rig::new() else { return };
        rig.handle.location_changed(rig.entry("fact"));
        rig.wait();
        assert!(rig.shown().contains("fact("), "{}", rig.shown());
        let id = rig.imported.symbols.iter().find(|s| s.name == "fact" && s.kind == "Function").expect("the symbol of fact").id;
        let live = rig.imported.live.clone().unwrap();
        live.rename_symbol(id, "factorial").unwrap();
        let before = rig.handle.last_task();
        rig.handle.domain_changed();
        assert_ne!(rig.handle.last_task(), before, "no new decompile");
        // the old text stays up until the new one is ready
        rig.wait();
        let shown = rig.shown();
        assert!(shown.contains("factorial("), "{shown}");
        assert!(!shown.contains(" fact("), "{shown}");
        // nothing shown, nothing to decompile
        let (events, _wake) = UiEventQueue::new();
        let idle = DecompilerController::handle(rig.imported.live.clone().unwrap(), events);
        idle.domain_changed();
        assert_eq!(idle.last_task(), None);
    }

    #[test]
    fn links_say_where_to_go() {
        let Some(rig) = Rig::new() else { return };
        let h = &rig.handle;
        assert_eq!(h.link_activated("addr:401136", false), LinkAction::Location(0x401136));
        assert_eq!(h.link_activated("addr:401136", true), LinkAction::Location(0x401136));
        assert_eq!(h.link_activated("goto:401000@401136", false), LinkAction::Location(0x401136));
        assert_eq!(h.link_activated("goto:401000@401136", true), LinkAction::GoTo(0x401000));
        assert_eq!(h.link_activated("goto:401000", true), LinkAction::GoTo(0x401000));
        assert_eq!(h.link_activated("goto:401000", false), LinkAction::None, "a single click on a bare function name");
        assert_eq!(h.link_activated("addr:zz", false), LinkAction::None);
        assert_eq!(h.link_activated("mailto:x", true), LinkAction::None);
        let events = rig.events.drain();
        let located: Vec<u64> = events
            .iter()
            .filter_map(|e| match e {
                UiEvent::LocationChanged { address, .. } => Some(*address),
                _ => None,
            })
            .collect();
        assert_eq!(located, vec![0x401136; 3], "a click on an address posts LocationChanged: {events:?}");
    }
}
