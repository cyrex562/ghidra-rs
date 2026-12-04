//! Port of `ghidra.app.util.demangler.gnu.GnuDemanglerNativeProcess` (Ghidra 12.2 release).
//!
//! A class that allows for the reuse of native demangler executable processes. The process is
//! cached by name and by the arguments passed to it when started. Once successfully started, the
//! process persists: each request writes one mangled string on a line to its standard input and
//! reads one line of demangled text back.
//!
//! # Deviations from the release
//!
//! * Java asks the `Application` singleton (`Application.getOSFile`) for the executable. This
//!   crate has no application singleton, so the executable is found the way the other
//!   distribution-backed pieces of the port find the distribution
//!   ([`ghidra_distribution`]: `$GHIDRA_RS_GHIDRA_DIST`, else the newest `tools/ghidra-dist`
//!   installation): `GPL/DemanglerGnu/os/<platform>/<name><executable extension>`, which is where
//!   the release keeps `demangler_gnu_v2_24` and `demangler_gnu_v2_41`.
//! * The release's one-time error dialog (`Msg.showError("Failed to launch GNU Demangler
//!   process")`) is a [`Msg::error`] log line.
//! * The timeout is enforced with a reader thread and a channel, where Java uses a
//!   `SimpleTimeLimiter` over the shared analysis thread pool. A timed-out request disposes of
//!   the process, as in Java.

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use crate::app::plugin::processors::sleigh::sleigh_language_provider::ghidra_distribution;
use crate::demangler::gnu::gnu_demangler_options::GnuDemanglerOptions;
use crate::util::Msg;

/// `GnuDemanglerNativeProcess.DEMANGLER_GNU`.
pub const DEMANGLER_GNU: &str = GnuDemanglerOptions::GNU_DEMANGLER_DEFAULT;

const DEFAULT_NATIVE_OPTIONS: &str = "";

/// The platform directory of the release's `os/` folders for the running machine, or `None` on a
/// platform the release ships no native demangler for.
fn platform_directory() -> Option<&'static str> {
    if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Some("win_x86_64")
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some("linux_x86_64")
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        Some("linux_arm_64")
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Some("mac_x86_64")
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some("mac_arm_64")
    } else {
        None
    }
}

/// `Platform.CURRENT_PLATFORM.getExecutableExtension()`.
fn executable_extension() -> &'static str {
    if cfg!(target_os = "windows") {
        ".exe"
    } else {
        ""
    }
}

/// The path of the demangler executable `application_name` in the distribution
/// (`Application.getOSFile`); the error says what was looked for, as `OSFileNotFoundException`.
pub fn find_executable(application_name: &str) -> io::Result<PathBuf> {
    let executable_name = format!("{application_name}{}", executable_extension());
    let not_found = |detail: String| io::Error::new(io::ErrorKind::NotFound, detail);
    let Some(directory) = platform_directory() else {
        return Err(not_found(format!("Unable to find OS file {executable_name}: unsupported platform")));
    };
    let Some(dist) = ghidra_distribution() else {
        return Err(not_found(format!(
            "Unable to find OS file {executable_name}: no Ghidra distribution (set GHIDRA_RS_GHIDRA_DIST)"
        )));
    };
    let path = dist.join("GPL").join("DemanglerGnu").join("os").join(directory).join(&executable_name);
    if path.is_file() {
        Ok(path)
    } else {
        Err(not_found(format!("Unable to find OS file {executable_name} ({})", path.display())))
    }
}

/// One line read from the child's standard output: `Ok(None)` at end of stream.
type LineResult = io::Result<Option<String>>;

/// The running executable and its two ends of conversation.
struct Running {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<LineResult>,
}

/// A native demangler process, reused for every string demangled with the same name and options.
///
/// Mirrors `GnuDemanglerNativeProcess`.
pub struct GnuDemanglerNativeProcess {
    application_name: String,
    options: String,
    state: Mutex<Option<Running>>,
}

static PROCESSES_BY_NAME: OnceLock<Mutex<HashMap<String, Arc<GnuDemanglerNativeProcess>>>> = OnceLock::new();
static ERROR_DISPLAYED: Mutex<bool> = Mutex::new(false);

fn processes() -> &'static Mutex<HashMap<String, Arc<GnuDemanglerNativeProcess>>> {
    PROCESSES_BY_NAME.get_or_init(|| Mutex::new(HashMap::new()))
}

fn get_and_set_error_displayed() -> bool {
    let mut displayed = ERROR_DISPLAYED.lock().unwrap_or_else(|p| p.into_inner());
    std::mem::replace(&mut *displayed, true)
}

fn key(name: &str, options: &str) -> String {
    format!("{name} {options}")
}

/// Mirrors `getDemanglerNativeProcess()`: the default GNU demangler native process.
///
/// # Errors
/// The process could not be started.
pub fn get_default_demangler_native_process() -> io::Result<Arc<GnuDemanglerNativeProcess>> {
    get_demangler_native_process(DEMANGLER_GNU, DEFAULT_NATIVE_OPTIONS)
}

/// Mirrors `getDemanglerNativeProcess(String, String)`: the process running the executable
/// `name` with the arguments string `native_options`, started on first use.
///
/// # Errors
/// The process could not be started.
pub fn get_demangler_native_process(
    name: &str,
    native_options: &str,
) -> io::Result<Arc<GnuDemanglerNativeProcess>> {
    let options = if native_options.trim().is_empty() { DEFAULT_NATIVE_OPTIONS } else { native_options };
    let key = key(name, options);
    // the registry lock is held across the start, as Java's static synchronization is
    let mut registry = processes().lock().unwrap_or_else(|p| p.into_inner());
    if let Some(process) = registry.get(&key) {
        return Ok(Arc::clone(process));
    }
    let process = Arc::new(GnuDemanglerNativeProcess {
        application_name: name.to_string(),
        options: options.to_string(),
        state: Mutex::new(None),
    });
    process.create_process()?;
    registry.insert(key, Arc::clone(&process));
    Ok(process)
}

impl GnuDemanglerNativeProcess {
    /// Demangles one string; `Ok(None)` when the process ended its output (Java's `null` line).
    ///
    /// `timeout_seconds` of `None` waits forever. A timeout disposes of the process and is an
    /// error, as in Java.
    ///
    /// Mirrors `demangle(String, Long)`.
    ///
    /// # Errors
    /// A timeout, or an I/O failure that survived one restart of the process.
    pub fn demangle(&self, mangled: &str, timeout_seconds: Option<u64>) -> io::Result<Option<String>> {
        if self.state.lock().unwrap_or_else(|p| p.into_inner()).is_none() {
            return Err(io::Error::other("Demangled process has been terminated."));
        }
        self.demangle_restarting(mangled, true, timeout_seconds)
    }

    fn demangle_restarting(
        &self,
        mangled: &str,
        restart: bool,
        timeout_seconds: Option<u64>,
    ) -> io::Result<Option<String>> {
        match self.do_demangle(mangled, timeout_seconds) {
            Ok(line) => Ok(line),
            Err(DemangleFailure::Timeout) => {
                self.dispose();
                Err(io::Error::new(io::ErrorKind::TimedOut, "Timeout reached"))
            }
            Err(DemangleFailure::Io(e)) => {
                self.dispose();
                if !restart {
                    return Err(io::Error::other(format!("Demangler process is not running. ({e})")));
                }
                self.create_process()?;
                self.demangle_restarting(mangled, false, timeout_seconds)
            }
        }
    }

    fn do_demangle(&self, mangled: &str, timeout_seconds: Option<u64>) -> Result<Option<String>, DemangleFailure> {
        let guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        // `synchronized` in Java: one request at a time over the one pipe pair
        let Some(running) = guard.as_ref() else {
            return Err(DemangleFailure::Io(io::Error::other("Demangler process is not running.")));
        };
        let mut stdin = &running.stdin;
        writeln!(stdin, "{mangled}").and_then(|()| stdin.flush()).map_err(DemangleFailure::Io)?;
        let received = match timeout_seconds {
            Some(seconds) => match running.lines.recv_timeout(Duration::from_secs(seconds)) {
                Ok(line) => line,
                Err(RecvTimeoutError::Timeout) => return Err(DemangleFailure::Timeout),
                Err(RecvTimeoutError::Disconnected) => Ok(None),
            },
            None => running.lines.recv().unwrap_or(Ok(None)),
        };
        received.map_err(DemangleFailure::Io)
    }

    /// Mirrors `dispose()`: forgets the process in the registry and ends it.
    pub fn dispose(&self) {
        {
            // never wait on the registry while a start holds it and waits on us
            if let Ok(mut registry) = processes().try_lock() {
                registry.remove(&key(&self.application_name, &self.options));
            }
        }
        let running = self.state.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(mut running) = running {
            let _ = running.child.kill();
            let _ = running.child.wait();
        }
    }

    /// Mirrors `createProcess()`: starts the executable and checks that it answers.
    fn create_process(&self) -> io::Result<()> {
        let result = self.start_and_check();
        match result {
            Ok(running) => {
                *self.state.lock().unwrap_or_else(|p| p.into_inner()) = Some(running);
                Ok(())
            }
            Err(e) => {
                if !get_and_set_error_displayed() {
                    Msg::error(
                        "GnuDemanglerNativeProcess",
                        &format!(
                            "Failed to launch GNU Demangler process: GNU Demangler executable may not be compatible with your system and may need to be rebuilt.\n(see GettingStarted.md, 'Building Native Components').\n\n{e}"
                        ),
                    );
                }
                Err(e)
            }
        }
    }

    fn start_and_check(&self) -> io::Result<Running> {
        let path = find_executable(&self.application_name)?;
        let mut command = Command::new(&path);
        if !self.options.trim().is_empty() {
            command.args(self.options.split_whitespace());
        }
        let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            return Err(io::Error::other("GNU Demangler process failed to launch (see log for details)"));
        };
        let (sender, lines) = mpsc::channel::<LineResult>();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut line = String::new();
                let result = match reader.read_line(&mut line) {
                    Ok(0) => Ok(None),
                    Ok(_) => {
                        while line.ends_with('\n') || line.ends_with('\r') {
                            line.pop();
                        }
                        Ok(Some(line))
                    }
                    Err(e) => Err(e),
                };
                let finished = !matches!(result, Ok(Some(_)));
                if sender.send(result).is_err() || finished {
                    return;
                }
            }
        });
        let running = Running { child, stdin, lines };
        self.check_for_error(running, &path)
    }

    /// Mirrors `checkForError(String[])`: sends a test string over and reads the result; a blank
    /// answer means the executable did not start properly.
    fn check_for_error(&self, mut running: Running, path: &std::path::Path) -> io::Result<Running> {
        let answer = {
            let mut stdin = &running.stdin;
            writeln!(stdin, "test").and_then(|()| stdin.flush())?;
            running.lines.recv().unwrap_or(Ok(None))?
        };
        if answer.as_deref().is_some_and(|text| !text.trim().is_empty()) {
            return Ok(running);
        }
        let mut error = String::new();
        let _ = running.child.kill();
        if let Some(mut stderr) = running.child.stderr.take() {
            let _ = io::Read::read_to_string(&mut stderr, &mut error);
        }
        let _ = running.child.wait();
        let base_name = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let error = error.replace(&path.to_string_lossy().into_owned(), "");
        if error.trim().is_empty() {
            return Err(io::Error::other("GNU Demangler process failed to launch (see log for details)"));
        }
        Err(io::Error::other(format!("Error starting demangler with command: '[{base_name}]' {error}")))
    }
}

enum DemangleFailure {
    Timeout,
    Io(io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;

    #[test]
    fn a_missing_executable_is_an_error_not_a_panic() {
        let error = find_executable("demangler_gnu_v0_not_there").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(error.to_string().contains("demangler_gnu_v0_not_there"), "{error}");
        assert!(get_demangler_native_process("demangler_gnu_v0_not_there", "").is_err());
    }

    #[test]
    fn the_release_executable_demangles_one_line_per_request() {
        if require_ghidra_distribution("the_release_executable_demangles_one_line_per_request").is_none() {
            return;
        }
        let process = get_demangler_native_process(DEMANGLER_GNU, "").unwrap();
        assert_eq!(
            process.demangle("_ZN3geo4RectC2Eiii", Some(5)).unwrap().as_deref(),
            Some("geo::Rect::Rect(int, int, int)")
        );
        assert_eq!(process.demangle("_Z5scalei", Some(5)).unwrap().as_deref(), Some("scale(int)"));
        // not mangled: the demangler echoes the text
        assert_eq!(process.demangle("main", Some(5)).unwrap().as_deref(), Some("main"));
        // the same name and arguments find the same process
        let again = get_demangler_native_process(DEMANGLER_GNU, "  ").unwrap();
        assert!(Arc::ptr_eq(&process, &again));
    }

    #[test]
    fn the_format_option_reaches_the_executable() {
        if require_ghidra_distribution("the_format_option_reaches_the_executable").is_none() {
            return;
        }
        let process = get_demangler_native_process(DEMANGLER_GNU, "-s gnu-v3").unwrap();
        assert_eq!(process.demangle("_Z3foov", Some(5)).unwrap().as_deref(), Some("foo()"));
    }

    #[test]
    fn a_disposed_process_refuses_requests() {
        if require_ghidra_distribution("a_disposed_process_refuses_requests").is_none() {
            return;
        }
        let process = get_demangler_native_process(DEMANGLER_GNU, "-s java").unwrap();
        process.dispose();
        let error = process.demangle("_Z3foov", None).unwrap_err();
        assert!(error.to_string().contains("terminated"), "{error}");
    }
}
