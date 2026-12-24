//! Offscreen smoke tests for the Qt shell (QT_QPA_PLATFORM=offscreen, no display
//! needed). Not part of the default workspace test run (spec §7).

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn shell() -> Shell {
    shell_with_config(&tmp("config-default"))
}

fn shell_with_config(dir: &std::path::Path) -> Shell {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ghidra-qt"));
    c.env("QT_QPA_PLATFORM", "offscreen");
    // never touch the user's real ~/.config during tests
    c.env("GHIDRA_RS_CONFIG_DIR", dir);
    Shell(c)
}

/// The shell binary under a hard deadline: a hang becomes a test failure
/// instead of blocking the suite.
struct Shell(Command);

const DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

impl Shell {
    fn env_var(mut self, k: &str, v: &str) -> Self {
        self.0.env(k, v);
        self
    }
    fn arg(mut self, a: impl AsRef<std::ffi::OsStr>) -> Self {
        self.0.arg(a);
        self
    }
    fn args<I, S>(mut self, a: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        self.0.args(a);
        self
    }
    fn output(mut self) -> std::io::Result<std::process::Output> {
        use std::process::Stdio;
        let mut child = self.0.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        let start = std::time::Instant::now();
        loop {
            if child.try_wait()?.is_some() {
                return child.wait_with_output();
            }
            if start.elapsed() > DEADLINE {
                let _ = child.kill();
                let out = child.wait_with_output()?;
                panic!("ghidra-qt timed out after {DEADLINE:?}; stderr: {}", String::from_utf8_lossy(&out.stderr));
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    fn status(self) -> std::io::Result<std::process::ExitStatus> {
        self.output().map(|o| o.status)
    }
}

fn tmp(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name)
}

/// Reads (width, height) from a PNG IHDR chunk.
fn png_size(bytes: &[u8]) -> (u32, u32) {
    assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n", "not a PNG");
    let w = u32::from_be_bytes(bytes[16..20].try_into().unwrap());
    let h = u32::from_be_bytes(bytes[20..24].try_into().unwrap());
    (w, h)
}

#[test]
fn offscreen_launch_writes_main_window_screenshot() {
    let out = tmp("smoke_main_window.png");
    let _ = fs::remove_file(&out);
    let status = shell()
        .args(["--quit-after-ms", "1500", "--screenshot"])
        .arg(&out)
        .status()
        .expect("spawn ghidra-qt");
    assert!(status.success(), "exit status {status:?}");
    let bytes = fs::read(&out).expect("screenshot written");
    assert_eq!(png_size(&bytes), (1200, 800));
}

#[test]
fn unwritable_screenshot_path_exits_2_with_message() {
    let out = tmp("no_such_dir/shot.png");
    let output = shell()
        .args(["--quit-after-ms", "500", "--screenshot"])
        .arg(&out)
        .output()
        .expect("spawn ghidra-qt");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("could not write screenshot"));
}

#[test]
fn screenshot_without_quit_after_is_usage_error() {
    let output = shell().args(["--screenshot", "x.png"]).output().expect("spawn");
    assert_eq!(output.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires --quit-after-ms"));
}

#[test]
fn version_flag_reports_crate_version() {
    let output = shell().arg("--version").output().expect("spawn");
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        format!("ghidra-qt {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn unknown_flag_is_usage_error_64_not_2() {
    let output = shell().arg("--no-such-flag").output().expect("spawn");
    assert_eq!(output.status.code(), Some(64));
}

#[test]
fn malformed_number_is_usage_error_64() {
    let output = shell().args(["--quit-after-ms", "abc"]).output().expect("spawn");
    assert_eq!(output.status.code(), Some(64));
}

fn dump_docks(extra: &[&str]) -> Vec<String> {
    // A fresh config: other tests save their layouts to the default one.
    let dir = tmp(&format!("config-docks-{}", extra.join("_").replace(['-', '/'], "")));
    let _ = std::fs::remove_dir_all(&dir);
    let out = shell_with_config(&dir).arg("--dump-docks").args(extra).output().expect("spawn");
    assert!(out.status.success(), "status {:?} stderr {}", out.status, String::from_utf8_lossy(&out.stderr));
    let mut lines: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().map(str::to_owned).collect();
    lines.sort();
    lines
}

#[test]
fn demo_docks_are_placed_by_window_position() {
    assert_eq!(
        dump_docks(&[]),
        vec![
            "Decompiler\tRight\ttext".to_string(),
            "Functions\tBottom\ttable\tclosed".to_string(),
            "Listing\tCentral\tlisting".to_string(),
            "Options\tBottom\tform".to_string(),
            "Program Tree\tLeft\ttree\ttabbed".to_string(),
            "Symbol Table\tLeft\ttable\tclosed".to_string(),
            "Symbol Tree\tLeft\ttree\ttabbed".to_string(),
        ]
    );
}

#[test]
fn garbage_geometry_falls_back_to_default_placement() {
    let f = tmp("garbage_geometry.bin");
    std::fs::write(&f, b"definitely not an ADS state blob").unwrap();
    let lines = dump_docks(&["--restore-geometry", f.to_str().unwrap()]);
    assert_eq!(lines.len(), 7);
    assert!(lines.iter().any(|l| l.starts_with("Symbol Table\tLeft")));
}

#[test]
fn menu_bar_is_built_in_ghidra_order() {
    let out = shell().arg("--dump-menus").output().expect("spawn");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let tops: Vec<&str> = text.lines().filter(|l| !l.starts_with(' ')).collect();
    assert_eq!(tops, vec!["File", "Edit", "Navigation", "Search", "Window"]);
    assert!(text.lines().any(|l| l == "  Copy\tCtrl-C"), "{text}");
    assert!(text.lines().any(|l| l == "  Find...\tCtrl-F"), "{text}");
}

fn press_status(focus: &str) -> String {
    press_status_with(focus, &[])
}

fn press_status_with(focus: &str, extra: &[&str]) -> String {
    // A fresh config: the default layout (Program Tree on the left),
    // not whatever an earlier test saved.
    let dir = tmp(&format!("config-press-{}", focus.replace(' ', "_")));
    let _ = std::fs::remove_dir_all(&dir);
    let out = shell_with_config(&dir)
        .args(["--press", "Ctrl-F", "--focus", focus, "--quit-after-ms", "1500"])
        .args(extra)
        .output()
        .expect("spawn");
    assert!(out.status.success(), "stderr {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[test]
fn ctrl_f_runs_the_local_action_in_symbols_and_the_global_elsewhere() {
    assert!(press_status("Symbol Table").lines().any(|l| l == "status: Find in Table"));
    assert!(press_status("Program Tree").lines().any(|l| l == "status: Find"));
}

#[test]
fn key_bindings_work_in_a_floating_dock() {
    let out = press_status_with("Symbol Table", &["--float", "Symbol Table"]);
    assert!(out.lines().any(|l| l == "status: Find in Table"), "{out}");
}

#[test]
fn bridge_error_from_a_slot_is_reported_not_fatal() {
    let out = shell().args(["--invoke-missing-action", "--quit-after-ms", "800"]).output().expect("spawn");
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stderr).contains("no action"));
}

#[test]
fn layout_is_saved_on_exit_and_corrupt_config_is_survivable() {
    let dir = tmp("config-persist");
    let _ = fs::remove_dir_all(&dir);
    let out = shell_with_config(&dir).args(["--quit-after-ms", "600"]).output().expect("spawn");
    assert!(out.status.success(), "stderr {}", String::from_utf8_lossy(&out.stderr));
    let cfg = dir.join("tools").join("Ghidra-rs.xml");
    let xml = fs::read_to_string(&cfg).expect("tool config written on exit");
    assert!(xml.contains("GEOMETRY"), "{xml}");
    assert!(xml.contains("PROVIDER:Demo.Symbol Table"), "{xml}");

    fs::write(&cfg, "<truncated").unwrap();
    let out = shell_with_config(&dir).arg("--dump-docks").output().expect("spawn");
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).lines().count(), 7);
}

#[test]
fn saved_geometry_from_a_smaller_dock_set_does_not_hide_new_providers() {
    let dir = tmp("config-newdock");
    let _ = fs::remove_dir_all(&dir);
    // run 1: the default providers; layout + ADS state saved on exit
    let out = shell_with_config(&dir).args(["--quit-after-ms", "500"]).output().expect("spawn");
    assert!(out.status.success());
    // run 2: an extra provider exists that the saved ADS state never heard of
    let out = shell_with_config(&dir).env_var("GHIDRA_RS_DEMO_EXTRA_PROVIDER", "1").arg("--dump-docks").output().expect("spawn");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(text.lines().count(), 8, "{text}");
    // Functions and Symbol Table are hidden until opened from the Window menu (Java); nothing else may be
    let closed: Vec<&str> = text.lines().filter(|l| l.contains("closed")).collect();
    assert_eq!(closed.len(), 2, "a provider was hidden by stale ADS state:\n{text}");
    assert!(closed.iter().all(|l| l.starts_with("Functions\t") || l.starts_with("Symbol Table\t")), "{text}");
}

#[test]
fn edit_keys_stay_with_text_widgets() {
    let run = |focus: &str| {
        let out = shell()
            .args(["--press", "Ctrl-C", "--focus", focus, "--quit-after-ms", "1200"])
            .output()
            .expect("spawn");
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    // a line edit owns Ctrl-C (Java: willBeHandledByTextComponent)
    assert!(!run("Options").lines().any(|l| l == "status: Copy"));
    // a tree view does not, so the tool's Copy action runs
    assert!(run("Program Tree").lines().any(|l| l == "status: Copy"));
}

#[test]
fn rebuilding_actions_does_not_leak_menus_or_toolbar_actions() {
    let count = |n: &str| {
        let out = shell().args(["--count-after-rebuilds", n]).output().expect("spawn");
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    assert_eq!(count("1"), count("50"));
}

#[test]
fn listing_font_change_relayouts_and_keeps_the_top_row() {
    let out = shell().arg("--listing-font-change").output().expect("spawn");
    assert!(out.status.success(), "stderr {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    let parse = |l: &str| {
        let (index, xs) = l.split_once(": ").expect("index: xs");
        (index.to_string(), xs.split(' ').map(|x| x.parse::<i32>().unwrap()).collect::<Vec<_>>())
    };
    let (before, after) = (parse(lines[0]), parse(lines[1]));
    assert_eq!(before.0, "3");
    assert_eq!(after.0, "3", "top row must survive a font change");
    assert!(after.1[1] > before.1[1], "columns must widen with the font: {text}");
}

fn listing_state(keys: &str, answer: Option<&str>) -> String {
    let mut cmd = shell().args(["--focus", "Listing", "--press", keys, "--print-listing-state", "--quit-after-ms", "2500"]);
    if let Some(a) = answer {
        cmd = cmd.args(["--prompt-answer", a]);
    }
    let out = cmd.output().expect("spawn");
    assert!(out.status.success(), "stderr {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[test]
fn shift_down_selects_rows_in_the_listing() {
    let out = listing_state("Shift-Down,Shift-Down,Shift-Down", None);
    assert!(out.lines().any(|l| l.contains("cursor=00401003 selected=4")), "{out}");
}

#[test]
fn g_goes_to_an_address_and_alt_left_comes_back() {
    let out = listing_state("Down,G", Some("0x402000"));
    assert!(out.lines().any(|l| l == "dialog: Go To ..."), "{out}");
    assert!(out.lines().any(|l| l.contains("cursor=00402000")), "{out}");
    let out = listing_state("Down,G,Alt-Left", Some("402000h"));
    assert!(out.lines().any(|l| l.contains("cursor=00401001")), "{out}");
    let out = listing_state("G", Some("401800"));
    assert!(out.lines().any(|l| l == "dialog status: No results for 401800"), "{out}");
}

#[test]
fn go_to_updates_the_status_bar_location() {
    // Typed into the real dialog, so focus is in the dialog when Rust's
    // ViewChanged arrives.
    let out = listing_state("G,4,0,2,0,0,3,Return", None);
    assert!(out.lines().any(|l| l.contains("cursor=00402003") && l.ends_with("status=00402003")), "{out}");
}

#[test]
fn keys_typed_in_the_go_to_dialog_do_not_run_tool_actions() {
    // No --prompt-answer: G opens the real dialog; Ctrl-F then goes to it.
    let out = listing_state("G,Ctrl-F", None);
    assert!(!out.lines().any(|l| l.starts_with("status: Find")), "{out}");
}

#[test]
fn opening_a_unrecognized_file_fails_cleanly() {
    let out = shell().arg("--open").arg(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).output().expect("spawn");
    assert_eq!(out.status.code(), Some(66));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unrecognized file format"), "{}", String::from_utf8_lossy(&out.stderr));
}

/// The Ghidra distribution (`$GHIDRA_RS_GHIDRA_DIST`, else the newest under `tools/ghidra-dist`) as
/// a string for the spawned shell's environment; prints a `SKIPPED` line when there is none.
fn ghidra_dist(test: &str) -> Option<String> {
    ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(test)
        .map(|p| p.to_string_lossy().into_owned())
}

/// Small committed x86-64 position-independent ELF executable (`funcs.c`, -O0), so these tests do
/// not depend on, or wait for default analysis of, the host's `/bin/ls`.
const FIXTURE_ELF: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../ghidra-rs/tests/fixtures/elf/funcs-O0-pie");

#[test]
fn opening_the_fixture_elf_lists_its_memory() {
    let Some(dist) = ghidra_dist("opening_the_fixture_elf_lists_its_memory") else { return };
    let Ok(bytes) = std::fs::read(FIXTURE_ELF) else { return };
    if bytes.len() < 64 || bytes[..4] != *b"\x7fELF" || bytes[18] != 62 {
        return; // needs an x86-64 ELF fixture
    }
    let out = shell().env_var("GHIDRA_RS_GHIDRA_DIST", &dist).args(["--open", FIXTURE_ELF, "--dump-listing", "8"]).output().expect("spawn");
    assert!(out.status.success(), "stderr {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 8, "{text}");
    // the first block's `//` header, then the image's first byte at Ghidra's
    // default 64-bit image base: ELF magic
    assert_eq!(lines[0].trim(), "//", "{text}");
    assert!(lines.iter().any(|l| l.contains("ram:0000000000100000-ram:")), "{text}");
    // the ELF header is typed (Elf64_Ehdr) in this fixture, so the row shows its bytes: 7f 'E' 'L' 'F'
    assert!(lines.iter().any(|l| l.starts_with("0000000000100000  7f 45 4c 4")), "{text}");
}

#[test]
fn go_to_the_fixture_elf_entry_shows_its_decoded_first_instruction() {
    let Some(dist) = ghidra_dist("go_to_the_fixture_elf_entry_shows_its_decoded_first_instruction") else { return };
    let Ok(bytes) = std::fs::read(FIXTURE_ELF) else { return };
    if bytes.len() < 64 || bytes[..4] != *b"\x7fELF" || bytes[4] != 2 || bytes[18] != 62 {
        return; // needs an x86-64 ELF fixture
    }
    let e_entry = u64::from_le_bytes(bytes[0x18..0x20].try_into().unwrap());
    let entry = if u16::from_le_bytes([bytes[16], bytes[17]]) == 3 { e_entry + 0x10_0000 } else { e_entry };
    let out = shell()
        .env_var("GHIDRA_RS_GHIDRA_DIST", &dist)
        .args(["--open", FIXTURE_ELF, "--focus", "Listing", "--press", "G,Ctrl-C", "--prompt-answer", &format!("{entry:x}")])
        .args(["--print-clipboard", "--quit-after-ms", "4000"])
        .output()
        .expect("spawn");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let line = text.lines().find(|l| l.starts_with("clipboard: ")).unwrap_or_else(|| panic!("nothing copied: {text}"));
    // the cursor row at the entry: an instruction (multi-byte, not `??`), unless a label sits there
    if line.contains(&format!("{entry:016x}")) {
        assert!(!line.contains("??"), "entry is disassembled: {line}");
    }
    if bytes.windows(4).any(|w| w == [0xf3, 0x0f, 0x1e, 0xfa]) && text.contains("f3 0f 1e fa") {
        assert!(text.contains("ENDBR64"), "{text}");
    }
}

/// The load address of an x86-64 ELF section (Ghidra's 0x100000 base for PIE).
fn elf64_section_address(bytes: &[u8], name: &str) -> Option<u64> {
    let u16_at = |o: usize| Some(u16::from_le_bytes(bytes.get(o..o + 2)?.try_into().ok()?));
    let u32_at = |o: usize| Some(u32::from_le_bytes(bytes.get(o..o + 4)?.try_into().ok()?));
    let u64_at = |o: usize| Some(u64::from_le_bytes(bytes.get(o..o + 8)?.try_into().ok()?));
    let (shoff, shentsize, shnum, shstrndx) = (u64_at(0x28)? as usize, u16_at(0x3a)? as usize, u16_at(0x3c)? as usize, u16_at(0x3e)? as usize);
    let strtab = u64_at(shoff + shstrndx * shentsize + 0x18)? as usize;
    let base = if u16_at(16)? == 3 { 0x10_0000 } else { 0 };
    (0..shnum).find_map(|i| {
        let sh = shoff + i * shentsize;
        let n = strtab + u32_at(sh)? as usize;
        let end = n + bytes.get(n..)?.iter().position(|&b| b == 0)?;
        (bytes.get(n..end)? == name.as_bytes()).then(|| u64_at(sh + 0x10).map(|a| a + base)).flatten()
    })
}

#[test]
fn disassemble_at_the_cursor_shows_the_decoded_instruction() {
    let Some(dist) = ghidra_dist("disassemble_at_the_cursor_shows_the_decoded_instruction") else { return };
    let Ok(bytes) = std::fs::read(FIXTURE_ELF) else { return };
    if bytes.len() < 64 || bytes[..4] != *b"\x7fELF" || bytes[4] != 2 || bytes[18] != 62 {
        return; // needs an x86-64 ELF fixture
    }
    // PLT stubs: code no entry point reaches, so the import leaves them undefined
    let Some(plt) = elf64_section_address(&bytes, ".plt.sec").or_else(|| elf64_section_address(&bytes, ".plt")) else { return };
    let out = shell()
        .env_var("GHIDRA_RS_GHIDRA_DIST", &dist)
        .args(["--open", FIXTURE_ELF, "--focus", "Listing", "--prompt-answer", &format!("{plt:x}")])
        .args(["--press", "G,D,Shift-Down,Shift-Down,Shift-Down,Shift-Down,Shift-Down,Shift-Down,Ctrl-C"])
        .args(["--print-clipboard", "--quit-after-ms", "5000"])
        .output()
        .expect("spawn");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let line = text.lines().find(|l| l.starts_with(&format!("clipboard: {plt:016x}"))).unwrap_or_else(|| panic!("{text}"));
    assert!(!line.contains("??"), "the PLT is code after D: {text}");
}

#[test]
fn clear_code_bytes_at_the_fixture_elf_entry_leaves_undefined_bytes() {
    let Some(dist) = ghidra_dist("clear_code_bytes_at_the_fixture_elf_entry_leaves_undefined_bytes") else { return };
    let Ok(bytes) = std::fs::read(FIXTURE_ELF) else { return };
    if bytes.len() < 64 || bytes[..4] != *b"\x7fELF" || bytes[4] != 2 || bytes[18] != 62 {
        return; // needs an x86-64 ELF fixture
    }
    let e_entry = u64::from_le_bytes(bytes[0x18..0x20].try_into().unwrap());
    let entry = if u16::from_le_bytes([bytes[16], bytes[17]]) == 3 { e_entry + 0x10_0000 } else { e_entry };
    // The entry row itself sits under the `.text` block header, so Go To lands on a comment row.
    // The 4-byte ENDBR64 at the entry is followed by the entry function's next instruction.
    assert_eq!(&bytes[e_entry as usize..e_entry as usize + 4], [0xf3, 0x0f, 0x1e, 0xfa], "fixture entry is ENDBR64");
    let entry = entry + 4;
    let out = shell()
        .env_var("GHIDRA_RS_GHIDRA_DIST", &dist)
        .args(["--open", FIXTURE_ELF, "--focus", "Listing", "--prompt-answer", &format!("{entry:x}")])
        .args(["--press", "G,C,Shift-Down,Shift-Down,Ctrl-C", "--print-clipboard", "--quit-after-ms", "5000"])
        .output()
        .expect("spawn");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let line = text.lines().find(|l| l.starts_with(&format!("clipboard: {entry:016x}"))).unwrap_or_else(|| panic!("{text}"));
    assert!(line.contains("??"), "the entry is undefined after C: {text}");
}

fn options_run(dir: &std::path::Path, answer: &str) -> String {
    let out = shell_with_config(dir)
        .args(["--invoke-menu", "Tool Options", "--prompt-answer", answer, "--press", "Escape", "--quit-after-ms", "2000"])
        .output()
        .expect("spawn");
    assert!(out.status.success(), "stderr {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[test]
fn tool_options_dialog_edits_persist_across_restarts() {
    let dir = tmp("config-options");
    let _ = std::fs::remove_dir_all(&dir);
    let first = options_run(&dir, "Tool > Max Goto Entries=4");
    assert!(first.lines().any(|l| l == "dialog: Options for Ghidra-rs"), "{first}");
    assert!(first.lines().any(|l| l == "tree: Options"), "{first}");
    assert!(first.lines().any(|l| l == "form: Max Goto Entries=10"), "{first}");
    let second = options_run(&dir, "Tool");
    assert!(second.lines().any(|l| l == "form: Max Goto Entries=4"), "{second}");
}

#[test]
fn a_key_binding_set_in_tool_options_works_after_a_restart() {
    let dir = tmp("config-keys");
    let _ = std::fs::remove_dir_all(&dir);
    let first = options_run(&dir, "Key Bindings > Go To Address/Label=ctrl J");
    assert!(first.lines().any(|l| l == "row: Go To Address/Label=G"), "{first}");
    let out = shell_with_config(&dir)
        .args(["--focus", "Listing", "--press", "Ctrl-J", "--prompt-answer", "402000", "--print-listing-state", "--quit-after-ms", "2500"])
        .output()
        .expect("spawn");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(text.lines().any(|l| l == "dialog: Go To ..."), "Ctrl-J opens Go To: {text}");
    assert!(text.lines().any(|l| l.contains("cursor=00402000")), "{text}");
}

#[test]
fn every_posted_key_is_dispatched_even_when_its_event_reuses_a_freed_ones_address() {
    // Synthetic key events have no timestamp; one allocated where the previous
    // (freed) event lived must not be taken for that event's propagation.
    for run in 0..5 {
        let out = shell()
            .args(["--focus", "Listing", "--press", "G,Shift-Down,Ctrl-C", "--prompt-answer", "402000", "--print-clipboard", "--quit-after-ms", "3000"])
            .output()
            .expect("spawn");
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        assert!(text.lines().any(|l| l.starts_with("clipboard: 00402000")), "run {run}: {text}");
    }
}

#[test]
fn ctrl_c_copies_the_listing_selection_to_the_clipboard() {
    let out = shell()
        .args(["--focus", "Listing", "--press", "Shift-Down,Ctrl-C", "--print-clipboard", "--quit-after-ms", "2000"])
        .output()
        .expect("spawn");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let lines: Vec<&str> = text.lines().filter(|l| l.starts_with("clipboard: ")).collect();
    assert_eq!(lines, vec!["clipboard: 00401000  55          ??      55h", "clipboard: 00401001  48          ??      48h"], "{text}");
}

#[test]
fn switching_to_the_dark_theme_applies_and_persists() {
    let dir = tmp("config-theme");
    let _ = std::fs::remove_dir_all(&dir);
    let run = |extra: &[&str]| {
        let out = shell_with_config(&dir).args(extra).args(["--print-palette", "--quit-after-ms", "2000"]).output().expect("spawn");
        assert!(out.status.success(), "stderr {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    let first = run(&["--invoke-menu", "Switch...", "--prompt-answer", "Flat Dark Theme", "--press", "Escape"]);
    assert!(first.lines().any(|l| l == "dialog: Change Theme"), "{first}");
    assert!(first.lines().any(|l| l == "palette: base=#2a2a2a"), "{first}");
    let second = run(&[]);
    assert!(second.lines().any(|l| l == "palette: base=#2a2a2a"), "dark after restart: {second}");
}

#[test]
fn listing_dock_renders_undefined_bytes() {
    let out = shell().args(["--dump-listing", "3"]).output().expect("spawn");
    assert!(out.status.success(), "stderr {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(
        text.lines().collect::<Vec<_>>(),
        vec!["00401000  55  ??  55h", "00401001  48  ??  48h", "00401002  89  ??  89h"]
    );
}

// ---- the Decompiler dock (U4a) ----------------------------------------------------------------

fn funcs_o2() -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../ghidra-rs/tests/fixtures/elf/funcs-O2"))
}

/// The golden C of the function `name` of `funcs-O2` and its entry (the file `<entry>_<name>.c`).
fn funcs_o2_golden(name: &str) -> (u64, String) {
    let dir = funcs_o2().with_file_name("funcs-O2.ghidra-c");
    let suffix = format!("_{name}.c");
    let entry = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .find(|f| f.ends_with(&suffix))
        .unwrap_or_else(|| panic!("no golden for {name}"));
    let text = std::fs::read_to_string(dir.join(&entry)).unwrap().replace("\r\n", "\n");
    (u64::from_str_radix(entry.split_once('_').unwrap().0, 16).unwrap(), text)
}

/// Opens `funcs-O2`, goes to `main` in the Listing, and runs `extra` (the Decompiler follows the cursor).
fn decompiler_on_main(dist: &str, extra: &[&str]) -> std::process::Output {
    let (main, _) = funcs_o2_golden("main");
    shell()
        .env_var("GHIDRA_RS_GHIDRA_DIST", dist)
        .arg("--open")
        .arg(funcs_o2())
        .args(["--focus", "Listing", "--press", "G", "--prompt-answer", &format!("{main:x}")])
        .args(["--wait-tasks", "--quit-after-ms", "1500"])
        .args(extra)
        .output()
        .expect("spawn")
}

#[test]
fn decompiler_dock_shows_main() {
    let Some(dist) = ghidra_dist("decompiler_dock_shows_main") else { return };
    let out = decompiler_on_main(&dist, &["--dump-text", "Decompiler", "--dump-text-runs"]);
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "stderr {}", String::from_utf8_lossy(&out.stderr));
    let shown: Vec<&str> = text.lines().filter(|l| !l.starts_with("run:\t")).collect();
    let (_, golden) = funcs_o2_golden("main");
    // the window's first line is the blank one that opens stock's text
    let golden: Vec<&str> = golden.trim_matches('\n').lines().collect();
    let first = shown.iter().position(|l| *l == golden[0]).unwrap_or_else(|| panic!("no C in {text}"));
    assert_eq!(shown[first..first + 12], golden[..12], "{text}");
    // the keyword is painted in the theme's keyword color (blue in the light theme); plain text is left to the palette
    assert!(text.lines().any(|l| l.starts_with("run:\treturn\t#0000ff\t")), "{text}");
    assert!(text.lines().any(|l| l.starts_with("run:\tmain\tdefault\t") || l.starts_with("run:\tmain\t#")), "{text}");
}

#[test]
fn decompiler_click_moves_the_listing() {
    let Some(dist) = ghidra_dist("decompiler_click_moves_the_listing") else { return };
    let (main, _) = funcs_o2_golden("main");
    let (callee, _) = funcs_o2_golden("leaf_add");
    let state = |extra: &[&str]| {
        let out = decompiler_on_main(&dist, &[extra, &["--print-listing-state"]].concat());
        assert!(out.status.success(), "stderr {}", String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let line = text.lines().find(|l| l.contains("cursor=")).unwrap_or_else(|| panic!("{text}")).to_owned();
        let at = line.split("cursor=").nth(1).unwrap().split_whitespace().next().unwrap().to_owned();
        (u64::from_str_radix(&at, 16).unwrap(), text)
    };
    // a single click on the name of a called function puts the Listing cursor on the call, inside `main`
    let (cursor, text) = state(&["--click-text", "Decompiler:leaf_add"]);
    assert!(cursor > main && cursor != callee && cursor < main + 0x70, "cursor {cursor:x}: {text}");
    // a double click goes to the function itself
    let (cursor, text) = state(&["--double-click-text", "Decompiler:leaf_add"]);
    assert_eq!(cursor, callee, "{text}");
}

#[test]
fn decompiler_dock_screenshot() {
    let Some(dist) = ghidra_dist("decompiler_dock_screenshot") else { return };
    let out = tmp("decompiler_dock_funcs_o2_main.png");
    let _ = fs::remove_file(&out);
    let run = decompiler_on_main(&dist, &["--screenshot", out.to_str().unwrap()]);
    assert!(run.status.success(), "stderr {}", String::from_utf8_lossy(&run.stderr));
    assert_eq!(png_size(&fs::read(&out).expect("screenshot written")), (1200, 800));
}

// ---- Functions window, Symbol Table and Symbol Tree follow the listing (U4b) ----------------------------

/// A shell with its own, empty tool config: the toggles are saved with it, and tests that flip them must not
/// share the default directory (a toggled-on window from one run would be toggled off by the next).
fn fresh_config_shell(name: &str) -> Shell {
    let dir = tmp(name);
    let _ = fs::remove_dir_all(&dir);
    shell_with_config(&dir)
}

/// `main` of `funcs-O0-pie`: the entry in its golden functions table (Ghidra's 0x100000 image base for PIE).
fn pie_main() -> u64 {
    let golden = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../ghidra-rs/tests/fixtures/elf/funcs-O0-pie.ghidra-functions.tsv")).unwrap();
    let row = golden.lines().find(|l| l.split('\t').nth(1) == Some("main")).expect("main in the golden");
    u64::from_str_radix(row.split('\t').next().unwrap(), 16).unwrap()
}

/// Opens `funcs-O0-pie`, turns "Navigate on Incoming Location Changes" on in the window `follower` (the
/// provider's own toolbar toggle, found by its name), goes to `main` in the Listing and prints what `dump` asks for.
fn follow_main(dist: &str, follower: &str, toggle: &str, dump: [&str; 2]) -> String {
    let out = fresh_config_shell(&format!("config-follow-{}", follower.replace(' ', "-")))
        .env_var("GHIDRA_RS_GHIDRA_DIST", dist)
        .args(["--open", FIXTURE_ELF])
        .args(["--invoke-local", &format!("{follower}:{toggle}")])
        .args(["--focus", "Listing", "--press", "G", "--prompt-answer", &format!("{:x}", pie_main())])
        .args(["--wait-tasks", "--quit-after-ms", "1500"])
        .args(dump)
        .output()
        .expect("spawn");
    assert!(out.status.success(), "stderr {}", String::from_utf8_lossy(&out.stderr));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("ghidra-qt:"), "stderr {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).to_string()
}

/// The `row:` lines of a table dump, split into (selected, cells).
fn table_rows(text: &str) -> Vec<(bool, Vec<String>)> {
    text.lines()
        .filter_map(|l| l.strip_prefix("row:"))
        .map(|l| (l.starts_with('*'), l[2..].split('\t').map(str::to_owned).collect()))
        .collect()
}

#[test]
fn the_functions_window_lists_main_and_follows_the_listing() {
    let Some(dist) = ghidra_dist("the_functions_window_lists_main_and_follows_the_listing") else { return };
    let text = follow_main(&dist, "Functions", "Navigate on Incoming Location Changes", ["--dump-table", "Functions"]);
    let rows = table_rows(&text);
    let main = format!("{:08x}", pie_main());
    let selected: Vec<&Vec<String>> = rows.iter().filter(|(s, _)| *s).map(|(_, c)| c).collect();
    assert_eq!(selected.len(), 1, "exactly one selected row: {text}");
    assert_eq!(selected[0][0], "main", "{text}");
    assert!(selected[0][1].ends_with(&main), "{text}");
    // the 12.2 columns on the row: name, location, signature, size
    assert_eq!(selected[0].len(), 4, "{text}");
    assert!(selected[0][2].contains("main"), "{text}");
    // the other functions are listed too
    assert!(rows.iter().any(|(_, c)| c[0] == "leaf_add"), "{text}");
}

#[test]
fn the_functions_window_keeps_its_selection_while_navigate_on_incoming_is_off() {
    let Some(dist) = ghidra_dist("the_functions_window_keeps_its_selection_while_navigate_on_incoming_is_off") else { return };
    let out = fresh_config_shell("config-functions-off")
        .env_var("GHIDRA_RS_GHIDRA_DIST", &dist)
        .args(["--open", FIXTURE_ELF, "--invoke-menu", "Functions"])
        .args(["--focus", "Listing", "--press", "G", "--prompt-answer", &format!("{:x}", pie_main())])
        .args(["--wait-tasks", "--quit-after-ms", "1500", "--dump-table", "Functions"])
        .output()
        .expect("spawn");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "stderr {}", String::from_utf8_lossy(&out.stderr));
    let rows = table_rows(&text);
    assert!(rows.iter().any(|(_, c)| c[0] == "main"), "the window listed main: {text}");
    assert!(rows.iter().all(|(s, _)| !*s), "off by default as in Java: {text}");
}

#[test]
fn the_symbol_table_selects_the_symbol_at_the_cursor() {
    let Some(dist) = ghidra_dist("the_symbol_table_selects_the_symbol_at_the_cursor") else { return };
    let text = follow_main(&dist, "Symbol Table", "Navigate on Incoming Location Changes", ["--dump-table", "Symbol Table"]);
    let selected: Vec<Vec<String>> = table_rows(&text).into_iter().filter(|(s, _)| *s).map(|(_, c)| c).collect();
    assert_eq!(selected.len(), 1, "{text}");
    assert_eq!(selected[0][0], "main", "{text}");
    assert!(selected[0][1].ends_with(&format!("{:08x}", pie_main())), "{text}");
}

#[test]
fn the_symbol_tree_selects_the_function_at_the_cursor() {
    let Some(dist) = ghidra_dist("the_symbol_tree_selects_the_function_at_the_cursor") else { return };
    let text = follow_main(&dist, "Symbol Tree", "Navigate on Incoming", ["--dump-tree", "Symbol Tree"]);
    let nodes: Vec<&str> = text.lines().filter_map(|l| l.strip_prefix("node:")).collect();
    // the six categories are the root's children; the selected node is `main`, under Functions
    for category in ["Imports", "Exports", "Functions", "Labels", "Classes", "Namespaces"] {
        assert!(nodes.iter().any(|n| n.trim() == category), "{category} in {text}");
    }
    let selected: Vec<&&str> = nodes.iter().filter(|n| n.starts_with('*')).collect();
    assert_eq!(selected.len(), 1, "{text}");
    assert!(selected[0].trim_start_matches('*').trim().starts_with("main"), "{text}");
}

#[test]
fn the_symbol_tree_without_a_program_is_empty() {
    let out = shell().args(["--dump-tree", "Symbol Tree", "--quit-after-ms", "300"]).output().expect("spawn");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "stderr {}", String::from_utf8_lossy(&out.stderr));
    let nodes: Vec<&str> = text.lines().filter_map(|l| l.strip_prefix("node:")).collect();
    // Java's SymbolTreeProvider shows a tree without categories while no program is open
    assert_eq!(nodes.iter().map(|n| n.trim()).collect::<Vec<_>>(), ["No Symbol Tree"], "{text}");
}
