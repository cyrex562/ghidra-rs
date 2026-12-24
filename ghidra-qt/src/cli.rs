//! Command-line options for the `ghidra-qt` binary.

use std::path::PathBuf;

use clap::Parser;

/// `ghidra-qt` command line.
#[derive(Debug, Parser)]
#[command(name = "ghidra-qt", version, about = "Ghidra-rs desktop UI (Qt6)")]
pub struct Args {
    /// Save a PNG of the main window just before quitting (needs --quit-after-ms).
    #[arg(long, value_name = "PNG")]
    pub screenshot: Option<PathBuf>,

    /// Quit automatically after this many milliseconds (0 = run interactively).
    #[arg(long, value_name = "MS", default_value_t = 0)]
    pub quit_after_ms: u32,

    /// Print one line per dock (`title<TAB>area<TAB>view`) and exit.
    #[arg(long)]
    pub dump_docks: bool,

    /// Print the built menu bar and exit.
    #[arg(long)]
    pub dump_menus: bool,

    /// Restore ADS geometry from this file before showing.
    #[arg(long, value_name = "FILE")]
    pub restore_geometry: Option<PathBuf>,

    /// After showing, send this key press (e.g. `Ctrl-F`) to the focused dock.
    #[arg(long, value_name = "KEYS")]
    pub press: Option<String>,

    /// Focus the dock with this title before `--press`.
    #[arg(long, value_name = "TITLE")]
    pub focus: Option<String>,

    /// Invoke a non-existent action from a Qt slot (error-path smoke test).
    #[arg(long, hide = true)]
    pub invoke_missing_action: bool,

    /// Open this ELF (x86-64 or AArch64) in the Listing. Needs a Ghidra 12.1.2
    /// distribution's compiled languages ($GHIDRA_RS_GHIDRA_DIST or the newest tools/ghidra-dist/ghidra_*_PUBLIC).
    #[arg(long, value_name = "ELF")]
    pub open: Option<std::path::PathBuf>,

    /// Print the first N rows the Listing view would paint, then exit.
    #[arg(long, value_name = "N", default_value_t = 0)]
    pub dump_listing: u32,

    /// Scroll the Listing 3 rows, print its first row's index and run x
    /// positions, double the font size, print them again, exit (smoke test).
    #[arg(long, hide = true)]
    pub listing_font_change: bool,

    /// Answer every prompt with this text instead of showing a dialog (smoke tests).
    #[arg(long, hide = true, value_name = "TEXT")]
    pub prompt_answer: Option<String>,

    /// Float the dock with this title before `--press` (smoke tests).
    #[arg(long = "float", hide = true, value_name = "TITLE")]
    pub float_dock: Option<String>,

    /// At quit, print the palette's base color (smoke tests).
    #[arg(long, hide = true)]
    pub print_palette: bool,

    /// At quit, print the clipboard text (smoke tests).
    #[arg(long, hide = true)]
    pub print_clipboard: bool,

    /// Trigger the menu-bar item with this text after showing (smoke tests).
    #[arg(long, hide = true, value_name = "TEXT")]
    pub invoke_menu: Option<String>,

    /// At quit, print the Listing's "top=.. cursor=.. selected=.." (smoke tests).
    #[arg(long, hide = true)]
    pub print_listing_state: bool,

    /// At quit, print the lines of the text dock with this title, after its pending tasks finish
    /// (like `--dump-listing`; smoke tests).
    #[arg(long, hide = true, value_name = "TITLE")]
    pub dump_text: Option<String>,

    /// With `--dump-text`, also print each colored run as `run:<TAB>text<TAB>#rrggbb|default<TAB>link`.
    #[arg(long, hide = true)]
    pub dump_text_runs: bool,

    /// Click the first occurrence of `TITLE:TEXT` in a text dock once its tasks have finished (smoke tests).
    #[arg(long, hide = true, value_name = "TITLE:TEXT")]
    pub click_text: Option<String>,

    /// Double-click the first occurrence of `TITLE:TEXT` in a text dock, after `--click-text` (smoke tests).
    #[arg(long, hide = true, value_name = "TITLE:TEXT")]
    pub double_click_text: Option<String>,

    /// Show the provider and trigger its toolbar action with this tooltip, `PROVIDER:ACTION`, before the other
    /// hooks run (smoke tests; e.g. `Functions Window:Navigate on Incoming Location Changes`).
    #[arg(long, hide = true, value_name = "PROVIDER:ACTION")]
    pub invoke_local: Option<String>,

    /// At quit, print the rows of the table dock with this title, `*` marking the selected ones (smoke tests).
    #[arg(long, hide = true, value_name = "TITLE")]
    pub dump_table: Option<String>,

    /// At quit, print the expanded nodes of the tree dock with this title, `*` marking the selected one (smoke tests).
    #[arg(long, hide = true, value_name = "TITLE")]
    pub dump_tree: Option<String>,

    /// Wait for the running tasks to finish before the screenshot and the prints at quit (smoke tests).
    #[arg(long, hide = true)]
    pub wait_tasks: bool,

    /// Rebuild menus/toolbar N times, print menubar+toolbar child counts, exit (leak test).
    #[arg(long, hide = true, value_name = "N", default_value_t = 0)]
    pub count_after_rebuilds: u32,
}

/// Rejects option combinations the shell cannot honour.
pub fn validate(args: &Args) -> Result<(), String> {
    if args.screenshot.is_some() && args.quit_after_ms == 0 {
        return Err("--screenshot requires --quit-after-ms > 0".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn interactive_launch_is_valid() {
        let a = Args::parse_from(["ghidra-qt"]);
        assert_eq!(validate(&a), Ok(()));
    }

    #[test]
    fn screenshot_requires_quit_after() {
        let a = Args::parse_from(["ghidra-qt", "--screenshot", "out.png"]);
        assert_eq!(
            validate(&a),
            Err("--screenshot requires --quit-after-ms > 0".to_owned())
        );
    }

    #[test]
    fn screenshot_with_quit_after_is_valid() {
        let a = Args::parse_from(["ghidra-qt", "--screenshot", "o.png", "--quit-after-ms", "500"]);
        assert_eq!(validate(&a), Ok(()));
    }
}
