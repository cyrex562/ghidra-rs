//! The demo tool the Qt shell runs until real plugins exist (U1b): one
//! provider per fixed view kind plus a handful of actions that exercise
//! menus, toolbars, popups and context-sensitive key dispatch.

use ghidra_rs::docking::action::{ClosureAction, DockingAction, DockingActionIf, KeyBindingData, MenuData, ToggleDockingActionIf, ToggleState, ToolBarData};
use ghidra_rs::docking::{ActionContext, ComponentProvider, DockingTool, ProviderId, ComponentProviderState, IconId, ProviderViewKind, WindowPosition};
use ghidra_rs::util::awt::key_stroke::{vk, ALT_DOWN_MASK, CTRL_DOWN_MASK};
use ghidra_rs::util::awt::KeyStroke;

use crate::demo::{LinesText, MapForm, StaticTree, VecTable};
use crate::events::{UiEvent, UiEventQueue};
use crate::listing::{MemoryBlockSnapshot, MemoryListing};
use crate::go_to_dialog::{GoToAddressLabelDialog, QueryData, SharedGoToDialog};
use crate::options_dialog::{OptionsDialog, OptionsDialogState};
use ghidra_rs::framework::options::option_type::OptionValue;
use ghidra_rs::framework::options::options_change_listener::OptionsChangeListener;
use ghidra_rs::framework::options::{SharedOptionsListener, ToolOptions};
use crate::program_import::ImportedProgram;
use crate::session::ConfigState;
use crate::theme::{ChangeThemeDialog, SharedTheme, ThemeConfig, ThemedIcons, UiTheme};
use std::sync::{Arc, Mutex};
use crate::listing_controller::{lock, parse_address, ListingController, ListingHandle};
use crate::session::{UiSession, ViewModelBox};
use crate::symbol_tree::{Navigation, SymbolTree, SymbolTreeHandle};
use crate::view_models::{CellValue, FormField};

const OWNER: &str = "Demo";

struct DemoProvider(ComponentProviderState);

impl ComponentProvider for DemoProvider {
    fn state(&self) -> &ComponentProviderState {
        &self.0
    }
    fn state_mut(&mut self) -> &mut ComponentProviderState {
        &mut self.0
    }
}

fn provider(name: &str, kind: ProviderViewKind, pos: WindowPosition) -> Box<dyn ComponentProvider> {
    let mut s = ComponentProviderState::new(name, OWNER, kind);
    s.set_default_position(pos);
    Box::new(DemoProvider(s))
}

/// A provider whose title differs from its name (Java `setTitle`).
fn titled_provider(name: &str, title: &str, kind: ProviderViewKind, pos: WindowPosition) -> Box<dyn ComponentProvider> {
    let mut s = ComponentProviderState::new(name, OWNER, kind);
    s.set_title(title);
    s.set_default_position(pos);
    Box::new(DemoProvider(s))
}

/// An action that reports itself in the status bar when performed.
struct StatusAction {
    state: DockingAction,
    events: UiEventQueue,
}

impl DockingActionIf for StatusAction {
    fn state(&self) -> &DockingAction {
        &self.state
    }
    fn state_mut(&mut self) -> &mut DockingAction {
        &mut self.state
    }
    fn action_performed(&mut self, _context: &dyn ActionContext) {
        self.events.post(UiEvent::Status(self.state.name().to_owned()));
    }
}

struct WrapAction {
    state: DockingAction,
    toggle: ToggleState,
    events: UiEventQueue,
}

impl DockingActionIf for WrapAction {
    fn state(&self) -> &DockingAction {
        &self.state
    }
    fn state_mut(&mut self) -> &mut DockingAction {
        &mut self.state
    }
    fn as_toggle(&self) -> Option<&dyn ToggleDockingActionIf> {
        Some(self)
    }
    fn action_performed(&mut self, _context: &dyn ActionContext) {
        let on = !self.is_selected();
        self.set_selected(on);
        self.events.post(UiEvent::Status(format!("Wrap Lines: {}", if on { "on" } else { "off" })));
    }
}

impl ToggleDockingActionIf for WrapAction {
    fn is_selected(&self) -> bool {
        self.toggle.is_selected()
    }
    fn set_selected(&mut self, v: bool) {
        if let Some(c) = self.toggle.set_selected(v) {
            self.state.record_change(c);
        }
    }
}

/// The "Navigate on Incoming Location Changes" toggle of the Functions window (`FunctionWindowProvider`) and
/// the Symbol Table (`SymbolTablePlugin.followIncomingAction`): off by default; while on, the window selects
/// the row of the listing's current location. The flag is shared with the follower and the saved config.
#[derive(Clone, Default)]
struct NavigateIncoming(Arc<std::sync::atomic::AtomicBool>);

impl NavigateIncoming {
    const KEY: &'static str = "NAVIGATE_ON_INCOMING_EVENT";

    fn is_on(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn set(&self, on: bool) {
        self.0.store(on, std::sync::atomic::Ordering::SeqCst);
    }

    /// The toolbar toggle (`group` is Java's `navGroup`).
    fn action(&self, group: &str) -> NavigateIncomingAction {
        let mut state = DockingAction::new("Navigate on Incoming Location Changes", OWNER);
        state.set_tool_bar_data(Some(ToolBarData::new(IconId::new("icon.navigate.in"), Some(group), None)));
        NavigateIncomingAction { state, toggle: ToggleState::default(), flag: self.clone() }
    }
}

/// Saves the toggle with the tool config (`readConfigState`/`writeConfigState` of the plugin).
impl ConfigState for NavigateIncoming {
    fn phase(&self) -> u8 {
        1
    }
    fn write_config_state(&self, state: &mut ghidra_rs::framework::options::SaveState) {
        state.put_boolean(Self::KEY, self.is_on());
    }
    fn read_config_state(&mut self, state: &ghidra_rs::framework::options::SaveState) {
        self.set(state.get_boolean(Self::KEY, false));
    }
}

struct NavigateIncomingAction {
    state: DockingAction,
    toggle: ToggleState,
    flag: NavigateIncoming,
}

impl DockingActionIf for NavigateIncomingAction {
    fn state(&self) -> &DockingAction {
        &self.state
    }
    fn state_mut(&mut self) -> &mut DockingAction {
        &mut self.state
    }
    fn as_toggle(&self) -> Option<&dyn ToggleDockingActionIf> {
        Some(self)
    }
    fn action_performed(&mut self, _context: &dyn ActionContext) {
        let on = !self.is_selected();
        self.set_selected(on);
    }
}

impl ToggleDockingActionIf for NavigateIncomingAction {
    fn is_selected(&self) -> bool {
        self.flag.is_on()
    }
    fn set_selected(&mut self, v: bool) {
        self.flag.set(v);
        if let Some(c) = self.toggle.set_selected(v) {
            self.state.record_change(c);
        }
    }
}

fn status_action(name: &str, events: &UiEventQueue) -> StatusAction {
    StatusAction { state: DockingAction::new(name, OWNER), events: events.clone() }
}

fn ctrl(code: i32) -> KeyBindingData {
    KeyBindingData::new(KeyStroke::new(code, CTRL_DOWN_MASK))
}

/// Builds the demo session: Symbols (table, left), Program Tree (tree, left),
/// Decompiler (text, right), Options (form, bottom) and their actions.
pub fn build_demo_session() -> UiSession {
    build_session_for(None)
}

/// The demo tool showing `program` (`ghidra-qt --open`) in place of the
/// synthetic image: its memory in the Listing and its blocks in the Program
/// Tree; Symbols stays empty until ELF symbols are loaded.
pub fn build_session_for(program: Option<&ImportedProgram>) -> UiSession {
    let mut s = UiSession::new();
    let events = s.events().clone();

    // Java SymbolTablePlugin: the live symbol table of an open program; a program without one (a fixture)
    // and the sample image show their symbols as stored rows. Hidden until opened (Ctrl+T, the Window menu).
    let live = program.and_then(|p| p.live.clone());
    let symbol_table = live.as_ref().map(|live| crate::symbol_table::SharedSymbolTable::new(crate::symbol_table::SymbolTable::new(live)));
    let stored_rows = |rows: Vec<(String, u64, String, String)>| -> Box<dyn crate::view_models::TableModel> {
        Box::new(VecTable::new(
            ["Name", "Location", "Type", "Namespace", "Source", "Ref Count", "Offcut Ref Count"].map(String::from).to_vec(),
            rows.into_iter()
                .map(|(name, address, kind, source)| {
                    vec![
                        CellValue::Text(name),
                        CellValue::Address(address),
                        CellValue::Text(kind),
                        CellValue::Text("Global".into()),
                        CellValue::Text(source),
                        CellValue::Int(0),
                        CellValue::Int(0),
                    ]
                })
                .collect(),
        ))
    };
    let mut symbol_state = ComponentProviderState::new("Symbol Table", OWNER, ProviderViewKind::Table);
    symbol_state.set_default_position(WindowPosition::Left);
    symbol_state.set_key_binding(Some(ctrl(vk::T)));
    let symbols = s.add_provider(
        Box::new(DemoProvider(symbol_state)),
        Some(ViewModelBox::Table(match (&symbol_table, program) {
            (Some(t), _) => Box::new(t.clone()),
            (None, Some(p)) => stored_rows(p.symbols.iter().map(|s| (s.name.clone(), s.address, s.kind.clone(), s.source.clone())).collect()),
            (None, None) => stored_rows(
                [("main", 0x401000), ("_start", 0x400f00), ("printf", 0x402000), ("helper", 0x401100)]
                    .map(|(name, address)| (name.to_owned(), address, "Function".to_owned(), "Imported".to_owned()))
                    .to_vec(),
            ),
        })),
        false,
    );
    // SymbolTablePlugin: follows the location only while "Navigate on Incoming Location Changes" is on
    let follow_symbols = NavigateIncoming::default();
    s.tool_mut().add_local_action(symbols, Box::new(follow_symbols.action("2")));
    s.add_config_state("SymbolTablePlugin", Box::new(follow_symbols.clone()));
    if let Some(table) = symbol_table.clone() {
        s.set_location_follower(symbols, Box::new(move |address| if follow_symbols.is_on() { table.follow_location(address) } else { None }));
    }
    s.add_provider(
        provider("Program Tree", ProviderViewKind::Tree, WindowPosition::Left),
        Some(ViewModelBox::Tree(Box::new(match program {
            Some(p) => {
                // '/' separates tree levels; block names never nest
                let paths: Vec<String> = p.block_names.iter().map(|b| format!("{}/{}", p.name, b.replace('/', "\u{2215}"))).collect();
                let located: Vec<(&str, Option<u64>)> =
                    paths.iter().map(String::as_str).zip(p.block_starts.iter().map(|&a| Some(a))).collect();
                StaticTree::with_locations(&located)
            }
            None => StaticTree::with_locations(&[
                ("a.out/.text", Some(0x0040_1000)),
                ("a.out/.data", Some(0x0040_2000)),
                ("a.out/.bss", None),
                ("a.out/.rodata", None),
            ]),
        }))),
        true,
    );
    let symbol_tree = add_symbol_tree(&mut s, program.and_then(|p| p.live.as_ref()));
    let symbol_tree_options = register_symbol_tree_options(&symbol_tree.0, &events, symbol_tree.1);
    // A live program gets the real Decompiler window; the image stays the sample text.
    let decompiler_handle = program.and_then(|p| p.live.clone()).map(|live| crate::decompiler_window::DecompilerController::handle(live, events.clone()));
    let decompiler = s.add_provider(
        provider("Decompiler", ProviderViewKind::Text, WindowPosition::Right),
        Some(ViewModelBox::Text(match &decompiler_handle {
            Some(handle) => Box::new(handle.text()),
            None => Box::new(LinesText::new(if program.is_some() {
            vec!["No program is open for decompiling.".into()]
        } else {
            vec![
                "int main(int argc, char **argv)".into(),
                "{".into(),
                "  helper(argc);".into(),
                "  printf(\"done\\n\");".into(),
                "  return 0;".into(),
                "}".into(),
            ]
        })),
        })),
        true,
    );
    if let Some(handle) = &decompiler_handle {
        handle.set_provider(decompiler);
        s.set_text_link_handler(decompiler, Box::new(handle.clone()));
    }
    s.add_provider(
        provider("Options", ProviderViewKind::Form, WindowPosition::Bottom),
        Some(ViewModelBox::Form(Box::new(MapForm::new(vec![
            FormField::text("font", "Listing Font", "Monospaced 12"),
            FormField::int("max_depth", "Max Call Depth", 5),
            FormField::bool("show_bytes", "Show Bytes", true),
        ])))),
        true,
    );

    // Java FunctionWindowPlugin: hidden until opened from the Window menu
    let function_table = crate::function_window::SharedFunctionTable::new(match &live {
        Some(live) => crate::function_window::FunctionTable::new(live),
        None => crate::function_window::FunctionTable::empty(),
    });
    let functions = s.add_provider(
        titled_provider("Functions Window", "Functions", ProviderViewKind::Table, WindowPosition::Bottom),
        Some(ViewModelBox::Table(Box::new(function_table.clone()))),
        false,
    );
    // FunctionWindowProvider: follows the location only while "Navigate on Incoming Location Changes" is on
    let follow_functions = NavigateIncoming::default();
    s.tool_mut().add_local_action(functions, Box::new(follow_functions.action("A")));
    s.add_config_state("FunctionWindowPlugin", Box::new(follow_functions.clone()));
    if live.is_some() {
        let follower = function_table.clone();
        s.set_location_follower(functions, Box::new(move |address| if follow_functions.is_on() { follower.follow_location(address) } else { None }));
    }

    // The code listing over a small synthetic memory image (a real imported
    // program replaces this once the ELF loader lands).
    let memory: Box<dyn crate::listing::ListingViewModel> = match program {
        // code units + the program's symbols as label rows
        Some(p) => Box::new(code_unit_listing(p, p.instructions.clone())),
        None => Box::new(MemoryListing::new(
            32,
            vec![
                MemoryBlockSnapshot::initialized(0x0040_1000, vec![0x55, 0x48, 0x89, 0xe5, 0x89, 0x7d, 0xfc, 0x8b, 0x45, 0xfc, 0x5d, 0xc3]),
                MemoryBlockSnapshot::initialized(0x0040_2000, b"done\n\0".to_vec()),
            ],
        )),
    };
    let listing = ListingController::handle(memory);
    {
        // the Decompiler and every location-following window follow the listing's location (Java's
        // location events); `LocationChanged` tells the rest
        let decompiler = decompiler_handle.clone();
        let notifier = s.location_notifier();
        let ev = events.clone();
        lock(&listing).set_location_listener(Box::new(move |address| {
            if let Some(handle) = &decompiler {
                handle.location_changed(address);
            }
            notifier.notify(address);
            ev.post(UiEvent::LocationChanged { object: crate::decompiler_window::PROGRAM_OBJECT, address });
        }));
    }
    let listing_id = s.add_provider(
        provider("Listing", ProviderViewKind::Listing, WindowPosition::Stack),
        Some(ViewModelBox::Listing(listing.clone())),
        true,
    );

    // Test hook: a provider an older saved layout has never seen.
    if std::env::var_os("GHIDRA_RS_DEMO_EXTRA_PROVIDER").is_some() {
        s.add_provider(
            provider("Extra", ProviderViewKind::Table, WindowPosition::Right),
            Some(ViewModelBox::Table(Box::new(VecTable::new(vec!["Value".into()], vec![vec![CellValue::Int(1)]])))),
            true,
        );
    }

    let tool = s.tool_mut();
    tool.set_menu_group(&["&File"], Some("0"), None);
    tool.set_menu_group(&["&Edit"], Some("1"), None);
    tool.set_menu_group(&["&Search"], Some("3"), None);
    let mut exit = status_action("Exit", &events);
    exit.state.set_menu_bar_data(MenuData::full(&["&File", "E&xit"], None, Some("Z"), None, None).ok());
    tool.add_action(Box::new(exit));

    // Java ClipboardPlugin "Copy": the focused provider's clipboard content —
    // the listing's selection (or cursor field); the demo panes just report.
    let (ev, copy_listing) = (events.clone(), listing.clone());
    let mut copy = ClosureAction::new("Copy", OWNER, move |context| {
        if context.component_provider() != Some(listing_id) {
            ev.post(UiEvent::Status("Copy".into()));
            return;
        }
        let copied = lock(&copy_listing).copy_text();
        match copied {
            Ok(Some(text)) => ev.post(UiEvent::Clipboard(text)),
            Ok(None) => {}
            Err(message) => ev.post(UiEvent::Status(message)),
        }
    });
    copy.state_mut().set_menu_bar_data(MenuData::full(&["&Edit", "&Copy"], None, Some("Clipboard"), None, None).ok());
    copy.state_mut().set_key_binding_data(Some(ctrl(vk::C)));
    tool.add_action(Box::new(copy));

    let mut find = status_action("Find", &events);
    find.state.set_menu_bar_data(MenuData::new(&["&Search", "&Find..."]).ok());
    find.state.set_tool_bar_data(Some(ToolBarData::new(IconId::new("icon.search"), Some("Search"), None)));
    find.state.set_key_binding_data(Some(ctrl(vk::F)));
    tool.add_action(Box::new(find));

    let mut find_local = status_action("Find in Table", &events);
    find_local.state.set_popup_menu_data(MenuData::new(&["Find in Table"]).ok());
    find_local.state.set_key_binding_data(Some(ctrl(vk::F)));
    tool.add_local_action(symbols, Box::new(find_local));

    let mut wrap = WrapAction { state: DockingAction::new("Wrap Lines", OWNER), toggle: ToggleState::default(), events: events.clone() };
    wrap.state.set_popup_menu_data(MenuData::new(&["Wrap Lines"]).ok());
    tool.add_local_action(decompiler, Box::new(wrap));

    s.set_central_provider(listing_id);
    s.set_goto_target(listing_id);
    // Theme (Java ThemeManagerPlugin): Flat Light by default; icons follow it.
    let theme: SharedTheme = Arc::new(Mutex::new(UiTheme::FlatLight));
    if let Some(icons) = crate::icons::default_theme_root().and_then(|root| ThemedIcons::load(&root, theme.clone()).ok()) {
        s.set_icon_resolver(Box::new(icons));
    }
    if let Some(colors) = crate::icons::default_theme_root().and_then(|root| crate::theme::ThemedColors::load(&root, theme.clone()).ok()) {
        s.set_color_resolver(colors);
    }
    s.add_config_state("THEME", Box::new(ThemeConfig { theme: theme.clone(), events: s.events().clone() }));
    // The renderer starts in whatever the platform gives it: say which theme
    // is current so it matches the chooser (a saved one follows on load).
    s.events().post(UiEvent::ThemeChanged { dark: false });
    let ev = s.events().clone();
    let mut switch = ClosureAction::new("Switch Theme", OWNER, move |_| {
        ev.open_dialog(Box::new(ChangeThemeDialog::new(theme.clone(), ev.clone())));
    });
    switch.state_mut().set_menu_bar_data(MenuData::full(&["&Edit", "Theme", "Switch..."], None, Some("theme"), None, Some("1")).ok());
    s.tool_mut().add_action(Box::new(switch));
    let mut config = Vec::new();
    if let Some((p, live)) = program.and_then(|p| Some((p, p.live.clone()?))) {
        let mut editor = ListingEditor::new(p, Arc::new(live.clone()), listing.clone(), listing_id, &events);
        editor.decompiler = decompiler_handle.clone();
        if let Some(table) = symbol_table.clone() {
            // an edit re-reads the table; the symbol at the location stays selected
            let (events, live) = (events.clone(), live.clone());
            editor.windows.push(Arc::new(move || {
                let had_selection = table.has_selection();
                let row = table.refresh(&live);
                events.post(UiEvent::ViewChanged(symbols.0));
                if had_selection {
                    events.post(UiEvent::SelectRow { provider: symbols.0, row });
                }
            }));
        }
        {
            // an edit re-reads the table; the function the location is in stays selected
            let (table, events, live) = (function_table.clone(), events.clone(), live.clone());
            editor.windows.push(Arc::new(move || {
                let had_selection = table.has_selection();
                let row = table.refresh(&live);
                events.post(UiEvent::ViewChanged(functions.0));
                if had_selection {
                    events.post(UiEvent::SelectRow { provider: functions.0, row });
                }
            }));
        }
        {
            // an edit re-reads the Symbol Tree
            let (tree, provider, events, live) = (symbol_tree.0.clone(), symbol_tree.1, events.clone(), live.clone());
            editor.windows.push(Arc::new(move || {
                tree.refresh(&live);
                events.post(UiEvent::ViewChanged(provider.0));
            }));
        }
        add_disassemble_action(s.tool_mut(), &editor);
        add_clear_code_bytes_action(s.tool_mut(), &editor);
        add_edit_label_action(s.tool_mut(), &editor);
    }
    let go_to = add_navigation_actions(s.tool_mut(), &events, listing, listing_id, &mut config);
    add_tool_options(s.tool_mut(), &events, go_to, &mut config, symbol_tree_options);
    for (name, state) in config {
        s.add_config_state(&name, state);
    }
    s
}

/// The code listing of `p` with `instructions` (labels and headers as imported).
fn code_unit_listing(p: &ImportedProgram, instructions: Vec<crate::code_unit_listing::InstructionSnapshot>) -> crate::code_unit_listing::CodeUnitListing {
    crate::code_unit_listing::CodeUnitListing::with_headers(
        p.address_bits,
        p.blocks.clone(),
        instructions,
        p.symbols
            .iter()
            .map(|s| crate::code_unit_listing::LabelSnapshot { address: s.address, name: s.name.clone(), primary: s.primary, id: s.id })
            .chain(p.dynamic_labels.iter().cloned())
            .collect(),
        p.block_headers.clone(),
    )
}

/// Merges `new` (sorted) into `existing` (sorted); a new instruction replaces
/// an old one at the same start. Linear: a disassembly only adds its ranges.
fn merge_instructions(
    existing: Vec<crate::code_unit_listing::InstructionSnapshot>,
    new: Vec<crate::code_unit_listing::InstructionSnapshot>,
) -> Vec<crate::code_unit_listing::InstructionSnapshot> {
    let mut out = Vec::with_capacity(existing.len() + new.len());
    let (mut old, mut new) = (existing.into_iter().peekable(), new.into_iter().peekable());
    loop {
        match (old.peek(), new.peek()) {
            (Some(o), Some(n)) if o.start < n.start => out.extend(old.next()),
            (Some(o), Some(n)) if o.start == n.start => {
                old.next();
                out.extend(new.next());
            }
            (_, Some(_)) => out.extend(new.next()),
            (Some(_), None) => out.extend(old.next()),
            (None, None) => return out,
        }
    }
}

/// The listing of a live program, rebuilt after an edit: blocks share their
/// bytes, and only the edited ranges are re-read from the program.
#[derive(Clone)]
struct ListingEditor {
    live: Arc<dyn crate::program_edit::EditableProgram>,
    base: Arc<Mutex<ImportedProgram>>,
    instructions: Arc<Mutex<Vec<crate::code_unit_listing::InstructionSnapshot>>>,
    listing: ListingHandle,
    listing_id: ProviderId,
    events: UiEventQueue,
    /// A background edit is running (the edit actions wait for it).
    busy: Arc<std::sync::atomic::AtomicBool>,
    /// The Decompiler window, told when an edit changed the program.
    decompiler: Option<crate::decompiler_window::DecompilerHandle>,
    /// What each other window over the program does when an edit changed it (re-read its snapshot).
    windows: Vec<Arc<dyn Fn() + Send + Sync>>,
}

/// Ids for background edits (`UiEvent::TaskProgress`/`TaskDone`).
pub(crate) static NEXT_TASK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl ListingEditor {
    fn new(
        p: &ImportedProgram,
        live: Arc<dyn crate::program_edit::EditableProgram>,
        listing: ListingHandle,
        listing_id: ProviderId,
        events: &UiEventQueue,
    ) -> Self {
        Self {
            live,
            base: Arc::new(Mutex::new(ImportedProgram { instructions: Vec::new(), live: None, ..p.clone() })),
            instructions: Arc::new(Mutex::new(p.instructions.clone())),
            listing,
            listing_id,
            events: events.clone(),
            busy: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            decompiler: None,
            windows: Vec::new(),
        }
    }

    fn is_busy(&self) -> bool {
        self.busy.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Runs `work` as a background Task (Java `executeBackgroundCommand`;
    /// spec §3 rule 2): TaskProgress, then TaskDone (with a panic's
    /// message); the edit actions are disabled meanwhile. No-op while busy.
    fn run_task(&self, message: &str, work: impl FnOnce(&ListingEditor) + Send + 'static) {
        if self.busy.swap(true, std::sync::atomic::Ordering::AcqRel) {
            return;
        }
        let task = NEXT_TASK.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.events.post(UiEvent::TaskProgress { task, message: message.into(), progress: 0, maximum: 0 });
        self.events.post(UiEvent::ActionsChanged);
        let ed = self.clone();
        std::thread::spawn(move || {
            let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&ed)));
            let error = run.err().map(|p| {
                p.downcast_ref::<&str>()
                    .map(|m| (*m).to_owned())
                    .or_else(|| p.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "the task panicked".into())
            });
            ed.busy.store(false, std::sync::atomic::Ordering::Release);
            ed.events.post(UiEvent::TaskDone { task, cancelled: false, error });
            ed.events.post(UiEvent::ActionsChanged);
        });
    }

    /// The cursor's address and the selection as address ranges.
    fn location(&self) -> (Option<u64>, Vec<(u64, u64)>) {
        let c = lock(&self.listing);
        let m = c.model();
        let cursor = c.cursor().and_then(|cur| m.address_of(cur.index));
        let ranges = c.selection().ranges().iter().filter_map(|&(lo, hi)| Some((m.address_of(lo)?, m.address_of(hi)?))).collect();
        (cursor, ranges)
    }

    /// Drops the snapshot's units intersecting `cleared`, re-reads `added`
    /// from the program, and swaps the listing model.
    fn refresh(&self, cleared: &[(u64, u64)], added: &[(u64, u64)]) {
        self.refresh_with(cleared, added, &[]);
    }

    /// [`Self::refresh`], plus `renamed` addresses whose symbol name changed.
    /// Dynamic labels are re-asked for every address the edit can rename:
    /// the reference targets of the removed and added units, those units'
    /// own starts, and existing dynamic labels inside the edited ranges. Units
    /// whose operands show a changed name are re-read, one pointer hop deep
    /// (CodeUnitFormat follows pointers: `[->name]`).
    fn refresh_with(&self, cleared: &[(u64, u64)], added: &[(u64, u64)], renamed: &[u64]) {
        let within = |a: u64, ranges: &[(u64, u64)]| ranges.iter().any(|&(lo, hi)| lo <= a && a <= hi);
        let mut new: Vec<_> = added.iter().flat_map(|&(lo, hi)| self.live.instructions_in(lo, hi)).collect();
        new.sort_by_key(|i| i.start);
        let mut affected: Vec<u64> = new.iter().flat_map(|i| i.references.iter().map(|r| r.to).chain([i.start])).collect();
        {
            // retain without taking: a panic here leaves the snapshot intact
            let mut current = self.instructions.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut kept = Vec::with_capacity(current.len());
            for i in current.iter() {
                let gone = cleared.iter().any(|&(lo, hi)| i.start <= hi && lo < i.start + u64::from(i.len.max(1)))
                    || new.binary_search_by_key(&i.start, |n| n.start).is_ok();
                if gone {
                    affected.extend(i.references.iter().map(|r| r.to).chain([i.start]));
                } else {
                    kept.push(i.clone());
                }
            }
            *current = merge_instructions(kept, new);
        }
        let old_labels: Vec<crate::code_unit_listing::LabelSnapshot> = {
            let base = self.base.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            base.dynamic_labels.clone()
        };
        affected.extend(old_labels.iter().map(|l| l.address).filter(|&a| within(a, cleared) || within(a, added)));
        affected.sort_unstable();
        affected.dedup();
        let relabeled = self.live.dynamic_labels_at(&affected);
        // names that changed (appeared, vanished, renamed)
        let name_at = |labels: &[crate::code_unit_listing::LabelSnapshot], a: u64| labels.iter().find(|l| l.address == a).map(|l| l.name.clone());
        let mut changed: Vec<u64> = affected.iter().copied().filter(|&a| name_at(&old_labels, a) != name_at(&relabeled, a)).collect();
        changed.extend_from_slice(renamed);
        // the units showing those names re-read, one pointer hop deep
        let mut referrers: Vec<u64> = changed.iter().flat_map(|&a| self.live.references_to(a)).collect();
        referrers.sort_unstable();
        referrers.dedup();
        let mut hop: Vec<u64> = referrers.iter().flat_map(|&a| self.live.references_to(a)).collect();
        referrers.append(&mut hop);
        referrers.sort_unstable();
        referrers.dedup();
        if !referrers.is_empty() {
            let mut reread: Vec<_> = referrers.iter().flat_map(|&a| self.live.instructions_in(a, a)).collect();
            reread.sort_by_key(|i| i.start);
            reread.dedup_by_key(|i| i.start);
            let mut current = self.instructions.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let kept: Vec<_> = current.iter().filter(|i| reread.binary_search_by_key(&i.start, |n| n.start).is_err()).cloned().collect();
            *current = merge_instructions(kept, reread);
        }
        let merged = self.instructions.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        let rebuilt = {
            let mut base = self.base.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            base.dynamic_labels.retain(|l| affected.binary_search(&l.address).is_err());
            base.dynamic_labels.extend(relabeled);
            code_unit_listing(&base, merged)
        };
        lock(&self.listing).replace_model(Box::new(rebuilt));
        self.events.post(UiEvent::ViewChanged(self.listing_id.0));
        self.events.post(UiEvent::ActionsChanged);
        // every window over the program re-reads it (spec section 3 rule 3)
        if let Some(decompiler) = &self.decompiler {
            decompiler.domain_changed();
        }
        for refresh in &self.windows {
            refresh();
        }
    }
}

impl ListingEditor {
    /// Java `RenameLabelCmd` (USER_DEFINED): renames symbol `id` in the
    /// program, then the listing row and every window over the program; the
    /// cursor stays on the label.
    fn rename_label(&self, id: i64, name: &str) -> Result<(), String> {
        // the dialog may outlive the D pressed right after L
        if self.is_busy() {
            return Err("Disassembly in progress; try again when it finishes".into());
        }
        let crate::program_edit::Renamed { address, source } = self.live.rename_symbol(id, name)?;
        {
            let mut base = self.base.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(s) = base.symbols.iter_mut().find(|s| s.id == id) {
                s.name = name.to_owned();
                s.source = source.clone();
            }
        }
        // units whose operands show the name re-read it (CodeUnitFormat)
        self.refresh_with(&[], &[], &[address]);
        // labels re-sort by name: find the renamed row again
        let mut c = lock(&self.listing);
        if let Some(index) = c.cursor().map(|cur| cur.index) {
            let address = c.model().address_of(index);
            let (mut row, count) = (index, c.model().index_count());
            while row > 0 && c.model().address_of(row - 1) == address {
                row -= 1;
            }
            while row < count && c.model().address_of(row) == address {
                if c.model().label_at(row).map(|l| l.0) == Some(id) {
                    c.set_cursor_row(row);
                    break;
                }
                row += 1;
            }
        }
        Ok(())
    }
}

/// A toggle of the Symbol Tree's toolbar (Java `NavigateOnIncomingAction`, `NavigateOnOutgoingActon`):
/// its state is the flag the model reads.
struct NavigateToggle {
    state: DockingAction,
    flag: Arc<std::sync::atomic::AtomicBool>,
}

impl DockingActionIf for NavigateToggle {
    fn state(&self) -> &DockingAction {
        &self.state
    }
    fn state_mut(&mut self) -> &mut DockingAction {
        &mut self.state
    }
    fn as_toggle(&self) -> Option<&dyn ToggleDockingActionIf> {
        Some(self)
    }
    fn action_performed(&mut self, _context: &dyn ActionContext) {
        let on = !self.is_selected();
        self.set_selected(on);
    }
}

impl ToggleDockingActionIf for NavigateToggle {
    fn is_selected(&self) -> bool {
        self.flag.load(std::sync::atomic::Ordering::Relaxed)
    }
    fn set_selected(&mut self, v: bool) {
        if self.flag.swap(v, std::sync::atomic::Ordering::Relaxed) != v {
            self.state.record_change(ghidra_rs::docking::action::ActionChange::Selected);
        }
    }
}

/// The `Navigate on Incoming/Outgoing` toggles saved with the tool (Java `SymbolTreePlugin.writeConfigState`).
struct SymbolTreeConfig {
    navigation: Navigation,
    events: UiEventQueue,
}

impl ConfigState for SymbolTreeConfig {
    fn write_config_state(&self, state: &mut ghidra_rs::framework::options::SaveState) {
        use std::sync::atomic::Ordering::Relaxed;
        state.put_boolean("NAVIGATE_INCOMING", self.navigation.incoming.load(Relaxed));
        state.put_boolean("NAVIGATE_OUTGOING", self.navigation.outgoing.load(Relaxed));
    }
    fn read_config_state(&mut self, state: &ghidra_rs::framework::options::SaveState) {
        use std::sync::atomic::Ordering::Relaxed;
        self.navigation.incoming.store(state.get_boolean("NAVIGATE_INCOMING", false), Relaxed);
        self.navigation.outgoing.store(state.get_boolean("NAVIGATE_OUTGOING", true), Relaxed);
        self.events.post(UiEvent::ActionsChanged); // the toggles show their state
    }
}

/// The Symbol Tree window (Java `SymbolTreePlugin`): a tree provider on the left over the symbols of
/// `live` (the empty `No Symbol Tree` without one), the `Navigate on Incoming/Outgoing` toggles on its
/// toolbar, and a follower that selects the node of the current location when `Navigate on Incoming`
/// is on. Returns the model and its provider.
fn add_symbol_tree(s: &mut UiSession, live: Option<&crate::program_import::LiveProgram>) -> (SymbolTreeHandle, ProviderId) {
    let tree = SymbolTreeHandle::new(SymbolTree::new(live));
    let navigation = tree.navigation();
    let mut state = ComponentProviderState::new("Symbol Tree", OWNER, ProviderViewKind::Tree);
    state.set_default_position(WindowPosition::Left);
    state.set_icon(Some(IconId::new("icon.plugin.symboltree.provider")));
    state.set_window_menu_group(Some("Symbol Tree".to_owned()));
    let id = s.add_provider(Box::new(DemoProvider(state)), Some(ViewModelBox::Tree(Box::new(tree.clone()))), true);
    for (name, icon, flag, description) in [
        ("Navigate on Incoming", "icon.navigate.in", navigation.incoming.clone(), "Select the matching tree symbol on program location changes"),
        ("Navigate on Outgoing", "icon.navigate.out", navigation.outgoing.clone(), "Navigate to the location in the program as the selected tree symbol changes"),
    ] {
        let mut action = NavigateToggle { state: DockingAction::new(name, "SymbolTreePlugin"), flag };
        action.state.set_tool_bar_data(Some(ToolBarData::new(IconId::new(icon), None, None)));
        action.state.set_description(description);
        s.tool_mut().add_local_action(id, Box::new(action));
    }
    let events = s.events().clone();
    s.add_config_state("SymbolTreePlugin", Box::new(SymbolTreeConfig { navigation: navigation.clone(), events }));
    let follower = tree.clone();
    s.set_node_follower(
        id,
        Box::new(move |address| {
            if !navigation.incoming.load(std::sync::atomic::Ordering::Relaxed) {
                return None;
            }
            follower.node_for_address(address).map(|node| node.0)
        }),
    );
    (tree, id)
}

/// Java `LabelMgrPlugin` "Edit Label" (`L`, popup "Edit Label..."): the
/// label under the cursor in Java's `AddEditDialog`.
fn add_edit_label_action(tool: &mut DockingTool, editor: &ListingEditor) {
    let (ed, enabled) = (editor.clone(), editor.clone());
    let mut a = ClosureAction::new("Edit Label", "LabelMgrPlugin", move |_| {
        let label = {
            let c = lock(&ed.listing);
            let Some(row) = c.cursor().map(|cur| cur.index) else { return };
            // AddEditDialog titles the label's own address (an offcut label's
            // differs from its row's code unit), formatted like the row's
            let width = c.model().address_text(row).len();
            c.model().label_at(row).map(|(id, name, address)| (id, name, format!("{address:0width$x}")))
        };
        let Some((id, name, address)) = label else { return };
        let renamer = ed.clone();
        ed.events.open_dialog(Box::new(crate::edit_label_dialog::EditLabelDialog::new(
            address,
            name,
            Box::new(move |new| renamer.rename_label(id, new)),
        )));
    });
    a.state_mut().enabled_when(Box::new(move |context| {
        context.component_provider() == Some(enabled.listing_id) && !enabled.is_busy() && {
            let c = lock(&enabled.listing);
            c.cursor().and_then(|cur| c.model().label_at(cur.index)).is_some_and(|(id, _, _)| id != 0)
        }
    }));
    a.state_mut().set_popup_menu_data(MenuData::full(&["Edit Label..."], None, Some("Label"), None, None).ok());
    a.state_mut().set_key_binding_data(Some(KeyBindingData::new(KeyStroke::new(vk::L, 0))));
    tool.add_action(Box::new(a));
}

/// Java `DisassemblerPlugin` "Disassemble" (`D`, listing popup): disassembles
/// from the selection, else the cursor, following flows.
fn add_disassemble_action(tool: &mut DockingTool, editor: &ListingEditor) {
    let (ed, enabled) = (editor.clone(), editor.clone());
    let mut a = ClosureAction::new("Disassemble", "DisassemblerPlugin", move |_| {
        let (cursor, ranges) = ed.location();
        let Some(start) = cursor.or_else(|| ranges.first().map(|r| r.0)) else { return };
        if ranges.is_empty() {
            // DisassemblerPlugin.disassembleCallback
            let initialized = ed
                .base
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .blocks
                .iter()
                .any(|b| start >= b.start && b.byte(start - b.start).is_some());
            if !initialized {
                ed.events.post(UiEvent::Status("Can't disassemble uninitialized memory!".into()));
                return;
            }
        }
        ed.run_task("Disassembling...", move |ed| {
            let done = ed.live.disassemble(start, &ranges);
            if done.ranges.is_empty() {
                ed.events.post(UiEvent::Status(done.status.unwrap_or_else(|| "Disassembly failed".into())));
                return;
            }
            if let Some(msg) = done.status {
                ed.events.post(UiEvent::Status(msg));
            }
            ed.refresh(&[], &done.ranges);
        });
    });
    // DisassemblerPlugin.checkDisassemblyEnabled: a selection, or a cursor not
    // inside an instruction
    a.state_mut().enabled_when(Box::new(move |context| {
        if context.component_provider() != Some(enabled.listing_id) || enabled.is_busy() {
            return false;
        }
        let (cursor, ranges) = enabled.location();
        if !ranges.is_empty() {
            return true;
        }
        cursor.is_some_and(|cursor| !enabled.live.instruction_containing(cursor))
    }));
    a.state_mut().set_popup_menu_data(MenuData::full(&["Disassemble"], None, Some("Disassembly"), None, None).ok());
    a.state_mut().set_key_binding_data(Some(KeyBindingData::new(KeyStroke::new(vk::D, 0))));
    tool.add_action(Box::new(a));
}

/// Java `ClearPlugin` "Clear Code Bytes" (`C`): clears the code unit at the
/// cursor, or every code unit intersecting the selection.
fn add_clear_code_bytes_action(tool: &mut DockingTool, editor: &ListingEditor) {
    let (ed, enabled) = (editor.clone(), editor.clone());
    let mut a = ClosureAction::new("Clear Code Bytes", "ClearPlugin", move |_| {
        let (cursor, mut ranges) = ed.location();
        if ranges.is_empty() {
            let Some(cursor) = cursor else { return };
            ranges.push((cursor, cursor));
        }
        // Java ClearPlugin executes ClearCmd in the background too
        ed.run_task("Clearing...", move |ed| {
            let cleared = ed.live.clear_code(&ranges);
            if !cleared.is_empty() {
                ed.refresh(&cleared, &[]);
            }
        });
    });
    a.state_mut().enabled_when(Box::new(move |context| {
        context.component_provider() == Some(enabled.listing_id) && !enabled.is_busy() && {
            let (cursor, ranges) = enabled.location();
            cursor.is_some() || !ranges.is_empty()
        }
    }));
    a.state_mut().set_menu_bar_data(MenuData::full(&["&Edit", "Clear Code Bytes"], None, Some("Clear Code Bytes"), None, Some("1")).ok());
    a.state_mut().set_popup_menu_data(MenuData::full(&["Clear", "Clear Code Bytes"], None, Some("Clear Code Bytes"), None, Some("1")).ok());
    a.state_mut().set_key_binding_data(Some(KeyBindingData::new(KeyStroke::new(vk::C, 0))));
    tool.add_action(Box::new(a));
}

/// Go To (`G`) and Previous/Next Location (Alt-Left/Alt-Right) over the
/// listing (Java `GoToAddressLabelPlugin`, `NavigationHistoryPlugin`).
fn add_navigation_actions(
    tool: &mut DockingTool,
    events: &UiEventQueue,
    listing: ListingHandle,
    listing_id: ProviderId,
    config: &mut Vec<(String, Box<dyn ConfigState>)>,
) -> SharedGoToDialog {
    tool.set_menu_group(&["&Navigation"], Some("2"), None);
    // GoToService.goToQuery for the listing: addresses only until symbols land
    // (a label finds nothing, as Ghidra reports for an unknown label).
    let (ev, h) = (events.clone(), listing.clone());
    let dialog = SharedGoToDialog(Arc::new(Mutex::new(GoToAddressLabelDialog::new(Box::new(move |q: &QueryData| {
        let Ok(address) = parse_address(&q.query) else { return Ok(false) };
        if lock(&h).goto_address(address).is_err() {
            return Ok(false);
        }
        ev.post(UiEvent::ViewChanged(listing_id.0));
        ev.post(UiEvent::ActionsChanged);
        Ok(true)
    })))));
    config.push(("GoToAddressLabelPlugin".to_owned(), Box::new(dialog.clone())));
    let shared_dialog = dialog.clone();
    let ev = events.clone();
    let mut go_to = ClosureAction::new("Go To Address/Label", OWNER, move |_| {
        ev.open_dialog(Box::new(dialog.clone()));
    });
    go_to.state_mut().set_menu_bar_data(MenuData::new(&["&Navigation", "&Go To..."]).ok());
    go_to.state_mut().set_key_binding_data(Some(KeyBindingData::new(KeyStroke::new(vk::G, 0))));
    tool.add_action(Box::new(go_to));

    for (name, key, icon, sub_group, forward) in [
        ("Previous Location", vk::LEFT, "icon.plugin.navigation.location.previous", "1", false),
        ("Next Location", vk::RIGHT, "icon.plugin.navigation.location.next", "2", true),
    ] {
        let (ev, h, enabled) = (events.clone(), listing.clone(), listing.clone());
        let mut a = ClosureAction::new(name, OWNER, move |_| {
            let moved = {
                let mut c = lock(&h);
                if forward { c.forward() } else { c.back() }
            };
            if moved {
                ev.post(UiEvent::ViewChanged(listing_id.0));
                ev.post(UiEvent::ActionsChanged);
            }
        });
        a.state_mut().enabled_when(Box::new(move |_| {
            let c = lock(&enabled);
            if forward { c.can_go_forward() } else { c.can_go_back() }
        }));
        a.state_mut().set_tool_bar_data(Some(ToolBarData::new(IconId::new(icon), Some("Navigation"), Some(sub_group))));
        a.state_mut().set_key_binding_data(Some(KeyBindingData::new(KeyStroke::new(key, ALT_DOWN_MASK))));
        tool.add_action(Box::new(a));
    }
    shared_dialog
}

/// `SymbolTreePlugin.OPTIONS_CATEGORY` and `OPTION_NAME_GROUP_THRESHOLD`.
const SYMBOL_TREE_OPTIONS: &str = crate::symbol_tree::OPTIONS_CATEGORY;

/// `SymbolTreePlugin.initializeOptions`: the "Symbol Tree" options category with "Group Threshold" (200 by
/// default), whose changes regroup the tree (`optionsChanged` then `rebuildTree`). The listener is held by the
/// caller, as options keep listeners weakly.
fn register_symbol_tree_options(tree: &SymbolTreeHandle, events: &UiEventQueue, provider: ProviderId) -> (Arc<ToolOptions>, SharedOptionsListener) {
    let options = Arc::new(ToolOptions::new(SYMBOL_TREE_OPTIONS));
    let _ = options.register_option(
        crate::symbol_tree::OPTION_GROUP_THRESHOLD,
        Some(OptionValue::Int(crate::symbol_tree::DEFAULT_GROUP_THRESHOLD as i32)),
        None,
        "The max number of children before nodes are organized by name",
    );
    let listener: SharedOptionsListener = Arc::new(Mutex::new(GroupThresholdListener { tree: tree.clone(), events: events.clone(), provider }));
    options.add_options_change_listener(&listener);
    (options, listener)
}

/// `SymbolTreePlugin.SymbolTreeOptionsListener`.
struct GroupThresholdListener {
    tree: SymbolTreeHandle,
    events: UiEventQueue,
    provider: ProviderId,
}

impl OptionsChangeListener for GroupThresholdListener {
    fn options_changed(
        &mut self,
        _options: &dyn ghidra_rs::framework::seam_stubs::ToolOptions,
        option_name: &str,
        _old_value: Option<&dyn std::any::Any>,
        new_value: Option<&dyn std::any::Any>,
    ) -> Result<(), Box<dyn ghidra_rs::framework::seam_stubs::OptionsVetoException>> {
        if option_name == crate::symbol_tree::OPTION_GROUP_THRESHOLD {
            if let Some(OptionValue::Int(n)) = new_value.and_then(|v| v.downcast_ref::<OptionValue>()) {
                self.tree.set_group_threshold((*n).max(0) as usize);
                self.events.post(UiEvent::ViewChanged(self.provider.0));
            }
        }
        Ok(())
    }
}

/// Java `GhidraOptions.OPTION_MAX_GO_TO_ENTRIES`.
const MAX_GOTO_ENTRIES: &str = "Max Goto Entries";

/// The tool's "Tool" options (Java `ToolConstants.TOOL_OPTIONS`) and
/// `Edit > Tool Options` (Java `PluginTool.addOptionsAction`).
fn add_tool_options(
    tool: &mut DockingTool,
    events: &UiEventQueue,
    go_to: SharedGoToDialog,
    config: &mut Vec<(String, Box<dyn ConfigState>)>,
    symbol_tree_options: (Arc<ToolOptions>, SharedOptionsListener),
) {
    let options = Arc::new(ToolOptions::new("Tool"));
    let (symbol_tree_options, symbol_tree_listener) = symbol_tree_options;
    config.push(("SYMBOL_TREE_OPTIONS".to_owned(), Box::new(ToolOptionsState { options: symbol_tree_options.clone(), _listener: Some(symbol_tree_listener) })));
    // GoToAddressLabelPlugin.initOptions
    let _ = options.register_option(
        MAX_GOTO_ENTRIES,
        Some(OptionValue::Int(crate::go_to_dialog::DEFAULT_MAX_GOTO_ENTRIES as i32)),
        None,
        "Max number of entries remembered in the go to list.",
    );
    let listener: SharedOptionsListener = Arc::new(Mutex::new(MaxGotoListener(go_to)));
    options.add_options_change_listener(&listener);
    config.push(("OPTIONS".to_owned(), Box::new(ToolOptionsState { options: options.clone(), _listener: Some(listener) })));
    // Key Bindings (DockingToolConstants.KEY_BINDINGS): the tool keeps the
    // options in sync with its actions; the dialog edits them as a table.
    let key_bindings = tool.key_binding_options().clone();
    key_bindings.register_options_editor("", crate::options_dialog::KEY_BINDINGS_EDITOR);
    config.push(("KEY_BINDINGS".to_owned(), Box::new(ToolOptionsState { options: key_bindings.clone(), _listener: None })));

    let (ev, tool_name) = (events.clone(), tool.name().to_owned());
    let mut edit = ClosureAction::new("Edit Options", OWNER, move |_| {
        ev.open_dialog(Box::new(OptionsDialog(OptionsDialogState::shared(&tool_name, vec![key_bindings.clone(), options.clone(), symbol_tree_options.clone()]))));
    });
    edit.state_mut().set_menu_bar_data(MenuData::full(&["&Edit", "&Tool Options"], None, Some("AOptions"), None, Some("AOptions")).ok());
    tool.add_action(Box::new(edit));
}

/// GoToAddressLabelPlugin.optionsChanged: the history follows Max Goto Entries.
struct MaxGotoListener(SharedGoToDialog);

impl OptionsChangeListener for MaxGotoListener {
    fn options_changed(
        &mut self,
        _options: &dyn ghidra_rs::framework::seam_stubs::ToolOptions,
        option_name: &str,
        _old_value: Option<&dyn std::any::Any>,
        new_value: Option<&dyn std::any::Any>,
    ) -> Result<(), Box<dyn ghidra_rs::framework::seam_stubs::OptionsVetoException>> {
        if option_name == MAX_GOTO_ENTRIES {
            if let Some(OptionValue::Int(n)) = new_value.and_then(|v| v.downcast_ref::<OptionValue>()) {
                if *n <= 0 {
                    // Java: OptionsVetoException("Search limit must be greater than 0")
                    return Err(Box::new(SearchLimitVeto));
                }
                self.0 .0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).set_max_entries(*n as usize);
            }
        }
        Ok(())
    }
}

/// "Search limit must be greater than 0".
struct SearchLimitVeto;
impl ghidra_rs::framework::seam_stubs::OptionsVetoException for SearchLimitVeto {}

/// The options saved with the tool config; also keeps their listener alive
/// (ToolOptions holds listeners weakly, as Java's WeakSet).
struct ToolOptionsState {
    options: Arc<ToolOptions>,
    _listener: Option<SharedOptionsListener>,
}

impl ConfigState for ToolOptionsState {
    fn phase(&self) -> u8 {
        0
    }
    fn write_config_state(&self, state: &mut ghidra_rs::framework::options::SaveState) {
        state.put_xml_element(&self.options.get_name(), self.options.get_xml_root(false));
    }
    fn read_config_state(&mut self, state: &ghidra_rs::framework::options::SaveState) {
        let Some(e) = state.get_xml_element(&self.options.get_name()) else { return };
        let saved = ToolOptions::from_xml(e);
        // Every saved value, cleared ones and ones whose owner registers later
        // included (Java rebuilds the options from XML); listeners see each.
        for name in saved.get_option_names() {
            let Ok(value) = saved.get_object(&name, None) else { continue };
            let is_trigger = matches!(value, Some(OptionValue::ActionTrigger(_)))
                || saved.find_option(&name).is_some_and(|o| o.option_type() == ghidra_rs::framework::options::option_type::OptionType::ActionTrigger);
            let _ = if is_trigger {
                let trigger = match value {
                    Some(OptionValue::ActionTrigger(t)) => Some(t),
                    _ => None,
                };
                self.options.set_action_trigger(&name, trigger)
            } else {
                self.options.put_object(&name, value)
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghidra_rs::docking::action::DispatchResult;
    use crate::listing::CursorPos;
    use ghidra_rs::util::awt::key_stroke::{vk, CTRL_DOWN_MASK};
    use ghidra_rs::util::awt::KeyStroke;

    #[test]
    fn demo_has_one_provider_per_fixed_view_kind() {
        let s = build_demo_session();
        let kinds: Vec<_> = s
            .tool()
            .provider_ids()
            .map(|id| s.tool().provider(id).unwrap().state().view_kind().clone())
            .collect();
        for k in [ProviderViewKind::Table, ProviderViewKind::Tree, ProviderViewKind::Text, ProviderViewKind::Form] {
            assert!(kinds.contains(&k), "{k:?}");
        }
        for id in s.tool().provider_ids() {
            assert!(s.model(id).is_some(), "provider {id:?} has a model");
        }
    }


    fn listing(s: &UiSession) -> (ProviderId, crate::listing_controller::ListingHandle) {
        let id = s.tool().find_provider("Demo", "Listing").unwrap();
        match s.model(id) {
            Some(ViewModelBox::Listing(h)) => (id, h.clone()),
            _ => panic!("listing model"),
        }
    }

    fn take_dialog(s: &UiSession) -> u64 {
        s.events()
            .drain()
            .into_iter()
            .find_map(|e| match e {
                UiEvent::Dialog(id) => Some(id),
                _ => None,
            })
            .expect("a dialog")
    }

    #[test]
    fn a_session_for_an_imported_program_shows_its_memory_and_blocks() {
        let program = ImportedProgram {
            name: "ls".into(),
            language: "x86:LE:64:default".into(),
            address_bits: 64,
            blocks: vec![MemoryBlockSnapshot::initialized(0x10_0000, vec![0x7f, 0x45]), MemoryBlockSnapshot::uninitialized(0x12_0000, 3)],
            block_names: vec!["segment_1".into(), ".bss".into()],
            block_starts: vec![0x10_0000, 0x12_0000],
            symbols: vec![
                crate::program_import::ImportedSymbol { name: "_start".into(), address: 0x10_0001, kind: "Label".into(), source: "Imported".into(), primary: true, id: 0 },
                crate::program_import::ImportedSymbol { name: "free".into(), address: 0x12_0002, kind: "Label".into(), source: "Imported".into(), primary: true, id: 0 },
            ],
            block_headers: vec![crate::code_unit_listing::BlockHeader {
                start: 0x10_0000,
                name: "segment_1".into(),
                comment: String::new(),
                space: "ram".into(),
            }],
            instructions: vec![],
            dynamic_labels: vec![],
            live: None,
            analysis_tasks: Vec::new(),
            analysis_task_millis: Vec::new(),
        };
        let s = build_session_for(Some(&program));
        let (_, h) = listing(&s);
        let frame = {
            let mut c = lock(&h);
            c.set_viewport(1000);
            c.frame()
        };
        assert_eq!(frame.rows.len(), 11, "4 header rows + 5 bytes + 2 label rows");
        assert_eq!(frame.rows[1].row.runs[0].text, "// segment_1", "block header first");
        assert_eq!(frame.rows[4].row.runs[0].text, "0000000000100000");
        assert_eq!(frame.rows[5].row.runs[0].text, "_start", "label row above its address");
        assert_eq!(frame.rows[6].row.runs[0].text, "0000000000100001");
        let tree = s.tool().find_provider("Demo", "Program Tree").unwrap();
        let Some(ViewModelBox::Tree(t)) = s.model(tree) else { panic!("tree") };
        let root = t.root();
        assert_eq!(t.label(root), "ls");
        assert_eq!((0..t.child_count(root)).map(|i| t.label(t.child(root, i))).collect::<Vec<_>>(), vec!["segment_1", ".bss"]);
        let symbols = s.tool().find_provider("Demo", "Symbol Table").unwrap();
        let Some(ViewModelBox::Table(sym)) = s.model(symbols) else { panic!("table") };
        assert_eq!((0..sym.column_count()).map(|c| sym.column_name(c)).collect::<Vec<_>>(), vec!["Name", "Location", "Type", "Namespace", "Source", "Ref Count", "Offcut Ref Count"]);
        assert_eq!(sym.row_count(), 2);
        assert_eq!(sym.cell(1, 0), CellValue::Text("free".into()));
        assert_eq!(sym.location(1, 0), Some(0x12_0002));
        let dec = s.tool().find_provider("Demo", "Decompiler").unwrap();
        let Some(ViewModelBox::Text(text)) = s.model(dec) else { panic!("text") };
        assert!(text.line_count() > 0);
        assert!(!(0..text.line_count()).any(|i| text.line(i).iter().any(|r| r.text.contains("main"))));
    }

    #[test]
    fn previous_location_precedes_next_on_the_toolbar() {
        let s = build_demo_session();
        let ctx = ghidra_rs::docking::DefaultActionContext::new();
        let tips: Vec<String> = crate::menus::tool_bar(s.tool(), &ctx)
            .into_iter()
            .filter_map(|e| match e {
                crate::menus::ToolBarEntry::Button { tooltip, .. } => Some(tooltip),
                _ => None,
            })
            .filter(|t| t.ends_with("Location"))
            .collect();
        assert_eq!(tips, vec!["Previous Location", "Next Location"]);
    }

    fn edit_options_dialog(s: &mut UiSession) -> u64 {
        let action = s
            .tool()
            .actions()
            .global_actions()
            .find(|&id| s.tool().actions().get(id).is_some_and(|a| a.state().name() == "Edit Options"))
            .expect("Edit Options action");
        let ctx = ghidra_rs::docking::DefaultActionContext::new();
        s.tool_mut().actions_mut().get_mut(action).unwrap().action_performed(&ctx);
        take_dialog(s)
    }

    /// Selects the top-level options node `label` in the open options dialog.
    fn select_options(s: &mut UiSession, d: u64, label: &str) {
        let tree = s.dialog_pane_ids(d).unwrap().tree;
        let Some(ViewModelBox::Tree(t)) = s.model_mut(tree) else { panic!("tree") };
        let root = t.root();
        let n = (0..t.child_count(root)).map(|i| t.child(root, i)).find(|&n| t.label(n) == label).expect(label);
        t.select(n);
    }

    fn set_max_goto_entries(s: &mut UiSession, n: &str) {
        let d = edit_options_dialog(s);
        select_options(s, d, "Tool");
        let form = s.dialog_pane_ids(d).unwrap().form;
        let Some(ViewModelBox::Form(f)) = s.model_mut(form) else { panic!("form") };
        let key = f.fields().into_iter().find(|f| f.label == "Max Goto Entries").expect("field").key;
        f.set(&key, n).unwrap();
        assert_eq!(s.events().dialog_ok(d, "", &[]).unwrap(), crate::dialogs::DialogReply::Close);
        s.release_dialog(d);
    }

    #[test]
    fn edit_options_lives_in_the_edit_menu_and_shows_tool_options() {
        let mut s = build_demo_session();
        let action = s.tool().actions().global_actions().find(|&id| s.tool().actions().get(id).is_some_and(|a| a.state().name() == "Edit Options")).unwrap();
        let md = s.tool().actions().get(action).unwrap().state().menu_bar_data().unwrap().clone();
        assert_eq!(md.menu_path(), &["&Edit".to_string(), "Tool Options".to_string()]);
        let d = edit_options_dialog(&mut s);
        assert_eq!(s.events().dialog_spec(d).unwrap().title, "Options for Ghidra-rs");
        select_options(&mut s, d, "Tool");
        let form = s.dialog_pane_ids(d).unwrap().form;
        let Some(ViewModelBox::Form(f)) = s.model(form) else { panic!("form") };
        let goto = f.fields().into_iter().find(|f| f.label == "Max Goto Entries").expect("Max Goto Entries");
        assert_eq!(goto.value, "10");
        assert!(!goto.tooltip.is_empty());
    }

    #[test]
    fn a_restored_max_goto_entries_applies_before_the_go_to_history_loads() {
        let dir = std::env::temp_dir().join(format!("ghidra-ui-model-order-{}", std::process::id()));
        let path = dir.join("tool.xml");
        let mut s = build_demo_session();
        let (id, _) = listing(&s);
        set_max_goto_entries(&mut s, "25");
        for i in 0..20 {
            s.tool_mut().dispatch_key(KeyStroke::new(vk::G, 0), Some(id));
            let d = take_dialog(&s);
            s.events().dialog_ok(d, &format!("{:x}", 0x401000 + i % 12), &[]).unwrap();
            if i >= 12 {
                continue;
            }
        }
        s.save_tool_config(&path).unwrap();
        let before = {
            s.tool_mut().dispatch_key(KeyStroke::new(vk::G, 0), Some(id));
            let d = take_dialog(&s);
            s.events().dialog_spec(d).unwrap().combo.unwrap().items.len()
        };
        let mut s2 = build_demo_session();
        s2.load_tool_config(&path).unwrap();
        s2.tool_mut().dispatch_key(KeyStroke::new(vk::G, 0), Some(id));
        let d = take_dialog(&s2);
        assert_eq!(s2.events().dialog_spec(d).unwrap().combo.unwrap().items.len(), before);
        assert!(before > 10, "{before}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn max_goto_entries_must_be_positive() {
        let mut s = build_demo_session();
        let (id, _) = listing(&s);
        s.tool_mut().dispatch_key(KeyStroke::new(vk::G, 0), Some(id));
        let d = take_dialog(&s);
        s.events().dialog_ok(d, "401000", &[]).unwrap();
        let opts = edit_options_dialog(&mut s);
        select_options(&mut s, opts, "Tool");
        let form = s.dialog_pane_ids(opts).unwrap().form;
        let Some(ViewModelBox::Form(f)) = s.model_mut(form) else { panic!("form") };
        let key = f.fields().into_iter().find(|f| f.label == "Max Goto Entries").unwrap().key;
        f.set(&key, "0").unwrap();
        match s.events().dialog_ok(opts, "", &[]).unwrap() {
            crate::dialogs::DialogReply::Stay(spec) => assert!(spec.status.to_lowercase().contains("veto"), "{}", spec.status),
            other => panic!("{other:?}"),
        }
        s.events().dialog_cancel(opts).unwrap();
        s.tool_mut().dispatch_key(KeyStroke::new(vk::G, 0), Some(id));
        let again = take_dialog(&s);
        assert_eq!(s.events().dialog_spec(again).unwrap().combo.unwrap().items, vec!["401000"]);
    }

    fn rebind_go_to(s: &mut UiSession, key: &str) {
        let d = edit_options_dialog(s);
        select_options(s, d, "Key Bindings");
        assert_eq!(s.events().dialog_spec(d).unwrap().pane_kind, 1);
        let table = s.dialog_pane_ids(d).unwrap().table.expect("key bindings table");
        let Some(ViewModelBox::Table(t)) = s.model_mut(table) else { panic!("table") };
        let row = (0..t.row_count()).find(|&r| t.cell(r, 0) == crate::view_models::CellValue::Text("Go To Address/Label".into())).expect("Go To row");
        t.edit(row, 1, key).unwrap();
        assert_eq!(s.events().dialog_ok(d, "", &[]).unwrap(), crate::dialogs::DialogReply::Close);
        s.release_dialog(d);
        s.apply_tool_requests(); // the bridge does this after every dialog OK
    }

    fn g_like(s: &mut UiSession, ks: KeyStroke) -> bool {
        let (id, _) = listing(s);
        s.events().drain();
        s.tool_mut().dispatch_key(ks, Some(id));
        s.events().drain().iter().any(|e| matches!(e, UiEvent::Dialog(_)))
    }

    #[test]
    fn rebinding_go_to_in_the_key_bindings_table_changes_its_key() {
        let mut s = build_demo_session();
        rebind_go_to(&mut s, "ctrl J");
        assert!(g_like(&mut s, KeyStroke::new(vk::J, CTRL_DOWN_MASK)), "Ctrl-J opens Go To");
        assert!(!g_like(&mut s, KeyStroke::new(vk::G, 0)), "G no longer does");
    }

    #[test]
    fn key_bindings_are_saved_with_the_tool_config() {
        let dir = std::env::temp_dir().join(format!("ghidra-ui-model-kb-{}", std::process::id()));
        let path = dir.join("tool.xml");
        let mut s = build_demo_session();
        rebind_go_to(&mut s, "ctrl J");
        s.save_tool_config(&path).unwrap();
        let mut s2 = build_demo_session();
        s2.load_tool_config(&path).unwrap();
        assert!(g_like(&mut s2, KeyStroke::new(vk::J, CTRL_DOWN_MASK)));
        assert!(!g_like(&mut s2, KeyStroke::new(vk::G, 0)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_cleared_key_binding_stays_cleared_after_a_restart() {
        let dir = std::env::temp_dir().join(format!("ghidra-ui-model-kbclear-{}", std::process::id()));
        let path = dir.join("tool.xml");
        let mut s = build_demo_session();
        rebind_go_to(&mut s, "");
        assert!(!g_like(&mut s, KeyStroke::new(vk::G, 0)));
        s.save_tool_config(&path).unwrap();
        let mut s2 = build_demo_session();
        s2.load_tool_config(&path).unwrap();
        assert!(!g_like(&mut s2, KeyStroke::new(vk::G, 0)), "G must stay unbound");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_saved_binding_reaches_an_action_registered_after_loading() {
        use ghidra_rs::framework::options::action_trigger::ActionTrigger;
        let dir = std::env::temp_dir().join(format!("ghidra-ui-model-kblate-{}", std::process::id()));
        let path = dir.join("tool.xml");
        let s = build_demo_session();
        s.tool()
            .key_binding_options()
            .set_action_trigger("Later (Demo)", ActionTrigger::new(Some(KeyStroke::new(vk::K, CTRL_DOWN_MASK)), None).ok())
            .unwrap();
        s.save_tool_config(&path).unwrap();
        let mut s2 = build_demo_session();
        s2.load_tool_config(&path).unwrap();
        let mut later = ClosureAction::new("Later", OWNER, |_| {});
        later.state_mut().set_key_binding_data(Some(KeyBindingData::new(KeyStroke::new(vk::L, CTRL_DOWN_MASK))));
        let id = s2.tool_mut().add_action(Box::new(later));
        let key = s2.tool().actions().get(id).unwrap().state().key_binding_data().and_then(|k| k.key_binding());
        assert_eq!(key, Some(KeyStroke::new(vk::K, CTRL_DOWN_MASK)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rebinding_refreshes_menus() {
        let mut s = build_demo_session();
        let d = edit_options_dialog(&mut s);
        select_options(&mut s, d, "Key Bindings");
        let table = s.dialog_pane_ids(d).unwrap().table.unwrap();
        let Some(ViewModelBox::Table(t)) = s.model_mut(table) else { panic!("table") };
        let row = (0..t.row_count()).find(|&r| t.cell(r, 0) == crate::view_models::CellValue::Text("Go To Address/Label".into())).unwrap();
        t.edit(row, 1, "ctrl J").unwrap();
        s.events().dialog_button(d, "apply").unwrap();
        s.events().drain();
        s.apply_tool_requests();
        assert!(s.events().drain().contains(&UiEvent::ActionsChanged), "menus show the new shortcut");
    }

    #[test]
    fn max_goto_entries_truncates_the_go_to_history() {
        let mut s = build_demo_session();
        let (id, _) = listing(&s);
        for a in ["401000", "401001", "401002"] {
            s.tool_mut().dispatch_key(KeyStroke::new(vk::G, 0), Some(id));
            let d = take_dialog(&s);
            s.events().dialog_ok(d, a, &[]).unwrap();
        }
        set_max_goto_entries(&mut s, "2");
        s.tool_mut().dispatch_key(KeyStroke::new(vk::G, 0), Some(id));
        let d = take_dialog(&s);
        assert_eq!(s.events().dialog_spec(d).unwrap().combo.unwrap().items, vec!["401002", "401001"]);
    }

    #[test]
    fn tool_options_are_saved_with_the_tool_config() {
        let dir = std::env::temp_dir().join(format!("ghidra-ui-model-opts-{}", std::process::id()));
        let path = dir.join("tool.xml");
        let mut s = build_demo_session();
        set_max_goto_entries(&mut s, "25");
        s.save_tool_config(&path).unwrap();
        let mut s2 = build_demo_session();
        s2.load_tool_config(&path).unwrap();
        let d = edit_options_dialog(&mut s2);
        select_options(&mut s2, d, "Tool");
        let form = s2.dialog_pane_ids(d).unwrap().form;
        let Some(ViewModelBox::Form(f)) = s2.model(form) else { panic!("form") };
        assert_eq!(f.fields().into_iter().find(|f| f.label == "Max Goto Entries").unwrap().value, "25");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ctrl_c_in_the_listing_copies_the_selection_and_elsewhere_reports() {
        let mut s = build_demo_session();
        let (id, h) = listing(&s);
        {
            let mut c = lock(&h);
            c.set_viewport(200);
            c.key(crate::listing::Move::Down, true); // rows 0..=1
        }
        s.events().drain();
        s.tool_mut().dispatch_key(KeyStroke::new(vk::C, CTRL_DOWN_MASK), Some(id));
        let copied: Vec<String> = s
            .events()
            .drain()
            .into_iter()
            .filter_map(|e| if let UiEvent::Clipboard(t) = e { Some(t) } else { None })
            .collect();
        assert_eq!(copied.len(), 1);
        assert!(copied[0].starts_with("00401000  55") && copied[0].lines().count() == 2, "{copied:?}");
        let symbols = s.tool().find_provider("Demo", "Symbol Table").unwrap();
        s.tool_mut().dispatch_key(KeyStroke::new(vk::C, CTRL_DOWN_MASK), Some(symbols));
        assert_eq!(s.events().drain(), vec![UiEvent::Status("Copy".into())]);
    }

    /// `/bin/ls` imported, and the first start of `.fini`/`.plt.sec`/`.plt`/`.init`
    /// that the import did not disassemble.
    fn bin_ls_with_undefined_code() -> Option<(ImportedProgram, u64)> {
        let dist = crate::program_import::default_ghidra_dist()?;
        let bytes = std::fs::read("/bin/ls").ok()?;
        if bytes.len() < 64 || bytes[..4] != *b"\x7fELF" || bytes[4] != 2 || bytes[18] != 62 {
            return None;
        }
        let p = crate::program_import::import_file(std::path::Path::new("/bin/ls"), &dist, crate::program_import::AnalysisMode::None).ok()?;
        let target = [".fini", ".plt.sec", ".plt", ".init"].iter().find_map(|name| {
            let i = p.block_names.iter().position(|n| n == name)?;
            let a = p.block_starts[i];
            (!p.instructions.iter().any(|ins| ins.start <= a && a < ins.start + u64::from(ins.len))).then_some(a)
        })?;
        Some((p, target))
    }

    #[test]
    fn disassemble_at_the_cursor_decodes_there_and_keeps_the_cursor() {
        let Some((program, target)) = bin_ls_with_undefined_code() else { return };
        let mut s = build_session_for(Some(&program));
        let (id, h) = listing(&s);
        {
            let mut c = lock(&h);
            c.set_viewport(400);
            c.goto_address(target).unwrap();
        }
        let before = lock(&h).model().index_count();
        s.events().drain();
        let r = s.tool_mut().dispatch_key(KeyStroke::new(vk::D, 0), Some(id));
        assert!(matches!(r, DispatchResult::Performed(_)), "D performs Disassemble");
        // Java runs DisassembleCommand in the background: a Task (spec §3 rule 2)
        let events = wait_for_task(&s);
        assert!(events.iter().any(|e| matches!(e, UiEvent::TaskProgress { .. })), "{events:?}");
        let c = lock(&h);
        let cursor = c.cursor().unwrap();
        assert_eq!(c.model().address_of(cursor.index), Some(target), "cursor stays at the address");
        assert!(c.model().index_count() < before, "decoded bytes merge into instruction rows");
        let mut row = cursor.index;
        while c.model().field_text(CursorPos { index: row, field: 0, col: 0 }).is_some_and(|t| !t.chars().all(|ch| ch.is_ascii_hexdigit())) {
            row += 1; // past label rows
        }
        let mnemonic = c.model().field_text(CursorPos { index: row, field: 2, col: 0 }).unwrap_or_default();
        assert!(!mnemonic.is_empty() && mnemonic != "??", "an instruction at {target:x}: {mnemonic:?}");
        drop(c);
        assert!(events.contains(&UiEvent::ViewChanged(id.0)));
    }

    #[test]
    fn the_decompiler_follows_the_listing_and_its_links_navigate_it() {
        let Some(dist) = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution("decompiler_follows_listing") else { return };
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures/elf/funcs-O2");
        let program = crate::program_import::import_elf(&path, &dist, crate::program_import::AnalysisMode::Default).unwrap();
        let main = program.symbols.iter().find(|s| s.name == "main" && s.kind == "Function").expect("main").address;
        let mut s = build_session_for(Some(&program));
        let (_, h) = listing(&s);
        let dec = s.tool().find_provider("Demo", "Decompiler").unwrap();
        {
            let Some(ViewModelBox::Text(t)) = s.model(dec) else { panic!("text") };
            assert_eq!(t.line(0)[0].text, "No Function");
        }
        s.events().drain();

        // the listing's cursor decides what is decompiled
        lock(&h).set_viewport(400);
        lock(&h).goto_address(main).unwrap();
        let events = wait_for_task(&s);
        assert!(events.contains(&UiEvent::ViewChanged(dec.0)), "{events:?}");
        let runs: Vec<crate::view_models::StyledRun> = {
            let Some(ViewModelBox::Text(t)) = s.model(dec) else { panic!("text") };
            (0..t.line_count()).flat_map(|i| t.line(i)).collect()
        };
        assert!(runs.iter().any(|r| r.text == "main"), "main's own C");
        let call = runs.iter().find_map(|r| r.link.clone().filter(|l| l.starts_with("goto:") && l.contains('@'))).expect("a call");
        let (callee, site) = call["goto:".len()..].split_once('@').unwrap();
        let (callee, site) = (u64::from_str_radix(callee, 16).unwrap(), u64::from_str_radix(site, 16).unwrap());
        let at = |h: &crate::listing_controller::ListingHandle| {
            let c = lock(h);
            c.model().address_of(c.cursor().unwrap().index).unwrap()
        };

        // a click moves the location to the call, without history
        s.events().drain();
        s.text_link_activated(dec, &call, false).unwrap();
        assert_eq!(at(&h), site);
        let events = s.events().drain();
        assert!(events.contains(&UiEvent::LocationChanged { object: crate::decompiler_window::PROGRAM_OBJECT, address: site }), "{events:?}");
        assert!(events.contains(&UiEvent::ViewChanged(listing(&s).0 .0)), "{events:?}");

        // a double click goes to the function, and Back returns to the call
        s.text_link_activated(dec, &call, true).unwrap();
        assert_eq!(at(&h), callee);
        assert!(lock(&h).back());
        assert_eq!(at(&h), site);
        assert!(s.text_link_activated(ProviderId(9999), &call, true).is_err(), "a provider without links");
    }

    #[test]
    fn the_group_threshold_option_regroups_the_symbol_tree() {
        use crate::view_models::TreeModel;
        let tree = SymbolTreeHandle::new(crate::symbol_tree::labels_tree(300));
        let events = UiEventQueue::new().0;
        let (options, _listener) = register_symbol_tree_options(&tree, &events, ProviderId(42));
        assert_eq!(options.get_name(), "Symbol Tree");
        assert_eq!(options.get_int("Group Threshold", 0).unwrap(), 200);
        let labels = |t: &SymbolTreeHandle| {
            let c = (0..t.child_count(t.root())).map(|i| t.child(t.root(), i)).find(|&c| t.label(c) == "Labels").unwrap();
            (0..t.child_count(c)).map(|i| t.label(t.child(c, i))).collect::<Vec<_>>()
        };
        assert_eq!(labels(&tree), ["a0", "a1", "a2"], "300 labels are grouped above 200");
        events.drain();
        options.put_object("Group Threshold", Some(OptionValue::Int(1000))).unwrap();
        let flat = labels(&tree);
        assert_eq!((flat.len(), flat[0].as_str(), flat[299].as_str()), (300, "a000", "a299"));
        assert_eq!(events.drain(), vec![UiEvent::ViewChanged(42)]);
        options.put_object("Group Threshold", Some(OptionValue::Int(200))).unwrap();
        assert_eq!(labels(&tree), ["a0", "a1", "a2"]);
    }

    #[test]
    fn the_symbol_tree_follows_the_listing_only_when_navigate_on_incoming_is_on() {
        let Some(dist) = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution("symbol_tree_follows") else { return };
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures/elf/funcs-O2");
        let program = crate::program_import::import_elf(&path, &dist, crate::program_import::AnalysisMode::Default).unwrap();
        let main = program.symbols.iter().find(|s| s.name == "main" && s.kind == "Function").expect("main").address;
        let mut s = build_session_for(Some(&program));
        let (_, h) = listing(&s);
        use crate::view_models::NodeId;
        let tree = s.tool().find_provider("Demo", "Symbol Tree").unwrap();
        let Some(ViewModelBox::Tree(t)) = s.model(tree) else { panic!("tree") };
        assert_eq!(t.label(t.root()), "Global");
        lock(&h).set_viewport(400);
        lock(&h).goto_address(main).unwrap();
        let selects = |s: &UiSession| -> Vec<UiEvent> {
            s.events().drain().into_iter().filter(|e| matches!(e, UiEvent::SelectNode { .. })).collect()
        };
        // Navigate on Incoming is off in Ghidra: the location does not select anything
        let located: Vec<UiEvent> = s.events().drain();
        assert!(located.contains(&UiEvent::LocationChanged { object: crate::decompiler_window::PROGRAM_OBJECT, address: main }), "{located:?}");
        s.follow_node_location(main);
        assert!(selects(&s).is_empty());
        // turn it on with its toolbar action
        let toggle = s.tool().actions().local_actions(tree).find(|&a| s.tool().actions().get(a).is_some_and(|x| x.state().name() == "Navigate on Incoming")).expect("toggle");
        let ctx = ghidra_rs::docking::DefaultActionContext::new();
        s.tool_mut().actions_mut().get_mut(toggle).unwrap().action_performed(&ctx);
        s.follow_node_location(main);
        let events = selects(&s);
        let [UiEvent::SelectNode { provider, node: Some(node) }] = events.as_slice() else { panic!("{events:?}") };
        assert_eq!(*provider, tree.0);
        let Some(ViewModelBox::Tree(t)) = s.model(tree) else { panic!("tree") };
        assert_eq!(t.label(NodeId(*node)), "main");
        assert_eq!(t.location(NodeId(*node)), Some(main), "activating it goes to the entry");
        // a refresh after an edit keeps the nodes
        assert_eq!(t.parent(NodeId(*node)).map(|p| t.label(p)).as_deref(), Some("Functions"));
    }

    #[test]
    fn the_name_in_the_signature_has_the_function_color() {
        let Some(dist) = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution("signature_name_color") else { return };
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures/elf");
        // main, and a namespaced method (`geo::Rect::area`, whose name is not the text of the token)
        for (file, entry, name) in [("funcs-O2", None, "main"), ("classes-O2", Some(4202816u64), "area")] {
            let program = crate::program_import::import_elf(&fixtures.join(file), &dist, crate::program_import::AnalysisMode::Default).unwrap();
            let entry = entry.unwrap_or_else(|| program.symbols.iter().find(|s| s.name == "main" && s.kind == "Function").expect("main").address);
            let s = build_session_for(Some(&program));
            let (_, h) = listing(&s);
            let dec = s.tool().find_provider("Demo", "Decompiler").unwrap();
            lock(&h).set_viewport(400);
            lock(&h).goto_address(entry).unwrap();
            wait_for_task(&s);
            let Some(ViewModelBox::Text(t)) = s.model(dec) else { panic!("text") };
            let signature = (0..t.line_count()).map(|i| t.line(i)).find(|runs| runs.iter().any(|r| r.text == name) && runs.iter().any(|r| r.text == "(")).expect("the signature line");
            let run = signature.iter().find(|r| r.text == name).unwrap();
            assert_eq!(run.color_id.as_deref(), Some(crate::decompiler_window::FUNCTION_COLOR_ID), "{file}: {signature:?}");
        }
    }

    #[test]
    fn renaming_a_function_in_the_listing_decompiles_it_again_under_the_new_name() {
        let Some(dist) = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution("decompiler_rename") else { return };
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures/elf/funcs-O2");
        let program = crate::program_import::import_elf(&path, &dist, crate::program_import::AnalysisMode::Default).unwrap();
        let fact = program.symbols.iter().find(|s| s.name == "fact" && s.kind == "Function").expect("fact").clone();
        let mut s = build_session_for(Some(&program));
        let (id, h) = listing(&s);
        let dec = s.tool().find_provider("Demo", "Decompiler").unwrap();
        lock(&h).set_viewport(400);
        cursor_to_label(&h, fact.address, fact.id);
        wait_for_task(&s);
        let shown = |s: &UiSession| -> String {
            let Some(ViewModelBox::Text(t)) = s.model(dec) else { panic!("text") };
            (0..t.line_count()).map(|i| t.line(i).iter().map(|r| r.text.as_str()).collect::<String>()).collect::<Vec<_>>().join("\n")
        };
        assert!(shown(&s).contains("fact("), "{}", shown(&s));
        s.events().drain();
        s.tool_mut().dispatch_key(KeyStroke::new(vk::L, 0), Some(id));
        let dialog = take_dialog(&s);
        assert!(matches!(s.events().dialog_ok(dialog, "factorial", &[]), Ok(crate::dialogs::DialogReply::Close)));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        while !shown(&s).contains("factorial(") {
            assert!(std::time::Instant::now() < deadline, "the Decompiler never showed the new name:\n{}", shown(&s));
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    fn functions_window_names(s: &UiSession, provider: ProviderId) -> Vec<String> {
        let Some(ViewModelBox::Table(t)) = s.model(provider) else { panic!("table") };
        (0..t.row_count()).map(|r| t.cell(r, 0).to_string()).collect()
    }

    /// Performs the provider's "Navigate on Incoming Location Changes" toggle.
    fn toggle_navigate_incoming(s: &mut UiSession, provider: ProviderId) {
        let action = s
            .tool()
            .actions()
            .local_actions(provider)
            .find(|&a| s.tool().actions().get(a).is_some_and(|a| a.state().name() == "Navigate on Incoming Location Changes"))
            .expect("the toggle");
        s.tool_mut().actions_mut().get_mut(action).unwrap().action_performed(&ghidra_rs::docking::DefaultActionContext::new());
    }

    #[test]
    fn navigate_on_incoming_location_changes_is_saved_with_the_tool_config() {
        let mut s = build_demo_session();
        let functions = s.tool().find_provider("Demo", "Functions Window").unwrap();
        let symbols = s.tool().find_provider("Demo", "Symbol Table").unwrap();
        toggle_navigate_incoming(&mut s, functions);
        let dir = std::env::temp_dir().join(format!("u4b-nav-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join("tool.xml");
        s.save_tool_config(&file).unwrap();
        let mut again = build_demo_session();
        assert!(again.load_tool_config(&file).unwrap());
        let is_on = |s: &UiSession, p: ProviderId| {
            let action = s.tool().actions().local_actions(p).find(|&a| s.tool().actions().get(a).is_some_and(|a| a.state().name().starts_with("Navigate on Incoming"))).unwrap();
            s.tool().actions().get(action).unwrap().as_toggle().unwrap().is_selected()
        };
        assert!(is_on(&again, functions) && !is_on(&again, symbols), "only the Functions window's toggle was on");
        assert!(!is_on(&build_demo_session(), functions), "off by default");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_functions_window_is_hidden_until_opened_and_follows_the_listing() {
        let Some(dist) = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution("functions_window_follows") else { return };
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures/elf/funcs-O2");
        let program = crate::program_import::import_elf(&path, &dist, crate::program_import::AnalysisMode::Default).unwrap();
        let main = program.symbols.iter().find(|s| s.name == "main" && s.kind == "Function").expect("main").address;
        let mut s = build_session_for(Some(&program));
        let functions = s.tool().find_provider("Demo", "Functions Window").unwrap();
        assert!(!s.tool().provider(functions).unwrap().state().is_visible());
        assert_eq!(s.tool().provider(functions).unwrap().state().title(), "Functions");
        let (_, h) = listing(&s);
        lock(&h).set_viewport(400);
        s.events().drain();

        // the window does not follow the listing until "Navigate on Incoming Location Changes" is on
        lock(&h).goto_address(main).unwrap();
        assert!(!s.events().drain().iter().any(|e| matches!(e, UiEvent::SelectRow { .. })), "off by default");
        toggle_navigate_incoming(&mut s, functions);

        // the cursor in main selects main's row; between functions keeps it
        lock(&h).goto_address(0x400000 + 0x10).unwrap();
        lock(&h).goto_address(main).unwrap();
        let events = s.events().drain();
        let row = events
            .iter()
            .find_map(|e| match e {
                UiEvent::SelectRow { provider, row } if *provider == functions.0 => Some(*row),
                _ => None,
            })
            .expect("a SelectRow for the Functions window");
        let row = row.expect("main has a row");
        {
            let Some(ViewModelBox::Table(t)) = s.model(functions) else { panic!("table") };
            assert_eq!(t.cell(row, 0), CellValue::Text("main".into()));
            // activating the row goes to the function (TableModel::location)
            assert_eq!(t.location(row, 0), Some(main));
        }
        lock(&h).goto_address(0x400000 + 0x10).unwrap();
        let changed = s.events().drain().into_iter().any(|e| matches!(e, UiEvent::SelectRow { provider, .. } if provider == functions.0));
        assert!(!changed, "outside any function the selection is kept");
    }

    #[test]
    fn renaming_a_function_updates_its_row_and_keeps_the_selection() {
        let Some(dist) = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution("functions_window_rename") else { return };
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures/elf/funcs-O2");
        let program = crate::program_import::import_elf(&path, &dist, crate::program_import::AnalysisMode::Default).unwrap();
        let fact = program.symbols.iter().find(|s| s.name == "fact" && s.kind == "Function").expect("fact").clone();
        let mut s = build_session_for(Some(&program));
        let functions = s.tool().find_provider("Demo", "Functions Window").unwrap();
        let (id, h) = listing(&s);
        lock(&h).set_viewport(400);
        // sorted by Name, so that the rename moves the row
        if let Some(ViewModelBox::Table(t)) = s.model_mut(functions) {
            t.sort(0, true);
        }
        toggle_navigate_incoming(&mut s, functions);
        cursor_to_label(&h, fact.address, fact.id);
        wait_for_task(&s);
        assert!(functions_window_names(&s, functions).contains(&"fact".to_string()));
        s.events().drain();
        s.tool_mut().dispatch_key(KeyStroke::new(vk::L, 0), Some(id));
        let dialog = take_dialog(&s);
        assert!(matches!(s.events().dialog_ok(dialog, "zz_fact", &[]), Ok(crate::dialogs::DialogReply::Close)));
        let names = functions_window_names(&s, functions);
        assert!(!names.contains(&"fact".to_string()) && names.last().map(String::as_str) == Some("zz_fact"), "{names:?}");
        let mut sorted = names.clone();
        sorted.sort_by_key(|n| n.to_lowercase());
        assert_eq!(names, sorted, "the sort is applied again");
        // the selection stays on the renamed function's (moved) row
        let events = s.events().drain();
        let row = events
            .iter()
            .rev()
            .find_map(|e| match e {
                UiEvent::SelectRow { provider, row } if *provider == functions.0 => Some(*row),
                _ => None,
            })
            .expect("a SelectRow after the edit");
        assert_eq!(row, Some(names.len() - 1), "{events:?}");
        assert!(events.contains(&UiEvent::ViewChanged(functions.0)));
    }

    #[test]
    fn renaming_a_label_updates_the_symbol_table() {
        let Some(dist) = ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution("symbol_table_rename") else { return };
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures/elf/funcs-O2");
        let program = crate::program_import::import_elf(&path, &dist, crate::program_import::AnalysisMode::Default).unwrap();
        let fact = program.symbols.iter().find(|s| s.name == "fact" && s.kind == "Function").expect("fact").clone();
        let mut s = build_session_for(Some(&program));
        let table = s.tool().find_provider("Demo", "Symbol Table").unwrap();
        let (id, h) = listing(&s);
        lock(&h).set_viewport(400);
        if let Some(ViewModelBox::Table(t)) = s.model_mut(table) {
            t.sort(0, true);
        }
        cursor_to_label(&h, fact.address, fact.id);
        wait_for_task(&s);
        assert!(functions_window_names(&s, table).contains(&"fact".to_string()));
        s.events().drain();
        s.tool_mut().dispatch_key(KeyStroke::new(vk::L, 0), Some(id));
        let dialog = take_dialog(&s);
        assert!(matches!(s.events().dialog_ok(dialog, "zz_fact", &[]), Ok(crate::dialogs::DialogReply::Close)));
        let names = functions_window_names(&s, table);
        assert!(!names.contains(&"fact".to_string()) && names.last().map(String::as_str) == Some("zz_fact"), "{names:?}");
        let Some(ViewModelBox::Table(t)) = s.model(table) else { panic!("table") };
        let row = (0..t.row_count()).find(|&r| t.cell(r, 0).to_string() == "zz_fact").unwrap();
        assert_eq!(t.cell(row, 1), CellValue::Address(fact.address));
        assert_eq!(t.cell(row, 2).to_string(), "Function");
        assert_eq!(t.cell(row, 4).to_string(), "User Defined");
        let events = s.events().drain();
        assert!(events.contains(&UiEvent::ViewChanged(table.0)), "{events:?}");
    }

    #[test]
    fn ctrl_t_shows_the_symbol_table() {
        let mut s = build_demo_session();
        let table = s.tool().find_provider("Demo", "Symbol Table").unwrap();
        assert!(!s.tool().provider(table).unwrap().state().is_visible());
        s.events().drain();
        let result = s.tool_mut().dispatch_key(KeyStroke::new(vk::T, CTRL_DOWN_MASK), None);
        assert!(matches!(result, DispatchResult::Performed(_)), "{result:?}");
        s.apply_tool_requests();
        assert!(s.tool().provider(table).unwrap().state().is_visible());
        assert!(s.events().drain().contains(&UiEvent::ProviderShown { id: table.0, focus: true }));
    }

    /// Drains events until a task finishes (its events, TaskDone included).
    fn wait_for_task(s: &UiSession) -> Vec<UiEvent> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let mut seen = Vec::new();
        loop {
            seen.extend(s.events().drain());
            if seen.iter().any(|e| matches!(e, UiEvent::TaskDone { .. })) {
                return seen;
            }
            assert!(std::time::Instant::now() < deadline, "no TaskDone: {seen:?}");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[test]
    fn disassembling_uninitialized_memory_reports_and_leaves_the_listing() {
        let Some((program, _)) = bin_ls_with_undefined_code() else { return };
        let Some(bss) = program.block_names.iter().position(|n| n == ".bss").map(|i| program.block_starts[i]) else { return };
        let mut s = build_session_for(Some(&program));
        let (id, h) = listing(&s);
        let (cursor, top) = {
            let mut c = lock(&h);
            c.set_viewport(400);
            c.goto_address(bss + 8).unwrap();
            c.key(crate::listing::Move::Down, false); // not the first row at its address
            (c.cursor(), c.top())
        };
        let before = lock(&h).model().index_count();
        s.events().drain();
        s.tool_mut().dispatch_key(KeyStroke::new(vk::D, 0), Some(id));
        let c = lock(&h);
        assert_eq!((c.model().index_count(), c.cursor(), c.top()), (before, cursor, top), "nothing changed");
        drop(c);
        // DisassemblerPlugin.disassembleCallback
        assert_eq!(s.events().drain(), vec![UiEvent::Status("Can't disassemble uninitialized memory!".into())]);
    }

    #[test]
    fn disassemble_is_disabled_where_an_instruction_already_is() {
        let Some((program, _)) = bin_ls_with_undefined_code() else { return };
        let Some(insn) = program.instructions.iter().find(|i| i.len > 1).cloned() else { return };
        let mut s = build_session_for(Some(&program));
        let (id, h) = listing(&s);
        lock(&h).goto_address(insn.start + 1).unwrap(); // inside it
        let r = s.tool_mut().dispatch_key(KeyStroke::new(vk::D, 0), Some(id));
        assert!(matches!(r, DispatchResult::Disabled(_)), "checkDisassemblyEnabled");
    }

    /// The listing row's mnemonic at `address` (past label/header rows).
    fn mnemonic_at(h: &crate::listing_controller::ListingHandle, address: u64) -> String {
        let c = lock(h);
        let m = c.model();
        let mut row = m.goto(address).unwrap();
        while m.field_text(CursorPos { index: row, field: 0, col: 0 }).is_some_and(|t| !t.chars().all(|ch| ch.is_ascii_hexdigit())) {
            row += 1;
        }
        m.field_text(CursorPos { index: row, field: 2, col: 0 }).unwrap_or_default()
    }

    #[test]
    fn clear_code_bytes_turns_the_instruction_under_the_cursor_back_into_bytes() {
        let Some((program, _)) = bin_ls_with_undefined_code() else { return };
        let Some(insn) = program.instructions.iter().find(|i| i.len > 1).cloned() else { return };
        let mut s = build_session_for(Some(&program));
        let (id, h) = listing(&s);
        lock(&h).goto_address(insn.start + 1).unwrap(); // inside it
        assert_eq!(mnemonic_at(&h, insn.start), insn.mnemonic);
        let rows = lock(&h).model().index_count();
        s.events().drain();
        let r = s.tool_mut().dispatch_key(KeyStroke::new(vk::C, 0), Some(id));
        assert!(matches!(r, DispatchResult::Performed(_)));
        // Java ClearPlugin runs ClearCmd in the background: a Task
        let events = wait_for_task(&s);
        assert!(events.iter().any(|e| matches!(e, UiEvent::TaskProgress { .. })), "{events:?}");
        assert_eq!(mnemonic_at(&h, insn.start), "??");
        assert_eq!(lock(&h).model().index_count(), rows + u128::from(insn.len) - 1, "one row per byte again");
        assert!(events.contains(&UiEvent::ViewChanged(id.0)));
        // and D brings it back
        s.tool_mut().dispatch_key(KeyStroke::new(vk::D, 0), Some(id));
        wait_for_task(&s);
        assert_eq!(mnemonic_at(&h, insn.start), insn.mnemonic);
    }

    #[test]
    fn clear_code_bytes_clears_every_instruction_in_the_selection() {
        let Some((program, _)) = bin_ls_with_undefined_code() else { return };
        let first = program.instructions[0].clone();
        let third = program.instructions.iter().skip(2).next().cloned().unwrap();
        let mut s = build_session_for(Some(&program));
        let (id, h) = listing(&s);
        {
            let mut c = lock(&h);
            c.goto_address(first.start).unwrap();
            let end = c.model().goto(third.start).unwrap();
            while c.cursor().unwrap().index < end {
                c.key(crate::listing::Move::Down, true);
            }
        }
        s.tool_mut().dispatch_key(KeyStroke::new(vk::C, 0), Some(id));
        wait_for_task(&s);
        for i in program.instructions.iter().filter(|i| i.start >= first.start && i.start <= third.start) {
            assert_eq!(mnemonic_at(&h, i.start), "??", "{:x} cleared", i.start);
        }
        let menu = s.tool().actions().global_actions().find_map(|a| {
            let a = s.tool().actions().get(a)?;
            (a.state().name() == "Clear Code Bytes").then(|| a.state().menu_bar_data().map(|m| m.menu_path().to_vec()))
        });
        assert_eq!(menu, Some(Some(vec!["&Edit".to_string(), "Clear Code Bytes".to_string()])));
    }

    #[test]
    fn clearing_where_there_is_no_instruction_changes_nothing() {
        let Some((program, target)) = bin_ls_with_undefined_code() else { return };
        let mut s = build_session_for(Some(&program));
        let (id, h) = listing(&s);
        let cursor = {
            let mut c = lock(&h);
            c.goto_address(target).unwrap();
            c.key(crate::listing::Move::Down, false);
            c.cursor()
        };
        s.events().drain();
        s.tool_mut().dispatch_key(KeyStroke::new(vk::C, 0), Some(id));
        let events = wait_for_task(&s);
        assert_eq!(lock(&h).cursor(), cursor);
        assert!(!events.contains(&UiEvent::ViewChanged(id.0)), "no rebuild");
    }

    /// Moves the cursor onto the row of label `id`.
    fn cursor_to_label(h: &crate::listing_controller::ListingHandle, address: u64, id: i64) -> u128 {
        let mut c = lock(h);
        c.goto_address(address).unwrap();
        let mut row = c.cursor().unwrap().index;
        while c.model().label_at(row).map(|l| l.0) != Some(id) {
            c.key(crate::listing::Move::Down, false);
            row = c.cursor().unwrap().index;
            assert!(c.model().address_of(row) == Some(address), "label {id} not found at {address:x}");
        }
        row
    }

    #[test]
    fn edit_label_renames_the_symbol_in_the_program_listing_and_symbols_pane() {
        let Some((program, _)) = bin_ls_with_undefined_code() else { return };
        // (Ghidra allows a label name at several addresses: no duplicate check here)
        let Some(sym) = program.symbols.iter().find(|s| s.source == "Imported" && !s.kind.starts_with("External")).cloned() else { return };
        let mut s = build_session_for(Some(&program));
        let (id, h) = listing(&s);
        let row = cursor_to_label(&h, sym.address, sym.id);
        let address_text = lock(&h).model().address_text(row);
        s.events().drain();
        assert!(matches!(s.tool_mut().dispatch_key(KeyStroke::new(vk::L, 0), Some(id)), DispatchResult::Performed(_)));
        let dialog = take_dialog(&s);
        let spec = s.events().dialog_spec(dialog).unwrap();
        assert_eq!(spec.title, format!("Edit Label at {address_text}"));
        assert_eq!(spec.combo.unwrap().text, sym.name);
        // AddEditDialog checks
        match s.events().dialog_ok(dialog, "  ", &[]).unwrap() {
            crate::dialogs::DialogReply::Stay(spec) => assert_eq!(spec.status, "Name cannot be blank"),
            r => panic!("{r:?}"),
        }
        let reply = s.events().dialog_ok(dialog, "my_label", &[]);
        assert!(matches!(reply, Ok(crate::dialogs::DialogReply::Close)), "{} ({}): {reply:?}", sym.name, sym.kind);
        // the program
        let live = program.live.as_ref().unwrap().program().clone();
        let table = live.get_symbol_table();
        let renamed = {
            use ghidra_rs::program::model::symbol::SymbolTable;
            let t = table.read().unwrap();
            t.get_symbol(sym.id).ok().flatten().map(|x| x.get_name().to_owned())
        };
        assert_eq!(renamed.as_deref(), Some("my_label"));
        // the listing: the cursor stays on the renamed label row
        let c = lock(&h);
        let cur = c.cursor().unwrap().index;
        assert_eq!(c.model().label_at(cur), Some((sym.id, "my_label".to_string(), sym.address)));
        drop(c);
        // the Symbols pane
        let symbols = s.tool().find_provider("Demo", "Symbol Table").unwrap();
        let Some(ViewModelBox::Table(t)) = s.model(symbols) else { panic!("table") };
        let rows: Vec<(String, String)> = (0..t.row_count()).filter(|&r| t.cell(r, 1) == CellValue::Address(sym.address)).map(|r| (t.cell(r, 0).to_string(), t.cell(r, 4).to_string())).collect();
        assert!(rows.contains(&("my_label".to_string(), "User Defined".to_string())), "{rows:?}");
        let events = s.events().drain();
        assert!(events.contains(&UiEvent::ViewChanged(id.0)) && events.contains(&UiEvent::ViewChanged(symbols.0)), "{events:?}");
    }

    #[test]
    fn renaming_a_label_to_its_own_name_changes_nothing() {
        let Some((program, _)) = bin_ls_with_undefined_code() else { return };
        let Some(sym) = program.symbols.iter().find(|s| s.source == "Imported" && !s.kind.starts_with("External")).cloned() else { return };
        let mut s = build_session_for(Some(&program));
        let (id, h) = listing(&s);
        cursor_to_label(&h, sym.address, sym.id);
        s.tool_mut().dispatch_key(KeyStroke::new(vk::L, 0), Some(id));
        let dialog = take_dialog(&s);
        assert!(matches!(s.events().dialog_ok(dialog, &sym.name, &[]), Ok(crate::dialogs::DialogReply::Close)));
        let symbols = s.tool().find_provider("Demo", "Symbol Table").unwrap();
        let Some(ViewModelBox::Table(t)) = s.model(symbols) else { panic!("table") };
        let sources: Vec<String> = (0..t.row_count())
            .filter(|&r| t.cell(r, 1) == CellValue::Address(sym.address) && t.cell(r, 0).to_string() == sym.name)
            .map(|r| t.cell(r, 4).to_string())
            .collect();
        assert_eq!(sources, vec!["Imported".to_string()], "SymbolDB.setName keeps the source when the name is unchanged");
    }

    #[test]
    fn renaming_a_referenced_label_renames_it_in_the_referring_operands() {
        use ghidra_rs::program::model::symbol::{SourceType, SymbolTable};
        let Some((program, _)) = bin_ls_with_undefined_code() else { return };
        // an instruction whose operand refers to an address shown by its dynamic name
        // (not a pointer slot: those display through the pointer, `->target`)
        let Some((from, target)) = program
            .instructions
            .iter()
            .filter(|i| ["DAT_", "LAB_", "SUB_"].iter().any(|d| i.operands.contains(d)) && !i.operands.contains("->"))
            .find_map(|i| Some((i.start, i.references.first()?.to)))
        else {
            return;
        };
        let live = program.live.clone().unwrap();
        let space = {
            use ghidra_rs::program::model::lang::language::Language;
            live.program().get_language().get_default_space()
        };
        let label = live
            .program()
            .get_symbol_table()
            .write()
            .unwrap()
            .create_label(&ghidra_rs::program::model::address::Address::new(space, target as i64), "target_one", SourceType::UserDefined)
            .unwrap();
        let events_owner = UiSession::new();
        let listing = ListingController::handle(Box::new(code_unit_listing(&program, program.instructions.clone())));
        let editor = ListingEditor::new(&program, Arc::new(live), listing.clone(), ProviderId(1), events_owner.events());
        editor.rename_label(label.get_id(), "renamed_target").unwrap();
        let snapshot = editor.instructions.lock().unwrap();
        let operands = &snapshot.iter().find(|i| i.start == from).unwrap().operands;
        assert!(operands.contains("renamed_target"), "the referring operand re-reads the name: {operands}");
    }

    #[test]
    fn edit_label_is_disabled_off_label_rows() {
        let Some((program, _)) = bin_ls_with_undefined_code() else { return };
        let block = program.block_starts[0];
        let mut s = build_session_for(Some(&program));
        let (id, h) = listing(&s);
        lock(&h).goto_address(block).unwrap(); // the block's `//` header
        {
            let c = lock(&h);
            assert!(c.model().label_at(c.cursor().unwrap().index).is_none());
        }
        assert!(matches!(s.tool_mut().dispatch_key(KeyStroke::new(vk::L, 0), Some(id)), DispatchResult::Disabled(_)));
    }

    /// An editable program with one 3-byte instruction at 0x401000 and no
    /// ProgramDB behind it.
    struct FakeProgram(Mutex<bool>);

    impl crate::program_edit::EditableProgram for FakeProgram {
        fn instruction_containing(&self, address: u64) -> bool {
            *self.0.lock().unwrap() && (0x401000..0x401003).contains(&address)
        }
        fn disassemble(&self, _start: u64, _ranges: &[(u64, u64)]) -> crate::program_edit::Disassembled {
            *self.0.lock().unwrap() = true;
            crate::program_edit::Disassembled { ranges: vec![(0x401000, 0x401002)], status: None }
        }
        fn clear_code(&self, ranges: &[(u64, u64)]) -> Vec<(u64, u64)> {
            let mut present = self.0.lock().unwrap();
            let hit = *present && ranges.iter().any(|&(lo, hi)| lo <= 0x401002 && 0x401000 <= hi);
            *present &= !hit;
            if hit { vec![(0x401000, 0x401002)] } else { vec![] }
        }
        fn instructions_in(&self, lo: u64, hi: u64) -> Vec<crate::code_unit_listing::InstructionSnapshot> {
            let i = crate::code_unit_listing::InstructionSnapshot {
                start: 0x401000,
                len: 3,
                mnemonic: "PUSH".into(),
                operands: String::new(),
                references: vec![crate::code_unit_listing::OperandRef { op_index: 0, to: 0x401003 }],
                operand_starts: vec![],
            };
            if *self.0.lock().unwrap() && lo <= 0x401000 && 0x401000 <= hi { vec![i] } else { vec![] }
        }
        fn rename_symbol(&self, _id: i64, _name: &str) -> Result<crate::program_edit::Renamed, String> {
            Err("read-only".into())
        }
        fn references_to(&self, _address: u64) -> Vec<u64> {
            vec![]
        }
        fn dynamic_labels_at(&self, addresses: &[u64]) -> Vec<crate::code_unit_listing::LabelSnapshot> {
            // the decoded PUSH refers to 0x401003
            let decoded = *self.0.lock().unwrap();
            let label = crate::code_unit_listing::LabelSnapshot { address: 0x401003, name: "LAB_00401003".into(), primary: true, id: 0 };
            if decoded && addresses.contains(&0x401003) { vec![label] } else { vec![] }
        }
    }

    #[test]
    fn the_listing_editor_works_over_any_editable_program() {
        let program = ImportedProgram {
            name: "fake".into(),
            language: "x".into(),
            address_bits: 32,
            blocks: vec![MemoryBlockSnapshot::initialized(0x401000, vec![0x55, 0x48, 0x89, 0x55])],
            block_names: vec![],
            block_starts: vec![],
            symbols: vec![],
            block_headers: vec![],
            instructions: vec![],
            dynamic_labels: vec![],
            live: None,
            analysis_tasks: Vec::new(),
            analysis_task_millis: Vec::new(),
        };
        let session = UiSession::new();
        let listing = ListingController::handle(Box::new(code_unit_listing(&program, vec![])));
        lock(&listing).goto_address(0x401000).unwrap();
        let editor = ListingEditor::new(&program, Arc::new(FakeProgram(Mutex::new(false))), listing.clone(), ProviderId(1), session.events());
        assert_eq!(lock(&listing).model().index_count(), 4);
        let done = editor.live.disassemble(0x401000, &[]);
        editor.refresh(&[], &done.ranges);
        assert_eq!(lock(&listing).model().index_count(), 3, "PUSH, LAB_00401003, its byte");
        assert_eq!(lock(&listing).model().label_at(1).map(|l| l.1), Some("LAB_00401003".to_string()), "dynamic labels follow edits");
        let cleared = editor.live.clear_code(&[(0x401001, 0x401001)]);
        editor.refresh(&cleared, &[]);
        assert_eq!(lock(&listing).model().index_count(), 4, "bytes again");
    }

    /// A program logging its re-reads: a PUSH at 0x401000 once decoded, a
    /// pointer at 0x401100 referenced by it, and a symbol at 0x402000 the
    /// pointer reaches.
    #[derive(Default)]
    struct ScriptedProgram {
        decoded: Mutex<bool>,
        reads: Mutex<Vec<(u64, u64)>>,
    }

    impl crate::program_edit::EditableProgram for ScriptedProgram {
        fn instruction_containing(&self, address: u64) -> bool {
            *self.decoded.lock().unwrap() && (0x401000..0x401003).contains(&address)
        }
        fn disassemble(&self, _start: u64, _ranges: &[(u64, u64)]) -> crate::program_edit::Disassembled {
            *self.decoded.lock().unwrap() = true;
            crate::program_edit::Disassembled { ranges: vec![(0x401000, 0x401002)], status: None }
        }
        fn clear_code(&self, _ranges: &[(u64, u64)]) -> Vec<(u64, u64)> {
            vec![]
        }
        fn instructions_in(&self, lo: u64, hi: u64) -> Vec<crate::code_unit_listing::InstructionSnapshot> {
            self.reads.lock().unwrap().push((lo, hi));
            let push = crate::code_unit_listing::InstructionSnapshot {
                start: 0x401000,
                len: 3,
                mnemonic: "PUSH".into(),
                operands: String::new(),
                references: vec![],
                operand_starts: vec![],
            };
            if *self.decoded.lock().unwrap() && lo <= 0x401000 && 0x401000 <= hi { vec![push] } else { vec![] }
        }
        fn rename_symbol(&self, _id: i64, _name: &str) -> Result<crate::program_edit::Renamed, String> {
            Ok(crate::program_edit::Renamed { address: 0x402000, source: "User Defined".into() })
        }
        fn references_to(&self, address: u64) -> Vec<u64> {
            match address {
                0x402000 => vec![0x401100, 0x401100], // two operands of the pointer unit
                0x401100 => vec![0x401000],
                _ => vec![],
            }
        }
        fn dynamic_labels_at(&self, addresses: &[u64]) -> Vec<crate::code_unit_listing::LabelSnapshot> {
            // SymbolUtilities.getDynamicName: LAB_ once code is there, DAT_ before
            let name = if *self.decoded.lock().unwrap() { "LAB_00401000" } else { "DAT_00401000" };
            let label = crate::code_unit_listing::LabelSnapshot { address: 0x401000, name: name.into(), primary: true, id: 0 };
            if addresses.contains(&0x401000) { vec![label] } else { vec![] }
        }
    }

    fn scripted_editor() -> (ListingEditor, Arc<ScriptedProgram>, crate::listing_controller::ListingHandle, UiSession) {
        let program = ImportedProgram {
            name: "scripted".into(),
            language: "x".into(),
            address_bits: 32,
            blocks: vec![
                MemoryBlockSnapshot::initialized(0x401000, vec![0x55, 0x48, 0x89, 0x55]),
                MemoryBlockSnapshot::initialized(0x401100, vec![0; 8]),
                MemoryBlockSnapshot::initialized(0x402000, vec![0xc3]),
            ],
            block_names: vec![],
            block_starts: vec![],
            symbols: vec![],
            block_headers: vec![],
            instructions: vec![],
            dynamic_labels: vec![crate::code_unit_listing::LabelSnapshot { address: 0x401000, name: "DAT_00401000".into(), primary: true, id: 0 }],
            live: None,
            analysis_tasks: Vec::new(),
            analysis_task_millis: Vec::new(),
        };
        let session = UiSession::new();
        let listing = ListingController::handle(Box::new(code_unit_listing(&program, vec![])));
        let scripted = Arc::new(ScriptedProgram::default());
        let editor = ListingEditor::new(&program, scripted.clone(), listing.clone(), ProviderId(1), session.events());
        (editor, scripted, listing, session)
    }

    #[test]
    fn an_edited_units_own_dynamic_label_is_renamed() {
        let (editor, _scripted, listing, _s) = scripted_editor();
        assert_eq!(lock(&listing).model().label_at(0).map(|l| l.1), Some("DAT_00401000".to_string()));
        let done = editor.live.disassemble(0x401000, &[]);
        editor.refresh(&[], &done.ranges);
        assert_eq!(lock(&listing).model().label_at(0).map(|l| l.1), Some("LAB_00401000".to_string()), "DAT_ became code: LAB_");
    }

    #[test]
    fn a_rename_reaches_operands_that_read_through_a_pointer() {
        let (editor, scripted, _listing, _s) = scripted_editor();
        editor.rename_label(7, "renamed").unwrap();
        let reads = scripted.reads.lock().unwrap().clone();
        assert!(reads.contains(&(0x401100, 0x401100)), "the pointer unit: {reads:x?}");
        assert!(reads.contains(&(0x401000, 0x401000)), "its referrer shows [->renamed]: {reads:x?}");
        assert_eq!(reads.iter().filter(|r| **r == (0x401100, 0x401100)).count(), 1, "referrers deduplicated");
    }

    #[test]
    fn a_rename_waits_for_a_running_disassembly() {
        let (editor, _scripted, _listing, _s) = scripted_editor();
        editor.busy.store(true, std::sync::atomic::Ordering::Release);
        let err = editor.rename_label(7, "renamed").unwrap_err();
        assert!(err.contains("in progress"), "{err}");
    }

    #[test]
    fn new_instructions_merge_into_the_sorted_snapshot() {
        use crate::code_unit_listing::InstructionSnapshot;
        let i = |start: u64| InstructionSnapshot { start, len: 1, mnemonic: format!("I{start}"), operands: String::new(), references: vec![], operand_starts: vec![] };
        let merged = merge_instructions(vec![i(1), i(5), i(9)], vec![i(3), i(5), i(10)]);
        assert_eq!(merged.iter().map(|x| x.start).collect::<Vec<_>>(), vec![1, 3, 5, 9, 10]);
    }

    #[test]
    fn disassemble_needs_a_live_program_and_the_listing() {
        let s = build_demo_session();
        let names: Vec<String> = s.tool().actions().global_actions().filter_map(|id| s.tool().actions().get(id).map(|a| a.state().name().to_owned())).collect();
        assert!(!names.iter().any(|n| n == "Disassemble"), "the fixture listing has no program to disassemble");
    }

    #[test]
    fn the_startup_theme_is_announced_so_the_renderer_matches_the_chooser() {
        let s = build_demo_session();
        assert!(s.events().drain().contains(&UiEvent::ThemeChanged { dark: false }));
    }

    #[test]
    fn switch_theme_turns_the_tool_dark_and_persists() {
        let dir = std::env::temp_dir().join(format!("ghidra-ui-model-theme-{}", std::process::id()));
        let path = dir.join("tool.xml");
        let mut s = build_demo_session();
        let action = s.tool().actions().global_actions().find(|&id| s.tool().actions().get(id).is_some_and(|a| a.state().name() == "Switch Theme")).unwrap();
        let md = s.tool().actions().get(action).unwrap().state().menu_bar_data().unwrap().clone();
        assert_eq!(md.menu_path(), &["&Edit".to_string(), "Theme".to_string(), "Switch...".to_string()]);
        let ctx = ghidra_rs::docking::DefaultActionContext::new();
        s.tool_mut().actions_mut().get_mut(action).unwrap().action_performed(&ctx);
        let d = take_dialog(&s);
        assert_eq!(s.events().dialog_ok(d, "Flat Dark Theme", &[]).unwrap(), crate::dialogs::DialogReply::Close);
        assert!(s.events().drain().contains(&UiEvent::ThemeChanged { dark: true }));
        if crate::icons::default_theme_root().is_some() {
            assert!(s.icon_path("icon.plugin.symboltree.node.namespace").unwrap().ends_with("Namespace.dark.gif"));
        }
        s.save_tool_config(&path).unwrap();
        let mut s2 = build_demo_session();
        s2.events().drain();
        s2.load_tool_config(&path).unwrap();
        assert!(s2.events().drain().contains(&UiEvent::ThemeChanged { dark: true }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn g_opens_the_go_to_dialog_and_goes_there() {
        let mut s = build_demo_session();
        let (id, h) = listing(&s);
        lock(&h).set_viewport(100);
        assert!(matches!(s.tool_mut().dispatch_key(KeyStroke::new(vk::G, 0), Some(id)), DispatchResult::Performed(_)));
        let dialog = take_dialog(&s);
        assert_eq!(s.events().dialog_spec(dialog).unwrap().title, "Go To ...");
        assert_eq!(s.events().dialog_ok(dialog, "0x402000", &[]).unwrap(), crate::dialogs::DialogReply::Close);
        assert_eq!(lock(&h).cursor().map(|c| c.index), Some(12));
        assert!(s.events().drain().contains(&UiEvent::ViewChanged(id.0)));
        // the next opening offers the history
        s.tool_mut().dispatch_key(KeyStroke::new(vk::G, 0), Some(id));
        let again = take_dialog(&s);
        assert_eq!(s.events().dialog_spec(again).unwrap().combo.unwrap().items, vec!["0x402000"]);
    }

    #[test]
    fn a_go_to_with_no_results_stays_open_and_leaves_the_listing_alone() {
        let mut s = build_demo_session();
        let (id, h) = listing(&s);
        s.tool_mut().dispatch_key(KeyStroke::new(vk::G, 0), Some(id));
        let dialog = take_dialog(&s);
        for bad in ["401800", "zz"] {
            match s.events().dialog_ok(dialog, bad, &[]).unwrap() {
                crate::dialogs::DialogReply::Stay(spec) => assert_eq!(spec.status, format!("No results for {bad}")),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(lock(&h).cursor(), None);
        s.events().dialog_cancel(dialog).unwrap();
    }

    #[test]
    fn go_to_history_is_saved_with_the_tool_config() {
        let dir = std::env::temp_dir().join(format!("ghidra-ui-model-goto-{}", std::process::id()));
        let path = dir.join("tool.xml");
        let mut s = build_demo_session();
        let (id, _) = listing(&s);
        s.tool_mut().dispatch_key(KeyStroke::new(vk::G, 0), Some(id));
        let d = take_dialog(&s);
        s.events().dialog_ok(d, "402001", &[]).unwrap();
        s.save_tool_config(&path).unwrap();
        let mut s2 = build_demo_session();
        assert!(s2.load_tool_config(&path).unwrap());
        s2.tool_mut().dispatch_key(KeyStroke::new(vk::G, 0), Some(id));
        let d2 = take_dialog(&s2);
        assert_eq!(s2.events().dialog_spec(d2).unwrap().combo.unwrap().items, vec!["402001"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn alt_arrows_walk_the_history_and_follow_enablement() {
        let mut s = build_demo_session();
        let (id, h) = listing(&s);
        let back = KeyStroke::new(vk::LEFT, ALT_DOWN_MASK);
        let fwd = KeyStroke::new(vk::RIGHT, ALT_DOWN_MASK);
        assert!(!matches!(s.tool_mut().dispatch_key(back, Some(id)), DispatchResult::Performed(_)));
        h.lock().unwrap().key(crate::listing::Move::Down, false);
        h.lock().unwrap().goto_address(0x402000).unwrap();
        assert!(matches!(s.tool_mut().dispatch_key(back, Some(id)), DispatchResult::Performed(_)));
        assert_eq!(h.lock().unwrap().cursor().map(|c| c.index), Some(1));
        assert!(matches!(s.tool_mut().dispatch_key(fwd, Some(id)), DispatchResult::Performed(_)));
        assert_eq!(h.lock().unwrap().cursor().map(|c| c.index), Some(12));
    }

    #[test]
    fn ctrl_f_is_local_in_symbols_and_global_elsewhere() {
        let mut s = build_demo_session();
        let symbols = s.tool().find_provider("Demo", "Symbol Table").unwrap();
        let tree = s.tool().find_provider("Demo", "Program Tree").unwrap();
        let ctrl_f = KeyStroke::new(vk::F, CTRL_DOWN_MASK);
        let local = s.tool_mut().dispatch_key(ctrl_f, Some(symbols));
        let global = s.tool_mut().dispatch_key(ctrl_f, Some(tree));
        match (local, global) {
            (DispatchResult::Performed(a), DispatchResult::Performed(b)) => assert_ne!(a, b),
            other => panic!("{other:?}"),
        }
        let statuses: Vec<String> = s
            .events()
            .drain()
            .into_iter()
            .filter_map(|e| match e {
                UiEvent::Status(m) => Some(m),
                _ => None,
            })
            .collect();
        assert_eq!(statuses, vec!["Find in Table".to_string(), "Find".to_string()]);
    }
}
