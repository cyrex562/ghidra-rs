//! Toolkit-neutral UI model for ghidra-rs.
//!
//! This crate is the contract between the Rust model and any renderer (the
//! `ghidra-qt` shell). It must never depend on Qt, egui or any other UI
//! toolkit. See `docs/superpowers/specs/2026-10-01-qt6-ui-design.md`.

pub mod archive_import;
pub mod code_unit_listing;
pub mod demo;
pub mod decompiler_window;
pub mod demo_tool;
mod events;
pub mod dialogs;
pub mod edit_label_dialog;
pub mod function_window;
pub mod go_to_dialog;
pub mod icons;
pub mod listing;
pub mod listing_controller;
pub mod listing_scroll;
pub mod listing_selection;
pub mod program_edit;
pub mod symbol_tree;
pub mod program_import;
pub mod theme;
pub mod menus;
pub mod options_dialog;
pub mod symbol_table;
mod session;
mod view_kind;
mod view_models;

pub use events::{TaskKind, UiEvent, UiEventQueue, WakeHandle};
pub use session::{ConfigState, LocationFollower, LocationNotifier, NodeFollower, PaneViewIds, UiSession, ViewModelBox};
pub use view_kind::ViewKind;
pub use view_models::{CellValue, FormField, FormFieldKind, FormModel, NodeId, StyledRun, TableModel, TextModel, TreeModel};
