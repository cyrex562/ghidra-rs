pub mod abstract_pty_test;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod local_process_pty_session;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod pty;
pub mod pty_child;
pub mod pty_endpoint;
pub mod pty_factory;
pub mod pty_parent;
pub mod pty_session;
pub mod shell_utils;
pub mod stream_pumper;
/// POSIX pty backend shared by `linux` and `macos`; compiled only on Unix targets.
#[cfg(unix)]
pub mod unix;
pub mod windows;

pub use local_process_pty_session::LocalProcessPtySession;
pub use pty::Pty;
pub use pty_child::{Echo, PtyChild, TermMode};
pub use pty_endpoint::PtyEndpoint;
pub use pty_factory::{local, PtyFactory, DEFAULT_COLS, DEFAULT_ROWS};
pub use pty_parent::PtyParent;
pub use pty_session::PtySession;
pub use stream_pumper::StreamPumper;
