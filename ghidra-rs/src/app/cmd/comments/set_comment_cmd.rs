//! Port of `ghidra.app.cmd.comments.SetCommentCmd`.
//!
//! # Rust shape
//!
//! The command applies to the [`ProgramDB`] the program's comments live in
//! ([`ProgramDB::set_comment`]); the code unit Java looks up is the address itself, which has to
//! be in the program's memory (every address of memory has a code unit).
//!
//! # Not ported
//!
//! * `CommentUtils.sanitize(String)` (a viewer-field class that rewrites annotation markup in
//!   the text) is not applied: the text is stored as given.
//! * The deprecated constructors taking a raw comment-type ordinal.

use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::listing::{CommentType, Program};

/// Command to set a specific type of comment on a code unit.
///
/// Port of `ghidra.app.cmd.comments.SetCommentCmd`.
pub struct SetCommentCmd {
    address: Address,
    comment_type: CommentType,
    comment: Option<String>,
    cmd_name: &'static str,
    message: Option<String>,
}

impl SetCommentCmd {
    /// Port of `SetCommentCmd(Address, CommentType, String)`: `comment` of `None` deletes the
    /// comment.
    pub fn new(address: Address, comment_type: CommentType, comment: Option<&str>) -> Self {
        SetCommentCmd {
            address,
            comment_type,
            comment: comment.map(str::to_string),
            cmd_name: if comment.is_none() { "Delete Comment" } else { "Set Comment" },
            message: None,
        }
    }

    /// Port of `getName()`.
    pub fn get_name(&self) -> &str {
        self.cmd_name
    }

    /// Port of `getStatusMsg()`: why the last [`apply`](Self::apply) failed.
    pub fn get_status_msg(&self) -> Option<&str> {
        self.message.as_deref()
    }

    /// Port of `applyTo(Program)`: sets the comment, or reports (and answers `false`) that no
    /// code unit holds the address.
    pub fn apply(&mut self, program: &ProgramDB) -> bool {
        let in_memory = Program::get_memory(program).is_some_and(|memory| memory.contains(&self.address));
        if !in_memory {
            self.message = Some(format!(
                "No Instruction or Data found for address {}  Is this address valid?",
                self.address
            ));
            return false;
        }
        if program.get_comment(self.comment_type, &self.address) != self.comment {
            program.set_comment(&self.address, self.comment_type, self.comment.as_deref());
        }
        true
    }

    /// Port of the static `createComment(Program, Address, String, CommentType)`: sets the comment
    /// of the type at the address, replacing the current one.
    pub fn create_comment(program: &ProgramDB, addr: &Address, comment: &str, comment_type: CommentType) {
        SetCommentCmd::new(addr.clone(), comment_type, Some(comment)).apply(program);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};

    fn program_with_block() -> Option<(ProgramDB, Address)> {
        let program = x86_program("set_comment_cmd", &[Block { name: ".data", start: 0x1000, bytes: &[0u8; 16], execute: false }])?;
        let start = at(&program, 0x1000);
        Some((program, start))
    }

    #[test]
    fn sets_replaces_and_deletes_a_comment() {
        let Some((program, start)) = program_with_block() else { return };
        let mut set = SetCommentCmd::new(start.clone(), CommentType::Plate, Some("first"));
        assert_eq!(set.get_name(), "Set Comment");
        assert!(set.apply(&program));
        assert_eq!(program.get_comment(CommentType::Plate, &start).as_deref(), Some("first"));

        assert!(SetCommentCmd::new(start.clone(), CommentType::Plate, Some("second")).apply(&program));
        assert_eq!(program.get_comment(CommentType::Plate, &start).as_deref(), Some("second"));
        assert_eq!(program.get_comment(CommentType::Eol, &start), None);

        let mut delete = SetCommentCmd::new(start.clone(), CommentType::Plate, None);
        assert_eq!(delete.get_name(), "Delete Comment");
        assert!(delete.apply(&program));
        assert_eq!(program.get_comment(CommentType::Plate, &start), None);
    }

    #[test]
    fn an_address_outside_memory_has_no_code_unit() {
        let Some((program, start)) = program_with_block() else { return };
        let outside = start.add(0x10_0000).unwrap();
        let mut cmd = SetCommentCmd::new(outside.clone(), CommentType::Eol, Some("x"));
        assert!(!cmd.apply(&program));
        assert!(cmd.get_status_msg().unwrap().starts_with("No Instruction or Data found for address"));
        assert_eq!(program.get_comment(CommentType::Eol, &outside), None);
    }
}
