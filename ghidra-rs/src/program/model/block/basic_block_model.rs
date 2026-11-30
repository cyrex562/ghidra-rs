//! The basic block model: [`SimpleBlockModel`] where calls do not end a block.

use crate::program::database::program_db::ProgramDB;
use crate::program::model::block::simple_block_model::SimpleBlockModel;

/// Display name of the basic block model. Port of `BasicBlockModel.NAME`.
pub const NAME: &str = "Basic Block";

/// The basic block model of `program`. Port of `new BasicBlockModel(program)`.
///
/// Java's `BasicBlockModel extends SimpleBlockModel`, overriding only `hasEndOfBlockFlow` so
/// that just jumps and terminators (local flow) end a block. That is the model's
/// [`BlockModelKind::Basic`](crate::program::model::block::simple_block_model::BlockModelKind::Basic)
/// rule; this builds it.
pub fn new(program: &ProgramDB) -> SimpleBlockModel {
    SimpleBlockModel::new_basic(program)
}
