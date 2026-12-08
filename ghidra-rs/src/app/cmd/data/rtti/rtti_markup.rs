//! The label and plate comment the RTTI commands give the data they create. Java repeats this
//! block in each `createMarkup`; it differs only in the label, the comment's prefix and its
//! suffix.

use crate::app::cmd::data::ehdata_type_utilities;
use crate::app::cmd::data::rtti::rtti_util;
use crate::app::cmd::data::type_descriptor_model::TypeDescriptorModel;
use crate::app::util::datatype::microsoft::data_apply_options::DataApplyOptions;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;

/// Labels `address` in the class namespace of `rtti0_model` (with `label` as the symbol) and,
/// when no label was made or the label option is off, gives it the plate comment
/// `comment_prefix + <original class namespace> + "::"` followed by `comment_name` and
/// `comment_suffix`.
pub fn create_label_and_plate_comment(
    program: &ProgramDB,
    address: &Address,
    rtti0_model: &mut TypeDescriptorModel,
    apply_options: &DataApplyOptions,
    label: &str,
    comment_prefix: &str,
    comment_name: &str,
    comment_suffix: Option<&str>,
) {
    // Label
    let mut should_create_comment = true;
    if apply_options.should_create_label() {
        should_create_comment = rtti_util::create_symbol_from_demangled_type(program, address, rtti0_model, label);
    }
    // Plate Comment
    if should_create_comment {
        // comment created if a label was created, or the createLabel option is off
        let prefix = format!("{}{}::", comment_prefix, rtti_util::get_original_descriptor_type_namespace(rtti0_model));
        ehdata_type_utilities::create_plate_comment_if_needed(program, Some(&prefix), Some(comment_name), comment_suffix, address, apply_options);
    }
}
