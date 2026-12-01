//! Port of `ghidra.app.util.bin.format.macho.commands.CodeSignatureCommand`.
//!
//! Represents an `LC_CODE_SIGNATURE` `linkedit_data_command`. See [`LinkEditDataCommand`] for
//! how the inherited state is shared.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::app::util::importer::message_log::MessageLog;
use crate::format::macho::commands::codesignature::code_signature_blob_parser::{self, CodeSignatureBlob};
use crate::format::macho::commands::codesignature::code_signature_super_blob::set_big_endian;
use crate::format::macho::commands::link_edit_data_command::LinkEditDataCommand;
use crate::format::macho::commands::load_command::{LoadCommand, LoadCommandBase};
use crate::format::macho::commands::markup_support;
use crate::format::macho::mach_header::MachHeader;
use crate::format::seam_stubs::FlatProgramAPI;
use crate::program::model::address::Address;
use crate::program::model::data::data_type::DataType;
use crate::program::model::listing::program::Program;
use crate::program::model::listing::program_module::ProgramModule;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// An `LC_CODE_SIGNATURE` command.
///
/// Port of `ghidra.app.util.bin.format.macho.commands.CodeSignatureCommand`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeSignatureCommand {
    link_edit: LinkEditDataCommand,
    blob: CodeSignatureBlob,
}

impl CodeSignatureCommand {
    /// Java: `CodeSignatureCommand(BinaryReader, BinaryReader)`. The signature is always
    /// big-endian, so `data_reader` is switched to big-endian before parsing it.
    pub fn new(load_command_reader: &mut BinaryReader, data_reader: &mut BinaryReader) -> io::Result<Self> {
        let link_edit = LinkEditDataCommand::new(load_command_reader, data_reader)?;
        data_reader.set_little_endian(false);
        let blob = code_signature_blob_parser::parse(data_reader)?;
        Ok(CodeSignatureCommand { link_edit, blob })
    }

    /// The inherited `LinkEditDataCommand` state.
    pub fn link_edit(&self) -> &LinkEditDataCommand {
        &self.link_edit
    }

    /// The parsed signature blob (Java's private `blob`).
    pub fn get_blob(&self) -> &CodeSignatureBlob {
        &self.blob
    }

    fn markup_blob(
        &self,
        program: &dyn Program,
        addr: &Address,
        header: &MachHeader,
        monitor: &dyn TaskMonitor,
        log: &MessageLog,
    ) -> Result<(), String> {
        let dt = self.blob.to_data_type().map_err(|e| e.to_string())?;
        let d = markup_support::create_data(program, addr, dt, -1).map_err(|e| e.to_string())?;
        if let Some(data) = d.data {
            set_big_endian(data)?;
        }
        self.blob.markup(program, addr, header, monitor, log);
        Ok(())
    }
}

impl StructConverter for CodeSignatureCommand {
    /// Java: the inherited `LinkEditDataCommand.toDataType()`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        self.link_edit.to_data_type()
    }
}

impl LoadCommand for CodeSignatureCommand {
    fn base(&self) -> &LoadCommandBase {
        self.link_edit.base()
    }

    fn get_command_name(&self) -> String {
        self.link_edit.get_command_name()
    }

    fn get_linker_data_offset(&self) -> i64 {
        self.link_edit.dataoff()
    }

    fn get_linker_data_size(&self) -> i64 {
        self.link_edit.datasize()
    }

    fn markup(
        &self,
        program: &dyn Program,
        header: &MachHeader,
        source: Option<&str>,
        monitor: &dyn TaskMonitor,
        log: &MessageLog,
    ) -> Result<(), CancelledException> {
        let Some(addr) =
            self.file_offset_to_address(program, header, self.link_edit.dataoff(), self.link_edit.datasize())
        else {
            return Ok(());
        };
        self.link_edit.markup(program, header, source, monitor, log)?;
        if self.markup_blob(program, &addr, header, monitor, log).is_err() {
            log.append_msg_from(
                Some("CodeSignatureCommand"),
                &format!("Failed to markup: {}", self.get_contextual_name(source, None)),
            );
        }
        Ok(())
    }

    fn markup_raw_binary(
        &self,
        header: &MachHeader,
        api: &dyn FlatProgramAPI,
        base_address: &Address,
        parent_module: &mut dyn ProgramModule,
        monitor: &dyn TaskMonitor,
        log: &MessageLog,
    ) {
        self.link_edit.markup_raw_binary(header, api, base_address, parent_module, monitor, log);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::macho::commands::codesignature::code_signature_blob_parser::test_support::signature;
    use crate::program::model::listing::CommentType;
    use crate::format::macho::commands::link_edit_data_command::test_support::link_edit_bytes;
    use crate::format::macho::commands::load_command_types::LC_CODE_SIGNATURE;

    #[test]
    fn parses_big_endian_signature_from_little_endian_image() {
        let sig = signature();
        let mut b = link_edit_bytes(LC_CODE_SIGNATURE, 16, sig.len() as u32);
        b.raw(&sig);
        let mut lc = BinaryReader::from_bytes(b.buf, true);
        let mut data = lc.clone_reader();
        let cmd = CodeSignatureCommand::new(&mut lc, &mut data).unwrap();
        assert!(lc.is_little_endian(), "only the data reader switches endianness");
        assert!(matches!(cmd.get_blob(), CodeSignatureBlob::SuperBlob(_)));
        assert_eq!(cmd.get_linker_data_size(), sig.len() as i64);
        assert_eq!(cmd.get_command_type() as u32, LC_CODE_SIGNATURE);
    }

    #[test]
    fn markup_lays_down_the_blobs_the_code_directory_strings_and_the_hashes() {
        use crate::format::macho::commands::markup_support::test_support::program_with_bytes;
        use crate::format::macho::mach_header::test_support::{provider, Bytes};
        use crate::format::macho::mach_constants::MH_CIGAM_64;
        use crate::util::task::DummyMonitor;

        let sig = signature();
        let mut b = link_edit_bytes(LC_CODE_SIGNATURE, 16, sig.len() as u32);
        b.raw(&sig);
        let mut lc = BinaryReader::from_bytes(b.buf, true);
        let mut data = lc.clone_reader();
        let cmd = CodeSignatureCommand::new(&mut lc, &mut data).unwrap();

        let (program, space) = program_with_bytes(sig.clone(), 0x2000);
        let mut image = Bytes::new(true);
        image.u32(MH_CIGAM_64.swap_bytes()).u32(0x0100_0007).u32(3).u32(2).u32(0).u32(0).u32(0).u32(0);
        let header = MachHeader::new(provider(image.buf)).unwrap();
        let log = MessageLog::new();
        cmd.markup_blob(&program, &space.address(0x2000), &header, &DummyMonitor, &log).unwrap();

        // the super blob, then the code directory and the requirements blob it indexes
        let at = |a: i64| program.defined_data_at(&space.address(a)).map(|d| (d.data_type().get_name().to_string(), d.length()));
        assert_eq!(at(0x2000), Some(("CS_SuperBlob".to_string(), 12 + 2 * 8)));
        let (name, _) = at(0x2000 + 28).expect("the code directory");
        assert_eq!(name, "CS_CodeDirectory");
        // identifier string and the hash array, with the pre comments Java puts on them
        let code_directory = 0x2000 + 28;
        let ident = program.defined_data_at(&space.address(code_directory + 88)).expect("the identifier");
        assert_eq!(ident.length(), "com.ex".len() + 1);
        assert_eq!(
            program.get_comment(CommentType::Pre, &space.address(code_directory + 88)).as_deref(),
            Some("CS_CodeDirectory identifer")
        );
        let hashes = program.defined_data_at(&space.address(code_directory + 96)).expect("the hashes");
        assert_eq!(hashes.length(), 64);
        assert_eq!(
            program.get_comment(CommentType::Pre, &space.address(code_directory + 96)).as_deref(),
            Some("CS_CodeDirectory hashes")
        );
        assert!(!log.to_string().contains("Failed"), "{log}");
    }
}
