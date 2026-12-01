//! Ported from `ghidra.app.plugin.exceptionhandlers.gcc.DwarfDecoderFactory`.
//!
//! Generates [`DwarfEHDecoder`]s suitable for the various pointer encodings.
//!
//! The Java class has only static members (the `getDecoder` lookup, its cache, and the decoder
//! classes themselves, which [`DwarfEHDecoder`] folds into one type), so this is a module with
//! no type of that name.

use crate::app::plugin::exceptionhandlers::gcc::{DwarfEHDecoder, DwarfEhDataApplicationMode, DwarfEhDataDecodeFormat};

/// Gets the appropriate decoder for the given 8-bit mode; mode is parsed into decode format,
/// application mode, and indirection flag: `getDecoder(int)`.
///
/// The low nibble is the format, bits 4-6 the application mode and bit 7 the indirect flag. A
/// format or application mode with no such code decodes as `DW_EH_PE_omit` and
/// `DW_EH_PE_absptr` respectively (Java's `valueOf` answers `null` and the decoders treat `null`
/// that way), and `0xFF` is `DW_EH_PE_omit` outright.
pub fn get_decoder(mode: i32) -> DwarfEHDecoder {
    let format = (mode & 0x0F) as u8;
    let application = (mode & 0x70) as u8;
    let is_indirect = (mode & 0x80) == 0x80;

    if (mode & 0xFF) == 0xFF {
        return DwarfEHDecoder::new(DwarfEhDataDecodeFormat::Omit, Some(DwarfEhDataApplicationMode::Omit), false);
    }

    let style = DwarfEhDataDecodeFormat::from_code(format).unwrap_or(DwarfEhDataDecodeFormat::Omit);
    DwarfEHDecoder::new(style, DwarfEhDataApplicationMode::from_code(application), is_indirect)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mode_byte_is_split_into_format_application_and_indirection() {
        let d = get_decoder(0x9b);
        assert_eq!(d.get_data_format(), DwarfEhDataDecodeFormat::Sdata4);
        assert_eq!(d.get_data_application_mode(), DwarfEhDataApplicationMode::PcRel);
        assert!(d.is_indirect());

        let d = get_decoder(0x3b);
        assert_eq!(d.get_data_application_mode(), DwarfEhDataApplicationMode::DataRel);
        assert!(!d.is_indirect());
        assert_eq!(get_decoder(0x00).get_data_format(), DwarfEhDataDecodeFormat::AbsPtr);
        assert_eq!(get_decoder(0x03).get_data_format(), DwarfEhDataDecodeFormat::Udata4);
    }

    #[test]
    fn omit_and_unknown_formats_decode_as_omit() {
        for mode in [0xff, 0x0f, 0x05, 0x06, 0x07, 0x0d, 0x0e] {
            assert_eq!(get_decoder(mode).get_data_format(), DwarfEhDataDecodeFormat::Omit, "{mode:#x}");
        }
        assert_eq!(get_decoder(0xff).get_data_application_mode(), DwarfEhDataApplicationMode::Omit);
        // an unknown application mode falls back to absptr
        assert_eq!(get_decoder(0x6b).get_data_application_mode(), DwarfEhDataApplicationMode::AbsPtr);
    }
}
