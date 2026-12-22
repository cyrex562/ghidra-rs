use crate::format::coff::coff_file_header::CoffFileHeader;
use crate::format::coff::relocation::coff_relocation_handler::CoffRelocationHandler;
use crate::format::coff::relocation::x86_32_coff_relocation_handler::X86_32CoffRelocationHandler;
use crate::format::coff::relocation::x86_64_coff_relocation_handler::X86_64CoffRelocationHandler;

/// Gets the appropriate COFF relocation handler that is capable of relocating the COFF that is
/// defined by the given COFF file header.
///
/// Port of `CoffRelocationHandlerFactory.getHandler(CoffFileHeader)`. Java asks the
/// `ClassSearcher` for every `CoffRelocationHandler` and takes the first that
/// `canRelocate(fileHeader)`; the handlers of this crate are the list searched here. Returns
/// `None` if there is no such handler.
pub fn get_handler(file_header: &CoffFileHeader) -> Option<Box<dyn CoffRelocationHandler>> {
    let handlers: [Box<dyn CoffRelocationHandler>; 2] =
        [Box::new(X86_64CoffRelocationHandler), Box::new(X86_32CoffRelocationHandler)];
    handlers.into_iter().find(|handler| handler.can_relocate(file_header))
}
