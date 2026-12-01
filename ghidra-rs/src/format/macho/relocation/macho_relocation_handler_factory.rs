//! Port of `ghidra.app.util.bin.format.macho.relocation.MachoRelocationHandlerFactory`.
//!
//! Gets the Mach-O relocation handler able to relocate a given Mach-O. Java scans the classpath
//! (`ClassSearcher.getInstances(MachoRelocationHandler.class)`) for every handler; this port lists
//! the handlers that have been ported, in the order that scan would visit them for a build with
//! those processors (x86, then AARCH64). Handlers for ARM, PowerPC and x86-32 are not ported, so
//! a Mach-O of those machines gets no handler, as Java gives it when the processor module is
//! absent.

use crate::format::macho::mach_header::MachHeader;
use crate::format::macho::relocation::aarch64_macho_relocation_handler::Aarch64MachoRelocationHandler;
use crate::format::macho::relocation::macho_relocation_handler::MachoRelocationHandler;
use crate::format::macho::relocation::x86_64_macho_relocation_handler::X86_64MachoRelocationHandler;

/// Gets the appropriate Mach-O relocation handler that is capable of relocating the Mach-O that
/// is defined by the given Mach-O header. `None` if no such handler was found.
///
/// Java: `MachoRelocationHandlerFactory.getHandler(MachHeader)`.
pub fn get_handler(header: &MachHeader) -> Option<Box<dyn MachoRelocationHandler>> {
    let handlers: [Box<dyn MachoRelocationHandler>; 2] =
        [Box::new(X86_64MachoRelocationHandler), Box::new(Aarch64MachoRelocationHandler)];
    handlers.into_iter().find(|h| h.can_relocate(header))
}
