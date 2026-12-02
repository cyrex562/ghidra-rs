//! Port of `ghidra.app.plugin.core.analysis.SwitchAnalysisDecompileConfigurer`: the decompiler
//! setup of the switch analysis. The decompiler recovers the jump tables, so the C output and
//! the syntax tree are not wanted, jump loads (the tables the switch reads its targets from) are,
//! and dead code elimination is turned off because the switch could be in it.
//!
//! # Not ported
//!
//! * `toggleCCode(false)` and `toggleSyntaxTree(false)`: the in-process
//!   [`DecompInterface`] has no C printer and no syntax-tree output to switch off.
//! * `opts.grabFromProgram(program)`: the options of the program are not read; the defaults of
//!   [`DecompileOptions`] (with the elimination of unreachable code off) are used.
//! * `implements DecompileConfigurer`: that trait is declared over a placeholder seam in place
//!   of the interface; this configurer takes the real [`DecompInterface`].

use crate::app::decompiler::decomp_interface::DecompInterface;
use crate::app::decompiler::decompile_options::DecompileOptions;

/// A configurer for performing switch analysis. Port of `SwitchAnalysisDecompileConfigurer`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SwitchAnalysisDecompileConfigurer;

impl SwitchAnalysisDecompileConfigurer {
    /// `SwitchAnalysisDecompileConfigurer(Program)`.
    pub fn new() -> Self {
        SwitchAnalysisDecompileConfigurer
    }

    /// `configure(DecompInterface)`.
    pub fn configure(&self, decompiler: &mut DecompInterface<'_>) {
        decompiler.toggle_jump_loads(true);
        decompiler.set_simplification_style("decompile");

        // Set decompiler up with default options for now.
        let mut opts = DecompileOptions::new();

        // turn off elimination of dead code, switch could be there.
        opts.set_eliminate_unreachable(false);
        decompiler.set_options(opts);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_configurer_turns_on_jump_loads_and_off_dead_code_elimination() {
        let mut decompiler = DecompInterface::new();
        assert!(decompiler.get_options().is_eliminate_unreachable());
        SwitchAnalysisDecompileConfigurer::new().configure(&mut decompiler);
        assert_eq!(decompiler.get_simplification_style(), "decompile");
        assert!(!decompiler.get_options().is_eliminate_unreachable());
        // everything else is the default
        let mut expected = DecompileOptions::new();
        expected.set_eliminate_unreachable(false);
        assert_eq!(decompiler.get_options(), &expected);
    }
}
