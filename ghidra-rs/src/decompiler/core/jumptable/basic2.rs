//! A basic jump-table model with an added default address path (`JumpBasic2`).
//!
//! The model expects two paths to the switch, one from a default value, one from the other
//! values that hit the switch. If A is the guarding control-flow block, C is the block setting the
//! default value, and S the switch block itself, one of these situations is expected:
//!   - A -> C or S  and  C -> S
//!   - A -> C or D  and  C -> S  D -> S
//!   - C -> S and S -> A   A -> S or "out of loop", i.e. S is in a loop, and the guard block
//!     doubles as the loop condition
//!
//! It builds on the analysis performed for [`JumpBasic`], which fails because there are too many
//! paths to the `BRANCHIND`, preventing the guards from being interpreted properly, and reuses
//! the path meld of that failed attempt.

use crate::decompiler::core::funcdata::{FuncEnv, Funcdata};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::basic::JumpBasic;
use super::error::{JumpError, JumpResult};
use super::model::JumpModel;
use super::path_meld::PathMeld;
use super::values::{JumpValues, JumpValuesRangeDefault};

/// The basic model with a default value path (`JumpBasic2`); extends [`JumpBasic`] by holding it.
#[derive(Clone, Debug, Default)]
pub struct JumpBasic2 {
    pub(super) basic: JumpBasic,
    /// The extra varnode holding the default value.
    extravn: Option<VarnodeId>,
    /// The set of paths that produce non-default addresses.
    orig_path_meld: PathMeld,
}

impl JumpBasic2 {
    /// A fresh model (`JumpBasic2(jt)`).
    pub fn new() -> JumpBasic2 {
        JumpBasic2::default()
    }

    /// Pass in the prior path meld calculation, the one at the point where the basic model
    /// failed (`initializeStart`).
    pub fn initialize_start(&mut self, p_meld: &PathMeld) {
        if p_meld.is_empty() {
            self.extravn = None;
            return;
        }
        // Initialize at the point where the JumpBasic model failed
        self.extravn = Some(p_meld.varnode(p_meld.num_common_varnode() - 1));
        self.orig_path_meld.set_from(p_meld);
    }

    /// Try to recover a jump table using the second model (`recoverModel`): there is a guard on
    /// the main switch variable; along one path an intermediate value is set to a default
    /// constant; along the other path the intermediate value results in a straight line
    /// calculation from the switch variable; the two-pathed intermediate value comes together in
    /// a `MULTIEQUAL`, and a straight-line calculation leads to the `BRANCHIND`.
    pub(super) fn recover_model(
        &mut self,
        fd: &Funcdata,
        env: &FuncEnv<'_, '_>,
        indop: OpId,
        previous: Option<&JumpModel>,
        maxtablesize: u64,
        partial: bool,
    ) -> JumpResult<bool> {
        let ir = &fd.graph.ir;
        let blocks = &fd.graph.blocks;
        // We piggy back on the partial calculation from the basic model to see if we have the
        // MULTIEQUAL
        let Some(joinvn) = self.extravn else { return Ok(false) }; // extravn is as far back as model 1 could trace
        if !ir.vbank[joinvn].is_written() {
            return Ok(false);
        }
        let Some(multiop) = ir.vbank[joinvn].def() else { return Ok(false) };
        let m = &ir.obank[multiop];
        if m.code() != OpCode::CpuiMultiequal {
            return Ok(false);
        }
        if m.num_input() != 2 {
            return Ok(false); // Must be exactly 2 paths
        }
        // Search for a constant along one of the paths
        let mut found: Option<(usize, u64)> = None;
        for path in 0..2 {
            let Some(vn) = m.input(path) else { continue };
            if !ir.vbank[vn].is_written() {
                continue;
            }
            let Some(copyop) = ir.vbank[vn].def() else { continue };
            if ir.obank[copyop].code() != OpCode::CpuiCopy {
                continue;
            }
            let Some(othervn) = ir.obank[copyop].input(0) else { continue };
            if ir.vbank[othervn].is_constant() {
                found = Some((path, ir.vbank[othervn].offset()));
                break;
            }
        }
        let Some((path, extravalue)) = found else { return Ok(false) };
        let multi_block = m.parent().ok_or_else(|| JumpError::low("MULTIEQUAL is not in a block"))?;
        let rootbl = blocks[multi_block].in_block(1 - path);
        let pathout = blocks[multi_block].in_rev_index(1 - path);
        let mut jdef = JumpValuesRangeDefault::new();
        jdef.set_extra_value(extravalue);
        jdef.set_default_vn(joinvn); // Emulate the default calculation from the join point
        jdef.set_default_op(self.orig_path_meld.op(self.orig_path_meld.num_ops() - 1));
        self.basic.jrange = Some(JumpValues::Default(jdef));

        self.basic.find_determining_varnodes(ir, multiop, 1 - path)?;
        self.basic.find_normalized(fd, env, rootbl, Some(pathout), previous, maxtablesize, partial, indop)?;
        if self.basic.jrange.as_ref().map_or(0, JumpValues::size) > maxtablesize {
            return Ok(false); // We didn't find a good range
        }

        // Insert the final sequence of operations, after the MULTIEQUAL, for constructing the address
        self.basic.path_meld.append(&self.orig_path_meld);
        self.basic.varnode_index += self.orig_path_meld.num_common_varnode(); // index is pushed up by the append
        Ok(true)
    }

    /// Does the block that defines the normalized switch variable dominate the block containing
    /// the switch (`checkNormalDominance`)?
    fn check_normal_dominance(&self, fd: &Funcdata) -> bool {
        let ir = &fd.graph.ir;
        let Some(normalvn) = self.basic.normalvn else { return false };
        if ir.vbank[normalvn].is_input() {
            return true;
        }
        let Some(defblock) = ir.vbank[normalvn].def().and_then(|d| ir.obank[d].parent()) else { return false };
        let mut switchblock = ir.obank[self.basic.path_meld.op(0)].parent();
        while let Some(sb) = switchblock {
            if sb == defblock {
                return true;
            }
            switchblock = fd.graph.blocks[sb].immed_dom();
        }
        false
    }

    /// Recover the unnormalized switch variable (`findUnnormalized`).
    pub(super) fn find_unnormalized(&mut self, fd: &Funcdata, maxaddsub: u32, maxleftright: u32, maxext: u32) -> JumpResult<()> {
        let ir = &fd.graph.ir;
        self.basic.normalvn = Some(self.basic.path_meld.varnode(self.basic.varnode_index)); // Normalized switch variable
        if self.check_normal_dominance(fd) {
            // If the normal switch variable dominates the switch itself we can use the basic
            // form of calculating the unnormalized
            return self.basic.find_unnormalized(fd, maxaddsub, maxleftright, maxext);
        }

        // We have the unusual situation that we must go BACKWARD from the unnormalized
        // variable to get to the normalized variable
        let extravn = self.extravn.ok_or_else(|| JumpError::low("Backward normalization not implemented"))?;
        self.basic.switchvn = Some(extravn);
        let multiop = ir.vbank[extravn].def().ok_or_else(|| JumpError::low("Backward normalization not implemented"))?; // Already tested that this is a MULTIEQUAL with 2 inputs
        let m = &ir.obank[multiop];
        if m.input(0) == self.basic.normalvn || m.input(1) == self.basic.normalvn {
            self.basic.normalvn = Some(extravn); // No value difference between normalized and unnormalized
            Ok(())
        } else {
            Err(JumpError::low("Backward normalization not implemented"))
        }
    }

    /// The permanent part of the model (`clone`): only the value iterator.
    pub(super) fn clone_model(&self) -> JumpBasic2 {
        JumpBasic2 { basic: self.basic.clone_model(), ..JumpBasic2::default() }
    }

    /// Clear the instance-specific parts of the model (`clear`).
    pub(super) fn clear(&mut self) {
        self.extravn = None;
        self.orig_path_meld.clear();
        self.basic.clear();
    }
}
