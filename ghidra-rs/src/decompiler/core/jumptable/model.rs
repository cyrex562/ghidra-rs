//! A jump-table execution model (`JumpModel` and `JumpModelTrivial` of `jumptable.hh/.cc`).
//!
//! The model concepts include:
//!   - the *address table*, the set of destination addresses the jump table can produce,
//!   - the *normalized switch variable*, the varnode with the most restricted set of values used
//!     by the model to produce the destination addresses,
//!   - the *unnormalized switch variable*, the varnode being switched on, as seen in the
//!     decompiler output,
//!   - *case labels*, switch variable values associated with specific destination addresses,
//!   - *guards*, `CBRANCH` ops that enforce the normalized switch variable's value range.
//!
//! The five C++ implementers are the variants of [`JumpModel`]; `JumpBasic2` and
//! `JumpBasicOverride` hold a [`JumpBasic`] where C++ inherits from it.

use crate::decompiler::core::address::Address;
use crate::decompiler::core::space_manager::RegisterLookup;
use crate::decompiler::core::emulate::LoadTable;
use crate::decompiler::core::funcdata::{FuncEnv, FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::encoder::Encoder;

use super::assisted::JumpAssisted;
use super::basic::JumpBasic;
use super::basic2::JumpBasic2;
use super::error::{JumpError, JumpResult};
use super::override_model::JumpBasicOverride;
use super::table::JumpTable;
use super::values::JumpValues;

/// A trivial jump-table model, where the `BRANCHIND` input varnode is the switch variable
/// (`JumpModelTrivial`).
///
/// It recovers the possible values from the existing block structure. This is used when the flow
/// following fork recovers destination addresses, but the switch normalization action is unable
/// to recover the model.
#[derive(Clone, Debug, Default)]
pub struct JumpModelTrivial {
    /// Number of addresses in the table as reported by the `JumpTable`.
    size: usize,
}

impl JumpModelTrivial {
    /// A fresh trivial model (`JumpModelTrivial(jt)`).
    pub fn new() -> JumpModelTrivial {
        JumpModelTrivial::default()
    }

    fn recover_model(&mut self, fd: &Funcdata, indop: OpId, num_entries: usize) -> JumpResult<bool> {
        let bl = fd.graph.ir.obank[indop].parent().ok_or_else(|| JumpError::low("BRANCHIND is not in a block"))?;
        self.size = fd.graph.blocks[bl].size_out();
        Ok(self.size != 0 && self.size <= num_entries)
    }

    fn build_addresses(&self, fd: &Funcdata, indop: OpId, addresstable: &mut Vec<Address>) -> JumpResult<()> {
        addresstable.clear();
        let bl = fd.graph.ir.obank[indop].parent().ok_or_else(|| JumpError::low("BRANCHIND is not in a block"))?;
        for i in 0..fd.graph.blocks[bl].size_out() {
            let outbl = fd.graph.blocks[bl].out_block(i);
            addresstable.push(fd.graph.blocks.get_start(outbl));
        }
        Ok(())
    }
}

/// A jump-table model (`JumpModel`): the way the table is implemented in code, and how it is
/// recovered in stages.
#[derive(Clone, Debug)]
pub enum JumpModel {
    /// The `BRANCHIND` input is the switch variable ([`JumpModelTrivial`]).
    Trivial(JumpModelTrivial),
    /// A guarded straight-line calculation ([`JumpBasic`]).
    Basic(JumpBasic),
    /// The basic model with a default value path ([`JumpBasic2`]).
    Basic2(JumpBasic2),
    /// A manually specified address table ([`JumpBasicOverride`]).
    Override(JumpBasicOverride),
    /// A jump-assist pseudo-op describes the table ([`JumpAssisted`]).
    Assisted(JumpAssisted),
}

impl JumpModel {
    /// Was this model manually overridden (`isOverride`)?
    pub fn is_override(&self) -> bool {
        matches!(self, JumpModel::Override(_))
    }

    /// The number of entries in the address table (`getTableSize`).
    pub fn table_size(&self) -> usize {
        match self {
            JumpModel::Trivial(t) => t.size,
            JumpModel::Basic(b) => b.table_size(),
            JumpModel::Basic2(b) => b.basic.table_size(),
            JumpModel::Override(o) => o.table_size(),
            JumpModel::Assisted(a) => a.table_size(),
        }
    }

    /// The normalized value iterator of the models that have one (`getValueRange`).
    pub fn value_range(&self) -> Option<&JumpValues> {
        match self {
            JumpModel::Basic(b) => b.value_range(),
            JumpModel::Basic2(b) => b.basic.value_range(),
            JumpModel::Override(o) => o.basic.value_range(),
            _ => None,
        }
    }

    /// The paths to the switch of the models built on [`JumpBasic`].
    pub fn path_meld(&self) -> Option<&super::path_meld::PathMeld> {
        match self {
            JumpModel::Basic(b) => Some(b.path_meld()),
            JumpModel::Basic2(b) => Some(b.basic.path_meld()),
            JumpModel::Override(o) => Some(o.basic.path_meld()),
            _ => None,
        }
    }

    /// The normalized switch variable of the models built on [`JumpBasic`], once recovered.
    pub fn normalized_varnode(&self) -> Option<VarnodeId> {
        match self {
            JumpModel::Basic(b) => b.normalized_varnode(),
            JumpModel::Basic2(b) => b.basic.normalized_varnode(),
            JumpModel::Override(o) => o.basic.normalized_varnode(),
            _ => None,
        }
    }

    /// The unnormalized switch variable of the models built on [`JumpBasic`], once recovered.
    pub fn unnormalized_varnode(&self) -> Option<VarnodeId> {
        match self {
            JumpModel::Basic(b) => b.unnormalized_varnode(),
            JumpModel::Basic2(b) => b.basic.unnormalized_varnode(),
            JumpModel::Override(o) => o.basic.unnormalized_varnode(),
            _ => None,
        }
    }

    /// Attempt to recover the details of the model, given a specific `BRANCHIND` (`recoverModel`):
    /// generally the normalized switch variable and any guards. `previous` is a previously
    /// recovered model of the same switch to match, if any (the released source passes it instead
    /// of the expected table size), `num_entries` is the number of entries of the owning table
    /// (`JumpTable::numEntries`, which only the trivial model looks at), `maxtablesize` the maximum
    /// allowed, and `partial` whether the owning table is incomplete (`JumpTable::isPartial`).
    /// Returns `true` if the details were recovered.
    #[allow(clippy::too_many_arguments)]
    pub fn recover_model(
        &mut self,
        fd: &Funcdata,
        env: &FuncEnv<'_, '_>,
        indop: OpId,
        previous: Option<&JumpModel>,
        num_entries: usize,
        maxtablesize: u64,
        partial: bool,
    ) -> JumpResult<bool> {
        match self {
            JumpModel::Trivial(t) => t.recover_model(fd, indop, num_entries),
            JumpModel::Basic(b) => b.recover_model(fd, env, indop, previous, maxtablesize, partial),
            JumpModel::Basic2(b) => b.recover_model(fd, env, indop, previous, maxtablesize, partial),
            JumpModel::Override(o) => o.recover_model(fd, env, indop),
            JumpModel::Assisted(a) => a.recover_model(fd, env, indop, previous, maxtablesize),
        }
    }

    /// The basic model this one is, or is built on (what `dynamic_cast<const JumpBasic *>` finds):
    /// the basic model itself and the models derived from it, none for the trivial and the
    /// assisted ones.
    pub(super) fn as_basic(&self) -> Option<&JumpBasic> {
        match self {
            JumpModel::Basic(b) => Some(b),
            JumpModel::Basic2(b) => Some(&b.basic),
            JumpModel::Override(o) => Some(&o.basic),
            JumpModel::Trivial(_) | JumpModel::Assisted(_) => None,
        }
    }

    /// Construct the explicit list of target addresses (the address table) from the model
    /// (`buildAddresses`). The addresses all come from the `BRANCHIND` and may not be deduped;
    /// alternate guard destinations are not yet included. `loadpoints`/`loadcounts` collect the
    /// `LOAD` table information and the number of `LOAD`s per switch value, if given.
    pub fn build_addresses(
        &mut self,
        fd: &Funcdata,
        env: &FuncEnv<'_, '_>,
        indop: OpId,
        addresstable: &mut Vec<Address>,
        loadpoints: Option<&mut Vec<LoadTable>>,
        loadcounts: Option<&mut Vec<usize>>,
    ) -> JumpResult<()> {
        match self {
            JumpModel::Trivial(t) => t.build_addresses(fd, indop, addresstable),
            JumpModel::Basic(b) => b.build_addresses(fd, env, indop, addresstable, loadpoints, loadcounts),
            JumpModel::Basic2(b) => b.basic.build_addresses(fd, env, indop, addresstable, loadpoints, loadcounts),
            JumpModel::Override(o) => {
                o.build_addresses(addresstable);
                Ok(())
            }
            JumpModel::Assisted(a) => a.build_addresses(fd, env, indop, addresstable),
        }
    }

    /// Recover the unnormalized switch variable, which must come after the normalized one; the
    /// arithmetic, shift and extension operations walked back over are limited
    /// (`findUnnormalized`).
    pub fn find_unnormalized(&mut self, fd: &Funcdata, maxaddsub: u32, maxleftright: u32, maxext: u32) -> JumpResult<()> {
        match self {
            JumpModel::Trivial(_) | JumpModel::Assisted(_) => Ok(()),
            JumpModel::Basic(b) => b.find_unnormalized(fd, maxaddsub, maxleftright, maxext),
            JumpModel::Basic2(b) => b.find_unnormalized(fd, maxaddsub, maxleftright, maxext),
            JumpModel::Override(o) => o.basic.find_unnormalized(fd, maxaddsub, maxleftright, maxext),
        }
    }

    /// Recover the case labels associated with the address table, in the order of the value
    /// iterator of `orig` (`buildLabels`). The unnormalized switch variable must be recovered.
    pub fn build_labels(
        &self,
        fd: &mut Funcdata,
        env: &FuncEnv<'_, '_>,
        addresstable: &[Address],
        label: &mut Vec<u64>,
        orig: Option<&JumpModel>,
    ) -> JumpResult<()> {
        match self {
            JumpModel::Trivial(_) => {
                for a in addresstable {
                    label.push(a.offset); // The address itself is the label
                }
                Ok(())
            }
            JumpModel::Basic(b) => b.build_labels(fd, env, addresstable, label, orig.unwrap_or(self)),
            JumpModel::Basic2(b) => b.basic.build_labels(fd, env, addresstable, label, orig.unwrap_or(self)),
            JumpModel::Override(o) => o.build_labels(fd, env, addresstable, label),
            JumpModel::Assisted(a) => match orig.unwrap_or(self) {
                JumpModel::Assisted(o) => a.build_labels(fd, env, label, o),
                _ => Err(JumpError::low("JumpAssisted table size changed during recovery")),
            },
        }
    }

    /// Do the normalization of the switch specific to the model: the ops that calculate the
    /// destination are removed so it looks like the `BRANCHIND` takes the switch variable as an
    /// input and interprets its values to reach the destination. Returns the final unnormalized
    /// switch variable (`foldInNormalization`).
    pub fn fold_in_normalization(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        indop: OpId,
    ) -> JumpResult<Option<VarnodeId>> {
        match self {
            JumpModel::Trivial(_) => Ok(None),
            JumpModel::Basic(b) => b.fold_in_normalization(fd, env, indop),
            JumpModel::Basic2(b) => b.basic.fold_in_normalization(fd, env, indop),
            JumpModel::Override(o) => o.basic.fold_in_normalization(fd, env, indop),
            JumpModel::Assisted(a) => a.fold_in_normalization(fd, env),
        }
    }

    /// Eliminate any guard code involved in computing the switch destination: the `BRANCHIND`
    /// now encompasses the guard function (`foldInGuards`). `jump` is the table that owns this
    /// model, which must have taken the model out of its slot for the call.
    pub fn fold_in_guards(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, jump: &mut JumpTable) -> JumpResult<bool> {
        match self {
            JumpModel::Trivial(_) | JumpModel::Override(_) => Ok(false),
            JumpModel::Basic(b) => b.fold_in_guards(fd, env, jump, false),
            JumpModel::Basic2(b) => b.basic.fold_in_guards(fd, env, jump, true),
            JumpModel::Assisted(a) => Ok(a.fold_in_guards(jump)),
        }
    }

    /// Perform a sanity check on the recovered addresses, possibly cutting the table (and the
    /// model) short (`sanityCheck`). `loadcounts` (if given) says that `LOAD` addresses were
    /// collected in `loadpoints`, which are cut to match. Returns `true` if at least some of the
    /// addresses are reasonable.
    pub fn sanity_check(
        &mut self,
        env: &FuncEnv<'_, '_>,
        addresstable: &mut Vec<Address>,
        loadpoints: &mut Vec<LoadTable>,
        loadcounts: Option<&[usize]>,
    ) -> bool {
        match self {
            JumpModel::Basic(b) => b.sanity_check(env, addresstable, loadpoints, loadcounts),
            JumpModel::Basic2(b) => b.basic.sanity_check(env, addresstable, loadpoints, loadcounts),
            JumpModel::Trivial(_) | JumpModel::Override(_) | JumpModel::Assisted(_) => true,
        }
    }

    /// Clone the permanent part of the model (`clone`).
    pub fn clone_model(&self) -> JumpModel {
        match self {
            JumpModel::Trivial(t) => JumpModel::Trivial(JumpModelTrivial { size: t.size }),
            JumpModel::Basic(b) => JumpModel::Basic(b.clone_model()),
            JumpModel::Basic2(b) => JumpModel::Basic2(b.clone_model()),
            JumpModel::Override(o) => JumpModel::Override(o.clone_model()),
            JumpModel::Assisted(a) => JumpModel::Assisted(a.clone_model()),
        }
    }

    /// Clear any non-permanent aspects of the model (`clear`).
    pub fn clear(&mut self) {
        match self {
            JumpModel::Trivial(_) => {}
            JumpModel::Basic(b) => b.clear(),
            JumpModel::Basic2(b) => b.clear(),
            JumpModel::Override(o) => o.clear(),
            JumpModel::Assisted(a) => a.clear(),
        }
    }

    /// Encode the model to a stream (`encode`): only the override has anything to say.
    pub fn encode(&self, encoder: &mut dyn Encoder, spaces: &AddrSpaceManager) -> JumpResult<()> {
        match self {
            JumpModel::Override(o) => o.encode(encoder, spaces),
            _ => Ok(()),
        }
    }

    /// Decode the model from a stream (`decode`): only the override has anything to read.
    pub fn decode(&mut self, decoder: &dyn Decoder, spaces: &mut AddrSpaceManager, regs: &dyn RegisterLookup) -> JumpResult<()> {
        match self {
            JumpModel::Override(o) => o.decode(decoder, spaces, regs),
            _ => Ok(()),
        }
    }
}
