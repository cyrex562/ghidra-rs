//! `ParameterPieces`, `PrototypePieces` and the context storage assignment runs in.

use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::space_manager::{AddrSpaceManager, JoinRecord, RegisterLookup};
use crate::decompiler::core::types::{TypeFactory, TypeId};

use super::proto_model::ModelId;

/// Flags of a [`ParameterPieces`] (the C++ anonymous enumeration).
pub mod piece_flags {
    /// Parameter is the "this" pointer.
    pub const ISTHIS: u32 = 1;
    /// Parameter is a hidden pointer to the return value (mirrors `Varnode::hiddenretparm`).
    pub const HIDDENRETPARM: u32 = 2;
    /// Parameter is an indirect pointer to the true parameter (mirrors `Varnode::indirectstorage`).
    pub const INDIRECTSTORAGE: u32 = 4;
    /// The parameter's name is locked (mirrors `Varnode::namelock`).
    pub const NAMELOCK: u32 = 8;
    /// The parameter's data-type is locked (mirrors `Varnode::typelock`).
    pub const TYPELOCK: u32 = 16;
    /// The size of the parameter is locked (but not the data-type).
    pub const SIZELOCK: u32 = 32;
}

/// Basic elements of a parameter: address, data-type, properties (`ParameterPieces`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParameterPieces {
    /// Storage address of the parameter; the invalid address if no storage has been assigned.
    pub addr: Address,
    /// The data-type of the parameter, if known yet.
    pub ty: Option<TypeId>,
    /// Additional attributes of the parameter ([`piece_flags`]).
    pub flags: u32,
}

impl Default for ParameterPieces {
    fn default() -> Self {
        ParameterPieces { addr: Address::invalid(), ty: None, flags: 0 }
    }
}

impl ParameterPieces {
    /// Swap any data-type and flags, but leave the storage address intact. This assumes the two
    /// parameters are the same size (`swapMarkup`).
    pub fn swap_markup(&mut self, op: &mut ParameterPieces) {
        std::mem::swap(&mut self.flags, &mut op.flags);
        std::mem::swap(&mut self.ty, &mut op.ty);
    }

    /// Generate the parameter address given the list of varnodes making up the parameter
    /// (`assignAddressFromPieces`): the single piece's address, or the address of the join of
    /// the pieces. `most_to_least` is `true` if the list is ordered most significant first.
    ///
    /// # Errors
    /// Fails if a join record cannot be created.
    pub fn assign_address_from_pieces(
        &mut self,
        pieces: &mut Vec<VarnodeData>,
        most_to_least: bool,
        spaces: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<()> {
        if !most_to_least && pieces.len() > 1 {
            pieces.reverse();
        }
        JoinRecord::merge_sequence(pieces, spaces, regs);
        if pieces.len() == 1 {
            self.addr = pieces[0].addr();
            return Ok(());
        }
        let join = spaces.find_add_join(pieces, 0)?;
        self.addr = join.unified().addr();
        Ok(())
    }
}

/// Raw components of a function prototype, obtained from parsing source code
/// (`PrototypePieces`).
#[derive(Clone, Debug)]
pub struct PrototypePieces {
    /// (Optional) model on which the prototype is based.
    pub model: Option<ModelId>,
    /// Identifier (function name) associated with the prototype.
    pub name: String,
    /// Return data-type.
    pub outtype: TypeId,
    /// Input data-types.
    pub intypes: Vec<TypeId>,
    /// Identifiers for the input types.
    pub innames: Vec<String>,
    /// First position of a variable argument, or -1 if not varargs.
    pub first_var_arg_slot: i32,
}

/// What storage assignment needs from its surroundings: the address spaces (join records are
/// created while assigning), the register names (to decide whether merged pieces form a named
/// register), and the data-types (pointers are built, and sizes read).
///
/// This is what `tlist.getArch()` and the `TypeFactory` provide in C++.
pub struct AssignContext<'a> {
    /// The address spaces.
    pub spaces: &'a mut AddrSpaceManager,
    /// Register lookup (`Translate::getRegister...`).
    pub regs: &'a dyn RegisterLookup,
    /// The data-types.
    pub types: &'a mut TypeFactory,
}

impl AssignContext<'_> {
    /// The size and alignment `(getAlignSize, getAlignment)` of a data-type.
    pub(crate) fn align_info(&self, ty: TypeId) -> (i32, i32) {
        let dt = self.types.get(ty);
        (dt.align_size(), dt.alignment())
    }

    /// The size in bytes of a data-type.
    pub(crate) fn size_of(&self, ty: TypeId) -> i32 {
        self.types.get(ty).size()
    }

    /// The default data space, used for pointers when a model has no spacebase.
    pub(crate) fn default_data_space(&self) -> CoreResult<crate::decompiler::core::space::SpaceId> {
        self.spaces.default_data_space().ok_or_else(|| CoreError::low("No default data space"))
    }
}

/// The response of an assignment action (`AssignAction::success` ... `hiddenret_specialreg_void`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssignResponse {
    /// The data-type is fully assigned.
    Success,
    /// The action could not be applied.
    Fail,
    /// Do not assign storage for this parameter.
    NoAssignment,
    /// Hidden return pointer as first input parameter.
    HiddenRetPtrParam,
    /// Hidden return pointer in a dedicated input register.
    HiddenRetSpecialReg,
    /// Hidden return pointer, but no normal return.
    HiddenRetSpecialRegVoid,
}
