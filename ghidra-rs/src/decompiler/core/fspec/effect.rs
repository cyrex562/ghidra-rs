//! `EffectRecord` (`fspec.hh/.cc`): the indirect effect a sub-function has on a memory range.

use std::cmp::Ordering;

use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::space_manager::{AddrSpaceManager, RegisterLookup};
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::encoder::Encoder;

use super::param_entry::ParamEntry;

/// The kinds of effect (`EffectRecord::unaffected` ... `unknown_effect`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EffectKind {
    /// The sub-function does not change the value at all.
    Unaffected,
    /// The memory is changed and is completely unrelated to its original value.
    KilledByCall,
    /// The memory is being used to store the return address.
    ReturnAddress,
    /// An unknown effect (indicates the absence of an [`EffectRecord`]).
    Unknown,
}

impl EffectKind {
    /// The numeric value of the C++ enumerator (1 to 4).
    pub const fn value(self) -> u32 {
        match self {
            EffectKind::Unaffected => 1,
            EffectKind::KilledByCall => 2,
            EffectKind::ReturnAddress => 3,
            EffectKind::Unknown => 4,
        }
    }
}

/// Description of the indirect effect a sub-function has on a memory range.
///
/// This object applies only to the specific memory range, which is seen from the point of view
/// of the calling function as a particular sub-function gets called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectRecord {
    range: VarnodeData,
    kind: EffectKind,
}

impl EffectRecord {
    /// A memory range with an unknown effect (`EffectRecord(addr, size)`).
    pub fn unknown(addr: &Address, size: i32) -> EffectRecord {
        EffectRecord { range: VarnodeData::new(addr.space, addr.offset, size as u32), kind: EffectKind::Unknown }
    }

    /// An effect on a parameter storage location (`EffectRecord(entry, t)`).
    pub fn from_entry(entry: &ParamEntry, kind: EffectKind) -> EffectRecord {
        EffectRecord { range: VarnodeData::new(entry.space(), entry.base(), entry.size() as u32), kind }
    }

    /// An effect on a memory range (`EffectRecord(data, t)`).
    pub fn new(range: VarnodeData, kind: EffectKind) -> EffectRecord {
        EffectRecord { range, kind }
    }

    /// The type of effect (`getType`).
    pub fn kind(&self) -> EffectKind {
        self.kind
    }

    /// The starting address of the affected range (`getAddress`).
    pub fn address(&self) -> Address {
        Address::new(self.range.space, self.range.offset)
    }

    /// The size of the affected range in bytes (`getSize`).
    pub fn size(&self) -> i32 {
        self.range.size as i32
    }

    /// The affected range as a varnode.
    pub fn range(&self) -> &VarnodeData {
        &self.range
    }

    /// Parse an `<addr>` (or `<register>`/`<varnode>`) element to get the memory range; the
    /// effect type is inherited from the parent (`decode`).
    ///
    /// # Errors
    /// Fails on a malformed element or an unknown register.
    pub fn decode(
        kind: EffectKind,
        decoder: &dyn Decoder,
        spaces: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<EffectRecord> {
        let range = VarnodeData::decode(decoder, spaces, regs)?;
        if range.space == SpaceId::INVALID {
            return Err(CoreError::low("Bad effect record: no storage location"));
        }
        Ok(EffectRecord { range, kind })
    }

    /// Encode the record as an `<addr>` element with a `size`, the effect type being implied by
    /// the parent element (`encode`).
    ///
    /// # Errors
    /// [`EffectKind::Unknown`] cannot be encoded ("Bad EffectRecord type"), or the encoder fails.
    pub fn encode(&self, encoder: &mut dyn Encoder, spaces: &AddrSpaceManager) -> CoreResult<()> {
        match self.kind {
            EffectKind::Unaffected | EffectKind::KilledByCall | EffectKind::ReturnAddress => {
                self.address().encode_with_size(encoder, spaces, self.size())
            }
            EffectKind::Unknown => Err(CoreError::low("Bad EffectRecord type")),
        }
    }

    /// Order by start address (`compareByAddress`): space index first, then offset.
    pub fn compare_by_address(op1: &EffectRecord, op2: &EffectRecord) -> Ordering {
        if op1.range.space != op2.range.space {
            return op1.range.space.cmp(&op2.range.space);
        }
        op1.range.offset.cmp(&op2.range.offset)
    }

    /// `true` if `op1` is ordered strictly before `op2` by [`compare_by_address`](Self::compare_by_address).
    pub fn less_by_address(op1: &EffectRecord, op2: &EffectRecord) -> bool {
        Self::compare_by_address(op1, op2) == Ordering::Less
    }
}
