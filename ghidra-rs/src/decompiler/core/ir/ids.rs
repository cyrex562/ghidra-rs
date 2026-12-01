//! Typed, generational ids for the three IR arenas of one function.
//!
//! `Funcdata` (D13) owns one `SlotMap` per id type below. An id is a small `Copy` value (index plus
//! generation), so graph edges between varnodes, p-code ops and basic blocks are plain ids rather
//! than the C++ raw pointers. A stale id (its slot was freed, or freed and reused) is detected by
//! the generation: `SlotMap::get` returns `None` instead of aliasing a new object.
//!
//! The ids order by `(index, generation)`. That order is arbitrary and must never stand in for a
//! C++ pointer comparison whose result matters; the places where C++ ordered by pointer use the
//! creation index or a `SeqNum` instead, and so do the ports.

slotmap::new_key_type! {
    /// Handle to a [`Varnode`](super::varnode::Varnode) in a [`VarnodeBank`](super::varnode_bank::VarnodeBank).
    pub struct VarnodeId;
    /// Handle to a p-code op in the op arena owned by `Funcdata` (task D6).
    pub struct OpId;
    /// Handle to a flow block in the block arena owned by `Funcdata` (task D7).
    pub struct BlockId;
    /// Handle to a high-level variable in the [`HighBank`](super::high_variable::HighBank) of a function (task D11b).
    pub struct HighId;
}
