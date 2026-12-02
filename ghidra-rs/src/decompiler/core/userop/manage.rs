//! The container of user-op descriptions (`UserOpManage` of `userop.hh/.cc`) and the decoding
//! of the descriptions from the specification elements (`SegmentOp::decode`,
//! `JumpAssistOp::decode`, `InjectedUserOp::decode`, the `decode*` methods of the manager).

use std::collections::BTreeMap;

use crate::decompiler::core::address::VarnodeData;
use crate::decompiler::core::arch::DecompilerProgram;
use crate::decompiler::core::emulate::SegmentOps;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::inject::{ExecutableEnv, InjectKind, PcodeInjectLibrary};
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::space_manager::{AddrSpaceManager, RegisterLookup};
use crate::decompiler::core::types::{Metatype, TypeFactory};
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::ids::{
    ATTRIB_FARPOINTER, ATTRIB_FORMAT, ATTRIB_NAME, ATTRIB_SPACE, ATTRIB_USEROP, ELEM_ADDR_PCODE, ELEM_CASE_PCODE,
    ELEM_CONSTRESOLVE, ELEM_DEFAULT_PCODE, ELEM_JUMPASSIST, ELEM_PCODE, ELEM_SEGMENTOP, ELEM_SIZE_PCODE
};

use super::ids::{ATTRIB_INPUTOP, ATTRIB_OUTPUTOP};
use super::ops::{
    JumpAssistOp, SegmentOp, UserOpKind, UserPcodeOp, BUILTIN_MEMCPY, BUILTIN_STRINGDATA, BUILTIN_STRNCPY,
    BUILTIN_VOLATILE_READ, BUILTIN_VOLATILE_WRITE, BUILTIN_WCSNCPY,
};

/// The manager and container for the descriptions of user-defined p-code ops.
///
/// The descriptions are referenced by the `CALLOTHER` constant id (or by name during
/// initialization). [`initialize`](Self::initialize) gives every user-defined p-code op the
/// program presents a default [`UserOpKind::Unspecialized`] description. Further processing of the
/// compiler or processor specification may replace it with a more specialized one, using the
/// `decode_*` methods.
#[derive(Debug, Default)]
pub struct UserOpManage {
    /// Descriptions indexed by `CALLOTHER` constant id.
    useroplist: Vec<Option<UserPcodeOp>>,
    /// Descriptions of built-in ops, by their ids.
    builtinmap: BTreeMap<u32, UserPcodeOp>,
    /// The index (into `useroplist`) of the op with each name.
    useropmap: BTreeMap<String, usize>,
    /// The index (into `useroplist`) of the segment op of each space, by space index.
    segmentop: Vec<Option<usize>>,
}

impl UserOpManage {
    /// An empty manager.
    pub fn new() -> UserOpManage {
        UserOpManage::default()
    }

    /// Give every user-defined op the program presents an unspecialized description
    /// (`initialize`, with `getUserOpNames`: the names are asked for by index until the first
    /// that is absent or empty).
    pub fn initialize(&mut self, program: &dyn DecompilerProgram) -> CoreResult<()> {
        let mut index = 0i32;
        while let Some(name) = program.user_op_name(index) {
            if name.is_empty() {
                break;
            }
            self.register_op(UserPcodeOp::unspecialized(name, index), None)?;
            index += 1;
        }
        Ok(())
    }

    /// The number of segment-op slots, one per address space up to the last space with a
    /// segment op (`numSegmentOps`).
    pub fn num_segment_ops(&self) -> usize {
        self.segmentop.len()
    }

    /// Retrieve a user-op description by its `CALLOTHER` id (`getOp(uint4)`): the indexed ops
    /// first, then the built-ins.
    pub fn op(&self, id: u32) -> Option<&UserPcodeOp> {
        if let Some(slot) = self.useroplist.get(id as usize) {
            return slot.as_ref();
        }
        self.builtinmap.get(&id)
    }

    /// Retrieve a description by the op's low-level name (`getOp(string)`).
    pub fn op_by_name(&self, name: &str) -> Option<&UserPcodeOp> {
        self.useropmap.get(name).and_then(|&i| self.useroplist[i].as_ref())
    }

    /// The segment-op description of the address space with the given index
    /// (`getSegmentOp`), or `None`.
    pub fn segment_op(&self, space_index: usize) -> Option<(&UserPcodeOp, &SegmentOp)> {
        let op = self.useroplist[(*self.segmentop.get(space_index)?)?].as_ref()?;
        Some((op, op.as_segment()?))
    }

    /// Make sure an active record exists for the given built-in op, creating the default form of
    /// it if not (`registerBuiltin`). The data-type built-ins are made from `types`;
    /// `word_size` is the word size of the default data space.
    ///
    /// # Errors
    /// `id` is not a built-in id ("Bad built-in userop id"), or a data-type cannot be built.
    pub fn register_builtin(&mut self, id: u32, types: &mut TypeFactory, word_size: u32) -> CoreResult<&UserPcodeOp> {
        if !self.builtinmap.contains_key(&id) {
            let op = match id {
                BUILTIN_STRINGDATA => UserPcodeOp::internal_string(),
                BUILTIN_VOLATILE_READ => UserPcodeOp::volatile_read("read_volatile", false),
                BUILTIN_VOLATILE_WRITE => UserPcodeOp::volatile_write("write_volatile", false),
                BUILTIN_MEMCPY => {
                    let ptr_size = types.size_of_pointer();
                    let void = types.get_type_void()?;
                    let ptr = types.get_type_pointer(ptr_size, void, word_size)?;
                    let int = types.get_base(4, Metatype::Int)?;
                    UserPcodeOp::datatype("builtin_memcpy", BUILTIN_MEMCPY as i32, Some(ptr), &[ptr, ptr, int])
                }
                BUILTIN_STRNCPY => {
                    let ptr_size = types.size_of_pointer();
                    let char_type = types.get_type_char_sized(types.size_of_char())?;
                    let ptr = types.get_type_pointer(ptr_size, char_type, word_size)?;
                    let int = types.get_base(4, Metatype::Int)?;
                    UserPcodeOp::datatype("builtin_strncpy", BUILTIN_STRNCPY as i32, Some(ptr), &[ptr, ptr, int])
                }
                BUILTIN_WCSNCPY => {
                    let ptr_size = types.size_of_pointer();
                    let char_type = types.get_type_char_sized(types.size_of_wchar())?;
                    let ptr = types.get_type_pointer(ptr_size, char_type, word_size)?;
                    let int = types.get_base(4, Metatype::Int)?;
                    UserPcodeOp::datatype("builtin_wcsncpy", BUILTIN_WCSNCPY as i32, Some(ptr), &[ptr, ptr, int])
                }
                _ => return Err(CoreError::low("Bad built-in userop id")),
            };
            self.builtinmap.insert(id, op);
        }
        self.builtinmap.get(&id).ok_or_else(|| CoreError::low("Bad built-in userop id"))
    }

    /// Insert a new description in the index and name maps, with the sanity checks of
    /// `registerOp`. A description with the name and index of an existing one customizes it and
    /// replaces it. `segment_space` is the index of the address space of a segment op.
    pub(super) fn register_op(&mut self, op: UserPcodeOp, segment_space: Option<usize>) -> CoreResult<()> {
        if op.index < 0 {
            return Err(CoreError::low("UserOp not assigned an index"));
        }
        let ind = op.index as usize;
        if let Some(&other) = self.useropmap.get(&op.name) {
            if let Some(other_op) = &self.useroplist[other] {
                if other_op.index != op.index {
                    return Err(CoreError::low(format!("Conflicting indices for userop name {}", op.name)));
                }
            }
        }
        while self.useroplist.len() <= ind {
            self.useroplist.push(None);
        }
        if let Some(old) = &self.useroplist[ind] {
            if old.name != op.name {
                return Err(CoreError::low(format!("User op {} has same index as {}", op.name, old.name)));
            }
            // We assume this registration customizes an existing userop
        }
        if let Some(space) = segment_space {
            while self.segmentop.len() <= space {
                self.segmentop.push(None);
            }
            if self.segmentop[space].is_some() {
                return Err(CoreError::low("Multiple segmentops defined for same space"));
            }
        }
        self.useropmap.insert(op.name.clone(), ind);
        self.useroplist[ind] = Some(op);
        if let Some(space) = segment_space {
            self.segmentop[space] = Some(ind);
        }
        Ok(())
    }

    /// Check that `name` is the name of an unspecialized op, and give its index
    /// (the shared tail of the `<callotherfixup>`, `<jumpassist>` and `<segmentop>` decoders).
    fn unspecialized_index(&self, name: &str, unknown: &str, overload: &str) -> CoreResult<i32> {
        let base = self
            .op_by_name(name)
            .ok_or_else(|| CoreError::low(format!("{unknown}{name}")))?;
        if !matches!(base.kind, UserOpKind::Unspecialized) {
            return Err(CoreError::low(format!("{overload}{name}")));
        }
        Ok(base.index)
    }

    /// Create a segment-op description from a `<segmentop>` element, and register it
    /// (`decodeSegmentOp`, `SegmentOp::decode`). The element carries the space, an optional
    /// existing user-op name (default `segment`), a far-pointer flag, an optional
    /// `<constresolve>` register, and the `<pcode>` script (which must declare one output and
    /// one or two inputs).
    ///
    /// # Errors
    /// The element is malformed, names no space or an unknown or already specialized user-op, or
    /// the space already has a segment op.
    pub fn decode_segment_op(
        &mut self,
        decoder: &dyn Decoder,
        spaces: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
        inject: &mut PcodeInjectLibrary,
    ) -> CoreResult<()> {
        let elem = decoder.open_element_with_id(ELEM_SEGMENTOP)?;
        let mut space: Option<SpaceId> = None;
        let mut supports_far_pointer = false;
        let mut name = "segment".to_string(); // Default name, might be overridden by userop attribute
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            }
            if attrib == ATTRIB_SPACE.id {
                space = Some(spaces.decode_space_ref(decoder)?);
            } else if attrib == ATTRIB_FARPOINTER.id {
                supports_far_pointer = true;
            } else if attrib == ATTRIB_USEROP.id {
                // Based on existing sleigh op
                name = decoder.read_string()?;
            }
        }
        let space = space.ok_or_else(|| CoreError::low("<segmentop> expecting space attribute"))?;
        let other = self
            .op_by_name(&name)
            .ok_or_else(|| CoreError::low(format!("<segmentop> unknown userop {name}")))?;
        let useropindex = other.index;
        if !matches!(other.kind, UserOpKind::Unspecialized) {
            return Err(CoreError::low(format!("Redefining userop {name}")));
        }

        let mut constresolve: Option<VarnodeData> = None;
        let mut inject_id: Option<i32> = None;
        loop {
            let sub = decoder.peek_element()?;
            if sub == 0 {
                break;
            }
            if sub == ELEM_CONSTRESOLVE.id {
                decoder.open_element()?;
                if decoder.peek_element()? != 0 {
                    constresolve = Some(VarnodeData::decode(decoder, spaces, regs)?);
                }
                decoder.close_element(sub)?;
            } else if sub == ELEM_PCODE.id {
                let nm = format!("{name}_pcode");
                inject_id = Some(inject.decode_inject("cspec", &nm, InjectKind::ExecutablePcode, decoder)?);
            } else {
                let id = decoder.open_element()?;
                decoder.close_element_skipping(id)?;
            }
        }
        decoder.close_element(elem)?;
        let inject_id = inject_id.ok_or_else(|| CoreError::low("Missing <pcode> child in <segmentop> tag"))?;
        let payload = inject.payload(inject_id).ok_or_else(|| CoreError::low("Missing <pcode> child in <segmentop> tag"))?;
        if payload.size_output() != 1 {
            return Err(CoreError::low("<pcode> child of <segmentop> tag must declare one <output>"));
        }
        let (baseinsize, innerinsize) = match payload.size_input() {
            1 => (0, payload.input(0).size() as i32),
            2 => (payload.input(0).size() as i32, payload.input(1).size() as i32),
            _ => return Err(CoreError::low("<pcode> child of <segmentop> tag must declare one or two <input> tags")),
        };
        let segment = SegmentOp { space, inject_id, baseinsize, innerinsize, supports_far_pointer, constresolve };
        let op = UserPcodeOp::new(name, useropindex, UserOpKind::Segment(segment));
        self.register_op(op, Some(space.index()))
    }

    /// Create a jump-assist description from a `<jumpassist>` element, and register it
    /// (`decodeJumpAssist`, `JumpAssistOp::decode`). The element names an existing user-op and
    /// holds the scripts `<case_pcode>` (optional), `<addr_pcode>`, `<default_pcode>` and
    /// `<size_pcode>` (optional), each at most once.
    ///
    /// # Errors
    /// The element is malformed, repeats a script, lacks `<addr_pcode>` or `<default_pcode>`, or
    /// names an unknown or already specialized user-op.
    pub fn decode_jump_assist(&mut self, decoder: &dyn Decoder, inject: &mut PcodeInjectLibrary) -> CoreResult<()> {
        let elem = decoder.open_element_with_id(ELEM_JUMPASSIST)?;
        let name = decoder.read_string_with_id(ATTRIB_NAME)?;
        let mut index2case = None;
        let mut index2addr = None;
        let mut defaultaddr = None;
        let mut calcsize = None;
        loop {
            let sub = decoder.peek_element()?;
            if sub == 0 {
                break;
            }
            let (slot, suffix, tag) = if sub == ELEM_CASE_PCODE.id {
                (&mut index2case, "_index2case", "case_pcode")
            } else if sub == ELEM_ADDR_PCODE.id {
                (&mut index2addr, "_index2addr", "addr_pcode")
            } else if sub == ELEM_DEFAULT_PCODE.id {
                (&mut defaultaddr, "_defaultaddr", "default_pcode")
            } else if sub == ELEM_SIZE_PCODE.id {
                (&mut calcsize, "_calcsize", "size_pcode")
            } else {
                let id = decoder.open_element()?;
                decoder.close_element_skipping(id)?;
                continue;
            };
            if slot.is_some() {
                return Err(CoreError::low(format!("Too many <{tag}> tags")));
            }
            let nm = format!("{name}{suffix}");
            *slot = Some(inject.decode_inject("jumpassistop", &nm, InjectKind::ExecutablePcode, decoder)?);
        }
        decoder.close_element(elem)?;

        let index2addr = index2addr.ok_or_else(|| CoreError::low(format!("userop: {name} is missing <addr_pcode>")))?;
        let defaultaddr =
            defaultaddr.ok_or_else(|| CoreError::low(format!("userop: {name} is missing <default_pcode>")))?;
        let index = self.unspecialized_index(
            &name,
            "Unknown userop name in <jumpassist>: ",
            "<jumpassist> overloads userop with another purpose: ",
        )?;
        let op = UserPcodeOp::new(name, index, UserOpKind::JumpAssist(JumpAssistOp { index2case, index2addr, defaultaddr, calcsize }));
        self.register_op(op, None)
    }

    /// Create an injected user-op description from a `<callotherfixup>` element, and register
    /// it (`decodeCallOtherFixup`, `InjectedUserOp::decode`): the payload is added to `inject`
    /// and the op takes the name and index of the user-op the payload targets.
    ///
    /// # Errors
    /// The element is malformed, or targets an unknown or already specialized user-op.
    pub fn decode_call_other_fixup(&mut self, decoder: &dyn Decoder, inject: &mut PcodeInjectLibrary) -> CoreResult<()> {
        let inject_id = inject.decode_inject("userop", "", InjectKind::CallOtherFixup, decoder)?;
        let name = inject.call_other_target(inject_id).to_string();
        // This tag overrides the base functionality of a userop, so the core userop name and
        // index may already be defined
        let index = self.unspecialized_index(
            &name,
            "Unknown userop name in <callotherfixup>: ",
            "<callotherfixup> overloads userop with another purpose: ",
        )?;
        self.register_op(UserPcodeOp::injected(name, index, inject_id), None)
    }

    /// Read the attributes of an already opened `<volatile>` element and register the two
    /// built-in volatile ops they name (`decodeVolatile`): `inputop` is the read, `outputop`
    /// the write, and `format="functional"` selects function-call display.
    ///
    /// # Errors
    /// Either name is missing, or volatile ops were already registered.
    pub fn decode_volatile(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        let mut read_op_name = String::new();
        let mut write_op_name = String::new();
        let mut functional_display = false;
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            }
            if attrib == ATTRIB_INPUTOP.id {
                read_op_name = decoder.read_string()?;
            } else if attrib == ATTRIB_OUTPUTOP.id {
                write_op_name = decoder.read_string()?;
            } else if attrib == ATTRIB_FORMAT.id {
                functional_display = decoder.read_string()? == "functional";
            }
        }
        if read_op_name.is_empty() || write_op_name.is_empty() {
            return Err(CoreError::low("Missing inputop/outputop attributes in <volatile> element"));
        }
        if self.builtinmap.contains_key(&BUILTIN_VOLATILE_READ) {
            return Err(CoreError::low("read_volatile user-op registered more than once"));
        }
        if self.builtinmap.contains_key(&BUILTIN_VOLATILE_WRITE) {
            return Err(CoreError::low("write_volatile user-op registered more than once"));
        }
        self.builtinmap.insert(BUILTIN_VOLATILE_READ, UserPcodeOp::volatile_read(read_op_name, functional_display));
        self.builtinmap.insert(BUILTIN_VOLATILE_WRITE, UserPcodeOp::volatile_write(write_op_name, functional_display));
        Ok(())
    }
}

/// Runs the segment ops of an architecture for the emulator (`Architecture::userops` as seen by
/// `EmulatePcodeOp::executeSegmentOp`).
pub struct SegmentExecutor<'a> {
    /// The descriptions.
    pub userops: &'a UserOpManage,
    /// The scripts the segment ops run.
    pub inject: &'a PcodeInjectLibrary,
    /// What running a script needs.
    pub env: ExecutableEnv<'a>,
}

impl SegmentOps for SegmentExecutor<'_> {
    fn execute(&self, space: SpaceId, in1: u64, in2: u64) -> Option<u64> {
        let (_, seg) = self.userops.segment_op(space.index())?;
        seg.execute(&[in1, in2], self.inject, &self.env).ok()
    }
}
