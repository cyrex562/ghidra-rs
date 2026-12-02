//! The descriptions of user-defined p-code ops (`UserPcodeOp` and its subclasses of
//! `userop.hh/.cc`).
//!
//! The class hierarchy is closed, so it is the enum [`UserOpKind`] inside the struct
//! [`UserPcodeOp`] that holds what every description has (name, index, display flags). The
//! virtual methods that read the `CALLOTHER` they are asked about take a [`UserOpSite`], the
//! facts of that op they read, instead of a `PcodeOp`.

use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::database::Database;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::inject::{ExecutableEnv, PcodeInjectLibrary};
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::types::{TypeFactory, TypeId};

/// Boolean properties of a `CALLOTHER` (`UserPcodeOp::userop_flags`).
pub mod userop_flags {
    /// Displayed as assignment, `in1 = in2`, where the first parameter is an annotation.
    pub const ANNOTATION_ASSIGNMENT: u32 = 1;
    /// Don't emit a special token, just emit the first input parameter as an expression.
    pub const NO_OPERATOR: u32 = 2;
    /// Emit as a string constant.
    pub const DISPLAY_STRING: u32 = 4;
}

/// Built-in id for the [`UserOpKind::InternalString`] op (`BUILTIN_STRINGDATA`).
pub const BUILTIN_STRINGDATA: u32 = 0x1000_0000;
/// Built-in id for the volatile read op (`BUILTIN_VOLATILE_READ`).
pub const BUILTIN_VOLATILE_READ: u32 = 0x1000_0001;
/// Built-in id for the volatile write op (`BUILTIN_VOLATILE_WRITE`).
pub const BUILTIN_VOLATILE_WRITE: u32 = 0x1000_0002;
/// Built-in id for `memcpy` (`BUILTIN_MEMCPY`).
pub const BUILTIN_MEMCPY: u32 = 0x1000_0003;
/// Built-in id for `strncpy` (`BUILTIN_STRNCPY`).
pub const BUILTIN_STRNCPY: u32 = 0x1000_0004;
/// Built-in id for `wcsncpy` (`BUILTIN_WCSNCPY`).
pub const BUILTIN_WCSNCPY: u32 = 0x1000_0005;

/// The user-op class encoded as an integer (`UserPcodeOp::userop_type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserOpType {
    /// [`UserOpKind::Unspecialized`]
    Unspecialized = 1,
    /// [`UserOpKind::Injected`]
    Injected = 2,
    /// [`UserOpKind::VolatileRead`]
    VolatileRead = 3,
    /// [`UserOpKind::VolatileWrite`]
    VolatileWrite = 4,
    /// [`UserOpKind::Segment`]
    Segment = 5,
    /// [`UserOpKind::JumpAssist`]
    JumpAssist = 6,
    /// [`UserOpKind::InternalString`]
    StringData = 7,
    /// [`UserOpKind::Datatype`]
    Datatype = 8,
}

/// The facts about one `CALLOTHER` that a user-op description reads: the arguments the C++
/// virtuals take a `PcodeOp *` for.
#[derive(Clone, Debug)]
pub struct UserOpSite {
    /// The address of the op (`getAddr`).
    pub op_addr: Address,
    /// The number of inputs, the user-op id in slot 0 included (`numInput`).
    pub num_input: usize,
    /// The output, if the op has one (`getOut`).
    pub output: Option<SiteOutput>,
    /// The address of input 1, if the op has one (`getIn(1)->getAddr()`): for a volatile access,
    /// the memory being accessed.
    pub input1_addr: Option<Address>,
    /// The size of input 2, if the op has one (`getIn(2)->getSize()`): for a volatile write, the
    /// size of the value written.
    pub input2_size: Option<u32>,
    /// The result of `PcodeOp::doesSpecialPropagation`.
    pub special_propagation: bool,
}

/// The output of a [`UserOpSite`].
#[derive(Clone, Copy, Debug)]
pub struct SiteOutput {
    /// The size of the output varnode in bytes.
    pub size: u32,
    /// The data-type of the output varnode (`Varnode::getType`).
    pub ty: TypeId,
}

/// What the type queries of the volatile ops read besides the op: the symbol table, and the type
/// factory that sub-types are interned in.
pub struct UserOpEnv<'a> {
    /// The symbol table.
    pub db: &'a Database,
    /// The data-types.
    pub types: &'a mut TypeFactory,
}

/// The segmented address operator (`SegmentOp`): a placeholder for address mappings involving
/// segments. The map goes between a high-level view of a pointer, consisting of multiple pieces,
/// and a low-level view, where there is only a single absolute pointer. The output of the
/// operator is always a full low-level pointer. The operator takes two inputs, the *base* or
/// segment (optional) and the high-level *near* pointer.
#[derive(Clone, Debug)]
pub struct SegmentOp {
    pub(crate) space: SpaceId,
    pub(crate) inject_id: i32,
    pub(crate) baseinsize: i32,
    pub(crate) innerinsize: i32,
    pub(crate) supports_far_pointer: bool,
    pub(crate) constresolve: Option<VarnodeData>,
}

impl SegmentOp {
    /// The address space being pointed to (`getSpace`).
    pub fn space(&self) -> SpaceId {
        self.space
    }

    /// Does the op support far pointers, where the joined pair `base:near` is a pointer
    /// (`hasFarPointerSupport`)?
    pub fn has_far_pointer_support(&self) -> bool {
        self.supports_far_pointer
    }

    /// The size in bytes of the base/segment value (`getBaseSize`), 0 if there is none.
    pub fn base_size(&self) -> i32 {
        self.baseinsize
    }

    /// The size in bytes of the near value (`getInnerSize`).
    pub fn inner_size(&self) -> i32 {
        self.innerinsize
    }

    /// The default register for resolving indirect segments (`getResolve`), or `None` if the
    /// specification gives none.
    pub fn resolve(&self) -> Option<&VarnodeData> {
        self.constresolve.as_ref()
    }

    /// The id of the p-code script that emulates the op.
    pub fn inject_id(&self) -> i32 {
        self.inject_id
    }

    /// The number of input varnodes the op expects (`getNumVariableTerms`).
    pub fn num_variable_terms(&self) -> usize {
        if self.baseinsize != 0 {
            2
        } else {
            1
        }
    }

    /// Which inputs of the `CALLOTHER` are the base and the near pointer: the part of
    /// `unify` that reads no varnode. `None` if the op is not this segment op: not a
    /// `CALLOTHER`, wrong user-op id in slot 0, or not exactly 3 inputs. Otherwise the slot of
    /// the base (absent when the op has no base) and the slot of the near pointer. The caller
    /// replaces a constant by a constant of [`base_size`](Self::base_size) or
    /// [`inner_size`](Self::inner_size) bytes.
    pub fn unify_slots(&self, is_callother: bool, userop_index: i32, userop_id_in_slot0: u64, num_input: usize) -> Option<(Option<usize>, usize)> {
        if !is_callother || userop_id_in_slot0 != userop_index as u64 || num_input != 3 {
            return None;
        }
        if self.baseinsize != 0 {
            Some((Some(1), 2))
        } else {
            Some((None, 1))
        }
    }

    /// Compute the output of the op on constant inputs (`execute`): the p-code script of the
    /// op, evaluated.
    ///
    /// # Errors
    /// The script cannot be built or fails to run.
    pub fn execute(&self, input: &[u64], library: &PcodeInjectLibrary, env: &ExecutableEnv<'_>) -> CoreResult<u64> {
        library.evaluate(self.inject_id, input, env)
    }
}

/// A user-defined op that helps recover jump tables (`JumpAssistOp`): it refers to p-code
/// scripts that describe how to parse the jump table from the load image. The ids are those of
/// the scripts in the [`PcodeInjectLibrary`].
#[derive(Clone, Copy, Debug)]
pub struct JumpAssistOp {
    pub(crate) index2case: Option<i32>,
    pub(crate) index2addr: i32,
    pub(crate) defaultaddr: i32,
    pub(crate) calcsize: Option<i32>,
}

impl JumpAssistOp {
    /// The script that gets case values from an index `0..size-1`, if present
    /// (`getIndex2Case`); with no script the index is the case.
    pub fn index2case(&self) -> Option<i32> {
        self.index2case
    }

    /// The script that gets address values from an index (`getIndex2Addr`).
    pub fn index2addr(&self) -> i32 {
        self.index2addr
    }

    /// The script that calculates the switch's default address (`getDefaultAddr`).
    pub fn default_addr(&self) -> i32 {
        self.defaultaddr
    }

    /// The script that recovers the number of indices in the table, if present (`getCalcSize`).
    pub fn calc_size(&self) -> Option<i32> {
        self.calcsize
    }
}

/// A user-defined operation that provides input/output data-types (`DatatypeUserOp`): the
/// `CALLOTHER` acts as a source of data-type information within data-flow. The output type is
/// optional, and up to 4 input types apply to the inputs after the user-op id in slot 0.
#[derive(Clone, Debug)]
pub struct DatatypeUserOp {
    pub(crate) out_type: Option<TypeId>,
    pub(crate) in_types: Vec<TypeId>,
}

/// The class of a user-defined op, with the state particular to it.
#[derive(Clone, Debug)]
pub enum UserOpKind {
    /// A CALLOTHER index with no specialization (`UnspecializedPcodeOp`): it has the name
    /// SLEIGH gave it and an unknown effect.
    Unspecialized,
    /// A hook point where other p-code is injected (`InjectedUserOp`); the id is the payload's in
    /// the [`PcodeInjectLibrary`].
    Injected {
        /// Id of the injection payload to which the op maps.
        inject_id: i32,
    },
    /// A read of volatile memory (`VolatileReadOp`): the input after the id is a reference to
    /// the memory read, and the output is the value.
    VolatileRead,
    /// A write of volatile memory (`VolatileWriteOp`): the inputs after the id are a reference
    /// to the memory and the value written.
    VolatileWrite,
    /// The segmented address operator.
    Segment(SegmentOp),
    /// An op that helps recover jump tables.
    JumpAssist(JumpAssistOp),
    /// An op that displays as an internal string (`InternalStringOp`): no inputs; it displays as
    /// a quoted string associated with the address assigned to the op.
    InternalString,
    /// A fixed set of input and output data-types.
    Datatype(DatatypeUserOp),
}

/// The description of one user-defined p-code op (`UserPcodeOp`).
///
/// The `CALLOTHER` p-code op is a placeholder for the inputs and outputs of some black-box
/// procedure. Its first input is a constant id, and the descriptions are associated with
/// `CALLOTHER` ops by that id through [`UserOpManage`](super::UserOpManage).
#[derive(Clone, Debug)]
pub struct UserPcodeOp {
    pub(crate) name: String,
    pub(crate) index: i32,
    pub(crate) flags: u32,
    pub(crate) kind: UserOpKind,
}

/// Append a suffix to a string encoding a specific size (`VolatileOp::appendSize`): this allows
/// one user-defined operator to have several symbol names depending on the size of its operands.
fn append_size(base: &str, size: u32) -> String {
    format!("{base}_{size}")
}

impl UserPcodeOp {
    /// A description of the given class (the `UserPcodeOp` constructors): `flags` is 0 except
    /// for what a class sets itself.
    pub(crate) fn new(name: impl Into<String>, index: i32, kind: UserOpKind) -> UserPcodeOp {
        let flags = match &kind {
            UserOpKind::InternalString => userop_flags::DISPLAY_STRING,
            _ => 0,
        };
        UserPcodeOp { name: name.into(), index, flags, kind }
    }

    /// An unspecialized op (`UnspecializedPcodeOp`).
    pub fn unspecialized(name: impl Into<String>, index: i32) -> UserPcodeOp {
        UserPcodeOp::new(name, index, UserOpKind::Unspecialized)
    }

    /// An injected op (`InjectedUserOp`).
    pub fn injected(name: impl Into<String>, index: i32, inject_id: i32) -> UserPcodeOp {
        UserPcodeOp::new(name, index, UserOpKind::Injected { inject_id })
    }

    /// The op that reads volatile memory (`VolatileReadOp`); with `functional` display it prints
    /// as a function call, otherwise as the bare memory reference.
    pub fn volatile_read(name: impl Into<String>, functional: bool) -> UserPcodeOp {
        let mut op = UserPcodeOp::new(name, BUILTIN_VOLATILE_READ as i32, UserOpKind::VolatileRead);
        op.flags = if functional { 0 } else { userop_flags::NO_OPERATOR };
        op
    }

    /// The op that writes volatile memory (`VolatileWriteOp`); with `functional` display it
    /// prints as a function call, otherwise as an assignment.
    pub fn volatile_write(name: impl Into<String>, functional: bool) -> UserPcodeOp {
        let mut op = UserPcodeOp::new(name, BUILTIN_VOLATILE_WRITE as i32, UserOpKind::VolatileWrite);
        op.flags = if functional { 0 } else { userop_flags::ANNOTATION_ASSIGNMENT };
        op
    }

    /// The internal string op (`InternalStringOp`).
    pub fn internal_string() -> UserPcodeOp {
        UserPcodeOp::new("stringdata", BUILTIN_STRINGDATA as i32, UserOpKind::InternalString)
    }

    /// An op with fixed input and output data-types (`DatatypeUserOp`); `in_types` are the types
    /// of the first inputs after the id (at most 4 are kept, as the C++ constructor takes 4).
    pub fn datatype(name: impl Into<String>, index: i32, out_type: Option<TypeId>, in_types: &[TypeId]) -> UserPcodeOp {
        let in_types = in_types.iter().take(4).copied().collect();
        UserPcodeOp::new(name, index, UserOpKind::Datatype(DatatypeUserOp { out_type, in_types }))
    }

    /// The low-level name of the op (`getName`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The constant id of the op in the `CALLOTHER` (`getIndex`).
    pub fn index(&self) -> i32 {
        self.index
    }

    /// The class and its state.
    pub fn kind(&self) -> &UserOpKind {
        &self.kind
    }

    /// The class of the op as the C++ encoded integer (`getType`).
    pub fn op_type(&self) -> UserOpType {
        match self.kind {
            UserOpKind::Unspecialized => UserOpType::Unspecialized,
            UserOpKind::Injected { .. } => UserOpType::Injected,
            UserOpKind::VolatileRead => UserOpType::VolatileRead,
            UserOpKind::VolatileWrite => UserOpType::VolatileWrite,
            UserOpKind::Segment(_) => UserOpType::Segment,
            UserOpKind::JumpAssist(_) => UserOpType::JumpAssist,
            UserOpKind::InternalString => UserOpType::StringData,
            UserOpKind::Datatype(_) => UserOpType::Datatype,
        }
    }

    /// The display type: a combination of [`userop_flags`], 0 for functional display
    /// (`getDisplay`).
    pub fn display(&self) -> u32 {
        self.flags & (userop_flags::ANNOTATION_ASSIGNMENT | userop_flags::NO_OPERATOR | userop_flags::DISPLAY_STRING)
    }

    /// The segment-op state, if this is one.
    pub fn as_segment(&self) -> Option<&SegmentOp> {
        match &self.kind {
            UserOpKind::Segment(s) => Some(s),
            _ => None,
        }
    }

    /// The jump-assist state, if this is one.
    pub fn as_jump_assist(&self) -> Option<&JumpAssistOp> {
        match &self.kind {
            UserOpKind::JumpAssist(j) => Some(j),
            _ => None,
        }
    }

    /// The id of the injection payload, if this is an injected op.
    pub fn inject_id(&self) -> Option<i32> {
        match self.kind {
            UserOpKind::Injected { inject_id } => Some(inject_id),
            _ => None,
        }
    }

    /// The symbol that represents the operation in decompiled code, which can be tailored more
    /// than the low-level name (`getOperatorName`). A volatile access takes a size suffix from
    /// its value.
    pub fn operator_name(&self, site: &UserOpSite) -> String {
        match self.kind {
            UserOpKind::VolatileRead => match &site.output {
                None => self.name.clone(),
                Some(out) => append_size(&self.name, out.size),
            },
            UserOpKind::VolatileWrite => {
                if site.num_input < 3 {
                    return self.name.clone();
                }
                match site.input2_size {
                    Some(size) => append_size(&self.name, size),
                    None => self.name.clone(),
                }
            }
            _ => self.name.clone(),
        }
    }

    /// The type of the volatile memory a volatile op refers to, if the symbol table says
    /// (`queryProperties` then `SymbolEntry::getSizedType`).
    fn volatile_type(&self, site: &UserOpSite, size: u32, env: &mut UserOpEnv<'_>) -> CoreResult<Option<TypeId>> {
        let (Some(addr), Some(global)) = (site.input1_addr, env.db.global_scope()) else {
            return Ok(None);
        };
        let (entry, _flags) = env.db.query_properties(global, &addr, size as i32, &site.op_addr);
        let Some(entry) = entry else {
            return Ok(None);
        };
        let entry = env.db.entry(entry);
        let symbol_type = env.db.symbol(entry.symbol()).type_id();
        entry.sized_type(symbol_type, &addr, size as i32, env.types)
    }

    /// The output data-type of the op if the description specifies one (`getOutputLocal`);
    /// `None` leaves it unspecified.
    ///
    /// # Errors
    /// The data-type of a volatile symbol cannot be sub-typed.
    pub fn output_local(&self, site: &UserOpSite, env: &mut UserOpEnv<'_>) -> CoreResult<Option<TypeId>> {
        match &self.kind {
            UserOpKind::VolatileRead => {
                if !site.special_propagation {
                    return Ok(None);
                }
                let Some(out) = site.output else {
                    return Ok(None);
                };
                self.volatile_type(site, out.size, env)
            }
            UserOpKind::InternalString => Ok(site.output.map(|o| o.ty)),
            UserOpKind::Datatype(d) => Ok(d.out_type),
            _ => Ok(None),
        }
    }

    /// The input data-type of the op in the given slot, if the description specifies one
    /// (`getInputLocal`).
    ///
    /// # Errors
    /// The data-type of a volatile symbol cannot be sub-typed.
    pub fn input_local(&self, site: &UserOpSite, slot: usize, env: &mut UserOpEnv<'_>) -> CoreResult<Option<TypeId>> {
        match &self.kind {
            UserOpKind::VolatileWrite => {
                if !site.special_propagation || slot != 2 {
                    return Ok(None);
                }
                let Some(size) = site.input2_size else {
                    return Ok(None);
                };
                self.volatile_type(site, size, env)
            }
            UserOpKind::Datatype(d) => Ok(slot.checked_sub(1).and_then(|s| d.in_types.get(s)).copied()),
            _ => Ok(None),
        }
    }

    /// The size in bytes of an annotation input of the op, which the annotation does not record
    /// itself (`extractAnnotationSize`): the symbol it refers to is accessed by the op.
    ///
    /// # Errors
    /// The op takes no annotation input ("Unexpected annotation input for CALLOTHER"), or the
    /// op lacks the input the size is taken from.
    pub fn extract_annotation_size(&self, site: &UserOpSite) -> CoreResult<i32> {
        match self.kind {
            // Get size from the output of the read function
            UserOpKind::VolatileRead => Ok(site.output.map_or(1, |o| o.size as i32)),
            // Get size from the 3rd parameter of the write function
            UserOpKind::VolatileWrite => site
                .input2_size
                .map(|s| s as i32)
                .ok_or_else(|| CoreError::low(format!("Missing value input of CALLOTHER {}", self.name))),
            _ => Err(CoreError::low(format!("Unexpected annotation input for CALLOTHER {}", self.name))),
        }
    }
}
