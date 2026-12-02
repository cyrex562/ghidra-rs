//! Strategies for applying type casts (`cast.hh` / `cast.cc`): the decisions that depend only on
//! data-types.
//!
//! A *cast* in C or another language masks a variety of low-level conversions. A
//! [`CastStrategy`] makes the decisions: does a given assignment need a visible cast
//! ([`CastStrategy::cast_standard`]), and should a truncation, sign-extension or zero-extension
//! be represented as a cast ([`CastStrategy::is_subpiece_cast`], [`CastStrategy::is_sext_cast`],
//! [`CastStrategy::is_zext_cast`]).
//!
//! `CastStrategy` is an abstract class with the two concrete strategies `CastStrategyC` and
//! `CastStrategyJava` (a subclass that overrides two methods); the set is closed, so it is a
//! [`CastLanguage`] selector rather than a trait object.
//!
//! The operations of `cast.cc` that read the p-code IR (`localExtensionType`,
//! `intPromotionType`, `checkIntPromotionForCompare`, `checkIntPromotionForExtension`,
//! `isExtensionCastImplied`, `arithmeticOutputStandard`, `markExplicitUnsigned`,
//! `markExplicitLongSize`) take `PcodeOp` / `Varnode` and are not here; they belong to the task
//! that ports the IR (D5/D6 supply the types, D18/D19 the actions that call them).

use super::datatype::TypeId;
use super::factory::TypeFactory;
use super::metatype::Metatype;

/// The types of integer promotion (`CastStrategy::IntPromotionCode`): for many languages, small
/// integers are automatically *promoted* to a standard size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum IntPromotionCode {
    /// There is no integer promotion.
    NoPromotion = -1,
    /// The type of integer promotion cannot be determined.
    UnknownPromotion = 0,
    /// The value is promoted using unsigned extension.
    UnsignedExtension = 1,
    /// The value is promoted using signed extension.
    SignedExtension = 2,
    /// The value is promoted using either signed or unsigned extension.
    EitherExtension = 3,
}

impl IntPromotionCode {
    /// The C++ integer value, for combining codes with `|` and `&` as the casting logic does.
    pub const fn bits(self) -> i32 {
        self as i32
    }

    /// The code with the C++ integer value `bits` (the inverse of [`IntPromotionCode::bits`]).
    /// Every combination the C++ code can form is one of the five codes; anything else is read as
    /// [`IntPromotionCode::UnknownPromotion`].
    pub const fn from_bits(bits: i32) -> IntPromotionCode {
        match bits {
            -1 => IntPromotionCode::NoPromotion,
            1 => IntPromotionCode::UnsignedExtension,
            2 => IntPromotionCode::SignedExtension,
            3 => IntPromotionCode::EitherExtension,
            _ => IntPromotionCode::UnknownPromotion,
        }
    }
}

/// Which language's casting rules a [`CastStrategy`] applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CastLanguage {
    /// The C language (`CastStrategyC`).
    C,
    /// The Java language (`CastStrategyJava`): nearly identical to C, with changes to account for
    /// the way object references are encoded as pointer data-types.
    Java,
}

/// A strategy for applying type casts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CastStrategy {
    language: CastLanguage,
    /// Size of the `int` data-type, the size that integers get promoted to.
    promote_size: i32,
}

impl CastStrategy {
    /// A strategy for `language` over the data-types of `types` (`CastStrategy()` followed by
    /// `setTypeFactory`).
    pub fn new(language: CastLanguage, types: &TypeFactory) -> CastStrategy {
        CastStrategy { language, promote_size: types.size_of_int() }
    }

    /// Establish the data-type factory (`setTypeFactory`): the promotion size becomes the size of
    /// `int`.
    pub fn set_type_factory(&mut self, types: &TypeFactory) {
        self.promote_size = types.size_of_int();
    }

    /// The language whose rules this strategy applies.
    pub fn language(&self) -> CastLanguage {
        self.language
    }

    /// The size integers get promoted to.
    pub fn promote_size(&self) -> i32 {
        self.promote_size
    }

    /// Does there need to be a visible cast between the given data-types (`castStandard`)? The
    /// cast is from a *current* data-type to an *expected* data-type. `None` is returned if no
    /// cast is required, otherwise the data-type to cast to (usually the expected data-type).
    /// `care_uint_int` is `true` if we care about a change in signedness, `care_ptr_uint` if we
    /// care about conversions between pointers and unsigned values.
    pub fn cast_standard(
        &self,
        types: &TypeFactory,
        reqtype: TypeId,
        curtype: TypeId,
        care_uint_int: bool,
        care_ptr_uint: bool,
    ) -> Option<TypeId> {
        match self.language {
            CastLanguage::C => cast_standard_c(types, reqtype, curtype, care_uint_int, care_ptr_uint),
            CastLanguage::Java => {
                cast_standard_java(types, reqtype, curtype, care_uint_int, care_ptr_uint)
            }
        }
    }

    /// Is truncating an input data-type, producing an output data-type, considered a cast
    /// (`isSubpieceCast`)? The data-types are those of the input and output of a SUBPIECE
    /// operation and `offset` is the number of bytes truncated by it.
    pub fn is_subpiece_cast(
        &self,
        types: &TypeFactory,
        outtype: TypeId,
        intype: TypeId,
        offset: u32,
    ) -> bool {
        if offset != 0 {
            return false;
        }
        let inmeta = types.get(intype).metatype();
        if !matches!(
            inmeta,
            Metatype::Int
                | Metatype::Uint
                | Metatype::Unknown
                | Metatype::Ptr
                | Metatype::PartialStruct
                | Metatype::PartialUnion
        ) {
            return false;
        }
        let outmeta = types.get(outtype).metatype();
        if !matches!(
            outmeta,
            Metatype::Int | Metatype::Uint | Metatype::Unknown | Metatype::Ptr | Metatype::Float
        ) {
            return false;
        }
        if inmeta == Metatype::Ptr {
            if outmeta == Metatype::Ptr && types.get(outtype).size() < types.get(intype).size() {
                return true; // Cast from far pointer to near pointer
            }
            if outmeta != Metatype::Int && outmeta != Metatype::Uint {
                return false; // other casts don't make sense for pointers
            }
        }
        true
    }

    /// Is the given data-type truncation considered a cast, given endianness concerns
    /// (`isSubpieceCastEndian`)? This is equivalent to [`CastStrategy::is_subpiece_cast`] but
    /// where the truncation is accomplished by pulling bytes directly out of memory. The input
    /// data-type is assumed laid down in memory and the output value is pulled starting at byte
    /// `offset`; `is_big_endian` is `true` if the address space holding the memory is big endian.
    pub fn is_subpiece_cast_endian(
        &self,
        types: &TypeFactory,
        outtype: TypeId,
        intype: TypeId,
        offset: u32,
        is_big_endian: bool,
    ) -> bool {
        let mut tmpoff = offset;
        if is_big_endian {
            tmpoff = (types.get(intype).size() as u32).wrapping_sub(1).wrapping_sub(offset);
        }
        self.is_subpiece_cast(types, outtype, intype, tmpoff)
    }

    /// Is sign-extending an input data-type, producing an output data-type, considered a cast
    /// (`isSextCast`)? The data-types are those of an INT_SEXT operation.
    pub fn is_sext_cast(&self, types: &TypeFactory, outtype: TypeId, intype: TypeId) -> bool {
        let metaout = types.get(outtype).metatype();
        if metaout != Metatype::Uint && metaout != Metatype::Int {
            return false;
        }
        let metain = types.get(intype).metatype();
        // Casting to larger storage always extends based on signedness of the input data-type
        // So the input must be SIGNED in order to treat SEXT as a cast
        metain == Metatype::Int || metain == Metatype::Bool
    }

    /// Is zero-extending an input data-type, producing an output data-type, considered a cast
    /// (`isZextCast`)? The data-types are those of an INT_ZEXT operation.
    pub fn is_zext_cast(&self, types: &TypeFactory, outtype: TypeId, intype: TypeId) -> bool {
        match self.language {
            CastLanguage::C => {
                let metaout = types.get(outtype).metatype();
                if metaout != Metatype::Uint && metaout != Metatype::Int {
                    return false;
                }
                let metain = types.get(intype).metatype();
                // Casting to larger storage always extends based on signedness of the input
                // data-type, so the input must be UNSIGNED in order to treat ZEXT as a cast
                metain == Metatype::Uint || metain == Metatype::Bool
            }
            CastLanguage::Java => {
                let is_int = |m: Metatype| {
                    m == Metatype::Int || m == Metatype::Uint || m == Metatype::Bool
                };
                let outmeta = types.get(outtype).metatype();
                if !is_int(outmeta) {
                    return false;
                }
                let inty = types.get(intype);
                let inmeta = inty.metatype();
                if !is_int(inmeta) {
                    return false; // Non-integer types, print functional ZEXT
                }
                if inty.size() == 2 && !inty.is_char_print() {
                    return false; // cast is not zext for short
                }
                if inty.size() == 1 && inmeta == Metatype::Int {
                    return false; // cast is not zext for byte
                }
                if inty.size() >= 4 {
                    return false; // cast is not zext for int and long
                }
                true
            }
        }
    }
}

/// `CastStrategyC::castStandard`.
fn cast_standard_c(
    types: &TypeFactory,
    reqtype: TypeId,
    curtype: TypeId,
    mut care_uint_int: bool,
    care_ptr_uint: bool,
) -> Option<TypeId> {
    // Generic casting rules that apply for most ops
    if curtype == reqtype {
        return None; // Types are equal, no cast required
    }
    if types.get(curtype).metatype() == Metatype::Void {
        return Some(reqtype); // If coming from "void" (as a dereferenced pointer) we need a cast
    }
    let mut reqbase = reqtype;
    let mut curbase = curtype;
    let mut isptr = false;
    while types.get(reqbase).metatype() == Metatype::Ptr
        && types.get(curbase).metatype() == Metatype::Ptr
    {
        let (Some(reqptr), Some(curptr)) =
            (types.get(reqbase).as_pointer(), types.get(curbase).as_pointer())
        else {
            break;
        };
        if reqptr.wordsize != curptr.wordsize {
            return Some(reqtype);
        }
        if reqptr.space != curptr.space && reqptr.space.is_some() && curptr.space.is_some() {
            return Some(reqtype); // Pointers to different address spaces. We must cast
            // If one pointer doesn't have an address, assume a conversion to/from sub-type and
            // don't need a cast
        }
        reqbase = reqptr.ptrto;
        curbase = curptr.ptrto;
        care_uint_int = true;
        isptr = true;
    }
    while let Some(t) = types.get(reqbase).typedef() {
        reqbase = t;
    }
    while let Some(t) = types.get(curbase).typedef() {
        curbase = t;
    }
    if curbase == reqbase {
        return None; // Different typedefs could point to the same type
    }
    let (reqty, curty) = (types.get(reqbase), types.get(curbase));
    if reqty.metatype() == Metatype::Void || curty.metatype() == Metatype::Void {
        return None; // Don't cast to or from a void pointer
    }
    if reqty.size() != curty.size() {
        if reqty.is_variable_length() && isptr && reqty.has_same_variable_base(curty) {
            return None; // Don't need a cast
        }
        return Some(reqtype); // Otherwise, always cast change in size
    }
    let curmeta = curty.metatype();
    match reqty.metatype() {
        Metatype::Unknown | Metatype::PartialStruct | Metatype::PartialUnion => {
            // As they are ultimately stripped, treat partials as undefined
            return None;
        }
        Metatype::Uint => {
            if !care_uint_int {
                // Note: meta can be Uint if curbase is typedef/enumerated
                if matches!(
                    curmeta,
                    Metatype::Unknown
                        | Metatype::Int
                        | Metatype::Uint
                        | Metatype::Bool
                        | Metatype::PartialStruct
                        | Metatype::PartialUnion
                ) {
                    return None;
                }
            } else {
                if curmeta == Metatype::Uint || curmeta == Metatype::Bool {
                    // Can be Uint for typedef/enumerated
                    return None;
                }
                if isptr
                    && matches!(
                        curmeta,
                        Metatype::Unknown | Metatype::PartialStruct | Metatype::PartialUnion
                    )
                {
                    return None; // Don't cast pointers to unknown
                }
            }
            if !care_ptr_uint && curmeta == Metatype::Ptr {
                return None;
            }
        }
        Metatype::Int => {
            if !care_uint_int {
                // Note: meta can be Int if curbase is an enumerated type
                if matches!(
                    curmeta,
                    Metatype::Unknown
                        | Metatype::Int
                        | Metatype::Uint
                        | Metatype::Bool
                        | Metatype::PartialStruct
                        | Metatype::PartialUnion
                ) {
                    return None;
                }
            } else {
                if curmeta == Metatype::Int || curmeta == Metatype::Bool {
                    // Can be Int for typedef/enumerated/char
                    return None;
                }
                if isptr
                    && matches!(
                        curmeta,
                        Metatype::Unknown | Metatype::PartialStruct | Metatype::PartialUnion
                    )
                {
                    return None; // Don't cast pointers to unknown
                }
            }
        }
        Metatype::Code => {
            if curmeta == Metatype::Code && code_without_prototype(reqty, curty) {
                // Don't cast between function pointer and generic code pointer
                return None;
            }
        }
        _ => {}
    }
    Some(reqtype)
}

/// `CastStrategyJava::castStandard`.
fn cast_standard_java(
    types: &TypeFactory,
    reqtype: TypeId,
    curtype: TypeId,
    care_uint_int: bool,
    _care_ptr_uint: bool,
) -> Option<TypeId> {
    if curtype == reqtype {
        return None; // Types are equal, no cast required
    }
    let (reqty, curty) = (types.get(reqtype), types.get(curtype));
    if reqty.metatype() == Metatype::Ptr || curty.metatype() == Metatype::Ptr {
        // There must be explicit cast op between objects, so assume no cast necessary
        return None;
    }
    if reqty.metatype() == Metatype::Void || curty.metatype() == Metatype::Void {
        return None; // Don't cast from or to VOID
    }
    if reqty.size() != curty.size() {
        return Some(reqtype); // Always cast change in size
    }
    let curmeta = curty.metatype();
    match reqty.metatype() {
        Metatype::Unknown | Metatype::PartialStruct | Metatype::PartialUnion => {
            // As they are ultimately stripped, treat partials as undefined
            return None;
        }
        Metatype::Uint => {
            if !care_uint_int {
                // Note: meta can be Uint if curbase is typedef/enumerated
                if matches!(
                    curmeta,
                    Metatype::Unknown
                        | Metatype::Int
                        | Metatype::Uint
                        | Metatype::Bool
                        | Metatype::PartialStruct
                        | Metatype::PartialUnion
                ) {
                    return None;
                }
            } else if curmeta == Metatype::Uint || curmeta == Metatype::Bool {
                // Can be Uint for typedef/enumerated
                return None;
            }
        }
        Metatype::Int => {
            if !care_uint_int {
                // Note: meta can be Int if curbase is an enumerated type
                if matches!(
                    curmeta,
                    Metatype::Unknown
                        | Metatype::Int
                        | Metatype::Uint
                        | Metatype::Bool
                        | Metatype::PartialStruct
                        | Metatype::PartialUnion
                ) {
                    return None;
                }
            } else if curmeta == Metatype::Int || curmeta == Metatype::Bool {
                // Can be Int for typedef/enumerated/char
                return None;
            }
        }
        Metatype::Code => {
            if curmeta == Metatype::Code && code_without_prototype(reqty, curty) {
                // Don't cast between function pointer and generic code pointer
                return None;
            }
        }
        _ => {}
    }
    Some(reqtype)
}

/// Does either of the two code data-types lack a function prototype?
fn code_without_prototype(a: &super::datatype::Datatype, b: &super::datatype::Datatype) -> bool {
    a.as_code().is_none_or(|c| c.proto.is_none()) || b.as_code().is_none_or(|c| c.proto.is_none())
}
