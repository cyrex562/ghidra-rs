//! The text of a type record: `AbstractMsType.toString()` (`emit(builder, Bind.NONE)`) over the type table the
//! reader parses ([`TypeTable`]), with `PrimitiveMsType`'s type strings.
//!
//! The text is what the PDB applicator names a member pointer by: `PointerTypeApplier.processMemberPointer` gives the
//! structure standing for it the name `pmf_%08x`/`pdm_%08x` of the Java hash code (`String.hashCode`) of this text,
//! so every character of it is the name.
//!
//! The builder is a declarator being built, as in Java: a type puts its text in front of it (`insert(0, ..)`), after
//! it (`append`), or both (a pointer). `bind` says how tightly the declarator so far binds, which decides where a
//! function or array type parenthesises it.
//!
//! The records the reader does not parse (`MsType::Other`) have no text here.

use crate::format::pdb2::pdbreader::pdb_type_records::{CompositeKind, FieldListEntry, MsType, PointerAttributes, TypeTable};
use crate::format::pdb2::pdbreader::r#type::abstract_ms_type::Bind;

/// A nest of records deeper than this has no text: Java recurses without bound, a PDB whose types cycle
/// through their field lists would overflow its stack.
const MAX_DEPTH: usize = 256;

/// `PrimitiveMsType.processType`: the type string of each primitive record number the table names, ordered by number.
const PRIMITIVE_TYPE_STRINGS: [(u32, &str); 357] = [
    (0x0000, "T_NOTYPE"),
    (0x0001, "T_ABS"),
    (0x0002, "T_SEGMENT"),
    (0x0003, "void"),
    (0x0004, "T_CURRENCY"),
    (0x0005, "T_NBASICSTR"),
    (0x0006, "T_FBASICSTR"),
    (0x0007, "T_NOTTRANS"),
    (0x0008, "T_HRESULT"),
    (0x0010, "signed char"),
    (0x0011, "short"),
    (0x0012, "long"),
    (0x0013, "T_QUAD"),
    (0x0014, "T_OCT"),
    (0x0020, "unsigned char"),
    (0x0021, "unsigned short"),
    (0x0022, "unsigned long"),
    (0x0023, "T_UQUAD"),
    (0x0024, "T_UOCT"),
    (0x0030, "T_BOOL08"),
    (0x0031, "T_BOOL16"),
    (0x0032, "T_BOOL32"),
    (0x0033, "T_BOOL64"),
    (0x0034, "T_BOOL128"),
    (0x0040, "T_REAL32"),
    (0x0041, "T_REAL64"),
    (0x0042, "T_REAL80"),
    (0x0043, "T_REAL128"),
    (0x0044, "T_REAL48"),
    (0x0045, "T_REAL32PP"),
    (0x0046, "T_REAL16"),
    (0x0050, "T_CPLX32"),
    (0x0051, "T_CPLX64"),
    (0x0052, "T_CPLX80"),
    (0x0053, "T_CPLX128"),
    (0x0060, "T_BIT"),
    (0x0061, "T_PASCHAR"),
    (0x0062, "T_BOOL32FF"),
    (0x0068, "T_INT1"),
    (0x0069, "T_UINT1"),
    (0x0070, "char"),
    (0x0071, "wchar_t"),
    (0x0072, "int16"),
    (0x0073, "unsigned int16"),
    (0x0074, "int"),
    (0x0075, "unsigned"),
    (0x0076, "T_INT8"),
    (0x0077, "T_UINT8"),
    (0x0078, "T_INT16"),
    (0x0079, "T_UINT16"),
    (0x007a, "T_CHAR16"),
    (0x007b, "T_CHAR32"),
    (0x007c, "T_CHAR8"),
    (0x0103, "void near*"),
    (0x0110, "signed char near*"),
    (0x0111, "short near*"),
    (0x0112, "long near*"),
    (0x0113, "T_PQUAD"),
    (0x0114, "T_POCT"),
    (0x0120, "unsigned char near*"),
    (0x0121, "unsigned short near*"),
    (0x0122, "unsigned long near*"),
    (0x0123, "T_PUQUAD"),
    (0x0124, "T_PUOCT"),
    (0x0130, "T_PBOOL08"),
    (0x0131, "T_PBOOL16"),
    (0x0132, "T_PBOOL32"),
    (0x0133, "T_PBOOL64"),
    (0x0134, "T_PBOOL128"),
    (0x0140, "T_PREAL32"),
    (0x0141, "T_PREAL64"),
    (0x0142, "T_PREAL80"),
    (0x0143, "T_PREAL128"),
    (0x0144, "T_PREAL48"),
    (0x0145, "T_PREAL32PP"),
    (0x0146, "T_PREAL16"),
    (0x0150, "T_PCPLX32"),
    (0x0151, "T_PCPLX64"),
    (0x0152, "T_PCPLX80"),
    (0x0153, "T_PCPLX128"),
    (0x0168, "T_PINT1"),
    (0x0169, "T_PUINT1"),
    (0x0170, "char near*"),
    (0x0171, "wchar_t near*"),
    (0x0172, "int16 near*"),
    (0x0173, "unsigned int16 near*"),
    (0x0174, "PINT4"),
    (0x0175, "PUINT4"),
    (0x0176, "T_PINT8"),
    (0x0177, "T_PUINT8"),
    (0x0178, "T_PINT16"),
    (0x0179, "T_PUINT16"),
    (0x017a, "T_PCHAR16"),
    (0x017b, "T_PCHAR32"),
    (0x017c, "T_PCHAR8"),
    (0x01f0, "T_NCVPTR"),
    (0x0203, "void far*"),
    (0x0210, "char far*"),
    (0x0211, "short far*"),
    (0x0212, "long far*"),
    (0x0213, "T_PFQUAD"),
    (0x0214, "T_PFOCT"),
    (0x0220, "unsigned char far*"),
    (0x0221, "unsigned short far*"),
    (0x0222, "unsigned long far*"),
    (0x0223, "T_PFUQUAD"),
    (0x0224, "T_PFUOCT"),
    (0x0230, "T_PFBOOL08"),
    (0x0231, "T_PFBOOL16"),
    (0x0232, "T_PFBOOL32"),
    (0x0233, "T_PFBOOL64"),
    (0x0234, "T_PFBOOL128"),
    (0x0240, "T_PFREAL32"),
    (0x0241, "T_PFREAL64"),
    (0x0242, "T_PFREAL80"),
    (0x0243, "T_PFREAL128"),
    (0x0244, "T_PFREAL48"),
    (0x0245, "T_PFREAL32PP"),
    (0x0246, "T_PFREAL16"),
    (0x0250, "T_PFCPLX32"),
    (0x0251, "T_PFCPLX64"),
    (0x0252, "T_PFCPLX80"),
    (0x0253, "T_PFCPLX128"),
    (0x0268, "T_PFINT1"),
    (0x0269, "T_PFUINT1"),
    (0x0270, "char far*"),
    (0x0271, "wchar_t far*"),
    (0x0272, "int16 far*"),
    (0x0273, "unsigned int16 far*"),
    (0x0274, "PFINT4"),
    (0x0275, "PFUINT4"),
    (0x0276, "T_PFINT8"),
    (0x0277, "T_PFUINT8"),
    (0x0278, "T_PFINT16"),
    (0x0279, "T_PFUINT16"),
    (0x027a, "T_PFCHAR16"),
    (0x027b, "T_PFCHAR32"),
    (0x027c, "T_PFCHAR8"),
    (0x02f0, "T_FCVPTR"),
    (0x0303, "void huge*"),
    (0x0310, "char huge*"),
    (0x0311, "short huge*"),
    (0x0312, "long huge*"),
    (0x0313, "T_PHQUAD"),
    (0x0314, "T_PHOCT"),
    (0x0320, "unsigned char huge*"),
    (0x0321, "unsigned short huge*"),
    (0x0322, "unsigned long huge*"),
    (0x0323, "T_PHUQUAD"),
    (0x0324, "T_PHUOCT"),
    (0x0330, "T_PHBOOL08"),
    (0x0331, "T_PHBOOL16"),
    (0x0332, "T_PHBOOL32"),
    (0x0333, "T_PHBOOL64"),
    (0x0334, "T_PHBOOL128"),
    (0x0340, "T_PHREAL32"),
    (0x0341, "T_PHREAL64"),
    (0x0342, "T_PHREAL80"),
    (0x0343, "T_PHREAL128"),
    (0x0344, "T_PHREAL48"),
    (0x0345, "T_PHREAL32PP"),
    (0x0346, "T_PHREAL16"),
    (0x0350, "T_PHCPLX32"),
    (0x0351, "T_PHCPLX64"),
    (0x0352, "T_PHCPLX80"),
    (0x0353, "T_PHCPLX128"),
    (0x0368, "T_PHINT1"),
    (0x0369, "T_PHUINT1"),
    (0x0370, "char huge*"),
    (0x0371, "wchar_t huge*"),
    (0x0372, "int16 huge*"),
    (0x0373, "unsigned int16 huge*"),
    (0x0374, "PHINT4"),
    (0x0375, "PHUINT4"),
    (0x0376, "T_PHINT8"),
    (0x0377, "T_PHUINT8"),
    (0x0378, "T_PHINT16"),
    (0x0379, "T_PHUINT16"),
    (0x037a, "T_PHCHAR16"),
    (0x037b, "T_PHCHAR32"),
    (0x037c, "T_PHCHAR8"),
    (0x03f0, "T_HCVPTR"),
    (0x0403, "void *"),
    (0x0408, "T_32PHRESULT"),
    (0x0410, "char *"),
    (0x0411, "T_32PSHORT"),
    (0x0412, "T_32PLONG"),
    (0x0413, "T_32PQUAD"),
    (0x0414, "T_32POCT"),
    (0x0420, "unsigned char *"),
    (0x0421, "T_32PUSHORT"),
    (0x0422, "T_32PULONG"),
    (0x0423, "T_32PUQUAD"),
    (0x0424, "T_32PUOCT"),
    (0x0430, "T_32PBOOL08"),
    (0x0431, "T_32PBOOL16"),
    (0x0432, "T_32PBOOL32"),
    (0x0433, "T_32PBOOL64"),
    (0x0434, "T_32PBOOL128"),
    (0x0440, "T_32PREAL32"),
    (0x0441, "T_32PREAL64"),
    (0x0442, "T_32PREAL80"),
    (0x0443, "T_32PREAL128"),
    (0x0444, "T_32PREAL48"),
    (0x0445, "T_32PREAL32PP"),
    (0x0446, "T_32PREAL16"),
    (0x0450, "T_32PCPLX32"),
    (0x0451, "T_32PCPLX64"),
    (0x0452, "T_32PCPLX80"),
    (0x0453, "T_32PCPLX128"),
    (0x0468, "T_32PINT1"),
    (0x0469, "T_32PUINT1"),
    (0x0470, "char *"),
    (0x0471, "wchar_t *"),
    (0x0472, "T_32PINT2"),
    (0x0473, "T_32PUINT2"),
    (0x0474, "T_32PINT4"),
    (0x0475, "T_32PUINT4"),
    (0x0476, "T_32PINT8"),
    (0x0477, "T_32PUINT8"),
    (0x0478, "T_32PINT16"),
    (0x0479, "T_32PUINT16"),
    (0x047a, "T_32PCHAR16"),
    (0x047b, "T_32PCHAR32"),
    (0x047c, "T_32PCHAR8"),
    (0x04f0, "T_32NCVPTR"),
    (0x0503, "T_32PFVOID"),
    (0x0510, "T_32PFCHAR"),
    (0x0511, "T_32PFSHORT"),
    (0x0512, "T_32PFLONG"),
    (0x0513, "T_32PFQUAD"),
    (0x0514, "T_32PFOCT"),
    (0x0520, "T_32PFUCHAR"),
    (0x0521, "T_32PFUSHORT"),
    (0x0522, "T_32PFULONG"),
    (0x0523, "T_32PFUQUAD"),
    (0x0524, "T_32PFUOCT"),
    (0x0530, "T_32PFBOOL08"),
    (0x0531, "T_32PFBOOL16"),
    (0x0532, "T_32PFBOOL32"),
    (0x0533, "T_32PFBOOL64"),
    (0x0534, "T_32PFBOOL128"),
    (0x0540, "T_32PFREAL32"),
    (0x0541, "T_32PFREAL64"),
    (0x0542, "T_32PFREAL80"),
    (0x0543, "T_32PFREAL128"),
    (0x0544, "T_32PFREAL48"),
    (0x0545, "T_32PFREAL32PP"),
    (0x0546, "T_32PFREAL16"),
    (0x0550, "T_32PFCPLX32"),
    (0x0551, "T_32PFCPLX64"),
    (0x0552, "T_32PFCPLX80"),
    (0x0553, "T_32PFCPLX128"),
    (0x0568, "T_32PFINT1"),
    (0x0569, "T_32PFUINT1"),
    (0x0570, "T_32PFRCHAR"),
    (0x0571, "T_32PFWCHAR"),
    (0x0572, "T_32PFINT2"),
    (0x0573, "T_32PFUINT2"),
    (0x0574, "T_32PFINT4"),
    (0x0575, "T_32PFUINT4"),
    (0x0576, "T_32PFINT8"),
    (0x0577, "T_32PFUINT8"),
    (0x0578, "T_32PFINT16"),
    (0x0579, "T_32PFUINT16"),
    (0x057a, "T_32PFCHAR16"),
    (0x057b, "T_32PFCHAR32"),
    (0x057c, "T_32PFCHAR8"),
    (0x05f0, "T_32FCVPTR"),
    (0x0603, "T_64PFVOID"),
    (0x0608, "T_64PHRESULT"),
    (0x0610, "T_64PCHAR"),
    (0x0611, "T_64PSHORT"),
    (0x0612, "T_64PLONG"),
    (0x0613, "T_64PQUAD"),
    (0x0614, "T_64POCT"),
    (0x0620, "T_64PUCHAR"),
    (0x0621, "T_64PUSHORT"),
    (0x0622, "T_64PULONG"),
    (0x0623, "T_64PUQUAD"),
    (0x0624, "T_64PUOCT"),
    (0x0630, "T_64PBOOL08"),
    (0x0631, "T_64PBOOL16"),
    (0x0632, "T_64PBOOL32"),
    (0x0633, "T_64PBOOL64"),
    (0x0634, "T_64PBOOL128"),
    (0x0640, "T_64PREAL32"),
    (0x0641, "T_64PREAL64"),
    (0x0642, "T_64PREAL80"),
    (0x0643, "T_64PREAL128"),
    (0x0644, "T_64PREAL48"),
    (0x0645, "T_64PREAL32PP"),
    (0x0646, "T_64PREAL16"),
    (0x0650, "T_64PCPLX32"),
    (0x0651, "T_64PCPLX64"),
    (0x0652, "T_64PCPLX80"),
    (0x0653, "T_64PCPLX128"),
    (0x0668, "T_64PINT1"),
    (0x0669, "T_64PUINT1"),
    (0x0670, "T_64PRCHAR"),
    (0x0671, "T_64PWCHAR"),
    (0x0672, "T_64PINT2"),
    (0x0673, "T_64PUINT2"),
    (0x0674, "T_64PINT4"),
    (0x0675, "T_64PUINT4"),
    (0x0676, "T_64PINT8"),
    (0x0677, "T_64PUINT8"),
    (0x0678, "T_64PINT16"),
    (0x0679, "T_64PUINT16"),
    (0x067a, "T_64PCHAR16"),
    (0x067b, "T_64PCHAR32"),
    (0x067c, "T_64PCHAR8"),
    (0x06f0, "T_64NCVPTR"),
    (0x0703, "T_128PFVOID"),
    (0x0708, "T_128PHRESULT"),
    (0x0710, "T_128PCHAR"),
    (0x0711, "T_128PSHORT"),
    (0x0712, "T_128PLONG"),
    (0x0713, "T_128PQUAD"),
    (0x0714, "T_128POCT"),
    (0x0720, "T_128PUCHAR"),
    (0x0721, "T_128PUSHORT"),
    (0x0722, "T_128PULONG"),
    (0x0723, "T_128PUQUAD"),
    (0x0724, "T_128PUOCT"),
    (0x0730, "T_128PBOOL08"),
    (0x0731, "T_128PBOOL16"),
    (0x0732, "T_128PBOOL32"),
    (0x0733, "T_128PBOOL64"),
    (0x0734, "T_128PBOOL128"),
    (0x0740, "T_128PREAL32"),
    (0x0741, "T_128PREAL64"),
    (0x0742, "T_128PREAL80"),
    (0x0743, "T_128PREAL128"),
    (0x0744, "T_128PREAL48"),
    (0x0745, "T_128PREAL32PP"),
    (0x0746, "T_128PREAL16"),
    (0x0750, "T_128PCPLX32"),
    (0x0751, "T_128PCPLX64"),
    (0x0752, "T_128PCPLX80"),
    (0x0753, "T_128PCPLX128"),
    (0x0768, "T_128PINT1"),
    (0x0769, "T_128PUINT1"),
    (0x0770, "T_128PRCHAR"),
    (0x0771, "T_128PWCHAR"),
    (0x0772, "T_128PINT2"),
    (0x0773, "T_128PUINT2"),
    (0x0774, "T_128PINT4"),
    (0x0775, "T_128PUINT4"),
    (0x0776, "T_128PINT8"),
    (0x0777, "T_128PUINT8"),
    (0x0778, "T_128PINT16"),
    (0x0779, "T_128PUINT16"),
    (0x077a, "T_128PCHAR16"),
    (0x077b, "T_128PCHAR32"),
    (0x077c, "T_128PCHAR8"),
    (0x07f0, "T_128NCVPTR"),
];

/// The ordinal of `bind` (`Bind.ordinal()`: the order of the declaration matters).
fn rank(bind: Bind) -> u8 {
    match bind {
        Bind::Ptr => 0,
        Bind::Array => 1,
        Bind::Proc => 2,
        Bind::None => 3,
    }
}

/// `PrimitiveMsType.getTypeString`: the type string of the primitive record number `number`; one the table does not
/// name is `_UnknownPrimitiveType0X%04X_`.
pub fn primitive_type_string(number: u32) -> String {
    match PRIMITIVE_TYPE_STRINGS.binary_search_by_key(&number, |(n, _)| *n) {
        Ok(at) => PRIMITIVE_TYPE_STRINGS[at].1.to_string(),
        Err(_) => format!("_UnknownPrimitiveType0X{number:04X}_"),
    }
}

/// `String.hashCode()`: the 31-polynomial hash of the UTF-16 code units, as a 32-bit value.
pub fn java_string_hash_code(text: &str) -> u32 {
    text.encode_utf16().fold(0u32, |hash, unit| hash.wrapping_mul(31).wrapping_add(u32::from(unit)))
}

/// `AbstractPointerMsType.PointerType.toString`.
pub fn pointer_type_label(kind: u8) -> &'static str {
    match kind {
        0 => "near",
        1 => "far",
        2 => "huge",
        3 => "base(seg)",
        4 => "base(val)",
        5 => "base(segval)",
        6 => "base(addr)",
        7 => "base(segaddr)",
        8 => "base(type)",
        9 => "base(addr)",
        10 => "",
        11 => "far32",
        12 => "far64",
        13 => "unspecified",
        _ => "invalid",
    }
}

/// `AbstractPointerMsType.MsPointerMode.toString`.
pub fn pointer_mode_label(mode: u8) -> &'static str {
    match mode {
        0 => "*",
        1 => "&",
        2 | 3 => "::*",
        4 => "&&",
        _ => "",
    }
}

/// `AbstractPointerMsType.MemberPointerType.toString`.
fn member_pointer_type_label(value: u16) -> &'static str {
    match value {
        0 => "pdm16_nonvirt",
        1 => "pdm16_vfcn",
        2 => "pdm16_vbase",
        3 => "pdm32_nvvfcn",
        4 => "pdm32_vbase",
        5 => "pmf16_nearnvsa",
        6 => "pmf16_nearnvma",
        7 => "pmf16_nearvbase",
        8 => "pmf16_farnvsa",
        9 => "pmf16_farnvma",
        10 => "pmf16_farvbase",
        11 => "pmf32_nvsa",
        12 => "pmf32_nvma",
        13 => "pmf32_vbase",
        _ => "invalid",
    }
}

/// `MsProperty.emit`: the names of the property bits set, separated by a space.
fn property_text(property: u16) -> String {
    let hfa = match (property >> 11) & 3 {
        1 => Some("float"),
        2 => Some("double"),
        3 => Some("other"),
        _ => None,
    };
    let mocom = match (property >> 14) & 3 {
        1 => Some("ref"),
        2 => Some("value"),
        3 => Some("interface"),
        _ => None,
    };
    let parts = [
        (property & 0x0001 != 0, "packed"),
        (property & 0x0002 != 0, "ctor"),
        (property & 0x0004 != 0, "ovlops"),
        (property & 0x0008 != 0, "isnested"),
        (property & 0x0010 != 0, "cnested"),
        (property & 0x0020 != 0, "opassign"),
        (property & 0x0040 != 0, "opcast"),
        (property & 0x0080 != 0, "fwdref"),
        (property & 0x0100 != 0, "scoped"),
        (property & 0x0200 != 0, "hasuniquename"),
        (property & 0x0400 != 0, "sealed"),
        (hfa.is_some(), hfa.unwrap_or("")),
        (property & 0x2000 != 0, "intrinsic"),
        (mocom.is_some(), mocom.unwrap_or("")),
    ];
    parts.iter().filter(|(set, _)| *set).map(|(_, text)| *text).collect::<Vec<_>>().join(" ")
}

/// `ClassFieldMsAttributes.emit`: the access, the property, and the `<pseudo, noinherit, noconstruct>` flags.
fn class_field_attributes_text(attributes: u16) -> String {
    let access = match attributes & 3 {
        1 => "private",
        2 => "protected",
        3 => "public",
        _ => "",
    };
    let property = match (attributes >> 2) & 7 {
        1 => "virtual",
        2 => "static",
        3 => "friend",
        4 => "<intro>",
        5 => "<pure>",
        6 => "<intro,pure>",
        _ => "",
    };
    let mut text = access.to_string();
    if !access.is_empty() && !property.is_empty() {
        text.push(' ');
    }
    text.push_str(property);
    let flags = [((attributes >> 5) & 1 != 0, "pseudo"), ((attributes >> 6) & 1 != 0, "noinherit"), ((attributes >> 7) & 1 != 0, "noconstruct")];
    if flags.iter().any(|(set, _)| *set) {
        text.push('<');
        text.push_str(&flags.iter().filter(|(set, _)| *set).map(|(_, t)| *t).collect::<Vec<_>>().join(", "));
        text.push('>');
    }
    text
}

/// `FunctionMsAttributes.emit`: the names of the attribute bits set, separated by `|`.
fn function_attributes_text(attributes: u8) -> String {
    let parts = [
        (attributes & 1 != 0, "return UDT (C++ style)"),
        (attributes & 2 != 0, "instance constructor"),
        (attributes & 4 != 0, "instance constructor of a class with virtual base"),
    ];
    parts.iter().filter(|(set, _)| *set).map(|(_, text)| *text).collect::<Vec<_>>().join("|")
}

/// `PointerTypeApplier.processMemberPointer`'s `type.toString()` and the rest of `AbstractMsType.toString()`: the
/// text of the type record `number` of `types`.
pub fn type_text(types: &TypeTable, number: u32) -> String {
    let mut builder = String::new();
    emit(types, number, &mut builder, Bind::None, 0);
    builder
}

/// `AbstractMsType.emit(builder, bind)` of the record `number`.
pub fn emit(types: &TypeTable, number: u32, builder: &mut String, bind: Bind, depth: usize) {
    if depth > MAX_DEPTH {
        return;
    }
    if number < types.type_index_min {
        // `PrimitiveMsType.emit`
        if !builder.is_empty() {
            builder.insert(0, ' ');
        }
        builder.insert_str(0, &primitive_type_string(number));
        return;
    }
    let Some(record) = types.record(number) else { return };
    let text = |n: u32| {
        let mut out = String::new();
        emit(types, n, &mut out, Bind::None, depth + 1);
        out
    };
    match record {
        MsType::Modifier { underlying, is_const, is_volatile, is_unaligned } => {
            let mut modifiers = String::new();
            if *is_const {
                modifiers.push_str("const ");
            }
            if *is_volatile {
                modifiers.push_str("volatile ");
            }
            if *is_unaligned {
                modifiers.push_str("__unaligned ");
            }
            modifiers.push_str(&text(*underlying));
            modifiers.push(' ');
            builder.insert_str(0, &modifiers);
        }
        MsType::Pointer { underlying, attributes } => emit_pointer(types, *underlying, attributes, builder, depth),
        MsType::Procedure { return_type, argument_list, .. } => {
            if rank(bind) < rank(Bind::Proc) {
                builder.insert(0, '(');
                builder.push(')');
            }
            builder.push_str(&text(*argument_list));
            emit(types, *return_type, builder, Bind::Proc, depth + 1);
        }
        MsType::MemberFunction { return_type, containing_class, this_pointer, attributes, parameter_count, argument_list, this_adjuster, .. } => {
            if rank(bind) < rank(Bind::Proc) {
                builder.insert(0, '(');
                builder.push(')');
            }
            builder.insert_str(0, &format!("{}::", text(*containing_class)));
            builder.push_str(&text(*argument_list));
            builder.push('<');
            let mut this = String::from("this");
            emit(types, *this_pointer, &mut this, Bind::None, depth + 1);
            builder.push_str(&this);
            builder.push_str(&format!(",{this_adjuster},{parameter_count},{}>", function_attributes_text(*attributes)));
            emit(types, *return_type, builder, Bind::Proc, depth + 1);
        }
        MsType::ArgumentList { arguments } => {
            builder.push('(');
            builder.push_str(&arguments.iter().map(|a| text(*a)).collect::<Vec<_>>().join(", "));
            builder.push(')');
        }
        MsType::FieldList { entries } => emit_field_list(types, entries, builder, depth),
        MsType::Composite { kind, count, property, field_list, name, .. } => {
            let type_string = match kind {
                CompositeKind::Class => "class",
                CompositeKind::Structure => "struct",
                CompositeKind::Union => "union",
            };
            let fields = if *field_list == 0 { "{}".to_string() } else { text(*field_list) };
            builder.insert_str(0, &format!("{type_string} {name}<{count},{}>{fields} ", property_text(*property)));
        }
        MsType::Enum { count, property, underlying, field_list, name, .. } => {
            let fields = if *field_list == 0 { String::new() } else { text(*field_list) };
            builder.insert_str(0, &format!("enum {name}<{count},{},{}>{fields} ", text(*underlying), property_text(*property)));
        }
        MsType::Array { element, index, size, .. } => {
            if rank(bind) < rank(Bind::Array) {
                builder.insert(0, '(');
                builder.push(')');
            }
            builder.push_str(&format!("[{size}<{}>]", text(*index)));
            emit(types, *element, builder, Bind::Array, depth + 1);
        }
        MsType::BitField { base, length, position } => {
            emit(types, *base, builder, Bind::None, depth + 1);
            builder.push_str(&format!(" : {length} <@{position}>"));
        }
        MsType::Other { .. } => {}
    }
}

/// `AbstractPointerMsType.emit`.
fn emit_pointer(types: &TypeTable, underlying: u32, attributes: &PointerAttributes, builder: &mut String, depth: usize) {
    let (flat, volatile, constant) = (attributes.flags & 1 != 0, attributes.flags & 2 != 0, attributes.flags & 4 != 0);
    let mut mine = String::new();
    if flat {
        mine.push_str("flat ");
    }
    if attributes.mode == 2 || attributes.mode == 3 {
        emit(types, attributes.containing_class, builder, Bind::None, depth + 1);
        mine.push_str(pointer_mode_label(attributes.mode));
        mine.push_str(" <");
        mine.push_str(member_pointer_type_label(attributes.member_pointer_type));
        mine.push('>');
    } else {
        mine.push_str(pointer_type_label(attributes.kind));
        mine.push_str(pointer_mode_label(attributes.mode));
    }
    if constant {
        mine.push_str("const ");
    }
    if volatile {
        mine.push_str("volatile ");
    }
    mine.push(' ');
    builder.insert_str(0, &mine);
    builder.push(' ');
    emit(types, underlying, builder, Bind::Ptr, depth + 1);
}

/// `AbstractFieldListMsType.emit`: the base classes after ` : `, the members in braces, and `...` for methods.
fn emit_field_list(types: &TypeTable, entries: &[FieldListEntry], builder: &mut String, depth: usize) {
    let text = |n: u32| {
        let mut out = String::new();
        emit(types, n, &mut out, Bind::None, depth + 1);
        out
    };
    let declarator = |name: &str, n: u32| {
        let mut out = name.to_string();
        emit(types, n, &mut out, Bind::None, depth + 1);
        out
    };
    let mut bases = Vec::new();
    let mut members = Vec::new();
    let mut methods = false;
    for entry in entries {
        match entry {
            FieldListEntry::BaseClass { attributes, type_index, offset } => {
                bases.push(format!("{}:{}<@{offset}>", class_field_attributes_text(*attributes), text(*type_index)));
            }
            FieldListEntry::Member { attributes, type_index, offset, name } => {
                members.push(format!("{}: {}<@{offset}>", class_field_attributes_text(*attributes), declarator(name, *type_index)));
            }
            FieldListEntry::StaticMember { attributes, type_index, name } => {
                members.push(format!("{}: {}", class_field_attributes_text(*attributes), declarator(name, *type_index)));
            }
            FieldListEntry::VirtualFunctionTablePointer { type_index } => members.push(format!("VFTablePtr: {}", text(*type_index))),
            FieldListEntry::NestedType { type_index, name } => members.push(declarator(name, *type_index)),
            FieldListEntry::Enumerate { attributes, value, name } => {
                members.push(format!("{}: {name}={value}", class_field_attributes_text(*attributes)));
            }
            FieldListEntry::Method { .. } => methods = true,
        }
    }
    if !bases.is_empty() {
        builder.push_str(" : ");
        builder.push_str(&bases.join(", "));
    }
    builder.push_str(" {");
    builder.push_str(&members.join(","));
    builder.push('}');
    if methods {
        builder.push_str("...");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hash_code_is_javas() {
        assert_eq!(java_string_hash_code(""), 0);
        assert_eq!(java_string_hash_code("a"), 97);
        assert_eq!(java_string_hash_code("hello"), 99_162_322);
        // wraps to a negative `int` in Java; the bits are the same
        assert_eq!(java_string_hash_code("The quick brown fox jumps over the lazy dog"), 0xdbac_dd53);
    }

    #[test]
    fn primitives_have_their_type_strings() {
        assert_eq!(primitive_type_string(0x74), "int");
        assert_eq!(primitive_type_string(0x03), "void");
        assert_eq!(primitive_type_string(0x0603), "T_64PFVOID");
        assert_eq!(primitive_type_string(0x0ff0), "_UnknownPrimitiveType0X0FF0_");
    }

    #[test]
    fn property_and_attribute_bits_have_their_names() {
        assert_eq!(property_text(0x0380), "fwdref scoped hasuniquename");
        assert_eq!(property_text(0), "");
        assert_eq!(class_field_attributes_text(0x0003), "public");
        assert_eq!(class_field_attributes_text(0x0007), "public virtual");
        assert_eq!(class_field_attributes_text(0x0021 | 0x0040), "private<pseudo, noinherit>");
    }
}
