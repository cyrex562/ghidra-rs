//! `PrimitiveExtractor` (`modelrules.hh/.cc`): the primitive data-types making up a composite.

use crate::decompiler::core::types::{DatatypeKind, Metatype, TypeFactory, TypeId};

/// One primitive of an extracted data-type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Primitive {
    /// The primitive data-type.
    pub dt: TypeId,
    /// Offset within the container.
    pub offset: i32,
}

const UNKNOWN_ELEMENT: u32 = 1;
const UNALIGNED: u32 = 2;
const EXTRA_SPACE: u32 = 4;
const INVALID: u32 = 8;
const UNION_INVALID: u32 = 16;

/// A list of the primitives of a data-type, with the properties of the layout
/// (`PrimitiveExtractor`).
///
/// The extractor flattens arrays and structures (and, optionally, unions through a common
/// refinement of their members) and records whether the data-type contains unknown elements,
/// unaligned elements or holes.
pub struct PrimitiveExtractor<'a> {
    types: &'a TypeFactory,
    primitives: Vec<Primitive>,
    flags: u32,
}

impl<'a> PrimitiveExtractor<'a> {
    /// Extract the primitives of `dt` (`PrimitiveExtractor(dt, unionIllegal, offset, max)`).
    ///
    /// * `union_illegal` makes a union an illegal element
    /// * `offset` is the starting offset of the data-type
    /// * `max` is the maximum number of primitives; exceeding it invalidates the extraction
    pub fn new(types: &'a TypeFactory, dt: TypeId, union_illegal: bool, offset: i32, max: i32) -> Self {
        let mut res = PrimitiveExtractor {
            types,
            primitives: Vec::new(),
            flags: if union_illegal { UNION_INVALID } else { 0 },
        };
        if !res.extract(dt, max, offset) {
            res.flags |= INVALID;
        }
        res
    }

    /// The number of primitives extracted (`size`).
    pub fn size(&self) -> usize {
        self.primitives.len()
    }

    /// The `i`-th primitive (`get`).
    pub fn get(&self, i: usize) -> &Primitive {
        &self.primitives[i]
    }

    /// `true` if primitives were successfully extracted (`isValid`).
    pub fn is_valid(&self) -> bool {
        self.flags & INVALID == 0
    }

    /// `true` if there is at least one `unknown` primitive (`containsUnknown`).
    pub fn contains_unknown(&self) -> bool {
        self.flags & UNKNOWN_ELEMENT != 0
    }

    /// `true` if all elements are aligned (`isAligned`).
    pub fn is_aligned(&self) -> bool {
        self.flags & UNALIGNED == 0
    }

    /// `true` if there is empty space that is not alignment padding (`containsHoles`).
    pub fn contains_holes(&self) -> bool {
        self.flags & EXTRA_SPACE != 0
    }

    fn align_size(&self, id: TypeId) -> i32 {
        self.types.get(id).align_size()
    }

    /// Add a primitive from `small` (starting at `point`) or the big one to the common
    /// refinement `res`; returns the next position in `small`, or -1 on an improper overlap
    /// (`checkOverlap`).
    fn check_overlap(&self, res: &mut Vec<Primitive>, small: &[Primitive], mut point: i32, big: &Primitive) -> i32 {
        let end_off = big.offset + self.align_size(big.dt);
        // If big data-type is a float, let smaller primitives override it, otherwise we keep the big primitive
        let use_small = self.types.get(big.dt).metatype() == Metatype::Float;
        while (point as usize) < small.len() {
            let mut cur_off = small[point as usize].offset;
            if cur_off >= end_off {
                break;
            }
            cur_off += self.align_size(small[point as usize].dt);
            if cur_off > end_off {
                return -1; // Improper overlap of the end of big
            }
            if use_small {
                res.push(small[point as usize]);
            }
            point += 1;
        }
        if !use_small {
            // If big data-type was preferred, use the big primitive in the refinement
            res.push(*big);
        }
        point
    }

    /// Replace `first` with the common refinement of `first` and `second`; `false` if they
    /// cannot be refined (`commonRefinement`).
    fn common_refinement(&self, first: &mut Vec<Primitive>, second: &[Primitive]) -> bool {
        let mut first_point = 0i32;
        let mut second_point = 0i32;
        let mut common: Vec<Primitive> = Vec::new();
        while (first_point as usize) < first.len() && (second_point as usize) < second.len() {
            let first_element = first[first_point as usize];
            let second_element = second[second_point as usize];
            if first_element.offset < second_element.offset
                && first_element.offset + self.align_size(first_element.dt) <= second_element.offset
            {
                common.push(first_element);
                first_point += 1;
                continue;
            }
            if second_element.offset < first_element.offset
                && second_element.offset + self.align_size(second_element.dt) <= first_element.offset
            {
                common.push(second_element);
                second_point += 1;
                continue;
            }
            if self.align_size(first_element.dt) >= self.align_size(second_element.dt) {
                second_point = self.check_overlap(&mut common, second, second_point, &first_element);
                if second_point < 0 {
                    return false;
                }
                first_point += 1;
            } else {
                first_point = self.check_overlap(&mut common, first, first_point, &second_element);
                if first_point < 0 {
                    return false;
                }
                second_point += 1;
            }
        }
        // Add any tail primitives from either list
        common.extend_from_slice(&first[first_point as usize..]);
        common.extend_from_slice(&second[second_point as usize..]);
        *first = common; // Replace first with the refinement
        true
    }

    /// Add the primitives representing a union data-type (`handleUnion`).
    fn handle_union(&mut self, dt: TypeId, max: i32, offset: i32) -> bool {
        if self.flags & UNION_INVALID != 0 {
            return false;
        }
        let fields: Vec<(TypeId, i32)> = match self.types.get(dt).kind() {
            DatatypeKind::Union(u) => u.fields.iter().map(|f| (f.ty, f.offset)).collect(),
            _ => return false,
        };
        if fields.is_empty() {
            return false;
        }
        let first = PrimitiveExtractor::new(self.types, fields[0].0, false, offset + fields[0].1, max);
        if !first.is_valid() {
            return false;
        }
        let mut common = first.primitives;
        for &(ty, off) in &fields[1..] {
            let next = PrimitiveExtractor::new(self.types, ty, false, offset + off, max);
            if !next.is_valid() {
                return false;
            }
            if !self.common_refinement(&mut common, &next.primitives) {
                return false;
            }
        }
        if (self.primitives.len() + common.len()) as i64 > max as i64 {
            return false;
        }
        self.primitives.extend(common);
        true
    }

    /// Extract the primitives of `dt` found at `offset` (`extract`).
    fn extract(&mut self, dt: TypeId, max: i32, mut offset: i32) -> bool {
        let meta = self.types.get(dt).metatype();
        match meta {
            Metatype::Unknown
            | Metatype::Int
            | Metatype::Uint
            | Metatype::Bool
            | Metatype::Code
            | Metatype::Float
            | Metatype::Ptr
            | Metatype::PtrRel => {
                if meta == Metatype::Unknown {
                    self.flags |= UNKNOWN_ELEMENT; // Mark that the data-type contains an unknown primitive
                }
                if self.primitives.len() as i64 >= max as i64 {
                    return false;
                }
                self.primitives.push(Primitive { dt, offset });
                true
            }
            Metatype::Array => {
                let (base, num_els) = match self.types.get(dt).as_array() {
                    Some(a) => (a.arrayof, a.arraysize),
                    None => return false,
                };
                for _ in 0..num_els {
                    if !self.extract(base, max, offset) {
                        return false;
                    }
                    offset += self.align_size(base);
                }
                true
            }
            Metatype::Union => self.handle_union(dt, max, offset),
            Metatype::Struct => {
                let fields: Vec<(TypeId, i32)> = match self.types.get(dt).as_struct() {
                    Some(s) => s.fields.iter().map(|f| (f.ty, f.offset)).collect(),
                    None => return false,
                };
                let mut expected_off = offset;
                for (comp_dt, field_off) in fields {
                    let cur_off = field_off + offset;
                    let align = self.types.get(comp_dt).alignment();
                    if cur_off % align != 0 {
                        self.flags |= UNALIGNED;
                    }
                    let rem = expected_off % align;
                    if rem != 0 {
                        expected_off += align - rem;
                    }
                    if expected_off != cur_off {
                        self.flags |= EXTRA_SPACE;
                    }
                    if !self.extract(comp_dt, max, cur_off) {
                        return false;
                    }
                    expected_off = cur_off + self.align_size(comp_dt);
                }
                true
            }
            _ => false,
        }
    }
}
