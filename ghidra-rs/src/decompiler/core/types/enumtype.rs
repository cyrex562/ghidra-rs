//! Behaviour specific to `TypeEnum`: named-value lookup, the OR-of-names representation of a
//! value, and automatic value assignment.

use std::collections::BTreeMap;

use crate::decompiler::core::address::{calc_mask, coveringmask};
use crate::decompiler::core::error::{CoreError, CoreResult};

use super::datatype::Datatype;

/// How a particular enumeration value is constructed from its named tokens
/// (`TypeEnum::Representation`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Representation {
    /// Name tokens that are ORed together.
    pub matchname: Vec<String>,
    /// If `true`, the value is the bitwise complement of the ORed names.
    pub complement: bool,
    /// Number of bits to left-shift the final value.
    pub shift_amount: i32,
}

impl Datatype {
    /// Does this enumeration have a (single) name for the given value (`hasNamedValue`)?
    /// `false` if this is not an enumeration.
    pub fn has_named_value(&self, val: u64) -> bool {
        self.as_enum().is_some_and(|e| e.namemap.contains_key(&val))
    }

    /// Calculate the named representation of a value (`getMatches`): the list of names that must
    /// be logically ORed and possibly complemented. If no representation is possible no names
    /// are added to `rep`.
    ///
    /// A no-op if this is not an enumeration.
    pub fn get_matches(&self, mut val: u64, rep: &mut Representation) {
        let Some(en) = self.as_enum() else { return };
        let namemap = &en.namemap;
        for count in 0..2 {
            let mut allmatch = true;
            if val == 0 {
                // Zero handled specially
                match namemap.get(&val) {
                    Some(nm) => rep.matchname.push(nm.clone()),
                    None => allmatch = false,
                }
            } else {
                let mut bitsleft = val;
                let mut target = val;
                while target != 0 {
                    // Find named value that matches the largest number of most significant bits
                    // in bitsleft: the biggest named value less than or equal to target.
                    let Some((&curval, name)) = namemap.range(..=target).next_back() else {
                        break; // All named values are greater than target
                    };
                    let diff = coveringmask(bitsleft ^ curval);
                    if diff >= bitsleft {
                        break; // Could not match most significant bit of bitsleft
                    }
                    if curval & diff == 0 {
                        // Found a named value that matches at least most significant bit
                        rep.matchname.push(name.clone()); // Accept the name
                        bitsleft ^= curval; // Remove the bits from bitsleft
                        target = bitsleft; // Continue searching using the new bitsleft
                    } else {
                        // Not all the (one) bits of curval match into bitsleft, but we can
                        // restrict a further search. Bits above diff in curval are the maximum
                        // we can hope to match with one named value.
                        target = curval & !diff;
                    }
                }
                allmatch = bitsleft == 0;
            }
            if allmatch {
                // We have a complete representation
                rep.complement = count == 1; // Whether we represented original value or complement
                return;
            }
            val ^= calc_mask(self.size); // Switch value we are trying to represent (to complement)
            rep.matchname.clear(); // Clear out old attempt
        }
        // If we reach here, no representation was possible, matchname is empty
    }
}

/// Establish unique enumeration values for an enumeration (`TypeEnum::assignValues`): fill in
/// any values for names that weren't explicitly assigned and check for duplicates.
///
/// `namelist[i]` has an explicit value `vallist[i]` when `assignlist[i]` is `true`. `size` is the
/// enumeration's size in bytes (the values are masked to it) and `enum_name` is used in the error
/// message.
///
/// # Errors
/// Two names explicitly given the same value.
pub fn assign_enum_values(
    nmap: &mut BTreeMap<u64, String>,
    namelist: &[String],
    vallist: &[u64],
    assignlist: &[bool],
    size: i32,
    enum_name: &str,
) -> CoreResult<()> {
    let mask = calc_mask(size);
    let mut maxval: u64 = 0;
    for (i, name) in namelist.iter().enumerate() {
        if assignlist[i] {
            // Did the user explicitly set value
            let mut val = vallist[i];
            if val > maxval {
                maxval = val;
            }
            val &= mask;
            if nmap.contains_key(&val) {
                return Err(CoreError::low(format!(
                    "Enum \"{enum_name}\": \"{name}\" is a duplicate value"
                )));
            }
            nmap.insert(val, name.clone());
        }
    }
    for (i, name) in namelist.iter().enumerate() {
        if !assignlist[i] {
            let mut val;
            loop {
                maxval = maxval.wrapping_add(1);
                val = maxval & mask;
                if !nmap.contains_key(&val) {
                    break;
                }
            }
            nmap.insert(val, name.clone());
        }
    }
    Ok(())
}
