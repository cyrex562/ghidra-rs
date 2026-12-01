//! 128-bit multi-precision integers (`multiprecision.hh` / `multiprecision.cc`).
//!
//! The C++ code represents a 128-bit value as two 64-bit words, least significant word first,
//! and implements shift, compare, add, subtract and division (Knuth's algorithm D over 32-bit
//! digits) over word arrays. Only the 128-bit instantiations are ever used (by the `RuleXxx`
//! constant-folding code), so the Rust port keeps the same `[u64; 2]` word layout at the API
//! boundary and evaluates it with the native [`u128`], which is exact for every operation here.
//! There is therefore no general N-word API; nothing in the decompiler needs one.
//!
//! # Differences from C++
//!
//! * [`leftshift128`] returns zero for a shift of 128 or more; C++ reads out of bounds there.
//! * [`udiv128`] reports a zero denominator as an error in every case; C++ only checks it for
//!   the multi-word path and takes a hardware divide fault in the single-word path.

use super::error::{CoreError, CoreResult};

/// A 128-bit value as two 64-bit words, least significant word first.
pub type U128Words = [u64; 2];

#[inline]
fn to_u128(w: &U128Words) -> u128 {
    (w[0] as u128) | ((w[1] as u128) << 64)
}

#[inline]
fn from_u128(v: u128) -> U128Words {
    [v as u64, (v >> 64) as u64]
}

/// Set a 128-bit value from a 64-bit value (`set_u128`).
#[inline]
pub fn set_u128(val: u64) -> U128Words {
    [val, 0]
}

/// 128-bit `INT_LEFT` with a constant shift amount (`leftshift128`).
#[inline]
pub fn leftshift128(input: &U128Words, sa: i32) -> U128Words {
    if !(0..128).contains(&sa) {
        return [0, 0];
    }
    from_u128(to_u128(input) << sa)
}

/// 128-bit `INT_LESS` (`uless128`).
#[inline]
pub fn uless128(in1: &U128Words, in2: &U128Words) -> bool {
    to_u128(in1) < to_u128(in2)
}

/// 128-bit `INT_LESSEQUAL` (`ulessequal128`).
#[inline]
pub fn ulessequal128(in1: &U128Words, in2: &U128Words) -> bool {
    to_u128(in1) <= to_u128(in2)
}

/// 128-bit `INT_ADD`, wrapping (`add128`).
#[inline]
pub fn add128(in1: &U128Words, in2: &U128Words) -> U128Words {
    from_u128(to_u128(in1).wrapping_add(to_u128(in2)))
}

/// 128-bit `INT_SUB`, wrapping (`subtract128`).
#[inline]
pub fn subtract128(in1: &U128Words, in2: &U128Words) -> U128Words {
    from_u128(to_u128(in1).wrapping_sub(to_u128(in2)))
}

/// 128-bit unsigned `INT_DIV`: returns `(quotient, remainder)` (`udiv128`).
///
/// # Errors
/// A zero denominator is a [`CoreError::LowLevel`] `"divide by 0"`.
pub fn udiv128(numer: &U128Words, denom: &U128Words) -> CoreResult<(U128Words, U128Words)> {
    let d = to_u128(denom);
    if d == 0 {
        return Err(CoreError::low("divide by 0"));
    }
    let n = to_u128(numer);
    Ok((from_u128(n / d), from_u128(n % d)))
}

#[cfg(test)]
mod tests {
    //! Port of `unittests/testmultiprec.cc`, plus boundary cases.
    use super::*;

    const NUM1: U128Words = [0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff];
    const DENOM1: U128Words = [1, 0];
    const NUM2: U128Words = [0x89a7_32a9_fb15_7c4d, 0x4ead_a203_9e48_443e];
    const DENOM2: U128Words = [0xbabf_3b71, 0];
    const NUM3: U128Words = [0xf7df_0315_d584_ad8d, 0xb9d5_5c0d_1d5c_fbbd];
    const DENOM3: U128Words = [0x8aa7_97db_ccee_6e96, 0x64_6be9];
    const A: U128Words = [0x1a30_9a9d_f2ce_836a, 0xd66f_2248_906d_1bdf];
    const B: U128Words = [0xf6c1_9070_4eb1_763e, 0xa05c_4221_2dfb_a7c6];

    #[test]
    fn multiprec_udiv() {
        let (q, r) = udiv128(&NUM1, &DENOM1).unwrap();
        assert_eq!(q, [0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff]);
        assert_eq!(r, [0, 0]);

        let (q, r) = udiv128(&NUM2, &DENOM2).unwrap();
        assert_eq!(q, [0x2a21_eef2_058d_7e9a, 0x6bda_ed99]);
        assert_eq!(r, [0x928d_1c53, 0]);

        let (q, r) = udiv128(&NUM2, &NUM1).unwrap();
        assert_eq!(q, [0, 0]);
        assert_eq!(r, NUM2);

        let (q, r) = udiv128(&NUM3, &DENOM3).unwrap();
        assert_eq!(q, [0x01d9_bc94_9e24, 0]);
        assert_eq!(r, [0x2e78_197d_c504_8c75, 0x24_d9cc]);
    }

    #[test]
    fn multiprec_udiv_single_word_and_zero() {
        let (q, r) = udiv128(&[100, 0], &[7, 0]).unwrap();
        assert_eq!((q, r), ([14, 0], [2, 0]));
        assert!(udiv128(&[1, 0], &[0, 0]).is_err());
        assert!(udiv128(&NUM1, &[0, 0]).is_err());
    }

    #[test]
    fn multiprec_add() {
        assert_eq!(add128(&A, &B), [0x10f2_2b0e_417f_f9a8, 0x76cb_6469_be68_c3a6]);
        // Wraps at 2^128.
        assert_eq!(add128(&NUM1, &[1, 0]), [0, 0]);
        // Carry between words.
        assert_eq!(add128(&[u64::MAX, 0], &[1, 0]), [0, 1]);
    }

    #[test]
    fn multiprec_sub() {
        assert_eq!(subtract128(&A, &B), [0x236f_0a2d_a41d_0d2c, 0x3612_e027_6271_7418]);
        assert_eq!(subtract128(&[0, 0], &[1, 0]), NUM1);
        assert_eq!(subtract128(&[0, 1], &[1, 0]), [u64::MAX, 0]);
    }

    #[test]
    fn multiprec_left() {
        assert_eq!(leftshift128(&NUM2, 51), [0xe268_0000_0000_0000, 0x21f4_4d39_954f_d8ab]);
        assert_eq!(leftshift128(&NUM2, 0), NUM2);
        assert_eq!(leftshift128(&[1, 0], 64), [0, 1]);
        assert_eq!(leftshift128(&[1, 0], 70), [0, 64]);
        assert_eq!(leftshift128(&[1, 0], 127), [0, 1 << 63]);
        assert_eq!(leftshift128(&[1, 0], 128), [0, 0]);
        assert_eq!(leftshift128(&[1, 0], -1), [0, 0]);
    }

    #[test]
    fn multiprec_less() {
        assert!(!uless128(&A, &A));
        assert!(uless128(&NUM2, &NUM3));
        assert!(uless128(&DENOM1, &DENOM2));
        assert!(ulessequal128(&A, &A));
        assert!(ulessequal128(&NUM2, &NUM3));
        assert!(ulessequal128(&DENOM2, &DENOM2));
        // The high word dominates.
        assert!(uless128(&[u64::MAX, 0], &[0, 1]));
        assert!(!ulessequal128(&[0, 1], &[u64::MAX, 0]));
    }

    #[test]
    fn set_from_u64() {
        assert_eq!(set_u128(0xdead_beef), [0xdead_beef, 0]);
    }
}
