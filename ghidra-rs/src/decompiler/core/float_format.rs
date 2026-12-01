//! Floating-point encodings (`float.hh` / `float.cc`).
//!
//! [`FloatFormat`] describes one IEEE-754-style encoding (sizes 4 and 8), converts between the
//! encoding and the host `f64`, and implements the p-code floating-point operations by decoding
//! the operands to the host format, operating there, and re-encoding. This is *not* the same
//! engine as the Java `ghidra.pcode.floatformat` port (`BigFloat` based, any size); the C++
//! decompiler's semantics - host-double evaluation, round-to-nearest-even re-encoding, `x86`
//! behaviour for out-of-range integer conversion - are what the decompiler's constant folding
//! must reproduce, so they are ported here directly.
//!
//! # Differences from C++
//!
//! * `FloatFormat(sz)` leaves every field uninitialised for a size other than 4 or 8;
//!   [`FloatFormat::new`] rejects such a size.
//! * [`FloatFormat::op_trunc`] converts out-of-range or NaN values to `i64::MIN`, the result of
//!   the `x86` `cvttsd2si` instruction the C++ compiles to (the C++ cast is undefined behaviour).
//! * `ldexp`/`frexp` are exact ports of the C library algorithms (see [`ldexp`], [`frexp`]).
//! * `printDecimal` uses `iostream` formatting; [`format_general`] and [`format_scientific`]
//!   reproduce `%g` / `%e`, and the round-trip parse treats a finite string that overflows as the
//!   largest finite value, as `libstdc++`'s `num_get` does.

use std::collections::BTreeMap;

use super::address::{calc_mask, count_leading_zeros, sign_extend};
use super::error::{CoreError, CoreResult};

/// The classes of floating-point encodings (`FloatFormat::floatclass`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FloatClass {
    /// A normal floating-point number.
    Normalized,
    /// An encoding representing an infinite value.
    Infinity,
    /// An encoding of the value zero.
    Zero,
    /// An invalid encoding, Not-a-Number.
    Nan,
    /// A denormalized encoding (for very small values).
    Denormalized,
}

/// Encoding information for a single floating-point format (`FloatFormat`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FloatFormat {
    size: i32,
    signbit_pos: i32,
    frac_pos: i32,
    frac_size: i32,
    exp_pos: i32,
    exp_size: i32,
    bias: i32,
    maxexponent: i32,
    decimal_min_precision: i32,
    decimal_max_precision: i32,
    jbitimplied: bool,
}

/// Compute `x * 2^n` exactly (rounding once, in the subnormal range), as C `ldexp` does.
///
/// A port of the `scalbn` algorithm of musl libc.
pub fn ldexp(mut x: f64, mut n: i32) -> f64 {
    let x1p1023 = f64::from_bits(0x7fe0_0000_0000_0000);
    let x1p_1022 = f64::from_bits(0x0010_0000_0000_0000);
    let x1p53 = f64::from_bits(0x4340_0000_0000_0000);
    if n > 1023 {
        x *= x1p1023;
        n -= 1023;
        if n > 1023 {
            x *= x1p1023;
            n -= 1023;
            if n > 1023 {
                n = 1023;
            }
        }
    } else if n < -1022 {
        // Make sure the final scaling is exact in the normal range, by pre-scaling with a
        // factor that keeps 53 extra bits so only the last multiply rounds.
        x *= x1p_1022 * x1p53;
        n += 1022 - 53;
        if n < -1022 {
            x *= x1p_1022 * x1p53;
            n += 1022 - 53;
            if n < -1022 {
                n = -1022;
            }
        }
    }
    x * f64::from_bits(((0x3ff + n) as u64) << 52)
}

/// Split `x` into a fraction in `[0.5, 1)` and a power of two, as C `frexp` does. Zero,
/// infinities and NaN are returned unchanged with exponent 0.
///
/// A port of the `frexp` algorithm of musl libc.
pub fn frexp(x: f64) -> (f64, i32) {
    let mut bits = x.to_bits();
    let ee = ((bits >> 52) & 0x7ff) as i32;
    if ee == 0 {
        if x != 0.0 {
            let (x1, e1) = frexp(x * f64::from_bits(0x43f0_0000_0000_0000)); // 2^64
            return (x1, e1 - 64);
        }
        return (x, 0);
    }
    if ee == 0x7ff {
        return (x, 0);
    }
    bits &= 0x800f_ffff_ffff_ffff;
    bits |= 0x3fe0_0000_0000_0000;
    (f64::from_bits(bits), ee - 0x3fe)
}

/// `x86` semantics of the C cast `(intb) val`: truncate toward zero; anything that does not fit
/// (including NaN) gives `i64::MIN`.
fn host_to_i64(val: f64) -> i64 {
    if val.is_nan() || val >= 9_223_372_036_854_775_808.0 || val < -9_223_372_036_854_775_808.0 {
        i64::MIN
    } else {
        val as i64
    }
}

impl FloatFormat {
    /// Set the format for a given encoding size according to the IEEE 754 standards.
    ///
    /// # Errors
    /// Only sizes 4 and 8 are defined.
    pub fn new(sz: i32) -> CoreResult<FloatFormat> {
        let (signbit_pos, exp_pos, exp_size, frac_pos, frac_size, bias) = match sz {
            4 => (31, 23, 8, 0, 23, 127),
            8 => (63, 52, 11, 0, 52, 1023),
            _ => return Err(CoreError::low(format!("Unsupported floating-point size: {sz}"))),
        };
        let mut res = FloatFormat {
            size: sz,
            signbit_pos,
            frac_pos,
            frac_size,
            exp_pos,
            exp_size,
            bias,
            maxexponent: (1 << exp_size) - 1,
            decimal_min_precision: 0,
            decimal_max_precision: 0,
            jbitimplied: true,
        };
        res.calc_precision();
        Ok(res)
    }

    /// The size of the encoding in bytes (`getSize`).
    pub fn size(&self) -> i32 {
        self.size
    }

    /// Create a double given sign, fractional (aligned to the top of the word) and exponent
    /// (`createFloat`).
    fn create_float(sign: bool, mut signif: u64, exp: i32) -> f64 {
        signif >>= 1; // Throw away 1 bit of precision we will lose anyway, so highbit is 0
        let precis = 8 * 8 - 1; // fullword - 1 we threw away
        let mut res = signif as f64;
        let expchange = exp - precis + 1; // change in exponent is precis - 1 integer bit
        res = ldexp(res, expchange);
        if sign {
            res *= -1.0;
        }
        res
    }

    /// Extract the sign, fractional and exponent from a host value (`extractExpSig`).
    fn extract_exp_sig(mut x: f64) -> (FloatClass, bool, u64, i32) {
        let sgn = x.is_sign_negative();
        if x == 0.0 {
            return (FloatClass::Zero, sgn, 0, 0);
        }
        if x.is_infinite() {
            return (FloatClass::Infinity, sgn, 0, 0);
        }
        if x.is_nan() {
            return (FloatClass::Nan, sgn, 0, 0);
        }
        if sgn {
            x = -x;
        }
        let (mut norm, mut e) = frexp(x); // norm is between 1/2 and 1
        norm = ldexp(norm, 8 * 8 - 1); // norm between 2^62 and 2^63
        let mut signif = norm as u64; // Convert to normalized integer
        signif <<= 1;
        e -= 1; // Consider normalization between 1 and 2
        (FloatClass::Normalized, sgn, signif, e)
    }

    /// The fractional part of an encoding aligned to the top of the word
    /// (`extractFractionalCode`).
    pub fn extract_fractional_code(&self, mut x: u64) -> u64 {
        x = x.wrapping_shr(self.frac_pos as u32); // Eliminate bits below
        x.wrapping_shl((64 - self.frac_size) as u32) // Align with top of word
    }

    /// The sign bit of an encoding (`extractSign`).
    pub fn extract_sign(&self, x: u64) -> bool {
        (x.wrapping_shr(self.signbit_pos as u32) & 1) != 0
    }

    /// The (biased) exponent code of an encoding (`extractExponentCode`).
    pub fn extract_exponent_code(&self, x: u64) -> i32 {
        let x = x.wrapping_shr(self.exp_pos as u32);
        let mask = (1u64 << self.exp_size) - 1;
        (x & mask) as i32
    }

    /// The exponent of an encoding with the bias removed (`getExponent`).
    pub fn exponent(&self, x: u64) -> i32 {
        self.extract_exponent_code(x) - self.bias
    }

    fn set_fractional_code(&self, mut x: u64, mut code: u64) -> u64 {
        // Align with bottom of word, also drops bits of precision we don't have room for.
        code = code.wrapping_shr((64 - self.frac_size) as u32);
        code = code.wrapping_shl(self.frac_pos as u32); // Move bits into position
        x |= code;
        x
    }

    fn set_sign(&self, mut x: u64, sign: bool) -> u64 {
        if !sign {
            return x; // Assume bit is already zero
        }
        x |= 1u64 << self.signbit_pos;
        x
    }

    fn set_exponent_code(&self, mut x: u64, code: u64) -> u64 {
        x |= code.wrapping_shl(self.exp_pos as u32);
        x
    }

    fn zero_encoding(&self, sgn: bool) -> u64 {
        let mut res = 0;
        res = self.set_fractional_code(res, 0);
        res = self.set_exponent_code(res, 0);
        self.set_sign(res, sgn)
    }

    fn infinity_encoding(&self, sgn: bool) -> u64 {
        let mut res = 0;
        res = self.set_fractional_code(res, 0);
        res = self.set_exponent_code(res, self.maxexponent as u64);
        self.set_sign(res, sgn)
    }

    fn nan_encoding(&self, sgn: bool) -> u64 {
        let mut res = 0;
        let mask = 1u64 << 63; // Create "quiet" NaN
        res = self.set_fractional_code(res, mask);
        res = self.set_exponent_code(res, self.maxexponent as u64);
        self.set_sign(res, sgn)
    }

    fn calc_precision(&mut self) {
        self.decimal_min_precision = (self.frac_size as f64 * 0.30103).floor() as i32;
        // Precision needed to guarantee IEEE 754 binary -> decimal -> binary round trip.
        self.decimal_max_precision = ((self.frac_size + 1) as f64 * 0.30103).ceil() as i32 + 1;
    }

    /// The class of an encoding (`getClass`).
    pub fn get_class(&self, encoding: u64) -> FloatClass {
        let exp = self.extract_exponent_code(encoding);
        if exp == 0 {
            if self.extract_fractional_code(encoding) == 0 {
                return FloatClass::Zero;
            }
            return FloatClass::Denormalized;
        }
        if exp == self.maxexponent {
            if self.extract_fractional_code(encoding) == 0 {
                return FloatClass::Infinity;
            }
            return FloatClass::Nan;
        }
        FloatClass::Normalized
    }

    /// Convert an encoding into the host's `f64`, also returning its class (`getHostFloat`).
    pub fn get_host_float(&self, encoding: u64) -> (f64, FloatClass) {
        let sgn = self.extract_sign(encoding);
        let mut frac = self.extract_fractional_code(encoding);
        let mut exp = self.extract_exponent_code(encoding);
        let mut normal = true;
        let class;
        if exp == 0 {
            if frac == 0 {
                // Floating point zero
                return (if sgn { -0.0 } else { 0.0 }, FloatClass::Zero);
            }
            class = FloatClass::Denormalized;
            normal = false;
        } else if exp == self.maxexponent {
            if frac == 0 {
                // Floating point infinity
                return (
                    if sgn { f64::NEG_INFINITY } else { f64::INFINITY },
                    FloatClass::Infinity,
                );
            }
            // Encoding is "Not a Number"; the sign is usually ignored
            return (if sgn { -f64::NAN } else { f64::NAN }, FloatClass::Nan);
        } else {
            class = FloatClass::Normalized;
        }
        // Get "true" exponent and fractional
        exp -= self.bias;
        if normal && self.jbitimplied {
            frac >>= 1; // Make room for 1 jbit
            frac |= 1u64 << 63; // Stick bit in at top
        }
        (Self::create_float(sgn, frac, exp), class)
    }

    /// Round a significand to the nearest even; `true` if it rounded up
    /// (`roundToNearestEven`).
    fn round_to_nearest_even(signif: &mut u64, lowbitpos: i32) -> bool {
        let lowbitmask = if lowbitpos < 64 { 1u64 << lowbitpos } else { 0 };
        let midbitmask = 1u64 << (lowbitpos - 1);
        let epsmask = midbitmask - 1;
        let odd = (*signif & lowbitmask) != 0;
        if (*signif & midbitmask) != 0 && ((*signif & epsmask) != 0 || odd) {
            *signif = signif.wrapping_add(midbitmask);
            return true;
        }
        false
    }

    /// Finish encoding a normalized significand (high bit set, fraction aligned to the top of
    /// the word) with the biased exponent `exp`: shared tail of `getEncoding` and
    /// `convertEncoding`.
    fn encode_normalized(&self, sgn: bool, mut signif: u64, mut exp: i32) -> u64 {
        if exp < -self.frac_size {
            // Exponent is too small to represent
            return self.zero_encoding(sgn);
        }
        if exp < 1 {
            // Must be denormalized
            if Self::round_to_nearest_even(&mut signif, 64 - self.frac_size - exp)
                && (signif >> 63) == 0
            {
                signif = 1u64 << 63;
                exp += 1;
            }
            let res = self.zero_encoding(sgn);
            return self.set_fractional_code(res, signif >> (-exp));
        }
        if Self::round_to_nearest_even(&mut signif, 64 - self.frac_size - 1) && (signif >> 63) == 0
        {
            // The high bit is clear, so the add overflowed: bump exp and set signif to 1.
            signif = 1u64 << 63;
            exp += 1;
        }
        if exp >= self.maxexponent {
            // Exponent is too big to represent
            return self.infinity_encoding(sgn);
        }
        if self.jbitimplied && exp != 0 {
            signif <<= 1; // Cut off top bit (which should be 1)
        }
        let mut res = 0;
        res = self.set_fractional_code(res, signif);
        res = self.set_exponent_code(res, exp as u64);
        self.set_sign(res, sgn)
    }

    /// Convert the host's `f64` into this encoding (`getEncoding`).
    pub fn get_encoding(&self, host: f64) -> u64 {
        let (class, sgn, signif, mut exp) = Self::extract_exp_sig(host);
        match class {
            FloatClass::Zero => return self.zero_encoding(sgn),
            FloatClass::Infinity => return self.infinity_encoding(sgn),
            FloatClass::Nan => return self.nan_encoding(sgn),
            _ => {}
        }
        // Convert exponent and fractional to their encodings
        exp += self.bias;
        self.encode_normalized(sgn, signif, exp)
    }

    /// Convert an encoding of another format into this one (`convertEncoding`).
    pub fn convert_encoding(&self, encoding: u64, formin: &FloatFormat) -> u64 {
        let sgn = formin.extract_sign(encoding);
        let mut signif = formin.extract_fractional_code(encoding);
        let mut exp = formin.extract_exponent_code(encoding);

        if exp == formin.maxexponent {
            // NaN or INFINITY encoding
            return if signif != 0 {
                self.nan_encoding(sgn)
            } else {
                self.infinity_encoding(sgn)
            };
        }
        if exp == 0 {
            // incoming is subnormal
            if signif == 0 {
                return self.zero_encoding(sgn);
            }
            // normalize
            let lz = count_leading_zeros(signif);
            signif <<= lz;
            exp = -formin.bias - lz;
        } else {
            // incoming is normal
            exp -= formin.bias;
            if self.jbitimplied {
                signif = (1u64 << 63) | (signif >> 1);
            }
        }
        exp += self.bias;
        self.encode_normalized(sgn, signif, exp)
    }

    /// Print the value with the minimum number of digits that uniquely specifies the underlying
    /// binary value (`printDecimal`). Only the 32-bit and 64-bit formats are supported. With
    /// `forcesci` the result is always in scientific notation.
    pub fn print_decimal(&self, host: f64, forcesci: bool) -> String {
        let mut prec = self.decimal_min_precision;
        loop {
            let res = if forcesci {
                // scientific doesn't include the first digit in the precision count
                format_scientific(host, (prec - 1).max(0) as usize)
            } else {
                format_general(host, prec.max(0) as usize)
            };
            if prec == self.decimal_max_precision {
                return res;
            }
            let roundtrip = if self.size <= 4 {
                parse_host_float(&res, true)
            } else {
                parse_host_float(&res, false)
            };
            if roundtrip == Some(host) {
                return res;
            }
            prec += 1;
        }
    }

    // Operations on floating point values. The target encoding is converted to the host's
    // encoding, the operation is done with the host's floating point unit, and the result is
    // converted back.

    /// Equality comparison (`opEqual`).
    pub fn op_equal(&self, a: u64, b: u64) -> u64 {
        (self.get_host_float(a).0 == self.get_host_float(b).0) as u64
    }

    /// Inequality comparison (`opNotEqual`).
    pub fn op_not_equal(&self, a: u64, b: u64) -> u64 {
        (self.get_host_float(a).0 != self.get_host_float(b).0) as u64
    }

    /// Less-than comparison (`opLess`).
    pub fn op_less(&self, a: u64, b: u64) -> u64 {
        (self.get_host_float(a).0 < self.get_host_float(b).0) as u64
    }

    /// Less-than-or-equal comparison (`opLessEqual`).
    pub fn op_less_equal(&self, a: u64, b: u64) -> u64 {
        (self.get_host_float(a).0 <= self.get_host_float(b).0) as u64
    }

    /// Test for Not-a-Number (`opNan`).
    pub fn op_nan(&self, a: u64) -> u64 {
        (self.get_host_float(a).1 == FloatClass::Nan) as u64
    }

    /// Addition (`opAdd`).
    pub fn op_add(&self, a: u64, b: u64) -> u64 {
        self.get_encoding(self.get_host_float(a).0 + self.get_host_float(b).0)
    }

    /// Division (`opDiv`).
    pub fn op_div(&self, a: u64, b: u64) -> u64 {
        self.get_encoding(self.get_host_float(a).0 / self.get_host_float(b).0)
    }

    /// Multiplication (`opMult`).
    pub fn op_mult(&self, a: u64, b: u64) -> u64 {
        self.get_encoding(self.get_host_float(a).0 * self.get_host_float(b).0)
    }

    /// Subtraction (`opSub`).
    pub fn op_sub(&self, a: u64, b: u64) -> u64 {
        self.get_encoding(self.get_host_float(a).0 - self.get_host_float(b).0)
    }

    /// Unary negate (`opNeg`).
    pub fn op_neg(&self, a: u64) -> u64 {
        self.get_encoding(-self.get_host_float(a).0)
    }

    /// Absolute value (`opAbs`).
    pub fn op_abs(&self, a: u64) -> u64 {
        self.get_encoding(self.get_host_float(a).0.abs())
    }

    /// Square root (`opSqrt`).
    pub fn op_sqrt(&self, a: u64) -> u64 {
        self.get_encoding(self.get_host_float(a).0.sqrt())
    }

    /// Convert a signed integer of `sizein` bytes to floating-point (`opInt2Float`).
    pub fn op_int2float(&self, a: u64, sizein: i32) -> u64 {
        let ival = sign_extend(a as i64, 8 * sizein - 1);
        self.get_encoding(ival as f64)
    }

    /// Convert between floating-point precisions (`opFloat2Float`): `a` is in `self`'s format
    /// and the result in `outformat`.
    pub fn op_float2float(&self, a: u64, outformat: &FloatFormat) -> u64 {
        outformat.convert_encoding(a, self)
    }

    /// Convert floating-point to an integer of `sizeout` bytes, truncating (`opTrunc`).
    pub fn op_trunc(&self, a: u64, sizeout: i32) -> u64 {
        let val = self.get_host_float(a).0;
        (host_to_i64(val) as u64) & calc_mask(sizeout)
    }

    /// Ceiling (`opCeil`).
    pub fn op_ceil(&self, a: u64) -> u64 {
        self.get_encoding(self.get_host_float(a).0.ceil())
    }

    /// Floor (`opFloor`).
    pub fn op_floor(&self, a: u64) -> u64 {
        self.get_encoding(self.get_host_float(a).0.floor())
    }

    /// Round, half away from zero (`opRound`).
    pub fn op_round(&self, a: u64) -> u64 {
        self.get_encoding(self.get_host_float(a).0.round())
    }
}

/// The floating-point formats a processor uses, looked up by encoding size (the
/// `floatformats` table of C++ `Translate`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FloatFormatSet {
    formats: BTreeMap<i32, FloatFormat>,
}

impl FloatFormatSet {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// The default IEEE 754 formats of sizes 4 and 8 (`Translate::setDefaultFloatFormats`).
    pub fn with_defaults() -> Self {
        let mut res = Self::new();
        for sz in [4, 8] {
            if let Ok(f) = FloatFormat::new(sz) {
                res.insert(f);
            }
        }
        res
    }

    /// Add a format, replacing any existing one of the same size (`setFloatFormat`).
    pub fn insert(&mut self, format: FloatFormat) {
        self.formats.insert(format.size(), format);
    }

    /// The format for an encoding of `size` bytes, if there is one (`getFloatFormat`).
    pub fn get(&self, size: i32) -> Option<&FloatFormat> {
        self.formats.get(&size)
    }

    /// `true` if no format is registered.
    pub fn is_empty(&self) -> bool {
        self.formats.is_empty()
    }
}

// ---------------------------------------------------------------------------------------------
// printf-style formatting used by print_decimal
// ---------------------------------------------------------------------------------------------

fn sign_prefix(x: f64) -> &'static str {
    if x.is_sign_negative() {
        "-"
    } else {
        ""
    }
}

/// Rewrite Rust's `1.5e-7` exponent into the C form `1.5e-07`.
fn c_exponent(sci: &str) -> String {
    match sci.split_once('e') {
        Some((mant, exp)) => {
            let (sign, digits) = match exp.strip_prefix('-') {
                Some(d) => ('-', d),
                None => ('+', exp),
            };
            format!("{mant}e{sign}{digits:0>2}")
        }
        None => sci.to_string(),
    }
}

fn strip_trailing_zeros(s: &str) -> &str {
    if s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.')
    } else {
        s
    }
}

/// `printf("%.{prec}e")` (C++ `ios::scientific` with the given precision).
pub fn format_scientific(x: f64, prec: usize) -> String {
    if x.is_nan() {
        return format!("{}nan", sign_prefix(x));
    }
    if x.is_infinite() {
        return format!("{}inf", sign_prefix(x));
    }
    format!("{}{}", sign_prefix(x), c_exponent(&format!("{:.*e}", prec, x.abs())))
}

/// `printf("%.{prec}g")` (C++ default floatfield with the given precision; a precision of 0 is
/// treated as 1).
pub fn format_general(x: f64, prec: usize) -> String {
    if x.is_nan() {
        return format!("{}nan", sign_prefix(x));
    }
    if x.is_infinite() {
        return format!("{}inf", sign_prefix(x));
    }
    let p = prec.max(1);
    if x == 0.0 {
        return format!("{}0", sign_prefix(x));
    }
    let a = x.abs();
    let sci = format!("{:.*e}", p - 1, a);
    let exp10: i32 = sci
        .split_once('e')
        .and_then(|(_, e)| e.parse().ok())
        .unwrap_or(0);
    let body = if exp10 < -4 || exp10 >= p as i32 {
        let (mant, _) = sci.split_once('e').unwrap_or((&sci, ""));
        let exp_text = c_exponent(&format!("0e{exp10}"));
        let exp_part = exp_text.split_once('e').map(|(_, e)| e).unwrap_or("+00");
        format!("{}e{}", strip_trailing_zeros(mant), exp_part)
    } else {
        let decimals = (p as i32 - 1 - exp10).max(0) as usize;
        strip_trailing_zeros(&format!("{:.*}", decimals, a)).to_string()
    };
    format!("{}{}", sign_prefix(x), body)
}

/// Parse text back to a host value the way `istream >> float/double` does for `printDecimal`'s
/// round-trip test: a finite string that overflows becomes the largest finite value.
fn parse_host_float(text: &str, single: bool) -> Option<f64> {
    if single {
        let v: f32 = text.parse().ok()?;
        if v.is_infinite() && !text.contains("inf") {
            return Some(if v < 0.0 { f32::MIN } else { f32::MAX } as f64);
        }
        Some(v as f64)
    } else {
        let v: f64 = text.parse().ok()?;
        if v.is_infinite() && !text.contains("inf") {
            return Some(if v < 0.0 { f64::MIN } else { f64::MAX });
        }
        Some(v)
    }
}

#[cfg(test)]
mod tests {
    //! Port of `unittests/testfloatemu.cc` plus extra boundary cases.
    use super::*;
    use std::hint::black_box;

    fn f32_bits(f: f32) -> u64 {
        f.to_bits() as u64
    }
    fn f64_bits(f: f64) -> u64 {
        f.to_bits()
    }
    fn fmt4() -> FloatFormat {
        FloatFormat::new(4).unwrap()
    }
    fn fmt8() -> FloatFormat {
        FloatFormat::new(8).unwrap()
    }

    fn float_test_values() -> Vec<f32> {
        let dmin = f32::from_bits(1); // denorm_min
        let vals = vec![
            -0.0f32,
            0.0,
            -1.0,
            1.0,
            -1.234,
            1.234,
            -dmin,
            dmin,
            f32::MIN_POSITIVE - dmin,
            f32::MIN_POSITIVE,
            f32::MIN_POSITIVE + dmin,
            -f32::MIN_POSITIVE + dmin,
            -f32::MIN_POSITIVE,
            -f32::MIN_POSITIVE - dmin,
            f32::MAX,
            f32::NAN,
            f32::NEG_INFINITY,
            f32::INFINITY,
        ];
        vals.into_iter().map(black_box).collect()
    }

    const INT_TEST_VALUES: [i32; 7] = [0, -1, 1, 1234, -1234, i32::MIN, i32::MAX];

    fn assert_float_encoding(f: f32) {
        let f = black_box(f);
        assert_eq!(f32_bits(f), fmt4().get_encoding(f as f64), "float {f:e}");
    }
    fn assert_double_encoding(f: f64) {
        let f = black_box(f);
        assert_eq!(f64_bits(f), fmt8().get_encoding(f), "double {f:e}");
    }

    #[test]
    fn float_encoding_normal() {
        assert_float_encoding(1.234);
        assert_float_encoding(-1.234);
    }

    #[test]
    fn double_encoding_normal() {
        assert_double_encoding(1.234);
        assert_double_encoding(-1.234);
    }

    #[test]
    fn float_encoding_nan() {
        assert_float_encoding(f32::NAN);
        assert_float_encoding(-f32::NAN);
    }

    #[test]
    fn double_encoding_nan() {
        assert_double_encoding(f64::NAN);
        assert_double_encoding(-f64::NAN);
    }

    #[test]
    fn float_encoding_subnormal() {
        assert_float_encoding(f32::from_bits(1));
        assert_float_encoding(-f32::from_bits(1));
    }

    #[test]
    fn double_encoding_subnormal() {
        assert_double_encoding(f64::from_bits(1));
        assert_double_encoding(-f64::from_bits(1));
    }

    #[test]
    fn float_encoding_min_normal() {
        assert_float_encoding(f32::MIN_POSITIVE);
        assert_float_encoding(-f32::MIN_POSITIVE);
    }

    #[test]
    fn double_encoding_min_normal() {
        assert_double_encoding(f64::MIN_POSITIVE);
        assert_double_encoding(-f64::MIN_POSITIVE);
    }

    #[test]
    fn float_encoding_infinity() {
        assert_float_encoding(f32::INFINITY);
        assert_float_encoding(f32::NEG_INFINITY);
    }

    #[test]
    fn double_encoding_infinity() {
        assert_double_encoding(f64::INFINITY);
        assert_double_encoding(f64::NEG_INFINITY);
    }

    #[test]
    fn float_decimal_precision() {
        let ff = fmt4();
        assert_eq!(ff.print_decimal(f32::from_bits(0x3400_0001) as f64, false), "1.192093e-07");
        assert_eq!(ff.print_decimal(f32::from_bits(0x3480_0000) as f64, false), "2.3841858e-07");
        assert_eq!(ff.print_decimal(f32::from_bits(0x3eaa_aaab) as f64, false), "0.33333334");
        assert_eq!(ff.print_decimal(f32::from_bits(0x3e80_0000) as f64, false), "0.25");
        assert_eq!(ff.print_decimal(f32::from_bits(0x3de3_ee46) as f64, false), "0.111294314");
    }

    #[test]
    fn double_decimal_precision() {
        let ff = fmt8();
        assert_eq!(
            ff.print_decimal(f64::from_bits(0x3fc5_5555_5555_5555), false),
            "0.16666666666666666"
        );
        assert_eq!(
            ff.print_decimal(f64::from_bits(0x7fef_ffff_ffff_ffff), false),
            "1.79769313486232e+308"
        );
        assert_eq!(
            ff.print_decimal(f64::from_bits(0x3fd5_5555_5c7d_da4b), false),
            "0.33333334"
        );
        assert_eq!(ff.print_decimal(f64::from_bits(0x3fd0_0000_0000_0000), false), "0.25");
        assert_eq!(ff.print_decimal(f64::from_bits(0x3fb9_9999_9999_999a), false), "0.1");
        assert_eq!(
            ff.print_decimal(f64::from_bits(0x3fbf_7ced_9168_72b0), true),
            "1.23000000000000e-01"
        );
    }

    #[test]
    fn float_midpoint_rounding() {
        let ff = fmt4();
        // d0: zeros in low 29 bits, round down; d1: on the midpoint with even integer part,
        // round down; d2: just above the midpoint, round up.
        let d0 = f64::from_bits(0x4010_0000_0000_0000);
        let d1 = f64::from_bits(0x4010_0000_1000_0000);
        let d2 = f64::from_bits(0x4010_0000_1000_0001);
        // d3: zeros in low 29 bits, round down; d4: midpoint with odd integer part, round up;
        // d5: just above the midpoint, round up.
        let d3 = f64::from_bits(0x4010_0000_2000_0000);
        let d4 = f64::from_bits(0x4010_0000_3000_0000);
        let d5 = f64::from_bits(0x4010_0000_3000_0001);
        let ds = [d0, d1, d2, d3, d4, d5];
        let es: Vec<u64> = ds.iter().map(|&d| ff.get_encoding(d)).collect();
        for (d, e) in ds.iter().zip(&es) {
            assert_eq!(f32_bits(*d as f32), *e, "{d:e}");
        }
        assert_eq!(es[0], es[1]);
        assert_ne!(es[1], es[2]);
        assert_ne!(es[3], es[4]);
        assert_eq!(es[4], es[5]);
    }

    fn unary_check(op: impl Fn(&FloatFormat, u64) -> u64, expect: impl Fn(f32) -> f32) {
        let format = fmt4();
        for f in float_test_values() {
            let encoding = format.get_encoding(f as f64);
            assert_eq!(f32_bits(expect(f)), op(&format, encoding), "input {f:e}");
        }
    }

    #[test]
    fn float_op_nan() {
        let format = fmt4();
        for f in float_test_values() {
            let encoding = format.get_encoding(f as f64);
            assert_eq!(f.is_nan() as u64, format.op_nan(encoding), "input {f:e}");
        }
    }

    #[test]
    fn float_op_neg() {
        unary_check(|f, e| f.op_neg(e), |x| -x);
    }

    #[test]
    fn float_op_abs() {
        unary_check(|f, e| f.op_abs(e), |x| x.abs());
    }

    #[test]
    fn float_op_sqrt() {
        unary_check(|f, e| f.op_sqrt(e), |x| x.sqrt());
    }

    #[test]
    fn float_op_ceil() {
        unary_check(|f, e| f.op_ceil(e), |x| x.ceil());
    }

    #[test]
    fn float_op_floor() {
        unary_check(|f, e| f.op_floor(e), |x| x.floor());
    }

    #[test]
    fn float_op_round() {
        unary_check(|f, e| f.op_round(e), |x| x.round());
    }

    #[test]
    fn float_op_int2float_size4() {
        let format = fmt4();
        for i in INT_TEST_VALUES {
            let expect = f32_bits(i as f32);
            // The C++ test passes the int sign-extended to a uintb.
            assert_eq!(expect, format.op_int2float(i as i64 as u64, 4), "input {i}");
        }
    }

    #[test]
    fn float_op_int2float_other_sizes() {
        let format = fmt8();
        assert_eq!(f64_bits(-1.0), format.op_int2float(0xff, 1));
        assert_eq!(f64_bits(-2.0), format.op_int2float(0xfffe, 2));
        assert_eq!(f64_bits(5.0), format.op_int2float(5, 8));
        assert_eq!(f64_bits(i64::MIN as f64), format.op_int2float(1u64 << 63, 8));
    }

    #[test]
    fn float_to_double_op_float2float() {
        let format = fmt4();
        let format8 = fmt8();
        for f in float_test_values() {
            let encoding = format.get_encoding(f as f64);
            assert_eq!(f64_bits(f as f64), format.op_float2float(encoding, &format8), "{f:e}");
        }
    }

    #[test]
    fn double_to_float_op_float2float() {
        let format = fmt4();
        let format8 = fmt8();
        for f in float_test_values() {
            let d = f as f64;
            let encoding = format8.get_encoding(d);
            assert_eq!(f32_bits(f), format8.op_float2float(encoding, &format), "{f:e}");
        }
        // Rounding on narrowing, overflow to infinity and underflow to zero.
        let big = format8.get_encoding(1.0e300);
        assert_eq!(f32_bits(f32::INFINITY), format8.op_float2float(big, &format));
        let tiny = format8.get_encoding(1.0e-300);
        assert_eq!(0, format8.op_float2float(tiny, &format));
        let sub = format8.get_encoding(1.5e-40);
        assert_eq!(f32_bits(1.5e-40f64 as f32), format8.op_float2float(sub, &format));
        let odd = format8.get_encoding(16777217.0); // 2^24 + 1 ties to even
        assert_eq!(f32_bits(16777216.0), format8.op_float2float(odd, &format));
    }

    #[test]
    fn float_op_trunc_to_int() {
        let format = fmt4();
        for f in float_test_values() {
            // avoid undefined behavior
            let wide = f as i64;
            if f.is_nan() || wide > i32::MAX as i64 || wide < i32::MIN as i64 {
                continue;
            }
            let expect = (f as i32 as u32) as u64;
            let encoding = format.get_encoding(f as f64);
            assert_eq!(expect, format.op_trunc(encoding, 4), "input {f:e}");
        }
    }

    #[test]
    fn float_op_trunc_other_sizes_and_out_of_range() {
        let format = fmt8();
        let enc = |d: f64| format.get_encoding(d);
        assert_eq!(0xffu64, format.op_trunc(enc(-1.9), 1));
        assert_eq!(0xffff_fffe, format.op_trunc(enc(-2.5), 4));
        assert_eq!(-3i64 as u64, format.op_trunc(enc(-3.99), 8));
        assert_eq!(3, format.op_trunc(enc(3.99), 2));
        // x86 cvttsd2si "integer indefinite" for anything unrepresentable.
        assert_eq!(1u64 << 63, format.op_trunc(enc(1.0e30), 8));
        assert_eq!(1u64 << 63, format.op_trunc(enc(f64::INFINITY), 8));
        assert_eq!(1u64 << 63, format.op_trunc(enc(f64::NAN), 8));
        assert_eq!(0, format.op_trunc(enc(f64::NAN), 4));
    }

    fn binary_check(
        op: impl Fn(&FloatFormat, u64, u64) -> u64,
        expect: impl Fn(f32, f32) -> u64,
    ) {
        let format = fmt4();
        for f1 in float_test_values() {
            let e1 = format.get_encoding(f1 as f64);
            for f2 in float_test_values() {
                let e2 = format.get_encoding(f2 as f64);
                assert_eq!(expect(f1, f2), op(&format, e1, e2), "{f1:e} op {f2:e}");
            }
        }
    }

    #[test]
    fn float_op_equal() {
        binary_check(|f, a, b| f.op_equal(a, b), |a, b| (a == b) as u64);
    }

    #[test]
    fn float_op_not_equal() {
        binary_check(|f, a, b| f.op_not_equal(a, b), |a, b| (a != b) as u64);
    }

    #[test]
    fn float_op_less() {
        binary_check(|f, a, b| f.op_less(a, b), |a, b| (a < b) as u64);
    }

    #[test]
    fn float_op_less_equal() {
        binary_check(|f, a, b| f.op_less_equal(a, b), |a, b| (a <= b) as u64);
    }

    #[test]
    fn float_op_add() {
        binary_check(|f, a, b| f.op_add(a, b), |a, b| f32_bits(a + b));
    }

    #[test]
    fn float_op_div() {
        binary_check(|f, a, b| f.op_div(a, b), |a, b| f32_bits(a / b));
    }

    #[test]
    fn float_op_mult() {
        binary_check(|f, a, b| f.op_mult(a, b), |a, b| f32_bits(a * b));
    }

    #[test]
    fn float_op_sub() {
        binary_check(|f, a, b| f.op_sub(a, b), |a, b| f32_bits(a - b));
    }

    #[test]
    fn double_arithmetic_matches_host() {
        let format = fmt8();
        let vals = [
            0.0f64, -0.0, 1.0, -1.0, 1.5, 0.1, 1e300, -1e300, 1e-300, f64::MIN_POSITIVE,
            f64::from_bits(1), f64::MAX, f64::INFINITY, f64::NEG_INFINITY, f64::NAN,
        ];
        for a in vals.map(black_box) {
            let ea = format.get_encoding(a);
            assert_eq!(f64_bits(a.sqrt()), format.op_sqrt(ea));
            assert_eq!(f64_bits(a.round()), format.op_round(ea));
            for b in vals.map(black_box) {
                let eb = format.get_encoding(b);
                assert_eq!(f64_bits(a + b), format.op_add(ea, eb), "{a:e}+{b:e}");
                assert_eq!(f64_bits(a * b), format.op_mult(ea, eb), "{a:e}*{b:e}");
                assert_eq!(f64_bits(a / b), format.op_div(ea, eb), "{a:e}/{b:e}");
                assert_eq!(f64_bits(a - b), format.op_sub(ea, eb), "{a:e}-{b:e}");
            }
        }
    }

    #[test]
    fn classes_and_fields() {
        let f = fmt4();
        assert_eq!(f.get_class(0), FloatClass::Zero);
        assert_eq!(f.get_class(0x8000_0000), FloatClass::Zero);
        assert_eq!(f.get_class(1), FloatClass::Denormalized);
        assert_eq!(f.get_class(0x3f80_0000), FloatClass::Normalized);
        assert_eq!(f.get_class(0x7f80_0000), FloatClass::Infinity);
        assert_eq!(f.get_class(0x7fc0_0000), FloatClass::Nan);
        assert!(f.extract_sign(0x8000_0000));
        assert_eq!(f.extract_exponent_code(0x3f80_0000), 127);
        assert_eq!(f.exponent(0x4000_0000), 1);
        assert_eq!(f.extract_fractional_code(0x3fc0_0000), 1u64 << 63);
        let (v, c) = f.get_host_float(0xff80_0000);
        assert_eq!((v, c), (f64::NEG_INFINITY, FloatClass::Infinity));
        let (v, c) = f.get_host_float(0x8000_0000);
        assert!(v == 0.0 && v.is_sign_negative());
        assert_eq!(c, FloatClass::Zero);
        let d = fmt8();
        assert_eq!(d.get_class(0x7ff0_0000_0000_0000), FloatClass::Infinity);
        assert_eq!(d.size(), 8);
    }

    #[test]
    fn unsupported_sizes_rejected() {
        assert!(FloatFormat::new(2).is_err());
        assert!(FloatFormat::new(10).is_err());
        assert!(FloatFormat::new(16).is_err());
        assert!(FloatFormat::new(0).is_err());
    }

    #[test]
    fn format_set_lookup() {
        let set = FloatFormatSet::with_defaults();
        assert_eq!(set.get(4).map(|f| f.size()), Some(4));
        assert_eq!(set.get(8).map(|f| f.size()), Some(8));
        assert!(set.get(2).is_none());
        assert!(FloatFormatSet::new().is_empty());
        assert!(!set.is_empty());
    }

    #[test]
    fn ldexp_frexp_edge_cases() {
        assert_eq!(ldexp(1.0, 10), 1024.0);
        assert_eq!(ldexp(1.0, -1074), f64::from_bits(1));
        assert_eq!(ldexp(1.0, -1075), 0.0); // ties to even: below half the smallest subnormal
        assert_eq!(ldexp(1.5, -1074), f64::from_bits(2)); // 1.5 * 2^-1074 rounds to even (2)
        assert_eq!(ldexp(1.0, 1024), f64::INFINITY);
        assert_eq!(ldexp(f64::MAX, 1), f64::INFINITY);
        assert_eq!(frexp(8.0), (0.5, 4));
        assert_eq!(frexp(1.0), (0.5, 1));
        assert_eq!(frexp(f64::from_bits(1)), (0.5, -1073));
        assert_eq!(frexp(0.0), (0.0, 0));
        assert_eq!(frexp(f64::MAX).1, 1024);
    }

    #[test]
    fn printf_style_formatting() {
        assert_eq!(format_general(0.0, 6), "0");
        assert_eq!(format_general(-0.0, 6), "-0");
        assert_eq!(format_general(100000.0, 6), "100000");
        assert_eq!(format_general(1000000.0, 6), "1e+06");
        assert_eq!(format_general(0.0001, 6), "0.0001");
        assert_eq!(format_general(0.00001, 6), "1e-05");
        assert_eq!(format_general(123456.789, 3), "1.23e+05");
        assert_eq!(format_general(9.9999999, 3), "10");
        assert_eq!(format_general(1.5, 0), "2");
        assert_eq!(format_general(f64::INFINITY, 6), "inf");
        assert_eq!(format_general(f64::NEG_INFINITY, 6), "-inf");
        assert_eq!(format_scientific(0.123, 14), "1.23000000000000e-01");
        assert_eq!(format_scientific(12345.0, 2), "1.23e+04");
        assert_eq!(format_scientific(1e100, 0), "1e+100");
        assert_eq!(format_scientific(-5.0, 1), "-5.0e+00");
    }
}
