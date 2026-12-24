//! Arithmetic in GF(2^8) modulo x^8+x^4+x^3+x^2+1 (0x11d; after shifting out
//! the high bit the low-byte reduction is 0x1d).
//!
//! Shared by md/LVM RAID-6 parity and the threshold `split` driver.

use crate::error::{Error, Result};

const REDUCTION: u8 = 0x1d;

/// Multiply two GF(2^8) elements.
pub(crate) fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            product ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= REDUCTION;
        }
        b >>= 1;
    }
    product
}

/// `2^exponent` in GF(2^8).
pub(crate) fn pow_two(exponent: usize) -> u8 {
    let mut value = 1u8;
    for _ in 0..exponent {
        value = mul(value, 2);
    }
    value
}

/// Multiplicative inverse in GF(2^8).
pub(crate) fn inv(a: u8) -> Result<u8> {
    if a == 0 {
        return Err(Error::invalid("GF(2^8) division by zero"));
    }
    // a^254 == a^-1 for a != 0
    let mut result = 1u8;
    let mut base = a;
    let mut exponent = 254u8;
    while exponent > 0 {
        if exponent & 1 != 0 {
            result = mul(result, base);
        }
        base = mul(base, base);
        exponent >>= 1;
    }
    Ok(result)
}

/// Lagrange basis weights at evaluation point `at` for the distinct points
/// `xs`. `xs` must be non-empty, distinct and non-zero.
///
/// For shares `f(x_i)`, `f(at) = XOR_i(weights[i] * f(x_i))`.
#[cfg(feature = "crypto")]
pub(crate) fn lagrange_weights(xs: &[u8], at: u8) -> Result<Vec<u8>> {
    if xs.is_empty() {
        return Err(Error::invalid(
            "GF(2^8): interpolation needs at least one point",
        ));
    }
    let mut weights = Vec::with_capacity(xs.len());
    for (i, &xi) in xs.iter().enumerate() {
        if xi == 0 {
            return Err(Error::invalid("GF(2^8): share index 0 is reserved"));
        }
        let mut numerator = 1u8;
        let mut denominator = 1u8;
        for (j, &xj) in xs.iter().enumerate() {
            if i == j {
                continue;
            }
            if xj == 0 || xj == xi {
                return Err(Error::invalid(
                    "GF(2^8): interpolation points must be non-zero and distinct",
                ));
            }
            numerator = mul(numerator, at ^ xj);
            denominator = mul(denominator, xi ^ xj);
        }
        weights.push(mul(numerator, inv(denominator)?));
    }
    Ok(weights)
}

/// Convenience wrapper for interpolating the secret at x = 0.
#[cfg(feature = "crypto")]
pub(crate) fn lagrange_weights_at_zero(xs: &[u8]) -> Result<Vec<u8>> {
    lagrange_weights(xs, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_inverse_and_multiplication() {
        for a in 1..=255u8 {
            let inv = inv(a).unwrap();
            assert_eq!(mul(a, inv), 1, "inverse failed for {a}");
        }
        assert!(inv(0).is_err());
        assert_eq!(mul(0x57, 0x83), 0x31);
        assert_eq!(pow_two(0), 1);
        assert_eq!(pow_two(8), 0x1d);
    }

    #[cfg(feature = "crypto")]
    #[test]
    fn lagrange_reconstructs_low_degree_polynomials() {
        // Degree-0 polynomial: any single point gives the constant.
        for xs in [vec![1u8], vec![200u8]] {
            let weights = lagrange_weights_at_zero(&xs).unwrap();
            assert_eq!(weights, vec![1]);
            assert_eq!(mul(weights[0], 0x42), 0x42);
        }
        // f(x) = 0x42 + 0x17*x + 0x9b*x^2; interpolate f(0) from >=3 points.
        let eval = |x: u8| 0x42 ^ mul(0x17, x) ^ mul(0x9b, mul(x, x));
        for xs in [vec![1, 2, 3], vec![2, 5, 7], vec![1, 3, 4, 200, 255]] {
            let weights = lagrange_weights_at_zero(&xs).unwrap();
            let mut value = 0u8;
            for (&w, &x) in weights.iter().zip(&xs) {
                value ^= mul(w, eval(x));
            }
            assert_eq!(value, 0x42, "subset {xs:?}");
        }
        // Reconstruct f(x) at another x by Lagrange interpolation.
        let xs = [2u8, 5, 9];
        for at in [0u8, 1, 7, 200] {
            let weights = lagrange_weights(&xs, at).unwrap();
            let mut value = 0u8;
            for (&w, &x) in weights.iter().zip(&xs) {
                value ^= mul(w, eval(x));
            }
            assert_eq!(value, eval(at), "interpolate at {at}");
        }
        assert!(lagrange_weights_at_zero(&[0]).is_err());
        assert!(lagrange_weights_at_zero(&[1, 1]).is_err());
        assert!(lagrange_weights_at_zero(&[]).is_err());
    }
}
