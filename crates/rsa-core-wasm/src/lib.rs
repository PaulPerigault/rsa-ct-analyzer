//! `wasm-bindgen` binding of `rsa-core`: type conversion and input bounds, no analysis.
//!
//! Moduli are big-endian bytes. Results are JSON, with the finding shape of the Go report.

mod json;

use num_bigint::BigUint;
use rsa_core::{DistinctKey, Options};
use wasm_bindgen::prelude::{JsError, wasm_bindgen};

/// Larger moduli would freeze the page.
pub const MAX_MODULUS_BITS: u64 = 8_192;
/// Largest set given to `shared_primes`.
pub const MAX_KEYS: usize = 1_000;
/// Largest total size of that set: the batch GCD is quadratic in it (see `docs/perf.md`).
pub const MAX_SET_BYTES: usize = 256 * 1024;
/// `Number.MAX_SAFE_INTEGER`: above it a JavaScript number is not exact.
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// The findings of one key, as a JSON array.
///
/// # Errors
/// A modulus over [`MAX_MODULUS_BITS`], or an exponent that is not a safe non-negative integer.
#[wasm_bindgen]
pub fn check_key(modulus: &[u8], exponent: f64, reveal_factors: bool) -> Result<String, JsError> {
    check_key_json(modulus, exponent, reveal_factors).map_err(|e| JsError::new(&e))
}

/// A JSON array with, for each key in order, its shared-prime finding or `null`.
///
/// `moduli` holds all the moduli end to end, `lengths` the number of bytes of each one.
/// Keys must be distinct: merge the copies of a modulus first.
///
/// # Errors
/// More than [`MAX_KEYS`] keys or [`MAX_SET_BYTES`] bytes, a modulus that is zero or over [`MAX_MODULUS_BITS`], or
/// `lengths` and `fingerprints` that do not match `moduli`.
#[wasm_bindgen]
pub fn shared_primes(
    moduli: &[u8],
    lengths: &[u32],
    fingerprints: Vec<String>,
    reveal_factors: bool,
) -> Result<String, JsError> {
    shared_primes_json(moduli, lengths, fingerprints, reveal_factors).map_err(|e| JsError::new(&e))
}

/// [`check_key`] with a plain error: `JsError` only exists in a JavaScript host.
///
/// # Errors
/// See [`check_key`].
pub fn check_key_json(modulus: &[u8], exponent: f64, reveal: bool) -> Result<String, String> {
    let n = parse_modulus(modulus)?;
    if !(0.0..=MAX_SAFE_INTEGER).contains(&exponent) || exponent.fract() != 0.0 {
        return Err("exponent must be a non-negative safe integer".to_string());
    }
    let options = Options {
        reveal_factors: reveal,
        ..Options::default()
    };
    // Exact: the value is an integer in the u64 range.
    let findings = rsa_core::check_key(&n, &[exponent as u64], &options);
    Ok(json::array(findings.iter().map(Some)))
}

/// [`shared_primes`] with a plain error.
///
/// # Errors
/// See [`shared_primes`].
pub fn shared_primes_json(
    moduli: &[u8],
    lengths: &[u32],
    fingerprints: Vec<String>,
    reveal: bool,
) -> Result<String, String> {
    let keys = distinct_keys(moduli, lengths, fingerprints)?;
    let findings = rsa_core::shared_primes(&keys, reveal)
        .map_err(|_| "every modulus must be positive".to_string())?;
    Ok(json::array(findings.iter().map(Option::as_ref)))
}

fn parse_modulus(bytes: &[u8]) -> Result<BigUint, String> {
    // The size is checked before the conversion, which copies the input.
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let significant = &bytes[start..];
    if significant.len() as u64 > MAX_MODULUS_BITS / 8 {
        return Err(format!("modulus is over {MAX_MODULUS_BITS} bits"));
    }
    Ok(BigUint::from_bytes_be(significant))
}

/// Cuts `moduli` according to `lengths`.
fn distinct_keys(
    mut moduli: &[u8],
    lengths: &[u32],
    fingerprints: Vec<String>,
) -> Result<Vec<DistinctKey>, String> {
    if lengths.len() > MAX_KEYS {
        return Err(format!("more than {MAX_KEYS} keys"));
    }
    if moduli.len() > MAX_SET_BYTES {
        return Err(format!("moduli are over {MAX_SET_BYTES} bytes in total"));
    }
    if lengths.len() != fingerprints.len() {
        return Err("lengths and fingerprints differ in number".to_string());
    }
    let mismatch = || "lengths do not add up to the size of moduli".to_string();
    let mut keys = Vec::with_capacity(lengths.len());
    for (&length, fingerprint) in lengths.iter().zip(fingerprints) {
        let length = usize::try_from(length).map_err(|_| mismatch())?;
        let (head, tail) = moduli.split_at_checked(length).ok_or_else(mismatch)?;
        moduli = tail;
        keys.push(DistinctKey {
            modulus: parse_modulus(head)?,
            fingerprint,
        });
    }
    if moduli.is_empty() {
        Ok(keys)
    } else {
        Err(mismatch())
    }
}
