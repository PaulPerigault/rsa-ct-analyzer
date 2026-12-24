//! Per-modulus checks, equal to Go `modulusChecks`.

use std::collections::BTreeMap;

use num_bigint::BigUint;
use num_traits::Zero;

use crate::factor::{fermat, perfect_square, small_factor};
use crate::finding::{
    CLOSE_PRIMES, Finding, KEY_SIZE, PERFECT_SQUARE, PRIME_MODULUS, PUBLIC_EXPONENT, SMALL_FACTOR,
    Severity,
};
use crate::prime::is_probable_prime;

// NIST SP 800-131A r2 / SP 800-57, CA/B Forum Baseline Requirements §6.1.5.
const BROKEN_BITS: u64 = 1024;
const DEFAULT_MIN_BITS: u64 = 2048;
const STD_EXPONENT: u64 = 65537;
const DEFAULT_FERMAT_ROUNDS: u32 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Keys below are High (below 1024: Critical).
    pub min_bits: u64,
    /// 0 disables Fermat's close-primes check.
    pub fermat_rounds: u32,
    /// Put the recovered primes in the evidence.
    pub reveal_factors: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            min_bits: DEFAULT_MIN_BITS,
            fermat_rounds: DEFAULT_FERMAT_ROUNDS,
            reveal_factors: false,
        }
    }
}

/// Size, then each exponent, then the first factoring method that hits.
#[must_use]
pub fn check_key(n: &BigUint, exponents: &[u64], opt: &Options) -> Vec<Finding> {
    let mut out = Vec::new();
    out.extend(size_finding(n.bits(), opt.min_bits));
    out.extend(exponents.iter().filter_map(|&e| exponent_finding(e)));
    out.extend(factoring_finding(n, opt));
    out
}

fn size_finding(bits: u64, min_bits: u64) -> Option<Finding> {
    let mut evidence = BTreeMap::from([("bits", bits.to_string())]);
    let (severity, title, detail) = if bits < BROKEN_BITS {
        let title = format!("{bits}-bit RSA modulus can be factored with commodity hardware");
        (Severity::Critical, title, "")
    } else if bits < min_bits {
        evidence.insert("minimum", min_bits.to_string());
        let title = format!("{bits}-bit RSA modulus is below the {min_bits}-bit minimum");
        let detail = "NIST SP 800-131A disallows RSA below 2048 bits for new keys.";
        (Severity::High, title, detail)
    } else {
        return None;
    };
    Some(Finding {
        id: KEY_SIZE,
        severity,
        title,
        detail,
        evidence,
    })
}

fn exponent_finding(e: u64) -> Option<Finding> {
    let (severity, title, detail) = if e < 3 || e.is_multiple_of(2) {
        (
            Severity::Critical,
            format!("public exponent {e} is invalid"),
            "RSA needs an odd exponent ≥ 3 coprime with φ(n); e=1 does not encrypt at all.",
        )
    } else if e == 3 {
        (
            Severity::Medium,
            "public exponent 3 is fragile".to_string(),
            "Enables cube-root attacks on unpadded messages and Bleichenbacher e=3 signature forgery against lax verifiers.",
        )
    } else if e < STD_EXPONENT {
        (
            Severity::Low,
            format!("public exponent {e} is below the standard 65537"),
            "Exponents below 2^16+1 are discouraged by NIST SP 800-56B (§6.2).",
        )
    } else {
        return None;
    };
    Some(Finding {
        id: PUBLIC_EXPONENT,
        severity,
        title,
        detail,
        evidence: BTreeMap::from([("exponent", e.to_string())]),
    })
}

/// Stops at the first hit: one factorisation already breaks the key.
fn factoring_finding(n: &BigUint, opt: &Options) -> Option<Finding> {
    if n.is_zero() {
        return None;
    }
    if let Some(q) = small_factor(n) {
        let title = format!("modulus is divisible by the small prime {q}");
        return Some(factored(SMALL_FACTOR, title, n, &q.into(), opt));
    }
    if let Some(r) = perfect_square(n) {
        let title = "modulus is a perfect square (n = p²)".to_string();
        return Some(factored(PERFECT_SQUARE, title, n, &r, opt));
    }
    if n.bits() > 2 && is_probable_prime(n) {
        return Some(Finding {
            id: PRIME_MODULUS,
            severity: Severity::Critical,
            title: "modulus is prime, not a product of two primes".to_string(),
            detail: "φ(n) = n−1 is public, so the private exponent is computable.",
            evidence: BTreeMap::new(),
        });
    }
    let (p, _) = fermat(n, opt.fermat_rounds)?;
    let title = "the two primes are close: factored with Fermat's method".to_string();
    Some(factored(CLOSE_PRIMES, title, n, &p, opt))
}

/// `p` is a non-zero factor of `n`. The factors are only published on request.
fn factored(id: &'static str, title: String, n: &BigUint, p: &BigUint, opt: &Options) -> Finding {
    Finding {
        id,
        severity: Severity::Critical,
        title,
        detail: "The private key can be recovered from the public key alone.",
        evidence: factor_evidence(n, p, opt.reveal_factors),
    }
}

/// `p` is a non-zero factor of `n`.
pub(crate) fn factor_evidence(
    n: &BigUint,
    p: &BigUint,
    reveal: bool,
) -> BTreeMap<&'static str, String> {
    let q = n / p;
    let (small, large) = if *p > q { (&q, p) } else { (p, &q) };
    let mut evidence = BTreeMap::from([
        ("factor_bits_small", small.bits().to_string()),
        ("factor_bits_large", large.bits().to_string()),
    ]);
    if reveal {
        evidence.insert("p", format!("{small:x}"));
        evidence.insert("q", format!("{large:x}"));
    }
    evidence
}
