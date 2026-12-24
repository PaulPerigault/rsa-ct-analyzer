//! Primes shared between keys, equal to Go `sharedPrimeChecks`.

use num_bigint::BigUint;
use num_integer::Integer;
use num_traits::{One, Zero};

use crate::batch_gcd::{NonPositive, batch_gcd};
use crate::checks::factor_evidence;
use crate::finding::{Finding, SHARED_PRIME, Severity};

/// Number of characters of a fingerprint in the evidence.
const SHORT_FINGERPRINT: usize = 12;

/// A key of the set, seen once: merge the keys that have the same modulus first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistinctKey {
    pub modulus: BigUint,
    /// SHA-256 of the big-endian modulus, in hexadecimal.
    pub fingerprint: String,
}

/// The finding of every key, in order: `None` when it shares no prime.
///
/// Two copies of a key share no prime with each other: only a third key can give them a finding.
/// `reveal` puts the recovered primes in the evidence.
pub fn shared_primes(
    keys: &[DistinctKey],
    reveal: bool,
) -> Result<Vec<Option<Finding>>, NonPositive> {
    let moduli: Vec<BigUint> = keys.iter().map(|k| k.modulus.clone()).collect();
    let findings = batch_gcd(&moduli)?
        .into_iter()
        .enumerate()
        .map(|(i, gcd)| {
            if gcd.is_one() {
                return None;
            }
            let factor = if gcd == moduli[i] {
                pairwise_factor(i, &moduli)
            } else {
                gcd
            };
            let copies = moduli.iter().filter(|m| **m == factor).count();
            (copies < 2).then(|| finding(i, &factor, keys, reveal))
        })
        .collect();
    Ok(findings)
}

/// A proper factor of `moduli[i]`, for a key whose two primes are both reused.
fn pairwise_factor(i: usize, moduli: &[BigUint]) -> BigUint {
    let n = &moduli[i];
    moduli
        .iter()
        .enumerate()
        .filter(|&(j, _)| j != i)
        .map(|(_, m)| n.gcd(m))
        .find(|d| !d.is_one() && d < n)
        .unwrap_or_else(|| n.clone())
}

fn finding(i: usize, factor: &BigUint, keys: &[DistinctKey], reveal: bool) -> Finding {
    let others: Vec<String> = keys
        .iter()
        .enumerate()
        .filter(|&(j, k)| j != i && (&k.modulus % factor).is_zero())
        .map(|(_, k)| k.fingerprint.chars().take(SHORT_FINGERPRINT).collect())
        .collect();
    let mut evidence = factor_evidence(&keys[i].modulus, factor, reveal);
    evidence.insert("shared_with", others.join(","));
    Finding {
        id: SHARED_PRIME,
        severity: Severity::Critical,
        title: format!(
            "shares a {}-bit prime with {} other key(s)",
            factor.bits(),
            others.len()
        ),
        detail: "Found by batch GCD: gcd of the moduli reveals the prime, so every key involved \
                 is factored. Typical of low-entropy key generation.",
        evidence,
    }
}
