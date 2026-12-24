//! Cheap factoring methods, with the limits of `internal/analyze/factor.go`.

use std::sync::OnceLock;

use num_bigint::BigUint;
use num_traits::{One, Zero};

/// Trial division covers every prime below 2^16.
const SMALL_PRIME_LIMIT: u32 = 1 << 16;

fn primes_below_limit() -> &'static [u32] {
    static PRIMES: OnceLock<Vec<u32>> = OnceLock::new();
    PRIMES.get_or_init(|| {
        let mut composite = vec![false; SMALL_PRIME_LIMIT as usize];
        let mut primes = Vec::new();
        for i in 2..SMALL_PRIME_LIMIT {
            if composite[i as usize] {
                continue;
            }
            primes.push(i);
            let square = i.saturating_mul(i) as usize;
            for c in composite.iter_mut().skip(square).step_by(i as usize) {
                *c = true;
            }
        }
        primes
    })
}

/// The smallest prime below 2^16 dividing `n`, `n` itself excluded.
#[must_use]
pub fn small_factor(n: &BigUint) -> Option<u32> {
    for &q in primes_below_limit() {
        if *n <= BigUint::from(q) {
            return None;
        }
        if (n % q).is_zero() {
            return Some(q);
        }
    }
    None
}

/// `r` such that `n = r²`.
#[must_use]
pub fn perfect_square(n: &BigUint) -> Option<BigUint> {
    let r = n.sqrt();
    (&r * &r == *n).then_some(r)
}

/// Fermat's factorisation: `n = a² − b² = (a−b)(a+b)`, at most `rounds` values of `a`.
#[must_use]
pub fn fermat(n: &BigUint, rounds: u32) -> Option<(BigUint, BigUint)> {
    if rounds == 0 || !n.bit(0) {
        return None;
    }
    let mut a = n.sqrt();
    if &a * &a != *n {
        a += 1u32;
    }
    for _ in 0..rounds {
        // a >= ceil(sqrt(n)), so this never underflows.
        let b2 = &a * &a - n;
        if let Some(b) = perfect_square(&b2) {
            let p = &a - &b;
            return (!p.is_one() && !p.is_zero()).then(|| (p, &a + &b));
        }
        a += 1u32;
    }
    None
}
