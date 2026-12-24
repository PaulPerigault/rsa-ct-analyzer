//! Baillie-PSW, as Go `big.Int.ProbablyPrime(0)`.

use num_bigint::BigUint;
use num_traits::{One, Zero};

use crate::factor::perfect_square;

const TRIAL_PRIMES: [u32; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
/// A square has no `p` with Jacobi symbol -1: test for it once the search gets long.
const SQUARE_CHECK_AT: u64 = 40;
/// Go gives up (panics) past this value; here the number is reported composite.
const MAX_LUCAS_P: u64 = 10_000;

#[must_use]
pub fn is_probable_prime(n: &BigUint) -> bool {
    if *n < BigUint::from(2u32) {
        return false;
    }
    if let Some(&q) = TRIAL_PRIMES.iter().find(|&&q| (n % q).is_zero()) {
        return *n == BigUint::from(q);
    }
    miller_rabin_base_2(n) && lucas(n)
}

/// `n` is odd and larger than 2.
fn miller_rabin_base_2(n: &BigUint) -> bool {
    let n_minus_1 = n - 1u32;
    let s = n_minus_1.trailing_zeros().unwrap_or(0);
    let mut x = BigUint::from(2u32).modpow(&(&n_minus_1 >> s), n);
    if x.is_one() || x == n_minus_1 {
        return true;
    }
    for _ in 1..s {
        x = &x * &x % n;
        if x == n_minus_1 {
            return true;
        }
    }
    false
}

fn low_u64(n: &BigUint) -> u64 {
    n.iter_u64_digits().next().unwrap_or(0)
}

/// Jacobi symbol `(a/n)` for `a > 0` and odd `n`.
fn jacobi(a: u64, n: &BigUint) -> i8 {
    let twos = a.trailing_zeros();
    let a = a >> twos;
    let n_mod_8 = low_u64(n) % 8;
    let mut sign = 1;
    if twos % 2 == 1 && (n_mod_8 == 3 || n_mod_8 == 5) {
        sign = -sign;
    }
    if a % 4 == 3 && n_mod_8 % 4 == 3 {
        sign = -sign;
    }
    sign * jacobi_u64(low_u64(&(n % a)), a)
}

fn jacobi_u64(mut a: u64, mut m: u64) -> i8 {
    let mut sign = 1;
    while a != 0 {
        let twos = a.trailing_zeros();
        a >>= twos;
        if twos % 2 == 1 && (m % 8 == 3 || m % 8 == 5) {
            sign = -sign;
        }
        std::mem::swap(&mut a, &mut m);
        if a % 4 == 3 && m % 4 == 3 {
            sign = -sign;
        }
        a %= m;
    }
    if m == 1 { sign } else { 0 }
}

/// "Almost extra strong" Lucas test (Q = 1), the variant Go uses. `n` has no factor in
/// `TRIAL_PRIMES`.
fn lucas(n: &BigUint) -> bool {
    let mut p = 3u64;
    loop {
        match jacobi(p * p - 4, n) {
            -1 => break,
            // p² − 4 = (p−2)(p+2) shares a factor with n.
            0 => return *n == BigUint::from(p + 2),
            _ => {}
        }
        if p == MAX_LUCAS_P || (p == SQUARE_CHECK_AT && perfect_square(n).is_some()) {
            return false;
        }
        p += 1;
    }

    let n_plus_1 = n + 1u32;
    let r = n_plus_1.trailing_zeros().unwrap_or(0);
    let s = &n_plus_1 >> r;
    let two = BigUint::from(2u32);
    let big_p = BigUint::from(p);
    let n_minus_2 = n - 2u32;
    let n_minus_p = n - &big_p;

    // vk = V(k), vk1 = V(k+1), for k running over the leading bits of s.
    let mut vk = two.clone();
    let mut vk1 = big_p.clone();
    for i in (0..s.bits()).rev() {
        let cross = (&vk * &vk1 + &n_minus_p) % n;
        if s.bit(i) {
            vk = cross;
            vk1 = (&vk1 * &vk1 + &n_minus_2) % n;
        } else {
            vk1 = cross;
            vk = (&vk * &vk + &n_minus_2) % n;
        }
    }

    // V(s) = ±2 and U(s) = 0, the latter checked as P·V(s) = 2·V(s+1).
    if vk == two || vk == n_minus_2 {
        let a = &vk * &big_p;
        let b = &vk1 << 1u32;
        let diff = if a < b { b - a } else { a - b };
        if (diff % n).is_zero() {
            return true;
        }
    }
    for _ in 1..r {
        if vk.is_zero() {
            return true;
        }
        if vk == two {
            return false;
        }
        vk = (&vk * &vk + &n_minus_2) % n;
    }
    false
}
