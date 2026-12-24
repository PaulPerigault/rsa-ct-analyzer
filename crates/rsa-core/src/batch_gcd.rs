//! Bernstein's batch GCD (product tree, remainder tree), as `pkg/batchgcd`.

use std::fmt;

use num_bigint::BigUint;
use num_integer::Integer;
use num_traits::Zero;

/// The input at `index` is zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonPositive {
    pub index: usize,
}

impl fmt::Display for NonPositive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let index = self.index;
        write!(f, "batchgcd: modulus must be positive (index {index})")
    }
}

impl std::error::Error for NonPositive {}

/// `gcd(n_i, product of the others)` for every input.
///
/// A result equal to `n_i` means every prime of `n_i` appears elsewhere: deduplicate first.
pub fn batch_gcd(moduli: &[BigUint]) -> Result<Vec<BigUint>, NonPositive> {
    if let Some(index) = moduli.iter().position(Zero::is_zero) {
        return Err(NonPositive { index });
    }

    // Level 0 holds the inputs; an odd node is carried up.
    let mut levels = vec![moduli.to_vec()];
    while let Some(cur) = levels.last().filter(|l| l.len() > 1) {
        let next = cur.chunks(2).map(|c| c.iter().product()).collect();
        levels.push(next);
    }

    // Walk down, computing P mod node² for every node.
    let mut rem = levels.pop().unwrap_or_default();
    for nodes in levels.iter().rev() {
        rem = nodes
            .iter()
            .enumerate()
            .map(|(i, node)| &rem[i / 2] % (node * node))
            .collect();
    }

    // gcd(n, (P mod n²) / n) equals gcd(n, P / n).
    Ok(rem
        .iter()
        .zip(moduli)
        .map(|(z, n)| (z / n).gcd(n))
        .collect())
}
