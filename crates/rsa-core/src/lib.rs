//! RSA modulus checks and batch GCD in pure Rust: no network, no file system.
//!
//! The Go code (`internal/analyze`, `pkg/batchgcd`) is the reference. Finding IDs, severities and
//! evidence keys are the same on both sides (ADR 0004).

pub mod batch_gcd;
pub mod checks;
pub mod factor;
pub mod finding;
pub mod prime;
pub mod shared;

pub use batch_gcd::{NonPositive, batch_gcd};
pub use checks::{Options, check_key};
pub use factor::{fermat, perfect_square, small_factor};
pub use finding::{
    CLOSE_PRIMES, Finding, KEY_SIZE, PERFECT_SQUARE, PRIME_MODULUS, PUBLIC_EXPONENT, SHARED_PRIME,
    SMALL_FACTOR, Severity,
};
pub use prime::is_probable_prime;
pub use shared::{DistinctKey, shared_primes};
