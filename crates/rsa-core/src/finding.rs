//! Findings, with the IDs and severity names of the Go analyzer.

use std::collections::BTreeMap;

pub const KEY_SIZE: &str = "key-size";
pub const PUBLIC_EXPONENT: &str = "public-exponent";
pub const SMALL_FACTOR: &str = "small-factor";
pub const PERFECT_SQUARE: &str = "perfect-square";
pub const PRIME_MODULUS: &str = "prime-modulus";
pub const CLOSE_PRIMES: &str = "close-primes";
pub const SHARED_PRIME: &str = "shared-prime";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub id: &'static str,
    pub severity: Severity,
    pub title: String,
    pub detail: &'static str,
    pub evidence: BTreeMap<&'static str, String>,
}
