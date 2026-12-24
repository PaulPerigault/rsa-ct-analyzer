//! RSA modulus checks and batch GCD in pure Rust: no network, no file system.
//!
//! The Go code (`internal/analyze`, `pkg/batchgcd`) is the reference. Finding IDs, severities and
//! evidence keys are the same on both sides (ADR 0004).
