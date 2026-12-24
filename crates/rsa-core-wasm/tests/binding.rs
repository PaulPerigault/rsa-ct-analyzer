//! The native side of the binding: JSON shape, escaping and input bounds.

use num_bigint::BigUint;
use rsa_core_wasm::{
    MAX_KEYS, MAX_MODULUS_BITS, MAX_SET_BYTES, check_key_json, shared_primes_json,
};
use serde_json::{Value, json};

fn parse(s: Result<String, String>) -> Value {
    serde_json::from_str(&s.unwrap()).unwrap()
}

fn bytes(n: u32) -> Vec<u8> {
    BigUint::from(n).to_bytes_be()
}

/// Flat moduli and lengths, as JavaScript passes them.
fn flat(moduli: &[u32]) -> (Vec<u8>, Vec<u32>) {
    let parts: Vec<Vec<u8>> = moduli.iter().map(|&n| bytes(n)).collect();
    let lengths = parts.iter().map(|p| p.len() as u32).collect();
    (parts.concat(), lengths)
}

fn names(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("key{i}")).collect()
}

#[test]
fn findings_have_the_go_shape() {
    let found = parse(check_key_json(&bytes(15), 65537.0, false));
    assert_eq!(
        found[0],
        json!({
            "id": "key-size",
            "severity": "critical",
            "title": "4-bit RSA modulus can be factored with commodity hardware",
            "evidence": {"bits": "4"},
        })
    );
    assert_eq!(found[1]["id"], "small-factor");
    assert!(found[1]["detail"].is_string());
    assert!(found[1]["evidence"].get("p").is_none());
    let revealed = parse(check_key_json(&bytes(15), 65537.0, true));
    assert_eq!(revealed[1]["evidence"]["p"], "3");
}

#[test]
fn shared_primes_give_a_finding_or_null() {
    let (moduli, lengths) = flat(&[101 * 103, 101 * 107, 109 * 113]);
    let found = parse(shared_primes_json(&moduli, &lengths, names(3), false));
    assert_eq!(found[0]["id"], "shared-prime");
    assert_eq!(found[0]["evidence"]["shared_with"], "key1");
    assert_eq!(found[2], Value::Null);
    assert_eq!(
        parse(shared_primes_json(&[], &[], vec![], false)),
        json!([])
    );
}

#[test]
fn strings_are_escaped() {
    let odd = "a\"b\\c\n\u{1}é".to_string();
    let (moduli, lengths) = flat(&[15, 21]);
    let fingerprints = vec!["x".to_string(), odd.clone()];
    let found = parse(shared_primes_json(&moduli, &lengths, fingerprints, false));
    assert_eq!(found[0]["evidence"]["shared_with"], odd);
}

#[test]
fn modulus_size_is_bounded() {
    let mut largest = vec![0xff; (MAX_MODULUS_BITS / 8) as usize];
    // A leading zero byte, as in DER, does not count.
    largest.insert(0, 0);
    let lengths = [largest.len() as u32];
    assert!(shared_primes_json(&largest, &lengths, names(1), false).is_ok());
    largest[0] = 1;
    let over = Err("modulus is over 8192 bits".to_string());
    assert_eq!(check_key_json(&largest, 3.0, false), over);
    assert_eq!(
        shared_primes_json(&largest, &lengths, names(1), false),
        over
    );
}

#[test]
fn bad_exponents_are_refused() {
    for e in [-1.0, 1.5, f64::NAN, f64::INFINITY, 9_007_199_254_740_992.0] {
        assert!(check_key_json(&bytes(15), e, false).is_err(), "{e}");
    }
}

#[test]
fn bad_sets_are_refused() {
    let error = |moduli: &[u8], lengths: &[u32], n: usize| {
        shared_primes_json(moduli, lengths, names(n), false).unwrap_err()
    };
    let many = vec![1; MAX_KEYS + 1];
    assert_eq!(
        error(&vec![3; many.len()], &many, many.len()),
        "more than 1000 keys"
    );
    assert_eq!(
        error(&vec![1; MAX_SET_BYTES + 1], &[1], 1),
        "moduli are over 262144 bytes in total"
    );
    assert!(error(&[15], &[1], 2).contains("fingerprints"));
    assert!(error(&[15], &[2], 1).contains("add up"));
    assert!(error(&[15, 21], &[1], 1).contains("add up"));
    assert!(error(&[0], &[1], 1).contains("positive"));
}
