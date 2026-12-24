//! The JSON of the binding against the findings of the Go analysis (`testdata/golden`).

use std::{fs, path::PathBuf};

use num_bigint::BigUint;
use rsa_core_wasm::{check_key_json, shared_primes_json};
use serde_json::Value;

const SETS: [&str; 2] = ["batch-gcd.json", "shared-prime.json"];

fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/golden")
}

fn parse(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    BigUint::parse_bytes(v.as_str().unwrap().as_bytes(), 16)
        .unwrap()
        .to_bytes_be()
}

/// The Go report lists the highest severity first, the binding the order of the checks.
fn by_id(findings: &Value) -> Vec<Value> {
    let mut list = findings.as_array().unwrap().clone();
    list.sort_by_key(|f| f["id"].to_string());
    list
}

#[test]
fn keys_have_the_go_findings() {
    let mut seen = 0;
    for entry in fs::read_dir(golden_dir()).unwrap() {
        let path = entry.unwrap().path();
        if SETS.iter().any(|name| path.ends_with(name)) {
            continue;
        }
        for case in parse(&fs::read_to_string(path).unwrap())
            .as_array()
            .unwrap()
        {
            let exponent = case["exponent"].as_f64().unwrap();
            let found = check_key_json(&bytes(&case["modulus"]), exponent, true).unwrap();
            assert_eq!(
                by_id(&parse(&found)),
                by_id(&case["findings"]),
                "{}",
                case["name"]
            );
            seen += 1;
        }
    }
    assert!(seen > 20, "only {seen} golden cases were read");
}

#[test]
fn sets_have_the_go_shared_primes() {
    let golden = parse(&fs::read_to_string(golden_dir().join(SETS[1])).unwrap());
    let mut seen = 0;
    for case in golden.as_array().unwrap() {
        let keys = case["keys"].as_array().unwrap();
        let moduli: Vec<Vec<u8>> = keys.iter().map(|k| bytes(&k["modulus"])).collect();
        let lengths: Vec<u32> = moduli.iter().map(|m| m.len() as u32).collect();
        let fingerprints = keys
            .iter()
            .map(|k| k["fingerprint"].as_str().unwrap().to_string())
            .collect();
        let found = shared_primes_json(&moduli.concat(), &lengths, fingerprints, true).unwrap();
        let want: Vec<&Value> = keys.iter().map(|k| &k["finding"]).collect();
        assert_eq!(
            parse(&found).as_array().unwrap().iter().collect::<Vec<_>>(),
            want
        );
        seen += want.iter().filter(|f| !f.is_null()).count();
    }
    assert!(seen >= 5, "only {seen} shared primes were compared");
}
