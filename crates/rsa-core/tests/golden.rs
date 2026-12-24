//! The Go analysis is the reference: `testdata/golden` holds what it finds (`task data:golden`).

use std::{fs, path::PathBuf};

use num_bigint::BigUint;
use rsa_core::{DistinctKey, Finding, Options, batch_gcd, check_key, shared_primes};
use serde_json::{Map, Value, json};

fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/golden")
}

fn read(path: PathBuf) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn number(v: &Value) -> BigUint {
    BigUint::parse_bytes(v.as_str().unwrap().as_bytes(), 16).unwrap()
}

/// The JSON that Go writes for a finding: an empty detail or evidence is left out.
fn to_json(f: &Finding) -> Value {
    let mut out = Map::new();
    out.insert("id".into(), json!(f.id));
    out.insert("severity".into(), json!(f.severity.as_str()));
    out.insert("title".into(), json!(f.title));
    if !f.detail.is_empty() {
        out.insert("detail".into(), json!(f.detail));
    }
    if !f.evidence.is_empty() {
        out.insert("evidence".into(), json!(f.evidence));
    }
    Value::Object(out)
}

#[test]
fn same_findings_as_go() {
    let options = Options {
        reveal_factors: true,
        ..Options::default()
    };
    let mut seen = 0;
    for entry in fs::read_dir(golden_dir()).unwrap() {
        let path = entry.unwrap().path();
        if path.ends_with("batch-gcd.json") || path.ends_with("shared-prime.json") {
            continue;
        }
        for case in read(path).as_array().unwrap() {
            let exponent = case["exponent"].as_u64().unwrap();
            let mut found = check_key(&number(&case["modulus"]), &[exponent], &options);
            // The Go report lists the highest severity first.
            found.sort_by_key(|f| std::cmp::Reverse(f.severity));
            let found: Vec<Value> = found.iter().map(to_json).collect();
            assert_eq!(json!(found), case["findings"], "{}", case["name"]);
            seen += 1;
        }
    }
    assert!(seen > 20, "only {seen} golden cases were read");
}

#[test]
fn same_batch_gcd_as_go() {
    let golden = read(golden_dir().join("batch-gcd.json"));
    let numbers = |key: &str| -> Vec<BigUint> {
        golden[key].as_array().unwrap().iter().map(number).collect()
    };
    let gcds = numbers("gcds");
    assert_eq!(batch_gcd(&numbers("moduli")), Ok(gcds.clone()));
    assert!(gcds.iter().any(|g| *g != BigUint::from(1u32)));
}

#[test]
fn same_shared_primes_as_go() {
    let golden = read(golden_dir().join("shared-prime.json"));
    let mut seen = 0;
    for case in golden.as_array().unwrap() {
        let entries = case["keys"].as_array().unwrap();
        let keys: Vec<DistinctKey> = entries
            .iter()
            .map(|k| DistinctKey {
                modulus: number(&k["modulus"]),
                fingerprint: k["fingerprint"].as_str().unwrap().to_string(),
            })
            .collect();
        let found = shared_primes(&keys, true).unwrap();
        assert_eq!(found.len(), entries.len());
        for (finding, entry) in found.iter().zip(entries) {
            let got = finding.as_ref().map_or(Value::Null, to_json);
            assert_eq!(got, entry["finding"], "{} {}", case["name"], entry["name"]);
            seen += usize::from(finding.is_some());
        }
    }
    assert!(seen >= 5, "only {seen} shared primes were compared");
}

#[test]
fn shared_primes_are_hidden_by_default() {
    let key = |n: u32, fingerprint: &str| DistinctKey {
        modulus: BigUint::from(n),
        fingerprint: fingerprint.to_string(),
    };
    let found = shared_primes(&[key(15, "a"), key(21, "b"), key(77, "c")], false).unwrap();
    for finding in found.into_iter().map(Option::unwrap) {
        assert!(!finding.evidence.contains_key("p") && !finding.evidence.contains_key("q"));
    }
    assert_eq!(shared_primes(&[], false), Ok(vec![]));
}

#[test]
fn copies_of_a_key_are_not_a_shared_prime() {
    let key = |n: u32| DistinctKey {
        modulus: BigUint::from(n),
        fingerprint: n.to_string(),
    };
    assert_eq!(
        shared_primes(&[key(15), key(15)], true),
        Ok(vec![None, None])
    );
    let found = shared_primes(&[key(15), key(15), key(21)], true).unwrap();
    assert!(found.iter().all(Option::is_some));
}
