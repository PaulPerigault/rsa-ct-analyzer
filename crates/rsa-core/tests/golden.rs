//! The Go analysis is the reference: `testdata/golden` holds what it finds (`task data:golden`).

use std::{fs, path::PathBuf};

use num_bigint::BigUint;
use rsa_core::{Finding, Options, batch_gcd, check_key};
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
        if path.ends_with("batch-gcd.json") {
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
