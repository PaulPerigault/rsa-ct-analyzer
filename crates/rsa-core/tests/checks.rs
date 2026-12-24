use num_bigint::BigUint;
use rsa_core::*;

fn big(v: u64) -> BigUint {
    BigUint::from(v)
}

fn pow2(k: u32) -> BigUint {
    big(1) << k
}

fn find<'a>(found: &'a [Finding], id: &str) -> Option<&'a Finding> {
    found.iter().find(|f| f.id == id)
}

fn evidence(f: &Finding) -> Vec<(&str, &str)> {
    f.evidence.iter().map(|(k, v)| (*k, v.as_str())).collect()
}

#[test]
fn size_limits() {
    let cases = [
        (1023, Some(Severity::Critical)),
        (1024, Some(Severity::High)),
        (2047, Some(Severity::High)),
        (2048, None),
    ];
    for (bits, want) in cases {
        let found = check_key(&(pow2(bits - 1) + 1u32), &[], &Options::default());
        let size = find(&found, KEY_SIZE);
        assert_eq!(size.map(|f| f.severity), want, "{bits}");
        let Some(f) = size else { continue };
        let bits = bits.to_string();
        let mut want_ev = vec![("bits", bits.as_str())];
        if f.severity == Severity::High {
            want_ev.push(("minimum", "2048"));
        }
        assert_eq!(evidence(f), want_ev);
    }
}

#[test]
fn exponent_limits() {
    let cases = [
        (1, Some(Severity::Critical)),
        (2, Some(Severity::Critical)),
        (3, Some(Severity::Medium)),
        (17, Some(Severity::Low)),
        (65537, None),
    ];
    for (e, want) in cases {
        let found = check_key(&big(0), &[e], &Options::default());
        let exp = find(&found, PUBLIC_EXPONENT);
        assert_eq!(exp.map(|f| f.severity), want, "{e}");
        if let Some(f) = exp {
            assert_eq!(evidence(f), [("exponent", e.to_string().as_str())]);
        }
    }
}

#[test]
fn factoring_hits_and_reveal() {
    // (modulus, id, bits of the small and large factors, p, q)
    let cases = [
        (big(3 * 65537), SMALL_FACTOR, ["2", "17"], ["3", "10001"]),
        (
            big(65537 * 65537),
            PERFECT_SQUARE,
            ["17", "17"],
            ["10001", "10001"],
        ),
        (
            big(65537 * 65539),
            CLOSE_PRIMES,
            ["17", "17"],
            ["10001", "10003"],
        ),
    ];
    let reveal = Options {
        reveal_factors: true,
        ..Options::default()
    };
    for (n, id, [small, large], [p, q]) in cases {
        let hidden = check_key(&n, &[], &Options::default());
        assert_eq!(hidden.len(), 2, "{id}");
        let f = &hidden[1];
        assert_eq!((f.id, f.severity), (id, Severity::Critical));
        let mut want = vec![("factor_bits_large", large), ("factor_bits_small", small)];
        assert_eq!(evidence(f), want);

        want.extend([("p", p), ("q", q)]);
        assert_eq!(evidence(&check_key(&n, &[], &reveal)[1]), want);
    }
}

#[test]
fn prime_modulus() {
    let found = check_key(&(pow2(127) - 1u32), &[], &Options::default());
    let f = &found[1];
    assert_eq!((f.id, f.severity), (PRIME_MODULUS, Severity::Critical));
    assert!(f.evidence.is_empty());
}

#[test]
fn zero_and_one() {
    for n in [big(0), big(1)] {
        assert!(!check_key(&n, &[65537], &Options::default()).is_empty());
        assert_eq!(small_factor(&n), None);
        assert_eq!(perfect_square(&n), Some(n.clone()));
        assert_eq!(fermat(&n, 10), None);
        assert!(!is_probable_prime(&n));
    }
}

#[test]
fn fermat_limits() {
    let n = big(65537 * 65539);
    assert_eq!(fermat(&n, 0), None);
    assert_eq!(fermat(&big(8), 10), None);
    assert_eq!(fermat(&big(7), 10), None);
    assert_eq!(fermat(&n, 1), Some((big(65537), big(65539))));
}

#[test]
fn known_primes_and_pseudoprimes() {
    for bits in [127, 521] {
        assert!(is_probable_prime(&(pow2(bits) - 1u32)), "2^{bits}-1");
    }
    for n in [2047, 3277, 4033, 3_215_031_751, 561, 41041] {
        assert!(!is_probable_prime(&big(n)), "{n}");
    }
    // A square of a large prime, past trial division.
    let p = pow2(127) - 1u32;
    assert!(!is_probable_prime(&(&p * &p)));
}

#[test]
fn agrees_with_trial_division() {
    for n in 0..10_000u64 {
        let want = n > 1 && (2..n).take_while(|d| d * d <= n).all(|d| n % d != 0);
        assert_eq!(is_probable_prime(&big(n)), want, "{n}");
    }
}
