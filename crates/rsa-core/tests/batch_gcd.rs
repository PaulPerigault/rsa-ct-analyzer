use num_bigint::BigUint;
use num_integer::Integer;
use proptest::prelude::*;
use rsa_core::{NonPositive, batch_gcd};

fn bigs(v: &[u64]) -> Vec<BigUint> {
    v.iter().map(|&x| BigUint::from(x)).collect()
}

#[test]
fn explicit_cases() {
    assert_eq!(batch_gcd(&[]), Ok(vec![]));
    assert_eq!(batch_gcd(&bigs(&[35])), Ok(bigs(&[1])));
    assert_eq!(batch_gcd(&bigs(&[35, 35, 11])), Ok(bigs(&[35, 35, 1])));
    assert_eq!(batch_gcd(&bigs(&[35, 0])), Err(NonPositive { index: 1 }));
}

proptest! {
    // Small values make shared factors frequent.
    #[test]
    fn equals_pairwise_definition(
        values in prop::collection::vec(prop_oneof![1u64..200, 1u64..=u64::MAX], 0..=12)
    ) {
        let n = bigs(&values);
        let want: Vec<BigUint> = (0..n.len())
            .map(|i| {
                let others = n.iter().enumerate().filter(|&(j, _)| j != i);
                n[i].gcd(&others.map(|(_, v)| v).product())
            })
            .collect();
        prop_assert_eq!(batch_gcd(&n), Ok(want));
    }
}
