package analyze_test

import (
	"context"
	"fmt"
	"math/big"
	"math/rand"
	"testing"

	"github.com/PaulPerigault/rsa-ct-analyzer/internal/analyze"
	"github.com/PaulPerigault/rsa-ct-analyzer/internal/keys"
)

// benchmarkSizes are the key counts behind the scaling table in docs/perf.md,
// the same three as the batch GCD benchmark.
var benchmarkSizes = []int{1_000, 10_000, 100_000}

// BenchmarkScan is the full analysis: grouping, the per-modulus checks with the
// default options, batch GCD, report. The moduli are generated, so no file is
// read and the result carries no findings; the cost measured is the arithmetic.
//
// With the default 10 000 Fermat rounds, every modulus runs the full loop
// before giving up: the 100 000 case takes minutes on a laptop. Use
// -benchtime=1x when filling docs/perf.md.
func BenchmarkScan(b *testing.B) {
	ctx := context.Background()
	for _, n := range benchmarkSizes {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			ks := benchmarkKeys(b, n)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := analyze.Analyze(ctx, ks, 0, analyze.Defaults()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// benchmarkKeys returns n odd 2048-bit moduli as public keys from a fixed seed.
// They have no prime factor below 2^16, like a real modulus: otherwise the
// small factor check would answer first and skip the Fermat loop.
func benchmarkKeys(tb testing.TB, n int) []*keys.Key {
	tb.Helper()
	rnd := rand.New(rand.NewSource(42))
	top := new(big.Int).SetBit(new(big.Int), 2048, 1)
	few, all := primorial(53), primorial(1<<16)
	out := make([]*keys.Key, 0, n)
	for len(out) < n {
		m := new(big.Int).Rand(rnd, top)
		m.SetBit(m, 2047, 1) // exactly 2048 bits
		m.SetBit(m, 0, 1)
		if coprime(m, few) && coprime(m, all) {
			out = append(out, &keys.Key{N: m, E: 65537, Source: fmt.Sprintf("bench#%d", len(out)), Kind: keys.KindPublicKey})
		}
	}
	return out
}

// primorial is the product of the primes below or equal to limit.
func primorial(limit int64) *big.Int {
	p := big.NewInt(1)
	for i := int64(2); i <= limit; i++ {
		if q := big.NewInt(i); q.ProbablyPrime(0) {
			p.Mul(p, q)
		}
	}
	return p
}

func coprime(a, b *big.Int) bool {
	return new(big.Int).GCD(nil, nil, a, b).Cmp(big.NewInt(1)) == 0
}

func TestBenchmarkKeysReachEveryCheck(t *testing.T) {
	report, err := analyze.Analyze(context.Background(), benchmarkKeys(t, 20), 0, analyze.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range report.Keys {
		if len(k.Findings) != 0 {
			t.Errorf("findings = %v, want none", k.Findings)
		}
	}
}
