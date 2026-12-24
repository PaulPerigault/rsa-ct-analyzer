package batchgcd_test

import (
	"context"
	"fmt"
	"math/big"
	"math/rand"
	"testing"

	"github.com/PaulPerigault/rsa-ct-analyzer/pkg/batchgcd"
)

// benchmarkSizes are the moduli counts behind the scaling table in docs/perf.md.
var benchmarkSizes = []int{1_000, 10_000, 100_000}

// BenchmarkBatchGCD times one Compute call per size. The seed is fixed so every
// machine benchmarks the same numbers.
func BenchmarkBatchGCD(b *testing.B) {
	ctx := context.Background()
	for _, n := range benchmarkSizes {
		moduli := benchmarkModuli(b, n)
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := batchgcd.Compute(ctx, moduli); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// benchmarkModuli returns n distinct odd 2048-bit integers from a fixed seed.
// They are not products of two primes: the benchmark measures the product and
// remainder trees, not the arithmetic of valid keys.
func benchmarkModuli(tb testing.TB, n int) []*big.Int {
	tb.Helper()
	rnd := rand.New(rand.NewSource(42))
	top := new(big.Int).SetBit(new(big.Int), 2048, 1)
	out := make([]*big.Int, n)
	for i := range out {
		m := new(big.Int).Rand(rnd, top)
		m.SetBit(m, 2047, 1) // exactly 2048 bits
		m.SetBit(m, 0, 1)    // odd, like a real modulus
		out[i] = m
	}
	return out
}
