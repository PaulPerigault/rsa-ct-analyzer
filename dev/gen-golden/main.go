// Command gen-golden writes what the Go analysis finds on testdata/, one JSON
// per sample, for the Rust crate to reproduce (ADR 0004).
//
//	go run ./dev/gen-golden -data testdata
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/PaulPerigault/rsa-ct-analyzer/internal/analyze"
	"github.com/PaulPerigault/rsa-ct-analyzer/internal/keys"
	"github.com/PaulPerigault/rsa-ct-analyzer/pkg/batchgcd"
)

// goOnly lists the findings about a certificate or a source, which the Rust
// crate does not see. A test requires any other finding in the golden files.
var goOnly = []string{
	analyze.IDWeakSignature, analyze.IDExpired, analyze.IDPrivateKeyFile, analyze.IDDuplicateKey,
}

// golden is the expected result for one key. Hexadecimal keeps big numbers
// exact in JSON.
type golden struct {
	Name     string            `json:"name"`
	Modulus  string            `json:"modulus"`
	Exponent int               `json:"exponent"`
	Findings []analyze.Finding `json:"findings"`
}

// sharedGolden is one set of keys, each with its shared-prime finding or null.
type sharedGolden struct {
	Name string      `json:"name"`
	Keys []sharedKey `json:"keys"`
}

type sharedKey struct {
	Name        string           `json:"name"`
	Modulus     string           `json:"modulus"`
	Fingerprint string           `json:"fingerprint"`
	Finding     *analyze.Finding `json:"finding"`
}

type batchGolden struct {
	Moduli []string `json:"moduli"`
	GCDs   []string `json:"gcds"`
}

func main() {
	data := flag.String("data", "testdata", "directory that holds certs/ and keys/")
	flag.Parse()
	files, err := build(*data)
	if err != nil {
		log.Fatal(err)
	}
	dir := filepath.Join(*data, "golden")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Fatal(err)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
			log.Fatal(err)
		}
	}
}

// build returns every golden file by name.
func build(data string) (map[string][]byte, error) {
	files := map[string][]byte{}
	var distinct []*keys.Key
	for _, sample := range samples(data) {
		res := keys.Load([]string{sample}, nil)
		if len(res.Errors) > 0 {
			return nil, fmt.Errorf("%s: %v", sample, res.Errors)
		}
		if len(res.Keys) == 0 {
			continue // not an RSA key
		}
		k := res.Keys[0]
		if !slices.ContainsFunc(distinct, func(o *keys.Key) bool { return o.N.Cmp(k.N) == 0 }) {
			distinct = append(distinct, k)
		}
		name := strings.ReplaceAll(filepath.Base(sample), ".", "-")
		g, err := analyse(name, k.N, k.E)
		if err != nil {
			return nil, err
		}
		if files[name+".json"], err = encode([]golden{g}); err != nil {
			return nil, err
		}
	}
	var err error
	if files["numbers.json"], err = numbers(); err != nil {
		return nil, err
	}
	if files["shared-prime.json"], err = shared(distinct); err != nil {
		return nil, err
	}
	files["batch-gcd.json"], err = batch(distinct)
	return files, err
}

func samples(data string) []string {
	var out []string
	for _, dir := range []string{"certs", "keys"} {
		found, _ := filepath.Glob(filepath.Join(data, dir, "*.*"))
		out = append(out, found...)
	}
	return out
}

// analyse runs the public entry point on one key with fixed options. The
// factors are revealed so that they are compared too.
func analyse(name string, n *big.Int, e int) (golden, error) {
	opt := analyze.Defaults()
	opt.BatchGCD, opt.RevealFactors = false, true
	rep, err := analyze.Analyze(context.Background(), []*keys.Key{{N: n, E: e, Source: name}}, 0, opt)
	if err != nil {
		return golden{}, err
	}
	findings := slices.DeleteFunc(rep.Keys[0].Findings, func(f analyze.Finding) bool {
		return slices.Contains(goOnly, f.ID)
	})
	return golden{Name: name, Modulus: n.Text(16), Exponent: e, Findings: append([]analyze.Finding{}, findings...)}, nil
}

// powerOfTwo returns 2^exp + delta.
func powerOfTwo(exp uint, delta int64) *big.Int {
	n := new(big.Int).Lsh(big.NewInt(1), exp)
	return n.Add(n, big.NewInt(delta))
}

// numbers covers the branches that no sample file reaches: the limits of the
// size and exponent checks, a square, primes, and composites that pass
// Miller-Rabin in base 2 (2^67-1, 2^101-1 and 2^128+1, without a factor below
// 2^16), so only the Lucas half of the prime test refuses them.
func numbers() ([]byte, error) {
	p127, p521 := powerOfTwo(127, -1), powerOfTwo(521, -1)
	cases := []struct {
		name string
		n    *big.Int
		e    int
	}{
		{"one", big.NewInt(1), 1},
		{"tiny", big.NewInt(15), 2},
		{"prime-127", p127, 3},
		{"prime-521", p521, 17},
		{"square", new(big.Int).Mul(p127, p127), 65535},
		{"two-primes-far", new(big.Int).Mul(p127, p521), 65537},
		{"close-17-bit", big.NewInt(65537 * 65539), 65539},
		{"pseudoprime-67", powerOfTwo(67, -1), 65537},
		{"pseudoprime-101", powerOfTwo(101, -1), 65537},
		{"pseudoprime-129", powerOfTwo(128, 1), 65537},
		{"bits-1023", powerOfTwo(1022, 1), 65537},
		{"bits-1024", powerOfTwo(1023, 1), 65537},
		{"bits-2047", powerOfTwo(2046, 1), 65537},
		{"bits-2048", powerOfTwo(2047, 1), 65537},
	}
	out := make([]golden, 0, len(cases))
	for _, c := range cases {
		g, err := analyse(c.name, c.n, c.e)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return encode(out)
}

// shared covers all the samples, and a triangle where each key reuses both of
// its primes, so the batch GCD alone gives no proper factor.
func shared(samples []*keys.Key) ([]byte, error) {
	p, q, r := powerOfTwo(127, -1), powerOfTwo(521, -1), powerOfTwo(607, -1)
	product := func(name string, a, b *big.Int) *keys.Key {
		return &keys.Key{N: new(big.Int).Mul(a, b), E: 65537, Source: name}
	}
	sets := []struct {
		name string
		keys []*keys.Key
	}{
		{"samples", samples},
		{"triangle", []*keys.Key{product("pq", p, q), product("pr", p, r), product("qr", q, r)}},
	}
	var out []sharedGolden
	for _, set := range sets {
		found, err := sharedFindings(set.keys)
		if err != nil {
			return nil, err
		}
		g := sharedGolden{Name: set.name}
		for _, k := range set.keys {
			fp := k.Fingerprint()
			g.Keys = append(g.Keys, sharedKey{filepath.Base(k.Source), k.N.Text(16), fp, found[fp]})
		}
		out = append(out, g)
	}
	return encode(out)
}

// sharedFindings runs the public entry point on the whole set and returns the
// shared-prime findings by fingerprint.
func sharedFindings(set []*keys.Key) (map[string]*analyze.Finding, error) {
	opt := analyze.Defaults()
	opt.RevealFactors = true
	rep, err := analyze.Analyze(context.Background(), set, 0, opt)
	if err != nil {
		return nil, err
	}
	found := map[string]*analyze.Finding{}
	for _, k := range rep.Keys {
		for _, f := range k.Findings {
			if f.ID == analyze.IDSharedFactor {
				found[k.Fingerprint] = &f
			}
		}
	}
	return found, nil
}

func batch(distinct []*keys.Key) ([]byte, error) {
	moduli := make([]*big.Int, len(distinct))
	for i, k := range distinct {
		moduli[i] = k.N
	}
	gcds, err := batchgcd.Compute(context.Background(), moduli)
	if err != nil {
		return nil, err
	}
	var g batchGolden
	for i := range moduli {
		g.Moduli = append(g.Moduli, moduli[i].Text(16))
		g.GCDs = append(g.GCDs, gcds[i].Text(16))
	}
	return encode(g)
}

func encode(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err := enc.Encode(v)
	return b.Bytes(), err
}
