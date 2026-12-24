package report_test

import (
	"bytes"
	"context"
	"encoding/json"
	"math/big"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/PaulPerigault/rsa-ct-analyzer/internal/analyze"
	"github.com/PaulPerigault/rsa-ct-analyzer/internal/keys"
	"github.com/PaulPerigault/rsa-ct-analyzer/internal/report"
)

func decode(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	return v
}

func jsonReport(t *testing.T, rep *analyze.Report, floor analyze.Severity) map[string]any {
	t.Helper()
	var buf bytes.Buffer
	if err := report.Write(&buf, rep, report.JSON, floor); err != nil {
		t.Fatal(err)
	}
	return decode(t, buf.Bytes())
}

func TestReportsMatchSchema(t *testing.T) {
	schema := decode(t, []byte(report.Schema()))
	// The keys directory has no finding above info: keys is null at the critical floor.
	for _, dir := range []string{"certs", "keys", ""} {
		loaded := keys.Load([]string{filepath.Join("..", "..", "testdata", dir)}, nil)
		if len(loaded.Keys) == 0 {
			t.Fatalf("no key loaded from testdata/%s", dir)
		}
		for _, reveal := range []bool{false, true} {
			opt := analyze.Defaults()
			opt.RevealFactors = reveal
			rep, err := analyze.Analyze(context.Background(), loaded.Keys, loaded.Skipped, opt)
			if err != nil {
				t.Fatal(err)
			}
			for _, floor := range []analyze.Severity{analyze.Info, analyze.Critical} {
				for _, e := range validate(schema, jsonReport(t, rep, floor)) {
					t.Errorf("testdata/%s, reveal=%v, floor=%s: %s", dir, reveal, floor, e)
				}
			}
		}
	}
}

// testdata has no private key, perfect square or prime modulus.
func TestValuesAbsentFromTestdataMatchSchema(t *testing.T) {
	prime := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 521), big.NewInt(1)) // Mersenne prime
	list := []*keys.Key{
		{N: prime, E: 65537, Source: "prime", Kind: keys.KindPublicKey},
		{N: new(big.Int).Mul(prime, prime), E: 65537, Source: "square", Kind: keys.KindPrivateKey},
	}
	rep, err := analyze.Analyze(context.Background(), list, 0, analyze.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, k := range rep.Keys {
		for _, f := range k.Findings {
			ids = append(ids, f.ID)
		}
	}
	for _, want := range []string{analyze.IDPrimeModulus, analyze.IDPerfectSquare, analyze.IDPrivateKeyFile} {
		if !slices.Contains(ids, want) {
			t.Errorf("no %s finding in %v: this test no longer covers it", want, ids)
		}
	}
	for _, e := range validate(decode(t, []byte(report.Schema())), jsonReport(t, rep, analyze.Info)) {
		t.Error(e)
	}
}

func TestSchemaRejectsDrift(t *testing.T) {
	schema := decode(t, []byte(report.Schema()))
	for name, mutate := range map[string]func(map[string]any){
		"new field":     func(r map[string]any) { r["extra"] = 1.0 },
		"missing field": func(r map[string]any) { delete(r, "summary") },
		"wrong type":    func(r map[string]any) { r["tool"] = 1.0 },
		"other version": func(r map[string]any) { r["schema_version"] = float64(report.SchemaVersion + 1) },
		"bad date":      func(r map[string]any) { r["generated_at"] = "yesterday" },
		"nested field":  func(r map[string]any) { r["keys"].([]any)[0].(map[string]any)["extra"] = 1.0 },
	} {
		doc := jsonReport(t, sampleReport(t), analyze.Info)
		mutate(doc)
		if len(validate(schema, doc)) == 0 {
			t.Errorf("%s: accepted by the schema", name)
		}
	}
	if len(validate(map[string]any{"maxLength": 1.0}, "a")) == 0 {
		t.Error("the validator must refuse a keyword it does not support")
	}
}

// Optional fields that testdata never fills are still compared with the schema.
func TestSchemaDeclaresEveryField(t *testing.T) {
	schema := decode(t, []byte(report.Schema()))
	defs := schema["$defs"].(map[string]any)
	for name, typ := range map[string]reflect.Type{
		"":        reflect.TypeFor[analyze.Report](),
		"summary": reflect.TypeFor[analyze.Summary](),
		"key":     reflect.TypeFor[analyze.KeyReport](),
		"source":  reflect.TypeFor[analyze.Source](),
		"finding": reflect.TypeFor[analyze.Finding](),
	} {
		var fields, required []string
		node := schema
		if name == "" {
			fields, required = []string{"schema_version"}, []string{"schema_version"}
		} else {
			node = defs[name].(map[string]any)
		}
		for i := range typ.NumField() {
			field, opts, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
			fields = append(fields, field)
			if opts != "omitempty" {
				required = append(required, field)
			}
		}
		var declared, mandatory []string
		for k := range node["properties"].(map[string]any) {
			declared = append(declared, k)
		}
		for _, k := range node["required"].([]any) {
			mandatory = append(mandatory, k.(string))
		}
		for _, s := range [][]string{fields, required, declared, mandatory} {
			slices.Sort(s)
		}
		if !slices.Equal(fields, declared) || !slices.Equal(required, mandatory) {
			t.Errorf("%s: struct has %v (required %v), schema has %v (required %v)",
				typ.Name(), fields, required, declared, mandatory)
		}
	}
}
