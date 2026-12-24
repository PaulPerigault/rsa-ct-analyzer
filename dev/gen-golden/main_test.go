package main

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The committed files are what the Go analysis finds today. The Rust crate
// reads the same files, so a difference fails on one side or the other.
func TestGoldenFilesAreUpToDate(t *testing.T) {
	data := filepath.Join("..", "..", "testdata")
	want, err := build(data)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range want {
		got, err := os.ReadFile(filepath.Join(data, "golden", name))
		if err != nil {
			t.Errorf("%v: run task data:golden", err)
			continue
		}
		if !bytes.Equal(got, content) {
			t.Errorf("%s is stale: run task data:golden, then change crates/rsa-core to match", name)
		}
	}
	committed, err := os.ReadDir(filepath.Join(data, "golden"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range committed {
		if want[f.Name()] == nil {
			t.Errorf("%s comes from no sample: delete it", f.Name())
		}
	}
}

// findingIDs reads the ID constants from the source, so that a new one cannot
// be forgotten here.
func findingIDs(t *testing.T) []string {
	t.Helper()
	file := filepath.Join("..", "..", "internal", "analyze", "report.go")
	tree, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	ast.Inspect(tree, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok || len(spec.Values) != 1 || !strings.HasPrefix(spec.Names[0].Name, "ID") {
			return true
		}
		if lit, ok := spec.Values[0].(*ast.BasicLit); ok {
			id, _ := strconv.Unquote(lit.Value)
			ids = append(ids, id)
		}
		return true
	})
	return ids
}

func TestEveryFindingIsCompared(t *testing.T) {
	files, err := build(filepath.Join("..", "..", "testdata"))
	if err != nil {
		t.Fatal(err)
	}
	var all []byte
	for _, content := range files {
		all = append(all, content...)
	}
	ids := findingIDs(t)
	if len(ids) < 11 {
		t.Fatalf("read %d finding IDs from the source, want at least 11", len(ids))
	}
	for _, id := range ids {
		found := bytes.Contains(all, []byte(`"id": "`+id+`"`))
		if excluded := slices.Contains(goOnly, id); found == excluded {
			t.Errorf("%s: in the golden files %v, in goOnly %v: add a case that finds it, or say why Rust does not", id, found, excluded)
		}
	}
}
