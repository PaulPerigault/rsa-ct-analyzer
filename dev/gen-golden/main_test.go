package main

import (
	"bytes"
	"os"
	"path/filepath"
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
