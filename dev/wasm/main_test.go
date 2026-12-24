package main

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fake stands for cargo and wasm-bindgen: each bindgen run writes the next module.
type fake struct {
	version string
	modules []string
	ran     []command
}

func (f *fake) run(_ context.Context, c command) ([]byte, error) {
	f.ran = append(f.ran, c)
	if c.name != "wasm-bindgen" {
		return nil, nil
	}
	if c.args[0] == "--version" {
		return []byte("wasm-bindgen " + f.version + "\n"), nil
	}
	dir := c.args[slices.Index(c.args, "--out-dir")+1]
	if len(f.modules) == 0 {
		return nil, errors.New("no module left")
	}
	module := f.modules[0]
	f.modules = f.modules[1:]
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	return nil, os.WriteFile(filepath.Join(dir, libName+"_bg.wasm"), []byte(module), 0o644)
}

func setup(t *testing.T, f *fake) (*builder, *strings.Builder) {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, manifest)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	toml := "[dependencies]\nwasm-bindgen = \"=1.2.3\"\n"
	if err := os.WriteFile(path, []byte(toml), 0o644); err != nil {
		t.Fatal(err)
	}
	out := &strings.Builder{}
	return &builder{
		root: root, home: "/home/someone", cargoHome: "/opt/cargo",
		targetDir: filepath.Join(root, "target"), run: f.run, out: out,
	}, out
}

func TestBuild(t *testing.T) {
	f := &fake{version: "1.2.3", modules: []string{"module"}}
	b, out := setup(t, f)
	if err := b.main(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	cargo := f.ran[1]
	if cargo.name != "cargo" || !slices.Contains(cargo.args, "--release") || !slices.Contains(cargo.args, "--locked") {
		t.Errorf("cargo command: %+v", cargo)
	}
	flags := "CARGO_ENCODED_RUSTFLAGS=--remap-path-prefix=/home/someone=/home\x1f"
	if !strings.HasPrefix(cargo.env[1], flags) {
		t.Errorf("environment: %q", cargo.env)
	}
	if _, err := os.Stat(filepath.Join(b.root, outDir, libName+"_bg.wasm")); err != nil {
		t.Error(err)
	}
	if !strings.Contains(out.String(), "raw     6 bytes") {
		t.Errorf("output: %s", out)
	}
}

func TestOtherVersionRefused(t *testing.T) {
	f := &fake{version: "1.2.30"}
	b, _ := setup(t, f)
	err := b.main(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "pins 1.2.3") {
		t.Fatalf("error: %v", err)
	}
	if len(f.ran) != 1 {
		t.Errorf("nothing must be built: %+v", f.ran)
	}
}

func TestCheck(t *testing.T) {
	f := &fake{version: "1.2.3", modules: []string{"same", "same"}}
	b, out := setup(t, f)
	if err := b.main(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	first, second := f.ran[1].env[0], f.ran[3].env[0]
	if first == second {
		t.Errorf("both builds used %s", first)
	}
	if _, err := os.Stat(strings.TrimPrefix(first, "CARGO_TARGET_DIR=")); !os.IsNotExist(err) {
		t.Errorf("temporary directory left: %v", err)
	}
	if !strings.Contains(out.String(), "same bytes") {
		t.Errorf("output: %s", out)
	}
}

func TestFailures(t *testing.T) {
	large := make([]byte, 2*maxGzipBytes) // random bytes do not compress
	if _, err := rand.Read(large); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		modules []string
		check   bool
		want    string
	}{
		{"builds differ", []string{"one", "two"}, true, "builds differ"},
		{"home in the bytes", []string{"x/home/someone/y"}, false, "local path"},
		{"over budget", []string{string(large)}, false, "over the budget"},
		{"bindgen fails", nil, false, "no module left"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, _ := setup(t, &fake{version: "1.2.3", modules: c.modules})
			err := b.main(context.Background(), c.check)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
		})
	}
}

// The real manifest must keep a pin that the tool can read.
func TestRealManifestIsPinned(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", manifest))
	if err != nil {
		t.Fatal(err)
	}
	if !pinLine.Match(data) {
		t.Fatalf("no pinned wasm-bindgen in %s", manifest)
	}
}
