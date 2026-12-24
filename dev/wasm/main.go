// Command wasm builds the WebAssembly module of the web playground into web/wasm
// and fails when it is over its size budget. Run from the repository root.
//
//	go run ./dev/wasm          # task wasm:build
//	go run ./dev/wasm -check   # task wasm:check: two builds must give the same bytes
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	// maxGzipBytes is about 15 % above the measure written in docs/perf.md.
	maxGzipBytes = 56_300

	crate    = "rsa-core-wasm"
	manifest = "crates/rsa-core-wasm/Cargo.toml"
	target   = "wasm32-unknown-unknown"
	outDir   = "web/wasm"
	// Cargo writes <name>.wasm, wasm-bindgen turns it into <name>_bg.wasm.
	libName = "rsa_core_wasm"
)

var pinLine = regexp.MustCompile(`(?m)^wasm-bindgen\s*=\s*"=([^"]+)"`)

// command is one external program to run.
type command struct {
	name string
	args []string
	env  []string // added to the environment of this process
}

// runner runs a command and returns its standard output.
type runner func(context.Context, command) ([]byte, error)

type builder struct {
	root      string // repository, absolute
	home      string
	cargoHome string
	targetDir string // Cargo target directory of a plain build
	run       runner
	out       io.Writer
}

func main() {
	check := flag.Bool("check", false, "build twice in temporary directories and compare")
	flag.Parse()
	b, err := newBuilder()
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err = b.main(ctx, *check)
	stop()
	if err != nil {
		log.Fatal(err)
	}
}

func newBuilder() (*builder, error) {
	root, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	b := &builder{root: root, home: home, run: execute, out: os.Stdout}
	b.cargoHome = envOr("CARGO_HOME", filepath.Join(home, ".cargo"))
	b.targetDir = envOr("CARGO_TARGET_DIR", filepath.Join(root, "target"))
	return b, nil
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func execute(ctx context.Context, c command) ([]byte, error) {
	cmd := exec.CommandContext(ctx, c.name, c.args...)
	cmd.Env = append(os.Environ(), c.env...)
	cmd.Stderr = os.Stderr
	return cmd.Output()
}

func (b *builder) main(ctx context.Context, check bool) error {
	if err := b.checkVersion(ctx); err != nil {
		return err
	}
	var wasm []byte
	var err error
	if check {
		wasm, err = b.buildTwice(ctx)
	} else {
		wasm, err = b.build(ctx, b.targetDir, filepath.Join(b.root, outDir))
	}
	if err != nil {
		return err
	}
	return b.report(wasm)
}

// checkVersion refuses a wasm-bindgen CLI other than the one the crate pins:
// the CLI and the library must speak the same format.
func (b *builder) checkVersion(ctx context.Context) error {
	data, err := os.ReadFile(filepath.Join(b.root, manifest))
	if err != nil {
		return fmt.Errorf("read the pinned version: %w", err)
	}
	m := pinLine.FindSubmatch(data)
	if m == nil {
		return fmt.Errorf(`no wasm-bindgen = "=x.y.z" line in %s`, manifest)
	}
	pinned := string(m[1])
	install := "cargo install --locked wasm-bindgen-cli@" + pinned
	out, err := b.run(ctx, command{name: "wasm-bindgen", args: []string{"--version"}})
	if err != nil {
		return fmt.Errorf("wasm-bindgen --version (install it with `%s`): %w", install, err)
	}
	if got := strings.TrimSpace(string(out)); got != "wasm-bindgen "+pinned {
		return fmt.Errorf("found %q, %s pins %s: run `%s`", got, manifest, pinned, install)
	}
	return nil
}

// build compiles the crate in targetDir, generates the bindings in dir and
// returns the final module.
func (b *builder) build(ctx context.Context, targetDir, dir string) ([]byte, error) {
	cargo := command{
		name: "cargo",
		args: []string{"build", "--package", crate, "--target", target, "--release", "--locked"},
		env:  []string{"CARGO_TARGET_DIR=" + targetDir, "CARGO_ENCODED_RUSTFLAGS=" + b.rustflags()},
	}
	if _, err := b.run(ctx, cargo); err != nil {
		return nil, fmt.Errorf("cargo build: %w", err)
	}
	input := filepath.Join(targetDir, target, "release", libName+".wasm")
	bindgen := command{name: "wasm-bindgen", args: []string{
		"--target", "web", "--remove-name-section", "--remove-producers-section", "--out-dir", dir, input,
	}}
	if _, err := b.run(ctx, bindgen); err != nil {
		return nil, fmt.Errorf("wasm-bindgen: %w", err)
	}
	return os.ReadFile(filepath.Join(dir, libName+"_bg.wasm"))
}

// rustflags keeps the paths of this machine out of the module. When two
// prefixes match, rustc applies the last one.
func (b *builder) rustflags() string {
	flags := []string{
		"--remap-path-prefix=" + b.home + "=/home",
		"--remap-path-prefix=" + b.cargoHome + "=/cargo",
		"--remap-path-prefix=" + b.root + "=/src",
	}
	return strings.Join(flags, "\x1f")
}

// buildTwice builds from scratch in two target directories and compares.
func (b *builder) buildTwice(ctx context.Context) (wasm []byte, err error) {
	tmp, err := os.MkdirTemp("", "rsa-wasm-")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(tmp)) }()
	var built [2][]byte
	for i := range built {
		dir := filepath.Join(tmp, fmt.Sprint(i))
		targetDir := filepath.Join(dir, "target")
		if built[i], err = b.build(ctx, targetDir, filepath.Join(dir, "out")); err != nil {
			return nil, err
		}
		// Frees the disk before the next build.
		if err := os.RemoveAll(targetDir); err != nil {
			return nil, err
		}
	}
	if !bytes.Equal(built[0], built[1]) {
		return nil, fmt.Errorf("the two builds differ: %x and %x", sha256.Sum256(built[0]), sha256.Sum256(built[1]))
	}
	fmt.Fprintln(b.out, "two builds give the same bytes")
	return built[0], nil
}

// report prints the digest and sizes, then applies the path and budget checks.
func (b *builder) report(wasm []byte) error {
	size, err := gzipSize(wasm)
	if err != nil {
		return err
	}
	fmt.Fprintf(b.out, "sha256  %x\nraw     %d bytes\ngzip -9 %d bytes (budget %d)\n",
		sha256.Sum256(wasm), len(wasm), size, maxGzipBytes)
	for _, path := range []string{b.home, b.cargoHome, b.root} {
		if bytes.Contains(wasm, []byte(path)) {
			return fmt.Errorf("the module contains the local path %s", path)
		}
	}
	if size > maxGzipBytes {
		return fmt.Errorf("gzip size %d is over the budget of %d bytes (docs/perf.md)", size, maxGzipBytes)
	}
	return nil
}

func gzipSize(data []byte) (int, error) {
	var buf bytes.Buffer
	w, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return 0, err
	}
	if _, err := w.Write(data); err != nil {
		return 0, err
	}
	if err := w.Close(); err != nil {
		return 0, err
	}
	return buf.Len(), nil
}
