package keys_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/PaulPerigault/rsa-ct-analyzer/internal/keys"
)

// FuzzParseBytes feeds arbitrary bytes to the key parser and to the stdin
// path of the loader. The seeds come from testdata/, so `task test` replays
// them and `task fuzz` mutates them for a bounded time.
func FuzzParseBytes(f *testing.F) {
	for _, dir := range []string{
		filepath.Join(testdata, "certs"),
		filepath.Join(testdata, "keys"),
	} {
		files, err := os.ReadDir(dir)
		if err != nil {
			f.Fatal(err)
		}
		for _, file := range files {
			if file.IsDir() {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, file.Name()))
			if err != nil {
				f.Fatal(err)
			}
			f.Add(data, file.Name())
		}
	}
	// Seeds for the degenerate shapes: empty input and a cut PEM block.
	f.Add([]byte(nil), "empty")
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n"), "truncated.pem")

	f.Fuzz(func(t *testing.T, data []byte, source string) {
		res := keys.ParseBytes(data, source)
		for _, k := range res.Keys {
			_ = k.Bits()
			_ = k.Fingerprint()
		}
		// The same bytes through the loader's stdin path.
		loaded := keys.Load([]string{keys.StdinName}, bytes.NewReader(data))
		for _, k := range loaded.Keys {
			_ = k.Bits()
		}
	})
}
