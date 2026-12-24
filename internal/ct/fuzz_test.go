package ct_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/PaulPerigault/rsa-ct-analyzer/internal/ct"
)

// FuzzParseEntry feeds arbitrary base64 text to the RFC 6962 leaf parser.
// The seeds are the entries recorded in testdata/ct/get-entries.json, so
// `task test` replays them and `task fuzz` mutates them for a bounded time.
func FuzzParseEntry(f *testing.F) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "ct", "get-entries.json"))
	if err != nil {
		f.Fatal(err)
	}
	var doc struct {
		Entries []ct.RawEntry `json:"entries"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		f.Fatal(err)
	}
	if len(doc.Entries) == 0 {
		f.Fatal("recorded entries hold no seed")
	}
	for _, e := range doc.Entries {
		f.Add(e.LeafInput, e.ExtraData)
	}
	// A 12-byte all-zero leaf header: valid base64, minimal structure.
	f.Add("AAAAAAAAAAAAAAAA", "")

	f.Fuzz(func(t *testing.T, leafInput, extraData string) {
		_, _, _ = ct.ParseEntry(ct.RawEntry{LeafInput: leafInput, ExtraData: extraData})
	})
}
