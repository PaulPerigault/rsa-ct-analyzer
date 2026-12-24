package cli_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PaulPerigault/rsa-ct-analyzer/internal/cli"
)

// flakyReplay serves the entries recorded in testdata/ct by index. While broken
// is true, get-entries calls above index 0 answer HTTP 500. A non-zero value in
// lag replaces the recorded tree size.
func flakyReplay(t *testing.T, broken *atomic.Bool, lag ...*atomic.Int64) *httptest.Server {
	t.Helper()
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "ct", name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	sth := read("get-sth.json")
	var doc struct {
		Entries []json.RawMessage `json:"entries"`
	}
	if err := json.Unmarshal(read("get-entries.json"), &doc); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/ct/v1/get-sth", func(w http.ResponseWriter, _ *http.Request) {
		if len(lag) > 0 && lag[0].Load() > 0 {
			_ = json.NewEncoder(w).Encode(map[string]any{"tree_size": lag[0].Load()})
			return
		}
		_, _ = w.Write(sth)
	})
	mux.HandleFunc("/ct/v1/get-entries", func(w http.ResponseWriter, r *http.Request) {
		start, _ := strconv.Atoi(r.URL.Query().Get("start"))
		end, _ := strconv.Atoi(r.URL.Query().Get("end"))
		if broken.Load() && start > 0 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"entries": doc.Entries[start:min(end+1, len(doc.Entries))]})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func crawlArgs(url, out string, extra ...string) []string {
	return append([]string{"crawl", "--log-url", url, "--start", "0", "--count", "4",
		"--batch-size", "2", "--rate-limit", "0", "--retries", "0", "-o", out}, extra...)
}

func TestCrawlResumeAfterFailure(t *testing.T) {
	var broken atomic.Bool
	srv := flakyReplay(t, &broken)
	dir := t.TempDir()
	want, out, ckpt := filepath.Join(dir, "want.pem"), filepath.Join(dir, "out.pem"), filepath.Join(dir, "ckpt.json")

	if _, stderr, code := execute(t, "", crawlArgs(srv.URL, want)...); code != cli.ExitOK {
		t.Fatalf("reference crawl: %s", stderr)
	}
	broken.Store(true)
	if _, _, code := execute(t, "", crawlArgs(srv.URL, out, "--resume", ckpt)...); code != cli.ExitError {
		t.Fatal("the second page fails: the crawl must stop with an error")
	}
	if got := readFile(t, ckpt); !strings.Contains(got, `"next_index":2`) {
		t.Fatalf("checkpoint: %s", got)
	}
	// A kill between a write and the next checkpoint leaves extra bytes.
	partial := readFile(t, out) + "-----BEGIN CERTIFICATE-----\nMIIB\n"
	if err := os.WriteFile(out, []byte(partial), 0o600); err != nil {
		t.Fatal(err)
	}

	broken.Store(false)
	_, stderr, code := execute(t, "", crawlArgs(srv.URL, out, "--resume", ckpt)...)
	if code != cli.ExitOK || !strings.Contains(stderr, "resuming at index 2") {
		t.Fatalf("resume: code %d, stderr:\n%s", code, stderr)
	}
	if readFile(t, out) != readFile(t, want) {
		t.Error("resumed output differs from an uninterrupted crawl")
	}

	_, stderr, code = execute(t, "", crawlArgs(srv.URL, out, "--resume", ckpt)...)
	if code != cli.ExitOK || !strings.Contains(stderr, "nothing to read") || readFile(t, out) != readFile(t, want) {
		t.Errorf("complete checkpoint: code %d, stderr:\n%s", code, stderr)
	}
}

func TestCrawlResumeLaggingTreeIsIncomplete(t *testing.T) {
	var broken atomic.Bool
	var lag atomic.Int64
	srv := flakyReplay(t, &broken, &lag)
	dir := t.TempDir()
	want, out, ckpt := filepath.Join(dir, "want.pem"), filepath.Join(dir, "out.pem"), filepath.Join(dir, "ckpt.json")

	if _, stderr, code := execute(t, "", crawlArgs(srv.URL, want)...); code != cli.ExitOK {
		t.Fatalf("reference crawl: %s", stderr)
	}
	broken.Store(true)
	execute(t, "", crawlArgs(srv.URL, out, "--resume", ckpt)...)
	broken.Store(false)
	lag.Store(3)
	_, stderr, code := execute(t, "", crawlArgs(srv.URL, out, "--resume", ckpt)...)
	if code != cli.ExitError || !strings.Contains(stderr, "crawl incomplete: next index 3, end 4") {
		t.Fatalf("lagging tree: code %d, stderr:\n%s", code, stderr)
	}
	lag.Store(0)
	if _, stderr, code := execute(t, "", crawlArgs(srv.URL, out, "--resume", ckpt)...); code != cli.ExitOK {
		t.Fatalf("caught up: %s", stderr)
	}
	if readFile(t, out) != readFile(t, want) {
		t.Error("output differs from an uninterrupted crawl")
	}
}

func TestCrawlResumeRefusals(t *testing.T) {
	var broken atomic.Bool
	srv := flakyReplay(t, &broken)
	dir := t.TempDir()
	out, ckpt := filepath.Join(dir, "out.pem"), filepath.Join(dir, "ckpt.json")
	if _, stderr, code := execute(t, "", crawlArgs(srv.URL, out, "--resume", ckpt)...); code != cli.ExitOK {
		t.Fatalf("first run: %s", stderr)
	}
	before := readFile(t, out)
	garbage := filepath.Join(dir, "garbage.json")
	negative := filepath.Join(dir, "negative.json")
	for path, content := range map[string]string{garbage: "nope", negative: `{"next_index":-1}`} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cases := map[string][]string{
		"stdout":                  crawlArgs(srv.URL, "-", "--resume", ckpt),
		"same file":               crawlArgs(srv.URL, out, "--resume", out),
		"other log":               crawlArgs(srv.URL+"/other", out, "--resume", ckpt),
		"other output":            crawlArgs(srv.URL, filepath.Join(dir, "b.pem"), "--resume", ckpt),
		"output without state":    crawlArgs(srv.URL, out, "--resume", filepath.Join(dir, "new.json")),
		"unreadable checkpoint":   crawlArgs(srv.URL, out, "--resume", garbage),
		"inconsistent checkpoint": crawlArgs(srv.URL, out, "--resume", negative),
	}
	for name, args := range cases {
		if _, _, code := execute(t, "", args...); code != cli.ExitError {
			t.Errorf("%s: exit %d, want %d", name, code, cli.ExitError)
		}
		if readFile(t, out) != before {
			t.Fatalf("%s: the output was modified", name)
		}
	}
	rewritten := strings.Repeat("x", len(before)+10)
	if err := os.WriteFile(out, []byte(rewritten), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, code := execute(t, "", crawlArgs(srv.URL, out, "--resume", ckpt)...); code != cli.ExitError {
		t.Error("a rewritten, longer output must be refused")
	}
	if readFile(t, out) != rewritten {
		t.Error("a refused output must not be modified")
	}
	if err := os.Truncate(out, 10); err != nil {
		t.Fatal(err)
	}
	if _, _, code := execute(t, "", crawlArgs(srv.URL, out, "--resume", ckpt)...); code != cli.ExitError {
		t.Error("a shortened output must be refused")
	}
}
