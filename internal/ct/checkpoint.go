package ct

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Checkpoint is the state needed to continue an interrupted crawl.
type Checkpoint struct {
	LogURL      string `json:"log_url"`
	Next        int64  `json:"next_index"` // first index not yet in the output
	End         int64  `json:"end_index"`  // exclusive
	Output      string `json:"output"`
	OutputBytes int64  `json:"output_bytes"` // output size matching Next
	// OutputSHA256 is the hex digest of the first OutputBytes of the output.
	OutputSHA256 string `json:"output_sha256"`
}

// LoadCheckpoint reads a checkpoint. A missing file returns nil and no error.
func LoadCheckpoint(path string) (*Checkpoint, error) {
	data, err := os.ReadFile(path) //nolint:gosec // user-chosen checkpoint path
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read checkpoint: %w", err)
	}
	var cp Checkpoint
	if err := json.Unmarshal(data, &cp); err != nil {
		return nil, fmt.Errorf("decode checkpoint %s: %w", path, err)
	}
	if cp.Next < 0 || cp.End < cp.Next || cp.OutputBytes < 0 {
		return nil, fmt.Errorf("invalid checkpoint %s: index or size out of range", path)
	}
	return &cp, nil
}

// Save replaces the file atomically: an interruption leaves the old or the new
// checkpoint, never a partial one.
func (cp Checkpoint) Save(path string) (err error) {
	data, err := json.Marshal(cp)
	if err != nil {
		return fmt.Errorf("encode checkpoint: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("save checkpoint: %w", err)
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	_, werr := tmp.Write(data)
	if err := errors.Join(werr, tmp.Sync(), tmp.Close()); err != nil {
		return fmt.Errorf("save checkpoint: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("save checkpoint: %w", err)
	}
	return nil
}
