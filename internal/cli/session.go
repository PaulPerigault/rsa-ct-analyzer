package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/PaulPerigault/rsa-ct-analyzer/internal/ct"
)

// session is the destination of a crawl and, with --resume, its checkpoint.
type session struct {
	w     *bufio.Writer
	file  *os.File // nil when writing to stdout
	path  string   // checkpoint file, empty without --resume
	state ct.Checkpoint
	found bool // the checkpoint file already existed
}

func openSession(f crawlFlags, stdout io.Writer) (*session, error) {
	if f.resume != "" {
		return resumeSession(f)
	}
	if f.out == "-" {
		return &session{w: bufio.NewWriter(stdout)}, nil
	}
	file, err := os.OpenFile(f.out, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // user-chosen output path
	if err != nil {
		return nil, err
	}
	return &session{w: bufio.NewWriter(file), file: file}, nil
}

func resumeSession(f crawlFlags) (*session, error) {
	if f.out == "-" {
		return nil, errors.New("--resume needs --out <file>: stdout cannot be appended safely")
	}
	out, err := filepath.Abs(f.out)
	if err != nil {
		return nil, err
	}
	if ckpt, err := filepath.Abs(f.resume); err != nil || ckpt == out {
		return nil, errors.Join(err, errors.New("--resume and --out must be different files"))
	}
	s := &session{path: f.resume, state: ct.Checkpoint{LogURL: strings.TrimRight(f.logURL, "/"), Output: out}}
	saved, err := ct.LoadCheckpoint(f.resume)
	if err != nil {
		return nil, err
	}
	if saved != nil {
		if saved.LogURL != s.state.LogURL || saved.Output != out {
			return nil, fmt.Errorf("checkpoint %s is for log %s and output %s", f.resume, saved.LogURL, saved.Output)
		}
		s.state, s.found = *saved, true
	}
	if err := s.openAppend(); err != nil {
		return nil, err
	}
	return s, nil
}

// openAppend opens the output and drops what was written after the last
// checkpoint, so that no entry appears twice.
func (s *session) openAppend() (err error) {
	file, err := os.OpenFile(s.state.Output, os.O_WRONLY|os.O_CREATE, 0o600) //nolint:gosec // user-chosen output path
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, file.Close())
		}
	}()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	switch {
	case !s.found && info.Size() > 0:
		return fmt.Errorf("%s is not empty and checkpoint %s does not exist: choose another --out", s.state.Output, s.path)
	case info.Size() < s.state.OutputBytes:
		return fmt.Errorf("%s is shorter than recorded in %s: it was modified", s.state.Output, s.path)
	}
	if err := file.Truncate(s.state.OutputBytes); err != nil {
		return err
	}
	if _, err := file.Seek(s.state.OutputBytes, io.SeekStart); err != nil {
		return err
	}
	s.file, s.w = file, bufio.NewWriter(file)
	return nil
}

// apply plugs the checkpoint into opt. done means the saved range is complete.
func (s *session) apply(opt *ct.CrawlOptions, log io.Writer) (done bool) {
	if s.path == "" {
		return false
	}
	opt.Checkpoint = s.save
	if !s.found {
		return false
	}
	if s.state.Next >= s.state.End {
		fmt.Fprintf(log, "crawl: %s is complete (end index %d), nothing to read\n", s.path, s.state.End)
		return true
	}
	fmt.Fprintf(log, "crawl: resuming at index %d, end %d (from %s)\n", s.state.Next, s.state.End, s.path)
	opt.Start, opt.Count = s.state.Next, s.state.End-s.state.Next
	return false
}

// save makes the output durable before recording that it holds the entries below next.
func (s *session) save(next, end int64) error {
	if err := s.w.Flush(); err != nil {
		return err
	}
	if err := s.file.Sync(); err != nil {
		return err
	}
	size, err := s.file.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	// A log may report a smaller tree than on the first run: keep the saved end.
	if !s.found {
		s.state.End = end
	}
	s.state.Next, s.state.OutputBytes = next, size
	return s.state.Save(s.path)
}

func (s *session) close() error {
	if s.file == nil {
		return nil
	}
	return s.file.Close()
}
