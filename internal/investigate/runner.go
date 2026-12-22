package investigate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/psewar/vordr/internal/protocol"
)

// RunPrefix starts the name of every folder a run creates in Output; pruning touches nothing else.
const RunPrefix = "investigate-"

var jobIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Runner runs investigate jobs with the tools Config names.
type Runner struct {
	Config *Config
	// StateDir: the agent's state_dir, which only it and the administrators can change. The webshell scan remembers
	// there what it has seen: in Output, somebody else's file could tell it to skip a shell.
	StateDir string
	// GOOS decides which kinds are possible and how traces are collected; empty means the running system.
	GOOS string
	Now  func() time.Time
	Log  *log.Logger

	freeSpace func(path string) (free int64, ok bool)
	maxRun    time.Duration
	copyTool  func(from, to string) error
}

// Run checks everything it can before it starts the tool, then runs it at low priority and reads what it wrote.
// The returned Result is meaningful with CodeOK; with any other code it carries what was known by then.
func (r *Runner) Run(ctx context.Context, jobID string, s Scope) (Result, protocol.Code) {
	res := Result{Kind: s.Kind}
	c := r.Config
	if !c.Allows(s.Kind) {
		return res, protocol.CodeRejectedNotAllowed
	}
	if !r.possible(s.Kind) {
		return res, protocol.CodeRejectedUnsupported
	}
	if !jobIDPattern.MatchString(jobID) || (s.Kind == KindEventLogs && (s.Hours < 1 || s.Hours > MaxHours)) {
		return res, protocol.CodeRejectedInvalidJob
	}
	if err := makeOutput(c.Output); err != nil {
		r.logf("investigate: output folder: %v", err)
		return res, protocol.CodeFailedTool
	}
	r.prune()
	free, ok := r.free(c.Output)
	if !ok || free < c.MinFreeMB<<20 {
		return res, protocol.CodePrecheckDiskSpace
	}
	tool := r.tool(s.Kind)
	if sum, ok := fileSHA256(tool.Path); !ok || sum != tool.SHA256 {
		return res, protocol.CodePrecheckHashMismatch
	}
	if s.Kind == KindTraces && r.goos() == "linux" {
		// The pin holds UAC's script, but the script runs the files beside it.
		if p := changeableByOthers(filepath.Dir(tool.Path)); p != "" {
			r.logf("investigate: %s can be changed by others than root, so the collector does not run", p)
			return res, protocol.CodePrecheckHashMismatch
		}
	}
	dir := filepath.Join(c.Output, RunPrefix+jobID)
	if _, err := os.Lstat(dir); err == nil {
		return res, protocol.CodeRejectedInvalidJob
	}
	if err := mkdirPrivate(dir); err != nil {
		r.logf("investigate: run folder: %v", err)
		return res, protocol.CodeFailedTool
	}
	res.Output, res.Tool, res.Started = cutPath(dir), tool.SHA256, r.now()

	limit := r.maxRun
	if limit == 0 {
		limit = time.Duration(c.MaxMinutes) * time.Minute
	}
	rctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var code protocol.Code
	switch s.Kind {
	case KindWebshells:
		code = r.webshells(rctx, dir, &res)
	case KindEventLogs:
		code = r.eventLogs(rctx, dir, s.Hours, &res)
	case KindTraces:
		code = r.traces(rctx, dir, &res)
	}
	res.Finished = r.now()
	return res, code
}

// makeOutput creates the output folder where it is missing. One that exists keeps its rights: an operator may have
// chosen a shared folder, and every run gets a private one below it.
func makeOutput(path string) error {
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return mkdirPrivate(path)
}

func (r *Runner) goos() string {
	if r.GOOS == "" {
		return runtime.GOOS
	}
	return r.GOOS
}

func (r *Runner) possible(k Kind) bool {
	switch k {
	case KindEventLogs:
		return r.goos() == "windows"
	case KindTraces:
		return r.goos() == "windows" || r.goos() == "linux"
	}
	return true
}

func (r *Runner) tool(k Kind) Tool {
	switch k {
	case KindWebshells:
		return r.Config.Webshells.YARA
	case KindEventLogs:
		return r.Config.EventLogs.Chainsaw
	}
	return r.Config.Traces.Collector
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) logf(format string, args ...any) {
	if r.Log != nil {
		r.Log.Printf(format, args...)
	}
}

func (r *Runner) free(path string) (int64, bool) {
	if r.freeSpace != nil {
		return r.freeSpace(path)
	}
	return freeSpace(path)
}

// prune removes the run folders older than KeepDays. Only real folders named with RunPrefix go; a link of that name
// is left alone so a run never deletes outside Output.
func (r *Runner) prune() {
	entries, err := os.ReadDir(r.Config.Output)
	if err != nil {
		r.logf("investigate: prune: %v", err)
		return
	}
	cutoff := r.now().Add(-time.Duration(r.Config.KeepDays) * 24 * time.Hour)
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), RunPrefix) {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.ModTime().Before(cutoff) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(r.Config.Output, e.Name())); err != nil {
			r.logf("investigate: prune %s: %v", e.Name(), err)
		}
	}
}

// fileSHA256: ok is false when path is not a regular file or cannot be read; a missing tool and a replaced one both
// end with precheck_hash_mismatch.
func fileSHA256(path string) (string, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", false
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

type ending int

const (
	endedOK ending = iota
	endedNonZero
	endedNotStarted
	endedTimeout
	endedAborted
	endedChanged
)

func (e ending) code() protocol.Code {
	switch e {
	case endedOK:
		return protocol.CodeOK
	case endedTimeout:
		return protocol.CodeTimeout
	case endedAborted:
		return protocol.CodeAborted
	case endedChanged:
		return protocol.CodePrecheckHashMismatch
	}
	return protocol.CodeFailedTool
}

// runCopy runs a tool that is one file: a copy in the run's private folder, checked there against its pin. Whoever can
// write where the tool is installed can then neither swap it between the check and the start nor put a library beside
// it. The copy goes after the run.
func (r *Runner) runCopy(ctx context.Context, dir string, stdout io.Writer, tool Tool, args ...string) ending {
	path := filepath.Join(dir, filepath.Base(tool.Path))
	defer r.removeCopy(path)
	copyTool := r.copyTool
	if copyTool == nil {
		copyTool = copyProgram
	}
	if err := copyTool(tool.Path, path); err != nil {
		r.logf("investigate: copy of %s: %v", tool.Path, err)
		return endedNotStarted
	}
	if sum, ok := fileSHA256(path); !ok || sum != tool.SHA256 {
		r.logf("investigate: %s changed after it was checked", tool.Path)
		return endedChanged
	}
	return r.execute(ctx, dir, dir, stdout, path, args...)
}

// copyProgram holds ForkLock while the copy is open for writing: a process the agent starts meanwhile would inherit
// the file, and Linux does not run a program someone has open for writing.
func copyProgram(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// removeCopy tries for a moment: Windows holds a program's file until its last process is gone. One that stays goes
// with its folder after KeepDays.
func (r *Runner) removeCopy(path string) {
	var err error
	for range 20 {
		if err = os.Remove(path); err == nil || errors.Is(err, fs.ErrNotExist) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	r.logf("investigate: the tool's copy stays: %v", err)
}

// execute runs a tool at low priority within ctx; stdout goes to stdout, or with stderr to the run's tool.log.
func (r *Runner) execute(ctx context.Context, runDir, workDir string, stdout io.Writer, name string, args ...string) ending {
	logf, err := os.OpenFile(filepath.Join(runDir, "tool.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		r.logf("investigate: tool log: %v", err)
		return endedNotStarted
	}
	defer logf.Close()
	if stdout == nil {
		stdout = logf
	}
	name, args = lowPriorityCommand(name, args)
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = workDir, stdout, logf
	p, err := startLowPriority(cmd, r.Config.CPUPercent)
	if err != nil {
		r.logf("investigate: start %s: %v", filepath.Base(name), err)
		return endedNotStarted
	}
	defer p.release()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err = <-done:
	case <-ctx.Done():
		p.stop()
		<-done
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return endedTimeout
		}
		return endedAborted
	}
	if err != nil {
		r.logf("investigate: %s: %v", filepath.Base(name), err)
		return endedNonZero
	}
	return endedOK
}

// cut shortens s to at most n bytes without splitting a character.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func cutText(s string) string { return cut(s, MaxTextLen) }
func cutPath(s string) string { return cut(s, MaxPathLen) }

// newestFile is the newest regular file directly in dir that keep accepts; ok is false when there is none.
func newestFile(dir string, keep func(name string) bool) (string, fs.FileInfo, bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", nil, false
	}
	var best fs.FileInfo
	for _, e := range entries {
		if !e.Type().IsRegular() || !keep(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if best == nil || info.ModTime().After(best.ModTime()) ||
			(info.ModTime().Equal(best.ModTime()) && info.Name() > best.Name()) {
			best = info
		}
	}
	if best == nil {
		return "", nil, false
	}
	return filepath.Join(dir, best.Name()), best, true
}
