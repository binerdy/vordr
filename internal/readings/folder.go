package readings

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

const (
	// entriesAtOnce: how many entries of a folder are read in one go. A folder with millions of files is neither held in
	// memory nor read past the end of the time.
	entriesAtOnce = 1024
	// maxSubfolders the command on the host prints per folder.
	maxSubfolders = 10
)

// readFolder measures the files below spec.Path whose name matches spec.Files. It follows no link or junction, enters
// no other volume and opens no file.
func readFolder(ctx context.Context, h host, spec FolderSpec, now time.Time) LocalFolder {
	removable := spec.RemoveOld && spec.OlderThanDays > 0
	out := LocalFolder{Folder: Folder{ID: spec.ID, Name: spec.Name, Path: spec.Path, Files: spec.Files,
		Max: int64(spec.MaxMB) * mib, OlderThanDays: spec.OlderThanDays, State: StateUnknown,
		Removable: removable, Auto: removable && spec.AutoRemove},
		LargestSubfolders: []Subfolder{}}
	if out.Name == "" {
		out.Name = spec.ID
	}
	if ctx.Err() != nil {
		out.Reason = ReasonTimeout
		return out
	}
	if out.Reason = checkFolder(h, spec.Path); out.Reason != "" {
		return out
	}
	// A Root keeps the walk inside the folder also when somebody puts a link in place of a subfolder while it runs.
	root, err := os.OpenRoot(spec.Path)
	if err != nil {
		out.Reason = ReasonUnreadable
		return out
	}
	defer root.Close()
	w := &walk{ctx: ctx, root: root, path: spec.Path, pattern: foldName(spec.Files), mounts: h.mountsBelow(spec.Path),
		f: &out.Folder, sub: map[string]int64{}}
	if spec.OlderThanDays > 0 {
		w.oldBefore = now.AddDate(0, 0, -spec.OlderThanDays)
	}
	w.run()
	out.judge(w.incomplete)
	for name, size := range w.sub {
		out.LargestSubfolders = append(out.LargestSubfolders, Subfolder{Name: name, Size: size})
	}
	slices.SortFunc(out.LargestSubfolders, func(a, b Subfolder) int {
		if a.Size != b.Size {
			return int(min(max(b.Size-a.Size, -1), 1))
		}
		return strings.Compare(a.Name, b.Name)
	})
	out.LargestSubfolders = out.LargestSubfolders[:min(len(out.LargestSubfolders), maxSubfolders)]
	return out
}

// checkFolder looks at the path part by part before anything in it is read: each part is on a local file system (asked
// without touching it), exists, is a folder and no link. "" when the folder can be read.
func checkFolder(h host, dir string) Reason {
	for _, p := range pathParts(dir) {
		if !h.local(p) {
			return ReasonNotLocal
		}
		switch info, err := os.Lstat(p); {
		case errors.Is(err, fs.ErrNotExist):
			return ReasonMissing
		case err != nil:
			return ReasonUnreadable
		case info.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0: // Go calls a junction irregular
			return ReasonLink
		case !info.IsDir():
			return ReasonMissing
		}
	}
	return ""
}

// pathParts: every folder on the way to dir, the root first.
func pathParts(dir string) []string {
	parts := []string{dir}
	for {
		up := filepath.Dir(parts[0])
		if up == parts[0] {
			return parts
		}
		parts = append([]string{up}, parts...)
	}
}

type walk struct {
	ctx        context.Context
	root       *os.Root
	path       string
	pattern    string // as foldName gives it; "" takes every file
	mounts     map[string]bool
	oldBefore  time.Time // zero: no age named
	f          *Folder
	sub        map[string]int64
	incomplete Reason
	// old, when set, is handed each old file after it is counted, by its name relative to the root (RemoveOld).
	old func(name string, size int64)
}

// miss: a part was not read. The end of the time outweighs a folder that could not be read: it says that more is
// missing than a part somebody may not see.
func (w *walk) miss(why Reason) {
	if w.incomplete == "" || why == ReasonTimeout {
		w.incomplete = why
	}
}

// run takes one folder after the other from a list instead of calling itself: the depth of a tree is not bounded.
func (w *walk) run() {
	todo := []string{"."}
	for len(todo) > 0 {
		dir := todo[len(todo)-1]
		todo = append(todo[:len(todo)-1], w.dir(dir)...)
		if w.ctx.Err() != nil {
			w.miss(ReasonTimeout)
			return
		}
	}
}

// dir counts the files of one folder and returns its subfolders, all relative to the root.
func (w *walk) dir(rel string) (subfolders []string) {
	d, err := w.root.Open(rel)
	if err != nil {
		// A subfolder may be gone since its parent was read; that is no part that is missing.
		if rel == "." || !errors.Is(err, fs.ErrNotExist) {
			w.miss(ReasonUnreadable)
		}
		return nil
	}
	defer d.Close()
	for w.ctx.Err() == nil {
		entries, err := d.ReadDir(entriesAtOnce)
		for _, e := range entries {
			name := filepath.Join(rel, e.Name())
			if len(w.mounts) > 0 && w.mounts[filepath.Join(w.path, name)] {
				continue // another volume
			}
			switch {
			case e.IsDir():
				subfolders = append(subfolders, name)
			case e.Type().IsRegular():
				w.file(name, e)
			}
		}
		switch {
		case errors.Is(err, io.EOF):
			return subfolders
		case err != nil:
			w.miss(ReasonUnreadable)
			return subfolders
		}
	}
	return subfolders
}

func (w *walk) file(name string, e fs.DirEntry) {
	if w.pattern != "" {
		// check-config refused a pattern path.Match does not take.
		if match, _ := path.Match(w.pattern, foldName(e.Name())); !match {
			return
		}
	}
	info, err := e.Info()
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return // deleted since the folder was read, as a log that was rotated
	case err != nil:
		w.miss(ReasonUnreadable)
		return
	}
	size, at := info.Size(), info.ModTime()
	w.f.Size += size
	w.f.Count++
	if !w.oldBefore.IsZero() && at.Before(w.oldBefore) {
		w.f.OldSize += size
		w.f.OldCount++
		if w.old != nil {
			w.old(name, size)
		}
	}
	if w.f.Oldest == nil || at.Before(*w.f.Oldest) {
		t := at.UTC()
		w.f.Oldest = &t
	}
	top, _, nested := strings.Cut(name, string(filepath.Separator))
	if !nested {
		top = "."
	}
	w.sub[top] += size
}

// foldName: names compare without regard to case on Windows.
func foldName(name string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(name)
	}
	return name
}
