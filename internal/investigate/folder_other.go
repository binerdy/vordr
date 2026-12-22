//go:build !windows

package investigate

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// mkdirPrivate creates a folder only the agent's account can open: what a tool collects is not for every user of the
// host.
func mkdirPrivate(path string) error { return os.Mkdir(path, 0o700) }

// changeableByOthers names the first entry of folder, itself included, that someone besides root and the agent's
// account can change or that cannot be judged; "" when there is none. A link counts as what it points to.
func changeableByOthers(folder string) string {
	found := ""
	_ = filepath.WalkDir(folder, func(path string, _ fs.DirEntry, err error) error {
		if err == nil {
			var info fs.FileInfo
			if info, err = os.Stat(path); err == nil {
				st, ok := info.Sys().(*syscall.Stat_t)
				if ok && (st.Uid == 0 || int(st.Uid) == os.Geteuid()) && info.Mode().Perm()&0o022 == 0 {
					return nil
				}
			}
		}
		found = path
		return fs.SkipAll
	})
	return found
}
