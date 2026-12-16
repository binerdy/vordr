//go:build windows

package agent

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// openFile names the first program or library below dir that a process has loaded or open. Windows refuses to open such
// a file for writing (sharing violation), whoever has it; the attempt changes nothing. A virus scanner holds a file for
// a moment, so it is asked again before it counts.
func openFile(ctx context.Context, dir string) (string, error) {
	found := ""
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case ctx.Err() != nil:
			return ctx.Err()
		case !d.Type().IsRegular():
			return nil
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".dll", ".exe":
		default:
			return nil
		}
		for try := 0; ; try++ {
			err := tryWrite(path)
			switch {
			case err == nil:
				return nil
			case !errors.Is(err, windows.ERROR_SHARING_VIOLATION):
				return err
			case try == openFileTries:
				found = path
				return filepath.SkipAll
			}
			time.Sleep(openFileWait)
		}
	})
	return found, err
}

const (
	openFileTries = 4
	openFileWait  = 250 * time.Millisecond
)

// tryWrite opens a file for writing beside everyone else's access and closes it again.
func tryWrite(path string) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return err
	}
	return windows.CloseHandle(h)
}
