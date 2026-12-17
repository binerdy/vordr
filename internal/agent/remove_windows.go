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

// openFile names the first program or library below dir that a process has loaded or open.
func openFile(ctx context.Context, dir string) (string, error) {
	var files []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			files = append(files, path)
		}
		return errors.Join(err, ctx.Err())
	})
	if err != nil {
		return "", err
	}
	return openFileOf(ctx, files)
}

// openFileOf names the first of these programs and libraries that a process has loaded or open. Windows refuses to open
// such a file for writing (sharing violation), whoever has it; the attempt changes nothing. A virus scanner holds a file
// for a moment, so it is asked again before it counts. A file that is not there is in nobody's way.
func openFileOf(ctx context.Context, files []string) (string, error) {
	for _, path := range files {
		switch strings.ToLower(filepath.Ext(path)) {
		case ".dll", ".exe":
		default:
			continue
		}
		for try := 0; ; try++ {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			err := tryWrite(path)
			if err == nil || errors.Is(err, fs.ErrNotExist) {
				break
			}
			if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
				return "", err
			}
			if try == openFileTries {
				return path, nil
			}
			time.Sleep(openFileWait)
		}
	}
	return "", nil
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
