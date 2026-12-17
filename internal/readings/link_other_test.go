//go:build !windows

package readings

import "os"

func makeLink(to, at string) error { return os.Symlink(to, at) }
