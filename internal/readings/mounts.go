package readings

import (
	"strconv"
	"strings"
)

// The mount table of Linux (/proc/self/mountinfo). It says which file system holds a path without touching the path.

type mount struct {
	path   string
	fsType string
}

type mountTable []mount

// localTypes are the file systems on a disk or in the memory of the host itself. Anything else - a network file
// system, one that a program serves (FUSE), an automatic mount - may wait for somebody who does not answer, so it
// counts as not local, also a type this list does not know.
var localTypes = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true, "f2fs": true, "jfs": true,
	"reiserfs": true, "bcachefs": true, "nilfs2": true, "vfat": true, "msdos": true, "exfat": true, "ntfs": true,
	"ntfs3": true, "fuseblk": true, "hfsplus": true, "overlay": true, "tmpfs": true, "devtmpfs": true, "ramfs": true,
	"squashfs": true, "erofs": true,
}

// parseMountInfo reads the lines "36 35 98:0 /root /mount/point rw,noatime shared:1 - ext4 /dev/sda1 rw" (proc(5)): the
// fifth field is the mount point, the type follows the separator "-" after any number of optional fields.
func parseMountInfo(raw string) mountTable {
	var out mountTable
	for line := range strings.Lines(raw) {
		f := strings.Fields(line)
		for i := 6; i+1 < len(f); i++ {
			if f[i] == "-" {
				out = append(out, mount{path: unescapeMount(f[4]), fsType: f[i+1]})
				break
			}
		}
	}
	return out
}

// unescapeMount: the kernel writes a space, tab, line break and backslash in a path as three octal digits ("\040").
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// within reports whether p is dir or lies below it; both are clean absolute paths.
func within(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

// holder: the mount that holds path - the one with the longest mount point, and of several on the same mount point the
// last, which covers the others. nil without any.
func (t mountTable) holder(path string) *mount {
	var best *mount
	for i := range t {
		if within(path, t[i].path) && (best == nil || len(t[i].path) >= len(best.path)) {
			best = &t[i]
		}
	}
	return best
}

func (t mountTable) local(path string) bool {
	m := t.holder(path)
	return m != nil && localTypes[m.fsType]
}

func (t mountTable) at(path string) bool {
	m := t.holder(path)
	return m != nil && m.path == path
}

func (t mountTable) below(path string) map[string]bool {
	out := map[string]bool{}
	for _, m := range t {
		if m.path != path && within(m.path, path) {
			out[m.path] = true
		}
	}
	return out
}
