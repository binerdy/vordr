package readings

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"time"
)

// MaxRemovedNames bounds the names a Removal keeps for the run's log on the host; the numbers count them all.
const MaxRemovedNames = 1000

// Removal is what RemoveOld did in one folder (ADR-0248).
type Removal struct {
	// Reason: why the folder, or a part of it, was not read. With ReasonTimeout the time ran out on the way.
	Reason Reason
	// Removed and RemovedSize: the old files that are gone.
	Removed     int64
	RemovedSize int64
	// Kept and KeptSize: the old files that stayed - open, or the agent may not delete them.
	Kept     int64
	KeptSize int64
	// Names: the removed files relative to the folder, at most MaxRemovedNames. They stay on the host.
	Names []string
}

// Found is the number of old files the run came across.
func (r Removal) Found() int64 { return r.Removed + r.Kept }

// RemoveOld deletes the files below spec.Path whose name matches spec.Files and whose last modification is older than
// spec.OlderThanDays before now. It walks as a reading does - inside a Root of the folder, following no link or
// junction and entering no other volume - and deletes only regular files; folders stay. Nothing without an age.
func RemoveOld(ctx context.Context, spec FolderSpec, now time.Time) Removal {
	return removeOld(ctx, newHost(), spec, now)
}

func removeOld(ctx context.Context, h host, spec FolderSpec, now time.Time) Removal {
	var out Removal
	switch {
	case spec.OlderThanDays <= 0:
		return out
	case ctx.Err() != nil:
		out.Reason = ReasonTimeout
		return out
	}
	if out.Reason = checkFolder(h, spec.Path); out.Reason != "" {
		return out
	}
	root, err := os.OpenRoot(spec.Path)
	if err != nil {
		out.Reason = ReasonUnreadable
		return out
	}
	defer root.Close()
	var counted Folder
	w := &walk{ctx: ctx, root: root, path: spec.Path, pattern: foldName(spec.Files), mounts: h.mountsBelow(spec.Path),
		f: &counted, sub: map[string]int64{}, oldBefore: now.AddDate(0, 0, -spec.OlderThanDays)}
	w.old = func(name string, size int64) {
		// A Root removes a link that took the file's place, never what it leads to.
		switch err := root.Remove(name); {
		case errors.Is(err, fs.ErrNotExist):
			// gone since the folder was read, as a log another cleanup took
		case err != nil:
			out.Kept++
			out.KeptSize += size
		default:
			out.Removed++
			out.RemovedSize += size
			if len(out.Names) < MaxRemovedNames {
				out.Names = append(out.Names, name)
			}
		}
	}
	w.run()
	out.Reason = w.incomplete
	return out
}
