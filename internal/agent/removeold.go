package agent

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/readings"
	"github.com/psewar/vordr/internal/secinv"
	"github.com/psewar/vordr/internal/wire"
)

// Deleting the old files of a watched folder (verb remove, ADR-0248). The job names the folder's id; path, pattern and
// age come from agent.yaml, and the agent finds the files itself, right then.

// OldFilesRemover is what deleting old files does on the host; tests hand in a fake.
type OldFilesRemover struct {
	Remove func(ctx context.Context, spec readings.FolderSpec, now time.Time) readings.Removal
}

// NewOldFilesRemover is nil where nothing may be deleted: without a folder with remove_old, on anything but Windows,
// and for an agent without an administrator's rights.
func NewOldFilesRemover(cfg policy.Config) *OldFilesRemover {
	if !slices.ContainsFunc(cfg.Storage.Folders, func(f policy.StorageFolder) bool { return f.RemoveOld }) {
		return nil
	}
	if sys, ok := secinv.Local(); !ok || !sys.Elevated() {
		return nil
	}
	return &OldFilesRemover{Remove: readings.RemoveOld}
}

// oldFilesFolder is the folder of agent.yaml whose old files a job may delete; false when there is none with that id.
func (c *Client) oldFilesFolder(id string) (readings.FolderSpec, bool) {
	_, folders := c.Cfg.Storage.Read()
	i := slices.IndexFunc(folders, func(f readings.FolderSpec) bool { return f.ID == id })
	if i < 0 || !folders[i].RemoveOld || folders[i].OlderThanDays <= 0 {
		return readings.FolderSpec{}, false
	}
	if folders[i].Name == "" {
		folders[i].Name = folders[i].ID
	}
	return folders[i], true
}

// removeOldRun deletes the old files of one watched folder. The window holds as for an install, with a reason outside
// it; the minimum interval and the burst do not, since no package changes, and an interrupted run leaves nothing
// halfway, so it keeps no journal.
func (c *Client) removeOldRun(j protocol.Job, id string) (protocol.Code, string, *wire.RunSummary, bool) {
	spec, allowed := c.oldFilesFolder(id)
	switch {
	case !allowed:
		return protocol.CodeRejectedNotAllowed, "", nil, false
	case c.OldFiles == nil:
		return protocol.CodeRejectedUnsupported, "", nil, false
	case c.windowClosed(c.Cfg.Install.Window, j):
		return protocol.CodeRejectedOutsideWindow, "", nil, false
	}
	if !c.checkMu.TryLock() {
		return protocol.CodeRejectedBusy, "", nil, false
	}
	defer c.checkMu.Unlock()

	say := c.progressSender(j.ID)
	say(phaseAt(protocol.PhaseInstalling, 0))
	root := c.root()
	ctx, cancel := context.WithTimeout(root, time.Duration(c.Cfg.Install.TimeoutMin)*time.Minute)
	defer cancel()
	start := c.Now()
	res := c.OldFiles.Remove(ctx, spec, start)
	code, detail := oldFilesResult(spec, res, root.Err() != nil)
	logFile := c.writeRunLog(j.ID, oldFilesLog(spec, res))
	c.Log.Printf("job %s remove %s: %d files deleted (%s), %d stayed, in %s, log %s", j.ID, j.Scope, res.Removed,
		sizeText(res.RemovedSize), res.Kept, c.Now().Sub(start).Round(time.Second), logFile)
	say(phaseAt(protocol.PhaseVerifying, 90))
	c.checkLocked(context.WithoutCancel(root), sender(c.sendNow)) // and with it the reading that shows what was freed
	return code, detail, nil, false
}

// oldFilesResult says what a run did, in numbers; names stay in the log on the host.
func oldFilesResult(spec readings.FolderSpec, r readings.Removal, interrupted bool) (protocol.Code, string) {
	deleted := fmt.Sprintf("%d files deleted (%s)", r.Removed, sizeText(r.RemovedSize))
	switch {
	case interrupted:
		return protocol.CodeInterrupted, deleted
	case r.Reason == readings.ReasonTimeout:
		return protocol.CodeTimeout, "install.timeout_min reached: " + deleted
	case r.Found() == 0 && r.Reason != "":
		return protocol.CodeRejectedChanged, spec.ID + " cannot be read: " + string(r.Reason)
	case r.Found() == 0:
		return protocol.CodeRejectedChanged, fmt.Sprintf("no file older than %d days (any more)", spec.OlderThanDays)
	case r.Kept > 0:
		return protocol.CodeFailedVerification, fmt.Sprintf("%s; %d stayed (%s): open, or the agent may not delete them",
			deleted, r.Kept, sizeText(r.KeptSize))
	case r.Reason != "":
		return protocol.CodeFailedVerification, deleted + "; a part of the folder could not be read: " + string(r.Reason)
	}
	return protocol.CodeOK, deleted
}

// oldFilesLog is the run's log on the host: the folder, the numbers and the names of the deleted files.
func oldFilesLog(spec readings.FolderSpec, r readings.Removal) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "folder %s: %s\nfiles: %s\nolder than: %d days\n", spec.ID, spec.Path, cmp.Or(spec.Files, "every file"),
		spec.OlderThanDays)
	fmt.Fprintf(&b, "deleted: %d (%s)\nstayed: %d (%s)\n", r.Removed, sizeText(r.RemovedSize), r.Kept, sizeText(r.KeptSize))
	if r.Reason != "" {
		fmt.Fprintf(&b, "not read completely: %s\n", r.Reason)
	}
	for _, name := range r.Names {
		b.WriteString(name + "\n")
	}
	if more := r.Removed - int64(len(r.Names)); more > 0 {
		fmt.Fprintf(&b, "and %d more\n", more)
	}
	return []byte(b.String())
}

// sizeText: bytes in the largest binary unit that leaves at least one, with one decimal.
func sizeText(n int64) string {
	const unit = 1 << 10
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit && exp < 4; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTP"[exp])
}
