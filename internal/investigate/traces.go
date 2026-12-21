package investigate

import (
	"context"
	"path/filepath"
	"strings"

	"github.com/psewar/vordr/internal/protocol"
)

// uacSuffixes are the archive forms UAC writes; its log file beside the archive also starts with "uac-".
var uacSuffixes = []string{".tar.gz", ".tgz", ".tar", ".zip"}

// traces runs the collector and reports the archive it wrote into the run's folder. A Velociraptor offline collector
// takes no arguments and writes into its working directory; UAC's script must run from its own folder.
func (r *Runner) traces(ctx context.Context, dir string, res *Result) protocol.Code {
	t := r.Config.Traces
	var end ending
	var keep func(string) bool
	if r.goos() == "windows" {
		end = r.execute(ctx, dir, dir, nil, t.Collector.Path)
		keep = func(name string) bool { return strings.EqualFold(filepath.Ext(name), ".zip") }
	} else {
		end = r.execute(ctx, dir, filepath.Dir(t.Collector.Path), nil, t.Collector.Path, "-p", t.Profile, dir)
		keep = isUACArchive
	}
	if end != endedOK {
		return end.code()
	}
	path, info, ok := newestFile(dir, keep)
	if !ok {
		return protocol.CodeFailedTool
	}
	sum, ok := fileSHA256(path)
	if !ok {
		return protocol.CodeFailedTool
	}
	res.Archive = &Archive{Path: cutPath(path), Size: info.Size(), SHA256: sum}
	return protocol.CodeOK
}

func isUACArchive(name string) bool {
	if !strings.HasPrefix(name, "uac-") {
		return false
	}
	for _, s := range uacSuffixes {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return false
}
