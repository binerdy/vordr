package policy

import (
	"fmt"
	"strings"

	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/readings"
)

// Storage: further volumes whose free space the host reports, and folders whose size it reports (ADR-0237). Only read;
// no path comes from anywhere but this file.
type Storage struct {
	Volumes []StorageVolume `yaml:"volumes"`
	Folders []StorageFolder `yaml:"folders"`
}

// StorageVolume: a volume mounted at Path, or only another threshold for one that is reported anyway (then without a
// path, readings.OwnVolume).
type StorageVolume struct {
	ID    string `yaml:"id"`
	Path  string `yaml:"path"`
	LowMB *int   `yaml:"low_mb"` // below it the volume is low; default: readings.Read says which
}

// StorageFolder: a folder read with its subfolders.
type StorageFolder struct {
	ID            string `yaml:"id"`
	Name          string `yaml:"name"` // as Home Assistant shows it; default: the id
	Path          string `yaml:"path"`
	Files         string `yaml:"files"` // pattern of the file names that count; default: every file
	MaxMB         int    `yaml:"max_mb"`
	OlderThanDays *int   `yaml:"older_than_days"` // what counts as old; default: nothing does
	// RemoveOld lets a job delete the old files, by button (ADR-0248). Windows only, and only with an age.
	RemoveOld bool `yaml:"remove_old"`
	// AutoRemove lets the hub start that job itself, once a day in the install window (ADR-0250). Only with RemoveOld.
	AutoRemove bool `yaml:"auto_remove"`
}

// Read is the section as the reading takes it.
func (s Storage) Read() (volumes []readings.VolumeSpec, folders []readings.FolderSpec) {
	value := func(n *int) int {
		if n == nil {
			return 0
		}
		return *n
	}
	for _, v := range s.Volumes {
		volumes = append(volumes, readings.VolumeSpec{ID: v.ID, Path: v.Path, LowMB: value(v.LowMB)})
	}
	for _, f := range s.Folders {
		folders = append(folders, readings.FolderSpec{ID: f.ID, Name: f.Name, Path: f.Path, Files: f.Files,
			MaxMB: f.MaxMB, OlderThanDays: value(f.OlderThanDays), RemoveOld: f.RemoveOld, AutoRemove: f.AutoRemove})
	}
	return volumes, folders
}

// validate checks what the file says by itself. What only the host can tell - whether a folder is on a local disk - is
// StorageIssues' part.
func (s Storage) validate() []Issue {
	var out []Issue
	add := func(field, format string, a ...any) { out = append(out, Issue{field, fmt.Sprintf(format, a...)}) }
	ids := func(list string, seen map[string]bool, i int, id string) {
		switch {
		case !protocol.ValidAppID(id):
			add(fmt.Sprintf("storage.%s[%d].id", list, i), "%q is not a valid id (lowercase letters, digits, '_' and "+
				"'-', at most 32)", id)
		case seen[id]:
			add(fmt.Sprintf("storage.%s[%d].id", list, i), "%q appears twice", id)
		}
		seen[id] = true
	}
	text := 0
	if len(s.Volumes) > protocol.MaxStorageEntries {
		add("storage.volumes", "at most %d volumes", protocol.MaxStorageEntries)
	}
	seen := map[string]bool{}
	for i, v := range s.Volumes {
		f := fmt.Sprintf("storage.volumes[%d]", i)
		ids("volumes", seen, i, v.ID)
		text += len(v.Path)
		own := readings.OwnVolume(goos, v.ID)
		switch why := readings.PathProblem(goos, v.Path, false); {
		case own && v.Path != "":
			add(f+".path", "%s names a volume that is reported anyway: leave path out, or take another id", v.ID)
		case own && v.LowMB == nil:
			add(f, "%s is reported anyway: the entry says nothing without low_mb", v.ID)
		case !own && why != "":
			add(f+".path", "%q: %s", v.Path, why)
		}
		if v.LowMB != nil && (*v.LowMB < 1 || *v.LowMB > protocol.MaxReadingsMB) {
			add(f+".low_mb", "must be between 1 and %d, or left out for the default", protocol.MaxReadingsMB)
		}
	}
	if len(s.Folders) > protocol.MaxStorageEntries {
		add("storage.folders", "at most %d folders", protocol.MaxStorageEntries)
	}
	seen = map[string]bool{}
	for i, d := range s.Folders {
		f := fmt.Sprintf("storage.folders[%d]", i)
		ids("folders", seen, i, d.ID)
		text += len(d.Path) + len(d.Name) + len(d.Files)
		if why := readings.PathProblem(goos, d.Path, true); why != "" {
			add(f+".path", "%q: %s", d.Path, why)
		}
		switch {
		case len(d.Name) > protocol.MaxReadingsNameLen:
			add(f+".name", "longer than %d bytes", protocol.MaxReadingsNameLen)
		case !protocol.PlainText(d.Name):
			add(f+".name", "%q has a control character (a tab, a line break)", d.Name)
		case d.Name != "" && strings.TrimSpace(d.Name) == "":
			add(f+".name", "only white space; leave it out for the id")
		}
		if why := readings.PatternProblem(d.Files); why != "" {
			add(f+".files", "%q: %s", d.Files, why)
		}
		if d.MaxMB < 1 || d.MaxMB > protocol.MaxReadingsMB {
			add(f+".max_mb", "must be between 1 and %d: above it the folder counts as too large", protocol.MaxReadingsMB)
		}
		if n := d.OlderThanDays; n != nil && (*n < 1 || *n > protocol.MaxReadingsDays) {
			add(f+".older_than_days", "must be between 1 and %d, or left out", protocol.MaxReadingsDays)
		}
		switch {
		case d.RemoveOld && goos != "windows":
			add(f+".remove_old", "only on Windows; logrotate and systemd-tmpfiles age files on Linux")
		case d.RemoveOld && d.OlderThanDays == nil:
			add(f+".remove_old", "needs older_than_days: it says which files are old enough to go")
		}
		if d.AutoRemove && !d.RemoveOld {
			add(f+".auto_remove", "needs remove_old: true: the hub starts the run the button starts")
		}
	}
	if text > protocol.MaxStorageText {
		add("storage", "its paths, names and patterns have %d bytes together, the hub takes at most %d", text,
			protocol.MaxStorageText)
	}
	return out
}

// StorageIssues is what only this host can tell about the storage section, with place as readings.Place and systemDrive
// as readings.SystemDriveID. check-config refuses an entry that could never be measured here (issues) and names one
// that cannot be measured now (notes). The running agent reports both as unknown, so that a disk missing at a start
// does not keep it from running.
func (c *Config) StorageIssues(place func(path string) readings.Reason, systemDrive string) (issues []Issue, notes []string) {
	for i, v := range c.Storage.Volumes {
		if systemDrive != "" && v.ID == systemDrive {
			issues = append(issues, Issue{fmt.Sprintf("storage.volumes[%d].id", i), fmt.Sprintf("%q is the system "+
				"drive, whose id is %q", v.ID, readings.VolumeSystem)})
		}
	}
	for i, d := range c.Storage.Folders {
		if readings.PathProblem(goos, d.Path, true) != "" {
			continue // Validate names it
		}
		f := fmt.Sprintf("storage.folders[%d].path", i)
		switch place(d.Path) {
		case readings.ReasonNotLocal:
			issues = append(issues, Issue{f, fmt.Sprintf("%q is not on a local disk: the agent reads no network file "+
				"system", d.Path)})
		case readings.ReasonLink:
			issues = append(issues, Issue{f, fmt.Sprintf("%q goes through a link or junction, which the agent does not "+
				"follow: name the folder it leads to", d.Path)})
		case readings.ReasonMissing:
			notes = append(notes, fmt.Sprintf("%s: no folder at %s yet; it is reported as unknown until there is one",
				d.ID, d.Path))
		case readings.ReasonUnreadable:
			notes = append(notes, fmt.Sprintf("%s: %s cannot be read by the account that runs this check", d.ID, d.Path))
		}
	}
	return issues, notes
}
