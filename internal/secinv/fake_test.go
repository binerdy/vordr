package secinv

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"time"
)

// fakeSys is a made-up Windows host: files and folders by path, the uninstall list, services, loaded modules and
// winget's answer. It records every path that was opened or asked about, so that tests can tell what was read.
type fakeSys struct {
	env        map[string]string
	machine    map[string]string
	files      map[string]*fakeFile
	dirs       map[string]string
	unreadable map[string]bool
	products   []InstalledProduct
	services   []Service
	modules    []Module
	denied     []string
	protected  int
	user       bool     // not elevated
	notFixed   []string // drives that are not fixed disks, "E:"
	noDrives   bool     // Windows does not say which drives there are
	winget     WingetList
	installer  map[string]InstallerProduct // by product code
	links      map[string]string           // a junction by its path key -> where it leads
	linkPaths  []string
	touched    []string
}

type fakeFile struct {
	path    string
	data    []byte
	version VersionInfo
	mod     time.Time
}

var fixedTime = time.Date(2026, 11, 2, 3, 4, 5, 0, time.UTC)

func newFake() *fakeSys {
	f := &fakeSys{
		env: map[string]string{"programfiles": `C:\Program Files`, "programfiles(x86)": `C:\Program Files (x86)`,
			"programdata": `C:\ProgramData`, "systemdrive": "C:", "systemroot": `C:\Windows`, "computername": "HOST-A"},
		machine: map[string]string{}, files: map[string]*fakeFile{}, dirs: map[string]string{},
		unreadable: map[string]bool{}, winget: WingetList{State: WingetOK, Packages: []WingetPackage{}},
		links: map[string]string{},
	}
	f.dir(`C:\Windows\System32`)
	return f
}

func (f *fakeSys) dir(path string) {
	for p := cleanPath(path); p != ""; p = dirOf(p) {
		f.dirs[pathKey(p)] = p
	}
}

func (f *fakeSys) file(path, data string) *fakeFile {
	ff := &fakeFile{path: cleanPath(path), data: []byte(data), mod: fixedTime}
	f.files[pathKey(path)] = ff
	f.dir(dirOf(path))
	return ff
}

func (f *fakeSys) Getenv(name string) string     { return f.env[strings.ToLower(name)] }
func (f *fakeSys) MachineEnv(name string) string { return f.machine[name] }

func (f *fakeSys) ReadDir(dir string) ([]Entry, error) {
	f.touched = append(f.touched, dir)
	key := pathKey(dir)
	switch {
	case f.unreadable[key]:
		return nil, errors.New("access denied")
	case f.dirs[key] == "":
		return nil, &fs.PathError{Op: "readdir", Path: dir, Err: fs.ErrNotExist}
	}
	var out []Entry
	seen := map[string]bool{}
	for k, p := range f.dirs {
		if p != "" && pathKey(dirOf(p)) == key && k != key && !seen[k] {
			seen[k] = true
			out = append(out, Entry{Name: baseOf(p), Dir: true})
		}
	}
	for _, l := range f.linkPaths {
		if k := pathKey(l); pathKey(dirOf(l)) == key && !seen[k] {
			seen[k] = true
			out = append(out, Entry{Name: baseOf(l), Dir: true, Reparse: true})
		}
	}
	for _, ff := range f.files {
		if pathKey(dirOf(ff.path)) == key {
			out = append(out, Entry{Name: baseOf(ff.path)})
		}
	}
	return out, nil
}

func (f *fakeSys) Stat(path string) (FileInfo, error) {
	f.touched = append(f.touched, path)
	if ff := f.files[pathKey(path)]; ff != nil {
		return FileInfo{Size: int64(len(ff.data)), Modified: ff.mod}, nil
	}
	if f.dirs[pathKey(path)] != "" {
		return FileInfo{Dir: true}, nil
	}
	return FileInfo{}, &fs.PathError{Op: "stat", Path: path, Err: fs.ErrNotExist}
}

func (f *fakeSys) Readlink(path string) (string, error) {
	f.touched = append(f.touched, path)
	if target, ok := f.links[pathKey(path)]; ok {
		return target, nil
	}
	return "", &fs.PathError{Op: "readlink", Path: path, Err: fs.ErrInvalid}
}

// link makes path a junction that leads to target.
func (f *fakeSys) link(path, target string) {
	f.links[pathKey(path)] = target
	f.linkPaths = append(f.linkPaths, cleanPath(path))
	f.dir(dirOf(path))
}

func (f *fakeSys) Open(path string) (io.ReadCloser, error) {
	f.touched = append(f.touched, path)
	if ff := f.files[pathKey(path)]; ff != nil {
		return io.NopCloser(bytes.NewReader(ff.data)), nil
	}
	return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
}

func (f *fakeSys) FixedDrive(path string) bool {
	f.touched = append(f.touched, path)
	for _, d := range f.notFixed {
		if strings.HasPrefix(strings.ToLower(path), strings.ToLower(d)) {
			return false
		}
	}
	return true
}

func (f *fakeSys) FixedDrives() []string {
	var out []string
	for _, p := range f.dirs {
		if isDriveRoot(p) && !f.noDrives && f.FixedDrive(p) {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}

func (f *fakeSys) FileVersion(path string) VersionInfo {
	f.touched = append(f.touched, path)
	if ff := f.files[pathKey(path)]; ff != nil {
		return ff.version
	}
	return VersionInfo{}
}

func (f *fakeSys) Products() []InstalledProduct { return f.products }
func (f *fakeSys) Services() []Service          { return f.services }
func (f *fakeSys) InstallerProduct(code string) (InstallerProduct, error) {
	if p, ok := f.installer[code]; ok {
		return p, nil
	}
	return InstallerProduct{}, ErrNoInstallerProduct
}
func (f *fakeSys) Modules() ([]Module, []string, int)  { return f.modules, f.denied, f.protected }
func (f *fakeSys) Elevated() bool                      { return !f.user }
func (f *fakeSys) Winget(_ context.Context) WingetList { return f.winget }
func (f *fakeSys) product(name, version, location string) {
	f.products = append(f.products, InstalledProduct{Name: name, Version: version, Location: location,
		Key: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\` + strings.ReplaceAll(name, " ", "")})
}
