package secinv

import (
	"context"
	"errors"
	"slices"
	"strings"
)

// Older copies: what of a program stayed behind when its newest version was installed beside it (ADR-0235), and whether
// the host can uninstall it by itself (ADR-0236). Only what Windows Installer installed for the whole machine, since
// its uninstall asks nothing, restarts nothing, and says beforehand which files it takes.

// OlderCopy is an installed copy of a program whose newest version is installed beside it.
type OlderCopy struct {
	ID      string `json:"id"`      // winget's package id
	Name    string `json:"name"`    // as the uninstall list names it, winget's name where no entry is known
	Version string `json:"version"` // as winget names it
	Newest  string `json:"newest"`  // installed beside it
	// UsedBy: what starts from its folders or has its files loaded.
	UsedBy []string `json:"usedBy"`
	// Removable: nothing needs it as far as the inventory can tell, and its uninstall takes nothing of anything else.
	// Blocked says why not (Block constants, or the warning that leaves the check incomplete).
	Removable bool     `json:"removable"`
	Blocked   []string `json:"blocked"`

	// ProductCode: what Windows Installer knows it by. Files: what goes with it. Kept: the files of the newest version
	// that are there now. None of them leaves the host.
	ProductCode string   `json:"-"`
	Files       []string `json:"-"`
	Kept        []string `json:"-"`
}

// Key names the copy as a job does (protocol.ScopeOlder): "<winget id>/<version>".
func (c OlderCopy) Key() string { return c.ID + "/" + c.Version }

// Why an older copy cannot be uninstalled from here, besides BlockInUse.
const (
	BlockEntryUnclear  = "entry_unclear"         // winget does not say which entry of the uninstall list it is, or two fit
	BlockNotMSI        = "not_windows_installer" // it has an uninstaller of its own, which may ask, restart or take more
	BlockOtherAccount  = "other_account"         // installed for a single account; only that account can uninstall it
	BlockFilesUnknown  = "files_unknown"         // Windows Installer does not say which files would go
	BlockNewestUnclear = "newest_unclear"        // where the newest version lies is not known, so neither what they share
	BlockShared        = "shared"                // its uninstall would take files or a service something else has
)

// olderWarnings leave the check of an older copy incomplete: what they hide could be something that starts it.
var olderWarnings = []string{WarnNotElevated, WarnIISConfigUnreadable, WarnTasksUnreadable}

// OlderCopies reads only what judging the older copies needs, with winget asked anew.
func OlderCopies(ctx context.Context, sys System) []OlderCopy {
	inv := &inventory{sys: sys, env: readEnvironment(sys)}
	if !sys.Elevated() {
		inv.warn(WarnNotElevated)
	}
	inv.readStarters()
	inv.modules, _, _ = sys.Modules()
	inv.products = sys.Products()
	inv.winget = sys.Winget(ctx)
	inv.readOlderCopies()
	return inv.older
}

// Listed: the uninstall list has an entry with this key name.
func Listed(sys System, name string) bool {
	return slices.ContainsFunc(sys.Products(), func(p InstalledProduct) bool { return strings.EqualFold(baseOf(p.Key), name) })
}

// readOlderCopies judges every copy winget lists beside its newest version.
func (inv *inventory) readOlderCopies() {
	inv.older = []OlderCopy{}
	for _, w := range inv.winget.Packages {
		if w.Beside != "" {
			inv.older = append(inv.older, inv.olderCopy(w))
		}
	}
	// A job names a copy by id and version: two that could go under one name cannot be told apart.
	for i := range inv.older {
		for j := range inv.older[:i] {
			if a, b := &inv.older[i], &inv.older[j]; a.Key() == b.Key() && a.Removable && b.Removable {
				a.Removable, a.Blocked = false, []string{BlockEntryUnclear}
				b.Removable, b.Blocked = false, []string{BlockEntryUnclear}
			}
		}
	}
}

func (inv *inventory) olderCopy(w WingetPackage) OlderCopy {
	c := OlderCopy{ID: w.ID, Name: w.Name, Version: w.Installed, Newest: w.Beside, UsedBy: []string{}, Blocked: []string{}}
	block := func(code string) {
		if !slices.Contains(c.Blocked, code) {
			c.Blocked = append(c.Blocked, code)
		}
	}
	own := inv.entry(w.Entry)
	if own == nil {
		block(BlockEntryUnclear)
		return c
	}
	c.Name = own.Name
	code := baseOf(own.Key)
	if own.Bundle != "" || !guidPattern.MatchString(code) {
		block(BlockNotMSI)
		return c
	}
	old, err := inv.sys.InstallerProduct(code)
	switch {
	case err != nil && inv.unelevated():
		block(WarnNotElevated) // Windows tells only an administrator about the installations of every account
		return c
	case errors.Is(err, ErrNoInstallerProduct):
		block(BlockNotMSI)
		return c
	case err == nil && !old.Machine:
		block(BlockOtherAccount)
	}
	if err != nil || len(old.Files) == 0 || old.Unlocated > 0 {
		block(BlockFilesUnknown)
		return c
	}
	newest := inv.entry(w.BesideEntry)
	if newest == nil || samePath(newest.Key, own.Key) {
		block(BlockNewestUnclear)
		return c
	}
	files, kept, why := inv.whatGoes(old, *own, *newest)
	if why != "" {
		block(why)
	}
	for _, s := range inv.starters {
		if slices.ContainsFunc(files, func(f string) bool { return samePath(dirOf(f), s.Dir) }) {
			c.UsedBy = union(c.UsedBy, []string{s.Label()})
		}
	}
	for _, m := range inv.modules {
		if slices.ContainsFunc(files, func(f string) bool { return samePath(f, m.Path) }) {
			c.UsedBy = union(c.UsedBy, []string{m.Label})
		}
	}
	if len(c.UsedBy) > 0 {
		block(BlockInUse)
	}
	for _, w := range olderWarnings {
		if slices.Contains(inv.warnings, w) {
			block(w)
		}
	}
	c.ProductCode, c.Files, c.Kept = code, files, kept
	c.Removable = len(c.Blocked) == 0
	return c
}

func (inv *inventory) unelevated() bool { return slices.Contains(inv.warnings, WarnNotElevated) }

// entry: the one entry of the uninstall list with this key name; nil when none or several have it.
func (inv *inventory) entry(name string) *InstalledProduct {
	var found *InstalledProduct
	for i, p := range inv.products {
		if name == "" || !strings.EqualFold(baseOf(p.Key), name) {
			continue
		}
		if found != nil {
			return nil
		}
		found = &inv.products[i]
	}
	return found
}

// whatGoes: the files the uninstall of old takes, the newest version's files that have to stay, and BlockShared or
// another code when it would take more than its own.
//
// Windows Installer counts the installations of a component and leaves its files until the last one goes. That covers
// what old and the newest version have in common only where both are its installations for the machine. A file that two
// components name, or another program has put there, goes with the first uninstall; so can anything in a folder the
// package clears by name or pattern.
func (inv *inventory) whatGoes(old InstallerProduct, own, newest InstalledProduct) (files, kept []string, why string) {
	theirs := map[string]string{} // the newest version's files -> their component, "" when none counts them
	if code := baseOf(newest.Key); newest.Bundle == "" && guidPattern.MatchString(code) {
		p, err := inv.sys.InstallerProduct(code)
		if err != nil || len(p.Files) == 0 || p.Unlocated > 0 {
			return nil, nil, BlockNewestUnclear
		}
		for _, f := range p.Files {
			component := f.Component
			if !p.Machine {
				component = ""
			}
			theirs[pathKey(f.Path)] = component
			kept = append(kept, f.Path)
		}
	} else {
		// Another kind of setup: its folder is all it tells.
		dir := cleanPath(newest.Location)
		if !localPath(dir) || isDriveRoot(dir) {
			return nil, nil, BlockNewestUnclear
		}
		entries, err := inv.sys.ReadDir(dir)
		if err != nil {
			return nil, nil, BlockNewestUnclear
		}
		for _, e := range entries {
			if !e.Dir {
				kept = append(kept, joinPath(dir, e.Name))
			}
		}
	}
	for _, f := range old.Files {
		component, both := theirs[pathKey(f.Path)]
		switch {
		case both && component == f.Component:
			continue // the count keeps it
		case both, under(f.Path, inv.env.windows), inv.ofAnother(f.Path, own, newest):
			why = BlockShared
		}
		files = append(files, f.Path)
	}
	if old.ClearsFolders && slices.ContainsFunc(old.Files, func(f InstallerFile) bool {
		return slices.ContainsFunc(kept, func(k string) bool { return samePath(dirOf(f.Path), dirOf(k)) })
	}) {
		why = BlockShared
	}
	// A service of that name is stopped and removed with it, whoever installed it. One that starts from its own files
	// uses it, which olderCopy sees.
	for _, s := range inv.sys.Services() {
		if !slices.ContainsFunc(old.Services, func(n string) bool { return strings.EqualFold(n, s.Name) }) {
			continue
		}
		exe, _, ok := splitCommandLine(s.ImagePath, func(t string) string { return expandPercent(t, inv.sys.Getenv) })
		if !ok || !slices.ContainsFunc(files, func(f string) bool { return samePath(f, exe) }) {
			why = BlockShared
		}
	}
	kept = slices.DeleteFunc(kept, func(p string) bool { _, err := inv.sys.Stat(p); return err != nil })
	return files, kept, why
}

// ofAnother: path lies in the folder another entry of the uninstall list gives as its own. For the newest version of
// Windows Installer the components have said it better.
func (inv *inventory) ofAnother(path string, own, newest InstalledProduct) bool {
	return slices.ContainsFunc(inv.products, func(p InstalledProduct) bool {
		dir := cleanPath(p.Location)
		byComponent := samePath(p.Key, newest.Key) && p.Bundle == "" && guidPattern.MatchString(baseOf(p.Key))
		return localPath(dir) && !isDriveRoot(dir) && !samePath(p.Key, own.Key) && !byComponent && under(path, dir)
	})
}
