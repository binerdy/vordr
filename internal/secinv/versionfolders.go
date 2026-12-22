package secinv

import (
	"regexp"
	"slices"
	"strings"
)

// Version folders of installed products (ADR-0253). Programs that update themselves, browsers among them, keep each
// version in a folder named after it below their install folder and delete the older folder after an update. A scanner
// reports a file in such a folder. The hub reads nothing on the host, so it can tell that the folder is gone only when
// the inventory lists the version folders that are there.

// MaxVersionFolders bounds the version folders listed for one install folder. A folder with more lists none, and
// nothing in it counts as gone.
const MaxVersionFolders = 32

// versionFolderName: a name that is a version of two to four numbers, such as 4.273.0 or 159.0.8154.113.
var versionFolderName = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,9}){1,3}$`)

// readVersionFolders lists, for every product of the uninstall list whose install folder lies on a local fixed disk,
// the names in that folder that are versions. Every entry with such a name counts, a folder, a link or a file: what is
// listed is there. A folder that cannot be read, or that holds none or more than MaxVersionFolders, lists none.
func (inv *inventory) readVersionFolders() {
	read := map[string][]string{}
	for i := range inv.products {
		p := &inv.products[i]
		dir := cleanPath(p.Location)
		if !localPath(dir) || isDriveRoot(dir) || !inv.sys.FixedDrive(dir) {
			continue
		}
		names, ok := read[pathKey(dir)]
		if !ok {
			names = inv.versionFoldersIn(dir)
			read[pathKey(dir)] = names
		}
		if len(names) > 0 {
			p.VersionFolders = slices.Clone(names)
		}
	}
}

func (inv *inventory) versionFoldersIn(dir string) []string {
	entries, err := inv.sys.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if versionFolderName.MatchString(e.Name) {
			names = append(names, e.Name)
		}
	}
	if len(names) > MaxVersionFolders {
		return nil
	}
	slices.Sort(names)
	return names
}

// versionFolderGone reports whether p lies in a version folder of a product's install folder that the inventory does
// not list (ADR-0253). Only a product whose install folder the agent listed tells: the deepest one above p. Its list is
// complete, so a version it does not name is gone - unless the uninstall list has a product in that very folder.
func (inv *inventory) versionFolderGone(p string) bool {
	var owner *InstalledProduct
	for i := range inv.products {
		o := &inv.products[i]
		if len(o.VersionFolders) == 0 || !localPath(cleanPath(o.Location)) || isDriveRoot(o.Location) ||
			!under(p, o.Location) || samePath(p, o.Location) {
			continue
		}
		if owner == nil || len(cleanPath(o.Location)) > len(cleanPath(owner.Location)) {
			owner = o
		}
	}
	if owner == nil {
		return false
	}
	location, path := cleanPath(owner.Location), cleanPath(p)
	if len(path) <= len(location)+1 {
		return false
	}
	name, _, _ := strings.Cut(path[len(location)+1:], `\`)
	if !versionFolderName.MatchString(name) ||
		slices.ContainsFunc(owner.VersionFolders, func(v string) bool { return strings.EqualFold(v, name) }) {
		return false
	}
	folder := joinPath(location, name)
	return !slices.ContainsFunc(inv.products, func(o InstalledProduct) bool { return under(o.Location, folder) })
}
