//go:build windows

package secinv

import (
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// What Windows Installer knows of a product it installed, read with msi.dll from its registration and from the package
// it keeps (ADR-0236). Nothing here installs, repairs or removes.
var (
	msi                   = windows.NewLazySystemDLL("msi.dll")
	msiEnumProductsEx     = msi.NewProc("MsiEnumProductsExW")
	msiGetProductInfoEx   = msi.NewProc("MsiGetProductInfoExW")
	msiGetComponentPathEx = msi.NewProc("MsiGetComponentPathExW")
	msiOpenDatabase       = msi.NewProc("MsiOpenDatabaseW")
	msiDatabaseOpenView   = msi.NewProc("MsiDatabaseOpenViewW")
	msiViewExecute        = msi.NewProc("MsiViewExecute")
	msiViewFetch          = msi.NewProc("MsiViewFetch")
	msiRecordGetString    = msi.NewProc("MsiRecordGetStringW")
	msiCloseHandle        = msi.NewProc("MsiCloseHandle")
)

const (
	errMoreData       = uintptr(windows.ERROR_MORE_DATA)
	errNoMoreItems    = uintptr(windows.ERROR_NO_MORE_ITEMS)
	errUnknownProduct = uintptr(windows.ERROR_UNKNOWN_PRODUCT)

	everyAccount      = "s-1-1-0" // MsiEnumProductsEx: the installations of all accounts
	msiContextMachine = 4
	msiContextAll     = 7

	// MsiGetComponentPathEx: how a component is installed (INSTALLSTATE).
	installStateAbsent   = 2
	installStateLocal    = 3
	installStateUnknown  = -1
	installStateMoreData = -3
	installStateNotUsed  = -7

	componentsWithTheirFiles = "SELECT `File`.`FileName`, `Component`.`ComponentId` FROM `File`, `Component` " +
		"WHERE `File`.`Component_` = `Component`.`Component`"
	serviceStopOnUninstall   = 0x20 // ServiceControl.Event
	serviceDeleteOnUninstall = 0x80
	removeFileOnUninstall    = 2 // RemoveFile.InstallMode

	maxInstallerRows      = 100000
	maxInstallerTextChars = 1 << 15
)

// InstallerProduct: see System.
func (*windowsSystem) InstallerProduct(code string) (InstallerProduct, error) {
	// Every handle of msi.dll belongs to the thread that asked for it.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !guidPattern.MatchString(code) {
		return InstallerProduct{}, ErrNoInstallerProduct
	}
	in, err := installations(code)
	switch {
	case err != nil:
		return InstallerProduct{}, err
	case len(in) == 0:
		return InstallerProduct{}, ErrNoInstallerProduct
	}
	p := InstallerProduct{Machine: len(in) == 1 && in[0].context == msiContextMachine}
	// Of several installations the machine's, else the first: the files of one are enough to see what they share.
	one := in[0]
	for _, i := range in {
		if i.context == msiContextMachine {
			one = i
		}
	}
	err = readPackage(code, one, &p)
	return p, err
}

// installation: for whom a product is installed - the whole machine, or one account by its SID.
type installation struct {
	context uint32
	sid     string // "" for the machine
}

func (i installation) account() *uint16 {
	if i.sid == "" {
		return nil
	}
	p, _ := windows.UTF16PtrFromString(i.sid)
	return p
}

func installations(code string) ([]installation, error) {
	product, err := windows.UTF16PtrFromString(code)
	if err != nil {
		return nil, err
	}
	all, _ := windows.UTF16PtrFromString(everyAccount)
	var out []installation
	for i := 0; ; i++ {
		var found [39]uint16
		var context uint32
		sid := make([]uint16, 256)
		n := uint32(len(sid))
		r, _, _ := msiEnumProductsEx.Call(uintptr(unsafe.Pointer(product)), uintptr(unsafe.Pointer(all)), msiContextAll,
			uintptr(i), uintptr(unsafe.Pointer(&found[0])), uintptr(unsafe.Pointer(&context)),
			uintptr(unsafe.Pointer(&sid[0])), uintptr(unsafe.Pointer(&n)))
		switch r {
		case 0:
			out = append(out, installation{context: context, sid: windows.UTF16ToString(sid)})
		case errNoMoreItems, errUnknownProduct:
			return out, nil
		default:
			return nil, msiError("MsiEnumProductsEx", r)
		}
	}
}

// readPackage fills p from the package Windows Installer keeps of an installed product: its files where they are
// installed, and what its uninstall takes besides.
func readPackage(code string, in installation, p *InstallerProduct) error {
	cached, err := productInfo(code, in, "LocalPackage")
	if err != nil {
		return err
	}
	pkg, err := openPackage(cached)
	if err != nil {
		return err
	}
	defer pkg.close()
	tables, err := pkg.rows("SELECT `Name`, `Name` FROM `_Tables`")
	if err != nil {
		return err
	}
	rows := func(table, query string) [][2]string {
		if err != nil || !slices.ContainsFunc(tables, func(r [2]string) bool { return r[0] == table }) {
			return nil
		}
		var out [][2]string
		out, err = pkg.rows(query)
		return out
	}
	folders := map[string]string{} // component -> its folder, "" when it is not installed, "?" when nobody tells
	for _, r := range rows("File", componentsWithTheirFiles) {
		name, component := longName(r[0]), strings.ToUpper(r[1])
		folder, asked := folders[component]
		if !asked {
			folder = componentFolder(code, component, in)
			folders[component] = folder
		}
		switch folder {
		case "":
		case "?":
			p.Unlocated++
		default:
			p.Files = append(p.Files, InstallerFile{Path: joinPath(folder, name), Component: component})
		}
	}
	for _, r := range rows("ServiceControl", "SELECT `Name`, `Event` FROM `ServiceControl`") {
		switch {
		case !hasBits(r[1], serviceStopOnUninstall|serviceDeleteOnUninstall):
		case strings.Contains(r[0], "["): // a property of the installation, not known afterwards
			p.Unlocated++
		default:
			p.Services = append(p.Services, r[0])
		}
	}
	for _, r := range rows("RemoveFile", "SELECT `FileName`, `InstallMode` FROM `RemoveFile`") {
		p.ClearsFolders = p.ClearsFolders || r[0] != "" && hasBits(r[1], removeFileOnUninstall)
	}
	return err
}

// hasBits: the number in a package's table has one of these bits; one that cannot be read has all of them.
func hasBits(number string, bits int) bool {
	n, err := strconv.Atoi(number)
	return err != nil || n&bits != 0
}

// longName: the File table names a file "short|long" where the two differ.
func longName(name string) string {
	if _, long, ok := strings.Cut(name, "|"); ok {
		return long
	}
	return name
}

func componentFolder(code, component string, in installation) string {
	product, err1 := windows.UTF16PtrFromString(code)
	comp, err2 := windows.UTF16PtrFromString(component)
	if err1 != nil || err2 != nil || component == "" {
		return "?"
	}
	path, state := "", int32(0)
	if r := msiText(func(buf *uint16, n *uint32) uintptr {
		s, _, _ := msiGetComponentPathEx.Call(uintptr(unsafe.Pointer(product)), uintptr(unsafe.Pointer(comp)),
			uintptr(unsafe.Pointer(in.account())), uintptr(in.context), uintptr(unsafe.Pointer(buf)), uintptr(unsafe.Pointer(n)))
		if state = int32(s); state == installStateMoreData {
			return errMoreData
		}
		return 0
	}, &path); r != 0 {
		return "?"
	}
	switch {
	case state == installStateAbsent || state == installStateNotUsed || state == installStateUnknown:
		return "" // a feature nobody chose, or a component its condition left out
	case state != installStateLocal || !localPath(path):
		return "?" // a registry value ("02:\SOFTWARE\...") or a file on a share
	case strings.HasSuffix(path, `\`):
		return cleanPath(path) // a component known by its folder
	}
	return dirOf(path)
}

func productInfo(code string, in installation, property string) (string, error) {
	product, err := windows.UTF16PtrFromString(code)
	if err != nil {
		return "", err
	}
	name, _ := windows.UTF16PtrFromString(property)
	value := ""
	if r := msiText(func(buf *uint16, n *uint32) uintptr {
		r, _, _ := msiGetProductInfoEx.Call(uintptr(unsafe.Pointer(product)), uintptr(unsafe.Pointer(in.account())),
			uintptr(in.context), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(buf)), uintptr(unsafe.Pointer(n)))
		return r
	}, &value); r != 0 {
		return "", msiError("MsiGetProductInfoEx "+property, r)
	}
	if value == "" {
		return "", fmt.Errorf("windows installer names no %s", property)
	}
	return value, nil
}

// msiText calls ask with a buffer, and once more with a larger one when the first is too small.
func msiText(ask func(buf *uint16, n *uint32) uintptr, out *string) uintptr {
	size := uint32(520)
	for {
		buf := make([]uint16, size)
		n := size
		r := ask(&buf[0], &n)
		if r == errMoreData && n+1 > size && n < maxInstallerTextChars {
			size = n + 1
			continue
		}
		if r == 0 {
			*out = windows.UTF16ToString(buf)
		}
		return r
	}
}

// packageFile is a package opened for reading.
type packageFile uint32

func openPackage(path string) (packageFile, error) {
	file, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var db uint32
	if r, _, _ := msiOpenDatabase.Call(uintptr(unsafe.Pointer(file)), 0, uintptr(unsafe.Pointer(&db))); r != 0 {
		return 0, msiError("MsiOpenDatabase", r)
	}
	return packageFile(db), nil
}

func (f packageFile) close() { _, _, _ = msiCloseHandle.Call(uintptr(f)) }

// rows runs a query for two columns.
func (f packageFile) rows(query string) ([][2]string, error) {
	sql, err := windows.UTF16PtrFromString(query)
	if err != nil {
		return nil, err
	}
	var view uint32
	if r, _, _ := msiDatabaseOpenView.Call(uintptr(f), uintptr(unsafe.Pointer(sql)), uintptr(unsafe.Pointer(&view))); r != 0 {
		return nil, msiError("MsiDatabaseOpenView", r)
	}
	defer msiCloseHandle.Call(uintptr(view))
	if r, _, _ := msiViewExecute.Call(uintptr(view), 0); r != 0 {
		return nil, msiError("MsiViewExecute", r)
	}
	var out [][2]string
	for len(out) < maxInstallerRows {
		var rec uint32
		switch r, _, _ := msiViewFetch.Call(uintptr(view), uintptr(unsafe.Pointer(&rec))); r {
		case 0:
		case errNoMoreItems:
			return out, nil
		default:
			return nil, msiError("MsiViewFetch", r)
		}
		var row [2]string
		var bad uintptr
		for i := range row {
			if r := msiText(func(buf *uint16, n *uint32) uintptr {
				r, _, _ := msiRecordGetString.Call(uintptr(rec), uintptr(i+1), uintptr(unsafe.Pointer(buf)), uintptr(unsafe.Pointer(n)))
				return r
			}, &row[i]); r != 0 {
				bad = r
			}
		}
		_, _, _ = msiCloseHandle.Call(uintptr(rec))
		if bad != 0 {
			return nil, msiError("MsiRecordGetString", bad)
		}
		out = append(out, row)
	}
	return nil, fmt.Errorf("the package lists more than %d entries", maxInstallerRows)
}

func msiError(call string, r uintptr) error { return fmt.Errorf("%s: %w", call, windows.Errno(r)) }
