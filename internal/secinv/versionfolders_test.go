package secinv

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"
)

const edgeKey = `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Microsoft Edge`

// browsersServer: the test server with the browsers in version folders, as they keep them after an update - Chrome
// with its current version folder, Edge with its own and without an entry in winget.
func browsersServer() *fakeSys {
	f := findingsServer()
	f.dir(`C:\Program Files\Google\Chrome\Application\158.0.8127.37`)
	f.dir(`C:\Program Files\Google\Chrome\Application\SetupMetrics`)
	f.file(`C:\Program Files\Google\Chrome\Application\158.0.8127.37\chrome_pwa_launcher.exe`, "MZ pwa").version =
		VersionInfo{FileVersion: "158.0.8127.37"}
	f.file(`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, "MZ edge").version = VersionInfo{
		FileVersion: "159.0.4402.72"}
	f.dir(`C:\Program Files (x86)\Microsoft\Edge\Application\159.0.4402.72`)
	f.products = append(f.products, InstalledProduct{Name: "Microsoft Edge", Version: "159.0.4402.72",
		Publisher: "Microsoft Corporation", Location: `C:\Program Files (x86)\Microsoft\Edge\Application`, Key: edgeKey})
	return f
}

func productNamed(t *testing.T, in Inventory, name string) InstalledProduct {
	t.Helper()
	i := slices.IndexFunc(in.Products, func(p InstalledProduct) bool { return p.Name == name })
	if i < 0 {
		t.Fatalf("no product %s in %+v", name, in.Products)
	}
	return in.Products[i]
}

// The inventory names the version folders in a product's install folder, and only those; none where there are none,
// where the folder cannot be read, or beyond MaxVersionFolders (ADR-0253).
func TestTheInventoryListsTheVersionFoldersOfAProduct(t *testing.T) {
	f := browsersServer()
	f.product("Locked Tool", "1.0", `C:\Program Files\Locked`)
	f.dir(`C:\Program Files\Locked\1.0`)
	f.unreadable[pathKey(`C:\Program Files\Locked`)] = true
	f.product("Many Versions", "1.40", `C:\Program Files\Many`)
	for i := range MaxVersionFolders + 1 {
		f.dir(fmt.Sprintf(`C:\Program Files\Many\1.%d`, i))
	}
	f.product("Removable", "1.0", `E:\Portable`)
	f.dir(`E:\Portable\1.0`)

	in := reported(t, f, Scopes{})

	want := map[string][]string{"Google Chrome": {"158.0.8127.37"}, "Microsoft Edge": {"159.0.4402.72"},
		"7-Zip 23.01 (x64)": nil, "Locked Tool": nil, "Many Versions": nil, "Removable": nil}
	for name, folders := range want {
		if got := productNamed(t, in, name).VersionFolders; !slices.Equal(got, folders) {
			t.Errorf("%s: version folders %v, want %v", name, got, folders)
		}
	}
}

// At the hub a path in a version folder the inventory does not list is gone, so a finding of a browser that updated
// itself is fixed; what the inventory cannot tell stays unknown and says that a newer version is installed.
func TestAVersionFolderTheInventoryDoesNotListIsGoneAtTheHub(t *testing.T) {
	in := reported(t, browsersServer(), Scopes{Allowed: []string{"programs"}})
	still := browsersServer()
	still.dir(`C:\Program Files\Google\Chrome\Application\156.0.8078.80`)
	stillThere := reported(t, still, Scopes{Allowed: []string{"programs"}})
	helper := browsersServer()
	helper.product("Chrome Helper", "1.0", `C:\Program Files\Google\Chrome\Application\156.0.8078.80\helper`)
	withHelper := reported(t, helper, Scopes{Allowed: []string{"programs"}})
	older := in
	older.Products = slices.Clone(in.Products)
	for i := range older.Products {
		older.Products[i].VersionFolders = nil // an agent before ADR-0253
	}

	chrome := Finding{Software: "chrome", Vendor: "google", Version: "156.0.8078.80", Paths: []string{
		`c:\program files\google\chrome\application\156.0.8078.80\chrome_pwa_launcher.exe`,
		`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{00000000-0000-0000-0000-000000000156}`}}
	edge := Finding{Software: "edge_chromium-based", Vendor: "microsoft", Version: "157.0.4341.42", Paths: []string{
		`c:\program files (x86)\microsoft\edge\application\157.0.4341.42\msedge.exe`,
		`HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Microsoft Edge`}}
	current := Finding{Software: "chrome", Vendor: "google", Version: "158.0.8127.37", Paths: []string{
		`c:\program files\google\chrome\application\158.0.8127.37\chrome_pwa_launcher.exe`}}
	notAVersion := Finding{Software: "chrome", Vendor: "google", Version: "156.0.8078.80", Paths: []string{
		`c:\program files\google\chrome\application\setupmetrics\old\chrome_pwa_launcher.exe`}}

	cases := []struct {
		name   string
		in     Inventory
		fd     Finding
		status string
		reason string // of the remedy, "" for none
	}{
		{"the old version folder of Chrome is gone", in, chrome, StatusFixed, ""},
		{"the old version folder of Edge is gone, its entry is newer", in, edge, StatusFixed, ""},
		{"the old version folder is still there", stillThere, chrome, StatusUnknown, ReasonInstalledNewer},
		{"a product lies in the old version folder", withHelper, chrome, StatusUnknown, ReasonInstalledNewer},
		{"an agent before it lists no version folders", older, chrome, StatusUnknown, ReasonInstalledNewer},
		{"an agent before it, Edge's entry is newer", older, edge, StatusUnknown, ReasonInstalledNewer},
		{"in the current version folder", in, current, StatusPresent, ""},
		{"in a folder that is no version", in, notAVersion, StatusUnknown, ReasonInstalledNewer},
	}
	for _, c := range cases {
		got := Match(c.in, []Finding{c.fd}, now)
		if len(got) != 1 {
			t.Fatalf("%s: %+v", c.name, got)
		}
		reason := ""
		if got[0].Remedy != nil {
			reason = got[0].Remedy.Reason
		}
		if got[0].Status != c.status || reason != c.reason {
			t.Errorf("%s: %s with remedy %+v, want %s %q", c.name, got[0].Status, got[0].Remedy, c.status, c.reason)
		}
		if c.status == StatusFixed && (got[0].Evidence[0].Exists == nil || *got[0].Evidence[0].Exists) {
			t.Errorf("%s: evidence %+v, want the path gone", c.name, got[0].Evidence[0])
		}
	}
}

// On the host the agent reads the path itself and comes to the same answer as the hub.
func TestTheHostSeesTheOldVersionFolderGoneAsTheHub(t *testing.T) {
	chrome := Finding{Software: "chrome", Vendor: "google", Version: "156.0.8078.80", Paths: []string{
		`c:\program files\google\chrome\application\156.0.8078.80\chrome_pwa_launcher.exe`}}
	host := Run(context.Background(), browsersServer(), Options{Roots: []string{`D:\Apps`, `D:\Orphan`},
		Findings: []Finding{chrome}, Now: func() time.Time { return now }})
	hub := Match(reported(t, browsersServer(), Scopes{}), []Finding{chrome}, now)
	if h, b := jsonOf(t, host.Findings[0]), jsonOf(t, hub[0]); h != b || hub[0].Status != StatusFixed {
		t.Errorf("host %s\n hub %s", h, b)
	}
}

// A finding nothing can decide says that a newer version is installed only when one is: an older product keeps the
// remedy it had.
func TestAnUndecidedFindingSaysANewerVersionIsInstalledOnlyWhenOneIs(t *testing.T) {
	in := reported(t, findingsServer(), Scopes{Allowed: []string{"programs"}})
	share := `\\server.invalid\share\chrome.exe`
	for _, c := range []struct {
		version, kind, reason string
	}{
		{"157.0.1.1", KindManual, ReasonInstalledNewer},
		{"158.0.8127.37", KindWingetUpgrade, ""},
		{"159.0.0.1", KindWingetUpgrade, ""},
	} {
		got := Match(in, []Finding{{Software: "chrome", Vendor: "google", Version: c.version, Paths: []string{share}}}, now)
		if r := got[0].Remedy; r == nil || r.Kind != c.kind || r.Reason != c.reason {
			t.Errorf("chrome %s at a share: %s %+v, want %s %q", c.version, got[0].Status, r, c.kind, c.reason)
		}
	}
}
