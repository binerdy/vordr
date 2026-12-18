package secinv

import (
	"slices"
	"testing"
)

// The inventory says where the search went and what it left out, so that the hub can tell a library that is gone from
// one the search never saw (ADR-0239).
func TestTheInventorySaysWhereTheSearchWent(t *testing.T) {
	f := findingsServer()
	f.link(`D:\Apps\cache`, `E:\cache`)
	f.dir(`C:\ProgramData\Locked`)
	f.unreadable[pathKey(`C:\ProgramData\Locked`)] = true

	s := reported(t, f, Scopes{}).Scan

	for _, want := range []SearchedFolder{{`C:\Program Files`, true}, {`D:\Apps`, true}, {`C:\Windows\System32`, false}} {
		if !slices.Contains(s.Searched, want) {
			t.Errorf("searched %+v, want %+v among them", s.Searched, want)
		}
	}
	if !slices.Contains(s.Excluded, `C:\Windows`) {
		t.Errorf("excluded %v, want C:\\Windows", s.Excluded)
	}
	if !slices.Contains(s.Unsearched, `D:\Apps\cache`) || !slices.Contains(s.Unsearched, `C:\ProgramData\Locked`) || s.UnsearchedCut {
		t.Errorf("unsearched %v, cut %v", s.Unsearched, s.UnsearchedCut)
	}
}

// Beyond MaxUnsearched nothing is listed and nothing counts as gone; the inventory stays within the hub's bounds.
func TestTheListOfWhatTheSearchLeftOutIsBounded(t *testing.T) {
	var list []string
	cut := false
	for i := range MaxUnsearched + 1 {
		skip(&list, &cut, `D:\Apps\link`+string(rune('a'+i%26)))
	}
	if !cut || list != nil {
		t.Errorf("cut %v with %d entries", cut, len(list))
	}
}

func TestALibraryTheSearchWentPastIsGoneAtTheHub(t *testing.T) {
	f := findingsServer()
	f.link(`D:\Apps\cache`, `E:\cache`)
	f.dir(`D:\Apps\locked`)
	f.unreadable[pathKey(`D:\Apps\locked`)] = true
	in := reported(t, f, Scopes{})
	incomplete, cut, older := in, in, in
	incomplete.Warnings = append(slices.Clone(in.Warnings), WarnScanIncomplete)
	cut.Scan.UnsearchedCut = true
	older.Scan.Searched = nil
	lib := func(path string) Finding {
		return Finding{Software: "openssl", Vendor: "openssl", Version: "3.0.13", Paths: []string{path}}
	}
	deleted := lib(`d:\apps\web10\old\libcrypto-3-x64.dll`)
	cases := []struct {
		name   string
		in     Inventory
		fd     Finding
		status string
	}{
		{"deleted from a folder searched with its subfolders", in, deleted, gone},
		{"deleted from System32, searched without subfolders", in, lib(`c:\windows\system32\libssl-3-x64.dll`), gone},
		{"below System32: not searched", in, lib(`c:\windows\system32\sub\libssl-3-x64.dll`), StatusUnknown},
		{"elsewhere below Windows: excluded", in, lib(`c:\windows\temp\libssl-3-x64.dll`), StatusUnknown},
		{"behind a junction", in, lib(`d:\apps\cache\libssl-3-x64.dll`), StatusUnknown},
		{"in a folder the search could not read", in, lib(`d:\apps\locked\libssl-3-x64.dll`), StatusUnknown},
		{"in a folder the search did not go to", in, lib(`f:\data\libssl-3-x64.dll`), StatusUnknown},
		{"a file the search does not collect", in, Finding{Software: "proxy", Version: "1.0",
			Paths: []string{`d:\apps\proxy\proxy.exe`}}, StatusUnknown},
		{"the search ran out of time", incomplete, deleted, StatusUnknown},
		{"the list of what it left out is cut", cut, deleted, StatusUnknown},
		{"an agent before it says nothing of the search", older, deleted, StatusUnknown},
	}
	for _, c := range cases {
		got := Match(c.in, []Finding{c.fd}, now)
		switch {
		case len(got) != 1:
			t.Errorf("%s: %+v", c.name, got)
		case c.status == gone:
			// Fixed or not found, as another OpenSSL is on the host or not; the path is gone either way.
			if e := got[0].Evidence[0]; got[0].Status == StatusUnknown || got[0].Status == StatusPresent || e.Exists == nil || *e.Exists {
				t.Errorf("%s: %s %+v", c.name, got[0].Status, e)
			}
		case got[0].Status != c.status:
			t.Errorf("%s: %+v", c.name, got)
		}
	}
}

// gone stands for a path the hub takes as not there.
const gone = "gone"

// OpenSSL 4 renamed its libraries; those of OpenSSL 3 left in its folder are no part of it, and its update leaves them.
func TestLibrariesBesideAnotherMajorVersionAreLeftovers(t *testing.T) {
	setup := func() *fakeSys {
		f := findingsServer()
		f.product("OpenSSL 4.1.0 Light (64-bit)", "4.1.0", `C:\Program Files\OpenSSL`)
		f.file(`C:\Program Files\OpenSSL\bin\openssl.exe`, "MZ exe").version = VersionInfo{FileVersion: "4.1.0.0"}
		f.file(`C:\Program Files\OpenSSL\bin\libcrypto-4-x64.dll`, "MZ 4").version = VersionInfo{FileVersion: "4.1.0.0"}
		f.file(`C:\Program Files\OpenSSL\bin\libcrypto-3-x64.dll`, "MZ 3").version = VersionInfo{FileVersion: "3.6.2.0"}
		f.winget.Packages = append(f.winget.Packages, WingetPackage{ID: "ShiningLight.OpenSSL.Light",
			Name: "OpenSSL 4.1.0 Light (64-bit)", Installed: "4.1.0", Available: "4.1.1", Source: "winget"})
		return f
	}
	old := Finding{Software: "openssl", Vendor: "openssl", Version: "3.6.2.0",
		Paths: []string{`c:\program files\openssl\bin\libcrypto-3-x64.dll`}}
	scopes := Scopes{Allowed: []string{"programs"}}

	got := check(t, setup(), scopes, old)
	if got.Status != StatusPresent || kind(got) != KindRemoveCandidate || got.Remedy.Reason != ReasonNoRemoveVerb {
		t.Errorf("leftover: %s %+v", got.Status, got.Remedy)
	}
	hub := Match(reported(t, setup(), scopes), []Finding{old}, now)
	if jsonOf(t, hub[0]) != jsonOf(t, got) {
		t.Errorf("hub %s\nhost %s", jsonOf(t, hub[0]), jsonOf(t, got))
	}

	loaded := setup()
	loaded.modules = []Module{{Path: `c:\program files\openssl\bin\libcrypto-3-x64.dll`, Label: "tool.exe (PID 42)"}}
	if got := check(t, loaded, scopes, old); kind(got) == KindRemoveCandidate {
		t.Errorf("a library a process loaded is no leftover: %+v", got.Remedy)
	}

	current := Finding{Software: "openssl", Vendor: "openssl", Version: "4.1.0.0",
		Paths: []string{`c:\program files\openssl\bin\libcrypto-4-x64.dll`}}
	if got := check(t, setup(), scopes, current); kind(got) != KindWingetUpgrade {
		t.Errorf("the product's own library: %+v", got.Remedy)
	}
}
