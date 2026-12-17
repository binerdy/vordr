package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/hub"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/wire"
)

// vordr-hub show names the packages the host's agent.yaml holds, each with the operator's reason (ADR-0229).
func TestShowNamesHeldPackages(t *testing.T) {
	var out bytes.Buffer
	pending, security, installable, kept := 1, 0, 0, 1
	at := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	printShow(&out, hub.NodeView{Node: "pc", State: wire.StateApproved, ReportAt: &at, Pending: &pending, Security: &security,
		View: &wire.HostView{Pending: &pending, Security: &security, Installable: &installable, KeptBack: &kept,
			KeptBackWhy: protocol.KeptBackHeld, HeldPackages: []wire.HeldPackageView{{Name: "Example.BackupClient",
				From: "2.7.1", To: "3.2.0", Reason: "its server stays on 2.x"}}}}, time.UTC)
	for _, want := range []string{"1 kept back (held)", "Example.BackupClient 2.7.1 -> 3.2.0: its server stays on 2.x"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q is missing in:\n%s", want, out.String())
		}
	}
}

// vordr-hub show names the older copies no update removes (ADR-0235).
func TestShowNamesOlderCopies(t *testing.T) {
	var out bytes.Buffer
	none := 0
	at := time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC)
	printShow(&out, hub.NodeView{Node: "pc", State: wire.StateApproved, ReportAt: &at, Pending: &none, Security: &none,
		View: &wire.HostView{Pending: &none, Security: &none, Installable: &none,
			Capabilities: wire.Capabilities{RemoveOlder: []string{"Example.Free/1.0"}}, // ADR-0236
			OlderBeside: []wire.OlderVersionView{{Name: "Example.App", Version: "4.1.0", Newest: "4.1.1"},
				{Name: "Example.Free", Version: "1.0", Newest: "2.0", Removable: true},
				{Name: "Example.Used", Version: "1.0", Newest: "2.0", Blocked: []string{"in_use"}, UsedBy: []string{"service x"}}}}}, time.UTC)
	for _, want := range []string{"Example.App 4.1.0, with 4.1.1 installed beside it: uninstall it on the host\n",
		"Example.Free 1.0, with 2.0 installed beside it: a client can have it uninstalled\n",
		"Example.Used 1.0, with 2.0 installed beside it: uninstall it on the host (not from here: in_use, service x)\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q is missing in:\n%s", want, out.String())
		}
	}
}

// vordr-hub show names the reboot window with the zone it is meant in, also on a host without an install window
// (ADR-0187), and whether a reason opens it.
func TestPolicyTextNamesTheRebootWindowAndItsZone(t *testing.T) {
	p := wire.PolicySummary{RebootAllowed: true, TZ: "America/New_York", RebootWindowOnly: true,
		RebootWindow: &wire.WindowInfo{Days: []string{"mon", "tue"}, Start: "06:00", End: "16:00"}}
	want := "no installs, reboot allowed, reboot window mon,tue 06:00-16:00 America/New_York (shut also for a reason)"
	if got := policyText(p); got != want {
		t.Fatalf("policy text:\n%s\nwant\n%s", got, want)
	}
	p.TZ, p.RebootWindowOnly = "", false
	if got, want := policyText(p), "no installs, reboot allowed, reboot window mon,tue 06:00-16:00"; got != want {
		t.Fatalf("without a zone:\n%s\nwant\n%s", got, want)
	}
}

// It says how often the host takes an install: the plain interval, or install.burst in a row (ADR-0230).
func TestPolicyTextNamesTheIntervalAndTheBurst(t *testing.T) {
	for burst, want := range map[int]string{
		0: "no installs, at least 6 h between installs",
		5: "no installs, up to 5 installs in a row, one more every 6 h",
	} {
		if got := policyText(wire.PolicySummary{MinIntervalH: 6, InstallBurst: burst}); got != want {
			t.Errorf("burst %d: %q, want %q", burst, got, want)
		}
	}
}
