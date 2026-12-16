package policy

import (
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/protocol"
)

const heldClient = "{source: winget-package, package: Example.BackupClient, reason: its server stays on 2.x}"

// install.hold names winget packages no install takes (ADR-0229). An entry that would hold nothing - another system,
// another source, an id winget cannot have, none or an unreadable reason - is refused: the operator relies on it.
func TestHold(t *testing.T) {
	defer func(was string) { goos = was }(goos)
	goos = "windows"
	cfg, issues := Parse([]byte("install: {hold: [" + heldClient + "]}\n"))
	if len(issues) != 0 {
		t.Fatalf("issues: %v", issues)
	}
	want := map[string]string{"example.backupclient": "its server stays on 2.x"}
	if got := cfg.Install.HeldWinget(); !maps.Equal(got, want) {
		t.Fatalf("held: %v", got)
	}

	entry := func(source, pkg, reason string) string {
		return fmt.Sprintf("{source: %s, package: %q, reason: %q}", source, pkg, reason)
	}
	many := make([]string, protocol.MaxHolds+1)
	for i := range many {
		many[i] = entry("winget-package", fmt.Sprintf("Example.App%d", i), "r")
	}
	for name, c := range map[string]struct{ system, hold, field, says string }{
		"on Linux":      {"linux", heldClient, "install.hold[0].source", "would hold nothing"},
		"apt":           {"windows", entry("apt-package", "gitlab-ce", "r"), "install.hold[0].source", "apt-mark hold gitlab-ce"},
		"apt on Linux":  {"linux", entry("apt-package", "gitlab-ce", "r"), "install.hold[0].source", "apt-mark hold gitlab-ce"},
		"no source":     {"windows", "{package: Example.App, reason: r}", "install.hold[0].source", "unknown"},
		"no package id": {"windows", entry("winget-package", "Example App; rm", "r"), "install.hold[0].package", "not a valid"},
		"no package":    {"windows", "{source: winget-package, reason: r}", "install.hold[0].package", "not a valid"},
		"twice, in another case": {"windows", heldClient + ", " + entry("winget-package", "EXAMPLE.backupclient", "r"),
			"install.hold[1].package", "twice"},
		"no reason":    {"windows", "{source: winget-package, package: Example.App}", "install.hold[0].reason", "missing"},
		"blank reason": {"windows", entry("winget-package", "Example.App", "  "), "install.hold[0].reason", "missing"},
		"a reason too long": {"windows", entry("winget-package", "Example.App", strings.Repeat("r", protocol.MaxHoldReasonLen+1)),
			"install.hold[0].reason", "longer than"},
		"a reason of two lines": {"windows", entry("winget-package", "Example.App", "one\ntwo"), "install.hold[0].reason",
			"control character"},
		"too many": {"windows", strings.Join(many, ", "), "install.hold", "at most"},
	} {
		goos = c.system
		_, issues := Parse([]byte("install: {hold: [" + c.hold + "]}\n"))
		if len(issues) != 1 || issues[0].Field != c.field || !strings.Contains(issues[0].Message, c.says) {
			t.Errorf("%s: issues = %v, want one on %s saying %q", name, issues, c.field, c.says)
		}
	}
}

// An app whose package is held would have a button that never changes anything: refused, one of the two goes.
func TestHoldAndAppOfTheSamePackage(t *testing.T) {
	defer func(was string) { goos = was }(goos)
	goos = "windows"
	raw := "apps: [{id: client, name: Client, source: winget-package, package: %s}]\ninstall: {hold: [" + heldClient + "]}\n"
	_, issues := Parse([]byte(fmt.Sprintf(raw, "example.BackupClient")))
	if len(issues) != 1 || issues[0].Field != "apps[0].package" || !strings.Contains(issues[0].Message, "install.hold") {
		t.Fatalf("issues = %v, want one on apps[0].package", issues)
	}
	if _, issues := Parse([]byte(fmt.Sprintf(raw, "Example.Other"))); len(issues) != 0 {
		t.Fatalf("another package: issues = %v", issues)
	}
}
