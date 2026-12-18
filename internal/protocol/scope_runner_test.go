package protocol

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

// A runner scope names a hash of the runner's folder and a version, nothing that could be a path (ADR-0238).
func TestRunnerScope(t *testing.T) {
	for s, ok := range map[string]bool{
		"runner:0123456789ab/4.273.0":                           true,
		"runner:0123456789ab/4.273":                             true,
		"runner:0123456789ab/4.273.0.1":                         true,
		"runner:0123456789ab/4":                                 false,
		"runner:0123456789ab/4.273.0.1.2":                       false,
		"runner:0123456789AB/4.273.0":                           false,
		"runner:0123456789a/4.273.0":                            false,
		"runner:0123456789abc/4.273.0":                          false,
		"runner:0123456789ab/4.273.0-rc1":                       false,
		"runner:0123456789ab/../4.273.0":                        false,
		"runner:C:\\agents\\a1/4.273.0":                         false,
		"runner:0123456789ab/" + strings.Repeat("1", 10) + ".0": false,
		"runner:": false,
	} {
		sc, got := ParseScope(s)
		if got != ok || ok && (sc.Kind != ScopeRunner || sc.String() != s || !ValidRunnerVersion(sc.Package) || !sc.Removes()) {
			t.Errorf("%q: %+v %v, want %v", s, sc, got, ok)
		}
	}
}

// Only remove carries it.
func TestRunnerScopeInAJob(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)
	for verb, want := range map[Verb]InvalidReason{VerbRemove: InvalidNone, VerbInstall: InvalidBadParameters,
		VerbCheck: InvalidBadParameters} {
		j := Job{ID: "j1", Node: "n", Verb: verb, Scope: "runner:0123456789ab/4.273.0", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
		sj, err := SignJob(j, func(b []byte) []byte { return ed25519.Sign(priv, b) })
		if err != nil {
			t.Fatal(err)
		}
		if _, got := VerifyJob(sj, pub, "n", now, NewReplayGuard()); got != want {
			t.Errorf("%s: %q, want %q", verb, got, want)
		}
	}
}
