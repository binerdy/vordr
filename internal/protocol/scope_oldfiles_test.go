package protocol

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

// An old_files scope names the id of a folder in agent.yaml, nothing that could be a path or a pattern (ADR-0248).
func TestOldFilesScope(t *testing.T) {
	for s, ok := range map[string]bool{
		"old_files:web-logs":                   true,
		"old_files:tmp_1":                      true,
		"old_files:" + strings.Repeat("a", 32): true,
		"old_files:" + strings.Repeat("a", 33): false,
		"old_files:Web-Logs":                   false,
		"old_files:-logs":                      false,
		"old_files:logs/old":                   false,
		`old_files:C:\inetpub\logs`:            false,
		"old_files:*.log":                      false,
		"old_files:../logs":                    false,
		"old_files:":                           false,
	} {
		sc, got := ParseScope(s)
		if got != ok || ok && (sc.Kind != ScopeOldFiles || sc.String() != s || !sc.Removes()) {
			t.Errorf("%q: %+v %v, want %v", s, sc, got, ok)
		}
	}
}

// Only remove carries it.
func TestOldFilesScopeInAJob(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)
	for verb, want := range map[Verb]InvalidReason{VerbRemove: InvalidNone, VerbInstall: InvalidBadParameters,
		VerbCheck: InvalidBadParameters} {
		j := Job{ID: "j1", Node: "n", Verb: verb, Scope: "old_files:web-logs", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
		sj, err := SignJob(j, func(b []byte) []byte { return ed25519.Sign(priv, b) })
		if err != nil {
			t.Fatal(err)
		}
		if _, got := VerifyJob(sj, pub, "n", now, NewReplayGuard()); got != want {
			t.Errorf("%s: %q, want %q", verb, got, want)
		}
	}
}
