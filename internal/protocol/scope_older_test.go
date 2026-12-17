package protocol

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

// An older scope names winget's package and the version of the copy, nothing else (ADR-0236).
func TestOlderScope(t *testing.T) {
	for s, ok := range map[string]bool{
		"older:Example.App/4.1.0":                        true,
		"older:Example.App.LTS/2025-01_rc1+b2":           true,
		"older:Example.App":                              false,
		"older:Example.App/":                             false,
		"older:/4.1.0":                                   false,
		"older:Example.App/4.1.0/x":                      false,
		"older:Example.App/4.1.0 (beta)":                 false,
		"older:Example.App/..\\x":                        false,
		"older:-x/1":                                     false,
		"older:Example.App/-x":                           false,
		"older:":                                         false,
		"older:Example.App/" + strings.Repeat("1", 65):   false,
		"older:{11111111-1111-4111-8111-111111111111}/1": false,
	} {
		sc, got := ParseScope(s)
		if got != ok || ok && (sc.Kind != ScopeOlder || sc.String() != s || !ValidOlderCopy(sc.Package) || !sc.Removes()) {
			t.Errorf("%q: %+v %v, want %v", s, sc, got, ok)
		}
	}
}

// Only remove carries it.
func TestOlderScopeInAJob(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)
	for verb, want := range map[Verb]InvalidReason{VerbRemove: InvalidNone, VerbInstall: InvalidBadParameters,
		VerbCheck: InvalidBadParameters} {
		j := Job{ID: "j1", Node: "n", Verb: verb, Scope: "older:Example.App/4.1.0", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
		sj, err := SignJob(j, func(b []byte) []byte { return ed25519.Sign(priv, b) })
		if err != nil {
			t.Fatal(err)
		}
		if _, got := VerifyJob(sj, pub, "n", now, NewReplayGuard()); got != want {
			t.Errorf("%s: %q, want %q", verb, got, want)
		}
	}
}
