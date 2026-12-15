package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/hybrid"
)

func testManifest(t *testing.T, m Manifest) ([]byte, []byte, ed25519.PublicKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw, SignManifest(raw, func(b []byte) []byte { return ed25519.Sign(priv, b) }), pub
}

// Releases compare as numbers, X.Y.Z only; anything else never counts as newer.
func TestNewerRelease(t *testing.T) {
	cases := []struct {
		a, b  string
		newer bool
	}{
		{"0.7.3", "0.7.2", true}, {"0.7.10", "0.7.9", true}, {"1.0.0", "0.99.99", true}, {"0.8.0", "0.7.99", true},
		{"0.7.2", "0.7.2", false}, {"0.7.1", "0.7.2", false}, {"0.7.9", "0.7.10", false},
		{"0.8.0-dev", "0.7.2", false}, {"0.7.3", "2023.11.14-1200", false}, {"07.3.0", "0.7.2", false}, {"", "0.7.2", false},
	}
	for _, c := range cases {
		if got := NewerRelease(c.a, c.b); got != c.newer {
			t.Errorf("NewerRelease(%q, %q) = %v", c.a, c.b, got)
		}
	}
	if !IsRelease("0.7.2") || IsRelease("0.11.1-test") || IsRelease("2023.11.14-1200") {
		t.Error("IsRelease")
	}
	m := goodManifest()
	raw, sig, pub := testManifest(t, m)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, ok := VerifyManifestWith(raw, sig, [][]byte{other, pub}); !ok {
		t.Error("the second key signed it")
	}
	if _, ok := VerifyManifestWith(raw, sig, [][]byte{other}); ok {
		t.Error("no key signed it")
	}
}

func goodManifest() Manifest {
	sum := sha256.Sum256([]byte("binary"))
	return Manifest{Version: "0.7.0", Issued: time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC),
		Binaries: []ManifestBinary{{OS: "linux", Arch: "amd64", File: "vordr-agent-linux-amd64",
			SHA256: hex.EncodeToString(sum[:]), Size: 6}}}
}

func TestManifestSignature(t *testing.T) {
	raw, sig, key := testManifest(t, goodManifest())
	m, ok := VerifyManifest(raw, sig, key)
	if !ok || m.Version != "0.7.0" {
		t.Fatalf("good manifest: %+v %v", m, ok)
	}
	if b, ok := m.For("linux", "amd64"); !ok || b.File != "vordr-agent-linux-amd64" {
		t.Fatalf("for linux/amd64: %+v", b)
	}
	if _, ok := m.For("linux", "arm64"); ok {
		t.Fatal("found a build that is not there")
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	tampered := []byte(strings.Replace(string(raw), "0.7.0", "0.7.1", 1))
	for name, c := range map[string]struct {
		raw, sig []byte
		key      []byte
	}{
		"other key": {raw, sig, other},
		"tampered":  {tampered, sig, key},
		"no sig":    {raw, nil, key},
		"no key":    {raw, sig, nil},
	} {
		if _, ok := VerifyManifest(c.raw, c.sig, c.key); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Signed but malformed: still refused (a signed manifest naming "../" or no hash must not reach the agent's disk).
func TestManifestFields(t *testing.T) {
	for name, change := range map[string]func(*Manifest){
		"path in file": func(m *Manifest) { m.Binaries[0].File = "../../usr/bin/x" },
		"short hash":   func(m *Manifest) { m.Binaries[0].SHA256 = "abcd" },
		"no size":      func(m *Manifest) { m.Binaries[0].Size = 0 },
		"huge":         func(m *Manifest) { m.Binaries[0].Size = MaxBinarySize + 1 },
		"no version":   func(m *Manifest) { m.Version = "" },
		"no binaries":  func(m *Manifest) { m.Binaries = nil },
	} {
		m := goodManifest()
		change(&m)
		raw, sig, key := testManifest(t, m)
		if _, ok := VerifyManifest(raw, sig, key); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAgentUpdateJobParameters(t *testing.T) {
	sig := make([]byte, ed25519.SignatureSize)
	hsig, hkey := make([]byte, hybrid.SignatureSize), make([]byte, hybrid.PublicKeySize)
	token := strings.Repeat("ab", 24)
	m := []byte("{}")
	cases := map[string]struct {
		j  Job
		ok bool
	}{
		"complete":          {Job{Verb: VerbAgentUpdate, Manifest: m, ManifestSig: sig, Token: token}, true},
		"hybrid":            {Job{Verb: VerbAgentUpdate, Manifest: m, ManifestSig: hsig, Token: token}, true},
		"hybrid with key":   {Job{Verb: VerbAgentUpdate, Manifest: m, ManifestSig: hsig, ManifestKey: hkey, Token: token}, true},
		"Ed25519 with key":  {Job{Verb: VerbAgentUpdate, Manifest: m, ManifestSig: sig, ManifestKey: hkey, Token: token}, false},
		"short key":         {Job{Verb: VerbAgentUpdate, Manifest: m, ManifestSig: hsig, ManifestKey: hkey[:32], Token: token}, false},
		"odd signature":     {Job{Verb: VerbAgentUpdate, Manifest: m, ManifestSig: sig[:10], Token: token}, false},
		"install with key":  {Job{Verb: VerbInstall, Scope: "all", ManifestKey: hkey}, false},
		"no token":          {Job{Verb: VerbAgentUpdate, Manifest: []byte("{}"), ManifestSig: sig}, false},
		"bad token":         {Job{Verb: VerbAgentUpdate, Manifest: []byte("{}"), ManifestSig: sig, Token: "x"}, false},
		"no manifest":       {Job{Verb: VerbAgentUpdate, ManifestSig: sig, Token: token}, false},
		"install with one":  {Job{Verb: VerbInstall, Scope: "all", Token: token}, false},
		"check with a file": {Job{Verb: VerbCheck, Manifest: []byte("{}")}, false},
	}
	for name, c := range cases {
		if got := validParameters(c.j); got != c.ok {
			t.Errorf("%s: %v, want %v", name, got, c.ok)
		}
	}
}

func hybridKey(t *testing.T, b byte) *hybrid.PrivateKey {
	t.Helper()
	k, err := hybrid.NewPrivateKey(bytes.Repeat([]byte{b}, hybrid.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// A hybrid operator key verifies a hybrid signature only; an Ed25519 key its Ed25519 signature only (ADR-0223).
func TestHybridManifestSignature(t *testing.T) {
	k := hybridKey(t, 1)
	raw, _ := json.Marshal(goodManifest())
	hsig := SignManifest(raw, k.Sign)
	csig := SignManifest(raw, k.SignClassical)
	if _, ok := VerifyManifest(raw, hsig, k.Public()); !ok {
		t.Fatal("hybrid signature, hybrid key: refused")
	}
	if _, ok := VerifyManifest(raw, csig, k.Classical()); !ok {
		t.Fatal("Ed25519 signature, Ed25519 key: refused")
	}
	if _, ok := VerifyManifest(raw, csig, k.Public()); ok {
		t.Fatal("a hybrid key took the Ed25519 signature alone")
	}
	if _, ok := VerifyManifest(raw, hsig, k.Classical()); ok {
		t.Fatal("an Ed25519 key took a hybrid signature")
	}
}

// How an agent checks a release (ADR-0225): it learns the operator's hybrid key from the first hybrid release whose
// Ed25519 part it pins, and from then on takes only hybrid signatures of that key.
func TestVerifyReleaseLearnsAndThenRequiresTheHybridKey(t *testing.T) {
	op, other := hybridKey(t, 2), hybridKey(t, 3)
	raw, _ := json.Marshal(goodManifest())
	hsig, csig := SignManifest(raw, op.Sign), SignManifest(raw, op.SignClassical)
	pinnedEd := []OperatorKey{{Pinned: op.Classical()}}

	if _, _, learned, ok := VerifyRelease(raw, csig, nil, pinnedEd); !ok || learned != nil {
		t.Fatalf("Ed25519 pin, Ed25519 signature: ok %v, learned %v", ok, learned != nil)
	}
	_, matched, learned, ok := VerifyRelease(raw, hsig, op.Public(), pinnedEd)
	if !ok || !bytes.Equal(learned, op.Public()) || !bytes.Equal(matched.Pinned, op.Classical()) {
		t.Fatalf("Ed25519 pin, hybrid signature with its key: ok %v, learned %v", ok, learned != nil)
	}
	if _, _, _, ok := VerifyRelease(raw, hsig, nil, pinnedEd); ok {
		t.Fatal("a hybrid signature without the key that made it was taken by an Ed25519 pin")
	}
	// Another operator's hybrid key does not extend the pinned key, even with its own valid signature.
	if _, _, _, ok := VerifyRelease(raw, SignManifest(raw, other.Sign), other.Public(), pinnedEd); ok {
		t.Fatal("a foreign hybrid key was learned")
	}

	learnedKeys := []OperatorKey{{Pinned: op.Classical(), Learned: op.Public()}}
	if _, _, learned, ok := VerifyRelease(raw, hsig, op.Public(), learnedKeys); !ok || learned != nil {
		t.Fatalf("learned key, hybrid signature: ok %v, learned again %v", ok, learned != nil)
	}
	if _, _, _, ok := VerifyRelease(raw, csig, nil, learnedKeys); ok {
		t.Fatal("downgrade: the Ed25519 signature alone was taken after the hybrid key was learned")
	}
	pinnedHybrid := []OperatorKey{{Pinned: op.Public()}}
	if _, _, _, ok := VerifyRelease(raw, csig, nil, pinnedHybrid); ok {
		t.Fatal("a hybrid pin took the Ed25519 signature alone")
	}
	if _, _, learned, ok := VerifyRelease(raw, hsig, nil, pinnedHybrid); !ok || learned != nil {
		t.Fatal("a hybrid pin refused the hybrid signature")
	}
	// A damaged record: a hybrid key was learned, which one is unknown. Ed25519 alone is refused, a hybrid signature
	// by a key that extends the pin is learned again.
	damaged := []OperatorKey{{Pinned: op.Classical(), HybridOnly: true}}
	if _, _, _, ok := VerifyRelease(raw, csig, nil, damaged); ok {
		t.Fatal("an Ed25519 signature alone was taken although a hybrid key was learned before")
	}
	if _, _, learned, ok := VerifyRelease(raw, hsig, op.Public(), damaged); !ok || !bytes.Equal(learned, op.Public()) {
		t.Fatal("the hybrid key was not learned again after a damaged record")
	}
	// The backup key is tried after the main key.
	two := []OperatorKey{{Pinned: other.Classical()}, {Pinned: op.Classical()}}
	if _, matched, _, ok := VerifyRelease(raw, csig, nil, two); !ok || !bytes.Equal(matched.Pinned, op.Classical()) {
		t.Fatal("the second key was not tried")
	}
}
