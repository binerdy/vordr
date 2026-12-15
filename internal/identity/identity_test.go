package identity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/psewar/vordr/internal/hybrid"
)

func TestLoadOrCreateKeepsKey(t *testing.T) {
	dir := t.TempDir()
	a, created, err := LoadOrCreate(dir)
	if err != nil || !created {
		t.Fatalf("first: created=%v err=%v", created, err)
	}
	b, created, err := LoadOrCreate(dir)
	if err != nil || created {
		t.Fatalf("second: created=%v err=%v", created, err)
	}
	if a.Fingerprint() != b.Fingerprint() || len(a.Fingerprint()) != 64 {
		t.Fatalf("fingerprints differ: %s / %s", a.Fingerprint(), b.Fingerprint())
	}
	pub, _ := base64.StdEncoding.DecodeString(b.PublicB64())
	if !hybrid.Verify(pub, []byte("challenge"), a.Sign([]byte("challenge"))) {
		t.Fatal("signature of the first instance does not verify with the reloaded key")
	}
	classical, _ := base64.StdEncoding.DecodeString(b.ClassicalB64())
	if !ed25519.Verify(classical, []byte("challenge"), a.SignClassical([]byte("challenge"))) {
		t.Fatal("the Ed25519 signature of the first instance does not verify with the reloaded Ed25519 key")
	}
	if a.ClassicalFingerprint() == a.Fingerprint() || a.ClassicalFingerprint() != Fingerprint(a.Classical()) {
		t.Fatal("the two fingerprints do not name the two keys")
	}
	info, err := os.Stat(filepath.Join(dir, keyFile))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("key file mode %v, want 0600", perm)
	}
}

// A key file an agent before ADR-0223 wrote keeps its Ed25519 key: the hybrid key adds the ML-DSA half derived from
// the same seed (ADR-0224), so a hub that registered the Ed25519 key recognises the host.
func TestAnOlderKeyFileKeepsItsEd25519Key(t *testing.T) {
	dir := t.TempDir()
	seed := bytes.Repeat([]byte{9}, ed25519.SeedSize)
	blob, err := protect(seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, keyFile), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	id, found, err := Load(dir)
	if err != nil || !found {
		t.Fatalf("found %v, err %v", found, err)
	}
	want := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if !bytes.Equal(id.Classical(), want) || !hybrid.Extends(id.Public(), want) {
		t.Fatal("the Ed25519 key of an existing key file changed")
	}
}

func TestLoadAtNeverCreates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hub.key")
	if id, found, err := LoadAt(path); id != nil || found || err != nil {
		t.Fatalf("missing key: %v %v %v", id, found, err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("LoadAt created a key")
	}
	created, _, _ := LoadOrCreateAt(path)
	loaded, found, err := LoadAt(path)
	if !found || err != nil || loaded.Fingerprint() != created.Fingerprint() {
		t.Fatalf("existing key: %v %v", found, err)
	}
}

// Load finds the agent's key in its state folder, the one LoadOrCreate made, and never makes one itself.
func TestLoadNeverCreates(t *testing.T) {
	dir := t.TempDir()
	if id, found, err := Load(dir); id != nil || found || err != nil {
		t.Fatalf("empty folder: %v %v %v", id, found, err)
	}
	if _, err := os.Stat(filepath.Join(dir, keyFile)); err == nil {
		t.Fatal("Load created a key")
	}
	created, _, _ := LoadOrCreate(dir)
	loaded, found, err := Load(dir)
	if !found || err != nil || loaded.Fingerprint() != created.Fingerprint() {
		t.Fatalf("existing key: %v %v", found, err)
	}
}

func TestLoadRejectsDamagedKey(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, keyFile), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreate(dir); err == nil {
		t.Fatal("damaged key accepted")
	}
}
