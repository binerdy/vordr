package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/hybrid"
	"github.com/psewar/vordr/internal/protocol"
)

func isRefused(err error) bool {
	var r refused
	return errors.As(err, &r)
}

// newKey creates an operator key and returns its file with the hybrid public key.
func newKey(t *testing.T) (string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "operator.key")
	var out bytes.Buffer
	if err := keygen(path, &out); err != nil {
		t.Fatal(err)
	}
	key, err := readKey(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, pub := range [][]byte{key.Public(), key.Classical()} {
		if !strings.Contains(out.String(), base64.StdEncoding.EncodeToString(pub)) {
			t.Fatalf("keygen did not print both public keys: %q", out.String())
		}
	}
	return path, key.Public()
}

func distWith(t *testing.T, files map[string]string) string {
	t.Helper()
	d := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(d, name), []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func TestKeygenNeverReplacesAKey(t *testing.T) {
	path, _ := newKey(t)
	before, _ := os.ReadFile(path)
	if err := keygen(path, &bytes.Buffer{}); !isRefused(err) {
		t.Fatalf("second keygen: %v, want refused", err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("the existing key changed")
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %o, want 600", st.Mode().Perm())
		}
	}
}

// public-key prints the hybrid key, and with --ed25519 its Ed25519 part, as keygen named them.
func TestPublicKeyMatchesKeygen(t *testing.T) {
	path, pub := newKey(t)
	var out bytes.Buffer
	if err := publicKeyCommand([]string{path}, &out); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out.String()) != base64.StdEncoding.EncodeToString(pub) {
		t.Fatalf("public-key %q differs from keygen", out.String())
	}
	out.Reset()
	if err := publicKeyCommand([]string{"--ed25519", path}, &out); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out.String()) != base64.StdEncoding.EncodeToString(hybrid.Classical(pub)) {
		t.Fatalf("public-key --ed25519 %q is not the Ed25519 part", out.String())
	}
	if err := publicKeyCommand([]string{"--ed25519"}, &bytes.Buffer{}); !isRefused(err) {
		t.Fatalf("no key file: %v, want refused", err)
	}
}

// A key file from before ADR-0223 holds an Ed25519 seed: it keeps its Ed25519 key, so agents that pin it keep taking
// its releases, and the hybrid key comes from the same seed (ADR-0224).
func TestAnOlderKeyFileKeepsItsEd25519Key(t *testing.T) {
	seed := bytes.Repeat([]byte{9}, ed25519.SeedSize)
	path := filepath.Join(t.TempDir(), "operator.key")
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(seed)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := readKey(path)
	if err != nil {
		t.Fatal(err)
	}
	old := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if !bytes.Equal(key.Classical(), old) || !hybrid.Extends(key.Public(), old) {
		t.Fatal("the Ed25519 key of an older key file changed")
	}
}

func TestReadKeyRefusesOpenFilesAndBadContent(t *testing.T) {
	d := t.TempDir()
	if _, err := readKey(filepath.Join(d, "missing.key")); !isRefused(err) {
		t.Fatalf("missing key: %v, want refused", err)
	}
	bad := filepath.Join(d, "bad.key")
	os.WriteFile(bad, []byte("not base64 of a seed\n"), 0o600)
	if _, err := readKey(bad); !isRefused(err) {
		t.Fatalf("bad key: %v, want refused", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	path, _ := newKey(t)
	os.Chmod(path, 0o644)
	if _, err := readKey(path); !isRefused(err) {
		t.Fatalf("key readable by others: %v, want refused", err)
	}
}

// A release carries the Ed25519 signature every agent checks and the hybrid one with its key (ADR-0223): an agent
// that pins either form takes it, and one that pins the Ed25519 key learns the hybrid key from it (ADR-0225).
func TestSignWritesAManifestTheAgentAccepts(t *testing.T) {
	key, pub := newKey(t)
	dist := distWith(t, map[string]string{
		"vordr-agent-linux-arm64":       "arm64 build",
		"vordr-agent-windows-amd64.exe": "windows build",
		"vordr-hub-linux-amd64":         "not an agent",
	})
	out := filepath.Join(t.TempDir(), "release")
	var log bytes.Buffer
	// Neither build is for a test machine that could run it; the reason makes that explicit.
	if runtime.GOOS == "linux" && runtime.GOARCH == "arm64" || runtime.GOOS == "windows" && runtime.GOARCH == "amd64" {
		t.Skip("a fake build for this platform would be executed")
	}
	if err := sign(key, "1.2.3", dist, out, "test builds", &log); err != nil {
		t.Fatal(err)
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	raw, sig, hsig, hkey := read("manifest.json"), read(manifestSigFile), read(manifestHybridSigFile),
		read(manifestHybridKeyFile)
	m, ok := protocol.VerifyManifest(raw, sig, hybrid.Classical(pub))
	if !ok {
		t.Fatal("manifest does not verify with the operator's Ed25519 key")
	}
	if !bytes.Equal(hkey, pub) {
		t.Fatal("manifest.hybrid.key is not the operator's hybrid key")
	}
	if _, ok := protocol.VerifyManifest(raw, hsig, pub); !ok {
		t.Fatal("manifest does not verify with the operator's hybrid key")
	}
	if _, _, learned, ok := protocol.VerifyRelease(raw, hsig, hkey,
		[]protocol.OperatorKey{{Pinned: hybrid.Classical(pub)}}); !ok || !bytes.Equal(learned, pub) {
		t.Fatal("an agent that pins the Ed25519 key does not learn the hybrid key from the release")
	}
	if m.Version != "1.2.3" || len(m.Binaries) != 2 {
		t.Fatalf("manifest %+v, want version 1.2.3 with two agent builds", m)
	}
	for _, b := range m.Binaries {
		if _, err := os.Stat(filepath.Join(out, b.File)); err != nil {
			t.Fatalf("%s not copied: %v", b.File, err)
		}
	}
	if _, err := os.Stat(filepath.Join(out, "vordr-hub-linux-amd64")); err == nil {
		t.Fatal("the hub binary was copied into the agent release")
	}
	if !strings.Contains(log.String(), "version check skipped: test builds") {
		t.Fatalf("skip reason not reported: %q", log.String())
	}
}

func TestSignRefusesBeforeWriting(t *testing.T) {
	key, _ := newKey(t)
	dist := distWith(t, map[string]string{"vordr-agent-linux-arm": "arm build"})
	full := t.TempDir()
	os.WriteFile(filepath.Join(full, "old"), []byte("x"), 0o644)
	cases := map[string]struct {
		ver, dist, out, reason string
	}{
		"no release version":      {"1.2.3-dev", dist, filepath.Join(t.TempDir(), "r"), "x"},
		"no binaries":             {"1.2.3", t.TempDir(), filepath.Join(t.TempDir(), "r"), "x"},
		"missing dist":            {"1.2.3", filepath.Join(t.TempDir(), "none"), filepath.Join(t.TempDir(), "r"), "x"},
		"out dir not empty":       {"1.2.3", dist, full, "x"},
		"no build for the host":   {"1.2.3", dist, filepath.Join(t.TempDir(), "r"), ""},
		"windows build lacks exe": {"1.2.3", distWith(t, map[string]string{"vordr-agent-windows-amd64": "w"}), filepath.Join(t.TempDir(), "r"), "x"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if name == "no build for the host" && runtime.GOOS == "linux" && runtime.GOARCH == "arm" {
				t.Skip("the fake build would be for this platform")
			}
			err := sign(key, c.ver, c.dist, c.out, c.reason, &bytes.Buffer{})
			if !isRefused(err) {
				t.Fatalf("got %v, want refused", err)
			}
			for _, f := range []string{"manifest.json", manifestSigFile, manifestHybridSigFile, manifestHybridKeyFile} {
				if _, err := os.Stat(filepath.Join(c.out, f)); err == nil {
					t.Fatalf("%s written despite the refusal", f)
				}
			}
		})
	}
}

func TestSignChecksTheVersionOfTheHostBuild(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the stand-in build is a shell script")
	}
	key, _ := newKey(t)
	host := "vordr-agent-linux-" + runtime.GOARCH
	dist := distWith(t, map[string]string{host: "#!/bin/sh\necho 1.2.2\n"})
	err := sign(key, "1.2.3", dist, filepath.Join(t.TempDir(), "r"), "", &bytes.Buffer{})
	if !isRefused(err) || !strings.Contains(err.Error(), `"1.2.2"`) {
		t.Fatalf("wrong version: %v, want refused naming 1.2.2", err)
	}
	dist = distWith(t, map[string]string{host: "#!/bin/sh\necho 1.2.3\n"})
	if err := sign(key, "1.2.3", dist, filepath.Join(t.TempDir(), "r"), "", &bytes.Buffer{}); err != nil {
		t.Fatalf("matching version: %v", err)
	}
}
