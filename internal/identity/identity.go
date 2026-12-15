// Package identity holds the key of an agent or of the hub (taken over from an earlier agent, ADR-0012). It is stored
// as one 32-byte seed, DPAPI-protected on Windows and a 0600 file elsewhere. From ADR-0223 on the key is hybrid: the
// seed's Ed25519 key and the ML-DSA-65 key derived from the same seed (internal/hybrid, ADR-0224); the stored file
// stays as it is. The hybrid public key is the identity towards a hub from ADR-0223 on, the Ed25519 key alone towards
// an older one; the hub admits a host by the fingerprint of the key it presents.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/psewar/vordr/internal/hybrid"
)

const keyFile = "agent-identity.key"

type Identity struct {
	key *hybrid.PrivateKey
}

// LoadOrCreate reads the agent key pair from dir, or creates one if dir holds none. created tells which happened.
func LoadOrCreate(dir string) (id *Identity, created bool, err error) {
	return LoadOrCreateAt(filepath.Join(dir, keyFile))
}

// LoadOrCreateAt is LoadOrCreate for an explicit key file (the hub keeps its signing key this way).
func LoadOrCreateAt(path string) (id *Identity, created bool, err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, err
	}
	if _, statErr := os.Stat(path); errors.Is(statErr, fs.ErrNotExist) {
		id, err := create(path)
		return id, err == nil, err
	}
	id, err = load(path)
	return id, false, err
}

// Load reads the agent key pair from dir and never creates one; found=false if dir holds none. For a tool that must
// not race the agent creating its own (vordr-agent install reads the key the service has just made).
func Load(dir string) (id *Identity, found bool, err error) {
	return LoadAt(filepath.Join(dir, keyFile))
}

// LoadAt reads an existing key pair and never creates one; found=false if path holds none. For tools that run as
// another user than the service owning the key: a key they created would belong to the wrong user.
func LoadAt(path string) (id *Identity, found bool, err error) {
	if _, statErr := os.Stat(path); errors.Is(statErr, fs.ErrNotExist) {
		return nil, false, nil
	}
	id, err = load(path)
	return id, err == nil, err
}

func load(path string) (*Identity, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := unprotect(raw)
	if err != nil {
		return nil, fmt.Errorf("identity %s: %w", path, err)
	}
	if len(seed) != hybrid.SeedSize {
		return nil, fmt.Errorf("identity %s: invalid length %d", path, len(seed))
	}
	key, err := hybrid.NewPrivateKey(seed)
	if err != nil {
		return nil, fmt.Errorf("identity %s: %w", path, err)
	}
	return &Identity{key: key}, nil
}

func create(path string) (*Identity, error) {
	seed := make([]byte, hybrid.SeedSize)
	_, _ = rand.Read(seed) // since Go 1.24 it never returns an error: it ends the program instead
	key, err := hybrid.NewPrivateKey(seed)
	if err != nil {
		return nil, err
	}
	blob, err := protect(seed)
	if err != nil {
		return nil, err
	}
	// O_EXCL: if another process created the key in the meantime, keep that one instead of overwriting it.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(blob); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return &Identity{key: key}, nil
}

// Fingerprint is the SHA-256 of the hybrid public key, hex - what a hub from ADR-0223 on shows for approval.
func (i *Identity) Fingerprint() string { return Fingerprint(i.key.Public()) }

// ClassicalFingerprint is the SHA-256 of the Ed25519 key alone - what a hub before ADR-0223 shows.
func (i *Identity) ClassicalFingerprint() string { return Fingerprint(i.key.Classical()) }

// Fingerprint of any raw public key, Ed25519 alone or hybrid, the same way.
func Fingerprint(pub []byte) string { return hybrid.Fingerprint(pub) }

// Public is the hybrid public key (internal/hybrid).
func (i *Identity) Public() []byte { return i.key.Public() }

// Classical is the Ed25519 public key alone: what peers before ADR-0223 know, and what agent.yaml may still pin.
func (i *Identity) Classical() ed25519.PublicKey { return i.key.Classical() }

// PublicB64 is the hybrid public key in standard base64, as agent.yaml and hub.yaml take it from ADR-0223 on.
func (i *Identity) PublicB64() string { return base64.StdEncoding.EncodeToString(i.key.Public()) }

// ClassicalB64 is the Ed25519 public key alone in standard base64, for agents before ADR-0223.
func (i *Identity) ClassicalB64() string { return base64.StdEncoding.EncodeToString(i.key.Classical()) }

// Sign makes the hybrid signature of msg (internal/hybrid).
func (i *Identity) Sign(msg []byte) []byte { return i.key.Sign(msg) }

// SignClassical makes the Ed25519 signature of msg alone, for a peer before ADR-0223.
func (i *Identity) SignClassical(msg []byte) []byte { return i.key.SignClassical(msg) }
