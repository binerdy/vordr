package protocol

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strconv"
	"time"

	"github.com/psewar/vordr/internal/hybrid"
)

// Manifest is an agent release as the operator signs it, away from the hub (design 7.6 and 10.4). The hub only
// passes it on: an agent replaces itself only with a binary whose hash a manifest names that the operator key from
// its own agent.yaml signed. Whoever takes over the hub cannot push a binary of their own.
type Manifest struct {
	Version  string           `json:"version"`
	Issued   time.Time        `json:"issued"`
	Binaries []ManifestBinary `json:"binaries"`
}

// ManifestBinary is the build for one platform.
type ManifestBinary struct {
	OS     string `json:"os"`     // linux, windows
	Arch   string `json:"arch"`   // amd64, arm64, arm
	File   string `json:"file"`   // the name the hub serves it under
	SHA256 string `json:"sha256"` // hex
	Size   int64  `json:"size"`
}

const (
	// manifestContext separates manifest signatures from anything else the operator key might sign.
	manifestContext = "vordr/agent-manifest/v1\x00"
	// MaxBinarySize bounds what an agent downloads for an update.
	MaxBinarySize = 128 << 20
)

var (
	versionPattern  = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$`)
	fileNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	tokenPattern    = regexp.MustCompile(`^[0-9a-f]{32,128}$`)
	// releasePattern: the X.Y.Z of a published release; hand builds carry dates or suffixes and never compare.
	releasePattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
)

// VerifyManifestWith verifies with each key in turn - the operator key and, where configured, its backup.
func VerifyManifestWith(raw, sig []byte, keys [][]byte) (Manifest, bool) {
	for _, k := range keys {
		if m, ok := VerifyManifest(raw, sig, k); ok {
			return m, true
		}
	}
	return Manifest{}, false
}

// OperatorKey is an operator key an agent trusts for releases (ADR-0225): the key agent.yaml pins, and for an
// Ed25519 key the hybrid key the agent learned for it from an earlier release.
type OperatorKey struct {
	Pinned  []byte // as agent.yaml names it: Ed25519 alone or hybrid
	Learned []byte // the hybrid key whose Ed25519 part is Pinned, learned from a release; nil when none
	// HybridOnly: the agent learned a hybrid key for Pinned but cannot read which (its record is damaged). Only a
	// hybrid signature by an offered key that extends Pinned counts then, and it is learned again.
	HybridOnly bool
}

// Expected is the hybrid key the agent knows for this operator key - Pinned when it is hybrid, else Learned - or nil
// while it knows the Ed25519 key alone.
func (k OperatorKey) Expected() []byte {
	if hybrid.IsHybrid(k.Pinned) {
		return k.Pinned
	}
	return k.Learned
}

// VerifyRelease checks a manifest as an agent does, with each operator key in turn (ADR-0225):
//
//   - an operator key whose hybrid key the agent knows takes only a hybrid signature by that key: once known, a
//     signature of the Ed25519 half alone is a downgrade, refused;
//   - an Ed25519 key alone takes its Ed25519 signature (not when HybridOnly), or a hybrid signature by offered when
//     offered extends it. The agent then learns offered for it: learned is offered, to be remembered.
//
// matched is the operator key that holds the signature. ok=false for any doubt.
func VerifyRelease(raw, sig, offered []byte, keys []OperatorKey) (m Manifest, matched OperatorKey, learned []byte, ok bool) {
	for _, k := range keys {
		if want := k.Expected(); want != nil {
			if m, ok := VerifyManifest(raw, sig, want); ok {
				return m, k, nil, true
			}
			continue
		}
		if !k.HybridOnly {
			if m, ok := VerifyManifest(raw, sig, k.Pinned); ok {
				return m, k, nil, true
			}
		}
		if hybrid.Extends(offered, k.Pinned) {
			if m, ok := VerifyManifest(raw, sig, offered); ok {
				return m, k, offered, true
			}
		}
	}
	return Manifest{}, OperatorKey{}, nil, false
}

// ValidVersion reports whether v is a version a signed manifest may carry: up to 64 letters, digits, ".", "+" and "-",
// starting with a letter or digit. Releases (X.Y.Z) and hand builds ("0.0.0-pr", "dev") are; the hub takes an agent's
// version in its hello only in this form (ADR-0191).
func ValidVersion(v string) bool { return versionPattern.MatchString(v) }

// IsRelease reports whether v is a release version X.Y.Z.
func IsRelease(v string) bool { return releasePattern.MatchString(v) }

// NewerRelease reports whether release a is newer than release b; false unless both are X.Y.Z. Every manifest the
// operator ever signed stays valid, so an agent on a release takes only newer ones: an old manifest sent again cannot
// bring an old agent back. Going back to old code means publishing it under a new version.
func NewerRelease(a, b string) bool {
	pa, pb := releasePattern.FindStringSubmatch(a), releasePattern.FindStringSubmatch(b)
	if pa == nil || pb == nil {
		return false
	}
	for i := 1; i <= 3; i++ {
		x, _ := strconv.Atoi(pa[i]) // the pattern allows at most nine digits
		y, _ := strconv.Atoi(pb[i])
		if x != y {
			return x > y
		}
	}
	return false
}

// SignManifest signs the manifest's bytes exactly as they are stored; sign keeps the private key with its holder.
func SignManifest(raw []byte, sign func([]byte) []byte) []byte {
	return sign(append([]byte(manifestContext), raw...))
}

// VerifyManifest checks the operator's signature over raw with key, in the key's own form (Ed25519 alone or hybrid,
// internal/hybrid), then decodes it strictly. ok=false for any doubt.
func VerifyManifest(raw, sig, key []byte) (Manifest, bool) {
	if !hybrid.Verify(key, append([]byte(manifestContext), raw...), sig) {
		return Manifest{}, false
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&m) != nil || dec.More() || !versionPattern.MatchString(m.Version) || len(m.Binaries) == 0 {
		return Manifest{}, false
	}
	for _, b := range m.Binaries {
		sum, err := hex.DecodeString(b.SHA256)
		if err != nil || len(sum) != 32 || !fileNamePattern.MatchString(b.File) || b.Size <= 0 ||
			b.Size > MaxBinarySize || b.OS == "" || b.Arch == "" {
			return Manifest{}, false
		}
	}
	return m, true
}

// For finds the build for a platform.
func (m Manifest) For(goos, goarch string) (ManifestBinary, bool) {
	for _, b := range m.Binaries {
		if b.OS == goos && b.Arch == goarch {
			return b, true
		}
	}
	return ManifestBinary{}, false
}

// Has reports whether the manifest names this file (the hub serves nothing else).
func (m Manifest) Has(file string) (ManifestBinary, bool) {
	for _, b := range m.Binaries {
		if b.File == file {
			return b, true
		}
	}
	return ManifestBinary{}, false
}

// ValidToken: the form of a download token, of an agent_update job or of a download for a new host.
func ValidToken(t string) bool { return tokenPattern.MatchString(t) }

// ValidFileName: the form a manifest gives the name of a binary.
func ValidFileName(f string) bool { return fileNamePattern.MatchString(f) }
