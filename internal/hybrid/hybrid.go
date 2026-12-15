// Package hybrid is the signature scheme of Vördr from ADR-0223 on: Ed25519 and ML-DSA-65 (FIPS 204) together. A
// hybrid signature holds only when both halves verify, so it stands as long as either algorithm stands: Ed25519
// against a flaw in the young ML-DSA or its implementation, ML-DSA-65 against a quantum computer.
//
// Every key of Vördr keeps its one 32-byte seed (ADR-0224): the seed is the Ed25519 seed as before, and the ML-DSA-65
// seed is derived from it with HKDF-SHA-256. No key file, config entry or format changes. A quantum computer that
// solves the discrete logarithm of the Ed25519 public key learns the Ed25519 scalar, which is a hash of the seed, not
// the seed: the ML-DSA half stays out of its reach.
//
// Both halves sign the same bytes: a domain string, the SHA-256 of the whole hybrid public key, then the message
// (which starts with the context string of its role, "vordr/job/v1\x00" and so on). The key hash binds the Ed25519
// half to its ML-DSA half: nobody can put another ML-DSA key next to a valid Ed25519 signature. The domain keeps the
// Ed25519 half from ever being valid as a signature of the Ed25519 key alone, which signs the message without it.
package hybrid

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

const (
	// SeedSize: the seed every key of Vördr is stored as (the Ed25519 seed).
	SeedSize = ed25519.SeedSize
	// ClassicalKeySize and ClassicalSignatureSize: Ed25519 alone, as every key was before ADR-0223.
	ClassicalKeySize       = ed25519.PublicKeySize
	ClassicalSignatureSize = ed25519.SignatureSize
	// PublicKeySize: a hybrid public key is the Ed25519 key followed by the ML-DSA-65 key.
	PublicKeySize = ed25519.PublicKeySize + mldsa.MLDSA65PublicKeySize
	// SignatureSize: a hybrid signature is the Ed25519 signature followed by the ML-DSA-65 signature.
	SignatureSize = ed25519.SignatureSize + mldsa.MLDSA65SignatureSize
)

const (
	// mlSeedInfo: the HKDF info that derives the ML-DSA-65 seed from the Ed25519 seed. It names what it makes, so a
	// later scheme derives other bytes from the same seed.
	mlSeedInfo = "vordr/ml-dsa-65-seed/v1"
	// domain: what both halves sign first, followed by the hash of the public key. Also the ML-DSA context.
	domain = "vordr/hybrid/ed25519+ml-dsa-65/v1"
)

// PrivateKey is a hybrid private key made from one seed.
type PrivateKey struct {
	ed  ed25519.PrivateKey
	ml  *mldsa.PrivateKey
	pub []byte // Ed25519 public key || ML-DSA-65 public key
}

// NewPrivateKey makes the hybrid key of a seed: the seed's Ed25519 key, and the ML-DSA-65 key of the seed derived
// from it. The same seed always gives the same key, in Go as in the integration (custom_components/vordr/hybrid.py).
func NewPrivateKey(seed []byte) (*PrivateKey, error) {
	if len(seed) != SeedSize {
		return nil, errors.New("hybrid: seed is not 32 bytes")
	}
	mlSeed, err := hkdf.Key(sha256.New, seed, nil, mlSeedInfo, mldsa.PrivateKeySize)
	if err != nil {
		return nil, err
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mlSeed)
	if err != nil {
		return nil, err
	}
	ed := ed25519.NewKeyFromSeed(seed)
	pub := append(append(make([]byte, 0, PublicKeySize), ed.Public().(ed25519.PublicKey)...), ml.PublicKey().Bytes()...)
	return &PrivateKey{ed: ed, ml: ml, pub: pub}, nil
}

// Public is the hybrid public key, PublicKeySize bytes.
func (k *PrivateKey) Public() []byte { return bytes.Clone(k.pub) }

// Classical is the Ed25519 public key alone, what peers before ADR-0223 know.
func (k *PrivateKey) Classical() ed25519.PublicKey { return bytes.Clone(k.pub[:ClassicalKeySize]) }

// Sign makes the hybrid signature of msg.
func (k *PrivateKey) Sign(msg []byte) []byte {
	b := bound(k.pub, msg)
	ml, err := k.ml.Sign(nil, b, &mldsa.Options{Context: domain})
	if err != nil {
		// Only a context longer than 255 bytes or a FIPS module without ML-DSA fail here; neither can happen with a
		// fixed context and a key that NewPrivateKey made.
		panic("hybrid: ML-DSA signing failed: " + err.Error())
	}
	return append(ed25519.Sign(k.ed, b), ml...)
}

// SignClassical makes the Ed25519 signature of msg alone, for a peer before ADR-0223: exactly what the key signed
// before.
func (k *PrivateKey) SignClassical(msg []byte) []byte { return ed25519.Sign(k.ed, msg) }

// bound is what both halves sign: the domain, the hash of the hybrid public key, the message.
func bound(pub, msg []byte) []byte {
	sum := sha256.Sum256(pub)
	b := make([]byte, 0, len(domain)+1+len(sum)+len(msg))
	b = append(append(append(b, domain...), 0), sum[:]...)
	return append(b, msg...)
}

// Verify checks sig over msg with a key in the form the key has: a hybrid key takes only a hybrid signature, both
// halves valid; an Ed25519 key only an Ed25519 signature. Whoever holds a hybrid key therefore never accepts a
// signature of its Ed25519 half alone (no downgrade). Any other length is false.
func Verify(key, msg, sig []byte) bool {
	switch {
	case len(key) == PublicKeySize && len(sig) == SignatureSize:
		ml, err := mldsa.NewPublicKey(mldsa.MLDSA65(), key[ClassicalKeySize:])
		if err != nil {
			return false
		}
		b := bound(key, msg)
		return ed25519.Verify(key[:ClassicalKeySize], b, sig[:ClassicalSignatureSize]) &&
			mldsa.Verify(ml, b, sig[ClassicalSignatureSize:], &mldsa.Options{Context: domain}) == nil
	case len(key) == ClassicalKeySize && len(sig) == ClassicalSignatureSize:
		return ed25519.Verify(key, msg, sig)
	}
	return false
}

// IsHybrid reports whether key has the length of a hybrid public key.
func IsHybrid(key []byte) bool { return len(key) == PublicKeySize }

// IsKey reports whether key has the length of a key Vördr takes: Ed25519 alone or hybrid.
func IsKey(key []byte) bool { return len(key) == ClassicalKeySize || len(key) == PublicKeySize }

// Classical is the Ed25519 part of a key: the key itself when it is Ed25519 alone, its first part when it is hybrid;
// nil for anything else.
func Classical(key []byte) ed25519.PublicKey {
	if !IsKey(key) {
		return nil
	}
	return ed25519.PublicKey(key[:ClassicalKeySize])
}

// Extends reports whether hybrid is a hybrid key whose Ed25519 part is the key classical: the same holder, now with
// an ML-DSA half.
func Extends(hybrid, classical []byte) bool {
	return IsHybrid(hybrid) && len(classical) == ClassicalKeySize && bytes.Equal(hybrid[:ClassicalKeySize], classical)
}

// Fingerprint is the hex SHA-256 of a public key's bytes, in either form: what the hub shows for approval.
func Fingerprint(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:])
}
