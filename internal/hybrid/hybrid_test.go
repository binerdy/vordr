package hybrid

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

func seed(b byte) []byte { return bytes.Repeat([]byte{b}, SeedSize) }

func key(t *testing.T, b byte) *PrivateKey {
	t.Helper()
	k, err := NewPrivateKey(seed(b))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSignAndVerify(t *testing.T) {
	k := key(t, 1)
	msg := []byte("vordr/job/v1\x00{\"job_id\":\"a\"}")
	sig := k.Sign(msg)
	if len(k.Public()) != PublicKeySize || len(sig) != SignatureSize {
		t.Fatalf("sizes: key %d, signature %d", len(k.Public()), len(sig))
	}
	if !Verify(k.Public(), msg, sig) {
		t.Fatal("a hybrid signature does not verify with its key")
	}
	if Verify(k.Public(), append(bytes.Clone(msg), 'x'), sig) {
		t.Fatal("another message verifies")
	}
	for _, i := range []int{0, ClassicalSignatureSize + 10} { // one byte wrong in either half
		bad := bytes.Clone(sig)
		bad[i] ^= 1
		if Verify(k.Public(), msg, bad) {
			t.Fatalf("a signature changed at byte %d verifies", i)
		}
	}
	if Verify(key(t, 2).Public(), msg, sig) {
		t.Fatal("another key verifies")
	}
}

func TestTheKeyDecidesTheForm(t *testing.T) {
	k := key(t, 3)
	msg := []byte("vordr/hello/v1\x00nonce")
	if !Verify(k.Classical(), msg, k.SignClassical(msg)) {
		t.Fatal("the Ed25519 signature does not verify with the Ed25519 key")
	}
	if !ed25519.Verify(k.Classical(), msg, k.SignClassical(msg)) {
		t.Fatal("SignClassical is no plain Ed25519 signature: peers before ADR-0223 could not check it")
	}
	if Verify(k.Public(), msg, k.SignClassical(msg)) {
		t.Fatal("a hybrid key takes an Ed25519 signature alone (downgrade)")
	}
	if Verify(k.Classical(), msg, k.Sign(msg)) {
		t.Fatal("an Ed25519 key takes a hybrid signature")
	}
	// The Ed25519 half of a hybrid signature is no signature of the Ed25519 key over the message.
	if Verify(k.Classical(), msg, k.Sign(msg)[:ClassicalSignatureSize]) {
		t.Fatal("the stripped Ed25519 half verifies as a classical signature")
	}
	if Verify(nil, msg, k.Sign(msg)) || Verify(k.Public()[:100], msg, k.Sign(msg)) {
		t.Fatal("a key of another length verifies")
	}
}

// Nobody can put their own ML-DSA key next to a valid Ed25519 half: the Ed25519 half signs the hash of the whole key.
func TestAnotherMLDSAHalfDoesNotFit(t *testing.T) {
	k, other := key(t, 4), key(t, 5)
	msg := []byte("vordr/challenge/v1\x00n")
	sig := k.Sign(msg)
	mixed := append(bytes.Clone(k.Public()[:ClassicalKeySize]), other.Public()[ClassicalKeySize:]...)
	// The attacker signs the ML-DSA half themselves, over what the mixed key binds.
	mlSig, err := other.ml.Sign(nil, bound(mixed, msg), &mldsa.Options{Context: domain})
	if err != nil {
		t.Fatal(err)
	}
	forged := append(bytes.Clone(sig[:ClassicalSignatureSize]), mlSig...)
	if Verify(mixed, msg, forged) {
		t.Fatal("a valid Ed25519 half verified with a foreign ML-DSA half")
	}
	if !Extends(mixed, k.Classical()) {
		t.Fatal("the mixed key should look like an extension of the Ed25519 key; only the signature refuses it")
	}
}

func TestSameSeedSameKey(t *testing.T) {
	a, b := key(t, 6), key(t, 6)
	if !bytes.Equal(a.Public(), b.Public()) {
		t.Fatal("one seed gave two keys")
	}
	if !bytes.Equal(a.Classical(), ed25519.NewKeyFromSeed(seed(6)).Public().(ed25519.PublicKey)) {
		t.Fatal("the Ed25519 part is not the seed's Ed25519 key: existing keys would change")
	}
	if _, err := NewPrivateKey(make([]byte, 31)); err == nil {
		t.Fatal("a short seed is taken")
	}
}

func TestKeyHelpers(t *testing.T) {
	k := key(t, 7)
	if !IsHybrid(k.Public()) || IsHybrid(k.Classical()) || !IsKey(k.Classical()) || IsKey(make([]byte, 33)) {
		t.Fatal("IsHybrid/IsKey")
	}
	if !bytes.Equal(Classical(k.Public()), k.Classical()) || !bytes.Equal(Classical(k.Classical()), k.Classical()) ||
		Classical(make([]byte, 5)) != nil {
		t.Fatal("Classical")
	}
	if !Extends(k.Public(), k.Classical()) || Extends(k.Public(), key(t, 8).Classical()) ||
		Extends(k.Classical(), k.Classical()) {
		t.Fatal("Extends")
	}
	if Fingerprint(k.Public()) == Fingerprint(k.Classical()) || len(Fingerprint(k.Public())) != 64 {
		t.Fatal("Fingerprint")
	}
}

// The vectors in testdata are shared with the integration's tests (ha/tests/test_hybrid.py): the same seed must give
// the same key in Go and in Python, and a signature of one must verify in the other.
var update = flag.Bool("update", false, "rewrite testdata/vectors.json")

type vectors struct {
	Note      string `json:"note"`
	Seed      string `json:"seed"`       // hex
	MLSeed    string `json:"ml_seed"`    // hex, the derived ML-DSA-65 seed
	PublicKey string `json:"public_key"` // base64, hybrid
	Message   string `json:"message"`    // base64
	Signature string `json:"signature"`  // base64, hybrid (ML-DSA half deterministic)
}

const vectorsFile = "testdata/vectors.json"

func TestVectors(t *testing.T) {
	sd, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	k, err := NewPrivateKey(sd)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("vordr/agent-manifest/v1\x00{\"version\":\"1.0.0\"}")
	if *update {
		b := bound(k.pub, msg)
		ml, err := k.ml.SignDeterministic(b, &mldsa.Options{Context: domain})
		if err != nil {
			t.Fatal(err)
		}
		mlSeed := k.ml.Bytes()
		v := vectors{Note: "internal/hybrid (ADR-0223, ADR-0224); go test ./internal/hybrid -run TestVectors -update",
			Seed: hex.EncodeToString(sd), MLSeed: hex.EncodeToString(mlSeed),
			PublicKey: base64.StdEncoding.EncodeToString(k.pub), Message: base64.StdEncoding.EncodeToString(msg),
			Signature: base64.StdEncoding.EncodeToString(append(ed25519.Sign(k.ed, b), ml...))}
		raw, _ := json.MarshalIndent(v, "", "  ")
		if err := os.MkdirAll(filepath.Dir(vectorsFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorsFile, append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(vectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	pub, _ := base64.StdEncoding.DecodeString(v.PublicKey)
	sig, _ := base64.StdEncoding.DecodeString(v.Signature)
	m, _ := base64.StdEncoding.DecodeString(v.Message)
	if v.Seed != hex.EncodeToString(sd) || v.MLSeed != hex.EncodeToString(k.ml.Bytes()) || !bytes.Equal(pub, k.pub) {
		t.Fatal("the key derived from the vector's seed is not the vector's key")
	}
	if !bytes.Equal(m, msg) || !Verify(pub, m, sig) {
		t.Fatal("the vector's signature does not verify")
	}
}
