package wire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/psewar/vordr/internal/hybrid"
)

// signed is a challenge as a hub with key priv sends it to an agent that sent agentNonce.
func signed(t *testing.T, priv ed25519.PrivateKey, agentNonce []byte) Challenge {
	t.Helper()
	nonce := make([]byte, NonceSize)
	_, _ = rand.Read(nonce)
	return Challenge{T: TChallenge, Nonce: nonce, HubSig: ed25519.Sign(priv, ChallengeSigned(nonce, agentNonce))}
}

// hybridSigned is a challenge as a hub from ADR-0223 on sends it to an agent that asked for hybrid signatures.
func hybridSigned(t *testing.T, k *hybrid.PrivateKey, agentNonce []byte) Challenge {
	t.Helper()
	nonce := make([]byte, NonceSize)
	_, _ = rand.Read(nonce)
	return Challenge{T: TChallenge, Nonce: nonce, Features: []string{FeatureAck, FeatureHybrid},
		HubSig: k.Sign(ChallengeSigned(nonce, agentNonce)), HubKey: k.Public()}
}

func hybridKey(t *testing.T, b byte) *hybrid.PrivateKey {
	t.Helper()
	k, err := hybrid.NewPrivateKey(bytes.Repeat([]byte{b}, hybrid.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// The agent's nonce travels in the upgrade request and comes out at the hub as it went in, with the request for
// hybrid signatures (ADR-0223).
func TestChallengeNonceHeader(t *testing.T) {
	n, h := NewChallengeNonce()
	got, ok := AgentNonce(h)
	if !ok || !bytes.Equal(got, n) || len(n) != NonceSize {
		t.Fatalf("nonce %x, at the hub %x %v", n, got, ok)
	}
	if again, _ := NewChallengeNonce(); bytes.Equal(again, n) {
		t.Fatal("the same nonce twice")
	}
	if !AsksHybrid(h) {
		t.Fatal("the agent's upgrade request does not ask for hybrid signatures")
	}
	h.Del(ChallengeNonceHeader)
	if AsksHybrid(h) {
		t.Fatal("hybrid asked without a nonce to sign")
	}
	if AsksHybrid(http.Header{ChallengeNonceHeader: {base64.StdEncoding.EncodeToString(n)},
		SignatureSchemeHeader: {"rsa"}}) {
		t.Fatal("another scheme counts as hybrid")
	}
}

// Without a usable nonce the hub does not sign: no header (an agent before ADR-0170), not base64, the wrong length.
func TestAgentNonceRefused(t *testing.T) {
	for name, v := range map[string]string{
		"missing":     "",
		"not base64":  "not base64!",
		"too short":   base64.StdEncoding.EncodeToString(make([]byte, NonceSize-1)),
		"too long":    base64.StdEncoding.EncodeToString(make([]byte, NonceSize+1)),
		"url base64":  base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{0xfb}, NonceSize)),
		"only spaces": "   ",
	} {
		h := http.Header{}
		if v != "" {
			h.Set(ChallengeNonceHeader, v)
		}
		if n, ok := AgentNonce(h); ok || n != nil {
			t.Errorf("%s: taken as %x", name, n)
		}
	}
}

// The three findings of an Ed25519 pin at a hub before ADR-0223, each as its own code: the pinned key, another key,
// no signature.
func TestCheckHubKey(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	agentNonce, _ := NewChallengeNonce()
	ch := signed(t, priv, agentNonce)
	if got, learned := ch.CheckHubKey(agentNonce, pub, nil); got != HubKeyMatches || learned != nil {
		t.Errorf("pinned key: %s, learned %v", got, learned != nil)
	}
	if got, _ := ch.CheckHubKey(agentNonce, other, nil); got != HubKeyMismatch {
		t.Errorf("another key in agent.yaml: %s", got)
	}
	if got, _ := (Challenge{T: TChallenge, Nonce: ch.Nonce}).CheckHubKey(agentNonce, pub, nil); got != HubKeyUnsigned {
		t.Errorf("older hub: %s", got)
	}
	if got, _ := ch.CheckHubKey(agentNonce, nil, nil); got != HubKeyMismatch {
		t.Errorf("no usable key pinned: %s", got)
	}
}

// At a hub from ADR-0223 on (ADR-0225): an Ed25519 pin learns the hub's hybrid key from a challenge it signed with it;
// a known hybrid key - pinned or learned - must sign the challenge, and a challenge without the hybrid signature is
// not_hybrid.
func TestCheckHubKeyHybrid(t *testing.T) {
	hub, impostor := hybridKey(t, 1), hybridKey(t, 2)
	agentNonce, _ := NewChallengeNonce()
	ch := hybridSigned(t, hub, agentNonce)

	got, learned := ch.CheckHubKey(agentNonce, hub.Classical(), nil)
	if got != HubKeyMatches || !bytes.Equal(learned, hub.Public()) {
		t.Fatalf("Ed25519 pin at a hybrid hub: %s, learned %v", got, learned != nil)
	}
	if got, learned := ch.CheckHubKey(agentNonce, hub.Public(), hub.Public()); got != HubKeyMatches ||
		!bytes.Equal(learned, hub.Public()) {
		t.Fatalf("hybrid pin: %s", got)
	}
	if got, _ := ch.CheckHubKey(agentNonce, hub.Classical(), hub.Public()); got != HubKeyMatches {
		t.Fatalf("learned key: %s", got)
	}
	// Another hub's valid hybrid challenge: its key does not extend the pin.
	if got, learned := hybridSigned(t, impostor, agentNonce).CheckHubKey(agentNonce, hub.Classical(), nil); got !=
		HubKeyMismatch || learned != nil {
		t.Fatalf("foreign hybrid key: %s, learned %v", got, learned != nil)
	}
	// The hub's Ed25519 key next to a foreign ML-DSA key and a signature the impostor made for that mixed key.
	mixed := append(bytes.Clone(hub.Classical()), impostor.Public()[hybrid.ClassicalKeySize:]...)
	forged := hybridSigned(t, impostor, agentNonce)
	forged.HubKey = mixed
	if got, _ := forged.CheckHubKey(agentNonce, hub.Classical(), nil); got != HubKeyMismatch {
		t.Fatalf("mixed key: %s", got)
	}
	// A known hybrid key signs, or the hub is refused - even when the Ed25519 signature alone would hold.
	classical := signed(t, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, hybrid.SeedSize)), agentNonce)
	for name, c := range map[string]Challenge{"Ed25519 alone": classical,
		"unsigned": {T: TChallenge, Nonce: ch.Nonce}} {
		if got, _ := c.CheckHubKey(agentNonce, hub.Classical(), hub.Public()); got != HubKeyNotHybrid {
			t.Errorf("%s with a learned key: %s, want not_hybrid", name, got)
		}
		if got, _ := c.CheckHubKey(agentNonce, hub.Public(), hub.Public()); got != HubKeyNotHybrid {
			t.Errorf("%s with a hybrid pin: %s, want not_hybrid", name, got)
		}
	}
	if got, _ := classical.CheckHubKey(agentNonce, hub.Classical(), nil); got != HubKeyMatches {
		t.Fatalf("an agent without a hybrid key keeps checking the Ed25519 signature: %s", got)
	}
	// A hybrid challenge replayed onto another connection, or with a hub key of the wrong length.
	otherNonce, _ := NewChallengeNonce()
	if got, _ := ch.CheckHubKey(otherNonce, hub.Classical(), hub.Public()); got != HubKeyMismatch {
		t.Fatalf("replayed hybrid challenge: %s", got)
	}
	short := hybridSigned(t, hub, agentNonce)
	short.HubKey = short.HubKey[:100]
	if got, _ := short.CheckHubKey(agentNonce, hub.Classical(), nil); got != HubKeyMismatch {
		t.Fatalf("short hub key: %s", got)
	}
}

// A signature that does not belong to this connection does not count: damaged, over another agent's nonce (recorded
// and replayed), over another hub nonce, or made for another purpose of the hub key.
func TestCheckHubKeyRefusesForeignSignatures(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	agentNonce, _ := NewChallengeNonce()
	otherNonce, _ := NewChallengeNonce()

	tampered := signed(t, priv, agentNonce)
	tampered.HubSig = bytes.Clone(tampered.HubSig)
	tampered.HubSig[10] ^= 0x01
	short := signed(t, priv, agentNonce)
	short.HubSig = short.HubSig[:20]
	replayed := signed(t, priv, otherNonce)
	movedNonce := signed(t, priv, agentNonce)
	movedNonce.Nonce = bytes.Repeat([]byte{7}, NonceSize)
	job := signed(t, priv, agentNonce)
	job.HubSig = ed25519.Sign(priv, append([]byte("vordr/job/v1\x00"), append(job.Nonce, agentNonce...)...))

	for name, ch := range map[string]Challenge{"tampered": tampered, "short": short, "replayed": replayed,
		"other hub nonce": movedNonce, "other context": job} {
		if got, _ := ch.CheckHubKey(agentNonce, pub, nil); got != HubKeyMismatch {
			t.Errorf("%s: %s", name, got)
		}
	}
	if got, _ := signed(t, priv, agentNonce).CheckHubKey(nil, pub, nil); got != HubKeyMismatch {
		t.Errorf("without the agent's nonce: %s", got)
	}
}

// An agent before ADR-0170 reads the challenge leniently and ignores hub_sig and hub_key; a hub before it sends none.
func TestChallengeFieldIsOptional(t *testing.T) {
	agentNonce, _ := NewChallengeNonce()
	raw, _ := json.Marshal(hybridSigned(t, hybridKey(t, 3), agentNonce))
	var older struct {
		T     string `json:"t"`
		Nonce []byte `json:"nonce"`
	}
	if err := json.Unmarshal(raw, &older); err != nil || older.T != TChallenge || len(older.Nonce) != NonceSize {
		t.Fatalf("older agent: %v %+v", err, older)
	}
	unsigned, _ := json.Marshal(Challenge{T: TChallenge, Nonce: make([]byte, NonceSize)})
	if bytes.Contains(unsigned, []byte("hub_sig")) || bytes.Contains(unsigned, []byte("hub_key")) {
		t.Fatalf("unsigned challenge carries the fields: %s", unsigned)
	}
}

// Refused are exactly the findings the agent sends no hello for; each has its own close code and back (ADR-0170,
// ADR-0223).
func TestHubKeyRefusalAndCloseCode(t *testing.T) {
	for h, want := range map[HubKeyCheck]int{HubKeyMatches: 0, HubKeyUnsigned: 0, HubKeyMismatch: CloseHubKeyMismatch,
		HubKeyDowngrade: CloseHubKeyDowngrade, HubKeyNotHybrid: CloseHubKeyNotHybrid} {
		if h.Refused() != (want != 0) || h.CloseCode() != want {
			t.Errorf("%s: refused %v, close code %d", h, h.Refused(), h.CloseCode())
		}
		if back, ok := HubKeyRefusal(want); want != 0 && (!ok || back != h) {
			t.Errorf("%s: close code %d reads back as %q %v", h, want, back, ok)
		}
	}
	for _, code := range []int{0, 1000, 1001, 1006, 4000, 4004} {
		if h, ok := HubKeyRefusal(code); ok {
			t.Errorf("close code %d read as the refusal %s", code, h)
		}
	}
}
