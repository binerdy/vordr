package wire

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"slices"

	"github.com/psewar/vordr/internal/hybrid"
)

// The hub signs its challenge (ADR-0170): an agent learns at its first connection, and hub-check before an install,
// whether hub.public_key in its agent.yaml is the key of the hub at hub.url, instead of at the first job. From
// ADR-0223 on it signs with its hybrid key (Ed25519 and ML-DSA-65, internal/hybrid) for an agent that asks for it.

// ChallengeNonceHeader carries the agent's own nonce, base64, in the tunnel's upgrade request. The hub signs it with
// its challenge, so a signature recorded on another connection does not fit. A header, because the challenge is the
// hub's first message, and an older hub ignores a header it does not know.
const ChallengeNonceHeader = "Vordr-Challenge-Nonce"

// SignatureSchemeHeader says, in the upgrade request, that the agent takes hybrid signatures (ADR-0223). Its one
// value is SchemeHybrid. A hub from ADR-0223 on then signs the challenge with its hybrid key, names it in the
// challenge (HubKey) and announces FeatureHybrid; an older hub ignores the header.
const (
	SignatureSchemeHeader = "Vordr-Signature-Scheme"
	SchemeHybrid          = "ed25519+ml-dsa-65"
)

// AsksHybrid reports whether an upgrade request asks for hybrid signatures and carries the nonce they need.
func AsksHybrid(h http.Header) bool {
	_, hasNonce := AgentNonce(h)
	return hasNonce && h.Get(SignatureSchemeHeader) == SchemeHybrid
}

// challengeContext separates the hub's challenge signatures from its jobs and vet answers.
const challengeContext = "vordr/challenge/v1\x00"

// ChallengeSigned is what the hub signs: its own nonce and the agent's, both NonceSize long.
func ChallengeSigned(hubNonce, agentNonce []byte) []byte {
	b := append([]byte(challengeContext), hubNonce...)
	return append(b, agentNonce...)
}

// NewChallengeNonce makes a fresh agent nonce and the request header that carries it to the hub, with the request for
// hybrid signatures (ADR-0223).
func NewChallengeNonce() ([]byte, http.Header) {
	n := make([]byte, NonceSize)
	_, _ = rand.Read(n) // since Go 1.24 it never returns an error: it ends the program instead
	return n, http.Header{ChallengeNonceHeader: {base64.StdEncoding.EncodeToString(n)},
		SignatureSchemeHeader: {SchemeHybrid}}
}

// AgentNonce reads the agent's nonce from the upgrade request. ok is false when there is none, or it is not NonceSize
// bytes in base64: an agent before ADR-0170, which the hub then does not sign for.
func AgentNonce(h http.Header) (nonce []byte, ok bool) {
	v := h.Get(ChallengeNonceHeader)
	if v == "" {
		return nil, false
	}
	n, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(n) != NonceSize {
		return nil, false
	}
	return n, true
}

// HubKeyCheck is what the hub's challenge says about the hub key the agent pinned (ADR-0170), as a fixed code.
type HubKeyCheck string

const (
	// HubKeyMatches: signed with hub.public_key, over this connection's nonces.
	HubKeyMatches HubKeyCheck = "matches"
	// HubKeyMismatch: signed, but the signature does not verify with hub.public_key over this connection's nonces -
	// another key, a damaged signature, or one recorded on another connection.
	HubKeyMismatch HubKeyCheck = "mismatch"
	// HubKeyUnsigned: no signature - a hub before ADR-0170. The key is not checked at login; jobs are, as always.
	HubKeyUnsigned HubKeyCheck = "unsigned"
	// HubKeyDowngrade: no signature, from a hub.url whose hub this agent has seen sign with hub.public_key before (its
	// state_dir says so). Whoever answers may simply have left the signature out, so it is refused like a mismatch.
	// The agent decides it from its own record; CheckHubKey, which sees one challenge, never returns it.
	HubKeyDowngrade HubKeyCheck = "downgrade"
	// HubKeyNotHybrid: this agent knows the hub's hybrid key - hub.public_key is hybrid, or state_dir holds the one
	// it learned (ADR-0225) - and the challenge is signed with Ed25519 alone or not at all. A hub before ADR-0223, or
	// whoever answers left the ML-DSA half out: refused like a mismatch (ADR-0223).
	HubKeyNotHybrid HubKeyCheck = "not_hybrid"
)

// Refused reports whether the agent refuses the hub for this finding: it sends no hello, and hub-check fails at stage
// hub_key.
func (h HubKeyCheck) Refused() bool {
	return h == HubKeyMismatch || h == HubKeyDowngrade || h == HubKeyNotHybrid
}

// Close codes an agent ends a tunnel connection with when it refuses the hub's key, before any hello (ADR-0170), from
// the private range of RFC 6455. The hub logs them as the fact they are, instead of seeing a connection that just ends.
const (
	CloseHubKeyMismatch  = 4001
	CloseHubKeyDowngrade = 4002
	CloseHubKeyNotHybrid = 4003
)

// CloseCode is the close code an agent sends for a refusal; 0 for a finding it does not refuse.
func (h HubKeyCheck) CloseCode() int {
	switch h {
	case HubKeyMismatch:
		return CloseHubKeyMismatch
	case HubKeyDowngrade:
		return CloseHubKeyDowngrade
	case HubKeyNotHybrid:
		return CloseHubKeyNotHybrid
	}
	return 0
}

// HubKeyRefusal reads a close code from an agent: the finding it refused the hub for, ok false for any other code.
func HubKeyRefusal(code int) (h HubKeyCheck, ok bool) {
	switch code {
	case CloseHubKeyMismatch:
		return HubKeyMismatch, true
	case CloseHubKeyDowngrade:
		return HubKeyDowngrade, true
	case CloseHubKeyNotHybrid:
		return HubKeyNotHybrid, true
	}
	return "", false
}

// CheckHubKey checks the challenge's signature; agentNonce is the nonce this agent sent. pinned is hub.public_key
// from agent.yaml, Ed25519 alone or hybrid; expected is the hybrid key the agent knows for it - pinned when it is
// hybrid, else the one it learned (ADR-0225), else nil.
//
// hybridKey is the hub's hybrid key the challenge proved, nil when it proved none. An agent that expected none learns
// it here: the hub names its hybrid key in the challenge, and it counts only when its Ed25519 part is the pinned key
// and its signature over this connection's nonces holds. As both halves sign the hash of the whole key, nobody can
// put another ML-DSA key next to the hub's Ed25519 key.
func (ch Challenge) CheckHubKey(agentNonce, pinned, expected []byte) (check HubKeyCheck, hybridKey []byte) {
	msg := ChallengeSigned(ch.Nonce, agentNonce)
	switch {
	case len(agentNonce) != NonceSize:
		return HubKeyMismatch, nil
	case slices.Contains(ch.Features, FeatureHybrid) && len(ch.HubSig) > 0:
		key := expected
		if key == nil {
			if !hybrid.Extends(ch.HubKey, pinned) {
				return HubKeyMismatch, nil
			}
			key = ch.HubKey
		}
		if hybrid.Verify(key, msg, ch.HubSig) {
			return HubKeyMatches, key
		}
		return HubKeyMismatch, nil
	case expected != nil:
		return HubKeyNotHybrid, nil
	case len(ch.HubSig) == 0:
		return HubKeyUnsigned, nil
	case len(pinned) == hybrid.ClassicalKeySize && hybrid.Verify(pinned, msg, ch.HubSig):
		return HubKeyMatches, nil
	}
	return HubKeyMismatch, nil
}
