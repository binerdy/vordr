package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"log"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/wire"
)

// Hybrid signatures between agent and hub (ADR-0223, ADR-0225), against the real hub and a test hub whose answers
// can change.

// An agent whose agent.yaml pins the hub's Ed25519 key, as every agent.yaml before ADR-0223 does, learns the hub's
// hybrid key at its first login and keeps it; from then on jobs must carry the hybrid signature. The hub takes the
// agent's hybrid key, and hub-check reports the hybrid signature and the post-quantum key exchange.
func TestTheAgentLearnsTheHubsHybridKey(t *testing.T) {
	h := startHub(t, 5)
	c := h.client(t, "host-a", &fakeChecker{})
	if r := Probe(context.Background(), c.Cfg); r.Failed != "" || r.HubKey != wire.HubKeyMatches || !r.HubKeyHybrid ||
		r.KeyExchange != "X25519MLKEM768" || !r.PostQuantum {
		t.Fatalf("hub-check: %+v", r)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)
	waitFor(t, "pending", func() bool { return state(h.reg, "host-a") == wire.StatePendingApproval })
	if got := c.hubKeyState(); got != wire.HubKeyMatches {
		t.Fatalf("hub key: %s", got)
	}
	if rec := readHubRecord(c.Cfg); rec.state != HubSignedSeen || !bytes.Equal(rec.hybrid, h.key.Public()) {
		t.Fatalf("record: %+v", rec)
	}
	if !bytes.Equal(c.hubVerifyKey(), h.key.Public()) {
		t.Fatal("jobs are not checked with the hub's hybrid key")
	}
	if e, _ := h.reg.Get("host-a"); e.Fingerprint != c.ID.Fingerprint() {
		t.Fatalf("the hub registered %s, not the agent's hybrid key %s", e.Fingerprint, c.ID.Fingerprint())
	}
}

// Once the agent learned the hub's hybrid key, a challenge with the Ed25519 signature alone from the same hub.url is
// refused as not_hybrid: no hello, close code 4003, hub-check fails at stage hub_key and names the record, and the
// log says how a hub put back on purpose is let in again. A hub that signs hybrid again is taken.
func TestNoLoginWhenTheHubDropsItsHybridSignature(t *testing.T) {
	s := startSigningHub(t, signsUnless(new(atomic.Bool)))
	s.hybrid.Store(true)
	first := s.client(t, "host-a", &fakeChecker{})
	loginOnce(t, first, s)
	if rec := readHubRecord(first.Cfg); !bytes.Equal(rec.hybrid, s.key.Public()) {
		t.Fatalf("record after a hybrid challenge: %+v", rec)
	}

	s.hybrid.Store(false) // the same hub.url answers with the Ed25519 signature alone
	c := NewClient(first.Cfg, first.ID, "test", first.Facts, &fakeChecker{}, quiet)
	var logged syncBuffer
	c.Log = log.New(&logged, "", 0)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second) // bounded: a login would hold the session
	defer cancel()
	if end := c.session(ctx); end.hubKey != wire.HubKeyNotHybrid || end.established || end.err != nil {
		t.Fatalf("session: %+v", end)
	}
	select {
	case <-s.hello:
		t.Fatal("hello sent to a hub that dropped its hybrid signature")
	case code := <-s.closed:
		if code != wire.CloseHubKeyNotHybrid {
			t.Fatalf("close code %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the connection did not end")
	}
	if r := Probe(context.Background(), c.Cfg); r.Failed != StageHubKey || r.HubKey != wire.HubKeyNotHybrid ||
		!strings.Contains(r.Detail, hubSignedFile) {
		t.Fatalf("hub-check: %+v", r)
	}
	rctx, rcancel := context.WithCancel(context.Background())
	go c.Run(rctx)
	waitFor(t, "the refusal in the log", func() bool { return strings.Contains(logged.String(), "hub_key not_hybrid") })
	rcancel()
	if !strings.Contains(logged.String(), hubSignedPath(c.Cfg.StateDir)) {
		t.Errorf("log: %s", logged.String())
	}

	s.hybrid.Store(true)
	loginOnce(t, c, s)
}

// agent.yaml may pin the hub's hybrid key itself: then a hub that does not sign with it is refused from the first
// contact, with nothing learned; one that does is taken, and the record keeps the pinned key alone.
func TestAHybridPinNeedsTheHybridSignature(t *testing.T) {
	s := startSigningHub(t, signsUnless(new(atomic.Bool)))
	c := s.client(t, "host-a", &fakeChecker{})
	c.Cfg.Hub.PublicKey = base64.StdEncoding.EncodeToString(s.key.Public())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if end := c.session(ctx); end.hubKey != wire.HubKeyNotHybrid {
		t.Fatalf("Ed25519 challenge to a hybrid pin: %+v", end)
	}
	if r := Probe(context.Background(), c.Cfg); r.HubKey != wire.HubKeyNotHybrid || !strings.Contains(r.Detail,
		"vordr-hub key") {
		t.Fatalf("hub-check: %+v", r)
	}
	s.hybrid.Store(true)
	loginOnce(t, c, s)
	if rec := readHubRecord(c.Cfg); rec.state != HubSignedSeen || rec.hybrid != nil {
		t.Fatalf("record for a hybrid pin: %+v", rec)
	}
	if !bytes.Equal(c.hubVerifyKey(), s.key.Public()) {
		t.Fatal("jobs are not checked with the pinned hybrid key")
	}
}
