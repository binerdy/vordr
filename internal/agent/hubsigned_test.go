package agent

import (
	"bytes"
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/hybrid"
	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/wire"
)

// The record of a hub that signed (ADR-0170) belongs to one hub.url and one hub.public_key: agent.yaml changed in
// either starts fresh. Without it nothing changes; an unreadable one counts as seen.
func TestHubSignedRecord(t *testing.T) {
	dir := t.TempDir()
	key, other := otherKey(t), otherKey(t)
	cfg := policy.Config{StateDir: dir, Hub: policy.Hub{URL: "wss://hub.example/v1/tunnel", PublicKey: key}}
	if got := readHubSigned(cfg); got != HubSignedNone {
		t.Fatalf("fresh install: %v", got)
	}
	if err := rememberHubSigned(cfg, time.Now(), hubRecord{}, nil); err != nil {
		t.Fatal(err)
	}
	if got := readHubSigned(cfg); got != HubSignedSeen {
		t.Fatalf("after remembering: %v", got)
	}
	moved := cfg
	moved.Hub.URL = "wss://hub.invalid/v1/tunnel"
	rekeyed := cfg
	rekeyed.Hub.PublicKey = other
	for name, c := range map[string]policy.Config{"another hub.url": moved, "another hub.public_key": rekeyed} {
		if got := readHubSigned(c); got != HubSignedNone {
			t.Errorf("%s: %v", name, got)
		}
	}
	if err := os.WriteFile(hubSignedPath(dir), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readHubRecord(cfg); got.state != HubSignedUnreadable || !got.hybridSeen {
		t.Fatalf("damaged record: %+v", got)
	}
}

// An agent that pins the hub's Ed25519 key learns its hybrid key from the first hybrid challenge (ADR-0225) and keeps
// it with the record, with the date the hub first signed. From then on the hub must sign with it.
func TestHubRecordLearnsTheHybridKey(t *testing.T) {
	dir := t.TempDir()
	hub, err := hybrid.NewPrivateKey(bytes.Repeat([]byte{7}, hybrid.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	pinned := []byte(hub.Classical())
	cfg := policy.Config{StateDir: dir, Hub: policy.Hub{URL: "wss://hub.example/v1/tunnel",
		PublicKey: base64.StdEncoding.EncodeToString(pinned)}}
	first := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := rememberHubSigned(cfg, first, readHubRecord(cfg), nil); err != nil {
		t.Fatal(err)
	}
	rec := readHubRecord(cfg)
	if rec.state != HubSignedSeen || rec.hybrid != nil || rec.expected(pinned) != nil {
		t.Fatalf("after an Ed25519 signature: %+v", rec)
	}
	if !rec.needsWrite(pinned, hub.Public()) || rec.needsWrite(pinned, nil) {
		t.Fatal("needsWrite: only the first hybrid signature adds to a record that exists")
	}
	if err := rememberHubSigned(cfg, first.Add(time.Hour), rec, hub.Public()); err != nil {
		t.Fatal(err)
	}
	rec = readHubRecord(cfg)
	if !bytes.Equal(rec.hybrid, hub.Public()) || !bytes.Equal(rec.expected(pinned), hub.Public()) ||
		!rec.since.Equal(first) || !rec.hybridFrom.Equal(first.Add(time.Hour)) {
		t.Fatalf("after a hybrid signature: %+v", rec)
	}
	if rec.needsWrite(pinned, hub.Public()) {
		t.Fatal("the same hybrid key again needs no write")
	}
	if !strings.Contains(hybridNote(cfg), hubSignedFile) {
		t.Errorf("note: %s", hybridNote(cfg))
	}

	// A hybrid key in the record that is not this hub's makes the record unreadable: nobody wrote it but by hand.
	other, _ := hybrid.NewPrivateKey(bytes.Repeat([]byte{8}, hybrid.SeedSize))
	if err := writeJSON(hubSignedPath(dir), hubSigned{URL: cfg.Hub.URL, PublicKey: cfg.Hub.PublicKey,
		HybridKey: base64.StdEncoding.EncodeToString(other.Public())}); err != nil {
		t.Fatal(err)
	}
	if rec := readHubRecord(cfg); rec.state != HubSignedUnreadable || rec.hybrid != nil || !rec.hybridSeen {
		t.Fatalf("foreign hybrid key: %+v", rec)
	}

	// agent.yaml that pins the hybrid key itself needs no learned one.
	cfg.Hub.PublicKey = base64.StdEncoding.EncodeToString(hub.Public())
	if got := (hubRecord{}).expected(cfg.HubKey()); !bytes.Equal(got, hub.Public()) {
		t.Fatal("a hybrid hub.public_key is not what the hub must sign with")
	}
	if !strings.Contains(hybridNote(cfg), "vordr-hub key") {
		t.Errorf("note for a hybrid pin: %s", hybridNote(cfg))
	}
}

// Only an unsigned challenge, and an Ed25519 one where the hub signed hybrid before, change with a record. What the
// signature says otherwise stays.
func TestJudgeHubKey(t *testing.T) {
	proof := []byte("hybrid")
	for _, tc := range []struct {
		check  wire.HubKeyCheck
		rec    hubRecord
		proven []byte
		want   wire.HubKeyCheck
	}{
		{wire.HubKeyUnsigned, hubRecord{state: HubSignedNone}, nil, wire.HubKeyUnsigned},
		{wire.HubKeyUnsigned, hubRecord{state: HubSignedSeen}, nil, wire.HubKeyDowngrade},
		{wire.HubKeyUnsigned, hubRecord{state: HubSignedUnreadable, hybridSeen: true}, nil, wire.HubKeyDowngrade},
		{wire.HubKeyMatches, hubRecord{state: HubSignedNone}, nil, wire.HubKeyMatches},
		{wire.HubKeyMatches, hubRecord{state: HubSignedSeen}, nil, wire.HubKeyMatches},
		{wire.HubKeyMatches, hubRecord{state: HubSignedUnreadable, hybridSeen: true}, nil, wire.HubKeyNotHybrid},
		{wire.HubKeyMatches, hubRecord{state: HubSignedUnreadable, hybridSeen: true}, proof, wire.HubKeyMatches},
		{wire.HubKeyMismatch, hubRecord{state: HubSignedNone}, nil, wire.HubKeyMismatch},
		{wire.HubKeyMismatch, hubRecord{state: HubSignedSeen}, nil, wire.HubKeyMismatch},
		{wire.HubKeyNotHybrid, hubRecord{state: HubSignedSeen, hybridSeen: true}, nil, wire.HubKeyNotHybrid},
	} {
		if got := tc.rec.judge(tc.check, tc.proven); got != tc.want {
			t.Errorf("%s with record %+v, proven %v: %s, want %s", tc.check, tc.rec, tc.proven != nil, got, tc.want)
		}
	}
}
