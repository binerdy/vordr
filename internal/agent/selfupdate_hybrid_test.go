//go:build linux

package agent

import (
	"bytes"
	"os"
	"testing"

	"github.com/psewar/vordr/internal/hybrid"
	"github.com/psewar/vordr/internal/protocol"
)

// An agent whose agent.yaml pins the operator's Ed25519 key learns the operator's hybrid key from the first release
// signed with it (ADR-0225) and keeps it in state_dir. From then on a release signed with the Ed25519 half alone is
// refused as bad_manifest, also after a restart; a hybrid release still installs.
func TestSelfUpdateLearnsTheOperatorsHybridKey(t *testing.T) {
	f := newUpdateFixture(t)
	op, err := hybrid.NewPrivateKey(bytes.Repeat([]byte{21}, hybrid.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	f.keys = [][]byte{op.Classical()}
	state := t.TempDir()
	hybridJob := func(version string) protocol.Job {
		j := f.job(t, version, newAgentScript(version), f.priv) // its signature is replaced below
		j.ManifestSig, j.ManifestKey = protocol.SignManifest(j.Manifest, op.Sign), op.Public()
		return j
	}
	classicalJob := func(version string) protocol.Job {
		j := f.job(t, version, newAgentScript(version), f.priv) // its signature is replaced below
		j.ManifestSig = protocol.SignManifest(j.Manifest, op.SignClassical)
		return j
	}

	// Before: the Ed25519 signature alone installs, as for every agent before ADR-0223.
	f.served = newAgentScript("0.7.0")
	var out outbox
	f.client(t, "0.6.0", state).agentUpdate(classicalJob("0.7.0"), out.send)
	if f.exits != 1 {
		t.Fatalf("Ed25519 release before any hybrid one: %+v", out.sent)
	}
	if _, err := os.Stat(operatorKeysPath(state)); err == nil {
		t.Fatal("an Ed25519 release taught a hybrid key")
	}
	_ = os.Remove(markerFile(state))

	// The first hybrid release: installs, and the hybrid key is kept.
	f.served = newAgentScript("0.8.0")
	f.client(t, "0.7.0", state).agentUpdate(hybridJob("0.8.0"), out.send)
	if f.exits != 2 {
		t.Fatalf("hybrid release: %+v", out.sent)
	}
	if keys := operatorKeys(state, f.keys); !bytes.Equal(keys[0].Learned, op.Public()) {
		t.Fatalf("hybrid key not kept: %+v", keys)
	}
	_ = os.Remove(markerFile(state))

	// From then on, also in a new process: the Ed25519 signature alone is refused, a hybrid one installs.
	f.served = newAgentScript("0.9.0")
	var refused outbox
	f.client(t, "0.8.0", state).agentUpdate(classicalJob("0.9.0"), refused.send)
	if fin := refused.final(); fin.Code != protocol.CodeRejectedInvalidJob || fin.Reason != protocol.InvalidBadManifest ||
		f.exits != 2 {
		t.Fatalf("Ed25519 release after the hybrid key was learned: %+v, exits %d", refused.sent, f.exits)
	}
	f.client(t, "0.8.0", state).agentUpdate(hybridJob("0.9.0"), out.send)
	if f.exits != 3 {
		t.Fatalf("hybrid release after learning: %+v", out.sent)
	}
}
