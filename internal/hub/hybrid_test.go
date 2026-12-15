package hub

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/psewar/vordr/internal/hybrid"
	"github.com/psewar/vordr/internal/identity"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/wire"
)

// hybridKey is a key from a fixed seed, so that a test can name its Ed25519 part and its hybrid form apart.
func hybridKey(t *testing.T, b byte) *hybrid.PrivateKey {
	t.Helper()
	k, err := hybrid.NewPrivateKey(bytes.Repeat([]byte{b}, hybrid.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// tunnelWith connects to the tunnel as an agent with key: asking for hybrid signatures when ask is set (an agent from
// ADR-0223 on), and proving the key in the form the challenge offers, as the agent does. It returns the connection with
// the status of its hello.
func tunnelWith(t *testing.T, ts *httptest.Server, node string, key *hybrid.PrivateKey, ask bool,
	verbs ...protocol.Verb) (*wire.Conn, wire.Status) {
	t.Helper()
	var header http.Header
	if ask {
		_, header = wire.NewChallengeNonce()
	}
	ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(ts.URL, "http")+wire.TunnelPath, header)
	if err != nil {
		t.Fatal(err)
	}
	conn := wire.NewConn(ws)
	t.Cleanup(func() { conn.Close() })
	var ch wire.Challenge
	if _, raw, err := conn.Receive(5 * time.Second); err != nil || json.Unmarshal(raw, &ch) != nil {
		t.Fatalf("challenge: %v", err)
	}
	pub, sign := []byte(key.Classical()), key.SignClassical
	if slices.Contains(ch.Features, wire.FeatureHybrid) {
		pub, sign = key.Public(), key.Sign
	}
	h := wire.Hello{T: wire.THello, Node: node, PublicKey: pub, AgentVersion: "1.0", Verbs: verbs,
		Signature: sign(wire.HelloSigned(ch.Nonce, node, pub))}
	if err := conn.Send(h); err != nil {
		t.Fatal(err)
	}
	var st wire.Status
	if _, raw, err := conn.Receive(5 * time.Second); err != nil || json.Unmarshal(raw, &st) != nil {
		t.Fatalf("status: %v", err)
	}
	return conn, st
}

// A hello proves its key in the key's own form (ADR-0223): a hybrid key with a hybrid signature, an Ed25519 key with
// an Ed25519 one. A hybrid key with the Ed25519 signature alone, or the other way round, is no proof.
func TestAHelloIsSignedInTheFormOfItsKey(t *testing.T) {
	key := hybridKey(t, 1)
	nonce := bytes.Repeat([]byte{2}, wire.NonceSize)
	hello := func(pub []byte, sign func([]byte) []byte) wire.Hello {
		return wire.Hello{Node: "h", PublicKey: pub, Signature: sign(wire.HelloSigned(nonce, "h", pub))}
	}
	if !helloIdentityHolds(hello(key.Public(), key.Sign), nonce) ||
		!helloIdentityHolds(hello(key.Classical(), key.SignClassical), nonce) {
		t.Fatal("a hello signed in the form of its key was refused")
	}
	if helloIdentityHolds(hello(key.Public(), key.SignClassical), nonce) ||
		helloIdentityHolds(hello(key.Classical(), key.Sign), nonce) ||
		helloIdentityHolds(hello(key.Public()[:100], key.Sign), nonce) {
		t.Fatal("a hello signed in another form than its key's was taken")
	}
	ha := func(pub []byte, sign func([]byte) []byte) wire.HAHello {
		return wire.HAHello{Role: wire.RoleHA, Name: "ha", PublicKey: pub,
			Signature: sign(wire.HAHelloSigned(nonce, "ha", pub))}
	}
	if !haHelloIdentityHolds(ha(key.Public(), key.Sign), nonce) || haHelloIdentityHolds(ha(key.Public(),
		key.SignClassical), nonce) {
		t.Fatal("Home Assistant's hello is not checked in the form of its key")
	}
}

// A host registered with its Ed25519 key that proves the hybrid key around it is upgraded to that key, keeps its
// approval, and the event key_upgraded names both fingerprints (ADR-0225). From then on its Ed25519 key alone is
// refused as key_downgrade; another hybrid key is key_mismatch as always.
func TestTheRegisterTakesTheHybridKeyOfARegisteredHost(t *testing.T) {
	f := newViewFixture(t)
	ts := httptest.NewServer(f.srv.Handler())
	t.Cleanup(ts.Close)
	key := hybridKey(t, 3)
	oldFP, newFP := identity.Fingerprint(key.Classical()), identity.Fingerprint(key.Public())
	if _, _, err := f.srv.Reg.Admit(wire.Hello{Node: "h", PublicKey: key.Classical(), AgentVersion: "1.0"}, oldFP,
		f.now, 5); err != nil {
		t.Fatal(err)
	}
	if code := f.srv.Reg.Decide("h", wire.StateApproved, oldFP, f.now); code != AdminOK {
		t.Fatal(code)
	}

	conn, st := tunnelWith(t, ts, "h", key, true)
	if st.State != wire.StateApproved || st.Fingerprint != newFP {
		t.Fatalf("hybrid hello of the registered host: %+v", st)
	}
	conn.Close()
	if e, _ := f.srv.Reg.Get("h"); e.Fingerprint != newFP || !bytes.Equal(e.PublicKey, key.Public()) ||
		e.State != wire.StateApproved {
		t.Fatalf("register after the upgrade: %s %s", e.Fingerprint, e.State)
	}
	up := eventOf(t, f, "key_upgraded", "h")
	if up["from"] != oldFP || up["fingerprint"] != newFP {
		t.Fatalf("event: %v", up)
	}
	hellos := eventsOf(t, f, "hello", "h")
	if len(hellos) != 1 || hellos[0]["hybrid"] != true {
		t.Fatalf("hello event: %v", hellos)
	}

	if _, st := tunnelWith(t, ts, "h", key, false); st.State != wire.StateRejected || st.Reason != wire.ReasonKeyDowngrade {
		t.Fatalf("Ed25519 hello after the upgrade: %+v", st)
	}
	if _, st := tunnelWith(t, ts, "h", hybridKey(t, 4), true); st.State != wire.StateRejected ||
		st.Reason != wire.ReasonKeyMismatch {
		t.Fatalf("another hybrid key: %+v", st)
	}
	if e, _ := f.srv.Reg.Get("h"); e.Fingerprint != newFP {
		t.Fatal("a refused hello changed the register")
	}
}

// A host the operator rejected stays rejected with the key it had: its hybrid key is not taken.
func TestARejectedHostIsNotUpgraded(t *testing.T) {
	f := newViewFixture(t)
	key := hybridKey(t, 5)
	oldFP := identity.Fingerprint(key.Classical())
	if _, _, err := f.srv.Reg.Admit(wire.Hello{Node: "h", PublicKey: key.Classical()}, oldFP, f.now, 5); err != nil {
		t.Fatal(err)
	}
	if code := f.srv.Reg.Decide("h", wire.StateRejected, oldFP, f.now); code != AdminOK {
		t.Fatal(code)
	}
	state, reason, err := f.srv.Reg.Admit(wire.Hello{Node: "h", PublicKey: key.Public()},
		identity.Fingerprint(key.Public()), f.now, 5)
	if err != nil || state != wire.StateRejected || reason != wire.ReasonRejected {
		t.Fatalf("hybrid hello of a rejected host: %s %s %v", state, reason, err)
	}
	if e, _ := f.srv.Reg.Get("h"); e.Fingerprint != oldFP {
		t.Fatal("a rejected host was upgraded")
	}
}

// Home Assistant's clients are upgraded and refused the same way (ADR-0225).
func TestTheClientRegisterTakesTheHybridKey(t *testing.T) {
	clients, err := OpenClientRegistry(filepath.Join(t.TempDir(), "c.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	key := hybridKey(t, 6)
	oldFP, newFP := identity.Fingerprint(key.Classical()), identity.Fingerprint(key.Public())
	if _, _, err := clients.Admit(wire.HAHello{Name: "ha", PublicKey: key.Classical()}, oldFP, now); err != nil {
		t.Fatal(err)
	}
	if code := clients.Decide("ha", wire.StateApproved, oldFP, now); code != AdminOK {
		t.Fatal(code)
	}
	if state, reason, _ := clients.Admit(wire.HAHello{Name: "ha", PublicKey: key.Public()}, newFP, now); state !=
		wire.StateApproved || reason != wire.ReasonNone {
		t.Fatalf("hybrid hello: %s %s", state, reason)
	}
	if c, _ := clients.Get("ha"); c.Fingerprint != newFP || !bytes.Equal(c.PublicKey, key.Public()) {
		t.Fatalf("client after the upgrade: %s", c.Fingerprint)
	}
	if state, reason, _ := clients.Admit(wire.HAHello{Name: "ha", PublicKey: key.Classical()}, oldFP, now); state !=
		wire.StateRejected || reason != wire.ReasonKeyDowngrade {
		t.Fatalf("Ed25519 hello after the upgrade: %s %s", state, reason)
	}
	other := hybridKey(t, 7)
	if state, reason, _ := clients.Admit(wire.HAHello{Name: "ha", PublicKey: other.Public()},
		identity.Fingerprint(other.Public()), now); state != wire.StateRejected || reason != wire.ReasonKeyMismatch {
		t.Fatalf("another hybrid key: %s %s", state, reason)
	}
}

// An agent that asked for hybrid signatures gets every job signed with the hub's hybrid key (ADR-0223); an Ed25519
// signature alone, which an older agent gets, would not hold for the key it learned.
func TestAHybridAgentGetsHybridJobs(t *testing.T) {
	f := newViewFixture(t)
	ts := httptest.NewServer(f.srv.Handler())
	t.Cleanup(ts.Close)
	key := hybridKey(t, 8)
	fp := identity.Fingerprint(key.Public())
	if _, _, err := f.srv.Reg.Admit(wire.Hello{Node: "h", PublicKey: key.Public(), Verbs: []protocol.Verb{
		protocol.VerbCheck}}, fp, f.now, 5); err != nil {
		t.Fatal(err)
	}
	if code := f.srv.Reg.Decide("h", wire.StateApproved, fp, f.now); code != AdminOK {
		t.Fatal(code)
	}
	agent, st := tunnelWith(t, ts, "h", key, true, protocol.VerbCheck)
	if st.State != wire.StateApproved {
		t.Fatalf("status: %+v", st)
	}
	waitOnline(t, f, "h")
	if _, code := f.srv.StartJob("h", protocol.VerbCheck, "", ByAdmin); code != AdminOK {
		t.Fatal(code)
	}
	for {
		typ, raw, err := agent.Receive(5 * time.Second)
		if err != nil {
			t.Fatalf("no job: %v", err)
		}
		var m wire.JobMsg
		if typ != wire.TJob || json.Unmarshal(raw, &m) != nil {
			continue
		}
		if _, why := protocol.VerifyJob(m.Job, f.srv.Key.Public(), "h", f.now, protocol.NewReplayGuard()); why !=
			protocol.InvalidNone {
			t.Fatalf("job with the hybrid key: %s", why)
		}
		if _, why := protocol.VerifyJob(m.Job, f.srv.Key.Classical(), "h", f.now, protocol.NewReplayGuard()); why !=
			protocol.InvalidBadSignature {
			t.Fatalf("job with the Ed25519 key: %s", why)
		}
		return
	}
}

// waitOnline waits until the hub has the host's session.
func waitOnline(t *testing.T, f *viewFixture, node string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if online, _ := f.srv.Online(node); online {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not come online", node)
		}
	}
}

// publishHybrid writes a release as vordr-release sign does: manifest.sig with the Ed25519 half, manifest.hybrid.sig
// and manifest.hybrid.key.
func publishHybrid(t *testing.T, dir string, key *hybrid.PrivateKey, version string) []byte {
	t.Helper()
	m := protocol.Manifest{Version: version, Issued: time.Now().UTC(), Binaries: []protocol.ManifestBinary{
		{OS: "linux", Arch: "amd64", File: "vordr-agent-linux-amd64", SHA256: strings.Repeat("a", 64), Size: 1}}}
	raw, _ := json.Marshal(m)
	for name, data := range map[string][]byte{manifestSigFile: protocol.SignManifest(raw, key.SignClassical),
		manifestHybridSigFile: protocol.SignManifest(raw, key.Sign), manifestHybridKeyFile: key.Public(),
		"manifest.json": raw} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return raw
}

func releasesFor(t *testing.T, f *viewFixture, pub []byte) string {
	t.Helper()
	dir := t.TempDir()
	cfg := AgentUpdateConfig{PublicKey: base64.StdEncoding.EncodeToString(pub), Canary: []string{"canary"},
		CanaryCleanHours: 24, RetryAfterHours: 6}
	if issues := cfg.check(); len(issues) > 0 {
		t.Fatalf("config: %v", issues)
	}
	f.srv.Releases = NewReleases(cfg, dir, func() time.Time { return f.now })
	return dir
}

// The hub reads a release's hybrid signature with the key that made it (ADR-0223) and checks both against the
// operator key of hub.yaml, of either form. An agent that asked for hybrid signatures gets the hybrid one and the key
// in its agent_update job, an older agent the Ed25519 one alone (ADR-0225).
func TestAHybridReleaseGoesToHybridAgents(t *testing.T) {
	op := hybridKey(t, 9)
	for name, pinned := range map[string][]byte{"Ed25519 key in hub.yaml": op.Classical(),
		"hybrid key in hub.yaml": op.Public()} {
		t.Run(name, func(t *testing.T) {
			f := newViewFixture(t)
			dir := releasesFor(t, f, pinned)
			raw := publishHybrid(t, dir, op, "0.9.0")
			rel, why := f.srv.Releases.Current()
			if rel == nil || why != "" || !bytes.Equal(rel.HybridKey, op.Public()) {
				t.Fatalf("release: %v %q", rel, why)
			}
			job := protocol.Job{Verb: protocol.VerbAgentUpdate, Manifest: raw, ManifestSig: rel.Sig}
			fit := f.srv.fitManifest(&session{hybrid: true}, job)
			if !bytes.Equal(fit.ManifestSig, rel.HybridSig) || !bytes.Equal(fit.ManifestKey, op.Public()) {
				t.Fatal("a hybrid agent did not get the hybrid signature with its key")
			}
			if _, _, learned, ok := protocol.VerifyRelease(fit.Manifest, fit.ManifestSig, fit.ManifestKey,
				[]protocol.OperatorKey{{Pinned: op.Classical()}}); !ok || !bytes.Equal(learned, op.Public()) {
				t.Fatal("an agent that pins the Ed25519 key does not learn the hybrid key from the job")
			}
			older := f.srv.fitManifest(&session{}, job)
			if !bytes.Equal(older.ManifestSig, rel.Sig) || older.ManifestKey != nil {
				t.Fatal("an older agent did not get the Ed25519 signature alone")
			}
		})
	}
}

// A release whose hybrid files do not fit is no release, with the reason (ADR-0223): one of the two missing, a hybrid
// key of another operator, a signature that does not hold, and, when hub.yaml names a hybrid key, none at all.
func TestAReleaseWithBrokenHybridFilesIsRefused(t *testing.T) {
	op, other := hybridKey(t, 10), hybridKey(t, 11)
	for name, tc := range map[string]struct {
		pinned []byte
		change func(dir string)
		says   string
	}{
		"hybrid key missing": {op.Classical(), func(dir string) { os.Remove(filepath.Join(dir, manifestHybridKeyFile)) },
			"one is missing"},
		"hybrid signature missing": {op.Classical(), func(dir string) {
			os.Remove(filepath.Join(dir, manifestHybridSigFile))
		}, "one is missing"},
		"another operator's hybrid key": {op.Classical(), func(dir string) {
			os.WriteFile(filepath.Join(dir, manifestHybridKeyFile), other.Public(), 0o644)
		}, "is not the hybrid key"},
		"hybrid signature does not hold": {op.Classical(), func(dir string) {
			os.WriteFile(filepath.Join(dir, manifestHybridSigFile), bytes.Repeat([]byte{1}, hybrid.SignatureSize), 0o644)
		}, "does not hold"},
		"hybrid key in hub.yaml, no hybrid files": {op.Public(), func(dir string) {
			os.Remove(filepath.Join(dir, manifestHybridSigFile))
			os.Remove(filepath.Join(dir, manifestHybridKeyFile))
		}, "vordr-release sign writes them"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newViewFixture(t)
			dir := releasesFor(t, f, tc.pinned)
			publishHybrid(t, dir, op, "0.9.0")
			tc.change(dir)
			if rel, why := f.srv.Releases.Current(); rel != nil || !strings.Contains(why, tc.says) {
				t.Fatalf("release %v, why %q", rel, why)
			}
		})
	}
	// Without hybrid files and with an Ed25519 key in hub.yaml the release is as before.
	f := newViewFixture(t)
	dir := releasesFor(t, f, op.Classical())
	publishHybrid(t, dir, op, "0.9.0")
	os.Remove(filepath.Join(dir, manifestHybridSigFile))
	os.Remove(filepath.Join(dir, manifestHybridKeyFile))
	if rel, why := f.srv.Releases.Current(); rel == nil || why != "" || rel.HybridSig != nil {
		t.Fatalf("Ed25519 release: %v %q", rel, why)
	}
}

// hub.yaml takes an operator key of either form; the backup must be another key, also when one of them is the hybrid
// form of the other.
func TestAgentUpdateConfigTakesEitherKeyForm(t *testing.T) {
	op, backup := hybridKey(t, 12), hybridKey(t, 13)
	b64 := base64.StdEncoding.EncodeToString
	base := AgentUpdateConfig{Canary: []string{"canary"}, CanaryCleanHours: 24, RetryAfterHours: 6}
	for name, tc := range map[string]struct {
		main, backup string
		issues       int
	}{
		"Ed25519":                         {b64(op.Classical()), "", 0},
		"hybrid":                          {b64(op.Public()), "", 0},
		"hybrid with an Ed25519 backup":   {b64(op.Public()), b64(backup.Classical()), 0},
		"backup is the main key's half":   {b64(op.Public()), b64(op.Classical()), 1},
		"backup is the same hybrid key":   {b64(op.Public()), b64(op.Public()), 1},
		"not a key":                       {b64([]byte("short")), "", 1},
		"backup not a key":                {b64(op.Public()), b64(op.Public()[:40]), 1},
		"main missing, backup is a key":   {"", b64(backup.Public()), 1},
		"hybrid backup to an Ed25519 key": {b64(op.Classical()), b64(backup.Public()), 0},
	} {
		cfg := base
		cfg.PublicKey, cfg.BackupPublicKey = tc.main, tc.backup
		if got := cfg.check(); len(got) != tc.issues {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// The tunnel's TLS key exchange between Go ends is post-quantum (ADR-0226): Vördr sets no CurvePreferences, so Go's
// default X25519MLKEM768 is negotiated, and the hello event names it.
func TestTheTunnelKeyExchangeIsPostQuantum(t *testing.T) {
	f := newViewFixture(t)
	ts := httptest.NewTLSServer(f.srv.Handler())
	t.Cleanup(ts.Close)
	tlsCfg := ts.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	nonce, header := wire.NewChallengeNonce()
	dialer := websocket.Dialer{TLSClientConfig: tlsCfg}
	ws, _, err := dialer.Dial("wss"+strings.TrimPrefix(ts.URL, "https")+wire.TunnelPath, header)
	if err != nil {
		t.Fatal(err)
	}
	conn := wire.NewConn(ws)
	defer conn.Close()
	tc, ok := ws.UnderlyingConn().(*tls.Conn)
	if !ok {
		t.Fatal("not a TLS connection")
	}
	if id := tc.ConnectionState().CurveID; !wire.PostQuantumKeyExchange(id) || id != tls.X25519MLKEM768 {
		t.Fatalf("key exchange: %s", id)
	}
	var ch wire.Challenge
	if _, raw, err := conn.Receive(5 * time.Second); err != nil || json.Unmarshal(raw, &ch) != nil {
		t.Fatalf("challenge: %v", err)
	}
	if got, _ := ch.CheckHubKey(nonce, f.srv.Key.Classical(), nil); got != wire.HubKeyMatches {
		t.Fatalf("hub key: %s", got)
	}
	key := hybridKey(t, 14)
	if err := conn.Send(wire.Hello{T: wire.THello, Node: "h", PublicKey: key.Public(), AgentVersion: "1.0",
		Signature: key.Sign(wire.HelloSigned(ch.Nonce, "h", key.Public()))}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := conn.Receive(5 * time.Second); err != nil {
		t.Fatal(err)
	}
	if e := eventOf(t, f, "hello", "h"); e["key_exchange"] != "X25519MLKEM768" || e["hybrid"] != true {
		t.Fatalf("hello event: %v", e)
	}
	for _, id := range []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384} {
		if wire.PostQuantumKeyExchange(id) {
			t.Errorf("%s counts as post-quantum", id)
		}
	}
}
