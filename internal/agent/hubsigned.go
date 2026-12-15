package agent

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/psewar/vordr/internal/hybrid"
	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/wire"
)

// Downgrade protection (ADR-0170): once this agent has seen the hub at hub.url sign its challenge with
// hub.public_key, it keeps that fact in its state_dir. A later unsigned challenge from the same hub.url, with the same
// hub.public_key, is then no older hub but a downgrade, refused like another key. The very first contact cannot be
// protected this way: until a hub has signed once, unsigned passes, so that older hubs keep working.
//
// The same record keeps the hub's hybrid key (ADR-0223) once a challenge proved it (ADR-0225): from then on the hub
// must sign with it, and a challenge or job signed with Ed25519 alone is refused as not_hybrid.

// hubSignedFile: the record in state_dir.
const hubSignedFile = "hub-signed.json"

// hubSigned is the record: the hub at URL signed its challenge with PublicKey (standard base64 of the key's bytes).
// Both as agent.yaml names them; agent.yaml changed in either names another hub, which may be older, and starts fresh.
type hubSigned struct {
	URL       string    `json:"hub_url"`
	PublicKey string    `json:"hub_public_key"`
	Since     time.Time `json:"since"` // when it was first seen, for the operator
	// HybridKey is the hub's hybrid key a challenge proved (ADR-0225), standard base64; its Ed25519 part is PublicKey.
	// Empty while the hub signed with Ed25519 alone, and when hub.public_key is the hybrid key itself.
	HybridKey   string     `json:"hub_hybrid_key,omitempty"`
	HybridSince *time.Time `json:"hybrid_since,omitempty"` // when it was learned, for the operator
}

func hubSignedPath(stateDir string) string { return filepath.Join(stateDir, hubSignedFile) }

// HubSignedRecord is what this agent remembers about the hub that agent.yaml names now.
type HubSignedRecord int

const (
	// HubSignedNone: no record for this hub.url and hub.public_key - a fresh install, or agent.yaml names another hub.
	HubSignedNone HubSignedRecord = iota
	// HubSignedSeen: the hub at this hub.url signed with this hub.public_key before.
	HubSignedSeen
	// HubSignedUnreadable: the record exists but cannot be read. It counts as seen, with a hybrid key: the file
	// exists only because a hub signed, and refusing an unsigned or Ed25519-only challenge is the safe side. A hub that
	// signs with its hybrid key replaces it.
	HubSignedUnreadable
)

// hubRecord is the record as this agent reads it for the hub of its agent.yaml.
type hubRecord struct {
	state HubSignedRecord
	// hybrid is the hub's hybrid key the record holds; nil when it holds none, or does not belong to this hub.
	hybrid []byte
	// hybridSeen: the hub proved a hybrid key before - hybrid is set, or the record cannot be read.
	hybridSeen        bool
	since, hybridFrom time.Time
}

// readHubRecord reports what state_dir says about the hub of cfg.
func readHubRecord(cfg policy.Config) hubRecord {
	path := hubSignedPath(cfg.StateDir)
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return hubRecord{state: HubSignedNone}
	}
	unreadable := hubRecord{state: HubSignedUnreadable, hybridSeen: true}
	raw, err := os.ReadFile(path)
	var rec hubSigned
	if err != nil || json.Unmarshal(raw, &rec) != nil {
		return unreadable
	}
	key := cfg.HubKey()
	if key == nil || rec.URL != cfg.Hub.URL || rec.PublicKey != base64.StdEncoding.EncodeToString(key) {
		return hubRecord{state: HubSignedNone}
	}
	out := hubRecord{state: HubSignedSeen, since: rec.Since}
	if rec.HybridKey != "" {
		learned, err := base64.StdEncoding.DecodeString(rec.HybridKey)
		if err != nil || !hybrid.Extends(learned, key) {
			return unreadable // not this hub's hybrid key: nobody wrote that but by hand
		}
		out.hybrid, out.hybridSeen = learned, true
		if rec.HybridSince != nil {
			out.hybridFrom = *rec.HybridSince
		}
	}
	return out
}

// readHubSigned is the state alone.
func readHubSigned(cfg policy.Config) HubSignedRecord { return readHubRecord(cfg).state }

// expected is the hybrid key the hub must sign with: hub.public_key when it is hybrid, else the one learned, else nil.
func (r hubRecord) expected(pinned []byte) []byte {
	if hybrid.IsHybrid(pinned) {
		return pinned
	}
	return r.hybrid
}

// judge applies the record to what one challenge says. Unsigned from a hub that signed before is a downgrade;
// Ed25519 alone from a hub whose hybrid key the record cannot name (unreadable) is not_hybrid. What the signature
// says otherwise stays.
func (r hubRecord) judge(check wire.HubKeyCheck, proven []byte) wire.HubKeyCheck {
	switch {
	case check == wire.HubKeyUnsigned && r.state != HubSignedNone:
		return wire.HubKeyDowngrade
	case check == wire.HubKeyMatches && proven == nil && r.hybridSeen:
		return wire.HubKeyNotHybrid
	}
	return check
}

// needsWrite reports whether a challenge that matched adds to the record: the first signature of this hub, or the
// first hybrid one.
func (r hubRecord) needsWrite(pinned, proven []byte) bool {
	if r.state != HubSignedSeen {
		return true
	}
	return proven != nil && !hybrid.IsHybrid(pinned) && !bytes.Equal(r.hybrid, proven)
}

// rememberHubSigned writes the record for the hub of cfg, atomically: the hub signed, and proven, when not nil, is the
// hybrid key its challenge proved. What prev already held stays, with its dates.
func rememberHubSigned(cfg policy.Config, now time.Time, prev hubRecord, proven []byte) error {
	now = now.UTC()
	pinned := cfg.HubKey()
	rec := hubSigned{URL: cfg.Hub.URL, PublicKey: base64.StdEncoding.EncodeToString(pinned), Since: now}
	if prev.state == HubSignedSeen && !prev.since.IsZero() {
		rec.Since = prev.since
	}
	learned, since := prev.hybrid, prev.hybridFrom
	if proven != nil && !hybrid.IsHybrid(pinned) && !bytes.Equal(learned, proven) {
		learned, since = proven, now
	}
	if learned != nil {
		if since.IsZero() {
			since = now
		}
		rec.HybridKey, rec.HybridSince = base64.StdEncoding.EncodeToString(learned), &since
	}
	return writeJSON(hubSignedPath(cfg.StateDir), rec)
}

// hubSignedNote says, for humans, where a downgrade comes from and how a hub put back on purpose is let in again.
func hubSignedNote(cfg policy.Config, rec HubSignedRecord) string {
	path := hubSignedPath(cfg.StateDir)
	if rec == HubSignedUnreadable {
		return path + " exists but cannot be read here, so it counts as signed before; as the agent's own user, " +
			"or with that file removed, it is read again"
	}
	return path + " remembers that this hub signed its challenge; if the hub was put back to a version before " +
		"ADR-0170 on purpose, remove that file"
}

// hybridNote says, for humans, why the hub must sign with its hybrid key and how a hub put back on purpose is let in
// again (ADR-0225).
func hybridNote(cfg policy.Config) string {
	if hybrid.IsHybrid(cfg.HubKey()) {
		return "hub.public_key in agent.yaml is the hub's hybrid key, which a hub before ADR-0223 cannot sign with; if " +
			"it was put back on purpose, pin its Ed25519 key there instead (vordr-hub key prints both)"
	}
	path := hubSignedPath(cfg.StateDir)
	if readHubSigned(cfg) == HubSignedUnreadable {
		return path + " exists but cannot be read here, so the hub counts as having signed with its hybrid key; as " +
			"the agent's own user, or with that file removed, it is read again"
	}
	return path + " holds the hybrid key this hub proved before (ADR-0225); if the hub was put back to a version " +
		"before ADR-0223 on purpose, remove that file"
}
