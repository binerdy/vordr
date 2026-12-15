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
	"github.com/psewar/vordr/internal/protocol"
)

// The operator's hybrid release keys this agent learned (ADR-0225). agent.yaml may pin the operator key as Ed25519
// alone, as before ADR-0223. The first release signed with the hybrid key whose Ed25519 part is that key teaches the
// agent the hybrid key; it keeps it in state_dir, and from then on a release signed with the Ed25519 half alone is
// refused: whoever stole only that half, or breaks it one day, cannot sign a release this agent takes.

// operatorKeysFile: the record in state_dir.
const operatorKeysFile = "operator-keys.json"

func operatorKeysPath(stateDir string) string { return filepath.Join(stateDir, operatorKeysFile) }

// operatorKeysRecord is the file: for each Ed25519 operator key, the hybrid key a release proved for it.
type operatorKeysRecord struct {
	Keys []learnedOperatorKey `json:"keys"`
}

type learnedOperatorKey struct {
	PublicKey string    `json:"public_key"` // the Ed25519 key as agent.yaml pins it, standard base64
	HybridKey string    `json:"hybrid_key"` // the hybrid key a release proved for it, standard base64
	Since     time.Time `json:"since"`      // when it was learned, for the operator
}

// operatorKeys returns the operator keys of agent.yaml with what state_dir learned for them. A record that cannot be
// read counts as learned for every Ed25519 key: the file exists only because a release proved a hybrid key, and
// refusing a release signed with Ed25519 alone is the safe side. A hybrid release rewrites it.
func operatorKeys(stateDir string, pinned [][]byte) []protocol.OperatorKey {
	out := make([]protocol.OperatorKey, len(pinned))
	for i, p := range pinned {
		out[i].Pinned = p
	}
	path := operatorKeysPath(stateDir)
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return out
	}
	raw, err := os.ReadFile(path)
	var rec operatorKeysRecord
	readable := err == nil && json.Unmarshal(raw, &rec) == nil
	for i := range out {
		if hybrid.IsHybrid(out[i].Pinned) {
			continue // agent.yaml names the hybrid key itself
		}
		if !readable {
			out[i].HybridOnly = true
			continue
		}
		pin := base64.StdEncoding.EncodeToString(out[i].Pinned)
		for _, l := range rec.Keys {
			if l.PublicKey != pin {
				continue
			}
			learned, err := base64.StdEncoding.DecodeString(l.HybridKey)
			if err != nil || !hybrid.Extends(learned, out[i].Pinned) {
				out[i].HybridOnly = true // not this key's hybrid key: nobody wrote that but by hand
				continue
			}
			out[i].Learned = learned
		}
	}
	return out
}

// rememberOperatorKey records, atomically, that a release proved learned as the hybrid key of the Ed25519 operator
// key pinned. Entries for other keys stay; a record that cannot be read is replaced.
func rememberOperatorKey(stateDir string, pinned, learned []byte, now time.Time) error {
	path := operatorKeysPath(stateDir)
	var rec operatorKeysRecord
	if _, err := os.Stat(path); err == nil {
		raw, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(raw, &rec) != nil {
			rec = operatorKeysRecord{}
		}
	}
	pin := base64.StdEncoding.EncodeToString(pinned)
	keep := rec.Keys[:0]
	for _, k := range rec.Keys {
		if k.PublicKey != pin {
			keep = append(keep, k)
			continue
		}
		if prev, err := base64.StdEncoding.DecodeString(k.HybridKey); err == nil && bytes.Equal(prev, learned) {
			return nil // known already
		}
	}
	rec.Keys = append(keep, learnedOperatorKey{PublicKey: pin,
		HybridKey: base64.StdEncoding.EncodeToString(learned), Since: now.UTC()})
	return writeJSON(path, rec)
}
