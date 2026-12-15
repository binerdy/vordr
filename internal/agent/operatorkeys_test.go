package agent

import (
	"bytes"
	"os"
	"testing"
	"time"

	"github.com/psewar/vordr/internal/hybrid"
)

// The operator's hybrid key is learned per Ed25519 key of agent.yaml and kept in state_dir (ADR-0225). A hybrid key in
// agent.yaml needs no record; a damaged record makes every Ed25519 key hybrid-only until a hybrid release rewrites it.
func TestOperatorKeysRecord(t *testing.T) {
	dir := t.TempDir()
	op, _ := hybrid.NewPrivateKey(bytes.Repeat([]byte{4}, hybrid.SeedSize))
	backup, _ := hybrid.NewPrivateKey(bytes.Repeat([]byte{5}, hybrid.SeedSize))
	pinned := [][]byte{op.Classical(), backup.Classical()}

	keys := operatorKeys(dir, pinned)
	if len(keys) != 2 || keys[0].Learned != nil || keys[0].HybridOnly || keys[1].Learned != nil {
		t.Fatalf("fresh: %+v", keys)
	}
	if err := rememberOperatorKey(dir, op.Classical(), op.Public(), time.Now()); err != nil {
		t.Fatal(err)
	}
	keys = operatorKeys(dir, pinned)
	if !bytes.Equal(keys[0].Learned, op.Public()) || keys[1].Learned != nil {
		t.Fatalf("after learning the main key: %+v", keys)
	}
	if err := rememberOperatorKey(dir, backup.Classical(), backup.Public(), time.Now()); err != nil {
		t.Fatal(err)
	}
	keys = operatorKeys(dir, pinned)
	if !bytes.Equal(keys[0].Learned, op.Public()) || !bytes.Equal(keys[1].Learned, backup.Public()) {
		t.Fatalf("after learning the backup: %+v", keys)
	}

	// A hybrid key the record names for another Ed25519 key is not taken.
	if err := rememberOperatorKey(dir, op.Classical(), backup.Public(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if keys = operatorKeys(dir, pinned); keys[0].Learned != nil || !keys[0].HybridOnly {
		t.Fatalf("foreign hybrid key for the main key: %+v", keys[0])
	}

	if err := os.WriteFile(operatorKeysPath(dir), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	keys = operatorKeys(dir, [][]byte{op.Classical(), backup.Public()})
	if !keys[0].HybridOnly || keys[1].HybridOnly || keys[0].Expected() != nil ||
		!bytes.Equal(keys[1].Expected(), backup.Public()) {
		t.Fatalf("damaged record: %+v", keys)
	}
	if err := rememberOperatorKey(dir, op.Classical(), op.Public(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if keys = operatorKeys(dir, pinned); !bytes.Equal(keys[0].Learned, op.Public()) || keys[0].HybridOnly {
		t.Fatalf("a hybrid release did not rewrite the damaged record: %+v", keys[0])
	}
}
