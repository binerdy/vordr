---
status: accepted
date: 2026-12-15
decision-makers: maintainer (2026-12-15, asked to move Vördr to post-quantum cryptography; chose to derive the ML-DSA key from the existing seed; accepted with the merge); proposed by Claude
---

# The ML-DSA key is derived from the existing seed

Part of [ADR-0223](0223-signatures-are-hybrid-ed25519-and-ml-dsa-65.md).

## Context and Problem Statement

Every key in Vördr is one 32-byte Ed25519 seed: the agent's identity (a file with mode 0600, or protected by DPAPI on
Windows), the hub key, the operator key and its backup in the files of `vordr-release`, and the Home Assistant
client's key in its config entry. A hybrid key ([ADR-0223](0223-signatures-are-hybrid-ed25519-and-ml-dsa-65.md)) needs
an ML-DSA-65 private key as well. FIPS 204 creates one from a 32-byte seed too.

Where does the ML-DSA-65 key of a holder come from?

## Decision Drivers

* Existing installations get their hybrid key without a migration step and without a new secret to protect.
* The Ed25519 key and its fingerprint stay as they are: approvals and pins keep holding
  ([ADR-0225](0225-the-move-to-hybrid-keys-learns-once-then-requires.md)).
* A backup of a key file stays a complete backup of the key.
* Different algorithms do not share raw key material.

## Considered Options

1. Derive the ML-DSA-65 seed from the existing seed with HKDF-SHA256.
2. A second, independent ML-DSA key in its own file or field.
3. The existing seed itself as the ML-DSA-65 seed.

## Decision Outcome

Chosen option: **1**.

* The ML-DSA-65 seed is `HKDF-SHA256(seed, salt: none, info: "vordr/ml-dsa-65-seed/v1")`, 32 bytes. The Ed25519 key is
  the seed's, as before.
* Key files and the config entry keep their format. A binary from ADR-0223 on reads the same seed and has the hybrid
  key at once; `vordr-hub key`, `vordr-agent identity` and `vordr-release public-key` print it next to the Ed25519 key.
* Changing the derivation changes every hybrid key. It needs a new `info` and an ADR that supersedes this one.

Option 2 makes a second secret to create, protect, back up and hand to the same places, and a half-present key a state
every tool must handle. Option 3 would use the same bytes as the seed of two algorithms; no attack is known, but domain
separation costs one HKDF call.

### Consequences

* Good, because no new file, no new field, no migration.
* Good, because the hybrid key follows from what is already backed up.
* Bad, because both halves come from one seed: whoever has the seed has both. This holds for any form that keeps both
  private keys in one place, which every holder here does.
* Bad, because the derivation is Vördr's own; the test vectors fix it for both implementations.

### Confirmation

* The vectors in `internal/hybrid/testdata/vectors.json` hold the seed, the derived ML-DSA seed and the hybrid public
  key; Go (`TestVectors`) and Python (`test_the_keys_and_signatures_of_internal_hybrid`) check them.
* `TestAnOlderKeyFileKeepsItsEd25519Key` in `cmd/vordr-release` checks that a key file from before keeps its Ed25519
  public key; `internal/identity` checks the same for the agent's identity.
