---
status: accepted
date: 2026-12-15
decision-makers: maintainer (2026-12-15, asked to move Vördr to post-quantum cryptography; chose the hybrid of Ed25519 and ML-DSA-65 over the alternatives below; accepted with the merge); proposed by Claude
---

# Signatures are hybrid: Ed25519 and ML-DSA-65

Changes the signature scheme behind [ADR-0023](0023-own-ha-integration.md) (the Home Assistant client's key),
[ADR-0032](0032-self-update-signed-by-operator.md) and [ADR-0035](0035-backup-operator-key.md) (release signatures),
[ADR-0070](0070-hub-vets-and-signs-the-update-plan.md) (vet answers) and
[ADR-0170](0170-the-hub-signs-its-challenge-and-the-agent-checks-its-key.md) (the signed challenge). What each of them
decides stays; only the signature changes. The key material is
[ADR-0224](0224-the-ml-dsa-key-is-derived-from-the-existing-seed.md), the move of existing installations
[ADR-0225](0225-the-move-to-hybrid-keys-learns-once-then-requires.md).

## Context and Problem Statement

Every trust decision in Vördr rests on an Ed25519 signature:

* the agent's and the Home Assistant client's identity in their `hello`, approved by fingerprint;
* the hub's signature over its challenge, every job and every vet answer, checked against `hub.public_key`;
* the operator's signature over a release manifest, checked against `agent_update.public_key` and by "Add host".

A quantum computer large enough to run Shor's algorithm forges Ed25519 signatures. Signatures are checked when they
arrive, so traffic recorded today does not become forgeable later. But the keys are long-lived: `agent.yaml` pins the
hub key and the operator key for the life of a host, and a forged release or job takes over every host that trusts the
key. Replacing pinned keys across all hosts takes long, and doing it under time pressure is the risk to avoid.

FIPS 204 standardises ML-DSA. Go ships it in `crypto/mldsa`; the `cryptography` library that Home Assistant pins
offers it through OpenSSL 3.5. Which signature scheme do keys and signatures use from now on?

## Decision Drivers

* A forgery must need a break of both a classical and a post-quantum scheme: ML-DSA and its implementations are young.
* Standard libraries only: no cgo in the Go binaries, nothing beyond what Home Assistant already installs.
* No downgrade: whoever holds a hybrid key never takes a classical signature in its place.
* Sizes that fit the protocol: hellos and challenges once per connection, jobs and releases rarely.
* One key per holder, as before ([ADR-0224](0224-the-ml-dsa-key-is-derived-from-the-existing-seed.md)).

## Considered Options

1. Hybrid: Ed25519 and ML-DSA-65 side by side, both must hold, bound to the whole public key.
2. ML-DSA-65 alone.
3. SLH-DSA (FIPS 205, hash-based) alone or as the second half.
4. Ed25519 until a quantum computer is closer.
5. Option 1 with ML-DSA-44 or ML-DSA-87.

## Decision Outcome

Chosen option: **1, with ML-DSA-65**.

* A hybrid public key is the Ed25519 key (32 bytes) followed by the ML-DSA-65 key (1,952 bytes): 1,984 bytes. A hybrid
  signature is the Ed25519 signature (64 bytes) followed by the ML-DSA-65 signature (3,309 bytes): 3,373 bytes.
* Both halves sign the same bytes: the domain `vordr/hybrid/ed25519+ml-dsa-65/v1`, a zero byte, the SHA-256 of the
  whole hybrid public key, then the message. The domain is also the ML-DSA context. Binding to the whole key means that
  neither half can be cut out and passed off as a signature on its own, and no ML-DSA key can be put next to someone
  else's Ed25519 key.
* The length of the key decides the form, never a field of the message: a hybrid key takes only a hybrid signature
  with both halves valid; an Ed25519 key only an Ed25519 signature.
* The fingerprint stays the hex SHA-256 of the key bytes: an Ed25519 key keeps its fingerprint, a hybrid key has its
  own.
* The messages keep their own contexts (`vordr/challenge/v1`, `vordr/agent-manifest/v1`, the hello contexts): the
  hybrid scheme signs what Ed25519 signed before.
* `internal/hybrid` implements it in Go, `custom_components/vordr/hybrid.py` in the integration; both check the same
  test vectors in `internal/hybrid/testdata/vectors.json`.

Option 2 puts every trust decision on one scheme with a few years of public analysis and new implementations. Option 3
has signatures of 8 to 50 KB and slow signing, for no gain over option 1 here. Option 4 leaves the switch of pinned keys
to a moment when it is urgent; now it rides on the normal rollout. ML-DSA-65 is NIST category 3, the level that common
composite schemes pair with Ed25519; ML-DSA-44 saves about a kilobyte a signature for a lower margin, ML-DSA-87 adds
more than a kilobyte for a margin the classical half does not match.

### Consequences

* Good, because forging a hello, a job or a release needs a break of Ed25519 and of ML-DSA-65.
* Good, because only standard libraries are used: Go's `crypto/mldsa` and `crypto/hkdf`, and `cryptography` in Home
  Assistant.
* Bad, because messages grow: a hello by about 5 KB, a signed job or vet answer by about 3.3 KB.
* Bad, because the composite format is Vördr's own. The IETF composite signatures are still a draft; the versioned
  domain lets a later ADR move to them.
* Bad, because ML-DSA in Home Assistant depends on the OpenSSL that `cryptography` is built with. Without it the
  integration stays on Ed25519 and says so ([ADR-0225](0225-the-move-to-hybrid-keys-learns-once-then-requires.md)).

### Confirmation

* `internal/hybrid/hybrid_test.go` checks both forms and refuses each half alone, a swapped ML-DSA half, another
  message, another key and every wrong length. `TestVectors` there and `test_the_keys_and_signatures_of_internal_hybrid`
  in `ha/tests/test_hybrid.py` check the same vectors in Go and in Python.
* `ha/tests/test_e2e_real_hub.py` logs the integration in at the real hub with a hybrid hello.
* The tests named in [ADR-0225](0225-the-move-to-hybrid-keys-learns-once-then-requires.md) check every place a
  signature is made or checked.
