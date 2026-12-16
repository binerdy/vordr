---
status: accepted
date: 2026-12-15
decision-makers: maintainer (2026-12-15, asked to move Vördr to post-quantum cryptography in one step, without edits to existing configurations; accepted with the merge); proposed by Claude
---

# The move to hybrid keys learns each key once, then requires it

How existing installations reach [ADR-0223](0223-signatures-are-hybrid-ed25519-and-ml-dsa-65.md). Extends the
downgrade protection of [ADR-0170](0170-the-hub-signs-its-challenge-and-the-agent-checks-its-key.md) to the hybrid key.

## Context and Problem Statement

Existing installations hold Ed25519 keys in places the operator wrote once:

* every `agent.yaml` pins the hub key (`hub.public_key`) and the operator keys (`agent_update.public_key`, backup);
* the hub's register holds every agent's and every Home Assistant client's key, with its approval;
* `hub.yaml` and the options of the integration hold the operator keys.

Hub, integration and agents are updated one after the other, each host on its own time. Re-pinning every
`agent.yaml` and approving every host and client again is a manual change across all hosts, and the hosts not yet
changed would stop working in between.

How do existing keys and approvals move to hybrid keys, without a way back to Ed25519 alone?

## Decision Drivers

* An existing configuration keeps working without edits; no host or client is approved again.
* Once a holder has shown its hybrid key, its Ed25519 signature alone is no longer taken (no downgrade).
* Each side reports what it decided as a fact: a code, a field, an event; nobody guesses from an error.
* An operator who wants no learning can pin the hybrid key directly.

## Considered Options

1. Learn the hybrid key that extends a pinned or registered Ed25519 key the first time it is proven, record it, and
   require it from then on.
2. A changeover day: the operator pins hybrid keys everywhere and approves every host and client again.
3. Take either form for good.
4. Agree on the form for each connection, without a record.

## Decision Outcome

Chosen option: **1**. A hybrid key *extends* an Ed25519 key when its first 32 bytes are that key: the same holder, now
with an ML-DSA half. Only such a key is learned, and only with a valid hybrid signature.

**Signalling.**

* An agent from ADR-0223 on sends the header `Vordr-Signature-Scheme: ed25519+ml-dsa-65` with its upgrade request.
* A hub from ADR-0223 on answers it with the feature `hybrid_signatures` in the challenge, its hybrid key in `hub_key`
  and the hybrid signature in `hub_sig`. In that session it signs jobs and vet answers in the hybrid form and gives
  `agent_update` the hybrid manifest signature and key. An agent without the header gets Ed25519 as before.
* The challenge of `/v1/ha` always names the feature. The integration answers with its hybrid key where its library
  offers ML-DSA, and with its Ed25519 key otherwise; a warning in its log names the missing ML-DSA.

**The agent learns the hub key.**

* A hybrid challenge whose `hub_key` extends `hub.public_key` and whose signature holds is accepted. The agent records
  the hybrid key in `state_dir/hub-signed.json` (`hub_hybrid_key`, `hybrid_since`), the record of ADR-0170.
* From then on it checks the challenge, jobs and vet answers with the hybrid key. A challenge from the same `hub.url`
  with the Ed25519 signature alone is `not_hybrid`: no `hello`, close code `4003`, `hub-check` fails at stage `hub_key`
  and names the record, and the log says how to let a hub that was put back on purpose in again (remove the record).
* An unreadable record, or one whose hybrid key does not extend the pin, counts as a learned hybrid key: the agent fails
  closed.
* A hybrid key in `hub.public_key` itself needs the hybrid signature from the first contact; nothing is learned.
* The hub logs `agent_refused_hub_key` with `hybrid`, and `hello` with `hybrid`.

**The agent learns the operator key.**

* A release whose `manifest.hybrid.key` extends a pinned Ed25519 operator key, and whose hybrid signature holds with
  it, is accepted; the agent records the hybrid key in `state_dir/operator-keys.json`.
* From then on releases for that key need the hybrid signature. A damaged record makes every key need it.
* A hybrid key in `agent_update.public_key` needs the hybrid signature from the first release.

**The hub's register.**

* An agent's or a client's hybrid `hello` whose key extends the registered Ed25519 key replaces it in the register; the
  approval stays. The hub logs `key_upgraded` or `ha_key_upgraded` with the old and the new fingerprint. A rejected entry
  is not upgraded.
* An Ed25519 `hello` from a name whose entry holds a hybrid key is refused with the reason `key_downgrade`.

**Releases.**

* `vordr-release sign` writes `manifest.sig` (Ed25519, for agents before ADR-0223), `manifest.hybrid.sig` and
  `manifest.hybrid.key`, and `manifest.json` last.
* The hub checks both signatures when it loads a release. `agent_update.public_key` in `hub.yaml` may be either form;
  with a hybrid key there, a release without the hybrid files is refused.

**Home Assistant's "Add host".**

* It checks a release only with the keys in its own options, never with the hybrid key the hub sends along. A hybrid
  key there takes only the hybrid signature; without one the code is `manifest_not_hybrid`. An Ed25519 key keeps
  working.
* The new host's `agent.yaml` gets the hub's Ed25519 key, which it extends at its first login, and the operator keys as
  entered.
* A hybrid operator key needs ML-DSA in Home Assistant; the options refuse it otherwise.

Option 2 stops every host that is not yet changed and costs a manual change on each. Option 3 lets anyone who can forge
Ed25519 keep sending Ed25519 signatures: nothing is won. Option 4 is option 3 for an attacker who strips the hybrid
part from the challenge.

### Consequences

* Good, because no configuration is edited and no host or client is approved again.
* Good, because the step is one way: after the first hybrid proof, Ed25519 alone is refused, with its own code.
* Bad, because the first proof is trusted on first use: until an agent has seen the hybrid key, someone who can already
  forge Ed25519 could put in an ML-DSA half of their own. The window ends at the agent's first hybrid login; an operator
  who wants none pins the hybrid key (`vordr-hub key`, `vordr-release public-key` print it).
* Bad, because putting a hub or a release signer back to a version before ADR-0223 needs the records removed on each
  agent that learned; the refusal says which file.
* Bad, because the release tool of an operator must write the hybrid files from now on; agents that learned the hybrid
  key refuse releases without them.
* Rollout order: hub, then integration, then agents. Each later part works with the earlier ones before it.

### Confirmation

* `internal/agent`: `TestHubRecordLearnsTheHybridKey` and `TestJudgeHubKey` (records, damaged records, every code),
  `TestTheAgentLearnsTheHubsHybridKey`, `TestNoLoginWhenTheHubDropsItsHybridSignature` and
  `TestAHybridPinNeedsTheHybridSignature` (end to end, close code `4003`, `hub-check`, log),
  `TestOperatorKeysRecord` and `TestSelfUpdateLearnsTheOperatorsHybridKey`.
* `internal/wire`: `TestCheckHubKeyHybrid` and `TestCheckHubKeyRefusesForeignSignatures`.
* `internal/protocol/manifest_test.go`: learning, damaged records and refusals of `VerifyRelease`.
* `internal/hub/hybrid_test.go`: both hello forms, the register upgrade and the refused downgrade for agents and
  clients, a rejected entry not upgraded, hybrid jobs and releases for hybrid sessions, broken hybrid release files
  refused, `agent_update.public_key` in either form.
* `cmd/vordr-release/main_test.go`: `sign` writes and checks both signatures.
* `ha/tests/test_hybrid.py`: the hello form, the register upgrade and `key_downgrade`, the fingerprint shown to an older
  hub, the release check with hybrid and Ed25519 operator keys, the options.
