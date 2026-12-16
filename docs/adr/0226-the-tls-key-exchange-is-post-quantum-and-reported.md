---
status: accepted
date: 2026-12-15
decision-makers: maintainer (2026-12-15, asked to move Vördr to post-quantum cryptography; accepted with the merge); proposed by Claude
---

# The TLS key exchange is post-quantum by default and reported as a fact

The confidentiality half of the move to post-quantum cryptography; the signatures are
[ADR-0223](0223-signatures-are-hybrid-ed25519-and-ml-dsa-65.md).

## Context and Problem Statement

The agent's tunnel, the integration's `/v1/ha` and the agent downloads run over TLS. Whoever records that traffic today
can read it later once a quantum computer breaks the key exchange: inventories, findings, job contents, download
tokens. Signatures do not help there.

Go negotiates the hybrid key exchange X25519MLKEM768 by default since Go 1.24, as long as the program sets no
`CurvePreferences` and its `go.mod` does not turn it off (`GODEBUG=tlsmlkem=0`). OpenSSL 3.5 does the same, so does
Home Assistant's Python where it links OpenSSL 3.5 or newer. Nothing in Vördr showed which exchange a connection used.

Is the key exchange left to the defaults, forced, or ignored, and how does the operator see it?

## Decision Drivers

* Agent and hub, both Go, use a post-quantum exchange without configuration.
* No Home Assistant or reverse proxy is locked out because its TLS library is older.
* What a connection used is a fact both ends report, not an assumption.

## Considered Options

1. Keep the library defaults (hybrid ML-KEM first) and report the negotiated exchange.
2. Force the ML-KEM exchanges and TLS 1.3.
3. Leave it as it was.

## Decision Outcome

Chosen option: **1**.

* Hub and agent set no `CurvePreferences`; the `go` line of `go.mod` keeps Go's default. Between agent and hub the
  exchange is X25519MLKEM768.
* The hub records the negotiated exchange in the events `hello` and `ha_hello` (`key_exchange`).
* `vordr-agent hub-check` prints the line `key exchange:` with the exchange and whether it is post-quantum; its result
  carries `key_exchange` and `post_quantum`.
* `wire.PostQuantumKeyExchange` names the exchanges that count: those with ML-KEM.

Option 2 would lock out every Home Assistant whose Python links an OpenSSL before 3.5, and proxies in front of the hub
with older libraries; a later ADR can force it once every supported Home Assistant brings ML-KEM. Option 3 leaves the
operator without a way to tell whether a recording of the traffic could be read later.

### Consequences

* Good, because the tunnel between agent and hub is protected against later decryption without any setting.
* Good, because the event log and `hub-check` show which exchange each connection used.
* Bad, because a Home Assistant with an older OpenSSL keeps a classical exchange; the hub's `ha_hello` event shows it.
* Bad, because a hub behind a TLS-terminating proxy reports the exchange of its own connection, not the one the client
  made with the proxy.

### Confirmation

* `TestTheTunnelKeyExchangeIsPostQuantum` in `internal/hub/hybrid_test.go` connects to the hub as the agent does and
  checks the negotiated exchange.
* `TestTheAgentLearnsTheHubsHybridKey` in `internal/agent` checks what `hub-check` reports for it.
* `TestPostQuantumKeyExchange` in `internal/wire` checks which exchanges count.
