---
status: accepted
date: 2026-12-21
decision-makers: maintainer (2026-12-21, asked for detection of attacks at low cost; accepted with the merge); proposed by Claude
---

# The hub evaluates Sigma rules on Windows events the agents forward

Adds live detection to the hosts Vördr already watches. Messages and bounds as in
[ADR-0195](0195-the-hub-bounds-reports-inventories-and-the-home-assistant-hello.md); the agent's local policy decides as in
[ADR-0006](0006-local-policy-decides.md).

## Context and Problem Statement

Vördr knows each host's updates, findings and disks, but not whether someone is attacking it right now. The signs of
an attack on a Windows server are in its event logs: failed and unusual logons, a new service or scheduled task, a
cleared log, an encoded PowerShell command, a Defender detection. The Sigma project publishes thousands of rules for
them, under the Detection Rule License 1.1.

How should Vördr look at these events without slowing the hosts down, without a second agent, and without
copying the whole event log anywhere?

## Decision Drivers

* The host pays as little as possible: no rule engine, no index, no full log on it. An event storm must not cost it
  more than a fixed budget.
* Closed by default: a host reads no events until its `agent.yaml` says so.
* The hub keeps what an operator acts on, not a copy of the event log.
* No GPL or AGPL code in Vördr (MIT, [ADR-0135](0135-mit-license.md)), and no new Go module.
* Rules can be updated without a new agent release.

## Considered Options

1. The agent reads a fixed catalog of Windows events, filtered by id in Windows itself, and forwards them; the hub
   evaluates Sigma rules with its own engine for the subset of Sigma it can evaluate exactly, and keeps only matches.
2. The agent evaluates the rules itself and sends only matches.
3. Embed or ship an existing engine (Wazuh agent, Chainsaw or Hayabusa run continuously).
4. Forward all events to an external SIEM and leave detection to it.

## Decision Outcome

Chosen: **option 1**.

* **Catalog.** `internal/detection.Catalog` lists channels and event ids: Security (logons, special privileges, new
  processes, services, tasks, account and group changes, Kerberos, cleared log, shares), System (new services, a
  cleared log), PowerShell script blocks and the classic PowerShell log, Sysmon where installed (without network
  connections, image loads and DNS queries, which come by the thousand), Defender, WMI activity, Task Scheduler and
  BITS. An `EvtSubscribe` per channel with an XPath filter on these ids means Windows drops every other event before
  the agent sees it. A query has at most 20 terms joined by `or`; consecutive ids become one range term.
* **Budget.** `agent.yaml` `detection.max_events_per_minute` (default 600, at most 10000) for all channels together.
  Beyond it events are not rendered but counted as dropped. The agent buffers at most 1000 events and sends a batch
  every 30 seconds, also an empty one, with the state of each channel (`ok`, `missing`, `denied`, `failed`). The
  process priority stays as it is: the reading waits on Windows signals and does not poll.
* **Opt-in on both sides.** `detection.enabled` in `agent.yaml` (Windows only; `check-config` refuses it elsewhere) and
  a `detection` section in `hub.yaml`, which makes the hub announce the feature `detection` in its status. An agent
  sends events only to a hub that announced it; a hub that did not treats an `events` message as a protocol violation.
* **Engine.** `internal/sigma` loads a folder of Sigma rules at start and every `reload_hours`. It evaluates the
  subset it can evaluate exactly: selections and keywords, the condition grammar without aggregation, the modifiers
  `contains`, `startswith`, `endswith`, `all`, `cased`, `windash`, `re`, `exists`, comparisons, `cidr`, `base64`,
  `base64offset` and the UTF-16 encodings before them. A rule it cannot evaluate, or whose events are not in the
  catalog, is left out and counted by reason; the hub view shows the counts. `process_creation` rules apply to Sysmon
  1 and Security 4688, with the 4688 fields mapped to Sysmon's names.
* **What the hub keeps.** Per host and rule one entry: title, level, `attack.*` tags, author and path of the rule, how
  often, first and last, and of the last matching event only the fields the rule looks at, cut to 512 bytes. Kept in
  `<state_dir>/detection`, at most 100 rules per host, gone after `keep_days`. The event log gets one `detection`
  line per batch with the rules and counts, without field values. The events themselves are not kept.
* **Bounds.** An `events` message is at most 2 MiB, 500 events, 64 fields of at most 4096 bytes each; it is refused
  whole otherwise. The agent cuts what is longer, a provider name to 128 bytes, and reports at most 600000 dropped.

Not chosen:

* **Option 2,** because every host would carry the rule engine and the rules, would need an update for each rule
  change, and would spend its CPU on thousands of rules per event. On the hub one evaluation serves all hosts.
* **Option 3,** because Wazuh's agent is GPL and a second agent with its own manager; Chainsaw is GPL and Hayabusa
  RPL; both are built for a hunt over saved logs, not a stream. Chainsaw stays useful as such a hunt
  ([ADR-0252](0252-the-investigate-verb-runs-pinned-tools-on-request.md)).
* **Option 4,** because it needs a SIEM the sites may not have, and sends every event off the host. Another backend
  can still plug in where the hub takes the batch.

### Consequences

* Good, because an attack that leaves known traces in the catalog's events shows up at the hub within about a
  minute, for all Windows hosts with one rule set.
* Good, because the host's cost has a ceiling: the budget, a buffer of 1000 events, one batch every 30 seconds.
* Bad, because a rule on an event outside the catalog never matches; the hub counts such rules as `not_covered`.
* Bad, because over the budget a match can be missed; the view shows when and how many events were dropped.
* Bad, because a Sysmon-only field in a `not` filter of a `process_creation` rule cannot filter on 4688: such a rule
  matches more there.
* Neutral: Linux hosts read nothing yet; a journald reader can plug in at the same message later.
* Neutral: hub and agent are independent; an older side neither announces nor sends anything.

### Confirmation

* `internal/sigma`: the rule loader, the condition parser and the matcher, with the refused cases.
* `internal/winevents`: on Windows, a new event is read, an old one is not, the budget counts what it drops, a missing
  channel says so, the split queries subscribe.
* `internal/hub`: `TestDetectionConfig`, `TestEventsAreRefusedWhole`, `TestDetectionThroughTheHub`,
  `TestDetectionKeepsTheNewest`, `TestEventsWithoutTheFeature`.
* `internal/agent`: `TestEventsMessageFits`, `TestDetectionOff`.
* `internal/policy`: `TestDetectionPolicy`.
