---
status: accepted
date: 2026-12-22
decision-makers: maintainer (2026-12-22, accepted with the merge); proposed by Claude
---

# A host shows its load and its services while someone watches

Refines [ADR-0013](0013-scope-limits.md), which leaves metrics monitoring out: that stays. It answers what
[ADR-0237](0237-hosts-report-their-free-space-and-the-size-of-watched-folders.md) left open for a value of a short
interval: how often the agent reads it, and who keeps the series.

## Context and Problem Statement

Someone who looks after a host wants to see now whether it is under load and which of its services, application pools
and websites run - before and after an update, or because someone reports a fault. Today that needs a remote desktop
session or another tool. The connection to every host is there already.

How can a host show this without slowing down and without Vördr turning into a monitoring system?

## Decision Drivers

* A host nobody looks at spends nothing on it.
* Many people looking at one host cost it as much as one.
* The host says what it shows; closed by default.
* No series, thresholds or alerts: a monitoring system does that.
* The messages are the same for every system, also while only one is read.

## Considered Options

1. A client asks to watch a host for a short time and renews that; the agent sends snapshots meanwhile; nobody keeps
   them.
2. The agent sends the values all the time, as the readings after each check.
3. The hub asks for each snapshot with a job.

## Decision Outcome

Chosen: **option 1**.

* **`agent.yaml` `live:`** has `enabled` (default false) and the lists `services`, `app_pools` and `sites` with the names
  that are shown; `*` stands for any characters, a service matches by its name or display name. A `services` entry of
  `*` alone is refused: the list names one's own services, not those of the system. So far `check-config` takes it on
  Windows only, and not on an instance that speaks for an appliance.
* **Watching.** A client sends `watch {node, detail}`; every approved client may, as it sees the views. It holds for 30 s
  on that connection, and the client renews it while someone looks. The hub passes it to the agent. A client watches at
  most 100 hosts at a time.
* **Two paces.** Without `detail`, for an overview of many hosts, the agent reads the load every 15 s and the units every
  60 s; with it, for the one host someone opened, every 5 s and every 15 s. The disks are read every minute. Where
  reading the units takes long, it is read so much less often that it takes at most a twentieth of the time.
* **What is sent.** `live` with the share of all processors since the snapshot before, memory, the local disks, and per
  unit its kind (`service`, `app_pool`, `site`), name, state, whether it starts by itself, and which websites use which
  application pool. What cannot be read is absent or named in `unread`, never zero. At most 500 units and 256 KiB; what
  is cut is marked. The hub bounds every field, or refuses the message whole.
* **Nobody keeps it.** The hub passes a snapshot to the clients that watch the host and forgets it. A client that does
  not keep up misses one. The event log has one line when a client begins to watch.
* **On Windows** load, memory, disks and services come from the system's own calls. IIS is read with its `appcmd` at
  below-normal priority, and its `applicationHost.config`, which says what starts by itself. Without IIS those two
  lists are empty.
* **Other systems.** `internal/live` has everything but one interface, `Host`, which reads a system. Another system brings
  its own, and services of systemd fit the same kind and states.
* The hello says `policy.live` only to a hub that announced the feature `live` in its challenge.

Not chosen:

* **Option 2,** because every host would read and send all day for the few minutes someone looks.
* **Option 3,** because a signed job per snapshot would fill the event log, and the values carry no authority.

### Consequences

* Good, because a host at rest reads nothing, and the load while watched does not grow with the number of people.
* Good, because a new system needs one interface, not a new message.
* Bad, because the first values take about a second, and nobody sees what was before: that stays with a monitoring
  system.
* Bad, because `appcmd` is a process per reading; hence the slower pace of an overview.
* Neutral: a hub before this decision announces no `live`, so the agent names nothing; an agent before it is not asked.
  Either side can go first.

### Confirmation

* `internal/live`: `TestWatchEndsByItself`, `TestAnOverviewReadsLess`, `TestWatchEndsWithTheSession`,
  `TestUnitsAreThoseOfTheLists`, `TestIISStates`, `TestIISConfig`, and on Windows `TestThisHost`.
* `internal/agent`: `TestSummaryNamesLive`, `TestLiveMessageFits`.
* `internal/hub`: `TestLiveGoesOnlyToWhoWatches`, `TestWatchRefusals`, `TestAClientWatchesSoManyHosts`,
  `TestLiveCapabilities`, `TestEveryFieldOfTheMessagesIsBounded`.
* `internal/policy`: `TestLivePolicy`.
* `vordr-agent live` prints a snapshot on the host.
