---
status: accepted
date: 2026-12-22
decision-makers: maintainer (2026-12-22, accepted with the merge); proposed by Claude
---

# The control verb starts and stops only what agent.yaml names

A new verb, so it needs its own decision ([AGENTS.md](../../AGENTS.md), "Security"). Refines
[ADR-0013](0013-scope-limits.md): general remote administration stays out, and so does restarting arbitrary services.
What can be controlled is what [ADR-0256](0256-a-host-shows-its-load-and-its-services-while-someone-watches.md) shows.

## Context and Problem Statement

Whoever sees in the live view that a service, an application pool or a website has stopped wants to start it, or to stop
one that misbehaves, without a remote desktop session with an administrator's rights.

A stop alone does not last: a service that starts automatically, and an application pool or website with auto-start,
runs again after the host restarts. How can this be done without the hub becoming able to stop anything on any host?

## Decision Drivers

* The verbs are closed ([ADR-0005](0005-closed-verb-set-instead-of-commands.md)); no command and no name of a program
  comes from the hub.
* The host decides what may be touched, apart from what it shows.
* The system's own services and the agent itself cannot be stopped this way.
* The answer says how it ended, not that it was sent.

## Considered Options

1. A verb `control` whose scope names an action, a kind and a key; the agent looks the key up among the units its
   `agent.yaml` names.
2. The same with the name of the unit in the scope.
3. Scripts the hub sends.

## Decision Outcome

Chosen: **option 1**.

* **Scope** `<action>:<kind>:<key>`. The key is twelve hexadecimal digits of the SHA-256 of kind and name. The agent
  computes it for its own units and acts on the name it read itself; a key it does not find ends `rejected_changed`.
* **Actions.** `start`, `stop` and `restart` leave alone whether the unit starts by itself. An application pool that runs
  is recycled on `restart`, which keeps taking requests. `disable` stops the unit and keeps it stopped after a restart
  of the host: the start type "disabled" for a service, auto-start off for an application pool or website. `enable`
  turns that back - "automatic", or auto-start on - and starts it. A disabled service is only enabled, not started.
* **Closed by default.** `live.control: true` in `agent.yaml` allows it for what the lists of `live` name; `live.protect`
  takes names out again. Without it the agent does not announce the verb and answers `rejected_not_allowed`. A service
  whose program lies in the system's folder, is the agent, or cannot be told is only ever shown. Each unit in the live
  view says whether it may be controlled.
* **What other services need.** A service that running services depend on is not stopped (`rejected_in_use`, with their
  names); nothing else is stopped with it.
* **It waits.** The job ends once the unit is in the new state: `ok`, or `failed_verification` when it is not there in
  time, `failed_tool` when `appcmd` refuses. A restart whose stop took too long still starts the unit. One control job
  runs at a time (`rejected_busy`).
* **At the hub.** A client sends `control {node, action, kind, key}` and gets `control_result {code, detail}` when it is
  done, after at most 8 minutes. Roles `operate` and `admin` may. It is no run of the host: it takes no turn in the
  queue, no backup, window or interval applies, and the host's last run, which says how its updates went, stays. The
  event log has who asked, what, and how it ended.

Not chosen:

* **Option 2,** because a name from outside would then reach the system's tools; with the key, only a name the host read
  itself does.
* **Option 3,** because whoever takes over the hub could then run anything on every host.

### Consequences

* Good, because a fault is dealt with where it is seen, and the event log says by whom.
* Good, because a hub that is taken over can stop only what each host named.
* Bad, because that is still a way to take one's own applications offline. A host that should not allow it leaves
  `control` off and shows only.
* Bad, because `enable` does not know the start type from before: a service that was "manual" or "automatic, delayed"
  is "automatic" afterwards.
* Neutral: `disable` and `enable` change the configuration of the service or of IIS. A configuration management that sets
  the same value wins at its next run.

### Confirmation

* `internal/live`: `TestControl` (each refusal and the accepted cases), `TestOneControlAtATime`,
  `TestScopesAgreeWithTheProtocol`, and on Windows `TestProtected`.
* `internal/agent`: `TestControlJob`.
* `internal/hub`: `TestControlThroughTheHub`, `TestControlRefusals`.
* `internal/policy`: `TestLivePolicy`.
