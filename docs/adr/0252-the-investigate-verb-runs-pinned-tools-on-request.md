---
status: accepted
date: 2026-12-21
decision-makers: maintainer (2026-12-21, asked for a webshell scan, a review of event logs and a collection of traces on request; accepted with the merge); proposed by Claude
---

# The investigate verb runs pinned tools on request

A new verb, so it needs its own decision ([AGENTS.md](../../AGENTS.md), "Security"). Jobs are signed by the hub as
every job ([ADR-0223](0223-signatures-are-hybrid-ed25519-and-ml-dsa-65.md)); the agent's local policy decides as in
[ADR-0006](0006-local-policy-decides.md).

## Context and Problem Statement

After an alert, or after an attack on a neighbour, an operator wants to know three things of a host: is there a web
shell in its web roots, what do its saved event logs show over the last days, and a packed copy of its traces for
someone who analyses them later. Good tools exist for each: YARA-X (BSD-3) with webshell rules, Chainsaw (GPL-3.0)
with Sigma rules, the Velociraptor offline collector (AGPL-3.0) and UAC (Apache-2.0). They are heavy: they read
whole disks and logs.

How can the hub start them on a host without making them part of Vördr, and without slowing the host down?

## Decision Drivers

* Closed by default, per kind: a host runs nothing until its `agent.yaml` names the tool.
* The hub cannot make a host run anything but the tool the host pinned.
* A tool runs at low priority with a hard limit on CPU and time, and never twice at once.
* No GPL or AGPL code in Vördr: the tools stay separate programs the operator installs.
* The result is what an operator acts on - which file, which rule, where the archive is - not the tool's raw output.

## Considered Options

1. One verb `investigate` with the scopes `webshells`, `eventlogs:<hours>` and `traces`; `agent.yaml` names a tool
   with its path and SHA-256 per kind; the agent runs it as a child process at low priority and returns a bounded
   summary.
2. A generic "run command" verb.
3. Build the scans into the agent (a YARA engine in Go, an EVTX parser).

## Decision Outcome

Chosen: **option 1**.

* **Scopes.** `webshells`, `eventlogs:<1..720>` (hours back) and `traces`. The protocol checks the form before it
  signs; `investigate.ParseScope` and `protocol.ValidInvestigateScope` take the same strings (a test checks it).
* **`agent.yaml` `investigate:`** names `output`, `keep_days` (14), `max_minutes` (60, at most 720), `cpu_percent`
  (25) and `min_free_mb` (2048), and one section per kind: `webshells` (`yara`, `rules`, `folders`, `extensions`,
  `max_file_mb`), `eventlogs` (Windows only: `chainsaw`, `sigma`, `mapping`, `logs`), `traces` (`collector`,
  `profile`). Each tool is `{path, sha256}`. `check-config` checks the form; it is refused on an instance that speaks
  for an appliance, since the tool would run on the instance.
* **The agent** announces `investigate` only with the section, and names the allowed kinds in its hello only to a hub
  that announced the feature `investigate` in its challenge. For a job it refuses, before anything runs: a kind not
  named (`rejected_not_allowed`), a bad scope (`rejected_invalid_job`), a second investigation while one runs
  (`rejected_busy`), too little free space (`precheck_disk_space`), and a tool whose file does not have its pinned
  SHA-256 (`precheck_hash_mismatch`). Each job gets its own folder `investigate-<job id>` below `output`; older ones
  go after `keep_days`.
* **Low priority.** Windows: the tool starts suspended at below-normal priority, inside a job object with a hard CPU
  cap of `cpu_percent` that kills the whole tree when closed, and only then runs. Linux: `nice -n 19 ionice -c 3` and
  its own process group. After `max_minutes` the tool is stopped (`timeout`); a tool that fails or writes nothing
  readable ends `failed_tool`, a new code with `problem`.
* **Command lines.** `yr scan --scan-list --output-format ndjson --print-meta` over the new and changed files of the
  folders and those that matched before; `chainsaw hunt <logs> -s <sigma> --mapping <mapping> --from <UTC> --jsonl`;
  the Velociraptor collector without arguments in the job's folder; UAC as `uac -p <profile> <folder>`.
* **Result.** `JobStatus.investigation`: kind, start, end, output folder, the tool's SHA-256, and per kind at most 100
  files with up to 10 rules each, at most 200 detections (rule, level, authors, count, first, last), or the archive's
  path, size and SHA-256. More is cut and marked `truncated`. The hub drops a result out of its bounds whole; the code
  still settles the run. The hub keeps the last result of each kind per host in `<state_dir>/investigations` and
  shows it with a running one in the host view.
* **At the hub.** An `investigate` section in `hub.yaml` (no keys yet) enables it. Home Assistant and other clients send
  `investigate:<scope>`; the hub refuses a kind the host's hello did not name. Role `operate` may: the job changes
  nothing on the host and runs only what its `agent.yaml` names. No backup, window or interval applies. The hub waits
  up to `720 + 30` minutes. The event log gets one `investigation` line with counts, without paths.

Not chosen:

* **Option 2,** because whoever takes over the hub could then run anything on every host; the signature would only
  prove that the hub asked.
* **Option 3,** because a YARA or EVTX engine in Vördr would be a large new attack surface and new modules, and the
  existing tools and their rules are better maintained than a copy could be. Chainsaw and Velociraptor would also bring
  their licences into the repository.

### Consequences

* Good, because an operator can scan, review or collect on a host by button, with the host's own tools and limits.
* Good, because a replaced or modified tool does not start: the hash is checked right before every run.
* Bad, because the operator installs and updates the tools and their rules on each host, and updates the hash with
  them.
* Bad, because one investigation holds the host's queue at the hub: an install waits until it ends.
* Neutral: an archive of traces stays on the host; Vördr does not move it.
* Neutral: a hub before this decision announces no `investigate`, so the agent names no kinds; an agent before it does
  not announce the verb. Either side can go first.

### Confirmation

* `internal/investigate`: the checks before a run, the command lines, the parsing of each tool's output, the CPU cap
  on Windows and the nice value on Linux, the stop after `max_minutes` with the tool's children.
* `internal/agent`: `TestInvestigateJob`, `TestInvestigateRefusals`, `TestSummaryNamesInvestigations`.
* `internal/hub`: `TestResolveInvestigate`, `TestInvestigateScopesAgree`, `TestOperateMayInvestigate`,
  `TestInvestigationBounds`, `TestInvestigationsAreKept`, `TestInvestigateFeature`.
* `internal/policy`: `TestInvestigatePolicy`.
