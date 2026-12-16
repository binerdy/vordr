---
status: accepted
date: 2026-12-16
decision-makers: maintainer (2026-12-16, asked for a way to update everything except Windows itself; accepted with the merge); proposed by Claude
---

# The scope `programs` installs what winget manages and never Windows Update

Extends [ADR-0086](0086-windows-update-source.md) (Windows Update and winget in one installer) and the remedies of
[ADR-0217](0217-remedies-go-through-the-verbs-that-exist.md).

## Context and Problem Statement

On Windows an install covers `security` (Windows Update only), `all` (Windows Update, then winget) or `app:<id>` (one
winget package that `agent.yaml` lists). Many Windows hosts get Windows' own updates and the reboots they need from
somewhere else: a central patch management with maintenance windows, or an update service the host is connected to.
Only their programs are left to Vördr. For them `all` takes too much, and `app:<id>` needs an entry for every program,
on every host, kept in step with what is installed. How does such a host let the button update all its programs without
letting a job reach Windows Update?

## Decision Drivers

* The local policy has the last word ([ADR-0006](0006-local-policy-decides.md)): what the patch management owns must
  be out of reach of any job, not merely unused.
* A new program is covered without a change of `agent.yaml`.
* The pending Windows updates stay visible: they show whether the patch management keeps up.
* No new verb and no new command: the install button takes the host's `default_scope`
  ([ADR-0109](0109-the-install-button-installs-at-once.md)).

## Considered Options

1. A scope `programs`: winget only, every program it would upgrade.
2. A list of `app:<id>`, as before.
3. A switch in `agent.yaml` that turns the source Windows Update off, so that `all` means winget.
4. Let `all` leave out Windows Update where the agent detects another patch management.

## Decision Outcome

Chosen option: **1**.

* `install.allowed_scopes` and `install.default_scope` take `programs`. The agent runs winget for it as for `all`, with
  the same prechecks and verification, and never calls Windows Update. Pinned programs and those with an unknown
  version stay out, as for `all`.
* Windows only: `check-config` and the agent refuse it elsewhere. apt does not tell programs from the system, so there
  it would have to guess.
* By button only, as everything on Windows: `install.auto_scope` does not take it.
* At the hub it is an install of the system packages like `security` and `all`. `installable` counts winget's pending
  updates. A failed run stays the host's problem ([ADR-0124](0124-a-failed-system-install-stays-until-one-goes-through.md))
  until one of scope `programs` or `all` goes through. `security` and `programs` take different updates, so neither
  clears the other's failure.
* The remedy of a finding that a winget upgrade fixes names the narrowest scope the policy allows: `app:<id>`, then
  `programs`, then `all`.

Rejected:

* **Option 2** stays possible, for a host where only some programs may change. As a list of everything it goes stale
  with every program somebody installs, and it ends at 64 entries.
* **Option 3,** because the pending Windows updates would vanish from the report, and because `all` would mean
  different things on different hosts.
* **Option 4,** because a detection that fails would hand Windows Update to the job. What a job may reach is written
  in `agent.yaml`.

### Consequences

* Good, because a host with a patch management of its own needs two lines, and a new program is covered at once.
* Good, because a job cannot reach Windows Update there, whatever a client asks for.
* Bad, because `programs` takes every program, also one whose installer restarts a service, such as a runtime with its
  web server module, and PowerShell 7, in which the agent's winget script itself runs. The same holds for `all`.
* Neutral: pending Windows updates still count as pending and can make the host `stale`; that says the patch
  management is late.
* Neutral: an agent before this decision refuses an `agent.yaml` with `programs`. A hub before it sends the job, but
  counts 0 as installable, so the hub is updated first.

### Confirmation

* `internal/agent`: `TestWindowsProgramsIsWingetOnly` (Windows Update is never called).
* `internal/source/winget`: `TestInstallPrograms`; `internal/source/winupdate`: `TestInstallRefusesProgramsAndApps`.
* `internal/policy`: `TestProgramsScopeIsForWindows` (accepted on Windows, refused elsewhere and as `auto_scope`).
* `internal/hub`: `TestInstallableOfProgramsIsWingets`, `TestFailedInstallIsClearedByACoveringScope`,
  `TestResolveCommands`.
* `internal/secinv`: `TestWingetUpgradeFollowsThePolicy`.
