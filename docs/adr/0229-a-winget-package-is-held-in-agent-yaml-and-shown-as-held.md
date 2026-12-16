---
status: accepted
date: 2026-12-16
decision-makers: maintainer (2026-12-16, asked for a fixed way to hold a winget package for the agent and to show what is held; accepted with the merge); proposed by Claude
---

# A winget package is held in agent.yaml and shown as held

Answers the question [ADR-0152](0152-the-hash-mismatch-next-step-does-not-recommend-a-winget-pin.md) left open: how a
winget package is held for the agent. Corrects what [ADR-0050](0050-winget-via-powershell-module.md) and
[ADR-0052](0052-major-version-jumps.md) say about pins ("Vördr respects pins"), which holds only for pins in the
account the agent runs as. Builds on [ADR-0207](0207-the-hub-says-why-updates-are-held-back.md) (the hub says why
updates are held back) and on [ADR-0208](0208-a-release-in-another-branch-can-be-held-from-home-assistant.md) (what
the operator decided to leave does not count for `stale`).

## Context and Problem Statement

Some programs must stay on their version: a backup client whose server is at the end of its line, a runtime a project
pins. "Update all" takes them along; the mark "new major version" (ADR-0052) shows the jump and stops nothing. A client
lifted past its server may then fail without any update having failed.

ADR-0052 and `deploy/README.md` sent the operator to `winget pin add --blocking`. winget keeps its pins per account. The
agent asks and installs as LocalSystem ([ADR-0015](0015-windows-service-localsystem.md)), so a pin from the operator's
own shell holds the package for that shell and not for the agent. A pin in LocalSystem's own profile does work: the
module then no longer reports the package as updatable. But the module has no command for pins, so setting one takes
`winget.exe` run as LocalSystem, for example through a one-time task, and reading them back takes the table `winget pin
list` prints. A pin there is also invisible: the package is simply gone from every list, and a reinstalled Windows has
lost it without a word.

How does the operator hold a winget package so that no install through Vördr takes it, and so that everyone sees that
it is held, and why?

## Decision Drivers

* The local policy has the last word about what happens on the host
  ([ADR-0109](0109-the-install-button-installs-at-once.md)).
* State as a fact, not from a program's table ([ADR-0007](0007-fixed-codes-instead-of-error-texts.md), ADR-0050).
* What is held stays visible, with its reason; leaving it is decided and raises no problem.
* A hold that holds nothing is worse than none, because someone relies on it.

## Considered Options

1. A list in `agent.yaml`, which the agent applies itself.
2. A command of the agent that sets and lists pins in LocalSystem's winget profile.
3. A hold at the hub, set from Home Assistant, as for a release in another branch (ADR-0208).
4. Only describe how to set a pin as LocalSystem.

## Decision Outcome

Chosen: option 1.

* **`install.hold`** in `agent.yaml` lists packages with `source: winget-package`, `package` (the winget id) and a
  mandatory `reason`. No install takes them: not `all`, not
  `programs` ([ADR-0227](0227-the-scope-programs-installs-what-winget-manages.md)), not `app:<id>`, whoever asks.
* **They stay pending and are kept back:** the winget source marks a held package `kept_back`, with the operator's
  reason in `hold`, and names `held` as `kept_back_why`. So the hub leaves it out of `installable` and the update entity
  does not turn on for it (ADR-0127, ADR-0207).
* **They are never `stale`:** the hub does not count them as pending too long. Any other pending update counts as
  before, and so does the package itself from the first report in which it is no longer held.
* **They are shown:** the host's view carries `held_packages` (name, both versions, reason). Home Assistant shows them
  as an attribute of the count of pending updates and marks them in the release summary; `vordr-hub show` lists them.
  The security inventory's remedy for a held package is not automatable, with the reason `held`.
* **An entry that would hold nothing is refused or named:** `check-config` refuses an unknown source, an id winget
  cannot have, an entry on a system without winget, a second entry for the same package, a missing reason, and an app
  (`apps`) whose package is held. An id that matches no installed package - mistyped, or the program is gone - only the
  host can know: every check reports those as the fact `winget_hold_not_installed`.
* **Other package managers:** a package of apt is held on the host with `apt-mark hold`, which every run of apt
  respects; `check-config` says so instead of taking the entry. Another source that has no hold of its own would join
  with its own value of `source`.
* **Pins stay respected** where they are in the agent's account; they are no longer the way Vördr recommends, and
  Vördr does not show them.

Rejected:

* **Option 2,** because the state would lie in winget's private database, reading it back means parsing a translated
  table, and a reason has no place there.
* **Option 3,** because a hold protects the host, whoever asks and whichever hub signs: that is the local policy's job.
  The hub's hold of ADR-0208 only ends a reminder about something no install through Vördr would take anyway.
* **Option 4,** because the step is easy to get wrong in the one way that is not noticed, a pin in the wrong account.

Not part of this decision: holding a package within its major version. An entry holds every newer version.

### Consequences

* Good, because the hold lies next to the rest of the policy, comes back with `agent.yaml` when a host is set up
  anew, and is checked by `check-config`.
* Good, because Home Assistant shows what is held, up to which version, and why.
* Good, because the operator's reason stands where the next person asks "why is this not updated?".
* Bad, because a change needs an edit of `agent.yaml` and a restart of the service on the host, not a button.
* Bad, because it binds only Vördr: winget, a store or an updater of the program itself started by someone else still
  updates the package.
* Neutral: hub before agent. An older hub takes the report, keeps the package out of `installable` and shows no
  reason, but makes the host `stale` once the package has been pending too long.

### Confirmation

* `internal/policy`: `TestHold` and `TestHoldAndAppOfTheSamePackage`, every refused entry with its field.
* `internal/source/winget`: `TestCheckKeepsBackWhatIsHeld`, `TestCheckNamesHoldsThatMatchNothing`,
  `TestInstallLeavesWhatIsHeld` (the scopes `all` and `programs` and the app itself), and `TestTheHubTakesWhatWingetReports` with the
  longest reason.
* `internal/agent`: `TestWingetSourceTakesTheHold`, the check and the install take the list from one place.
* `internal/hub`: `TestHeldPackagesAreShownAndNotInstallable` (default scope `all` and `programs`),
  `TestHeldPackagesAreNotStale`,
  `TestOtherKeptBackStaysStale`, `TestHeldPackageNextToAHeldRelease`, and the bounds of the new field.
* `internal/secinv`: `TestWingetUpgradeFollowsThePolicy`, the remedy of a held package.
* `ha/tests`: the attribute, the mark in the summary and their texts in every language.
