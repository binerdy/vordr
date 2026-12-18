---
status: accepted
date: 2026-12-18
decision-makers: maintainer (2026-12-18, asked for the change; accepted with the merge); proposed by Claude
---

# A runner's older version is removed once its links lead to a newer one

Extends the verb `remove` of [ADR-0228](0228-unused-dotnet-packages-are-removed-by-their-own-installer.md) and
[ADR-0236](0236-an-older-copy-is-uninstalled-where-windows-installer-says-what-goes.md) to a third kind of leftover, and
refines how [ADR-0216](0216-findings-are-data-compared-with-the-inventory-never-a-path-to-act-on.md) reads a path at the
hub.

## Context and Problem Statement

Runners of continuous integration update themselves. The Azure Pipelines agent, and the GitHub Actions runner derived
from it, unpack each version into `bin.<version>` and `externals.<version>` side by side and point the junctions `bin`
and `externals` at the one they run. The version before stays until a later update takes it away, often months later.
`externals` brings a git with its own OpenSSL, so a scanner keeps reporting the old version's libraries, and no package
manager reaches them.

The inventory had no notion of this layout. It followed no junction, so it did not see the libraries of the version the
runner runs. It did not search the version folders either, unless it searched all drives. At the hub a path below
`externals` was therefore `not_checked`, and the finding stayed `unknown` after the old version was gone. A library in
the old version counted as part of the runner's service, so the remedy pointed at the runner's update, which had
already happened.

Should Vördr take an old version away? How does it know that the runner no longer needs it, and how does the hub tell
that a finding went with it?

## Decision Drivers

* The version the runner runs is never touched, also not halfway through its own update.
* The host decides from what it finds; a job names nothing that becomes a path.
* No restart, no stopped service, nothing closed that is in use.
* All folders of a version go, or none.
* The hub tells `fixed` from `unknown` without reading anything on the host.

## Considered Options

1. Find runners by their services. Take away a version beside the current one once both links lead to a newer
   version, after moving its folders aside.
2. Delete the old folders in place, without moving them aside first.
3. Have the runner's own update clean up, by asking for updates more often.
4. Move the old folders into a quarantine instead of deleting them.
5. Keep it a step for a person.

## Decision Outcome

Chosen: option 1, on Windows, with a switch of its own that is off by default.

* **Which runners.** A service whose program is `AgentService.exe` or `RunnerService.exe` in a folder `bin` names the
  runner's folder: the folder above it. Another runner with the same layout plugs in with the name of its service
  program.
* **The current version** is the one both `bin` and `externals` lead to, when each leads to a version folder of its own
  kind beside it. Otherwise there is none, and nothing of the runner can go (`current_unclear`).
* **A version beside it can go** when it is older than the current one, and nothing starts from its folders or has their
  files loaded, and the check was complete. A newer one stays (`not_older`): the runner's update is under way. Only folders
  of their own named exactly `bin.<version>` or `externals.<version>` count; a junction with such a name is none.
* **The inventory** reports the runners (`runners`: folder, service, current version, the versions beside it with
  `removable`, the reasons against it and what uses them). It searches the version folders, which no junction leads the
  search to: `externals` of every version, `bin` of those beside the current one. A library in a version beside the
  current one no longer belongs to the runner's service.
* **Findings.** Below `bin` or `externals` a path is read as the same file in the current version. A path in a version
  folder the inventory does not list is gone, at the hub as on the host. A path in a version beside the current one has
  the remedy `remove-candidate` with the scope `runner:<key>`; where it cannot go, the reason is `still_needed`, and where
  the host's policy does not allow it, `remove_not_allowed`.
* **The verb.** `remove` with scope `runner:<key>`. The key is twelve hexadecimal digits of the SHA-256 of the runner's
  folder in lower case, a slash and the version. The hub offers it as `remove_runner:<key>` for what the last inventory
  calls removable, to role `operate`, by button only. Window, minimum interval, burst and one run at a time hold as for
  ADR-0228.
* **`agent.yaml`:**

  ```yaml
  remove:
    older_runner_versions: true
  ```

* **Right before,** the agent reads the runners anew and judges the version again. It refuses a version with a junction
  or a link inside (`rejected_changed`) and one with an open program or library (`rejected_in_use`).
* **The removal** moves every folder of the version aside first (`<folder>.vordr-removing`) and deletes them after. Windows
  does not move a folder that holds an open file. When one folder does not move, those already moved go back, and the
  result is `rejected_in_use`: nothing was removed.
* **Afterwards** no folder of the version, moved aside or not, may be left; one that is left is `failed_verification`.
  The inventory that follows every run shows the findings as fixed.

Rejected:

* **Option 2,** because a file in use stops a deletion halfway. A version with half its files gone would be neither
  usable nor gone, and the run could not say what it did.
* **Option 3,** because the runner keeps the version before by design, and an update is asked for only by a job that
  wants a newer version. Even after it, one old version stays.
* **Option 4,** because a quarantine on the host keeps the vulnerable files, and a scanner that searches the disk reports
  them again. There is no way back to keep either: no runner goes back to a version it left, and its next update deletes
  that version anyway.
* **Option 5,** because the old version then stays until someone signs in to every host that has one.

### Consequences

* Good, because the leftover of a runner's update goes with one button, with a check right before and one after.
* Good, because a finding on the runner's git becomes `fixed` at the hub once the version is gone, or once the runner runs
  a version that has the fix, instead of staying `unknown`.
* Good, because neither the hub nor a client can name a path; the agent looks the key up among the versions it found.
* Bad, because a runner is found only by its service. One started otherwise is neither reported nor offered.
* Bad, because Vördr deletes files of a product it does not install. It relies on the layout the runners use today; a
  runner that changes it gets `current_unclear`, and nothing is offered.
* Bad, because the runner's own update is not asked. It does not take away the current version, and a newer version
  beside it is never removable; still, an update that starts while the folders are deleted finds the old version gone.
* Neutral: the inventory now searches the runners' version folders. That adds their libraries to it, those of the
  current version included.
* Neutral: an agent before this decision refuses an `agent.yaml` with `older_runner_versions`, so the agent is updated
  first. A hub before it ignores `runners` and offers nothing.

### Confirmation

* `internal/secinv`: `TestARunnersOlderVersionCanGo`, `TestARunnersVersionThatStays`, `TestWhatIsNoRunner`,
  `TestAFindingInARunnersOlderVersion`, `TestAFindingGoesWithTheRunnersOlderVersion`,
  `TestAFindingInARunnersCurrentVersion`.
* `internal/agent`: `TestRemoveTakesAwayARunnersOlderVersion`, `TestRemoveRefusesARunnersVersion`,
  `TestARunnersVersionGoesWhole`, `TestFirstLink`; on Windows `TestAJunctionIsReadAndFound` and
  `TestAFolderWithAnOpenFileStays`, with real junctions and an open file.
* `internal/protocol`: `TestRunnerScope`, `TestRunnerScopeInAJob`; `internal/policy`:
  `TestRemoveOlderRunnerVersionsIsForWindows`.
* `internal/hub`: `TestTheHubOffersToRemoveARunnersOlderVersion`.
