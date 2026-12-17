---
status: accepted
date: 2026-12-17
decision-makers: maintainer (2026-12-17, asked for the change; accepted with the merge); proposed by Claude
---

# An older copy beside the newest version is no pending update

Builds on [ADR-0050](0050-winget-via-powershell-module.md) (winget through its PowerShell module) and follows
[ADR-0063](0063-winget-skip-unknown-versions.md): what an upgrade cannot change is no pending update.

## Context and Problem Statement

Some installers put a new version beside the old one instead of replacing it. Afterwards the uninstall list of Windows
has an entry for each, and the old one stays until someone uninstalls it.

winget then gives two answers. In the list of everything installed, the copies can stand on their own, since winget
joins them only when they match the same packages of its sources. The older copy counts as upgradable. An upgrade names
the package by its id; winget then takes the copies as one package, finds the newest version installed and answers
`NoApplicableUpgrade`.

So every "update all" took the package along, changed nothing, and ended as `failed_verification`, because the list
still named it. The host showed a problem that no run could end, and the report did not say what would.

What does Vördr report for such a copy, and what does a run do with it?

## Decision Drivers

* A run that did everything it could is no failure, and a failure names something a person can act on.
* The old copy stays visible: its files may still be there, with the vulnerabilities of its version.
* State as a fact from winget's own answers ([ADR-0007](0007-fixed-codes-instead-of-error-texts.md)), not from guessing
  with names and version texts.

## Considered Options

1. Ask winget for each upgradable package the way an upgrade does, and report an older copy on its own.
2. Compare the entries of the list with each other: the same id with the available version already installed.
3. Take `NoApplicableUpgrade` in a run as "nothing to do" and leave it out of the verification.
4. Let the run uninstall the old copy (`winget upgrade --uninstall-previous`).

## Decision Outcome

Chosen: option 1.

* **How it is told:** for every package the list calls upgradable, the script asks `Get-WinGetPackage` for exactly that
  id, the query an upgrade uses. One package whose installed version is not older than the offered one means: this
  entry is an older copy, and the newest version is installed beside it. No answer, more than one package or a version
  winget cannot compare means: the update is pending, as the list says.
* **It is not pending:** no count, no scope and no plan has it. A run whose installer leaves the old copy in place has
  passed its verification once the newest version is there.
* **It is reported:** the source names it in `older_beside` (id, version of the copy, newest version), the hub passes it
  on in the host's view, Home Assistant shows it as an attribute of the count of pending updates, and `vordr-hub show`
  lists it. It raises no problem.
* **The remedy of a finding about the old copy** is `manual` with the reason `newest_beside` and names both versions,
  instead of an update that changes nothing.

Rejected:

* **Option 2,** because winget may list the newer copy under another id, and then the two entries do not meet.
* **Option 3,** because only a run would know. The host would offer an update every day that does nothing, and the old
  copy would be named nowhere.
* **Option 4,** because it removes a program nobody asked to remove, an uninstaller may take files both versions share,
  and winget's module has no such switch.

### Consequences

* Good, because "update all" ends as `ok` when there is nothing left an update could do.
* Good, because the report names the one step that helps: uninstall the old copy on the host.
* Bad, because a check asks winget once more for every pending package.
* Bad, because an old copy raises no problem; who does not look at the host's page does not see it. A finding about its
  version still does, where a client hands in a list.
* Neutral: agent, hub and integration work in any order. An older hub ignores the field and shows no problem.

### Confirmation

* `internal/source/winget`: `TestTheListScriptFindsOlderCopies` runs the script in a real PowerShell with a stand-in for
  winget's module, also for the unclear answers; `TestAnOlderCopyIsNotPending`, `TestInstallLeavesAnOlderCopy`,
  `TestAnUpgradeThatLeavesTheOldCopySucceeded`, `TestTheListScriptFitsTheCommandLine`.
* `internal/secinv`: `TestTheWingetScriptFindsOlderCopies`, `TestTheNewestVersionBesideIsNoUpdate`,
  `TestCopiesOfOneNameAreToldApartByVersion`.
* `internal/hub`: `TestOlderCopiesAreShownAndNotPending` and the bounds of the new field.
* `cmd/vordr-hub`: `TestShowNamesOlderCopies`; `ha/tests`: `test_older_copies`.
