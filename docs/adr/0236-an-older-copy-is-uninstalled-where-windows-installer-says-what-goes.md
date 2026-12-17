---
status: accepted
date: 2026-12-17
decision-makers: maintainer (2026-12-17, asked for the change; accepted with the merge); proposed by Claude
---

# An older copy is uninstalled where Windows Installer says what goes

Extends the verb `remove` of [ADR-0228](0228-unused-dotnet-packages-are-removed-by-their-own-installer.md) and builds on
[ADR-0235](0235-an-older-copy-beside-the-newest-version-is-no-pending-update.md), which reports such a copy and leaves
its removal to a person on the host.

## Context and Problem Statement

An older copy of a program stays beside its newest version until someone uninstalls it. Its files keep the
vulnerabilities of their version, and no update reaches them. The report names the step that helps, but the step needs a
sign-in to the host.

The uninstall is not harmless. Both versions may lie in one folder, share libraries or a service, or be started from the
old folder. An uninstaller may ask questions, restart the host, or clear a folder by name. Which copies can Vördr
uninstall without taking something the newest version needs, and how does it know beforehand?

## Decision Drivers

* The newest version keeps working. When that is not certain, nothing is removed.
* The host decides what goes, from what is installed there, not from a name or a path the hub sends.
* No restart and no closed program the person did not ask for.
* Where Vördr cannot do it, it says why in a way that leads to the next step.

## Considered Options

1. Uninstall what Windows Installer installed for the whole machine, after comparing its files with everything else.
2. Run the uninstall command the registry holds for the entry, whatever kind of installer it is.
3. Let winget uninstall the copy by id and version.
4. Run the uninstall as the account that installed the copy, where it is installed for a single account.
5. Keep it a step for a person.

## Decision Outcome

Chosen: option 1, on Windows, with a switch of its own that is off by default.

* **Which entry it is** winget says itself: its module keeps the key name of the uninstall entry beside each copy. No
  name and no version text is compared.
* **What goes is known before.** Windows Installer keeps the package of each product. The agent reads from it, read
  only, every file with its component, the services the uninstall stops, and whether it clears a folder by a pattern.
* **The copy can go** when all of this holds, and otherwise carries the reason as a code:
  * Windows Installer installed it for the whole machine;
  * every file that goes is known, and so are the files of the newest version;
  * none of them belongs to the newest version, to another program's folder or to Windows. A file both versions count
    under one component stays by itself, since Windows Installer removes it with the last installation only; under two
    components, or beside a newest version with a setup of its own, it would be gone;
  * it removes no service that runs something else, and clears no folder the newest version uses;
  * no site, service, task or process starts from its folders or has its files loaded, and the check was complete.
* **The verb.** `remove` with scope `older:<winget package>/<version>`. The hub offers it as
  `remove_older:<winget package>/<version>` for what the last inventory calls removable, to role `operate`, by button
  only. Window, minimum interval, burst and one run at a time hold as for ADR-0228.
* **`agent.yaml`:**

  ```yaml
  remove:
    older_copies: true
  ```

* **Right before,** the agent asks winget again, judges the copy anew and looks for open programs and libraries among
  the files that go. In use is `rejected_in_use`, anything else against it `rejected_changed`.
* **The removal:** `msiexec /x {ProductCode} /qn /norestart` with a log, and with the restart manager off: with it,
  Windows Installer closes the programs that hold its files when nobody can be asked.
* **Afterwards** every file the newest version had must still be there. A lost one is `failed_verification` and advises
  to repair the newest version, also when the copy itself is gone.
* **The judgement is shown without the switch.** The host's view carries for each older copy whether it could go, why
  not and what uses it, so that a person on the host knows what to look at.

Rejected:

* **Option 2,** because an uninstaller of its own says nothing beforehand. It may ask, restart the host or delete its
  whole folder, and silent switches differ between installers.
* **Option 3,** because winget runs the same command as option 2 for such an installer, and takes the copies of one id
  as one package.
* **Option 4,** because it needs the password of that account or a scheduled task under it. Vördr holds no password, and
  a service that starts processes as a chosen person is more than this verb needs. The reason `other_account` names the
  way: sign in with that account and uninstall it there.
* **Option 5,** because the most common case, a clean side-by-side installation, then stays open for as long as nobody
  signs in.

### Consequences

* Good, because an older copy in a folder of its own goes with one button, with a check right before and one after.
* Good, because neither the hub nor a client can name a path, a command or a product the host did not report.
* Good, because findings find their winget package by the entry too, where winget's name and the uninstall list's differ.
* Bad, because only copies winget lists apart are seen. Where it takes two installations as one package, the older one is
  neither reported nor offered.
* Bad, because settings are not checked. `PATH`, a script or a configuration file may still name the old folder; a client
  says so before the person confirms.
* Bad, because a custom action of a package can do more than its tables say. The check afterwards finds a lost file of
  the newest version, not a lost setting.
* Bad, because the key name comes from a property of winget's module that is not documented. Without it every copy is
  `entry_unclear`, and nothing is offered.
* Neutral: an agent before this decision refuses an `agent.yaml` with `older_copies`, so the agent is updated first. A
  hub before it ignores the judgement and offers nothing.

### Confirmation

* `internal/secinv`: `TestAnOlderCopyOfItsOwnCanGo`, `TestWhatKeepsAnOlderCopy`,
  `TestAnOlderCopyBesideANewestWithItsOwnSetup`, `TestTwoOlderCopiesOfOneVersion`, `TestAPackageIsFoundByItsEntry`,
  `TestInstallerProductOfThisComputer`, `TestPackageTables`; `TestTheWingetScriptFindsOlderCopies` runs the script in a
  real PowerShell.
* `internal/agent`: `TestRemoveUninstallsAnOlderCopy`, `TestRemoveRefusesAnOlderCopy`, `TestRemoveOlderResult`,
  `TestTheOlderCopysUninstallIsQuiet`, `TestOpenFileOfTheseFiles`, `TestRemoveAnOlderCopyThroughTheHub`.
* `internal/protocol`: `TestOlderScope`, `TestOlderScopeInAJob`; `internal/policy`:
  `TestRemoveOlderCopiesIsForWindows`.
* `internal/hub`: `TestTheHubOffersToUninstallAnOlderCopy`, `TestOlderCopiesOfAnAgentAreBounded`; `cmd/vordr-hub`:
  `TestShowNamesOlderCopies`.
