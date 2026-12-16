---
status: accepted
date: 2026-12-16
decision-makers: maintainer (2026-12-16, asked for the removal of an unused .NET release as the fix of a finding; accepted with the merge); proposed by Claude
---

# An unused .NET package is removed by its own installer, with a verb `remove` that `agent.yaml` allows with one switch

Extends the verbs of [ADR-0005](0005-closed-verbs-without-shell.md) and builds the .NET half of
[ADR-0218](0218-a-remove-verb-for-unused-runtimes-and-orphaned-files-allowed-in-agent-yaml.md), in three points
differently: what uninstalls, which role may ask, and how `agent.yaml` allows it. Its other half, orphaned files, stays
as proposed there.

## Context and Problem Statement

An update of .NET often leaves the older patch beside the new one. A scanner goes on reporting the old one, no package
source offers anything for it, and nothing runs on it. What closes such a finding is the removal of the package that
brought it. How does Vördr find out that nothing needs it, and how does it take it away, without removing what the hub
names and without restarting a server nobody meant to restart?

## Decision Drivers

* The hub names only what the agent reported; what that is on the host, the agent decides.
* "No use found" is a candidate, not proof. A person decides, and sees what the check did not cover.
* No restart the person did not ask for.
* No entry in `agent.yaml` that has to follow every patch.
* No shell ([ADR-0005](0005-closed-verbs-without-shell.md)).

## Considered Options

1. As in ADR-0218: winget's module uninstalls, role `admin`, one app entry with `remove: true` per package.
2. The package's own installer uninstalls, role `operate`, one switch per host.
3. No removal: the report names the package, people uninstall it.

## Decision Outcome

Chosen option: **2**, on Windows, for Microsoft's .NET packages only: ASP.NET Core Runtime, .NET Runtime, Desktop
Runtime, Hosting Bundle.

* **What is judged is the package, not the release.** The inventory lists each .NET package with the releases it
  brings. It is removable when nothing needs any of them:
  * no site, service, task or running process takes one of them, no process has one loaded, and no .NET SDK of that
    major version is installed beside it;
  * no application lies on the disk that would take one of them, started or not;
  * it does not bring the IIS module that all ASP.NET Core sites use, nor the `dotnet.exe` the other releases start
    with. Only the newest package brings either, and it is not offered while something else depends on it;
  * its own installer lies in Windows' package cache, under the name Microsoft gives it;
  * nothing left the check incomplete: rights, the IIS configuration, the tasks, the search, an unreadable
    `runtimeconfig.json`, a machine-wide roll-forward setting.
* **Two grades of certainty.** When a newer patch of the same version line is installed beside every release it
  brings, .NET gives every application the newer one: nothing needs the package, whatever the search did not see.
  Otherwise the package carries the doubts as codes (user profiles, folders that were not searched or not readable,
  processes that did not show their modules), and the client shows them before the person confirms. The hub also says
  since when no inventory found a use.
* **The verb.** `remove` with scope `dotnet:<package>`, for example `dotnet:aspnetcore-8.0.31-x64`: kind, version,
  architecture, from a closed pattern. The hub offers it as the command `remove_dotnet:<package>` for what the last
  inventory calls removable, to role `operate`, by button only. `install.window` (or a reason the person gives, or the
  button's, [ADR-0109](0109-the-install-button-installs-at-once.md)), `install.min_interval_h`, the backup before an
  install ([ADR-0096](0096-fresh-backup-right-before-the-install.md)) and one run at a time hold as for an install.
* **`agent.yaml`:**

  ```yaml
  remove:
    unused_dotnet: true
  ```

  Off by default. The agent announces the verb only with it, on Windows and with an administrator's rights.
* **Right before,** the agent reads its inventory anew and asks for open files in the folders of the releases, which
  also finds the processes that do not show their modules. In use is `rejected_in_use` with the users; gone, or no
  longer certain, is `rejected_changed`. Neither is a problem of the host.
* **The removal:** the package's installer from the package cache with `/uninstall /quiet /norestart /log <file>`.
  Afterwards a new inventory decides: gone is `ok` (`ok_reboot_required` when Windows wants a restart for files that
  were open), still there is `failed_verification` or `failed_package_manager`. The way back is installing the same
  version again.

Why not as ADR-0218 proposed:

* **The installer instead of winget.** winget starts the same installer, but with the uninstall command the registry
  holds, `/uninstall /quiet` without `/norestart`. A quiet uninstall that finds a file open then restarts the server
  by itself. winget also finds a package by its id and not by its patch version, and it needs PowerShell 7 and a
  module the host may not have.
* **Role `operate` instead of `admin`.** `admin` is for what stops the host. A removal takes less than an install of
  the same package does, and only what the host itself found unused; an install with role `operate` can already replace
  that package.
* **One switch instead of an entry per package.** The check decides what may go, not the list. A list of versions goes
  stale with every patch, and an entry per package id would not say which patch is meant.

Rejected: **option 3** leaves the finding open until somebody signs in to the server, with no record and no check
right before.

### Consequences

* Good, because the most common leftover, the older patch after an update, goes with one button and with certainty.
* Good, because neither the hub nor a client can name a path, a command or a package the host did not report.
* Bad, because without a newer patch beside it a rarely used application can still lose its runtime when the search did
  not see it. The doubts in the question, the date since when it is unused and the way back limit that.
* Bad, because the newest Hosting Bundle is never offered while the IIS module is in place, even where no site uses
  it; that stays with people.
* Bad, because a compromised hub can remove unused .NET packages from hosts that allow it.
* Neutral: a removal takes one of `install.burst`, as an install does; without a burst, two of them are
  `install.min_interval_h` apart ([ADR-0230](0230-several-installs-in-a-row-one-comes-back-per-interval.md)).
* Neutral: an agent before this decision refuses an `agent.yaml` with `remove`, so the agent is updated first. A hub
  before it keeps the verb and offers nothing.

### Confirmation

* `internal/secinv`: `TestASupersededPackageIsRemovableWithoutDoubts`, `TestAnUnusedPackageIsRemovableWithItsDoubts`,
  `TestWhatBlocksAPackage`, `TestOnlyTheCachedInstallerCounts`, `TestAFindingNamesThePackageToRemove`.
* `internal/agent`: `TestRemoveRefuses`, `TestRemoveTakesAPackageAwayAndVerifies`,
  `TestUninstallNeverRestartsTheHost`, `TestRemoveIsAnnouncedOnlyWithARemover`, `TestOpenFileFindsALoadedLibrary`,
  `TestRemoveThroughTheHub`.
* `internal/protocol`: `TestDotnetScopes`, `TestRemoveJobParameters`.
* `internal/policy`: `TestRemoveUnusedDotnetIsForWindows`.
* `internal/hub`: `TestTheHubOffersTheRemovalOfUnusedPackages`, `TestWhoMayRemoveAndWhen`,
  `TestTheViewSaysSinceWhenAPackageIsUnused`, `TestPackagesOfAnAgentAreBounded`.
