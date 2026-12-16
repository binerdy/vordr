---
status: accepted
date: 2026-12-17
decision-makers: maintainer (2026-12-17, asked for the search of all drives; accepted with the merge); proposed by Claude
---

# The agent searches all drives where agent.yaml says so

Refines where the security inventory searches ([ADR-0215](0215-the-agent-reads-a-security-inventory-of-windows-hosts-itself-in-go.md))
and what an unused .NET package leaves in doubt
([ADR-0228](0228-unused-dotnet-packages-are-removed-by-their-own-installer.md)).

## Context and Problem Statement

The inventory searches the program folders, ProgramData, `inetpub`, the folders of sites, services and tasks, and the
folders named in `security_inventory.roots`. An application anywhere else is not seen. Before the last patch of a .NET
version line is removed, the person who confirms it therefore reads two doubts: the user profiles and the folders
outside the usual program folders were not searched.

Those doubts can be settled, the files are on the disk. But the person has to do it by hand: sign in to the server,
search every drive for `*.runtimeconfig.json` and work out which release .NET would give each application. Naming the
folders in `roots` does not help, because it needs the knowledge the search is meant to give, and a whole drive is
refused there.

A search of everything also meets what the known locations rarely hold: copies of .NET itself, such as a backup of the
`dotnet` folder. Every ASP.NET Core release brings a `runtimeconfig.json` that names the .NET Runtime it needs. Taken
for an application, such a copy keeps a runtime that nothing uses.

How does the agent settle these doubts itself?

## Decision Drivers

* The check right before a removal sees what a person would look for by hand.
* What was not searched stays visible; an incomplete search never passes for a complete one.
* Paths in user profiles contain account names. They leave the host only where its owner wants that.
* A host with large disks is not searched for minutes after every check without anyone asking for it.

## Considered Options

1. A switch in `agent.yaml`, `security_inventory.all_drives`, and the same as a flag of the command on the host.
2. Search all drives on every host.
3. Allow a whole drive in `security_inventory.roots`.
4. Ask an index of the file system that is installed on the host.

## Decision Outcome

Chosen: option 1.

* **`security_inventory.all_drives: true`** searches every local fixed disk with a drive letter, the user profiles
  included. Off by default. `vordr-agent inventory --all-drives` does it once.
* **Left out:** Windows' own folder, except the profiles of the accounts services run as, the recycle bins and
  `System Volume Information`. Junctions and links are not followed, and no network, removable or optical drive is
  searched, as before.
* **The report says how it searched:** `scan.method` is `all-drives` and `scan.userProfiles` is true. A package then
  carries neither `user_profiles` nor `other_folders` as a doubt. Folders that were not readable and processes that did
  not show their modules stay doubts.
* **Incomplete is not complete:** when the time runs out or Windows does not say which drives there are, the report says
  `scan_incomplete`, and no .NET package is removable.
* **An application found anywhere keeps its runtime,** as in the known locations: `only_unhosted`, with its path.
* **Copies of .NET are no applications,** wherever they lie: the `runtimeconfig.json` a shared framework brings in
  `shared\<framework>\<release>`, and everything below an `sdk\<version>` folder that holds the SDK's own
  `dotnet.runtimeconfig.json`. They run with the frameworks beside them.
* **The search runs after each check and right before a removal.** The inventory that verifies a removal reads only what
  is installed, which does not depend on the search.
* **The message to the hub stays within its bound:** when it is too large without the list of applications, the lists
  that name a runtime's unhosted applications and a library's identical copies keep 20 entries. The assessments stay.

Rejected:

* **Option 2,** because the paths of user profiles would reach the hub from every host, and a file server would be
  searched for minutes after every check.
* **Option 3,** because a list of drives goes stale when a disk is added, and the report could not say that everything
  was searched.
* **Option 4,** because the agent would depend on a program of the host and trust its index, which may leave out
  folders or be behind. The result would still need the agent's own reading of every file.

### Consequences

* Good, because the question before a removal names only what could not be read.
* Good, because a person no longer signs in to a server to look for applications.
* Good, because a backup of the `dotnet` folder no longer keeps a runtime, also in the known locations.
* Bad, because the search reads every folder of the disks: minutes on a large one. Beyond 15 minutes it is cut off, and
  nothing is removable on that host until the switch is off again.
* Bad, because old build outputs and tools in user profiles now keep a runtime until someone deletes them.
* Bad, because an application shipped as a single file has no `runtimeconfig.json` and is still only seen while it
  runs.
* Neutral: a volume mounted only in a folder is not searched, because the search does not follow it.
* Neutral: an agent before this decision refuses an `agent.yaml` with the key, so the agent is updated first. The hub
  needs no update.

### Confirmation

* `internal/secinv`: `TestAllDrivesAreSearched`, `TestAllDrivesWithoutDrivesIsIncomplete`,
  `TestACopyOfDotnetIsNoApplication`, `TestAPathTooLongForTheReportCountsAsUnreadable`,
  `TestAllDrivesLeaveNoFolderToDoubt`.
* `internal/agent`: `TestRemoveSearchesOnlyBefore`, `TestSystemInventoryMessageWithinBounds`.
* `internal/policy`: `TestAllDrivesIsForWindows`. `cmd/vordr-agent`: `TestInventoryTakesAllDrivesOfAgentYaml`.
