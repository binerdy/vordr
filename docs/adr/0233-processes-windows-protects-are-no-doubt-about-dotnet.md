---
status: accepted
date: 2026-12-17
decision-makers: maintainer (2026-12-17, asked to leave them out of the question; accepted with the merge); proposed by Claude
---

# Processes Windows protects are no doubt about .NET

Refines what an unused .NET package leaves in doubt
([ADR-0228](0228-unused-dotnet-packages-are-removed-by-their-own-installer.md)).

## Context and Problem Statement

The agent looks at the modules of every running process to see which .NET release it has loaded. A process that does not
show them is a doubt, `processes_unreadable`, and the client names its program before a person confirms a removal.

On every Windows host that list holds more than a dozen names that never change: `csrss.exe`, `lsass.exe`,
`services.exe`, `smss.exe` and the programs of the antivirus. Windows protects these processes, and nobody reads their
modules, LocalSystem included. The doubt can therefore never be settled, says nothing about the host, and hides the one
name that would matter.

Which processes that do not show their modules are worth naming?

## Decision Drivers

* A question before a removal names only what a person can judge.
* What the agent could not check stays visible where .NET could be in use.
* When the agent does not know, it says so.

## Considered Options

1. Leave out the processes Windows says it protects, by their level of protection.
2. Leave out a list of program names.
3. Leave out every program in the folders of Windows and the antivirus.
4. Leave the list as it is.

## Decision Outcome

Chosen: option 1.

* **The agent asks Windows** for the protection of each process that does not show its modules. Protected as Windows'
  own (LSA, Windows, WinTcb, the kernel) or as an antivirus, it is no doubt. Such a process loads only libraries signed
  for Windows or by the antivirus vendor
  ([Microsoft](https://learn.microsoft.com/en-us/windows/win32/services/protecting-anti-malware-services-)); an
  installed .NET is neither.
* **Any other protection stays a doubt,** because it takes libraries of others: Authenticode, generated code, an app of
  the store. So does a process whose protection the agent cannot read.
* **The report counts them** in `scan.protectedProcesses`. `scan.unreadableProcesses` and
  `scan.unreadableProcessNames` hold only the others. The warning `modules_unreadable` covers both, because an
  antivirus may well have loaded an OpenSSL of its own.

Rejected:

* **Option 2,** because anybody can name a program `csrss.exe`, and the list differs per antivirus and Windows version.
* **Option 3,** because `svchost.exe` and other programs of these folders run without protection too. When one of them
  does not show its modules, there is a reason to look.
* **Option 4,** because a warning that is always there is not read.

### Consequences

* Good, because after a search of all drives an ordinary host has no doubt left, and a name in the question is news.
* Bad, because the query (`NtQueryInformationProcess`, `ProcessProtectionInformation`) is not documented by Microsoft.
  The documented one has no value for the processes of the kernel. Should Windows stop answering, the names come back.
* Neutral: what blocks a removal does not change. A process that does not show its modules never blocked one, and right
  before the removal the agent still asks Windows who has files of the release open.
* Neutral: hub and clients need no update; they show the shorter list.

### Confirmation

`internal/secinv`: `TestProtectedByWindows`, `TestProtectedProcessesAreCountedNotNamed`,
`TestAllDrivesLeaveNoFolderToDoubt`, `TestWarnings`.
