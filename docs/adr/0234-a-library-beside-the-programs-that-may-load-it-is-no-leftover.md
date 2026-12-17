---
status: accepted
date: 2026-12-17
decision-makers: maintainer (2026-12-17, asked for the correction; accepted with the merge); proposed by Claude
---

# A library beside the programs that may load it is no leftover

Corrects when a file is a `remove-candidate`
([ADR-0217](0217-remedies-go-through-the-verbs-that-exist.md),
[ADR-0218](0218-a-remove-verb-for-unused-runtimes-and-orphaned-files-allowed-in-agent-yaml.md)).

## Context and Problem Statement

An OpenSSL library is a candidate for removal when no installed product, site, service, task or .NET application has it
in its folder and no process has it loaded. The report then says "no owner and no user found".

Two kinds of programs fall through:

* **A service that starts from `<program>\bin`.** Only `bin` counts as its folder. A build agent that starts from
  `<agent>\bin` and brings Git with an OpenSSL of its own in `<agent>\externals` does not own it.
* **A program without an uninstall entry that is not running at that moment:** a portable tool, a command line tool a
  job starts, a module of a script language.

A search of all drives ([ADR-0232](0232-the-agent-searches-all-drives-where-agent-yaml-says-so.md)) finds these
libraries, and the report advises to remove what a working program needs. When is a library left over?

## Decision Drivers

* Advice to remove something has to be right; "update what brings it" costs little when it is wrong.
* A name in the report helps a person to judge it.
* No new field the hub has to know.

## Considered Options

1. Count the folder above `bin` as the program's, and the programs in a library's own folder as its possible users.
2. Read the import tables of every program on the disks.
3. Know the folders of particular products, such as build agents.
4. Word the message more carefully and leave the rest.

## Decision Outcome

Chosen: option 1.

* **A starter in a folder `bin` stands for the folder above it.** Not when that is a drive, or holds the program
  folders, `ProgramData` or Windows. This decides whom a file belongs to. It does not decide which .NET applications
  run: one that lies beside `bin` is still one nothing starts.
* **A library without owner belongs to the programs in its folder:** every `.exe`, `.dll` and `.pyd` there that is not
  part of OpenSSL or its uninstaller. Windows looks in the folder of a program for its libraries before it looks
  anywhere else. Three are named, programs first, the others counted.
* **Not in the folders of Windows.** In `System32` every program is a neighbour, so the neighbours say nothing. A copy
  there stays a candidate.
* **The report uses `belongsTo` and the remedy `application-update`,** as for any other component a program brings.

Rejected:

* **Option 2,** because it reads every program on the host and still misses the libraries a program loads by name at
  run time, as script languages and ODBC drivers do.
* **Option 3,** because the list is never complete, and the next tool repeats the mistake.
* **Option 4,** because the kind `remove-candidate` is what clients show and count, not only the text.

### Consequences

* Good, because a component of a tool is reported with the tool that updates it.
* Good, because the hub and the clients need no update; the answer changes with the agent.
* Bad, because a real leftover beside an unrelated program is no candidate any more. The report names the neighbours,
  and a person can tell.
* Bad, because a program that finds its library through `PATH` is still not seen. "No user found" stays a candidate,
  not proof.

### Confirmation

`internal/secinv`: `TestALibraryBesideTheBinFolderOfAService`, `TestProgramsBesideALibrary`, `TestRemedyKinds`,
`TestTheHubMatchesAsTheHost`.
