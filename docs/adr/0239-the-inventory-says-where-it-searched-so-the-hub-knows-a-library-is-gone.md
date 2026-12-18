---
status: accepted
date: 2026-12-18
decision-makers: maintainer (2026-12-18, asked for the change; accepted with the merge); proposed by Claude
---

# The inventory says where it searched, so the hub knows a library is gone

Refines how [ADR-0216](0216-findings-are-data-compared-with-the-inventory-never-a-path-to-act-on.md) reads a path at the
hub, beyond the release folders of .NET and the version folders of a runner
([ADR-0238](0238-a-runners-older-version-is-removed-once-its-links-lead-to-a-newer-one.md)), and narrows the remedy
`winget-upgrade` of [ADR-0217](0217-remedies-go-through-the-verbs-that-exist.md).

## Context and Problem Statement

The hub reads nothing on the host. A path of a finding that the inventory does not list is `not_checked`, and its
finding `unknown`, because the hub cannot tell a file that is gone from one the search never looked at. For the
libraries the search collects (OpenSSL by name), that is mostly the second case only on paper: the search goes through
the program folders, ProgramData and the starters' folders, or through every fixed disk. Once someone deletes such a
library, its finding stays `unknown` at the hub until the scanner stops reporting it, often days later.

A second answer was wrong. OpenSSL 4 renamed its libraries (`libcrypto-4-x64.dll`). Its installer leaves those of
OpenSSL 3 in its folder, and a scanner reports them. The finding's product was the installed OpenSSL 4 of that folder,
so the remedy was a `winget-upgrade` of it, automatable by button. That update replaces the files of OpenSSL 4, not
the old ones: the finding stays after it.

How does the hub know that a library is gone without reading the host, and what is the remedy for a library left
beside a product of another major version?

## Decision Drivers

* The hub never takes a path as gone that the search did not look at: a wrong `fixed` hides a vulnerability.
* An inventory of an agent before this decision is read as before.
* The inventory stays within the hub's bounds and the size of a message.
* A remedy is offered by button only when it fixes the finding.

## Considered Options

1. The inventory names the folders the search went through and what it left out. The hub takes a library of the kind
   the search collects as gone when its folder was searched in full.
2. The hub takes every library it does not list as gone.
3. The agent checks the paths of the findings itself: the hub sends it the list.
4. Leave it `unknown` until the scanner stops reporting it.

For the remedy:

5. A library of another major version than the installed product of its folder is a `remove-candidate`, reason
   `no_remove_verb`.
6. Keep `winget-upgrade`; the finding stays after it, and a person sees that.

## Decision Outcome

Chosen: options 1 and 5.

* **The inventory** reports in `scan`:
  * `searched`: every folder the search started in, with `recursive` true or false;
  * `excluded`: what a search with subfolders leaves out (Windows' own folder, the recycle bin, the volume
    information, and the user profiles unless all drives are searched);
  * `unsearched`: what it did not enter below a searched folder - links and junctions, folders it could not read,
    folders and files whose path the report cannot carry, libraries it found but could not read - at most 2,000
    (`MaxUnsearched`); beyond that `unsearchedCut` and no list.
* **At the hub** a path is gone (`exists: false`) when all of these hold:
  * its name is one the search collects (an OpenSSL library or `openssl.exe`);
  * a searched folder covers it: one with subfolders that it lies below, not below an excluded folder unless the
    searched folder itself is; or one without subfolders that holds it directly;
  * nothing in `unsearched` lies above it, `unsearchedCut` is not set and the search did not run out of time
    (`scan_incomplete`).

  Otherwise it stays `not_checked`, as does every path of an inventory without `searched`.
* **The remedy.** A library that is there, that no process has loaded, in the folder of an installed product of the
  same software whose major version differs from the finding's, is a `remove-candidate` with the reason
  `no_remove_verb`: the product's update does not replace it, and removing a single file is not built yet
  ([ADR-0218](0218-a-remove-verb-for-unused-runtimes-and-orphaned-files-allowed-in-agent-yaml.md), 7.4). A client shows the steps for a person. This
  holds before `winget-upgrade`, at the hub as on the host.

Rejected:

* **Option 2,** because a library behind a junction, in a user profile or on a disk the search leaves out would turn
  `fixed` while it is still there.
* **Option 3,** because the list stays at the hub by ADR-0216: a path from it is not a path for the agent to act on.
* **Option 4,** because the hub then cannot confirm a deletion the operator just did; the finding waits for the
  scanner.
* **Option 6,** because a button that fixes nothing teaches people to ignore the button.

### Consequences

* Good, because a deleted OpenSSL library turns `fixed` or `not-found` at the hub with the next inventory.
* Good, because what the search did not look at stays `unknown`, as before.
* Good, because the leftovers of OpenSSL 3 beside OpenSSL 4 are named as such instead of as a pending update.
* Bad, because the inventory grows by the list of folders, up to 2,000 paths of what it left out. Hosts with many user
  profiles and all drives searched reach the bound; there nothing counts as gone.
* Bad, because only libraries the search collects count. A program such as `chrome.exe` that is gone stays `unknown`
  at the hub.
* Neutral: a hub before this decision ignores the new fields; an agent before it sends none, and the hub reads its
  inventory as before.

### Confirmation

* `internal/secinv`: `TestTheInventorySaysWhereTheSearchWent`, `TestTheListOfWhatTheSearchLeftOutIsBounded`,
  `TestALibraryTheSearchWentPastIsGoneAtTheHub`, `TestLibrariesBesideAnotherMajorVersionAreLeftovers`,
  `TestAFindingGoesWithTheRunnersOlderVersion`, `TestTheHubMatchesAsTheHost`.
