---
status: accepted
date: 2026-12-22
decision-makers: maintainer (2026-12-22, asked for the change; accepted with the merge); proposed by Claude
---

# The inventory lists a product's version folders, so the hub knows an old one is gone

Refines how [ADR-0216](0216-findings-are-data-compared-with-the-inventory-never-a-path-to-act-on.md) reads a path at the
hub, beside the release folders of .NET, the version folders of a runner
([ADR-0238](0238-a-runners-older-version-is-removed-once-its-links-lead-to-a-newer-one.md)) and the libraries of a
searched folder ([ADR-0239](0239-the-inventory-says-where-it-searched-so-the-hub-knows-a-library-is-gone.md)), and
adds a reason to the remedy `manual` of [ADR-0217](0217-remedies-go-through-the-verbs-that-exist.md).

## Context and Problem Statement

Programs that update themselves, browsers among them, keep each version in a folder named after it below their install
folder, such as `Application\156.0.8078.80\`, and delete the older folder after an update. A scanner reports a file in
that folder at that version. Once the program has updated, the uninstall list names the newer version, and the folder
of the reported one is gone.

The hub reads nothing on the host. The inventory does not list such a file, so its path is `not_checked` and the
finding `unknown`, although the product is newer than reported. The remedy then falls through to the last kinds in
order: `vendor-update-missing` ("winget has no newer version"), or `application-update` naming the update that is
installed already. Both read as if an update were missing. A person who opens the program finds it current and
concludes that Vördr is wrong.

How does the hub know that the folder of an old version is gone, and what does it say about a finding it cannot decide
whose product is newer than reported?

## Decision Drivers

* The hub never takes a path as gone that the agent did not look at: a wrong `fixed` hides a vulnerability.
* An inventory of an agent before this decision is read as before.
* The inventory stays within the hub's bounds and the size of a message.
* A remedy does not ask for an update that is installed already.

## Considered Options

1. The inventory lists, for every product of the uninstall list, the names in its install folder that are versions. The
   hub takes a version folder that the list does not name as gone.
2. The hub takes the reported version's folder as gone whenever the product is newer.
3. The agent checks the paths of the findings itself: the hub sends it the list.
4. Leave the finding `unknown` and change nothing.

For the remedy:

5. A finding the host or the hub cannot decide, whose product is installed at a newer version than reported, is `manual`
   with the reason `installed_newer`, ahead of every other remedy.
6. Keep the order of the remedies as it is.

## Decision Outcome

Chosen: options 1 and 5.

* **The inventory.** Of every product of the uninstall list whose install folder lies on a local fixed disk and is no
  drive root, the agent reads that folder once and reports, as the product's `versionFolders`, the names in it that are
  a version of two to four numbers. Every entry with such a name counts - a folder, a link or a file: what is listed is
  there. A folder that cannot be read, holds no such name or more than 32 (`MaxVersionFolders`) gives none.
* **At the hub** a path is gone (`exists: false`) when all of these hold:
  * the deepest product above it that has `versionFolders` names its install folder;
  * the first folder of the path below that install folder has the name of a version, and `versionFolders` does not
    name it;
  * no product of the uninstall list has its install folder in that version folder or below it.

  Otherwise the path stays `not_checked`, as does every path below a product without `versionFolders`. On the host the
  agent reads the path itself, as before; both come to the same answer.
* **The remedy.** A finding that stays `unknown` gets `manual` with the reason `installed_newer` when the finding's
  product - not a single file - is installed at a newer version than reported, or when a registry path of the finding
  names an uninstall entry at a newer version. It comes right after the leftovers of another major version (ADR-0239)
  and before `winget-upgrade`: no update fixes what is updated already; open is only a path that could not be checked.
  The detail names the installed product and version.

Rejected:

* **Option 2,** because a program may keep the old version's folder while that version still runs, until its next start;
  a finding there is still on the disk.
* **Option 3,** because the list stays at the hub by ADR-0216: a path from it is not a path for the agent to act on.
* **Option 4,** because the hub then keeps a finding open that the program fixed itself, with a remedy that asks for an
  update that is not there.
* **Option 6,** because "winget has no newer version" for a program that is current reads as a fault of Vördr.

### Consequences

* Good, because a finding in the old version folder of a program that updated itself turns `fixed` at the hub with the
  next inventory.
* Good, because a finding that stays `unknown` says that a newer version is installed instead of naming an update.
* Bad, because the inventory grows by up to 32 short names per product. The hub bounds them like every other list of
  the inventory.
* Bad, because only the first folder below the install folder counts. A program that keeps its versions deeper, or
  whose uninstall entry names no install folder, stays `unknown` at the hub.
* Neutral: a hub before this decision ignores the field; an agent before it sends none, and the hub reads its inventory
  as before. A client that does not know the reason `installed_newer` shows the remedy's detail.

### Confirmation

* `internal/secinv`: `TestTheInventoryListsTheVersionFoldersOfAProduct`,
  `TestAVersionFolderTheInventoryDoesNotListIsGoneAtTheHub`, `TestTheHostSeesTheOldVersionFolderGoneAsTheHub`,
  `TestAnUndecidedFindingSaysANewerVersionIsInstalledOnlyWhenOneIs`.
