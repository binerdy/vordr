---
status: accepted
date: 2026-12-18
decision-makers: maintainer (2026-12-18, asked for the change; accepted with the merge); proposed by Claude
---

# NuGet packages of .NET applications are read from their deps.json

## Context and Problem Statement

The package inventory ([ADR-0065](0065-scope-of-package-locations.md),
[ADR-0066](0066-inventory-from-metadata.md)) covers pip, pipx and npm. A .NET application carries the NuGet packages
it was built with in its own folder, and OSV publishes the advisories for them (`NuGet/all.zip`, from the GitHub
advisory database). The security inventory of Windows hosts
([ADR-0216](0216-findings-are-data-compared-with-the-inventory-never-a-path-to-act-on.md)) sees the shared .NET
runtimes and which applications use them, but not the packages inside the applications: a vulnerable JSON or HTTP
library in a service goes unseen.

Every framework-dependent and self-contained .NET application writes a `<name>.deps.json` beside its main assembly at
build time. It lists each library by id and version with its type (`project`, `package`, `runtimepack`) and, per
target, which library depends on which.

## Decision Drivers

* The rules of the inventory stay: read what is installed, run no package manager, ask nobody outside, nothing of the
  host leaves the network ([ADR-0064](0064-osv-data-local-at-the-hub.md)).
* An older hub, or one without NuGet data, must not show a host's counts as unknown because an agent sends a kind of
  location it cannot match.
* Location ids and everything an existing `agent.yaml` or `hub.yaml` does stay as they are.
* Vördr does not rebuild somebody's application.

## Considered Options

1. Leave .NET applications to the vulnerability scanner.
2. Read the packages from each application's `*.deps.json`, gated by a feature the hub announces per ecosystem.
3. Read the NuGet caches (`~/.nuget/packages`) or the `*.csproj` and `packages.lock.json` of source folders.

## Decision Outcome

Chosen option: **2**, as follows.

* **Location.** A new kind `dotnet-app`, ecosystem `NuGet`: a folder with at least one `*.deps.json`. Every library
  of type `package` is a package, keyed `<id>/<version>`; `project` and `runtimepack` libraries are not. Direct is a
  package one of the application's own projects depends on; the others carry in `via` the first direct package they
  are reached from (breadth first, in the order of the ids). Ids follow the gallery's rules (letters, digits, `.`,
  `-`, `_`, at most 100); anything else counts as `skipped`. A file that does not parse makes the location
  `unreadable`; at most 32 MiB of one file is read.
* **Versions.** NuGet's order: one to four numbers (a missing one is 0, so `1.0` is `1.0.0.0`), a pre-release after
  `-` compared as SemVer 2 but without regard to case, build metadata after `+` ignored. Ids ignore case. OSV's
  `ECOSYSTEM` ranges are matched with it; `NuGet` becomes a valid entry of `osv.ecosystems`.
* **Where.** `packages.detect` adds the folders applications are installed to: on Linux `/opt/*`, `/srv/*`,
  `/var/www/*`; on Windows `%ProgramFiles%\*` and `%ProgramFiles%\*\*`, `C:\inetpub\wwwroot` and its subfolders; the
  id is `dotnet-<what the stars matched>`. `packages.locations` takes such a folder as well. A configured folder that
  is also a Python or npm project gets a location of its own with the suffix `-nuget`; the others keep the ids they
  had.
* **Gate.** The hub announces `ecosystem:NuGet` (`wire.FeatureEcosystem`) in its status when `NuGet` is in
  `osv.ecosystems`. The agent reads `dotnet-app` locations only for such a hub; for another one it does not look.
  Further ecosystems take the same path: `versions.Extras` lists them.
* **No updates, no registry.** Vördr never updates a `dotnet-app`: its packages are the vendor's or the build's to
  ship. A finding's fix is `by_hand` ([ADR-0129](0129-findings-say-where-their-fix-is.md)). The agent asks no NuGet
  registry for newer releases, and such packages count neither as outdated nor as failed lookups. The hub vets plans
  only for the ecosystems Vördr updates (pip, npm) and refuses a vet request for any other as out of bounds.
* **KEV and EPSS.** NuGet findings are package findings: they are marked like the others
  ([ADR-0168](0168-known-exploitation-comes-from-the-kev-catalog-fetched-whole-at-the-hub.md),
  [ADR-0241](0241-exploit-prediction-comes-from-the-epss-scores-fetched-whole-at-the-hub.md)).

### Consequences

* Good, because a vulnerable library inside a service or a web application shows up with its advisory, its fix and
  the application it is in, on Linux and on Windows, from data the hub already knows how to fetch.
* Good, because an existing hub and agent configuration behave as before until the hub adds `NuGet`.
* Bad, because only folders with a `deps.json` count: .NET Framework applications (`packages.config`, no `deps.json`)
  and applications published as a single file are not seen.
* Bad, because an application installed somewhere else than the folders above needs `packages.locations`.
* Bad, because the NuGet dump adds a download to the hub (tens of MB).

### Confirmation

* `internal/versions/nuget_test.go::TestNuGetOrder`: the order, equal versions, refused ones, pre-releases, ids.
* `internal/inventory/dotnet_test.go`: the packages of a `deps.json` with direct and `via`, runtime packs and
  projects left out, a refused id skipped (`TestDotnetApp`); an unreadable or missing file; no location for a hub
  without NuGet, and the npm location keeps its id beside it (`TestDotnetAppOnlyForAHubThatTakesNuGet`); the places;
  no registry asked (`TestOutdatedLeavesNuGetAlone`).
* `internal/hub/nuget_test.go`: the feature only with `NuGet` in `osv.ecosystems`; `NuGet` accepted there; a NuGet
  advisory matched without regard to the id's case, with the fix `by_hand`.
* `internal/agent/ecosystems_test.go`: the agent asks for NuGet only when the hub announced it.
* `internal/hub/vet_bounds_test.go::TestAVetRequestOutOfBoundsIsRefusedWhole`: a vet request for NuGet is refused.

## Pros and Cons of the Options

### 1. Leave it to the scanner

* Good, because nothing changes.
* Bad, because scanners report the runtime and the program, rarely the libraries inside an application, and a site
  without one sees nothing.

### 2. deps.json, gated per ecosystem

* Good, because the file is what the runtime loads from: it names exactly the versions the application runs.
* Good, because the gate keeps older hubs and hubs without the data as they are.
* Bad, because it misses applications without a `deps.json`.

### 3. NuGet caches or project files

* Good, because a build machine's caches list many packages.
* Bad, because a cache holds what was once downloaded, not what runs, and project files name ranges and need a
  restore to resolve: both would give findings for software that is not installed.

## More Information

`internal/versions/nuget.go`, `internal/versions/ecosystem.go` (`NuGet`, `Extra`, `Extras`, `HasRegistry`),
`internal/inventory/dotnet.go`, `internal/inventory/inventory.go` (`KindDotnetApp`, `Options.Extra`, `classify`),
`internal/inventory/detect.go`, `internal/inventory/registry.go` (`Outdated`), `internal/agent/client.go`
(`extraEcosystems`), `internal/agent/inventory.go` (`Wants.Ecosystems`), `internal/wire/wire.go`
(`FeatureEcosystem`), `internal/hub/server.go` (`features`), `internal/hub/distro.go` (`ExtraEcosystems`);
`design/architecture.md` 11.2.
