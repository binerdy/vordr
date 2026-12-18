---
status: accepted
date: 2026-12-18
decision-makers: maintainer (2026-12-18, asked for the change; accepted with the merge); proposed by Claude
---

# Go modules of Go programs are read from their build information

## Context and Problem Statement

Many server programs are single Go binaries dropped into `/usr/local/bin`, `/opt/<program>` or `Program Files`:
exporters, proxies, backup and sync tools. Neither apt nor winget knows what they were built with, and the package
inventory ([ADR-0065](0065-scope-of-package-locations.md)) did not either. OSV publishes the Go advisories
(`Go/all.zip`, from the Go vulnerability database), including those of the standard library (module `stdlib`), which
a program carries in the version of the toolchain that built it.

Since Go 1.18 the toolchain embeds the build information in every binary: the main module, every dependency module
with its version and replacement, and the toolchain release. `debug/buildinfo` reads it from ELF, PE and Mach-O files
without running them.

## Decision Drivers

* The rules of the inventory and of [ADR-0243](0243-nuget-packages-of-dotnet-applications-are-read-from-their-deps-json.md)
  hold: read, never run, ask nobody outside; gated per ecosystem; existing ids and configurations unchanged.
* Reading a folder of binaries must stay cheap, and nothing must be read for a hub that does not take Go.
* Binaries a distribution built are the distribution's: their versions carry backports OSV's ranges do not know.

## Considered Options

1. Leave Go programs to the vulnerability scanner.
2. Read the build information of the programs in a folder, as a location of kind `go-binaries`, gated like NuGet.
3. Run `govulncheck -mode=binary` on the host.

## Decision Outcome

Chosen option: **2**, as follows.

* **Location.** A new kind `go-binaries`, ecosystem `Go`: a folder with at least one Go program among its first 2000
  regular files. Per program its main module is direct; its dependencies, a replaced one as its replacement, and
  `stdlib` in the release of its toolchain (`go1.22` as `1.22.0`) carry the main module in `via`. Versions lose
  their `v`, as OSV writes them; `(devel)` and local replacements without a version are left out, the latter counted
  as `skipped`. Pre-release toolchains and ones built from source give no `stdlib`. Files that are not Go programs are
  passed over silently.
* **Versions.** Semantic versions, pseudo-versions included, compared like npm's; module paths are exact.
* **Where.** `packages.detect` adds `/usr/local/bin`, `/opt/*`, `/opt/*/bin`, `go/bin` of root and of `/home/*`; on
  Windows `%ProgramFiles%\*`, `%ProgramFiles%\*\bin` and `go\bin` of every user. Ids are `go-<what the stars
  matched>`, `go-usr-local-bin`, `go-bin-<user>`. `/usr/bin` and `/usr/sbin` are left out deliberately: what is there
  the distribution built, and apt reports it. `packages.locations` takes such a folder too; beside a Python or npm
  project it is `-go`.
* **Gate.** As ADR-0243: the hub announces `ecosystem:Go` with `Go` in `osv.ecosystems`, and the agent looks at Go
  places only for such a hub; the places of an ecosystem it does not want are not even opened.
* **No updates, no registry.** Vördr does not replace binaries; a fix is `by_hand`, and no proxy is asked for newer
  versions.

### Consequences

* Good, because vulnerable modules and an old toolchain inside the Go programs of a host show up with the program they
  are in, from data the hub fetches like the rest.
* Good, because the reading costs a few header reads per file and only for a hub that asked.
* Bad, because a finding is per module, not per reachable function: `govulncheck` would report fewer, since a program
  may not call the vulnerable code.
* Bad, because stripped build information (`-buildvcs=false` does not strip it, a packer does) or programs elsewhere
  need `packages.locations` or are not seen.

### Confirmation

* `internal/inventory/gobin_test.go`: versions and toolchain releases (`TestGoVersions`); the test binary itself read
  as a Go program with its `stdlib`, other files passed over, a missing folder `unreadable` (`TestGoBinaries`); Go
  places only when wanted (`TestGoPlacesOnlyWhenWanted`).
* `internal/hub/gomodules_test.go::TestGoModulesAreMatched`: the feature, a `stdlib` advisory and a module advisory
  matched, a pseudo-version before its release, the fix `by_hand`.
* `internal/hub/nuget_test.go::TestExtraEcosystemsAreOSVEcosystems`: `Go` accepted in `osv.ecosystems`.

## Pros and Cons of the Options

### 1. Leave it to the scanner

* Good, because nothing changes.
* Bad, because scanners rarely look inside Go binaries, and a site without one sees nothing.

### 2. Build information, gated

* Good, because it is exact: the versions linked into the program, read by the standard library.
* Bad, because it reports a module even when the program does not reach the vulnerable code.

### 3. govulncheck on the host

* Good, because it reports only reachable vulnerabilities.
* Bad, because it is another program on every host, fetches the database from outside per host, and runs per binary
  with costs the inventory's every-six-hours cadence cannot carry.

## More Information

`internal/inventory/gobin.go`, `internal/inventory/detect.go` (`wanted`, the places), `internal/inventory/inventory.go`
(`KindGoBinaries`, `classify`, `validEntry`), `internal/versions/ecosystem.go` (`Go`);
`design/architecture.md` 11.2.
