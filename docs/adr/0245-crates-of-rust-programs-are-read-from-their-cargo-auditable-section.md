---
status: accepted
date: 2026-12-18
decision-makers: maintainer (2026-12-18, asked for the change; accepted with the merge); proposed by Claude
---

# Crates of Rust programs are read from their cargo-auditable section

## Context and Problem Statement

Rust programs are single binaries like Go's ([ADR-0244](0244-go-modules-of-go-programs-are-read-from-their-build-information.md)),
but the Rust toolchain embeds no list of the crates it linked. `cargo-auditable` does: it writes the dependency tree
into a section `.dep-v0` (zlib-compressed JSON with name, version, source and kind of every crate). Several
distributions and projects build their release binaries with it, and `cargo auditable install` does it for a single
program. OSV publishes the advisories of the RustSec database as `crates.io/all.zip`.

## Decision Drivers

* As ADR-0243 and ADR-0244: read, never run, ask nobody outside, gated per ecosystem, nothing changes until the hub
  takes the ecosystem.
* Only what is in the program counts: build-time crates are not.
* No guessing: a program without the section must not be matched from symbol names or strings.

## Considered Options

1. Leave Rust programs to the vulnerability scanner.
2. Read the cargo-auditable section of ELF and PE files, as a location of kind `rust-binaries`, gated like Go.
3. Also guess crates from panic messages and symbol names in programs without the section.

## Decision Outcome

Chosen option: **2**, as follows.

* **Location.** A new kind `rust-binaries`, ecosystem `crates.io`: a folder with at least one ELF or PE file that has
  a `.dep-v0` section among its first 2000 regular files. Of each program, the crates from `crates.io` of kind
  `runtime` are packages; the root crate is direct (a program installed from crates.io), the others carry it in
  `via`. Crates of kind `build`, and those from git, a path or another registry, are left out. A section that does not
  decompress or parse counts as `skipped`; files without it are passed over. Section and content are bounded to 8 MiB.
* **Versions.** Semantic versions, compared like npm's; crate names are exact.
* **Where.** The places of Go programs and `.cargo/bin` of root, of `/home/*` and of every Windows user; ids
  `rust-<what the stars matched>`, `rust-usr-local-bin`, `cargo-bin-<user>`. Beside a Python, npm or Go location in a
  configured folder it is `-rust`.
* **Gate.** `ecosystem:crates.io` with `crates.io` in `osv.ecosystems` (ADR-0243).
* **No updates, no registry.** A fix is `by_hand`.

### Consequences

* Good, because Rust programs built with cargo-auditable get findings with the program they are in.
* Bad, because programs built without it are not seen; nothing says on the host which ones those are.
* Bad, because Mach-O is not read: the agent runs on Linux and Windows.

### Confirmation

* `internal/inventory/rustbin_test.go`: a synthetic ELF file with the section read with direct and `via`, build-time
  and non-registry crates left out, a broken section skipped, other files passed over (`TestRustBinaries`); a Go
  program is no Rust program, and a folder of both gives a location each (`TestRustBesideGo`).
* `internal/hub/crates_test.go::TestCratesAreMatched`: the feature and a RustSec advisory matched, the fix `by_hand`.
* `internal/hub/nuget_test.go::TestExtraEcosystemsAreOSVEcosystems`: `crates.io` accepted in `osv.ecosystems`.

## Pros and Cons of the Options

### 1. Leave it to the scanner

* Good, because nothing changes.
* Bad, because scanners rarely look inside Rust binaries.

### 2. cargo-auditable section

* Good, because it is exact and is what `cargo audit bin` reads.
* Bad, because it depends on how the program was built.

### 3. Guessing from symbols

* Good, because it would see more programs.
* Bad, because versions cannot be read reliably from symbols: findings would be guesses, and a wrong one costs trust.

## More Information

`internal/inventory/rustbin.go`, `internal/inventory/detect.go`, `internal/inventory/inventory.go`
(`KindRustBinaries`, `classify`, `validEntry`), `internal/versions/ecosystem.go` (`CratesIO`);
`design/architecture.md` 11.2.
