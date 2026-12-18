---
status: accepted
date: 2026-12-18
decision-makers: maintainer (2026-12-18, asked for the change; accepted with the merge); proposed by Claude
---

# Security findings carry KEV and EPSS, and neither needs osv

## Context and Problem Statement

[ADR-0168](0168-known-exploitation-comes-from-the-kev-catalog-fetched-whole-at-the-hub.md) and
[ADR-0241](0241-exploit-prediction-comes-from-the-epss-scores-fetched-whole-at-the-hub.md) mark the package findings
of the OSV data with the KEV catalog and the EPSS scores, and require the `osv:` section: without it there was nothing
to mark.

Since [ADR-0216](0216-findings-are-data-compared-with-the-inventory-never-a-path-to-act-on.md) a client hands the hub
a findings list per Windows host, from a vulnerability scanner, and the hub checks it against the agent's security
inventory. Each finding of the list names its CVEs. Those findings are about the operating system, runtimes and
programs (a browser, a database, a .NET runtime, OpenSSL), the very ones the OSV data does not cover. They carry the
scanner's risk score per CVE, but nothing says whether a CVE is exploited or how likely it is to be.

A site that wants KEV and EPSS for these findings had to fetch the OSV dumps (hundreds of MB a day) for nothing.

## Decision Drivers

* Nothing of a host leaves the network ([ADR-0064](0064-osv-data-local-at-the-hub.md)): the lookup stays at the hub.
* One way of handling the catalog and the scores: the fetching, checks and states of ADR-0168 and ADR-0241 stay.
* The security findings view stays within its 32 KiB (ADR-0216); every host view goes to every client.
* An existing `hub.yaml` keeps behaving as before.

## Considered Options

1. Leave it: the client looks the CVEs up itself.
2. The hub marks the security findings from the CVEs of their list entries, with the catalog and scores it already
   keeps; `kev:` and `epss:` no longer need `osv:`.
3. As 2, but per CVE: every CVE of a finding with its own mark and score.

## Decision Outcome

Chosen option: **2**, as follows.

* **Matching.** Each finding of the security findings view is marked from the CVE ids of its own entry in the list,
  as the client wrote them (`cves[].id`), looked up exactly as for a package finding: `knownExploited`, `kevCves`,
  `kevAdded`, `kevRansomware` from the KEV catalog, and the highest EPSS score among them as `epss` with its
  `epssPercentile` and `epssCve`. The fields follow the view's own spelling. None listed or scored, no CVEs, or no
  catalog or scores at the hub: the fields are absent, never `false` with a value or 0.
* **When.** The view is computed with the catalog and the scores in use after every new list and every new inventory,
  as before, and again for every host when a new catalog or new scores arrive; a host changed meanwhile keeps the view
  of its change.
* **Size.** The marks count into the view's 32 KiB; a larger view is cut as before (`cut`), the counts stay complete.
* **Configuration.** `kev:` and `epss:` no longer need `osv:`: each marks what there is, the package findings of the
  OSV data and the security findings. `check-config` names both in its summary. A `hub.yaml` that has them with `osv:`
  behaves as before.
* **What it does not do.** It changes no status of a finding, no remedy and no order of the list, and sets no
  threshold; the client decides what to show. Home Assistant does not show security findings (ADR-0216), so it shows
  no marks for them either.

### Consequences

* Good, because the scanner's findings, the ones a Windows server has most of, get known exploitation and exploit
  prediction from the same sources as package findings, and nothing of a host leaves the network.
* Good, because a site can switch on KEV and EPSS without the OSV dumps.
* Bad, because a finding carries one score for all its CVEs, the highest: a client that wants each CVE's score must
  look it up itself.
* Bad, because a new catalog or new scores check every host's list again, seconds per host at the bounds, once a day.

### Confirmation

* `internal/hub/secfindings_test.go`:
  * `TestSecurityFindingsAreMarkedWithKEVAndEPSS`: a finding is marked from the CVEs of its own entry, with the JSON
    names; findings without a listed or scored CVE, or without CVEs, are not; scores without a catalog; nothing without
    either.
  * `TestSecurityFindingsAreMarkedAnewWhenTheDataChanges`: nothing before `SetMarks`, the marks after it, a new catalog
    only after `Remark`, a new list marked as it comes.
* `internal/hub/kev_test.go::TestKEVConfigCheck` and `internal/hub/epss_test.go::TestEPSSConfigCheck`: accepted
  without `osv:`.

## Pros and Cons of the Options

### 1. Leave it

* Good, because nothing changes at the hub.
* Bad, because every client would fetch the catalog and the scores itself, or send the CVEs out.

### 2. Marks per finding

* Good, because the fields and their meaning are those of a package finding.
* Good, because a finding grows by at most a few CVE ids and three values.
* Bad, because one score stands for all CVEs of a finding.

### 3. Marks per CVE

* Good, because a client could show every CVE's score beside the scanner's risk score.
* Bad, because a finding may name 200 CVEs: the view would reach its 32 KiB with far fewer findings, and the cut would
  drop findings to keep scores.

## More Information

`internal/hub/secfindings.go` (`securityView`, `markSecurityFinding`, `SetMarks`, `Remark`),
`internal/hub/packages.go` (`Marks`), `internal/hub/kev.go` and `internal/hub/epss.go` (`check`),
`cmd/vordr-hub/main.go`, `internal/wire/view.go` (`SecurityFindingView`); `design/security-findings.md` 6,
`design/architecture.md` 11.2.
