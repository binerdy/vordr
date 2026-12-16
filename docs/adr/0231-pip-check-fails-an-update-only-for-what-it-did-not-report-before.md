---
status: accepted
date: 2026-12-16
decision-makers: maintainer (2026-12-16, asked for the check to count only new problems; accepted with the merge); proposed by Claude
---

# pip check fails an update only for what it did not report before

Refines the verification of a package update by button ([ADR-0069](0069-package-updates-by-button-only.md)) and of
the refresh of [ADR-0104](0104-refresh-indirect-dependencies-within-their-ranges.md), which both end with `pip check`
for a virtual environment. Follows [ADR-0007](0007-fixed-codes-instead-of-error-texts.md) in how the outcome is
reported.

## Context and Problem Statement

After pip installed the vetted plan, the agent reads the location again and runs `pip check`. Any problem `pip check`
reports made the run `failed_verification`.

`pip check` does not look at the packages of the run. It looks at everything the interpreter of the location can
import. A virtual environment created with access to the system's site-packages therefore includes the distribution's
own Python packages, and some of those declare requirements under names pip does not find, although the distribution
ships the module in another package. Such a location reports broken requirements before any update, and the same ones
after it. A requirement that was broken before a run, in a package the run did not touch, also exists without such
access: an earlier manual install can leave one.

The result: every update of such a location ends as `failed_verification`, although it installed what was planned
and broke nothing. The host shows a problem the update did not cause, the operator is sent to read an excerpt that
names packages the run never touched, and a real break by a later update would look the same.

When does `pip check` after an install fail the run?

## Decision Drivers

* A failed verification says that this run left the location worse than it found it.
* A real break by the run must still fail it.
* What the check found and did not count stays visible.
* No list of exceptions to maintain per host or per distribution.

## Considered Options

1. Count only what `pip check` did not report before the install.
2. Keep counting every problem.
3. Drop `pip check`.
4. Count only problems of packages that belong to the location itself, not to the system's site-packages.
5. A list in `agent.yaml` of packages whose problems do not count.

## Decision Outcome

Chosen: option 1.

* **Before the install,** after the plan is vetted and the run is in the journal, the agent runs `pip check` and
  keeps its report, line by line.
* **After the install,** it runs `pip check` again. A line that was not in the report before fails the run as
  `failed_verification`; the detail names only those lines.
* **A line that was there before does not fail the run.** The run ends `ok`, and its detail says how many problems
  `pip check` reported before the update as well.
* **A problem of a package the run changed counts as new.** A line of `pip check` names the package and its version,
  so the line of a package the run moved to another version differs from the one before. That is intended: the run
  installed that version and answers for its requirements.
* **A check that cannot be compared fails the run:** `pip check` did not start after the install, or it failed
  without reporting a line. When the check before the install did not start, nothing counts as known and every line
  after it counts.
* **The report is compared as text and not read further.** `pip check` has one exit code for any number of problems
  and no structured output. The agent takes no meaning from a line; it only asks whether the same line was there.
  The outcome still travels as a fixed code (ADR-0007).

Rejected:

* **Option 2,** because the verification then reports the state of the location, not the result of the run, and a
  location with one old problem can never be updated without a failure.
* **Option 3,** because `pip check` is the only step that notices a plan whose installed result does not fit
  together.
* **Option 4,** because it needs the agent to read which package a line is about and where that package lies, which
  means interpreting the text of the report; and an old problem inside the location itself would still fail every
  run.
* **Option 5,** because it is a list someone must keep right, and an entry too many hides a real break.

### Consequences

* Good, because a location that sees the system's site-packages can be updated without a false failure.
* Good, because a requirement the run broke fails it as before, and the detail names exactly that.
* Good, because the passed run still says that `pip check` is not clean.
* Bad, because a problem that was there before stays unreported as a problem: Vördr names it in the detail of the run
  and nowhere else.
* Bad, because one more run of `pip check` per update.
* Neutral: npm is unchanged; its verification reads the lock and the installed tree.
* Neutral: agents only. Hub and Home Assistant take the code and the detail as before.

### Confirmation

* `internal/inventory`: `TestPipCheckCountsOnlyNewProblems` - nothing broken; broken before and unchanged (passes,
  the detail gives the count); broken before and one more after (fails, the detail names the new line and not the
  old ones); new after; a check that fails without a report; and that the first check runs before the install.
* `internal/inventory`: `TestPipUpdate`, "pip check fails", a new problem after the install still fails the run.
