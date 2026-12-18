---
status: accepted
date: 2026-12-18
decision-makers: maintainer (2026-12-18, asked that a force-push no longer fail the commit check and that a rewritten default branch not pass unchecked; accepted with the merge); proposed by Claude
---

# A new or rewritten branch is checked for what it adds to the default branch

Adds to [ADR-0240](0240-only-the-maintainers-commits-must-carry-a-no-reply-address.md), which checks a push on the
branch's own line: where that line starts.

## Context and Problem Statement

The GitHub checks ([ADR-0137](0137-checks-run-in-github-actions.md)) check the commits of every push with
`tools/check_neutral.py --commits <before>..<after> --push`, from the old to the new head of the ref as GitHub's push
event names them. Two kinds of push have no old head the checkout knows:

* **A new branch.** GitHub names no old head (all zeros). The workflow skipped the check and left the commits to the
  pull request; a branch that never gets one was never checked.
* **A force-push**, after a rebase or an amended commit. The old head is in no ref any more, so a checkout of the full
  history does not have it, and git cannot list the range. The check refused and failed the run, although the pull
  request on the same commits passed.

The default branch can be pushed to in both ways as well. Nothing in the workflow can rely on a branch protection that
stops a force-push there: a fork or another copy of the repository sets its own rules. Skipping the check would let a
rewritten published history through unchecked.

Which commits does a push bring when its old head is not in the history?

## Decision Drivers

* A force-push of a branch passes when its commits pass, as its pull request does.
* No push goes unchecked: neither a new branch nor a rewritten default branch.
* The range follows from the history the checkout has, not from an object that may be gone.
* The range is derived by the tool and tested by `build.sh`, not by a shell snippet in the workflow.
* The public checks run without the site's term list and without secrets (ADR-0137).

## Considered Options

* Skip the check on a force-push, as on a new branch: the pull request checks the commits.
* Fetch the old head by its id and check from it.
* Derive the start from the history: the old head where the checkout has it; otherwise what the branch adds to the
  default branch, and for the default branch itself its whole line.

## Decision Outcome

Chosen option: "Derive the start from the history", because it checks every push, a force-push and a new branch
included, against the commits a pull request of the branch brings, and it needs nothing the checkout does not have.

* **The push as GitHub describes it.** `tools/check_neutral.py --push-event <file> --by <account>` reads `before`,
  `after`, `ref` and `repository.default_branch` from GitHub's event file and checks the commits as `--push` does
  (ADR-0240): on the branch's own line, without the commits GitHub committed itself. It prints the range it took and
  why.
* **The old head is in the history:** from it, `<before>..<after>`, as before. A force-push whose old head another ref
  still holds is checked from it too.
* **A new or rewritten branch:** what it adds to the default branch, `origin/<default>..<after>`. These are the
  commits its pull request brings; a branch without common history with the default branch brings its whole line.
  A new tag on the default branch brings none.
* **The default branch, new or rewritten:** its whole line, `<after>`. Without the old head nothing tells the new
  commits from the published ones, so all of them are checked. The merges of pull requests on that line are GitHub's
  and are left out, as on every push.
* **A deleted ref** brings no commits.
* **Refusals.** An event file that is missing, is no JSON or does not name the four fields, a pushed commit the
  checkout does not have, and a new or rewritten branch without `origin/<default>` to compare it with: each refuses
  (exit 2) and says what is missing.
* **The workflow** passes the event file for a push and keeps `--commits <base>..<head>` for a pull request. Its
  checkout keeps the full history (`fetch-depth: 0`), which brings `origin/<default>`.

### Consequences

* Good, because a rebased and force-pushed branch passes or fails on its own commits, as its pull request does.
* Good, because a new branch is checked with its first push, also one that never gets a pull request.
* Good, because a rewritten default branch cannot pass unchecked.
* Bad, because a rewrite of the default branch checks every commit of its line again by today's rules: an old commit
  message that a later rule catches fails that run and has to be looked at.
* Neutral, because a rewritten branch is checked whole again, not only its changed commits.

### Confirmation

`tools/check_neutral_test.py` (run by `build.sh`) covers, on a throwaway repository and a written event file: a push
from its old head, a new and a rewritten branch whose default branch holds a commit with a private address that is
not checked, a new tag, a rewritten branch with such a commit of its own, a new and a rewritten default branch checked
on its whole line with GitHub's merge left out, a deleted ref, and each refusal. The GitHub checks pass the event file
for every push.

## Pros and Cons of the Options

### Skip the check on a force-push

* Good, because it is one more condition in the workflow, as for a new branch.
* Bad, because a branch without a pull request is never checked.
* Bad, because the default branch still needs a rule: skipping there lets a rewritten published history through.

### Fetch the old head by its id

* Good, because the range would be exactly what the push changed.
* Bad, because it depends on GitHub keeping and serving an object that no ref holds; once it is gone, the push fails or
  goes unchecked again.
* Bad, because after a rebase the range from the old head also runs through the new commits of the default branch.
