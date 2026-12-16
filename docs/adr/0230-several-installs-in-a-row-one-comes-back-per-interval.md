---
status: proposed
date: 2026-12-16
decision-makers: maintainer (2026-12-16, found one hour after every single update too long and chose the allowance over a growing wait); proposed by Claude
---

# A host takes several installs in a row, and one comes back every minimum interval

Extends the minimum interval of [ADR-0110](0110-the-hub-checks-the-minimum-interval-before-the-backup.md), which the
hub checks before the agent does, and what [ADR-0228](0228-unused-dotnet-packages-are-removed-by-their-own-installer.md)
says about two removals on a host.

## Context and Problem Statement

`install.min_interval_h` holds back every install and every removal while the last run that changed packages started
less than that many hours ago. The smallest value is one hour. Whoever updates programs one by one, or removes an old
.NET patch and then updates a program, waits an hour after each of them, though every run is short and somebody is
watching. How does a host take a few runs in a row without giving up the brake?

## Decision Drivers

* The interval is a brake against a compromised hub: it can trigger allowed jobs, but not keep a host busy with them.
  That stays.
* One rule for installs and removals. Two kinds of runs with their own rules are hard to predict for a person.
* Nobody waits longer than today, and a host that says nothing in `agent.yaml` behaves as before.
* The agent decides and states the result as a fact; the hub does not work it out
  ([ADR-0110](0110-the-hub-checks-the-minimum-interval-before-the-backup.md)).

## Considered Options

1. Leave it.
2. A shorter interval, in minutes.
3. A wait that grows with each run: none after the first, then 5 minutes, doubled up to the interval.
4. An allowance: a number of runs in a row, and one comes back every interval.
5. Removals do not count and are not held back.

## Decision Outcome

Chosen option: **4**, with the new key `install.burst` beside `install.min_interval_h`.

```yaml
install:
  min_interval_h: 1
  burst: 5          # five runs in a row, then one more every hour
```

* **The rule.** A run takes one of the allowance: `min(burst, allowance + time since / min_interval_h)`, and the host
  takes a run while at least one is left. What comes back comes back in parts, never above `burst`.
* **Default 1:** the plain minimum interval, as before. At most 10.
* **What counts** stays as it was: every run that changed packages. pip/npm runs, dependency refreshes and image
  updates count and are not held back. A run refused or ended before it changed anything does not count.
* **The journal** keeps how much is in use, not how much is left. A journal from before this decision then reads as one
  run in use, and a larger `burst` holds from the next start of the agent instead of having to be earned first.
* **The hub** takes `policy.install_burst` and `next_install` from the hello, and `next_install` from the final status
  of a run: from when the agent takes a run again. It refuses until then, as before. It takes the time only when it is
  sooner than the interval after the last run, so that a wrong one can shorten the wait at the hub, never lengthen it;
  the agent's own check stays the last word.
* **Compatibility:** the agent sends both only with a `burst` above 1 and only to a hub that announces `install_burst`
  in its challenge, because a hub refuses a hello with a field it does not know. An older hub counts the plain interval
  and refuses sooner than the agent would.

Compared for somebody who starts as soon as allowed, with an interval of one hour:

| | Starts of the first runs (minutes) | Most in the first hour | Most in a day |
|---|---|---|---|
| Option 1 | 0, 60, 120 | 1 | 24 |
| Option 3 | 0, 0, 5, 15, 35, 75 | 5 | 28 |
| Option 4, `burst: 5` | 0, 0, 0, 0, 0, 60 | 5 | 28 |

Rejected:

* **Option 1** because it makes the single update the expensive one, and all programs at once the only practical one.
* **Option 2** because it gives up the brake for good: 5 minutes are up to 288 runs a day.
* **Option 3** because it allows as many runs as option 4 and still makes a person wait between them. It also needs a
  second rule, when the wait becomes short again; with the allowance that follows from the rule itself.
* **Option 5** because it solves only removals, and only by taking them out of the brake.

### Consequences

* Good, because programs can be updated one after the other, and a failed run can be repeated at once.
* Good, because over a longer time a host still takes one run per interval, and only `burst` − 1 more.
* Bad, because a compromised hub can start up to `burst` runs in a row on a host that allows it. They stay within the
  allowed scopes, and an update that is installed is not installed again.
* Bad, because the host stops taking runs all at once when the allowance is used up, and not step by step. The view
  says from when it goes on (`next_install`).
* Neutral: an agent before this decision refuses an `agent.yaml` with `burst`, so the agent is updated first.

### Confirmation

* `internal/agent`: `TestAllowance`, `TestAllowanceComesBack`, `TestAllowanceHoldsInEveryStretch`, `TestBurstOfTheAgent`
  (also after a restart), `TestBurstWithAnOlderJournal`, `TestRemoveTakesOneOfTheBurst`, `TestSummaryReportsTheBurst`,
  `TestNoBurstInTheHelloToAnOlderHub`; `TestBurstFromHomeAssistant` with a real hub, agent and client.
* `internal/hub`: `TestNextInstallFromTheAgentsInterval`, `TestLastInstallFromHelloAndStatus`, and the bounds of the
  hello.
* `internal/policy`: the default and the bounds of `install.burst`.
