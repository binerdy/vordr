---
status: accepted
date: 2026-12-18
decision-makers: maintainer (2026-12-18, asked for a regular cleanup; accepted with the merge); proposed by Claude
---

# The hub deletes old files of a watched folder once a day where agent.yaml asks for it

Takes the step [ADR-0248](0248-old-files-of-a-watched-folder-are-deleted-by-button-where-agent-yaml-allows-it.md) left
open (its option 2): it deletes old files by button and leaves a deletion nobody asks for to a later decision. Plans
like the automatic installs of [ADR-0036](0036-automatic-install-in-rings.md): the hub plans, the agent checks.

## Context and Problem Statement

Some folders grow every day by design: an application writes one log file per service and day, and nothing deletes
them. The button of ADR-0248 frees the space once the monitoring reports a full disk; a week later it reports again,
and the fix is the same. The age that makes a file old enough to go is already in `agent.yaml`.

Should Vördr delete such a folder's old files regularly, so that the disk does not fill up first? Who starts it, when,
and what may it take?

## Decision Drivers

* Closed by default, per folder ([ADR-0006](0006-local-policy-decides.md)): a folder that may lose its old files by
  button does not lose them unasked unless its entry says so.
* No new power: a regular run takes what the button takes - the folder, pattern and age of `agent.yaml` - with the
  button's checks on the host.
* In the maintenance window, without a reason: nobody is there to give one.
* One way for runs nobody starts: as for automatic installs, the hub plans within the window the agent announces, and
  the agent checks the window itself.
* Seen like any other run: its result, its log on the host, who started it.

## Considered Options

1. The hub starts the button's run itself, once a day in the window, for each folder whose entry says
   `auto_remove: true`.
2. The agent deletes the old files itself after each reading.
3. Option 1, and a section of `hub.yaml` that must allow it as well (as `auto_install`).
4. A deletion when a folder passes its limit, also outside the window.

## Decision Outcome

Chosen: **option 1**.

* **`agent.yaml`:** a folder entry asks for it with `auto_remove`, which needs `remove_old`:

  ```yaml
  storage:
    folders:
      - id: app-logs
        path: 'D:\Logs'
        files: '*.log'
        max_mb: 4096
        older_than_days: 14
        remove_old: true                      # by button
        auto_remove: true                     # and by the hub, once a day in the install window
  ```

  `check-config` refuses `auto_remove` without `remove_old`, and without `install.window`, as it refuses
  `install.auto: hub` without one: the hub plans only inside a window, so the entry would never act. Without a window
  the button runs at any time; with one, the hub gives the button's reason outside it
  ([ADR-0109](0109-the-install-button-installs-at-once.md)).
* **The reading** marks such a folder `auto` besides `removable`, and only where it is `removable`: an agent without an
  administrator's rights clears both.
* **The hub** looks every 5 minutes, as for automatic installs. A folder is due when its host is approved, announces
  `remove`, is connected and has no open run; when its last reading marks the folder `auto` and counts old files; when
  the hub's clock lies in the install window the agent announces, in the agent's time zone; and when the hub has not
  tried that folder in the last 20 hours. It then starts `remove` with the scope `old_files:<id>` and `by: auto`, one
  folder per host at a time, and logs `auto_remove_started` with the folder and the hub's code. A host whose window the
  hub cannot read - no or an unknown time zone, a window `check-config` would refuse, an agent that announces none - is
  logged once per change as `auto_remove_unavailable` with that reason.
* **The agent** runs it as a button run (ADR-0248): the same entry, the window, one run at a time, the same result and
  log. The job does not say who started it; the agent needs not know.
* No backup first and no minimum interval, as for the button. No section of `hub.yaml`: the hub has nothing to decide
  that the host has not decided.

Not chosen:

* **Option 2,** because it would be a second way to plan runs, on every host, beside the hub's
  ([ADR-0074](0074-refuse-auto-local-until-built.md) keeps automatic installs at the hub for the same reason). The hub
  would see no run, only a smaller folder.
* **Option 3,** because there is nothing to configure at the hub: no rings, no delay. A second switch would only be a
  second place to forget.
* **Option 4,** because the button already covers a full disk outside the window, with a person's reason; a regular run
  keeps a folder below its limit if the limit fits the age.

### Consequences

* Good, because a folder that grows every day keeps about `older_than_days` of files, and a limit that fits that keeps
  the monitoring quiet.
* Good, because nothing new may go: the run is the button's, on the host's own terms.
* Bad, because nothing is deleted while the hub is down. A window on one day of the week deletes once a week, so the
  folder then holds up to `older_than_days` plus a week of files.
* Bad, because the hub keeps its attempts in memory: after a restart it may try a folder a second time in the same
  window. That run finds nothing old and ends `rejected_changed`.
* Neutral: a hub before this decision ignores `auto`, and an agent before it refuses an `agent.yaml` with
  `auto_remove`, so the agent is updated first, as for `remove_old`.

### Confirmation

* `internal/policy`: `TestAutoRemoveNeedsRemoveOld`.
* `internal/readings`: `TestFolderSaysWhatMayGo`.
* `internal/hub`: `TestTheHubRemovesOldFilesOnceADayInTheWindow`, `TestTheHubRemovesOnlyWhereTheHostAsks`.
* `internal/agent`: `TestTheHubRemovesOldFilesItself` (hub and agent over the tunnel: the run is `by: auto` and ends
  `ok`), `TestReadingsSayWhatMayGo`.
