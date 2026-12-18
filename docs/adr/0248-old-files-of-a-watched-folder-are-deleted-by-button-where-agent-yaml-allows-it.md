---
status: accepted
date: 2026-12-18
decision-makers: maintainer (2026-12-18, asked for deleting by button; accepted with the merge); proposed by Claude
---

# Old files of a watched folder are deleted by button where agent.yaml allows it

Takes the step [ADR-0237](0237-the-agent-reports-free-space-and-the-size-of-watched-folders.md) left open: it reads free
space and the size of watched folders, and shapes its entries so that a cleanup can use them. Extends the verb `remove`
of [ADR-0228](0228-unused-dotnet-packages-are-removed-by-their-own-installer.md) to files, and follows
[ADR-0216](0216-findings-are-data-compared-with-the-inventory-never-a-path-to-act-on.md): no path travels in a job.

## Context and Problem Statement

A monitoring system reports a full disk; the reading says which watched folder holds how much, and how much of it is
older than the age `agent.yaml` names. Often that is enough to know the fix: the access logs of a web server, which
deletes none of its own, or a folder of temporary files. The fix itself still needs somebody to sign in to the host.

Should Vördr delete the old files it counted? What may it take, who asks for it, and how does it stay out of everything
else on the host?

## Decision Drivers

* Only what the host names may go: a folder of `agent.yaml`, a pattern of `agent.yaml`, an age of `agent.yaml`.
* Closed by default ([ADR-0006](0006-local-policy-decides.md)), per folder: watching a folder allows nothing.
* Never a link, a junction or another volume, also not when one appears while the run goes on.
* Names of files stay on the host, as for the reading.
* Freeing space does not hold back the next security update, and an update does not hold back freeing space.
* The result says what was deleted and what stayed, as a fixed code with numbers
  ([ADR-0007](0007-fixed-codes-instead-of-error-texts.md)).

## Considered Options

1. By button: the files of a watched folder that match its pattern and are older than its age, where the folder's entry
   allows it, on Windows.
2. Option 1, and in the maintenance window by itself once the folder is over its limit.
3. Move the files aside or compress them instead of deleting them.
4. A path or a pattern in the job.
5. Leave it to the host: a scheduled task per host and folder.

## Decision Outcome

Chosen: **option 1**.

* **`agent.yaml`:** a folder entry allows it with `remove_old`, which needs `older_than_days`:

  ```yaml
  storage:
    folders:
      - id: web-logs
        path: 'C:\inetpub\logs\LogFiles'
        files: 'u_ex*.log'
        max_mb: 1024
        older_than_days: 30
        remove_old: true                      # the files older than 30 days may go, by button
  ```

  `check-config` refuses `remove_old` without `older_than_days`, and on another system than Windows.
* **What goes:** each file below the folder, with its subfolders, whose name matches `files` and whose last modification
  is older than `older_than_days` at the moment of the run. Folders stay, also empty ones: an application may expect
  them. The walk is the reading's: inside a `Root` of the folder, no link or junction followed, no other volume entered.
  A file that cannot be deleted - open, or the account may not - stays and is counted.
* **The reading** marks such a folder `removable` where the agent runs with an administrator's rights; otherwise the
  entry allows nothing on this host, and the hub offers nothing.
* **The hub** offers `remove_old_files:<id>` (capability `remove_old_files`) for each folder whose last reading is
  `removable` and counts old files, to role `operate`. It signs the verb `remove` with the scope `old_files:<id>`. The id
  is the one of `agent.yaml`; the agent looks it up there, so nothing in a job becomes a path.
* **The policy of the run:** the install window holds, with a reason a person gives outside it
  ([ADR-0087](0087-runs-outside-the-window-with-a-reason.md)), and one run at a time. The minimum interval and the burst of
  installs do not: deleting old files changes no package, and neither waits for the other. Nor is there a run journal:
  an interrupted run leaves fewer old files, nothing halfway. `install.timeout_min` bounds the run. The hub asks for
  no backup before it ([ADR-0030](0030-backup-required.md),
  [ADR-0096](0096-fresh-backup-right-before-the-install.md)): there is no state to go back to, and a full disk
  should not wait for a fresh backup of the guest.
* **The result:**

  | Code | Meaning |
  |---|---|
  | `ok` | every old file found is gone; the detail says how many and how much |
  | `rejected_changed` | nothing old there (any more), or the folder cannot be read (missing, link, not local) |
  | `rejected_not_allowed` | `agent.yaml` does not allow it for this folder |
  | `failed_verification` | old files stayed, open or not deletable for the agent; the detail counts both |
  | `timeout` | the time ran out; the detail says what was deleted by then |

* **On the host** the run's log names the deleted files, at most a thousand, then their number. The job's status and the
  hub carry numbers only.
* **Afterwards** the agent checks and reads again, so that free space and the folder's size show what the run freed.

Not chosen:

* **Option 2,** not in this step: it needs the hub, or the host, to act without anybody asking, and a decision on what
  makes that safe - a folder that grows within hours would be emptied of its old files every night. It stays open; the
  entries already say what it would take.
* **Option 3,** because what is moved stays on the same disk, and a compressed log still fills it, only later.
* **Option 4,** because whoever controls the hub could then delete anything the agent may, which ADR-0216 rules out for
  every job.
* **Option 5,** because it means signing in to every host and keeping its tasks; Vördr then only shows the result.

**Linux** keeps no such entry: `logrotate` and `systemd-tmpfiles` age logs and temporary files there, and the agent's
service may run with `ProtectSystem`. Another way to delete plugs in at the same entry.

### Consequences

* Good, because a full disk caused by old logs is fixed by one button, from the client that shows the reading.
* Good, because a run deletes only what the host's own file names, and states what stayed.
* Good, because freeing space neither waits for nor delays an update.
* Bad, because a folder over its limit with `over_limit_recent` gains little: its new files stay. The reading says so
  before anybody asks.
* Bad, because a deleted file is gone. The age is the operator's, and no client can lower it.
* Neutral: an agent before this decision refuses an `agent.yaml` with `remove_old`, so the agent is updated first. A hub
  before it ignores `removable` and offers nothing.

### Confirmation

* `internal/readings`: `TestRemoveOldTakesOnlyOldMatchingFiles`, `TestRemoveOldFollowsNoLink` (a junction on Windows),
  `TestRemoveOldStopsWithTheTime`, `TestRemoveOldCountsWhatStays`; on Windows `TestRemoveOldLeavesAnOpenFile`.
* `internal/agent`: `TestRemoveOldFiles`, `TestRemoveOldFilesResults`, `TestRemoveOldFilesRefused`,
  `TestReadingsSayWhatMayGo`.
* `internal/policy`: `TestRemoveOldNeedsAnAge`, `TestRemoveOldIsForWindows`.
* `internal/protocol`: `TestOldFilesScope`, `TestOldFilesScopeInAJob`.
* `internal/hub`: `TestTheHubOffersToRemoveOldFiles`, `TestOldFilesNeitherWaitNorBackUp`.
