---
status: accepted
date: 2026-12-17
decision-makers: maintainer (2026-12-17, asked for room for further values and agreed to the proposal); proposed by Claude
---

# The agent reports free space and the size of watched folders

Refines [ADR-0013](0013-scope-limits.md): its non-goal "no metrics monitoring" now means that Vördr does not set out to
replace a monitoring system, not that it reports no measured value at all. Its other limits hold: no shell, no file
transfer, no configuration management. Follows the pattern of
[ADR-0216](0216-findings-are-data-compared-with-the-inventory-never-a-path-to-act-on.md) for a message of its own that
the hub takes whole or not at all.

## Context and Problem Statement

An update needs free space. The agent checks it right before an install and refuses with `precheck_disk_space`; until
then nobody learns from Vördr that a disk is filling up. What fills it is often known: the access logs of a web server
that deletes none of its own, a folder for temporary files, the dumps of an application.

Should Vördr show free space and the size of such folders? They would be its first measured values, and others may prove
useful later. How does the first step leave room for them?

Removing old files is a separate decision, because it deletes, and it needs an ADR of its own. This one only reads, but
it shapes the entries so that a later cleanup can use them.

## Decision Drivers

* Low space is known before an install fails on it.
* A value that proves useful later can be added without reopening the basic question.
* Vördr does not repeat what a monitoring system does better.
* A person who reads "over the limit" also learns whether deleting old files would help.
* The host decides what is looked at ([ADR-0006](0006-local-policy-decides.md)); no path comes from outside.
* Names of files stay on the host: they can contain names of people and customers.
* A full data disk or a large log folder on one host does not stop the security updates of the others.
* State is told as fixed codes ([ADR-0007](0007-fixed-codes-instead-of-error-texts.md)); what was not measured is
  unknown, never zero.

## Considered Options

1. Nothing: free space and folders are left to a monitoring system.
2. Free space per volume and the size of folders named in `agent.yaml`, read with each check.
3. Option 2, and in the same step CPU load, memory and disk I/O, sampled every minute or so.
4. Option 2, with the folders named in Home Assistant.

## Decision Outcome

Chosen: **option 2**.

**A first step, open for more.** Free space and folder sizes come first, because an update needs the space these folders
use up, and a reading with each check (every six hours, on "Check now" and after a run) is enough. Other values can
follow when somebody has a use for them; this ADR rules none out. A value that changes slowly, such as the wear of a
disk, fits in the same way. One that needs a short interval, such as CPU load or disk I/O, first needs a decision on how
often the agent reads it and who keeps the series.

**What `agent.yaml` says:**

```yaml
storage:
  volumes:
    - {id: data, path: /srv, low_mb: 20480}   # a further volume; low_mb is optional
    - {id: system, low_mb: 8192}              # only another threshold for a volume that is reported anyway
  folders:
    - id: web-logs
      name: Web server logs                   # as Home Assistant shows it; default: the id
      path: 'C:\inetpub\logs\LogFiles'
      files: 'u_ex*.log'                      # pattern for the file name; default: every file
      max_mb: 1024                            # above it the folder counts as too large
      older_than_days: 7                      # optional: what counts as old
```

* **Volumes without an entry:** on Windows every local fixed drive with a letter (`system` for the system drive, else
  `drive-d` and so on), on Linux `system` for `/` and `boot` for `/boot` where that is a volume of its own. Linux gets no
  full list, because a container host mounts a volume for every container. Every other volume needs an entry. One for a volume
  that is reported anyway only sets its `low_mb` and takes no path.
* **Low** is free space below `low_mb`. Without it, below 10 % of the volume or 5 GiB, whichever is less, but never less
  than the agent's own check asks for before an install (2 GiB on the Windows system drive, 100 MiB on `/boot`).
* **A folder** is read with its subfolders. Links and junctions are not followed, and no other volume mounted inside it
  is entered. A file's age is the time since its last modification.
* **The state** of a volume is `ok`, `low` or `unknown`, that of a folder one of these codes:

  | Code | Meaning |
  |---|---|
  | `ok` | at most `max_mb` |
  | `over_limit` | above it; without the old files it would not be, or no age is set |
  | `over_limit_recent` | above it even without the old files: deleting them does not help, something writes more than the limit allows for |
  | `unknown` | not measured, with the reason `missing`, `link`, `not_local`, `unreadable` or `timeout`; for a volume also `not_mounted` |

  An incomplete reading gives a lower bound. Above the limit the folder is over it and carries the reason; below it the
  state is `unknown`.
* **A path through a link** or junction is not followed either (`link`): the entry names the folder it leads to, so that
  what is measured is what the operator wrote.
* **The agent judges, the hub passes on.** The agent sends its codes with the numbers: size and free space per volume;
  per folder the size, the number of files, how much of it is old, and the date of the oldest file. No name of a file or
  subfolder is sent, only the path the operator wrote.
* **`check-config` refuses** more than 32 volumes or folders, an id used twice or outside the pattern of an app id, a path
  that is not absolute or is a drive or `/` itself, a folder that is not on a local disk or lies behind a link, more than
  6 KiB of paths, names and patterns together, and `storage` together with `target`: a proxy instance speaks for an
  appliance and not for the host it runs on. A folder that does not exist yet is named but not refused, since an
  application may create it later.
* **`/tmp` and `/var/tmp` are refused on Linux.** The service has its own (`PrivateTmp`) and would measure an empty
  folder. `systemd-tmpfiles` ages the real ones.
* **A network file system is never touched.** On Linux the agent reads the mount table first, because a server that does
  not answer would hang the read; on Windows it asks for the drive type.
* **The reading runs in the background** after the check, one at a time and for at most five minutes. Neither a check nor
  an install waits for it.
* **On the host,** `vordr-agent storage` prints the same reading at once, with the largest subfolders of each folder. It
  is how an entry is tried out, and it changes nothing.

**Protocol.** A message `readings` from the agent, only to a hub whose `status` names the feature `readings`. It has one
section per kind of value, at first `volumes` and `folders`. A further kind becomes a further section: a hub that does
not know it ignores it, so it needs neither a new message nor a new feature. The hub takes the message whole or refuses
it whole (event `readings_refused` with the field): at most 64 KiB, 64 volumes (the drive letters of Windows and 32
entries) and 32 folders, paths of at most 1,024 bytes without control characters, numbers from 0. `check-config` reads the
same bounds. The message is this small because it is part of the host view, which goes to every client, and a snapshot of
all hosts has to fit into one message. The hub keeps the last one per host and puts it into the host view; the protocol
number of `/v1/ha` stays.

**Home Assistant.** On the host's device:

| Entity | Content | Category ([ADR-0202](0202-entities-carry-a-category-by-their-role.md)) |
|---|---|---|
| `sensor.vordr_<id>_free_<volume>` | free space; attributes size and threshold | `diagnostic` |
| `sensor.vordr_<id>_folder_<folder>` | size; attributes path, limit, number of files, size and number of the old ones, oldest date, state, reason | `diagnostic` |
| `binary_sensor.vordr_<id>_storage` ("Storage") | on when a volume is low or a folder is over its limit, unknown when something could not be measured and nothing is on; attribute with each code and id | none |

Each low volume and each folder over its limit also gets a repair with its own text. The one for `over_limit_recent` says
that deleting old files does not help and what to look for instead.

**It is no "Update problem".** A problem of a canary holds back the automatic installs of all later rings and the
distribution of a new agent. A large log folder is no reason for that. Where space really keeps a canary from
installing, its run ends with `precheck_disk_space`, and that is a problem already.

Not chosen:

* **Option 1,** because the agent already asks for free space, but only when it is too late to act without haste. A site
  without a monitoring system learns it from the failed install.
* **Option 3,** not in this step: load, memory and I/O say something only as a series with a value every few seconds or
  minutes. The agent reads every six hours, and the hub keeps no series. That is a question of its own, and it stays open.
* **Option 4,** because a path from outside gives whoever controls the hub a way to ask any host what lies where, which
  ADR-0216 rules out. With a cleanup later it would be a path to delete.

### Consequences

* Good, because low space shows hours or days before an update fails on it.
* Good, because `over_limit_recent` tells a folder that only needs tidying from one that grows without end.
* Good, because free space comes without an entry, and an existing `agent.yaml` keeps working.
* Good, because the entries show what a cleanup would take before anyone decides on one.
* Good, because a further value needs a section and its entity, not a new message.
* Bad, because the line is less sharp than "no metrics": each further value has to be weighed on its own.
* Bad, because a disk that fills within hours can be full before the next check. That stays the task of a monitoring
  system.
* Bad, because a folder with very many files costs disk reads with each check. The time limit bounds it, and such a
  folder may stay `unknown`.
* Bad, because every host gets more entities, at least one per volume.
* Bad, because the hub and Home Assistant then know the paths the operator watches.
* Neutral: the size is the length of the files. Compressed or sparse files take less on the disk, and Windows may show
  the size of a file still being written late.
* Neutral: an agent before this decision refuses an `agent.yaml` with `storage`, so the agent is updated first. An older
  hub is sent nothing.

### Confirmation

* Agent (`internal/readings`, `internal/agent/readings_test.go`): tests for every code, including an incomplete reading
  on both sides of the limit; a link, a junction and a mount inside a folder are not entered; a network file system is
  not touched; no name of a file or subfolder is in the message; nothing is sent to a hub without the feature; a second
  check during a reading starts none.
* Policy (`internal/policy/storage_test.go`): each refusal of `check-config`, also what only the host can tell.
* Hub (`internal/hub/readings_test.go`): every field of the message has its bound, a message out of bounds keeps the last
  one, a section the hub does not know is ignored, the largest message `check-config` lets through fits, and a canary with
  a low volume and a folder over its limit holds back neither installs nor an agent release.
* Integration (`ha/tests/test_readings.py`): the entities and repairs appear and go with the entries, unknown is shown as
  unknown, every code of the agent has its text in each language, and the diagnostics name no folder.
* End to end (`ha/tests/test_e2e_real_hub.py`): a folder over its limit travels from a real agent through a real hub to
  the sensor and the repair.
