---
status: accepted
date: 2026-12-22
decision-makers: maintainer (2026-12-22, accepted with the merge); proposed by Claude
---

# A runner's own service is restarted when it still runs from the version to remove

Extends [ADR-0238](0238-a-runners-older-version-is-removed-once-its-links-lead-to-a-newer-one.md), which stops no
service. Without the new key that stays so.

## Context and Problem Statement

A runner's update unpacks the new version, points the links `bin` and `externals` at it and starts the runner's listener
from there. The process of the Windows service that starts the listener is not part of that: it keeps running from
`bin.<old version>` until the service or the host restarts. Its program is then open, and the removal of the old version
is refused with `rejected_in_use`, on every host whose runner has just updated itself. The findings in `externals` of that
version stay until someone signs in and restarts the service.

May the agent restart that service for the removal, and when?

## Decision Drivers

* A job the runner works on is not cancelled.
* The agent stops only what agent.yaml names, and only what holds the version.
* A service that was stopped runs again, or the run says loudly that it does not.
* A job names nothing new: whether a restart is needed is what the agent finds.

## Considered Options

1. Restart the runner's service before the removal, with a key of its own in `agent.yaml`.
2. The same under `remove.older_runner_versions`, without a key of its own.
3. Stop the service, remove the version, then start the service.
4. End the old service process instead of restarting the service.
5. Remove the version at the next restart of the host.

## Decision Outcome

Chosen: option 1, off by default.

```yaml
remove:
  older_runner_versions: true
  restart_runner_service: true
```

* **When.** The check right before finds a program or library of the version open, and the process of the runner's own
  service runs from a folder of that version. Windows names the file a process was started from, not the link, so this
  holds after the link moved on. Anything else that has a file open is refused as before.
* **No job.** The runner works on a job while a process `Agent.Worker.exe` or `Runner.Worker.exe` runs from its folder.
  Then the removal is refused with `rejected_in_use`. The agent asks again right before the stop. A worker whose folder
  cannot be told counts as this runner's.
* **The restart.** The agent stops the service, waits up to three minutes, and starts it, up to three times. Once it has
  asked for the stop it always tries to start the service, also when the run's time is up.
* **After it** the agent looks for open programs and libraries again, then removes the version as in ADR-0238. Whatever is
  still open is `rejected_in_use`. A service that does not run again is `failed_health`. In both cases nothing was removed.
* **Without the key** the refusal says that the service holds the version and which key allows its restart.
* The key without `remove.older_runner_versions` is a configuration error.

Rejected:

* **Option 2,** because an `agent.yaml` that allows the removal today was written under the promise that no service is
  stopped.
* **Option 3,** because the runner would stay stopped for as long as the deletion takes, and an agent that ends in between
  would leave it stopped. After a restart the version is free just as well.
* **Option 4,** because the listener would lose its parent, and the service manager would treat the end as a crash.
* **Option 5,** because the findings then stay until a restart that nothing else asks for.

### Consequences

* Good, because the leftover of an update goes with one button also right after the update.
* Good, because the refusal names the cause instead of only the open file.
* Bad, because the runner takes no job for the length of the restart.
* Bad, because a job that begins between the last question and the stop is cancelled. The runner offers no way to pause
  it from the host; the time between is that of one call to the service manager.
* Bad, because another runner needs the name of its worker program besides that of its service.
* Neutral: an agent before this decision refuses an `agent.yaml` with the key, so the agent is updated first. Hub and
  clients need no change.

### Confirmation

* `internal/agent`: `TestRemoveRestartsTheRunnersServiceFirst`, `TestRemoveLeavesTheRunnersServiceAlone`,
  `TestARunnersVersionStaysWithItsService`; on Windows `TestAProcessShowsTheVersionItRunsFrom`,
  `TestAJobIsFoundByItsWorker` and `TestServiceProgram`, with real processes behind a junction. The restart of a real
  service has no test: it needs an administrator and a service to install.
* `internal/policy`: `TestRemoveRestartRunnerServiceNeedsOlderRunnerVersions`.
