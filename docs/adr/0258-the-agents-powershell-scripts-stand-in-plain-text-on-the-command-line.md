---
status: accepted
date: 2026-12-22
decision-makers: maintainer (2026-12-22, accepted with the merge); proposed by Claude
---

# The agent's PowerShell scripts stand in plain text on the command line

Touches how the scripts of [ADR-0050](0050-winget-via-powershell-module.md) are started, not what they do.

## Context and Problem Statement

The agent asks winget and Windows Update through PowerShell scripts that are part of its binary. It passed them with
`-EncodedCommand` and `-ExecutionPolicy Bypass`, so that no quoting could change them. Malware starts PowerShell the same
way, so Sigma has rules of the level high for it. With live detection
([ADR-0251](0251-the-hub-evaluates-sigma-rules-on-windows-events-the-agents-forward.md)) every check of the agent matches
them, on every host that logs new processes with their command line. A host then looks conspicuous all the time, and a
real match beside the agent's own goes unnoticed. Other products that watch processes judge alike.

How does the agent start its scripts without looking like an attack, and without a blind spot for one?

## Decision Drivers

* No rule is switched off and no process is exempt: an attacker could use either.
* Whoever watches the host can read what the agent runs.
* PowerShell gets exactly the script the agent holds, in PowerShell 7 and in Windows PowerShell 5.1.
* No script lies on the disk, where someone could change it between writing and running.

## Considered Options

1. Pass the script as it is with `-Command`, and ask for the policy `RemoteSigned` instead of `Bypass`.
2. The hub ignores matches whose parent process is the agent.
3. Write the script into the state folder and run it with `-File`.
4. Hand the script over through standard input or an environment variable, with a short command that runs it.

## Decision Outcome

Chosen: option 1.

* **The script** is the last argument, unchanged. `os/exec` quotes it as Windows programs expect it, and both
  PowerShell versions give back the same text, with quotes, backslashes, line breaks and characters beyond ASCII.
* **The policy** `RemoteSigned` is enough: the script is no file, and the module winget needs is installed on the host. A
  policy set by group policy wins over the argument, as it did before.
* **The length** falls, because the encoded form took more than twice the characters. The longest list of holds still
  fits the 32767 characters Windows allows.

Rejected:

* **Option 2,** because whoever gets code into the agent's process, or fakes its parent process, would be invisible.
* **Option 3,** because it needs a protected folder also where the agent does not run as the service, and a script on
  the disk is one more thing to protect.
* **Option 4,** because the command line would again hide what runs, only in another way.

### Consequences

* Good, because the agent's checks and installs match none of the rules for encoded commands or a lifted policy.
* Good, because the event log says in plain text what the agent ran.
* Bad, because a module that was copied to the host with the mark of a download, and that is not trusted there, no longer
  loads. `install-service` installs it from the gallery, without that mark.
* Neutral: hub and `agent.yaml` need no change; an older agent keeps matching until it is updated.

### Confirmation

* `internal/source/winget`: `TestTheScriptIsReadableOnTheCommandLine`; `TestPowerShellGetsTheScriptUnchanged` runs both
  PowerShell versions where they are installed; `TestTheListScriptFitsTheCommandLine`.
