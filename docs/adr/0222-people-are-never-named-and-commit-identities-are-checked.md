---
status: accepted
date: 2026-12-09
decision-makers: maintainer (2026-12-09, asked to bring the check in line with the rule for every public repository; kept the published history as it is; accepted with the merge); proposed by Claude
---

# People are never named, and the identities of commits are checked

## Context and Problem Statement

ADR-0099 keeps the repository site-neutral with `tools/check_neutral.py`. Four gaps remain:

* A term marked `person:` may stand in the `decision-makers:` line of an ADR. Every ADR names a person there, so the
  public repository names one in more than two hundred places.
* The check reads one list. A site keeps more than one: people and devices of the household next to the host names
  and domains of its network, shared with its other repositories.
* The generic rules know no e-mail addresses and no home folders or Windows user profiles of a real user.
* A commit carries the name and address of its author and committer. A machine or tool whose git configuration holds
  a work or private address publishes both, whatever the message says. Nothing checks this, neither locally nor on
  GitHub, where pull requests arrive.

## Decision Drivers

* Nothing in the repository, its commits or its pull request texts may identify people or allow conclusions about
  the site that runs it.
* The check belongs in the tool, not in a rule the author has to remember.
* What GitHub can check without the private list, it checks.

## Considered Options

* Keep ADR-0099 as it is and rely on careful work.
* Close the gaps in `tools/check_neutral.py` and run the commit check on GitHub.

## Decision Outcome

Chosen option: "Close the gaps", because each of them already let information through.

This changes ADR-0099 in one point, the exception for people; the rest of ADR-0099 and ADR-0134 stays.

* **People are named nowhere.** A term marked `person:` has no exception, also not in `decision-makers:`. Decisions
  name a role, "maintainer". The existing ADRs are changed in that line only, as an editorial correction (ADR-0099:
  site details in an accepted ADR may be redacted in place).
* **Several lists.** `VORDR_SITE_TERMS` names files or directories (every `*.txt`), separated by the platform's path
  separator. Without it the check reads every `*.txt` in `~/.config/neutral/` and `~/.config/vordr/site-terms.txt`,
  as far as they exist. Without any list it still refuses and says how to go on.
* **More generic rules.**
  * E-mail addresses other than GitHub's, Anthropic's (commit trailers) and placeholders. A version pin
    (`tool@v1.9.0`), a systemd unit (`getty@tty1.service`), the user part of a URL and `user@<address>` (the address
    rule decides) are no e-mail addresses.
  * Home folders and Windows user profiles of a real user. Vördr finds packages in user profiles, so tests and
    documents name such paths: a placeholder user (`<user>`, `*`, `%USERNAME%`, a generic name such as `someone`, or
    one with "example") passes.
  * The documentation prefix `3fff::/20` (RFC 9637) next to `2001:db8::/32`.
* **Supported products.** "Raspberry Pi OS", its apt origin "Raspberry Pi Foundation" and the "Raspberry Pi archive"
  name a supported implementation and are no site term, even when a site's list names the device class.
* **Commits.** `--commits <range>` checks the message and the author and committer of every commit. Their addresses
  must be GitHub no-reply addresses (`<id>+<account>@users.noreply.github.com`, a bot's, or GitHub's own for merges).
  Their names hold no site term; the publishing account as the whole name passes. The GitHub checks run it for the
  commits of every pull request and push, with the full history.
* **Published history.** Commits already published stay as they are; the maintainer decided against rewriting the
  public history.

### Consequences

* Good, because a commit with a personal address fails the GitHub checks before it is merged, whichever machine made
  it.
* Good, because one run covers every list a site keeps.
* Bad, because two hundred ADRs change in one line, and contributors without a no-reply address have to change
  `user.email` and rewrite their commits.
* Bad, because the placeholder names for users are a heuristic: a real user named like a placeholder passes.
* Neutral, because the published history keeps what it says.

### Confirmation

`tools/check_neutral_test.py` (run by `build.sh`) covers people in `decision-makers:`, lists from files and
directories, the new generic rules with their placeholders, the supported products, accepted and rejected commit
identities, the publishing-account exception, a refused option-looking revision and a throwaway git repository. The
GitHub checks run `tools/check_neutral.py --commits` for every pull request and push.
