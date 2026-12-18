#!/usr/bin/env python3
r"""Keeps the repository site-neutral (ADR-0099, ADR-0222, ADR-0240): nothing in it may point at the people or the
infrastructure of whoever runs it.

    python3 tools/check_neutral.py                 every tracked or new (not ignored) file of the repository
    python3 tools/check_neutral.py --text FILE...  any text, e.g. a commit message or a PR description
    python3 tools/check_neutral.py --commits REV [--by ACCOUNT] [--push]
                                                   all commits in REV (e.g. a pull request's base..head)
    python3 tools/check_neutral.py --push-event FILE [--by ACCOUNT]
                                                   the commits a push brought, from GitHub's push event FILE

A commit is checked by its message; the maintainer's also by its author and committer (ADR-0222, ADR-0240): their
addresses must be GitHub no-reply addresses (<id>+<account>@users.noreply.github.com, a bot's, or GitHub's own for
merges), their names hold no site term. --by names the GitHub account that brought the commits (the author of the pull
request, the account that pushed): they are the maintainer's when it is the publishing account, and all are without
--by. Someone else's commits keep the identity their author chose, also where the message repeats its address
(Signed-off-by:). --push takes REV as what a push brought: the branch's own line (git log --first-parent) without the
commits GitHub committed itself (merge, squash or rebase of a pull request, an edit on the web); a merged pull
request's commits were checked in it, under its author. --push-event takes the push from GitHub's event file (before,
after, ref, repository.default_branch) and checks it as --push does, from its old head (ADR-0249). A branch that is
new, or that a force-push rewrote, has no old head in the history: its commits are those it adds to the default branch
(origin/<default>..<after>), the ones its pull request brings; the default branch itself is then checked on its
whole line.

Two kinds of rules:
- Generic rules, here in the code: private and carrier-grade NAT addresses and global IPv6 addresses (examples use
  192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32 or 3fff::/20), host names in URLs and server_name that
  are neither placeholders (*.example, *.invalid, *.test, example.org) nor a public site in PUBLIC, e-mail addresses
  other than GitHub's and placeholders (a version pin such as name@v1.2.3, a systemd unit such as getty@tty1.service
  and the user part of a URL are no address), WSL paths (/mnt/<drive>/, \\wsl.localhost\, \\wsl$\), and home folders
  and Windows user profiles of a real user (a placeholder user such as <user>, *, someone or one with "example"
  passes).
  Since ADR-0134 also the wording of an operations log: observations of runs ("live probe", "seen on the host", "on
  the canary", "in the pilot"), dated observations ("since 2026-10-30", "am 30.10."), private sources ("morning
  report", "night order", "(private)"), the operator's home ("home network", "in the house"), and operations facts in
  the "decision-makers:" line of an ADR. ADR front matter dates, "Backfilled on … decided on …" lines and data in
  quotes (fixture timestamps) stay allowed.
- Site terms: host names, people, domains, devices, paths outside the repository. They are the site's own and stay
  outside the repository, because a list in here would give them away, and hashes of short names are found again by
  trying a list of candidates. Every *.txt file in $VORDR_SITE_TERMS (files or directories, separated by the
  platform's path separator); else every *.txt in ~/.config/neutral/ and ~/.config/vordr/site-terms.txt, as far as
  they exist. One term per line, matched as a whole word without regard to case; "re:<regex>" for a regular
  expression; "person:<name>" for a person (no exception anywhere since ADR-0222: decisions name a role such as
  "maintainer"). A line starting with "#" is a comment; " # " after a term starts its hint, which a hit prints, so the
  list can say what to do when a term is found (for example: remove the term once a driver for this product is
  built). Without a list the check refuses (exit 2) and says how to go on: create a list (it may be empty), or set
  VORDR_SITE_TERMS="none: <reason>" to run the generic rules only; the reason is printed with every run.

Not matched: the module path from go.mod (the publishing location), its account as "@account" (code owner), as the
whole name of a commit's author or committer and in the copyright line of LICENSE; the names of supported products in
SUPPORTED_PRODUCTS. Site terms only, no generic rules, for this file and its tests (their rules and cases name what they
look for) and for internal/osv/testdata (public OSV records kept verbatim, with their reference links). Exit 0 clean,
1 hits (file:line and what matched), 2 no site list, git cannot read the checkout or the commits, a push event that
does not say what was pushed, or --by without a publishing account.
"""
import glob
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SELF = os.path.abspath(__file__)
SELF_TEST = os.path.join(os.path.dirname(SELF), "check_neutral_test.py")  # its cases are what the rules look for

# Public sites the repository may link to; a host matches itself and its subdomains.
PUBLIC = (
    "adr.github.io", "anthropic.com", "cisa.gov", "claude.com", "debian.org", "empiricalsecurity.com", "first.org",
    "github.com", "github.io", "go.dev", "golang.org", "googleapis.com", "home-assistant.io", "it-connect.tech",
    "microsoft.com", "netgate.com", "npmjs.org", "osv.dev", "proxmox.com", "pypi.org", "python.org", "semver.org",
    "synology.com", "ubuntu.com", "w3.org",
)
PLACEHOLDER_SUFFIXES = (".example", ".invalid", ".test", ".localhost", "example.org", "example.com", "example.net")
SITE_NETS_V4 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")]
# IPv6 by prefix: unique local fc00::/7, link-local fe80::/10, global 2000::/3 except the documentation prefixes
# 2001:db8::/32 and 3fff::/20 (RFC 9637).
SITE_V6 = re.compile(
    r"^(?:f[cd][0-9a-f]{0,2}|fe[89ab][0-9a-f]?|(?!2001:0?db8:|3fff:0?[0-9a-f]{0,2}:)[23][0-9a-f]{3}):", re.IGNORECASE)

IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
IPV6 = re.compile(r"(?<![\w:.])[0-9a-fA-F]{1,4}:[0-9a-fA-F]{0,4}:[0-9a-fA-F:]*(?:/\d{1,3})?(?![\w:])")
URL_HOST = re.compile(r"\b(?:https?|wss?|ssh|mqtts?|tcp|ssl)://(?:[^@/\s\"'`<>]+@)?([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
SERVER_NAME = re.compile(r"\bserver_name:\s*[\"']?([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
EMAIL_ALLOWED = ("users.noreply.github.com", "noreply.github.com", "github.com", "anthropic.com", *PLACEHOLDER_SUFFIXES)
VERSION_PIN = re.compile(r"v?\d+(?:\.\d+)+")  # go install tool@v1.9.0, module@v0.31.0: a version, not a mail domain
# Paths of one machine: WSL mounts and shares, and home folders and Windows user profiles of a real user. Vördr finds
# packages in user profiles, so tests and documents name such paths with a placeholder user: <user>, *, %USERNAME%,
# $USER, a generic word (PLACEHOLDER_USERS, also as the first part of "developer.name") or anything with "example".
# /home/assistant is Home Assistant's, /home/runner the GitHub runner's.
WSL_PATHS = re.compile(r"/mnt/[a-z]/|[\\/]{2}wsl(?:\.localhost|\$)[\\/]", re.IGNORECASE)
PROFILE = re.compile(r"(?:\b[A-Za-z]:\\+Users\\+|(?<![\w.])/home/)([^\\/\s\"'`]+)")
PLACEHOLDER_USERS = (
    "user", "username", "someone", "somebody", "developer", "alice", "bob", "test", "assistant", "runner")
# Not mail: a systemd unit instance (getty@tty1.service) names a unit, not an address.
UNIT_SUFFIXES = (".service", ".socket", ".timer", ".target", ".mount", ".path", ".slice", ".scope", ".device", ".swap")

# Products named as a supported implementation, never as "our device" (ADR-0099): the distribution, its vendor's apt
# origin and its archive. A site list may name the device class (e.g. for one installation's own hardware).
SUPPORTED_PRODUCTS = re.compile(r"\bRaspberry Pi (?:OS|Foundation|archive)\b", re.IGNORECASE)

# ADR-0134: wording that turns a design text into the log of one installation.
OPERATIONS = re.compile(
    r"\blive[- ]probe\b|\bseen (?:on|at) (?:the|a|one) (?:host|canary|pc|pi|server|nas|firewall)\b"
    r"|\breal hosts?\b|\bfirst real\b|\bin the pilot\b|\bpilot (?:host|report|run)\b|\bmorning report\b"
    r"|\bnight order\b|\boperations reports?\b|\(private\)|\bhome network\b|\bin the house\b|\bat home\b(?!\s+assistant)"
    r"|\bim Pilot\b|\bMorgenbericht\b|\bim Haus\b|\bzu Hause\b|\bdaheim\b",
    re.IGNORECASE)
DATED = re.compile(r"\b(?:on|since|until|as of)\s+20\d\d-[01]\d-[0-3]\d\b|\b(?:am|seit|bis|vom)\s+[0-3]?\d\.[01]?\d\.",
                   re.IGNORECASE)
DATE_ALLOWED = re.compile(r"^(?:date|decision-makers):|Backfilled on|decided on", re.IGNORECASE)
QUOTED = re.compile(r"\"[^\"]*\"|`[^`]*`")
# In an ADR's "decision-makers:" line: who decided and when, not how it was rolled out.
AUTHORSHIP_FACTS = re.compile(r"\b(?:hosts?|since|rolled|rollout|live|night|morning|report(?:ed)?)\b(?!-)",
                              re.IGNORECASE)  # (?!-): design terms such as "report-only" stay


def operations(line, in_adr):
    """What the operations-log rules (ADR-0134) find in one line."""
    found = []
    if in_adr and line.startswith("decision-makers:"):
        m = AUTHORSHIP_FACTS.search(QUOTED.sub("", line))  # a quoted principle is no operations fact
        if m:
            found.append(f"operations fact {m.group()!r} in decision-makers (keep roles and the decision date)")
        return found
    plain = QUOTED.sub("", line)
    m = OPERATIONS.search(plain)
    if m:
        found.append(f"operations log {m.group()!r} (state the design or the check, not what happened at one site)")
    if not DATE_ALLOWED.search(line):
        m = DATED.search(plain)
        if m:
            found.append(f"dated observation {m.group()!r} (drop the date of a run; a release version may stay)")
    return found


def _loopback_or_address(domain):
    """'loopback' for 127.0.0.0/8, 'address' for any other IPv4 literal, '' for a name or version."""
    if not re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", domain) or any(int(p) > 255 for p in domain.split(".")):
        return ""
    return "loopback" if ipaddress.ip_address(domain).is_loopback else "address"


def generic(line):
    """What the generic rules find in one line."""
    found = []
    for m in IPV4.finditer(line):
        parts = m.group().split(".")
        if any(len(p) > 1 and p[0] == "0" or int(p) > 255 for p in parts):
            continue  # leading zeros or parts above 255: a version string, no address
        if any(ipaddress.ip_address(m.group()) in n for n in SITE_NETS_V4):
            found.append(f"site address {m.group()}")
    for m in IPV6.finditer(line):
        if m.group().count(":") >= 2 and SITE_V6.match(m.group()):
            found.append(f"address {m.group()}")
    for rx in (URL_HOST, SERVER_NAME):
        for m in rx.finditer(line):
            host = m.group(1).lower().rstrip(".")
            if re.fullmatch(r"[\d.]+", host):
                continue  # an IPv4 literal: the address rule decides
            if host.endswith(PLACEHOLDER_SUFFIXES) or any(host == p or host.endswith("." + p) for p in PUBLIC):
                continue
            found.append(f"host name {host} (use a placeholder like host-a.example.org, or add a public site to PUBLIC)")
    for m in EMAIL.finditer(line):
        domain = m.group(1).lower()
        if _loopback_or_address(domain) or line[max(m.start() - 3, 0):m.start()] == "://":
            continue  # user@<IPv4>: the address rule decides; scheme://user@host: URL user info, the host rule decides
        if VERSION_PIN.fullmatch(domain) or domain.endswith(EMAIL_ALLOWED + UNIT_SUFFIXES):
            continue
        found.append(f"e-mail address {m.group()} (use a placeholder such as someone@example.org)")
    m = WSL_PATHS.search(line)
    if m:
        found.append(f"path outside the repository {m.group()!r}")
    for m in PROFILE.finditer(line):
        user = m.group(1).lower()
        if user[0] in "<*%$" or "example" in user or user.startswith(PLACEHOLDER_USERS):
            continue
        found.append(f"path of a real user {m.group()!r} (use a placeholder user such as <user> or someone)")
    return found


def term_sources():
    """The list files to read and how they were chosen: (files, reason for generic rules only, missing place)."""
    setting = os.environ.get("VORDR_SITE_TERMS", "")
    if setting.lower().startswith("none:") and setting[5:].strip():
        return [], setting[5:].strip(), None
    places = [p for p in setting.split(os.pathsep) if p.strip()] if setting else [
        "~/.config/neutral", "~/.config/vordr/site-terms.txt"]
    files = []
    for place in (os.path.expanduser(p.strip()) for p in places):
        if os.path.isdir(place):
            files += sorted(glob.glob(os.path.join(place, "*.txt")))
        elif os.path.isfile(place):
            files.append(place)
    if not files:
        return [], None, os.pathsep.join(os.path.expanduser(p) for p in places)
    return files, None, None


def load_terms():
    """Site terms as (pattern, hint), the reason why the generic rules alone run, and where no list was found."""
    files, why_generic_only, missing = term_sources()
    if why_generic_only or missing:
        return None, why_generic_only, missing
    terms = []
    for path in files:
        with open(path, encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                t, _, hint = line.partition(" # ")
                t, hint = t.strip(), hint.strip()
                if t.startswith("person:"):
                    t = t[len("person:"):].strip()  # people: no exception anywhere (ADR-0222)
                if t.startswith("re:"):
                    terms.append((re.compile(t[3:], re.IGNORECASE), hint))
                elif t:
                    terms.append((re.compile(r"(?<![A-Za-z0-9])" + re.escape(t) + r"(?![A-Za-z0-9])", re.IGNORECASE),
                                  hint))
    return terms, None, None


def module_path():
    with open(os.path.join(ROOT, "go.mod"), encoding="utf-8") as f:
        for line in f:
            if line.startswith("module "):
                return line.split()[1]
    return None


def publishing_account(modpath):
    return modpath.split("/")[1] if modpath and modpath.count("/") >= 2 else None


def repo_files():
    """Tracked and new, not ignored files when git knows the tree (dist/ and other output stay out); else every file
    outside .git and dist. None when git knows the tree but cannot list it."""
    git = shutil.which("git")
    if git and subprocess.run([git, "-C", ROOT, "rev-parse", "--is-inside-work-tree"], capture_output=True).returncode == 0:
        done = subprocess.run([git, "-C", ROOT, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                              capture_output=True)
        if done.returncode != 0:
            return None
        names = [p for p in done.stdout.decode("utf-8").split("\0") if p]
    else:
        names = []
        for d, subdirs, files in os.walk(ROOT):
            subdirs[:] = [s for s in subdirs if s not in (".git", "dist")]
            names += [os.path.relpath(os.path.join(d, f), ROOT) for f in files]
    return sorted(p for p in names if os.path.isfile(os.path.join(ROOT, p)))


def check_text(text, rel, terms, modpath, own=False):
    in_adr = rel.replace("\\", "/").startswith("docs/adr/")
    # An ADR with "scope: site" is a decision about one installation; it is published only as a stub (ADR-0133), so
    # the operations-log rules do not apply to it. Site terms and the generic rules still do.
    site_adr = in_adr and re.match(r"^---\n(?:.*\n)*?scope:\s*site\s*\n(?:.*\n)*?---\n", text) is not None
    account = publishing_account(modpath)
    hits = []
    for no, line in enumerate(text.splitlines(), 1):
        found = [] if own else generic(line) + ([] if site_adr else operations(line, in_adr))
        plain = line.replace(modpath, "") if modpath else line
        if account:
            plain = plain.replace("@" + account, "")  # as code owner or mention (ADR-0136)
            if rel == "LICENSE" and line.startswith("Copyright"):
                plain = plain.replace(account, "")  # as copyright holder (ADR-0135)
        plain = SUPPORTED_PRODUCTS.sub("", plain)
        for pattern, hint in terms or []:
            m = pattern.search(plain)
            if m:
                found.append(f"site term {m.group()!r}" + (f": {hint}" if hint else ""))
        hits += [f"{rel}:{no}: {what}" for what in found]
    return hits


def check(path, rel, terms, modpath):
    with open(path, "rb") as f:
        raw = f.read()
    if b"\0" in raw[:8192]:
        return []  # binary
    own = os.path.abspath(path) in (SELF, SELF_TEST) or rel.replace("\\", "/").startswith("internal/osv/testdata/")
    return check_text(raw.decode("utf-8", errors="replace"), rel, terms, modpath, own)


def commit_messages(rev, first_parent=False):
    """The commits in rev as (name, (author, committer) as "Name <address>", message), or None when git cannot list
    them. first_parent: only the branch's own line, not what its merges brought."""
    if not rev or rev.startswith("-"):
        return None  # an option-looking revision would reach git log as an option (e.g. --output=<file>)
    line = ["--first-parent"] if first_parent else []
    done = subprocess.run(
        [shutil.which("git"), "-C", ROOT, "log", *line, "--format=%h%x00%an <%ae>%x00%cn <%ce>%x00%B%x01", rev, "--"],
        capture_output=True, text=True, encoding="utf-8")
    if done.returncode != 0:
        return None
    commits = []
    for entry in (e.strip("\n") for e in done.stdout.split("\x01") if e.strip()):
        short, author, committer, message = entry.split("\0", 3)
        commits.append((f"commit {short}", (author, committer), message))
    return commits


# A push as GitHub describes it (ADR-0249): the ref it moved, its old and new head, and the repository's default branch.
# A branch that is new, or that a force-push rewrote, has no old head in the history (GitHub names none, or one that no
# ref holds any more and a checkout does not fetch). Its commits are then those it adds to the default branch: the ones
# its pull request brings. The default branch itself has nothing to be compared with; its whole line is checked.
COMMIT_ID = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")


def git_out(*args):
    """git's output for args, or None when git exits with another code than 0."""
    done = subprocess.run([shutil.which("git"), "-C", ROOT, *args], capture_output=True, text=True, encoding="utf-8")
    return done.stdout.strip() if done.returncode == 0 else None


def push_revision(path):
    """(rev, why) for the commits a push brought, read from GitHub's push event at path: rev is the revision for git
    log, "" when the push brought no commit (a deleted ref), None when it cannot be told (why says what is missing)."""
    if not os.path.isfile(path):
        return None, f"no push event at {path!r}"
    with open(path, encoding="utf-8") as f:
        try:
            event = json.load(f)
        except ValueError:  # GitHub writes the file; whether it parses shows only by reading it
            return None, f"the push event {path!r} is no JSON"
    event = event if isinstance(event, dict) else {}
    repository = event.get("repository") if isinstance(event.get("repository"), dict) else {}
    before, after, ref, default = (event.get("before"), event.get("after"), event.get("ref"),
                                   repository.get("default_branch"))
    if not (all(isinstance(v, str) and COMMIT_ID.match(v) for v in (before, after))
            and isinstance(ref, str) and ref.startswith("refs/") and isinstance(default, str) and default):
        return None, f"the push event {path!r} does not name before, after, ref and repository.default_branch"
    if not after.strip("0"):
        return "", f"{ref} was deleted"
    if git_out("cat-file", "-e", f"{after}^{{commit}}") is None:
        return None, f"the pushed commit {after} is not in the history (check out with fetch-depth: 0)"
    if before.strip("0") and git_out("cat-file", "-e", f"{before}^{{commit}}") is not None:
        return f"{before}..{after}", "from its old head"
    if ref == f"refs/heads/{default}":
        return after, f"{default} is new or was rewritten: its whole line"
    tracking = f"refs/remotes/origin/{default}"
    if git_out("rev-parse", "--verify", "--quiet", f"{tracking}^{{commit}}") is None:
        return None, (f"{ref} is new or was rewritten, and {tracking} is not in the history to compare it with"
                      " (check out with fetch-depth: 0)")
    return f"{tracking}..{after}", f"{ref} is new or was rewritten: what it adds to {default}"


# A published commit names its author and committer. Only GitHub's no-reply addresses keep the maintainer's own
# address (work, private domain) out of the history: the account's no-reply address, a bot's, and GitHub's own for
# merges. Someone else's commits keep the identity their author chose (ADR-0240).
IDENTITY = re.compile(r"^(?P<name>.*) <(?P<address>[^<>]*)>$")
GITHUB_NOREPLY = "noreply@github.com"  # GitHub as the committer of a merge, squash, rebase or edit on the web


def address_of(person):
    m = IDENTITY.match(person)
    return m.group("address").lower() if m else ""


def check_identities(people, name, terms, modpath):
    """Author and committer of one commit: the address must be a GitHub no-reply one, the name holds no site term.
    The publishing account as the whole name is no hit: it is the one that publishes."""
    account = (publishing_account(modpath) or "").lower()
    hits = []
    for role, person in zip(("author", "committer"), people, strict=True):
        m = IDENTITY.match(person)
        address = address_of(person)
        if not (address.endswith("@users.noreply.github.com") or address == GITHUB_NOREPLY):
            hits.append(f"{name}: {role} address {address!r} is no GitHub no-reply address (set user.email to the"
                        " account's <id>+<account>@users.noreply.github.com and rewrite the commit before it is pushed)")
        shown = m.group("name") if m else person
        if not (account and shown.strip().lower() == account):
            hits += check_text(shown, f"{name} {role}", terms, modpath)
    return hits


def check_commit(name, people, message, terms, modpath, own):
    """One commit. The message is always checked; author and committer only when the commit is the maintainer's own
    (ADR-0240). Someone else's commit keeps the identity its author chose, also where the message repeats its address
    (Signed-off-by:, Co-authored-by:); any other address in the message is still a hit."""
    if own:
        return check_identities(people, name, terms, modpath) + check_text(message, name, terms, modpath)
    for address in {address_of(p) for p in people} - {""}:
        message = re.sub(re.escape(address), "", message, flags=re.IGNORECASE)
    return check_text(message, name, terms, modpath)


def commit_options(args):
    """(by, push) from the options after --commits REV, or None when they do not parse. An empty account is refused:
    it would make the maintainer's commits someone else's."""
    by, push = None, False
    while args:
        if args[0] == "--by" and by is None and len(args) >= 2 and args[1] and not args[1].startswith("-"):
            by, args = args[1], args[2:]
        elif args[0] == "--push" and not push:
            push, args = True, args[1:]
        else:
            return None
    return by, push


def main(argv):
    terms, why_generic_only, missing = load_terms()
    if missing:
        sys.stderr.write(
            f"check_neutral: no site term list at {missing}.\n"
            "  Next step: write the site's own host names, domains, people and paths into a .txt file there, one per\n"
            "  line (an empty file is fine), or set VORDR_SITE_TERMS to files or directories, or to \"none: <reason>\"\n"
            "  for the generic rules only.\n")
        return 2
    modpath = module_path()
    if argv[:1] == ["--text"]:
        files = [(p, p) for p in argv[1:]]
        hits = [h for p, r in files for h in check(p, r, terms, modpath)]
        what = f"{len(files)} files"
    elif (argv[:1] in (["--commits"], ["--push-event"]) and len(argv) >= 2
          and (options := commit_options(argv[2:])) is not None):
        by, push = options
        account = publishing_account(modpath)
        if by is not None and not account:
            print("check_neutral: --by needs the publishing account, <account> in the module path"
                  " github.com/<account>/... of go.mod; without it no commit can be told to be the maintainer's",
                  file=sys.stderr)
            return 2
        rev = argv[1]
        if argv[0] == "--push-event":  # what the push brought, on the branch's own line (ADR-0249)
            rev, why = push_revision(argv[1])
            if rev is None:
                print(f"check_neutral: {why}", file=sys.stderr)
                return 2
            print(f"check_neutral: the push brought {rev or 'no commits'} ({why})")
            push = True
        commits = [] if rev == "" and argv[0] == "--push-event" else commit_messages(rev, first_parent=push)
        if commits is None:
            print(f"check_neutral: git cannot list the commits {rev!r}; name a revision range", file=sys.stderr)
            return 2
        if push:  # GitHub's own commits: a merged pull request (checked in it, under its author) or an edit on the web
            commits = [c for c in commits if address_of(c[1][1]) != GITHUB_NOREPLY]
        own = by is None or by.lower() == account.lower()
        hits = [h for name, people, text in commits
                for h in check_commit(name, people, text, terms, modpath, own)]
        what = f"{len(commits)} commits" + ("" if own else f" of {by} (author and committer are theirs, ADR-0240)")
    elif not argv:
        names = repo_files()
        if names is None:
            print(f"check_neutral: git cannot list the files of {ROOT}; name the files with --text", file=sys.stderr)
            return 2
        hits = [h for r in names for h in check(os.path.join(ROOT, r), r, terms, modpath)]
        what = f"{len(names)} files"
    else:
        print(__doc__, file=sys.stderr)
        return 2
    if why_generic_only:
        print(f"check_neutral: generic rules only, no site terms: {why_generic_only}")
    if hits:
        print("check_neutral: the repository must stay site-neutral (ADR-0099, ADR-0222):", file=sys.stderr)
        print("\n".join("  " + h for h in hits), file=sys.stderr)
        return 1
    print(f"check_neutral: {what} clean")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
