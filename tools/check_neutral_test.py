"""Tests for the site-neutral check (ADR-0099, ADR-0134, ADR-0222, ADR-0240, ADR-0249): each rule stops what it is for and lets ordinary text pass.
Run by build.sh: python3 -m unittest discover -s tools -p "check_neutral_test.py"."""
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_neutral as cn  # noqa: E402


class GenericRules(unittest.TestCase):
    def test_wsl_paths(self):
        for line in ("font = r'\\\\wsl.localhost\\Distro\\usr\\share'", "see //wsl$/Distro/home", "cd /mnt/d/x"):
            self.assertTrue(cn.generic(line), line)
        self.assertEqual(cn.generic("the agent runs under WSL as well"), [])

    def test_addresses_and_hosts(self):
        self.assertTrue(cn.generic("hub at 192.168.1.2"))
        self.assertEqual(cn.generic("hub at 192.0.2.10, https://hub.example/ and version 1.2.3.4"), [])
        self.assertTrue(cn.generic("global address 2001:db9::1"))
        self.assertEqual(cn.generic("documentation addresses 2001:db8::1 and 3fff::1"), [])

    def test_mail_addresses(self):
        for line in ("mail me: someone@private-domain.ch", "mail to x@10.0.0.5"):
            self.assertTrue(cn.generic(line), line)
        for line in ("go install golang.org/x/vuln/cmd/govulncheck@v1.1.4", "someone@example.org",
                     "Co-Authored-By: Claude <noreply@anthropic.com>", "1+acct@users.noreply.github.com",
                     "user@127.0.0.1", "systemctl stop getty@tty1.service user@1000.service",
                     "https://user@registry.npmjs.org/a/-/a-1.0.0.tgz", "address: ssh://agent@192.0.2.1"):
            self.assertEqual(cn.generic(line), [], line)

    def test_paths_of_one_machine(self):
        for line in ("stored in /home/rsmith/models", r"copy to C:\Users\rsmith\Desktop"):
            self.assertTrue(cn.generic(line), line)
        for line in ("config in /home/assistant/.storage and /home/runner/work", r"C:\Users\<user>\AppData",
                     r"D:\Users\*\AppData", "/home/someone/app/.venv", "/home/user/app/lib.so",
                     r"C:\Users\developer.name\source", r"C:\Users\first.last.EXAMPLE-DOMAIN\AppData",
                     r"%USERPROFILE% is C:\Users\%USERNAME%"):
            self.assertEqual(cn.generic(line), [], line)
        self.assertTrue(cn.generic("cd /mnt/d/x"))


class OperationsRules(unittest.TestCase):
    def test_operations_log_stops(self):
        for line in (
            "Checked in a live probe on the hub.",
            "This was seen on the canary after an update.",
            "Seen on the host with the most packages.",
            "In the pilot every reboot took longer.",
            "Source: morning report, section 3.",
            "Sources: expansion report (private).",
            "No package list should leave the home network.",
            "Wird im Pilot erprobt.",
        ):
            self.assertTrue(cn.operations(line, in_adr=False), line)

    def test_dated_observation_stops(self):
        for line in ("Every host has it since 2026-10-30.", "Am 30.10. lief der erste Agent.", "as of 2026-11-05"):
            self.assertTrue(cn.operations(line, in_adr=False), line)

    def test_ordinary_text_passes(self):
        for line in (
            "date: 2026-10-30",
            "Backfilled on 2026-10-30, decided on 2026-10-29. Source: design/architecture.md 10.4.",
            "The canary ring gets a release first (ADR-0036).",
            "A failed run on the canary stops the later rings.",
            "Since hub 0.22.0 the event names the reason.",
            'want := "checked on 2026-10-30T10:00:00Z"',
            "A live check shows the new boot ID.",
            "Pilot lights stay off.",
            "The operator looks at Home Assistant.",
        ):
            self.assertEqual(cn.operations(line, in_adr=True), [], line)

    def test_decision_makers_keep_roles_and_dates(self):
        self.assertEqual(cn.operations("decision-makers: maintainer (2026-11-01, chose the option); proposed by sam",
                                       in_adr=True), [])
        self.assertTrue(cn.operations("decision-makers: alex; on all Linux hosts since 2026-10-30", in_adr=True))
        self.assertTrue(cn.operations("decision-makers: sam; reported in the morning report", in_adr=True))
        self.assertEqual(cn.operations("decision-makers: alex; the second half of a report-only source", in_adr=True), [])
        # Outside an ADR the line is ordinary text.
        self.assertEqual(cn.operations("decision-makers: alex", in_adr=False), [])


class LicenseLine(unittest.TestCase):
    def test_copyright_may_name_the_publishing_account(self):
        terms = [(re.compile(r"(?<![A-Za-z0-9])acct(?![A-Za-z0-9])", re.IGNORECASE), "")]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "LICENSE")
            with open(path, "w", encoding="utf-8") as f:
                f.write("MIT License\n\nCopyright (c) 2026 acct\n\nacct elsewhere\n")
            hits = cn.check(path, "LICENSE", terms, "github.com/acct/vordr")
            self.assertEqual(len(hits), 1, hits)
            self.assertIn("LICENSE:5", hits[0])
            manifest = os.path.join(d, "manifest.json")
            with open(manifest, "w", encoding="utf-8") as f:
                f.write('"codeowners": ["@acct"],\n"issue_tracker": "https://github.com/acct/vordr/issues",\n')
            self.assertEqual(cn.check(manifest, "manifest.json", terms, "github.com/acct/vordr"), [])


def word(term):
    return (re.compile(r"(?<![A-Za-z0-9])" + re.escape(term) + r"(?![A-Za-z0-9])", re.IGNORECASE), "")


class SiteTerms(unittest.TestCase):
    def test_a_person_is_a_hit_also_in_decision_makers(self):
        hits = cn.check_text("---\ndecision-makers: alex\n---\n", "docs/adr/0001-x.md", [word("alex")], None)
        self.assertEqual(len(hits), 1, hits)

    def test_supported_product_is_no_hit_but_the_device_is(self):
        device = "Raspberry " + "Pi"
        terms = [word(device)]
        for line in ("apt for Debian and Raspberry Pi OS", "origin Raspberry Pi Foundation:stable",
                     "the Raspberry Pi archive is a vendor repository"):
            self.assertEqual(cn.check_text(line, "README.md", terms, None), [], line)
        self.assertEqual(len(cn.check_text("the hub runs on a " + device, "README.md", terms, None)), 1)

    def test_lists_from_files_and_directories(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = os.path.join(d, "a"), os.path.join(d, "b.txt")
            os.mkdir(a)
            with open(os.path.join(a, "people.txt"), "w", encoding="utf-8") as f:
                f.write("# people\nperson:alex # name a role\n")
            with open(b, "w", encoding="utf-8") as f:
                f.write("re:\\bhost-\\d+\\b\n")
            old = os.environ.get("VORDR_SITE_TERMS")
            try:
                os.environ["VORDR_SITE_TERMS"] = a + os.pathsep + b
                terms, reason, missing = cn.load_terms()
                self.assertEqual((reason, missing), (None, None))
                hits = cn.check_text("alex on host-7", "README.md", terms, None)
                self.assertEqual(len(hits), 2, hits)
                self.assertIn("name a role", hits[0])
                os.environ["VORDR_SITE_TERMS"] = os.path.join(d, "missing")
                self.assertEqual(cn.load_terms()[2], os.path.join(d, "missing"))
                self.assertEqual(cn.main([]), 2)
                os.environ["VORDR_SITE_TERMS"] = "none: test"
                self.assertEqual(cn.load_terms(), (None, "test", None))
            finally:
                if old is None:
                    os.environ.pop("VORDR_SITE_TERMS", None)
                else:
                    os.environ["VORDR_SITE_TERMS"] = old


NOREPLY = "users.noreply.github.com"
GOOD = f"acct <123+acct@{NOREPLY}>"


class Commits(unittest.TestCase):
    def test_no_reply_identities_pass(self):
        for person in (GOOD, "GitHub <noreply@github.com>", f"bot[bot] <4+bot[bot]@{NOREPLY}>"):
            self.assertEqual(cn.check_identities((person, person), "commit x", None, None), [], person)

    def test_own_address_is_a_hit(self):
        for person in ("Some One <dev@example.org>", "acct <acct@github.com>"):
            hits = cn.check_identities((person, GOOD), "commit x", None, None)
            self.assertEqual(len(hits), 1, hits)
            self.assertIn("author address", hits[0])

    def test_names_are_checked_except_the_publishing_account(self):
        terms = [word("acct"), word("alex")]
        mod = "github.com/acct/vordr"
        self.assertEqual(cn.check_identities((GOOD, GOOD), "commit x", terms, mod), [])
        alex = f"Alex Doe <1+acct@{NOREPLY}>"
        self.assertEqual(len(cn.check_identities((alex, GOOD), "commit x", terms, mod)), 1)

    def test_option_looking_revision_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "written-by-git")
            self.assertIsNone(cn.commit_messages(f"--output={out}"))
            self.assertFalse(os.path.exists(out))

    def test_commits_of_a_repository(self):
        # GIT_DIR or GIT_WORK_TREE would send these commits into the real repository.
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        saved = {k: os.environ.pop(k) for k in [k for k in os.environ if k.startswith("GIT_")]}
        root = cn.ROOT
        try:
            with tempfile.TemporaryDirectory() as d:
                subprocess.run(["git", "init", "-q", d], check=True, env=env)
                for who, mail in (("acct", f"1+acct@{NOREPLY}"), ("Some One", "dev@example.org")):
                    subprocess.run(["git", "-C", d, "-c", "commit.gpgsign=false", "-c", f"user.name={who}", "-c",
                                    f"user.email={mail}", "commit", "-q", "--allow-empty", "-m", "x"], check=True, env=env)
                cn.ROOT = d
                commits = cn.commit_messages("HEAD")
                self.assertEqual(len(commits), 2)
                hits = [h for name, people, _ in commits for h in cn.check_identities(people, name, None, None)]
                self.assertEqual(len(hits), 2, hits)
                self.assertIsNone(cn.commit_messages("no-such-ref..HEAD"))
        finally:
            cn.ROOT = root
            os.environ.update(saved)

    def test_someone_elses_commit_keeps_its_identity(self):
        signed = "Fix the parser\n\nSigned-off-by: Some One <DEV@private-domain.ch>\n"
        people = (CONTRIBUTOR, CONTRIBUTOR)
        self.assertEqual(cn.check_commit("commit x", people, signed, None, MODULE, own=False), [])
        # The same commit as the maintainer's: author, committer and the address in the message are hits.
        self.assertEqual(len(cn.check_commit("commit x", people, signed, None, MODULE, own=True)), 3)

    def test_someone_elses_message_is_still_checked(self):
        for message in ("Co-authored-by: Other <other@private-domain.ch>", "hub at 192.168.1.2"):
            hits = cn.check_commit("commit x", (CONTRIBUTOR, CONTRIBUTOR), message, None, MODULE, own=False)
            self.assertEqual(len(hits), 1, message)

    def test_options_after_the_range(self):
        self.assertEqual(cn.commit_options([]), (None, False))
        self.assertEqual(cn.commit_options(["--by", "acct", "--push"]), ("acct", True))
        self.assertEqual(cn.commit_options(["--push", "--by", "x"]), ("x", True))
        for args in (["--by"], ["--by", ""], ["--by", "--push"], ["--by", "a", "--by", "b"], ["--push", "--push"],
                     ["x"]):
            self.assertIsNone(cn.commit_options(args), args)


MODULE = "github.com/acct/vordr"
MAINTAINER = f"acct <1+acct@{NOREPLY}>"
CONTRIBUTOR = "Some One <dev@private-domain.ch>"
GITHUB = "GitHub <noreply@github.com>"
PRIVATE = "acct <acct@private-domain.ch>"  # the maintainer with a private address
NEW = "0" * 40  # GitHub's old head of a new ref, and the new head of a deleted one
GONE = "f" * 40  # the old head of a force-push that no ref holds: a checkout does not have it


class CommitsOfARepository(unittest.TestCase):
    """main() on a throwaway repository: whose commits they are decides whether author and committer are checked
    (ADR-0240)."""

    def setUp(self):
        # GIT_DIR or GIT_WORK_TREE would send these commits into the real repository.
        self.saved = {k: os.environ.pop(k) for k in [k for k in os.environ if k.startswith("GIT_")]}
        self.terms = os.environ.get("VORDR_SITE_TERMS")
        os.environ["VORDR_SITE_TERMS"] = "none: test"
        self.root = cn.ROOT
        self.tmp = tempfile.TemporaryDirectory()
        self.d = cn.ROOT = self.tmp.name
        self.git("init", "-q", "-b", "main")
        self.module("github.com/acct/vordr")

    def tearDown(self):
        cn.ROOT = self.root
        self.tmp.cleanup()
        os.environ.update(self.saved)
        if self.terms is None:
            os.environ.pop("VORDR_SITE_TERMS", None)
        else:
            os.environ["VORDR_SITE_TERMS"] = self.terms

    def module(self, path):
        with open(os.path.join(self.d, "go.mod"), "w", encoding="utf-8") as f:
            f.write(f"module {path}\n")

    def git(self, *args, author=MAINTAINER, committer=None):
        env = dict(os.environ)
        for role, person in (("AUTHOR", author), ("COMMITTER", committer or author)):
            m = cn.IDENTITY.match(person)
            env[f"GIT_{role}_NAME"], env[f"GIT_{role}_EMAIL"] = m.group("name"), m.group("address")
        done = subprocess.run(["git", "-C", self.d, "-c", "commit.gpgsign=false", *args], check=True, env=env,
                              capture_output=True, text=True)
        return done.stdout.strip()

    def commit(self, message="x", **people):
        self.git("commit", "-q", "--allow-empty", "-m", message, **people)
        return self.git("rev-parse", "HEAD")

    def check(self, *args):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return cn.main(["--commits", *args])

    def test_whose_commits_decides(self):
        base = self.commit()
        self.commit("Fix\n\nSigned-off-by: Some One <dev@private-domain.ch>", author=CONTRIBUTOR)
        rev = f"{base}..HEAD"
        self.assertEqual(self.check(rev, "--by", "someone-else"), 0)
        self.assertEqual(self.check(rev, "--by", "ACCT"), 1)  # the publishing account, in any case
        self.assertEqual(self.check(rev), 1)  # without --by: the maintainer's, as before a push

    def test_a_push_checks_what_it_brought_itself(self):
        base = self.commit()
        self.git("switch", "-q", "-c", "contribution")
        self.commit(author=CONTRIBUTOR)
        self.git("switch", "-q", "main")
        # A pull request merged on GitHub: the merge is on main's own line, the contribution behind it.
        self.git("merge", "-q", "--no-ff", "--no-edit", "-m", "Merge pull request #1", "contribution",
                 committer=GITHUB)
        # A squash of a pull request: GitHub commits it, the contributor is its author.
        self.commit(author=CONTRIBUTOR, committer=GITHUB)
        rev = f"{base}..HEAD"
        self.assertEqual(self.check(rev, "--by", "acct", "--push"), 0)
        self.assertEqual(self.check(rev, "--by", "acct"), 1)  # as a pull request of the maintainer: hits
        self.commit(author="acct <acct@private-domain.ch>")  # the maintainer pushes with a private address
        self.assertEqual(self.check(rev, "--by", "acct", "--push"), 1)

    def push(self, before, after, ref="refs/heads/feature", default="main", event=None):
        """main() on a push as GitHub's event file describes it (ADR-0249), pushed by the maintainer."""
        path = os.path.join(self.d, ".git", "push-event.json")
        with open(path, "w", encoding="utf-8") as f:
            f.write(event if event is not None else json.dumps(
                {"before": before, "after": after, "ref": ref, "repository": {"default_branch": default}}))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return cn.main(["--push-event", path, "--by", "acct"])

    def test_a_push_is_checked_from_its_old_head(self):
        base = self.commit()
        self.commit(author=PRIVATE)
        before = self.commit()
        after = self.commit()
        self.assertEqual(self.push(before, after), 0)  # only what this push brought
        self.assertEqual(self.push(base, after), 1)

    def test_a_new_or_rewritten_branch_is_checked_for_what_it_adds(self):
        published = self.commit(author=PRIVATE)  # on the default branch already: not what the branch brings
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.assertEqual(self.push(NEW, published, ref="refs/tags/v1"), 0)  # a new tag on it brings none
        self.git("switch", "-q", "-c", "feature")
        self.commit()
        after = self.commit()
        for before in (NEW, GONE):
            self.assertEqual(self.check(f"{before}..{after}", "--by", "acct", "--push"), 2)  # no old head to list from
            self.assertEqual(self.push(before, after), 0)
        self.git("switch", "-q", "main")  # the default branch moves on with a merged pull request
        self.git("merge", "-q", "--no-ff", "--no-edit", "-m", "Merge pull request #1", "feature", committer=GITHUB)
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.git("switch", "-q", "feature")
        after = self.commit(author=PRIVATE)
        self.assertEqual(self.push(GONE, after), 1)

    def test_a_new_or_rewritten_default_branch_is_checked_on_its_whole_line(self):
        self.commit()
        self.git("switch", "-q", "-c", "contribution")
        self.commit(author=CONTRIBUTOR)
        self.git("switch", "-q", "main")
        self.git("merge", "-q", "--no-ff", "--no-edit", "-m", "Merge pull request #1", "contribution",
                 committer=GITHUB)
        after = self.commit()
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        for before in (NEW, GONE):
            self.assertEqual(self.push(before, after, ref="refs/heads/main"), 0)  # GitHub's merge is left out
        self.git("reset", "-q", "--hard", "HEAD~2")
        self.commit(author=PRIVATE)  # an old commit of the line, published before the rewrite
        self.commit()
        after = self.commit()
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.assertEqual(self.push(GONE, after, ref="refs/heads/main"), 1)

    def test_a_deleted_ref_brings_no_commits(self):
        self.assertEqual(self.push(self.commit(), NEW), 0)

    def test_push_event_refusals(self):
        after = self.commit()
        self.assertEqual(self.push(NEW, after, event="{"), 2)  # no JSON
        self.assertEqual(self.push(NEW, after, event=json.dumps({"before": NEW, "after": after})), 2)  # fields missing
        self.assertEqual(self.push("--output=x", after), 2)  # no commit id
        self.assertEqual(self.push(NEW, GONE), 2)  # the pushed commit is not in the history
        self.assertEqual(self.push(NEW, after), 2)  # a new branch, no origin/main to compare it with
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.assertEqual(self.push(NEW, after), 0)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cn.main(["--push-event", os.path.join(self.d, "missing.json")]), 2)

    def test_refusals(self):
        base = self.commit()
        self.commit()
        rev = f"{base}..HEAD"
        self.assertEqual(self.check(rev, "--by"), 2)  # options that do not parse
        self.module("vordr")
        self.assertEqual(self.check(rev, "--by", "acct"), 2)  # no publishing account: nobody's commits told apart
        self.assertEqual(self.check(rev), 0)


if __name__ == "__main__":
    unittest.main()
