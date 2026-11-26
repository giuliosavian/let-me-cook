import io
import os
import platform
import socket
import tempfile
import unittest
from unittest import mock

from letmecook import cli
from tests.helpers import NOW, build_fake_home, fake_github_token, fake_runner_off, snapshot


class BlockedSocket:
    def __init__(self, *a, **kw):
        raise AssertionError("network access attempted")


def blocked(*a, **kw):
    raise AssertionError("network access attempted")


class CheckupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = build_fake_home(self.tmp.name)
        self.out = tempfile.mkdtemp(dir=self.tmp.name, prefix="out")

    def tearDown(self):
        self.tmp.cleanup()

    def run_checkup(self, extra=()):
        buf = io.StringIO()
        before = snapshot(self.home)
        with mock.patch.object(socket, "socket", BlockedSocket), \
                mock.patch.object(socket, "create_connection", blocked), \
                mock.patch.object(socket, "getaddrinfo", blocked):
            rc = cli.main(["checkup", "--home", self.home, "--out", self.out] + list(extra),
                          runner=fake_runner_off, now=NOW, stdout=buf,
                          is_command=lambda n: False)
        self.assertEqual(rc, 0)
        self.assertEqual(before, snapshot(self.home), "files changed inside the home")
        return buf.getvalue()

    def read(self, name):
        with open(os.path.join(self.out, name), encoding="utf-8") as f:
            return f.read()

    def test_full_checkup_offline_and_read_only(self):
        term = self.run_checkup()
        self.assertEqual(sorted(os.listdir(self.out)), ["letmecook-report.md", "letmecook-share.md"])
        private = self.read("letmecook-report.md")
        self.assertIn("alias dcud='docker compose up -d'", private)
        self.assertIn("zoxide", private)
        self.assertIn("organize sim", private)
        self.assertIn("ssh-keygen -p -f ~/.ssh/id_fakeplain", private)
        self.assertNotIn("id_fakelocked   #", private)  # encrypted key: no advice
        self.assertIn("Turn on FileVault", private)
        self.assertIn("Sign your commits", private)
        self.assertIn("Git alias for `git commit`", private)
        self.assertNotIn("Git alias for `git pull`", private)  # covered by a shell alias
        self.assertNotIn("Git alias for `git status`", private)  # alias st exists
        self.assertIn("GitHub token", private)
        self.assertIn("MySQL password", private)
        self.assertEqual(oct(os.stat(os.path.join(self.out, "letmecook-report.md")).st_mode & 0o777), "0o600")
        self.assertIn("(estimate)", term)
        self.assertIn("user.signingkey ~/.ssh/id_fakeplain.pub", private)
        self.assertIn("setopt EXTENDED_HISTORY", private)

    def test_secrets_never_in_any_output(self):
        term = self.run_checkup()
        tok = fake_github_token()
        everything = term + self.read("letmecook-report.md") + self.read("letmecook-share.md")
        for needle in (tok, tok[4:16], "Hunter2Fake", "FAKEKEYBODYMARKER"):
            self.assertNotIn(needle, everything)
        self.assertIn("ghp_****…" + tok[-2:], everything)

    def test_share_has_only_aggregates(self):
        self.run_checkup()
        share = self.read("letmecook-share.md")
        for needle in (self.home, "fakeuser", "docker", "secretproject", "git pull", "id_fake",
                       "installer", ".dmg", "~/", platform.node(), "Fake Person"):
            if needle:
                self.assertNotIn(needle, share)
        self.assertIn("h/month (estimate)", share)
        last = share.rstrip("\n").splitlines()[-1]
        self.assertIn("https://github.com/giuliosavian/let-me-cook", last)
        self.assertIn("Credentials found in shell history: yes (2)", share)
        self.assertIn("SSH keys without passphrase: yes (1)", share)

    def test_no_files_writes_nothing(self):
        term = self.run_checkup(["--no-files"])
        self.assertEqual(os.listdir(self.out), [])
        self.assertIn("Let me cook", term)

    def test_empty_home(self):
        empty = os.path.join(self.tmp.name, "empty")
        os.mkdir(empty)
        buf = io.StringIO()
        rc = cli.main(["checkup", "--home", empty, "--no-files", "--skip-system"], stdout=buf, now=NOW)
        self.assertEqual(rc, 0)
        self.assertIn("No readable shell history", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
