import os
import tempfile
import unittest

from letmecook import files, gitssh, system
from tests.helpers import DAY, NOW, openssh_key, pem_key, write


class DownloadsTests(unittest.TestCase):
    def test_counts_and_advice(self):
        with tempfile.TemporaryDirectory() as d:
            for i in range(6):
                p = os.path.join(d, "a%d.dmg" % i)
                write(p, "x" * 10)
                os.utime(p, (NOW - 40 * DAY,) * 2)
            write(os.path.join(d, "new.txt"), "x")
            os.utime(os.path.join(d, "new.txt"), (NOW,) * 2)
            write(os.path.join(d, ".DS_Store"), "x")
            os.mkdir(os.path.join(d, "folder"))
            info = files.scan_downloads(d, NOW)
            self.assertEqual((info["files"], info["dirs"], info["old30"], info["old90"]), (7, 1, 6, 0))
            self.assertEqual(info["installers_old"], 6)
            self.assertEqual(info["size"], 61)
            adv = files.downloads_advice(info, 5)
            self.assertEqual(len(adv), 1)
            self.assertIn("organize sim", " ".join(adv[0].apply))
            self.assertEqual(files.downloads_advice(info, 10), [])

    def test_missing_folder_is_unknown(self):
        self.assertEqual(files.scan_downloads("/nonexistent/letmecook", NOW)["status"], "unknown")


class SSHTests(unittest.TestCase):
    def test_key_status(self):
        with tempfile.TemporaryDirectory() as d:
            cases = {
                "a": (openssh_key(b"none"), "unencrypted"),
                "b": (openssh_key(b"aes256-ctr"), "encrypted"),
                "c": (pem_key(False), "unencrypted"),
                "d": (pem_key(True), "encrypted"),
                "e": ("-----BEGIN ENCRYPTED PRIVATE KEY-----\nMII\n", "encrypted"),
                "f": ("not a key\n", None),
            }
            for name, (content, want) in cases.items():
                write(os.path.join(d, name), content)
                self.assertEqual(gitssh.key_status(os.path.join(d, name)), want, name)
            write(os.path.join(d, "a.pub"), "ssh-ed25519 AAAA")
            keys = gitssh.scan_ssh(d)
            self.assertEqual(sorted(k["name"] for k in keys), ["a", "b", "c", "d", "e"])
            adv = gitssh.ssh_advice(keys)
            self.assertEqual(len(adv), 2)
            self.assertIn("ssh-keygen -p -f ~/.ssh/a", adv[0].apply[0])

    def test_missing_dir(self):
        self.assertIsNone(gitssh.scan_ssh("/nonexistent/letmecook"))


class GitTests(unittest.TestCase):
    def test_parse_gitconfig(self):
        cfg = gitssh.parse_gitconfig(
            '[alias]\n  co = checkout\n[commit]\n  gpgSign = true ; c\n[includeIf "gitdir:~/w/"]\n  path = x\n')
        self.assertEqual(cfg["alias.co"], "checkout")
        self.assertEqual(cfg["commit.gpgsign"], "true")
        self.assertEqual(cfg["includeif.gitdir:~/w/.path"], "x")

    def test_signing_advice(self):
        adv, info = gitssh.analyze_git({"commit.gpgsign": "true"}, [], set(), 5)
        self.assertEqual(adv, [])
        self.assertTrue(info["signing"])
        adv, info = gitssh.analyze_git({}, [], set(), 5)
        self.assertEqual(len(adv), 1)
        self.assertFalse(info["signing"])

    def test_signing_uses_existing_public_key(self):
        with tempfile.TemporaryDirectory() as d:
            write(os.path.join(d, "work_key.pub"), "ssh-ed25519 AAAAfake x\n")
            write(os.path.join(d, "work_key"), "x")
            adv, _ = gitssh.analyze_git({}, [], set(), 5, ssh_dir=d)
            apply = adv[0].apply
            self.assertIn("git config --global user.signingkey ~/.ssh/work_key.pub", apply)
            self.assertFalse(any("id_ed25519" in a or "ssh-keygen" in a for a in apply))

    def test_signing_without_any_key_creates_one_first(self):
        with tempfile.TemporaryDirectory() as d:
            adv, _ = gitssh.analyze_git({}, [], set(), 5, ssh_dir=d)
            apply = adv[0].apply
            self.assertTrue(apply[0].startswith('ssh-keygen -t ed25519 -C "<your email>"'))
            self.assertIn("git config --global gpg.format ssh", apply[1:])
            self.assertIn("git config --global user.signingkey ~/.ssh/id_ed25519.pub", apply)
            self.assertIn("git config --global commit.gpgsign true", apply)


class SystemTests(unittest.TestCase):
    def test_on(self):
        def run(cmd):
            return "FileVault is On.\n" if "fdesetup" in cmd[0] else "Firewall is enabled. (State = 1)\n"
        info = system.check_system(run)
        self.assertEqual(info, {"filevault": "on", "firewall": "on"})
        self.assertEqual(system.system_advice(info), [])

    def test_off(self):
        def run(cmd):
            return "FileVault is Off.\n" if "fdesetup" in cmd[0] else "Firewall is disabled. (State = 0)\n"
        info = system.check_system(run)
        self.assertEqual(info, {"filevault": "off", "firewall": "off"})
        self.assertEqual(len(system.system_advice(info)), 2)

    def test_unknown_when_command_fails(self):
        def boom(cmd):
            raise OSError("no such command")
        self.assertEqual(system.check_system(boom), {"filevault": "unknown", "firewall": "unknown"})
        self.assertEqual(system.check_system(lambda c: None)["firewall"], "unknown")


if __name__ == "__main__":
    unittest.main()
