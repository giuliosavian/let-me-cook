import os
import tempfile
import time
import unittest

from letmecook import gitssh, history, report


class QaFixTests(unittest.TestCase):
    def test_stale_history_without_timestamps_is_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, ".bash_history")
            with open(p, "w") as f:
                f.write("git status\n" * 40)
            now = time.time()
            os.utime(p, (now - 400 * 86400, now - 400 * 86400))
            src = history.load_source(p, "~/.bash_history", 90, now)
            self.assertTrue(src.stale)
            self.assertEqual(src.entries, [])
            os.utime(p, (now, now))
            src = history.load_source(p, "~/.bash_history", 90, now)
            self.assertFalse(src.stale)
            self.assertEqual(len(src.entries), 40)

    def test_report_refuses_symlink_and_resets_mode(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "victim.txt")
            open(target, "w").close()
            os.symlink(target, os.path.join(d, "letmecook-report.md"))
            with self.assertRaises(OSError):
                report.write_reports(d, "private", "share")
            self.assertEqual(os.path.getsize(target), 0)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "letmecook-report.md")
            open(p, "w").close()
            os.chmod(p, 0o644)
            report.write_reports(d, "private", "share")
            self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)

    def test_git_alias_names_are_not_builtins(self):
        builtins = {"rm", "mv", "add", "log", "tag", "show", "grep", "init", "clone", "am"}
        self.assertFalse(builtins & set(gitssh.ABBREV.values()))


if __name__ == "__main__":
    unittest.main()
