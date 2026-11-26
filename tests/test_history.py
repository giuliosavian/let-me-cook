import os
import tempfile
import unittest

from letmecook import history
from tests.helpers import DAY, NOW, zsh_line

NO_CMD = lambda name: False  # noqa: E731


def src_from_text(text, label="~/.zsh_history", days=90, now=NOW, mode="w"):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "hist")
        with open(p, mode) as f:
            f.write(text)
        return history.load_source(p, label, days, now)


class ParseTests(unittest.TestCase):
    def test_zsh_extended_with_multiline(self):
        data = b": 1700000000:0;git status\n: 1700000010:0;echo a\\\nb\n"
        es = history.parse_history(data, zsh=True)
        self.assertEqual([e.cmd for e in es], ["git status", "echo a\nb"])
        self.assertEqual([e.ts for e in es], [1700000000, 1700000010])
        self.assertEqual([e.line for e in es], [1, 2])

    def test_zsh_metafied(self):
        # "ă" = C4 83; zsh stores 0x83 as Meta(0x83) + (0x83 ^ 0x20)
        data = b": 1700000000:0;echo \xc4\x83\xa3\n"
        es = history.parse_history(data, zsh=True)
        self.assertEqual(es[0].cmd, "echo ă")

    def test_invalid_utf8_does_not_raise(self):
        es = history.parse_history(b"ls \xff\xfe\n", zsh=False)
        self.assertEqual(len(es), 1)

    def test_zsh_simple(self):
        es = history.parse_history(b"ls -la\ngit status\n", zsh=True)
        self.assertEqual([e.cmd for e in es], ["ls -la", "git status"])
        self.assertTrue(all(e.ts is None for e in es))

    def test_bash_with_and_without_timestamps(self):
        es = history.parse_history(b"#1700000000\ngit status\nls\n", zsh=False)
        self.assertEqual([(e.cmd, e.ts) for e in es], [("git status", 1700000000), ("ls", None)])

    def test_period_filter_with_timestamps(self):
        text = zsh_line(NOW - 200 * DAY, "old cmd") + zsh_line(NOW - 30 * DAY, "new cmd")
        s = src_from_text(text, days=90)
        self.assertTrue(s.has_ts)
        self.assertEqual([e.cmd for e in s.entries], ["new cmd"])
        self.assertEqual(len(s.all_entries), 2)
        self.assertAlmostEqual(s.period_days, 30.0)

    def test_period_estimated_without_timestamps(self):
        s = src_from_text("ls\n" * 6000, label="~/.bash_history", days=90)
        self.assertFalse(s.has_ts)
        self.assertTrue(s.estimated)
        self.assertEqual(s.period_days, 200.0)  # 6000 / 30 per day > 90


class AnalysisTests(unittest.TestCase):
    def _source(self, cmds_per_day, days=30):
        text = ""
        for d in range(days):
            for j, c in enumerate(cmds_per_day):
                text += zsh_line(NOW - (days - d) * DAY + j * 10, c)
        return src_from_text(text)

    def test_alias_estimate_matches_hand_calculation(self):
        # 10 runs over exactly 30 days -> 10/month; "docker compose up -d" (20 chars)
        # -> alias "dcud" (4) -> 16 chars saved; 10*16/300 = 0.5333, 10*16/200 = 0.8
        text = "".join(zsh_line(NOW - 30 * DAY + i * 3 * DAY, "docker compose up -d") for i in range(10))
        s = src_from_text(text)
        adv, aliased, _ = history.analyze_aliases([s], set(), 5, is_command=NO_CMD)
        self.assertEqual(aliased, {"docker compose up -d": "dcud"})
        self.assertAlmostEqual(adv[0].minutes[0], 0.5333, places=3)
        self.assertAlmostEqual(adv[0].minutes[1], 0.8, places=6)
        self.assertIn("alias dcud='docker compose up -d'", adv[0].apply[0])

    def test_below_min_count_is_ignored(self):
        text = "".join(zsh_line(NOW - i * DAY, "docker compose up -d") for i in range(4))
        adv, _, _ = history.analyze_aliases([src_from_text(text)], set(), 5, is_command=NO_CMD)
        self.assertEqual(adv, [])

    def test_sequences(self):
        s = self._source(["git pull --rebase", "make test-all"], days=6)
        seq = history.analyze_sequences([s], set(), {}, 5, set(), is_command=NO_CMD)
        self.assertEqual(len(seq), 1)
        self.assertIn("&& make test-all", seq[0].apply[0])
        self.assertIn("6 times", seq[0].problem)

    def test_sequence_dropped_when_aliases_already_cover_it(self):
        # aliases gpr + mt = 5 chars typed; a 4-char function saves only 1 (< 3)
        s = self._source(["git pull --rebase", "make test-all"], days=6)
        adv, aliased, taken = history.analyze_aliases([s], set(), 5, is_command=NO_CMD)
        self.assertEqual(history.analyze_sequences([s], set(), aliased, 5, taken, is_command=NO_CMD), [])

    def test_sequence_gap_breaks_sequence(self):
        text = ""
        for d in range(6):
            text += zsh_line(NOW - (6 - d) * DAY, "git pull --rebase")
            text += zsh_line(NOW - (6 - d) * DAY + 3600, "make test-all")
        s = src_from_text(text)
        self.assertEqual(history.analyze_sequences([s], set(), {}, 5, set(), is_command=NO_CMD), [])

    def test_cd_to_zoxide(self):
        # 15 cd in 30 days -> 15/month -> 15*2/60=0.5, 15*5/60=1.25 min
        s = self._source(["cd ~/work/app"], days=15)
        s.period_days = 30.0
        adv = history.analyze_cd([s], set(), 5)
        self.assertEqual(len(adv), 1)
        # 6 cd in 90 days -> 2/month < ZOXIDE_MIN_CD_PER_MONTH: noise, dropped
        s.period_days = 90.0
        self.assertEqual(history.analyze_cd([s], set(), 5), [])
        s.period_days = 30.0
        adv = history.analyze_cd([s], set(), 5)
        self.assertAlmostEqual(adv[0].minutes[0], 0.5)
        self.assertAlmostEqual(adv[0].minutes[1], 1.25)
        self.assertIn("brew uninstall zoxide", adv[0].remove)

    def test_flagged_commands_are_excluded(self):
        s = self._source(["deploy --token abcdefgh"], days=10)
        adv, _, _ = history.analyze_aliases([s], {"deploy --token abcdefgh"}, 5, is_command=NO_CMD)
        self.assertEqual(adv, [])

    def test_negligible_saving_is_dropped(self):
        # 5 runs in 90 days -> 1.67/month x 3 chars / 200 = 0.025 min < 0.1
        text = "".join(zsh_line(NOW - 90 * DAY + i * DAY, "code .") for i in range(5))
        adv, _, _ = history.analyze_aliases([src_from_text(text)], set(), 5, is_command=NO_CMD)
        self.assertEqual(adv, [])

    def test_name_avoids_existing_commands(self):
        taken = set()
        self.assertEqual(history.make_name("git status", taken, lambda n: n == "gst"), "gsta")
        self.assertEqual(history.make_name("git status", taken, NO_CMD), "gst")

    def test_names_are_readable(self):
        taken = set()
        names = [history.make_name(c, taken, NO_CMD) for c in (
            "uv run python -m myapp", "uv run python -m myapp --dev", "npm run build", "ls -la")]
        self.assertEqual(names, ["umy", "umd", "nbu", "lla"])
        for n in names:
            self.assertGreaterEqual(len(n), 3)
            self.assertFalse(any(ch.isdigit() for ch in n))
        self.assertIsNone(history.make_name("ab", set(), NO_CMD))
        self.assertNotEqual(history.make_name("set echo test", set(), NO_CMD), "set")

    def test_project_specific_note(self):
        s = self._source(["uv run python -m myapp"], days=10)
        adv, _, _ = history.analyze_aliases([s], set(), 5, is_command=NO_CMD)
        self.assertIn("Project-specific: consider a `just`/Makefile task", adv[0].problem)
        s = self._source(["docker compose up -d"], days=10)
        adv, _, _ = history.analyze_aliases([s], set(), 5, is_command=NO_CMD)
        self.assertNotIn("Project-specific", adv[0].problem)

    def test_venv_activate_becomes_one_advice(self):
        s = self._source(["source .venv/bin/activate", ". ../api/.venv/bin/activate"], days=30)
        adv, aliased, _ = history.analyze_aliases([s], set(), 5, is_command=NO_CMD)
        self.assertEqual(adv, [])
        self.assertEqual(history.analyze_sequences([s], set(), {}, 5, set(), is_command=NO_CMD), [])
        venv = history.analyze_venv([s], set(), 5)
        self.assertEqual(len(venv), 1)
        self.assertEqual(venv[0].title, "Stop activating virtualenvs by hand")
        self.assertIn("brew install direnv", venv[0].apply)
        self.assertIn("brew uninstall direnv", venv[0].remove)
        # same formula: 30/month x 25 chars + 30/month x 27 chars
        self.assertAlmostEqual(venv[0].minutes[1], 30 * (25 + 27) / 200.0, places=3)
        s = self._source(["source .venv/bin/activate", "uv sync"], days=30)
        venv = history.analyze_venv([s], set(), 5)
        self.assertIn("uv run", venv[0].apply[0])

    def test_history_settings_advice(self):
        short = self._source(["ls -la"], days=10)
        adv = history.history_settings_advice([short])
        self.assertEqual(len(adv), 1)
        self.assertEqual(adv[0].minutes, (0.0, 0.0))
        self.assertIn("Add to ~/.zshrc:  setopt EXTENDED_HISTORY", adv[0].apply)
        self.assertIn("HISTSIZE=50000", adv[0].apply[1])
        self.assertTrue(adv[0].remove)
        no_ts = src_from_text("ls -la\n" * 2000)
        self.assertIn("no timestamps", history.history_settings_advice([no_ts])[0].problem)
        long_ts = self._source(["ls -la"] * 40, days=30)
        self.assertEqual(history.history_settings_advice([long_ts]), [])
        bash = src_from_text("ls\n", label="~/.bash_history")
        self.assertEqual(history.history_settings_advice([bash]), [])


if __name__ == "__main__":
    unittest.main()
