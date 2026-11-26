import unittest

from letmecook import creds, history
from tests.helpers import fake_github_token


class CredTests(unittest.TestCase):
    def test_mask_shows_at_most_two_secret_chars(self):
        tok = fake_github_token()
        m = creds.mask(tok, "gh?_")
        self.assertEqual(m, "ghp_****…" + tok[-2:])
        self.assertNotIn(tok[4:12], m)
        self.assertEqual(creds.mask("short", ""), "****")

    def test_patterns(self):
        cases = {
            "AWS access key ID": "aws configure set key AKIA" + "ABCDEFGHIJKLMNOP",
            "GitHub token": "git clone https://x/" + fake_github_token(),
            "Slack token": "curl -d t=xox" + "b-1234567890-abcdefghij",
            "Anthropic API key": "export X=sk-" + "ant-" + "a" * 30,
            "OpenAI API key": "OPENAI=sk-" + "b" * 30 + " run",
            "Stripe live key": "stripe sk_" + "live_" + "c" * 24,
            "Google API key": "curl ?key=AIza" + "d" * 35,
            "JWT": "curl -H x eyJ" + "a" * 10 + ".eyJ" + "b" * 10 + "." + "c" * 10,
            "Secret in environment variable": "export DB_PASSWORD=NotARealPass123",
            "Password in curl -u": "curl -u bob:FakeCurlPass1 https://api.example/x",
            "MySQL password": "mysql -u root -pFakePass99 db",
            "Password in URL": "psql postgres://bob:FakePass77@db.example/x",
        }
        for label, text in cases.items():
            hits = creds.scan_text(text)
            self.assertTrue(hits, label)
            self.assertEqual(hits[0][0], label, text)

    def test_env_assignment_without_export_is_flagged(self):
        entries = history.parse_history(b"PGPASSWORD=FakePgPass42 psql -h db\ncurl --user=bob:FakeCurlPass2 x\n", zsh=False)
        findings, flagged = creds.scan_entries(entries, "~/.bash_history")
        self.assertEqual(len(flagged), 2)
        self.assertNotIn("FakePgPass42", repr(findings))
        self.assertNotIn("FakeCurlPass2", repr(findings))

    def test_references_are_not_secrets(self):
        self.assertEqual(creds.scan_text("export API_KEY=$(pass show x)"), [])
        self.assertEqual(creds.scan_text("export SSH_KEY_PATH=~/.ssh/id"), [])
        self.assertEqual(creds.scan_text("mysql -u root -p db"), [])

    def test_scrub_and_line_numbers(self):
        tok = fake_github_token()
        entries = history.parse_history(("ls\n: 1:0;echo a\\\n" + tok + "\n").encode(), zsh=True)
        findings, flagged = creds.scan_entries(entries, "~/.zsh_history")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 3)
        self.assertNotIn(tok, repr(findings) + repr(creds.scrub("x " + tok)))
        self.assertEqual(len(flagged), 1)


if __name__ == "__main__":
    unittest.main()
