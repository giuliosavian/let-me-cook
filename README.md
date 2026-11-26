# Let me cook

`letmecook checkup` is a local, read-only check-up of your Mac shell habits. It reads your
shell history and a few configuration files, then suggests **existing tools** (aliases,
zoxide, organize, git aliases, SSH passphrases, FileVault…) with the command to apply each
suggestion, the command to undo it, and an honest **estimate** of the minutes per month it
can save. It never changes anything: you decide what to apply.

- Python ≥ 3.9, standard library only, macOS first (works elsewhere with fewer checks).
- No network, no telemetry, no accounts.

## Install / uninstall

```sh
pipx install git+https://github.com/giuliosavian/let-me-cook
letmecook checkup
pipx uninstall letmecook
```

From a clone: `pipx install .` (or `pip install .`). Without installing:
`python3 -m letmecook checkup` from the cloned folder.

Development install (offline, works with the setuptools bundled with macOS Python 3.9):

```sh
python3 -m venv .venv
.venv/bin/pip install --no-build-isolation --no-use-pep517 -e .
```

`--no-use-pep517` is needed only offline with the old pip/setuptools bundled with Python 3.9
(the PEP 517 path needs the `wheel` package). With network access a plain `pip install -e .`
works.

## Usage

```
letmecook checkup [--out DIR] [--no-files] [--days 90] [--min-count 5]
                  [--home PATH] [--history FILE]... [--downloads DIR]
                  [--ssh-dir DIR] [--gitconfig FILE]... [--skip-system]
```

| Option | Meaning |
|---|---|
| `--out DIR` | where to write the two reports (default: current folder) |
| `--no-files` | print to the terminal only, write nothing |
| `--days N` | analyse the last N days of history (default 90) |
| `--min-count N` | count only items repeated at least N times in the period (default 5) |
| `--home`, `--history`, `--downloads`, `--ssh-dir`, `--gitconfig` | override paths (tests, other users' copies) |
| `--skip-system` | do not run the FileVault / firewall checks |

## Output

1. **Terminal**: the full private report (no colours when the output is not a terminal or `NO_COLOR` is set).
2. **`letmecook-report.md`** (private, file mode 600): every suggestion with commands, paths and
   details. Secrets are always masked.
3. **`letmecook-share.md`**: aggregates only, safe to post — "N–M h/month recoverable (estimate)",
   number of suggestions per category, yes/no security answers. No paths, commands, host names,
   user names or key names. The last line links to https://github.com/giuliosavian/let-me-cook.

## What it reads

- Shell history: `~/.zsh_history` (extended `: ts:0;cmd` and simple format, metafied bytes,
  multi-line commands), `~/.bash_history` (with or without `#timestamp` lines), and `$HISTFILE`.
- `~/Downloads`: **metadata only** (name extension, size, modification time) of the top level.
  File contents are never opened.
- `~/.gitconfig` and `~/.config/git/config` (aliases, `commit.gpgsign`, `gpg.format`).
  `include` / `includeIf` files are not followed.
- `~/.ssh`: the **first 512 bytes** of each private key file, only to tell whether it is
  encrypted (OpenSSH: cipher name `none`; PEM: no `ENCRYPTED` header). The key is never
  printed, copied or stored. `*.pub`, `known_hosts`, `config`, `authorized_keys` are skipped.
- Output of two read-only commands, no sudo: `fdesetup status` and
  `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate`. If a command is missing
  or fails, the answer is "unknown".

## What it does NOT read

- Screen Time, Biome, `knowledgeC.db` or any other activity database.
- Browser history, cookies, bookmarks, passwords or the Keychain.
- File contents in Downloads or anywhere else; SSH key bodies; `.zshrc` or other dotfiles.
- Mail, messages, photos, documents, clipboard. There is no keylogging of any kind.

## Privacy

- **No network**: the code imports no network module (the test suite runs the whole check-up
  with sockets blocked).
- **No telemetry**, no update checks, no analytics.
- **Read-only**: the only files written are the two reports in `--out` (none with `--no-files`).
  It never edits your history, `.zshrc`, git config or keys.
- Credentials are shown as type + `file:line` + masked value: the public type marker
  (e.g. `ghp_`) plus at most 2 characters of the secret, e.g. `ghp_****…a1`. A final pass masks
  any known credential pattern in every output. Error messages include only the exception type.

## Analyzers (v0)

1. **History habits**: repeated commands → alias; repeated sequences of 2–3 commands typed within
   5 minutes → shell function; frequent `cd` targets → [zoxide](https://github.com/ajeetdsouza/zoxide)
   (only if they add up to at least 10 `cd`/month, `ZOXIDE_MIN_CD_PER_MONTH`); then [zsh-you-should-use](https://github.com/MichaelAquilina/zsh-you-should-use) (or
   [alias-tips](https://github.com/djui/alias-tips)) to remember the aliases.
   Alias names are initials of the meaningful words (skipping `run`, `python`, `-m`), at least
   3 characters, never with numeric suffixes, never clashing with an existing command or shell
   builtin (e.g. `docker compose up -d` → `dcud`, `npm run build` → `nbu`). Commands tied to one
   project (`uv run <name>`, `npm run <script>`, `python main.py`) get the note "consider a
   `just`/Makefile task instead".
   `source …/.venv/bin/activate` (or `. …/activate`) is never aliased: it becomes one
   "Stop activating virtualenvs by hand" suggestion → `uv run` if `uv` appears in your history,
   otherwise [direnv](https://direnv.net) (`.envrc` with `source .venv/bin/activate`).
   If the zsh history has no timestamps or fewer than 1,000 commands, it suggests
   `setopt EXTENDED_HISTORY`, `HISTSIZE=50000`, `SAVEHIST=50000` for better estimates next time
   (no time saving claimed).
2. **Credentials in history**: AWS `AKIA…`, GitHub `ghp_/gho_/github_pat_`, Slack `xox…`,
   OpenAI/Anthropic `sk-…`, Stripe `sk_live_`, Google `AIza…`, JWT, `Authorization: Bearer`,
   `[export] *TOKEN|SECRET|PASSWORD|PASS|KEY=…` (with or without `export`), `curl -u user:pass`, mysql `-p<password>`, URLs with `user:pass@`.
   Advice: rotate the key, `setopt HIST_IGNORE_SPACE`, `HISTORY_IGNORE`. For a complete scan use
   [gitleaks](https://github.com/gitleaks/gitleaks) or Bagel by BoostSecurity.
3. **Downloads**: count, size, age (>30 / >90 days), old `.dmg/.pkg/.zip` → an
   [organize](https://github.com/tfeldmann/organize) rule, previewed with `organize sim`.
4. **git and SSH**: missing git aliases for frequent subcommands, unsigned commits (SSH signing
   with your real public key from `~/.ssh`; if there is none, the steps start with
   `ssh-keygen -t ed25519 -C "<your email>"`),
   keys without passphrase → `ssh-keygen -p -f <key>` (you run it).
5. **System security**: FileVault and firewall state, with the System Settings path. For a full
   audit consider a dedicated tool (e.g. `fort` — low confidence, verify before use).

Commands, sequences or folders that contain a detected credential are never proposed as aliases.

## How estimates are computed

Every number is labelled "estimate" and shown as a range. Only items repeated at least
`--min-count` times in the period are counted.

- **Repetitions per month** = repetitions in the period × 30 ÷ period days.
- **Alias / function / git alias**:
  `saving (min/month) = repetitions_per_month × characters_saved ÷ typing_speed`,
  typing speed 200–300 characters/min (the low end of the range uses 300).
  `characters_saved` = command length − alias length. For a sequence, the commands already
  covered by a proposed alias count with the alias length (no double counting); git aliases
  ignore commands already covered by a shell alias.
- **zoxide**: each `cd` to a frequent folder replaced by a jump saves 2–5 s.
- **Virtualenv activation**: the whole activate command is no longer typed:
  `repetitions_per_month × command length ÷ typing_speed`, summed over the activate commands.
- **Downloads**: explicit assumption of 2–6 searches/month losing 10–30 s each → 0.3–3 min/month.
- Alias, function and git alias suggestions whose upper estimate is below 0.1 min/month are dropped as noise.
- **Security fixes** claim no time saving.
- **Period**: with timestamps, the last `--days` days (at least 7 days of span, at most `--days`).
  Without timestamps the whole file is used and the period is *estimated* as
  `max(--days, commands ÷ 30 per day)`; the report says so. A history file without timestamps that
  has not been modified within `--days` is skipped as not recent.

The parameters live in `letmecook/model.py`.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

Only invented data in temporary folders: history parsing (zsh extended/simple/metafied, bash),
sequences, estimates (hand-computed values), masking (the fake secret never appears in any
output), share file without paths/commands/home, Downloads, fake SSH keys (encrypted and not),
simulated system commands, the full check-up with sockets blocked, and no writes outside `--out`
(fake home compared before/after).

## Publishing

Not published yet. Releasing on PyPI or Homebrew requires the maintainers' approval.

## License

MIT — see `LICENSE`.
