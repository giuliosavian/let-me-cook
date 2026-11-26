"""Shell history parsing (zsh extended/simple, bash) and habit analysis."""

import os
import re
import shutil
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import List, Optional

from . import model

EXT_RE = re.compile(r"^: (\d{1,12}):(\d+);(.*)\Z", re.S)
BASH_TS_RE = re.compile(r"^#(\d{9,12})\s*$")
META = 0x83
# Used only when a file has no timestamps: assumed commands typed per day.
# Lower value = longer estimated period = smaller (more conservative) savings.
ASSUMED_CMDS_PER_DAY = 30
MIN_PERIOD_DAYS = 7
# Max seconds between two commands to count them as one sequence.
SEQ_MAX_GAP = 300
MAX_ALIASES = 10
MAX_SEQUENCES = 5
MIN_CHARS_SAVED = 3
# Suggestions whose upper estimate is below this (min/month) are noise: dropped.
MIN_MINUTES = 0.1
# zoxide is proposed only if `cd` to frequent folders add up to at least this per month.
ZOXIDE_MIN_CD_PER_MONTH = 10
# Below this many zsh commands (or without timestamps) we suggest better history settings.
HISTORY_MIN_COMMANDS = 1000
# Alias names: at least this long, at most NAME_MAX_LEN.
NAME_MIN_LEN = 3
NAME_MAX_LEN = 6
# Tokens skipped when building an alias name from initials.
NAME_NOISE = {"run", "python", "python3", "-m"}
# Shell builtins/keywords that `shutil.which` cannot see.
SHELL_WORDS = {
    "for", "set", "let", "pwd", "end", "die", "jobs", "kill", "read", "type", "exec", "eval",
    "echo", "test", "time", "true", "wait", "then", "else", "done", "case", "esac", "local",
    "print", "source", "alias", "hash", "trap", "exit", "export", "unset", "while", "until",
    "select", "function", "repeat", "false", "fc", "bg", "fg", "cd",
}
VENV_RE = re.compile(r"^(?:source|\.)\s+\S*bin/activate(?:\.\w+)?$")
PROJECT_RE = re.compile(r"^(?:uv run|(?:npm|pnpm|yarn) run|python3? \S+\.py)(?:\s|$)")


@dataclass
class Entry:
    cmd: str
    ts: Optional[int]
    line: int


@dataclass
class Source:
    path: str
    label: str
    entries: List[Entry] = field(default_factory=list)  # in the analysed period
    all_entries: List[Entry] = field(default_factory=list)
    has_ts: bool = False
    period_days: float = 0.0
    estimated: bool = False
    stale: bool = False  # no timestamps and file not modified within the period


def unmetafy(data):
    """Undo zsh 'metafication': Meta (0x83) + (byte ^ 0x20) -> byte."""
    if META not in data:
        return data
    out = bytearray()
    i, n = 0, len(data)
    while i < n:
        b = data[i]
        if b == META and i + 1 < n:
            out.append(data[i + 1] ^ 0x20)
            i += 2
        else:
            out.append(b)
            i += 1
    return bytes(out)


def parse_history(data, zsh):
    """Parse raw history bytes into entries. Never raises on bad encodings."""
    if zsh:
        data = unmetafy(data)
    text = data.decode("utf-8", errors="replace")
    lines = text.split("\n")
    entries = []
    pending_ts = None
    i = 0
    while i < len(lines):
        start = i
        line = lines[i].rstrip("\r")
        i += 1
        # zsh stores embedded newlines as a trailing backslash.
        while line.endswith("\\") and i < len(lines):
            line = line[:-1] + "\n" + lines[i].rstrip("\r")
            i += 1
        if not line.strip():
            continue
        m = EXT_RE.match(line)
        if m:
            if m.group(3).strip():
                entries.append(Entry(m.group(3), int(m.group(1)), start + 1))
            continue
        m = BASH_TS_RE.match(line)
        if m and not zsh:
            pending_ts = int(m.group(1))
            continue
        entries.append(Entry(line, pending_ts, start + 1))
        pending_ts = None
    return entries


def load_source(path, label, days, now):
    """Read one history file. Returns None when it cannot be read."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None
    zsh = "zsh" in label.lower() or data.startswith(b": ")
    entries = parse_history(data, zsh)
    src = Source(path=path, label=label, all_entries=entries)
    with_ts = sum(1 for e in entries if e.ts)
    src.has_ts = bool(entries) and with_ts * 2 >= len(entries)
    if src.has_ts:
        cutoff = now - days * 86400
        src.entries = [e for e in entries if e.ts and cutoff <= e.ts <= now + 86400]
        oldest = min((e.ts for e in src.entries), default=now)
        span = max(0.0, (now - oldest) / 86400.0)
        src.period_days = min(float(days), max(float(MIN_PERIOD_DAYS), span))
    else:
        try:
            src.stale = os.path.getmtime(path) < now - days * 86400
        except OSError:
            src.stale = False
        src.entries = [] if src.stale else list(entries)
        src.period_days = max(float(days), len(entries) / float(ASSUMED_CMDS_PER_DAY))
        src.estimated = True
    return src


def normalize(cmd):
    """Collapse whitespace. Multi-line commands are not alias candidates."""
    if "\n" in cmd:
        return None
    n = " ".join(cmd.split())
    return n or None


def shell_quote(s):
    return "'" + s.replace("'", "'\\''") + "'"


def _word(tok):
    return re.sub(r"[^a-z0-9]", "", tok.lower())


def _name_candidates(cmd):
    """Readable names, best first: initials of significant words (skipping
    run/python/-m), then the last word spelled out a bit more, then the same
    with every token. Never numeric suffixes."""
    toks = [t for t in cmd.split() if _word(t)]
    sig = [t for t in toks if t.lower() not in NAME_NOISE] or toks
    for group in (sig, toks):
        words = [_word(t) for t in group]
        ini = "".join(w[0] for w in words)
        if NAME_MIN_LEN <= len(ini) <= NAME_MAX_LEN:
            yield ini
        head, last = ini[:-1], words[-1] if words else ""
        for k in range(2, len(last) + 1):
            cand = head + last[:k]
            if len(cand) > NAME_MAX_LEN:
                break
            if len(cand) >= NAME_MIN_LEN:
                yield cand


def make_name(cmd, taken, is_command=shutil.which):
    """Short readable alias name, or None if every candidate clashes with an
    existing command, shell builtin or another proposed name."""
    for name in _name_candidates(cmd):
        if not name[0].isalpha():
            continue
        if name in taken or name in SHELL_WORDS or is_command(name):
            continue
        taken.add(name)
        return name
    return None


def is_venv_activate(n):
    return bool(VENV_RE.match(n))


def is_project_specific(n):
    return bool(PROJECT_RE.match(n))


def _rates(sources, keyfn, exclude):
    counts, monthly = Counter(), defaultdict(float)
    for s in sources:
        c = Counter()
        for e in s.entries:
            if e.cmd in exclude:
                continue
            n = normalize(e.cmd)
            if not n:
                continue
            k = keyfn(n)
            if k:
                c[k] += 1
        for k, v in c.items():
            counts[k] += v
            monthly[k] += model.per_month(v, s.period_days)
    return counts, monthly


def _is_cd(n):
    return n == "cd" or n.startswith("cd ")


def _alias_key(n):
    if _is_cd(n) or is_venv_activate(n) or len(n) < 6:
        return None
    return n


def analyze_aliases(sources, exclude, min_count, is_command=shutil.which):
    """Repeated commands -> alias proposals. Returns (advices, {cmd: name})."""
    counts, monthly = _rates(sources, _alias_key, exclude)
    taken, cands = set(), []
    for cmd, cnt in counts.most_common():
        if cnt < min_count:
            break
        name = make_name(cmd, taken, is_command)
        if not name:
            continue
        saved = len(cmd) - len(name)
        minutes = model.typing_minutes(monthly[cmd], saved)
        if saved < MIN_CHARS_SAVED or minutes[1] < MIN_MINUTES:
            taken.discard(name)
            continue
        cands.append((minutes, cmd, name, cnt, monthly[cmd], saved))
    cands.sort(key=lambda c: -c[0][1])
    advices, aliased = [], {}
    for minutes, cmd, name, cnt, pm, saved in cands[:MAX_ALIASES]:
        aliased[cmd] = name
        advices.append(model.Advice(
            category="aliases",
            title="Alias for `%s`" % cmd,
            problem="Typed %d times in the period (about %.0f/month), %d characters saved each time.%s"
            % (cnt, pm, saved, " Project-specific: consider a `just`/Makefile task instead."
               if is_project_specific(cmd) else ""),
            tool="Shell alias (built into zsh/bash)",
            apply=["Add to ~/.zshrc:  alias %s=%s" % (name, shell_quote(cmd))],
            remove=["Delete that line from ~/.zshrc, then run:  unalias %s" % name],
            minutes=minutes,
        ))
    return advices, aliased, taken


def analyze_sequences(sources, exclude, aliased, min_count, taken, is_command=shutil.which):
    """Repeated sequences of 2-3 consecutive commands -> shell function."""
    counts, monthly = Counter(), defaultdict(float)
    for s in sources:
        c = Counter()
        norm = [(None if e.cmd in exclude else normalize(e.cmd), e.ts) for e in s.entries]
        for size in (2, 3):
            for i in range(len(norm) - size + 1):
                win = norm[i:i + size]
                cmds = tuple(w[0] for w in win)
                if any(x is None or _is_cd(x) or is_venv_activate(x) for x in cmds) or len(set(cmds)) < size:
                    continue
                if any(win[j][1] and win[j + 1][1] and abs(win[j + 1][1] - win[j][1]) > SEQ_MAX_GAP
                       for j in range(size - 1)):
                    continue
                c[cmds] += 1
        for k, v in c.items():
            counts[k] += v
            monthly[k] += model.per_month(v, s.period_days)
    tri = [k for k, v in counts.items() if len(k) == 3 and v >= min_count]
    cands = []
    for seq, cnt in counts.items():
        if cnt < min_count:
            continue
        if len(seq) == 2 and any(
            (seq == t[:2] or seq == t[1:]) and cnt - counts[t] < min_count for t in tri
        ):
            continue
        cands.append((seq, cnt))
    out = []
    for seq, cnt in cands:
        typed = sum(len(aliased.get(x, x)) for x in seq)
        out.append((seq, cnt, typed))
    out.sort(key=lambda x: -monthly[x[0]] * x[2])
    advices = []
    for seq, cnt, typed in out:
        if len(advices) >= MAX_SEQUENCES:
            break
        name = make_name(" ".join(seq), taken, is_command)
        if not name:
            continue
        saved = typed - len(name)
        if saved < MIN_CHARS_SAVED or model.typing_minutes(monthly[seq], saved)[1] < MIN_MINUTES:
            taken.discard(name)
            continue
        body = " && ".join(seq)
        advices.append(model.Advice(
            category="functions",
            title="Function for the sequence `%s`" % " → ".join(seq),
            problem="This sequence was typed %d times in the period (about %.0f/month)."
            % (cnt, monthly[seq]),
            tool="Shell function (built into zsh/bash)",
            apply=["Add to ~/.zshrc:  %s() { %s; }" % (name, body)],
            remove=["Delete that line from ~/.zshrc, then run:  unfunction %s" % name],
            minutes=model.typing_minutes(monthly[seq], saved),
        ))
    return advices


_SKIP_CD = {"-", "..", "~", "/", ".", "../..", "~/"}


def _cd_key(n):
    if not n.startswith("cd "):
        return None
    target = n[3:].strip()
    if not target or target in _SKIP_CD or " " in target.replace("\\ ", ""):
        return None
    return target


def analyze_cd(sources, exclude, min_count):
    counts, monthly = _rates(sources, _cd_key, exclude)
    freq = [(t, c) for t, c in counts.most_common() if c >= min_count]
    reps = sum(monthly[t] for t, _ in freq)
    if not freq or reps < ZOXIDE_MIN_CD_PER_MONTH:
        return []
    details = ["`cd %s` — %d times" % (t, c) for t, c in freq[:5]]
    return [model.Advice(
        category="navigation",
        title="Jump to frequent folders with zoxide",
        problem="%d folder(s) were reached with `cd` at least %d times each (about %.0f cd/month)."
        % (len(freq), min_count, reps),
        tool="zoxide (Homebrew)",
        apply=[
            "brew install zoxide",
            "Add to ~/.zshrc:  eval \"$(zoxide init zsh)\"   then use  z <part-of-name>",
        ],
        remove=["Delete the zoxide line from ~/.zshrc", "brew uninstall zoxide"],
        minutes=model.cd_minutes(reps),
        details=details,
    )]


def you_should_use_advice():
    return model.Advice(
        category="aliases",
        title="Get reminded of your aliases: zsh-you-should-use",
        problem="New aliases are easy to forget; without a reminder the saving does not happen.",
        tool="zsh-you-should-use (Homebrew; alternative: alias-tips)",
        apply=[
            "brew install zsh-you-should-use",
            "Add to ~/.zshrc:  source $(brew --prefix)/share/zsh-you-should-use/you-should-use.plugin.zsh",
        ],
        remove=["Delete that line from ~/.zshrc", "brew uninstall zsh-you-should-use"],
    )


def analyze_venv(sources, exclude, min_count):
    """`source .venv/bin/activate` typed by hand -> uv run or direnv (one advice)."""
    counts, monthly = _rates(sources, lambda n: n if is_venv_activate(n) else None, exclude)
    total = sum(counts.values())
    if total < min_count:
        return []
    lo = hi = 0.0
    for cmd in counts:  # the whole command disappears: same typing formula
        m = model.typing_minutes(monthly[cmd], len(cmd))
        lo, hi = lo + m[0], hi + m[1]
    if hi < MIN_MINUTES:
        return []
    uses_uv = any((normalize(e.cmd) or "").split()[:1] == ["uv"] for s in sources for e in s.entries)
    pm = sum(monthly.values())
    problem = ("You activated a virtualenv by hand %d times in the period (about %.0f/month)."
               % (total, pm))
    details = ["`%s` — %d times" % (c, n) for c, n in counts.most_common(3)]
    if uses_uv:
        return [model.Advice(
            category="shell",
            title="Stop activating virtualenvs by hand",
            problem=problem + " You already use uv: `uv run` uses the project's .venv without activating it.",
            tool="uv run (already installed)",
            apply=["Instead of activating, prefix the command:  uv run python main.py   /   uv run pytest"],
            remove=["Nothing to undo: you can go back to `source .venv/bin/activate` at any time"],
            minutes=(lo, hi),
            details=details,
        )]
    return [model.Advice(
        category="shell",
        title="Stop activating virtualenvs by hand",
        problem=problem + " direnv activates it automatically when you enter the project folder.",
        tool="direnv (Homebrew)",
        apply=[
            "brew install direnv",
            "Add to ~/.zshrc:  eval \"$(direnv hook zsh)\"",
            "In each project folder:  echo 'source .venv/bin/activate' > .envrc && direnv allow",
        ],
        remove=["Delete the direnv line from ~/.zshrc", "Delete the .envrc files you created",
                "brew uninstall direnv"],
        minutes=(lo, hi),
        details=details,
    )]


def history_settings_advice(sources):
    """zsh history without timestamps or too short -> better settings (no time claimed)."""
    zsh = [s for s in sources if "zsh" in s.label.lower()]
    if not zsh:
        return []
    n = sum(len(s.all_entries) for s in zsh)
    no_ts = not any(s.has_ts for s in zsh)
    if not no_ts and n >= HISTORY_MIN_COMMANDS:
        return []
    why = "has no timestamps" if no_ts else "has only %d commands" % n
    return [model.Advice(
        category="shell",
        title="Keep a longer, timestamped zsh history",
        problem="Your zsh history %s, so this report's estimates are rough. With timestamps and "
        "a longer history the next check-up measures your habits more accurately." % why,
        tool="zsh history options (built into zsh)",
        apply=[
            "Add to ~/.zshrc:  setopt EXTENDED_HISTORY",
            "Add to ~/.zshrc:  HISTSIZE=50000",
            "Add to ~/.zshrc:  SAVEHIST=50000",
        ],
        remove=["Delete those three lines from ~/.zshrc (zsh defaults apply in new shells)"],
    )]
