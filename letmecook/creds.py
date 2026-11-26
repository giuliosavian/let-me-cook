"""Detect credentials typed in shell history and mask them.

The full value of a match never leaves this module: callers only receive the
type, the location and a masked string (type marker + at most 2 trailing
characters of the secret itself).
"""

import re
from dataclasses import dataclass

# (type label, compiled regex, value group, public marker)
# Order matters: specific patterns first; overlapping later matches are dropped.
_RAW = [
    ("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}", 0, "sk-ant-"),
    ("OpenAI API key", r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}", 0, "sk-"),
    ("Stripe live key", r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}", 0, "sk_live_"),
    ("AWS access key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", 0, "AKIA"),
    ("GitHub token", r"\bgithub_pat_[A-Za-z0-9_]{22,}", 0, "github_pat_"),
    ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{30,}", 0, "gh?_"),
    ("Slack token", r"\bxox[abposr]-[A-Za-z0-9\-]{10,}", 0, "xox?-"),
    ("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}", 0, "AIza"),
    ("JWT", r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}", 0, "eyJ"),
    ("Bearer token", r"(?i)authorization:\s*bearer\s+([A-Za-z0-9._~+/\-]{16,})", 1, ""),
    ("Password in URL", r"\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s:/@]+:([^\s@/]+)@", 1, ""),
    ("MySQL password", r"\bmysql(?:dump|admin|sh)?\b[^\n]*?\s(?:-p|--password=)([^\s]+)", 1, ""),
    ("Password in curl -u", r"\bcurl\b[^\n]*?\s(?:-u|--user)(?:\s+|=)?[\"']?[^\s:\"']+:([^\s\"']+)", 1, ""),
    (
        "Secret in environment variable",
        r"(?i)(?<![A-Za-z0-9_$])(?:export\s+)?[A-Z_][A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|PASS|KEY)[A-Z0-9_]*="
        r"(\"[^\"\n]*\"|'[^'\n]*'|[^\s;&|]+)",
        1,
        "",
    ),
]
PATTERNS = [(t, re.compile(rx), g, m) for t, rx, g, m in _RAW]

# Values that are clearly references or placeholders, not secrets.
_NOT_SECRET = re.compile(r"^[\"']?(?:\$|~|/|\*+[\"']?$|<|\{)")


@dataclass
class Finding:
    type: str
    path: str
    line: int
    masked: str


def mask(value, marker=""):
    """Return marker + '****' (+ '…' + last 2 chars when the secret is long)."""
    if marker and "?" in marker:
        # Marker template like 'gh?_': fill in the real (public) type letter.
        marker = value[: len(marker)]
    if marker and not value.startswith(marker):
        marker = ""
    body = value[len(marker):]
    if marker and len(body) >= 16:
        return marker + "****…" + body[-2:]
    return marker + "****"


def scan_text(text):
    """Yield (type, start, end, masked) for every credential in `text`."""
    taken = []
    out = []
    for label, rx, group, marker in PATTERNS:
        for m in rx.finditer(text):
            start, end = m.span(group)
            value = m.group(group)
            if not value or len(value.strip("\"'")) < 4 or _NOT_SECRET.match(value):
                continue
            if any(start < e and s < end for s, e in taken):
                continue
            taken.append((start, end))
            out.append((label, start, end, mask(value, marker)))
    out.sort(key=lambda x: x[1])
    return out


def scrub(text):
    """Mask any credential still present in `text` (last-line safety net)."""
    hits = scan_text(text)
    for _label, start, end, masked in reversed(hits):
        text = text[:start] + masked + text[end:]
    return text


def scan_entries(entries, path_label):
    """Scan history entries. Returns (findings, set of flagged raw commands)."""
    findings = []
    flagged = set()
    for e in entries:
        hits = scan_text(e.cmd)
        if not hits:
            continue
        flagged.add(e.cmd)
        for label, start, _end, masked in hits:
            line = e.line + e.cmd.count("\n", 0, start)
            findings.append(Finding(label, path_label, line, masked))
    return findings, flagged
