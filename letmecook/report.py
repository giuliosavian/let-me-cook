"""Render the private report (terminal + letmecook-report.md) and the share file."""

import os
import time

from . import __version__, creds, model


PROJECT_URL = "https://github.com/giuliosavian/let-me-cook"


def fnum(x):
    if x <= 0:
        return "0"
    if x < 0.1:
        return "<0.1"
    return "%.1f" % x


def frange(rng, unit):
    lo, hi = rng
    return "%s–%s %s (estimate)" % (fnum(lo), fnum(hi), unit)


def code(s):
    return ("`` %s ``" % s) if "`" in s else ("`%s`" % s)


def yesno(v, unknown="unknown"):
    if v is None or v == "unknown":
        return unknown
    return "yes" if v else "no"


def _security_summary(r):
    creds_found = len(r.findings)
    keys = r.ssh_keys
    if keys is None:
        ssh = None
    else:
        ssh = sum(1 for k in keys if k["status"] == "unencrypted")
    fv = r.system.get("filevault", "unknown")
    fw = r.system.get("firewall", "unknown")
    return [
        ("Credentials found in shell history",
         "unknown" if not r.sources else (("yes (%d)" % creds_found) if creds_found else "no")),
        ("SSH keys without passphrase", "unknown" if ssh is None else (("yes (%d)" % ssh) if ssh else "no")),
        ("Git commit signing enabled", yesno(r.git.get("signing"))),
        ("FileVault enabled", yesno(None if fv == "unknown" else fv == "on")),
        ("Firewall enabled", yesno(None if fw == "unknown" else fw == "on")),
    ]


def _block(lines):
    out = ["```"]
    out.extend(lines)
    out.append("```")
    return out


def render_private(r):
    p = r.params
    lo, hi = r.total_minutes()
    counts = r.counts()
    L = [
        "# Let me cook — check-up report (PRIVATE)",
        "",
        "Generated %s by letmecook %s · period: last %d days · counted only items repeated "
        "at least %d times · run time %.1f s"
        % (time.strftime("%Y-%m-%d %H:%M"), __version__, p["days"], p["min_count"], r.elapsed),
        "",
        "> Private: contains commands and paths from this machine (secrets are masked). "
        "Share `letmecook-share.md` instead. Nothing was changed on your system: every "
        "suggestion below is for you to apply, or not.",
        "",
        "## Summary",
        "",
        "- Time recoverable: **%s**" % frange((lo / 60.0, hi / 60.0), "h/month"),
        "- Suggestions: %d (%s)" % (
            len(r.advices),
            ", ".join("%s %d" % (c, n) for c, n in counts.items() if n) or "none"),
    ]
    for label, val in _security_summary(r):
        L.append("- %s: %s" % (label, val))

    L += ["", "## History analysed", ""]
    if not r.sources:
        L.append("- No readable shell history found.")
    for s in r.sources:
        if s.has_ts:
            L.append("- %s: %d commands in the period (of %d), timestamps: yes, period used: %s days"
                     % (s.label, len(s.entries), len(s.all_entries), fnum(s.period_days)))
        elif s.stale:
            L.append("- %s: %d commands, timestamps: **no**, file not modified in the last %d days "
                     "→ skipped (not recent)" % (s.label, len(s.all_entries), p["days"]))
        else:
            L.append("- %s: %d commands, timestamps: **no** → period estimated at %s days "
                     "(assumption: 30 commands/day on average, minimum %d days; "
                     "conservative if you type more)"
                     % (s.label, len(s.entries), fnum(s.period_days), p["days"]))

    L += ["", "## Suggestions", ""]
    if not r.advices:
        L.append("Nothing worth changing was found with the current thresholds.")
    for i, a in enumerate(r.advices, 1):
        L += ["### %d. %s" % (i, a.title), ""]
        L.append("- Category: %s" % model.CATEGORY_LABELS.get(a.category, a.category))
        L.append("- Problem: %s" % a.problem)
        L.append("- Existing tool: %s" % a.tool)
        if a.security and a.minutes == (0.0, 0.0):
            L.append("- Estimate: security fix, no time saving claimed")
        elif a.minutes == (0.0, 0.0):
            L.append("- Estimate: no direct time saving claimed")
        else:
            L.append("- Estimate: %s" % frange(a.minutes, "min/month"))
        for d in a.details:
            L.append("- %s" % d)
        L += ["", "Apply (you run it):", ""] + _block(a.apply)
        L += ["", "Undo:", ""] + _block(a.remove) + [""]

    L += ["## Credentials in shell history", ""]
    if r.findings:
        L += ["| Type | File:line | Masked value |", "|---|---|---|"]
        for f in r.findings:
            L.append("| %s | %s:%d | %s |" % (f.type, f.path, f.line, code(f.masked)))
        L.append("")
        L.append("The history file was not modified. For a full scan of files and repos use "
                 "gitleaks or Bagel (BoostSecurity).")
    else:
        L.append("None of the known patterns were found.")

    d = r.downloads
    L += ["", "## Downloads", ""]
    if d.get("status") != "ok":
        L.append("- Status: unknown (folder missing or not readable).")
    else:
        L.append("- %d files, %d folders, %d older than 30 days, %d older than 90 days"
                 % (d["files"], d["dirs"], d["old30"], d["old90"]))

    L += ["", "## Git and SSH", ""]
    L.append("- Global git config found: %s · git aliases defined: %d · commit signing: %s"
             % (yesno(r.git.get("config")), r.git.get("aliases", 0), yesno(r.git.get("signing"))))
    if r.ssh_keys is None:
        L.append("- ~/.ssh: not found or not readable")
    else:
        for k in r.ssh_keys:
            L.append("- SSH key %s: %s" % (code(k["name"]), k["status"]))
        if not r.ssh_keys:
            L.append("- No private keys found in ~/.ssh")

    L += ["", "## System security", ""]
    L.append("- FileVault: %s · Firewall: %s" % (r.system.get("filevault", "unknown"),
                                               r.system.get("firewall", "unknown")))
    L.append("- For a full audit consider a dedicated tool (for example `fort`; low confidence, "
             "verify the project before installing).")

    if r.errors:
        L += ["", "## Analyzer errors", ""] + ["- %s" % e for e in r.errors]

    L += [
        "",
        "## How the estimates are computed",
        "",
        "- Alias/function/git alias: repetitions per month × (characters saved ÷ typing speed), "
        "typing speed 200–300 characters/min.",
        "- Repetitions per month = repetitions in the period × 30 ÷ period days.",
        "- zoxide: each `cd` to a frequent folder replaced by a jump saves 2–5 s.",
        "- Downloads: assumption of 2–6 searches/month losing 10–30 s each in a cluttered folder.",
        "- Only items repeated at least %d times are counted. Security fixes claim no time." % p["min_count"],
        "",
    ]
    return creds.scrub("\n".join(L))


def render_share(r):
    """Aggregates only: no paths, commands, host names, user names or key names."""
    lo, hi = r.total_minutes()
    counts = r.counts()
    L = [
        "# My Mac check-up with Let me cook",
        "",
        "- Time recoverable: **%s**" % frange((lo / 60.0, hi / 60.0), "h/month"),
        "- Suggestions: %d" % len(r.advices),
    ]
    for c in model.CATEGORIES:
        L.append("  - %s: %d" % (model.CATEGORY_LABELS[c], counts.get(c, 0)))
    L.append("- Security:")
    for label, val in _security_summary(r):
        L.append("  - %s: %s" % (label, val))
    L += ["", "Generated locally by letmecook %s: no network, no telemetry, read-only." % __version__,
          "", "Run your own check-up: %s" % PROJECT_URL, ""]
    return "\n".join(L)


def write_reports(out_dir, private_text, share_text):
    os.makedirs(out_dir, exist_ok=True)
    paths = []
    for name, text, mode in (("letmecook-report.md", private_text, 0o600),
                             ("letmecook-share.md", share_text, 0o644)):
        path = os.path.join(out_dir, name)
        # O_NOFOLLOW: refuse to write through a symlink planted at the report path.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        paths.append(path)
    return paths
