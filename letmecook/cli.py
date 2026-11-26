"""Command line: `letmecook checkup`."""

import argparse
import os
import re
import sys
import time

from . import __version__, creds, files, gitssh, history, model, report, system


def build_parser():
    p = argparse.ArgumentParser(
        prog="letmecook",
        description="Local, read-only check-up of your shell habits. No network, no telemetry.")
    p.add_argument("--version", action="version", version="letmecook " + __version__)
    sub = p.add_subparsers(dest="command")
    c = sub.add_parser("checkup", help="analyse history, Downloads, git/SSH and system security")
    c.add_argument("--out", default=".", metavar="DIR",
                   help="folder for letmecook-report.md and letmecook-share.md (default: .)")
    c.add_argument("--no-files", action="store_true", help="print to the terminal only")
    c.add_argument("--days", type=int, default=90, help="period to analyse (default: 90)")
    c.add_argument("--min-count", type=int, default=5,
                   help="minimum repetitions in the period to count an item (default: 5)")
    c.add_argument("--home", metavar="PATH", help="use another home folder (tests)")
    c.add_argument("--history", action="append", metavar="FILE",
                   help="history file to read (repeatable; replaces the defaults)")
    c.add_argument("--downloads", metavar="DIR", help="Downloads folder to inspect")
    c.add_argument("--ssh-dir", metavar="DIR", help="SSH folder to inspect")
    c.add_argument("--gitconfig", action="append", metavar="FILE",
                   help="global git config file (repeatable)")
    c.add_argument("--skip-system", action="store_true",
                   help="do not run the FileVault/firewall checks")
    return p


def _label(path, home):
    home = home.rstrip("/")
    if path == home:
        return "~"
    if path.startswith(home + "/"):
        return "~" + path[len(home):]
    return path


def _history_paths(args, home, real_home):
    if args.history:
        cands = list(args.history)
    else:
        cands = [os.path.join(home, ".zsh_history"), os.path.join(home, ".bash_history")]
        hf = os.environ.get("HISTFILE")
        if real_home and hf:
            cands.append(os.path.expanduser(hf))
    seen, out = set(), []
    for c in cands:
        try:
            if not os.path.isfile(c):
                continue
            rp = os.path.realpath(c)
        except OSError:
            continue
        if rp not in seen:
            seen.add(rp)
            out.append(c)
    return out


def _run(results, name, fn, *a, **kw):
    """Run one analyzer; on failure record only the exception type (no message,
    which could contain data from the analysed files)."""
    try:
        return fn(*a, **kw)
    except Exception as e:  # noqa: BLE001
        results.errors.append("%s: failed (%s)" % (name, type(e).__name__))
        return None


def checkup(args, runner=None, now=None, is_command=None):
    t0 = time.monotonic()
    now = time.time() if now is None else now
    real_home = args.home is None
    home = os.path.abspath(os.path.expanduser(args.home or "~"))
    r = model.Results(params={"days": args.days, "min_count": args.min_count})
    kw = {} if is_command is None else {"is_command": is_command}

    # 1-2. History + credentials
    sources = []
    for path in _history_paths(args, home, real_home):
        s = _run(r, "history", history.load_source, path, _label(path, home), args.days, now)
        if s:
            sources.append(s)
    r.sources = sources
    flagged = set()
    for s in sources:
        res = _run(r, "credentials", creds.scan_entries, s.all_entries, s.label)
        if res:
            r.findings.extend(res[0])
            flagged |= res[1]

    aliased, taken = {}, set()
    res = _run(r, "aliases", history.analyze_aliases, sources, flagged, args.min_count, **kw)
    if res:
        adv, aliased, taken = res
        r.advices.extend(adv)
    seq = _run(r, "sequences", history.analyze_sequences, sources, flagged, aliased,
               args.min_count, taken, **kw) or []
    r.advices.extend(seq)
    if aliased or seq:
        r.advices.append(history.you_should_use_advice())
    r.advices.extend(_run(r, "navigation", history.analyze_cd, sources, flagged, args.min_count) or [])
    r.advices.extend(_run(r, "shell", history.analyze_venv, sources, flagged, args.min_count) or [])
    r.advices.extend(_run(r, "shell", history.history_settings_advice, sources) or [])

    if r.findings:
        kinds = sorted(set(f.type for f in r.findings))
        r.advices.append(model.Advice(
            category="credentials",
            title="Credentials typed in your shell history",
            problem="%d possible credential(s) (%s) are stored in plain text in your history."
            % (len(r.findings), ", ".join(kinds)),
            tool="Key rotation at the provider + zsh history options; full scan: gitleaks or Bagel",
            apply=[
                "Rotate (revoke and recreate) every key listed in the table below",
                "Add to ~/.zshrc:  setopt HIST_IGNORE_SPACE   # commands starting with a space are not saved",
                "Add to ~/.zshrc:  HISTORY_IGNORE='(*TOKEN*|*SECRET*|*PASSWORD*|*API_KEY*)'",
                "Optional full scan:  brew install gitleaks && gitleaks dir ~/.zsh_history",
            ],
            remove=["Delete the added lines from ~/.zshrc (rotated keys cannot be restored)"],
            details=["Locations and masked values are in the 'Credentials in shell history' section."],
            security=True,
        ))

    # 3. Downloads
    dl_path = args.downloads or os.path.join(home, "Downloads")
    r.downloads = _run(r, "downloads", files.scan_downloads, dl_path, now) or {"status": "unknown"}
    r.advices.extend(_run(r, "downloads", files.downloads_advice, r.downloads, args.min_count) or [])

    # 4. git + SSH
    if args.gitconfig:
        gpaths = list(args.gitconfig)
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME") if real_home else None
        gpaths = [os.path.join(home, ".gitconfig"),
                  os.path.join(xdg or os.path.join(home, ".config"), "git", "config")]
    cfg = _run(r, "git", gitssh.read_gitconfig, gpaths)
    git_exclude = set(flagged)
    for s in sources:  # commands already covered by a proposed shell alias
        for e in s.entries:
            if history.normalize(e.cmd) in aliased:
                git_exclude.add(e.cmd)
    ssh_dir = args.ssh_dir or os.path.join(home, ".ssh")
    ssh_label = ssh_dir if args.ssh_dir else "~/.ssh"
    res = _run(r, "git", gitssh.analyze_git, cfg, sources, git_exclude, args.min_count,
               ssh_dir=ssh_dir, ssh_label=ssh_label)
    if res:
        r.advices.extend(res[0])
        r.git = res[1]
    r.ssh_keys = _run(r, "ssh", gitssh.scan_ssh, ssh_dir)
    r.advices.extend(_run(r, "ssh", gitssh.ssh_advice, r.ssh_keys) or [])

    # 5. System
    if args.skip_system:
        r.system = {"filevault": "unknown", "firewall": "unknown"}
    else:
        r.system = _run(r, "system", system.check_system, runner or system.default_runner) or {}
        r.advices.extend(_run(r, "system", system.system_advice, r.system) or [])

    order = {c: i for i, c in enumerate(model.CATEGORIES)}
    r.advices.sort(key=lambda a: order.get(a.category, 99))
    r.elapsed = time.monotonic() - t0
    return r


def _terminal(text, stream):
    tty = hasattr(stream, "isatty") and stream.isatty() and not os.environ.get("NO_COLOR")
    if tty:
        text = re.sub(r"(?m)^(#+ .*)$", "\033[1m\\1\033[0m", text)
    stream.write(text + "\n")


def main(argv=None, runner=None, now=None, stdout=None, is_command=None):
    stdout = stdout or sys.stdout
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command != "checkup":
        parser.print_help(stdout)
        return 2
    if args.days < 1 or args.min_count < 1:
        parser.error("--days and --min-count must be >= 1")
    r = checkup(args, runner=runner, now=now, is_command=is_command)
    private = report.render_private(r)
    share = report.render_share(r)
    _terminal(private, stdout)
    if not args.no_files:
        try:
            paths = report.write_reports(os.path.abspath(args.out), private, share)
        except OSError as e:
            stdout.write("Could not write the reports (%s).\n" % type(e).__name__)
            return 1
        stdout.write("\nPrivate report: %s\nShareable summary: %s\n" % tuple(paths))
    return 0
