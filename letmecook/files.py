"""Downloads folder: counts, size and age of top-level items (metadata only)."""

import os
from collections import Counter

from . import model

INSTALLER_EXT = {".dmg", ".pkg", ".zip"}

ORGANIZE_YAML = """rules:
  - name: "Archive old installers and archives"
    locations: ~/Downloads
    filters:
      - extension: [dmg, pkg, zip]
      - lastmodified:
          days: 30
          mode: older
    actions:
      - move: ~/Downloads/_archive/"""


def human_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0
    return "%.1f TB" % n


def scan_downloads(path, now):
    """Read only file metadata (lstat) of the top level. Never opens files."""
    try:
        entries = list(os.scandir(path))
    except OSError:
        return {"status": "unknown"}
    info = {"status": "ok", "files": 0, "dirs": 0, "size": 0, "old30": 0, "old90": 0,
            "ext": Counter(), "installers_old": 0, "installers_old_size": 0}
    for e in entries:
        if e.name.startswith("."):
            continue
        try:
            st = e.stat(follow_symlinks=False)
            if e.is_dir(follow_symlinks=False):
                info["dirs"] += 1
                continue
            if not e.is_file(follow_symlinks=False):
                continue
        except OSError:
            continue
        age = (now - st.st_mtime) / 86400.0
        ext = os.path.splitext(e.name)[1].lower() or "(none)"
        info["files"] += 1
        info["size"] += st.st_size
        info["ext"][ext] += 1
        if age > 30:
            info["old30"] += 1
            if ext in INSTALLER_EXT:
                info["installers_old"] += 1
                info["installers_old_size"] += st.st_size
        if age > 90:
            info["old90"] += 1
    return info


def downloads_advice(info, min_count):
    if info.get("status") != "ok" or info["old30"] < min_count:
        return []
    top = ", ".join("%s %d" % (k, v) for k, v in info["ext"].most_common(5))
    details = [
        "Files: %d (%s), folders: %d" % (info["files"], human_size(info["size"]), info["dirs"]),
        "Older than 30 days: %d · older than 90 days: %d" % (info["old30"], info["old90"]),
        "Old .dmg/.pkg/.zip (>30 days): %d (%s)"
        % (info["installers_old"], human_size(info["installers_old_size"])),
        "Top extensions: %s" % top,
    ]
    return [model.Advice(
        category="downloads",
        title="Tidy Downloads automatically with organize",
        problem="%d files in Downloads are older than 30 days; a cluttered folder slows down "
        "finding what you need." % info["old30"],
        tool="organize (organize-tool, via pipx)",
        apply=[
            "pipx install organize-tool",
            "organize edit   # paste this rule:\n" + ORGANIZE_YAML,
            "organize sim    # preview: nothing is moved",
            "organize run    # apply when the preview looks right",
        ],
        remove=["pipx uninstall organize-tool   (moved files stay in ~/Downloads/_archive/)"],
        minutes=model.downloads_minutes(),
        details=details,
    )]
