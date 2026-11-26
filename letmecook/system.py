"""macOS security checks with read-only commands, no sudo."""

import subprocess
import sys

from . import model

FILEVAULT_CMD = ["/usr/bin/fdesetup", "status"]
FIREWALL_CMD = ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"]


def default_runner(cmd):
    """Run a read-only command. Returns output text or None on any failure."""
    if sys.platform != "darwin":
        return None
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, universal_newlines=True, timeout=5)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    if p.returncode != 0:
        return None
    return p.stdout or ""


def _safe(runner, cmd):
    try:
        return runner(cmd)
    except Exception:
        return None


def check_system(runner=default_runner):
    out = {"filevault": "unknown", "firewall": "unknown"}
    fv = _safe(runner, FILEVAULT_CMD)
    if fv:
        low = fv.lower()
        if "filevault is on" in low:
            out["filevault"] = "on"
        elif "filevault is off" in low:
            out["filevault"] = "off"
    fw = _safe(runner, FIREWALL_CMD)
    if fw:
        low = fw.lower()
        if "disabled" in low or "state = 0" in low:
            out["firewall"] = "off"
        elif "enabled" in low or "state = 1" in low or "state = 2" in low:
            out["firewall"] = "on"
    return out


def system_advice(info):
    adv = []
    if info.get("filevault") == "off":
        adv.append(model.Advice(
            category="system",
            title="Turn on FileVault disk encryption",
            problem="FileVault is off: anyone with physical access to the disk can read your files.",
            tool="FileVault (built into macOS)",
            apply=["System Settings → Privacy & Security → FileVault → Turn On… "
                   "(store the recovery key safely)"],
            remove=["System Settings → Privacy & Security → FileVault → Turn Off…"],
            security=True,
        ))
    if info.get("firewall") == "off":
        adv.append(model.Advice(
            category="system",
            title="Turn on the macOS firewall",
            problem="The application firewall is off: incoming connections to apps are not filtered.",
            tool="macOS application firewall (built in)",
            apply=["System Settings → Network → Firewall → turn on"],
            remove=["System Settings → Network → Firewall → turn off"],
            security=True,
        ))
    return adv
