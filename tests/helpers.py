"""Fake data builders. Every value here is invented."""

import base64
import os
import struct

NOW = 1_800_000_000  # fixed "now" for deterministic tests
DAY = 86400


def fake_github_token():
    # built at runtime so no secret-looking literal sits in the repo
    return "gh" + "p_" + "Zq9" * 12  # 36 chars body


def zsh_line(ts, cmd):
    return ": %d:0;%s\n" % (ts, cmd)


def write(path, data, mode="w"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, mode) as f:
        f.write(data)


def openssh_key(cipher, marker="FAKEKEYBODYMARKER"):
    blob = b"openssh-key-v1\x00" + struct.pack(">I", len(cipher)) + cipher
    blob += struct.pack(">I", 4) + b"none" + b"\x00" * 40 + marker.encode()
    b64 = base64.b64encode(blob).decode()
    lines = [b64[i:i + 70] for i in range(0, len(b64), 70)]
    return ("-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(lines)
            + "\n-----END OPENSSH PRIVATE KEY-----\n")


def pem_key(encrypted, marker="FAKEPEMBODYMARKER"):
    head = "-----BEGIN RSA PRIVATE KEY-----\n"
    if encrypted:
        head += "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00000000000000000000000000000000\n\n"
    return head + "MIIfake" + marker + "\n-----END RSA PRIVATE KEY-----\n"


def snapshot(root):
    out = {}
    for dp, dns, fns in os.walk(root):
        for n in dns + fns:
            p = os.path.join(dp, n)
            st = os.lstat(p)
            out[os.path.relpath(p, root)] = (st.st_size, st.st_mtime_ns, st.st_mode)
    return out


def build_fake_home(base):
    """A fake home with history, Downloads, ~/.ssh and ~/.gitconfig."""
    home = os.path.join(base, "fakeuser")
    lines = []
    ts = NOW - 30 * DAY
    for i in range(10):
        lines.append(zsh_line(ts + i * DAY, "docker compose up -d"))
        lines.append(zsh_line(ts + i * DAY + 10, "git pull --rebase"))
        lines.append(zsh_line(ts + i * DAY + 20, "make test-all"))
        lines.append(zsh_line(ts + i * DAY + 30, "cd ~/projects/secretproject"))
        lines.append(zsh_line(ts + i * DAY + 40, "git status"))
        lines.append(zsh_line(ts + i * DAY + 50, 'git commit -m "change %d"' % i))
    lines.append(zsh_line(NOW - DAY, "export GITHUB_TOKEN=" + fake_github_token()))
    lines.append(zsh_line(NOW - DAY + 5, "mysql -u root -pHunter2Fake db"))
    write(os.path.join(home, ".zsh_history"), "".join(lines))
    write(os.path.join(home, ".gitconfig"), "[user]\n\tname = Fake Person\n[alias]\n\tst = status\n")
    write(os.path.join(home, ".ssh", "id_fakeplain"), openssh_key(b"none"))
    write(os.path.join(home, ".ssh", "id_fakeplain.pub"), "ssh-ed25519 AAAAfake fake@fakehost\n")
    write(os.path.join(home, ".ssh", "id_fakelocked"), openssh_key(b"aes256-ctr"))
    write(os.path.join(home, ".ssh", "known_hosts"), "fakehost ssh-ed25519 AAAAfake\n")
    dl = os.path.join(home, "Downloads")
    for i in range(7):
        p = os.path.join(dl, "installer%d.dmg" % i)
        write(p, "x" * 100)
        os.utime(p, (NOW - 100 * DAY, NOW - 100 * DAY))
    write(os.path.join(dl, "recent.pdf"), "y" * 10)
    os.utime(os.path.join(dl, "recent.pdf"), (NOW - DAY, NOW - DAY))
    return home


def fake_runner_off(cmd):
    if "fdesetup" in cmd[0]:
        return "FileVault is Off.\n"
    if "socketfilterfw" in cmd[0]:
        return "Firewall is disabled. (State = 0)\n"
    return None
