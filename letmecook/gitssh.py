"""Global git config and SSH private keys (header only, never the key body)."""

import base64
import os
import re
import struct

from . import history, model

GIT_SUB_RE = re.compile(r"^git\s+([a-z][a-z\-]{1,30})(?:\s|$)")
ABBREV = {
    "status": "st", "checkout": "co", "commit": "ci", "branch": "br", "switch": "sw",
    "rebase": "rb", "cherry-pick": "cp", "diff": "df", "pull": "pl", "push": "ps",
    "fetch": "fe", "stash": "sh", "merge": "mg", "restore": "rs", "remote": "rmt",
}
SKIP_SSH = {"known_hosts", "known_hosts.old", "config", "authorized_keys",
            "authorized_keys2", "environment"}
HEADER_BYTES = 512


def parse_gitconfig(text):
    """Minimal git-config parser -> {'section.sub.key': value} (lowercase keys)."""
    cfg, section = {}, ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        m = re.match(r'^\[\s*([A-Za-z0-9.\-]+)(?:\s+"(.*)")?\s*\]', line)
        if m:
            section = m.group(1).lower()
            if m.group(2) is not None:
                section += "." + m.group(2)
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            v = re.split(r"\s[#;]", v, maxsplit=1)[0].strip().strip('"')
        else:
            k, v = line, "true"
        cfg["%s.%s" % (section, k.strip().lower())] = v
    return cfg


def read_gitconfig(paths):
    cfg, found = {}, False
    for p in paths:
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                cfg.update(parse_gitconfig(f.read()))
            found = True
        except OSError:
            continue
    return cfg if found else None


def _truthy(v):
    return str(v).lower() in ("true", "yes", "on", "1")


PUBKEY_PREFERENCE = ("id_ed25519.pub", "id_ecdsa.pub", "id_rsa.pub")


def find_pubkey(ssh_dir):
    """Name of the public key to sign with: '' if none exists, None if unknown."""
    if not ssh_dir:
        return None
    try:
        pubs = sorted(n for n in os.listdir(ssh_dir)
                      if n.endswith(".pub") and os.path.isfile(os.path.join(ssh_dir, n)))
    except OSError:
        return None
    for n in PUBKEY_PREFERENCE:
        if n in pubs:
            return n
    return pubs[0] if pubs else ""


def _signing_steps(pubkey, ssh_label):
    """Apply/remove commands for SSH signing, creating a key first if none exists."""
    final = ["git config --global commit.gpgsign true",
             "Add the same public key as a *signing key* on your git host"]
    remove = ["git config --global --unset commit.gpgsign",
              "git config --global --unset user.signingkey",
              "git config --global --unset gpg.format"]
    if pubkey is None:
        key = "%s/<your key>.pub   # path of your public key" % ssh_label
        return ["git config --global gpg.format ssh",
                "git config --global user.signingkey " + key] + final, remove
    if pubkey == "":
        key = "%s/id_ed25519.pub" % ssh_label
        return (["ssh-keygen -t ed25519 -C \"<your email>\"   # no key found: creates one, "
                 "you type a passphrase",
                 "git config --global gpg.format ssh",
                 "git config --global user.signingkey " + key] + final,
                remove + ["The new key can be deleted if unused:  rm %s/id_ed25519 %s"
                          % (ssh_label, key)])
    return (["git config --global gpg.format ssh",
             "git config --global user.signingkey %s/%s" % (ssh_label, pubkey)] + final, remove)


def analyze_git(cfg, sources, exclude, min_count, ssh_dir=None, ssh_label="~/.ssh"):
    """Missing aliases for frequent git subcommands + commit signing."""
    info = {"config": cfg is not None, "signing": None, "aliases": 0}
    cfg = cfg or {}
    aliases = {k[len("alias."):]: v for k, v in cfg.items() if k.startswith("alias.")}
    info["aliases"] = len(aliases)
    covered = set(aliases)
    for v in aliases.values():
        if v and not v.startswith("!"):
            covered.add(v.split()[0])

    def key(n):
        m = GIT_SUB_RE.match(n)
        return m.group(1) if m else None

    counts, monthly = history._rates(sources, key, exclude)
    advices = []
    used_names = set(aliases)
    git_total = sum(counts.values())
    for sub, cnt in counts.most_common(8):
        if cnt < min_count or sub in covered or len(sub) < 4:
            continue
        name = ABBREV.get(sub, sub[:2])
        while name in used_names:
            name = name + sub[len(name) % len(sub)]
        used_names.add(name)
        saved = len(sub) - len(name)
        if model.typing_minutes(monthly[sub], saved)[1] < history.MIN_MINUTES:
            continue
        advices.append(model.Advice(
            category="git",
            title="Git alias for `git %s`" % sub,
            problem="`git %s` was used %d times in the period (about %.0f/month) "
            "and has no alias." % (sub, cnt, monthly[sub]),
            tool="git aliases (built into git)",
            apply=["git config --global alias.%s %s" % (name, sub)],
            remove=["git config --global --unset alias.%s" % name],
            minutes=model.typing_minutes(monthly[sub], saved),
        ))
    signing = _truthy(cfg.get("commit.gpgsign", "false"))
    info["signing"] = signing if info["config"] else None
    if not signing and (info["config"] or git_total >= min_count):
        apply, remove = _signing_steps(find_pubkey(ssh_dir), ssh_label)
        advices.append(model.Advice(
            category="git",
            title="Sign your commits (SSH signing)",
            problem="commit.gpgsign is not enabled%s: your commits are unsigned and "
            "anyone can author commits in your name."
            % ("" if cfg.get("gpg.format") else " and gpg.format is not set"),
            tool="git SSH signing (git >= 2.34, no extra software)",
            apply=apply,
            remove=remove,
            security=True,
        ))
    return advices, info


def key_status(path):
    """'encrypted' | 'unencrypted' | 'unknown' | None (not a private key).

    Reads only the first HEADER_BYTES bytes: for OpenSSH keys the cipher name
    sits right after the magic string; for PEM keys encryption is declared in
    the header lines. The key material is never printed or stored.
    """
    try:
        with open(path, "rb") as f:
            head = f.read(HEADER_BYTES)
    except OSError:
        return "unknown" if os.path.basename(path).startswith("id_") else None
    try:
        if head.startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----"):
            body = b"".join(head.split(b"\n")[1:3]).strip()
            chunk = body[:64]
            chunk = chunk[: len(chunk) - len(chunk) % 4]
            data = base64.b64decode(chunk)
            magic = b"openssh-key-v1\x00"
            if not data.startswith(magic) or len(data) < len(magic) + 4:
                return "unknown"
            (n,) = struct.unpack(">I", data[len(magic):len(magic) + 4])
            cipher = data[len(magic) + 4:len(magic) + 4 + n]
            return "unencrypted" if cipher == b"none" else "encrypted"
        if re.match(rb"-----BEGIN (RSA |DSA |EC )?PRIVATE KEY-----", head):
            first_lines = b"\n".join(head.split(b"\n")[:4])
            return "encrypted" if b"ENCRYPTED" in first_lines else "unencrypted"
        if head.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
            return "encrypted"
        return None
    except Exception:  # malformed header: do not leak anything
        return "unknown"
    finally:
        head = None


def scan_ssh(ssh_dir):
    """List private keys and their passphrase status. Names stay private."""
    try:
        names = sorted(os.listdir(ssh_dir))
    except OSError:
        return None
    keys = []
    for name in names:
        if name in SKIP_SSH or name.endswith((".pub", ".sock", ".old")) or name.startswith("."):
            continue
        p = os.path.join(ssh_dir, name)
        try:
            if not os.path.isfile(p) or os.path.getsize(p) > 1024 * 1024:
                continue
        except OSError:
            continue
        status = key_status(p)
        if status:
            keys.append({"name": name, "status": status})
    return keys


def ssh_advice(keys):
    if not keys:
        return []
    out = []
    for k in keys:
        if k["status"] != "unencrypted":
            continue
        out.append(model.Advice(
            category="ssh",
            title="SSH key without passphrase: %s" % k["name"],
            problem="Anyone who copies this file (backup, stolen laptop, malware) can use the key.",
            tool="ssh-keygen (built into macOS) + macOS Keychain",
            apply=[
                "ssh-keygen -p -f ~/.ssh/%s   # you type the new passphrase" % k["name"],
                "ssh-add --apple-use-keychain ~/.ssh/%s   # optional: remember it in Keychain"
                % k["name"],
            ],
            remove=["ssh-keygen -p -f ~/.ssh/%s   # set an empty passphrase (not recommended)"
                    % k["name"]],
            security=True,
        ))
    return out
