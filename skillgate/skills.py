"""Skill discovery, content hashing and the approval lockfile."""
import hashlib
import json
import os
import re
import stat
import tempfile
import time
from pathlib import Path

HOME = Path.home()
CLAUDE_DIR = Path(os.environ.get("CLAUDE_CONFIG_DIR") or HOME / ".claude")
STATE_DIR = Path(os.environ.get("SKILLGATE_HOME") or HOME / ".config" / "skillgate")
LOCK_PATH = STATE_DIR / "lock.json"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MAX_FILES = 20000


def is_wsl(osrelease="/proc/sys/kernel/osrelease"):
    try:
        return "microsoft" in Path(osrelease).read_text().lower()
    except OSError:
        return False


def sanitize(text, limit=300):
    """Strip control/bidi characters so untrusted strings can't drive the terminal."""
    out = "".join(c if c.isprintable() and not 0x202A <= ord(c) <= 0x202E
                  and not 0x2066 <= ord(c) <= 0x2069 else "?" for c in str(text))
    return out if len(out) <= limit else out[:limit] + "..."


def read_frontmatter(skill_md):
    # shortcut: flat `key: value` and `- item` lists only; full YAML needs a dependency.
    try:
        text = Path(skill_md).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    meta, key = {}, None
    for line in text[3:end if end > 0 else 0].splitlines():
        m = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", line)
        if m:
            key, val = m.group(1), m.group(2).strip()
            if val[:1] not in ("'", '"'):
                val = re.sub(r"\s+#.*$", "", val)  # YAML inline comment
            meta[key] = val.strip("'\"") if val else []
        elif key and line.strip().startswith("- ") and isinstance(meta.get(key), list):
            meta[key].append(line.strip()[2:].strip().strip("'\""))
    return meta


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def file_map(root):
    """Map relative path -> content fingerprint. Symlinks are recorded, never followed."""
    root = Path(root)
    st = os.lstat(root)
    out = {}
    if stat.S_ISLNK(st.st_mode) and root.is_dir():
        out["."] = "link:" + os.readlink(root)  # pin the link target and its contents
    elif not stat.S_ISDIR(st.st_mode):
        return {root.name: _fingerprint(root, st)}
    def fail(err):
        raise err  # an unreadable dir (e.g. chmod 000) must not silently drop out of the pin

    for dirpath, dirnames, filenames in os.walk(root, onerror=fail):
        dirnames.sort()
        for name in dirnames + filenames:
            p = os.path.join(dirpath, name)
            st = os.lstat(p)
            if stat.S_ISDIR(st.st_mode) or _is_in_use_marker(root, p, st):
                continue
            out[os.path.relpath(p, root)] = _fingerprint(p, st)
            if len(out) > MAX_FILES:
                raise ValueError(f"{root}: more than {MAX_FILES} files")
    return out


IN_USE = re.compile(rb'\{"pid":\d+,"procStart":"\d+"\}')


def _is_in_use_marker(root, path, st):
    """Claude Code's per-session plugin marker; pinning it would block plugins every new session.

    Strict: only `.in_use/<digits>` holding exactly that small JSON, so no code can hide there.
    """
    if not (stat.S_ISREG(st.st_mode) and st.st_size <= 100
            and re.fullmatch(r"\.in_use/\d+", os.path.relpath(path, root))):
        return False
    with open(path, "rb") as f:
        return bool(IN_USE.fullmatch(f.read()))


def _fingerprint(path, st):
    if stat.S_ISLNK(st.st_mode):
        target = os.readlink(path)
        real = os.path.realpath(path)
        # pin the content behind file links too, or the target could change under a stable link
        return f"link:{target}:" + (sha256_file(real) if os.path.isfile(real) else "-")
    if stat.S_ISREG(st.st_mode):
        return ("x:" if st.st_mode & 0o111 else "f:") + sha256_file(path)
    return "special"


def tree_hash(fmap):
    return hashlib.sha256(json.dumps(fmap, sort_keys=True).encode()).hexdigest()


def diff_maps(old, new, prefix=""):
    """Return sorted 'added/removed/changed' lines for paths under prefix."""
    keys = {k for k in old.keys() | new.keys() if k.startswith(prefix)}
    out = []
    for k in sorted(keys):
        if k not in old:
            out.append(f"added   {k}")
        elif k not in new:
            out.append(f"removed {k}")
        elif old[k] != new[k]:
            out.append(f"changed {k}")
    return out


# ---------- discovery ----------

def _installed_plugins():
    try:
        data = json.loads((CLAUDE_DIR / "plugins" / "installed_plugins.json").read_text())
    except (OSError, ValueError):
        return {}
    out = {}
    for key, installs in (data.get("plugins") or {}).items():
        for inst in installs or []:
            path = inst.get("installPath")
            if path and Path(path).is_dir():
                out.setdefault(key.split("@")[0], []).append(Path(path))
    return out


def _skill_roots(cwd):
    """(.claude dir, source label) pairs Claude Code reads skills/commands from."""
    roots = [(CLAUDE_DIR, "user")]
    if cwd:
        p = Path(cwd).resolve()
        for d in [p, *p.parents]:
            if (d / ".claude").is_dir() and d / ".claude" != CLAUDE_DIR:
                roots.append((d / ".claude", "project"))
            if d == HOME:
                break
    return roots


def discover(cwd=None):
    """Every lockable unit: {'path', 'kind', 'names'}. Plugins lock as a whole directory."""
    units = []
    for base, _src in _skill_roots(cwd):
        for skill_md in sorted((base / "skills").glob("*/SKILL.md")):
            d = skill_md.parent
            names = {d.name, read_frontmatter(skill_md).get("name") or d.name}
            units.append({"path": str(d), "kind": "skill", "names": sorted(n for n in names if isinstance(n, str))})
        for cmd in sorted((base / "commands").glob("*.md")):
            units.append({"path": str(cmd), "kind": "command", "names": [cmd.stem]})
    for plugin, paths in _installed_plugins().items():
        for p in paths:
            units.append({"path": str(p), "kind": "plugin", "names": [plugin]})
    return units


def resolve(name, cwd=None):
    """Every (unit, subpath) an invoked skill/command name could load from.

    All of them must pass: Claude Code's precedence rules may pick any. Empty = not file-backed (built-in).
    """
    out = []
    for u in discover(cwd):
        if ":" in name and u["kind"] == "plugin" and name.split(":")[0] in u["names"]:
            root, short = Path(u["path"]), name.split(":", 1)[1]
            subs = [s for s in (f"skills/{short}/", f"commands/{short}.md") if os.path.lexists(root / s.rstrip("/"))]
            out += [(u, s) for s in subs] or [(u, "")]  # unknown layout: verify the whole plugin
        elif ":" not in name and u["kind"] in ("skill", "command") and name in u["names"]:
            out.append((u, ""))
    return out


# ---------- lockfile ----------

def load_lock():
    try:
        data = json.loads(LOCK_PATH.read_text())
        return data if isinstance(data.get("units"), dict) else {"units": {}}
    except (OSError, ValueError):
        return {"units": {}}


def save_lock(lock):
    STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".lock-")
    with os.fdopen(fd, "w") as f:
        json.dump(lock, f, indent=1, sort_keys=True)
    os.replace(tmp, LOCK_PATH)


def approve(lock, unit, note=""):
    fmap = file_map(unit["path"])
    lock["units"][unit["path"]] = {
        "kind": unit["kind"], "names": unit["names"], "hash": tree_hash(fmap),
        "files": fmap, "approved_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "note": note,
    }


def _current_map(root, subpath):
    if not subpath:
        return file_map(root)
    target = Path(root) / subpath
    if not os.path.lexists(target):
        return {}
    if subpath.endswith("/"):
        return {subpath + k: v for k, v in file_map(target).items()}
    return {subpath: _fingerprint(target, os.lstat(target))}


def check(lock, unit, subpath=""):
    """Return (ok, reason). Verifies only `subpath` when given, else the whole unit."""
    entry = lock["units"].get(unit["path"])
    if not entry:
        return False, "not approved"
    try:
        current = _current_map(unit["path"], subpath)
    except (OSError, ValueError) as e:
        return False, f"unreadable: {e}"
    if not subpath and tree_hash(current) == entry["hash"]:
        return True, "pinned"
    changes = diff_maps(entry["files"], current, subpath)
    if changes:
        return False, "changed since approval: " + "; ".join(changes[:8])
    return True, "pinned"
