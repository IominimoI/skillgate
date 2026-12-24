"""Merge skillgate's settings into Claude Code's settings.json, and remove exactly what was added.

Install never changes or removes an existing value: it only adds missing keys and list items,
and records each addition in a manifest. Uninstall reverts only recorded additions, plus any
hook that still points at skillgate (those fail closed and must not outlive the program).
"""
import json
import os
import secrets
import shutil
import stat
import tempfile
import time
from pathlib import Path

from . import skills


def settings_path():
    return skills.CLAUDE_DIR / "settings.json"


def manifest_path():
    return skills.STATE_DIR / "installed-settings.json"


def merge(cur, snip, path=()):
    """Add snip into cur in place without touching existing values. Returns (records, conflicts)."""
    records, conflicts = [], []
    for k, v in snip.items():
        p = [*path, k]
        if k not in cur:
            if not isinstance(v, (dict, list)):
                cur[k] = v
                records.append({"op": "set", "path": p, "value": v})
                continue
            cur[k] = type(v)()
            records.append({"op": "created", "path": p})
        if isinstance(v, dict) and isinstance(cur[k], dict):
            r, c = merge(cur[k], v, p)
            records += r
            conflicts += c
        elif isinstance(v, list) and isinstance(cur[k], list):
            for item in v:
                if item not in cur[k]:
                    cur[k].append(item)
                    records.append({"op": "item", "path": p, "value": item})
        elif cur[k] != v:
            conflicts.append(f"{'.'.join(p)} is {json.dumps(cur[k])}; left unchanged (skillgate suggests {json.dumps(v)})")
    return records, conflicts


def _parent(cur, path):
    node = cur
    for k in path[:-1]:
        node = node.get(k) if isinstance(node, dict) else None
    return node if isinstance(node, dict) else None


def unmerge(cur, records, bin_paths):
    """Revert recorded additions in place. Values the user changed since install are left alone."""
    hooks = cur.get("hooks")
    if isinstance(hooks, dict):  # safety net: drop every handler that runs skillgate, even if edited
        for event, groups in list(hooks.items()):
            if not isinstance(groups, list):
                continue
            kept = []
            for g in groups:
                if isinstance(g, dict) and isinstance(g.get("hooks"), list):
                    g["hooks"] = [h for h in g["hooks"] if not (isinstance(h, dict) and h.get("command") in bin_paths)]
                    if not g["hooks"]:
                        continue
                kept.append(g)
            hooks[event] = kept
    for r in reversed(records):  # reversed: items before the containers they were added to
        parent, key = _parent(cur, r["path"]), r["path"][-1]
        if parent is None or key not in parent:
            continue
        if r["op"] == "set" and parent[key] == r["value"]:
            del parent[key]
        elif r["op"] == "item" and isinstance(parent[key], list) and r["value"] in parent[key]:
            parent[key].remove(r["value"])
        elif r["op"] == "created" and parent[key] in ({}, []):
            del parent[key]


def read_settings(path):
    """Return (data, existed). Raises ValueError on invalid JSON so nothing gets overwritten."""
    if not path.exists():
        return {}, False
    data = json.loads(path.read_text())
    if not isinstance(data, dict):
        raise ValueError("top level is not a JSON object")
    return data, True


def write_settings(path, data, text=None):
    """Back up, then replace atomically with data (or exact text). Returns the backup path, or None."""
    real = Path(os.path.realpath(path))  # write through dotfile-manager symlinks, don't replace them
    real.parent.mkdir(parents=True, exist_ok=True)
    backup = None
    if real.exists():
        backup = real.with_name(f"{real.name}.skillgate-bak-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}")
        shutil.copy2(real, backup)
    fd, tmp = tempfile.mkstemp(dir=real.parent, prefix=".settings-skillgate-")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text if text is not None else json.dumps(data, indent=2) + "\n")
        if real.exists():
            os.chmod(tmp, stat.S_IMODE(real.stat().st_mode))
        json.loads(Path(tmp).read_text())  # never install a file Claude Code can't parse
        os.replace(tmp, real)
    except BaseException:
        os.unlink(tmp)
        raise
    return backup


def load_manifest():
    try:
        return json.loads(manifest_path().read_text())
    except (OSError, ValueError):
        return None


def save_manifest(path, existed, bin_path, records, backup=None):
    old = load_manifest() or {}
    m = {"settings": str(path), "bin": bin_path, "created_file": old.get("created_file", not existed),
         "backup": old.get("backup", str(backup) if backup else None),
         "records": old.get("records", []) + records}
    skills.STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=skills.STATE_DIR, prefix=".manifest-")
    with os.fdopen(fd, "w") as f:
        json.dump(m, f, indent=1)
    os.replace(tmp, manifest_path())


def uninstall(bin_path):
    """Revert recorded changes. Returns a human-readable status line."""
    m = load_manifest() or {"settings": str(settings_path()), "bin": bin_path, "created_file": False, "records": []}
    path = Path(m["settings"])
    try:
        cur, existed = read_settings(path)
    except ValueError as e:
        raise SystemExit(f"{path} is not valid JSON ({e}); fix it first, nothing changed")
    if not existed:
        status = f"{path} does not exist; nothing to remove"
    else:
        before = json.dumps(cur, sort_keys=True)
        unmerge(cur, m["records"], {m["bin"], bin_path})
        if json.dumps(cur, sort_keys=True) == before:
            status = f"nothing of skillgate's left in {path}"
        elif m["created_file"] and not cur:
            backup = write_settings(path, cur)
            os.unlink(os.path.realpath(path))
            status = f"removed {path} (skillgate created it; backup: {backup})"
        else:
            text = None
            try:  # nothing else changed since install: restore the original bytes, formatting included
                original = Path(m.get("backup") or "").read_text()
                text = original if json.loads(original) == cur else None
            except (OSError, ValueError):
                pass
            status = f"removed skillgate's entries from {path} (backup: {write_settings(path, cur, text)})"
    try:
        manifest_path().unlink()
    except OSError:
        pass
    return status
