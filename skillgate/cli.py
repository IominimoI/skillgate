"""skillgate command line."""
import argparse
import json
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path

from . import hook, scan, skills

SEV_MARK = {"high": "HIGH", "medium": "MED ", "low": "low ", "info": "info"}
BIN = Path(__file__).resolve().parent.parent / "bin" / "skillgate"


def _print_findings(findings, show_info=True):
    for f in sorted(findings, key=lambda f: scan.SEV_ORDER.get(f["severity"], 9)):
        if f["severity"] == "info" and not show_info:
            continue
        where = f" {f['file']}:{f['line']}" if f.get("file") else ""
        print(f"  [{SEV_MARK.get(f['severity'], '?')}] {f['rule']}{skills.sanitize(where, 120)}  "
              f"{skills.sanitize(f['detail'], 200)}")


def agent_safe(x, limit=64):
    """--agent output lands in Claude's context: inert identifiers only, never free text from a skill."""
    return re.sub(r"[^A-Za-z0-9._:/-]", "_", str(x))[:limit]


def _agent_findings(findings):
    for f in sorted(findings, key=lambda f: scan.SEV_ORDER.get(f["severity"], 9)):
        if f["severity"] != "info":
            where = f" {agent_safe(f['file'])}:{int(f.get('line') or 0)}" if f.get("file") else ""
            print(f"{agent_safe(f['severity'], 8)} {agent_safe(f['rule'], 32)}{where}")


def _confirm(question):
    if not sys.stdin.isatty():
        print(f"{question} -> refusing: needs an interactive terminal")
        return False
    return input(f"{question} [y/N] ").strip().lower() == "y"


def _known_names():
    return {n for u in skills.discover(Path.cwd()) for n in u["names"]}


def cmd_scan(a):
    findings = scan.scan(a.path, _known_names())
    if a.agent:
        _agent_findings(findings)
    else:
        _print_findings(findings)
    print(scan.summarize(findings))
    return 1 if any(f["severity"] == "high" for f in findings) else 0


def _run_detonation(path, a):
    from .detonate import detonate
    print(f"detonating {path} ({'scripts only' if a.scripts_only else 'scripts + claude -p agent'}) ...")
    rep = detonate(path, agent=not a.scripts_only, timeout=a.timeout, keep=a.keep)
    _print_findings(rep["findings"], show_info=a.verbose)
    if rep["timed_out"]:
        print("  (run hit the timeout and was killed)")
    print(f"VERDICT: {rep['verdict']}\nreport: {rep['report_path']}" + (f"\nrun dir: {rep['run_dir']}" if a.keep else ""))
    return rep


def cmd_detonate(a):
    rep = _run_detonation(a.path, a)
    return 1 if rep["verdict"].startswith(("MALICIOUS", "SUSPICIOUS")) else 0


def cmd_add(a):
    src = Path(a.source).resolve()
    if not (src / "SKILL.md").is_file():
        raise SystemExit(f"{src} has no SKILL.md")
    name = a.name or src.name
    if not skills.NAME_RE.match(name):
        raise SystemExit(f"invalid skill name {name!r}")
    dest_root = (Path(a.project).resolve() / ".claude" / "skills") if a.project else skills.CLAUDE_DIR / "skills"
    dest = dest_root / name
    if dest.exists() or dest.is_symlink():
        raise SystemExit(f"{dest} already exists; remove it first")
    # Everything below works on our quarantine copy, so the source can't change after review.
    qroot = skills.STATE_DIR / "quarantine"
    qroot.mkdir(parents=True, exist_ok=True, mode=0o700)
    q = Path(tempfile.mkdtemp(prefix=f"{time.strftime('%Y%m%d-%H%M%S')}-", dir=qroot)) / name
    shutil.copytree(src, q, symlinks=True)
    for link in (x for x in q.rglob("*") if x.is_symlink()):
        if not link.resolve().is_relative_to(q.resolve()):
            raise SystemExit(f"refusing: symlink {skills.sanitize(link.relative_to(q))} points outside the skill "
                             f"({skills.sanitize(os.readlink(link))})")
    pinned = skills.file_map(q)
    print(f"quarantined: {q}\n\nstatic triage:")
    findings = scan.scan(q, _known_names())
    _print_findings(findings)
    print(scan.summarize(findings))
    if a.detonate or a.scripts_only:
        print()
        rep = _run_detonation(q, a)
        if rep["verdict"].startswith("MALICIOUS") and not a.force:
            print("refusing to install (use --force to override after your own review)")
            return 1
    if skills.file_map(q) != pinned:
        raise SystemExit("quarantine copy changed during review; aborting")
    if not _confirm(f"\nInstall '{name}' to {dest} and pin it?"):
        print(f"not installed; quarantine copy kept at {q}")
        return 1
    dest_root.mkdir(parents=True, exist_ok=True)
    shutil.copytree(q, dest, symlinks=True)
    lock = skills.load_lock()
    skills.approve(lock, {"path": str(dest), "kind": "skill", "names": [name]}, note=f"added from {src}")
    skills.save_lock(lock)
    print(f"installed and pinned: {dest}")
    return 0


def cmd_status(a):
    lock = skills.load_lock()
    bad = 0
    for u in skills.discover(Path.cwd()):
        ok, why = skills.check(lock, u)
        bad += not ok
        if ok and not a.all:
            continue
        if a.agent:  # names only: `why` quotes file names chosen by the skill author
            print(f"{'OK' if ok else 'BLOCKED'} {u['kind']} {agent_safe('/'.join(u['names']))}")
            continue
        label = skills.sanitize("/".join(u["names"]), 50)
        print(f"{'OK     ' if ok else 'BLOCKED'} {u['kind']:<8} {label:<30} {skills.sanitize(u['path'])}")
        if not ok:
            print(f"        {skills.sanitize(why, 400)}")
    print(f"{bad} unapproved or changed" if bad else "all discovered skills match the lockfile")
    return 1 if bad else 0


VERDICTS = ("MALICIOUS BEHAVIOUR OBSERVED", "SUSPICIOUS BEHAVIOUR", "INCONCLUSIVE", "NO MALICIOUS BEHAVIOUR OBSERVED")


def cmd_report(a):
    paths = sorted((skills.STATE_DIR / "reports").glob("*.json"), key=lambda p: p.stat().st_mtime)[-a.last:]
    if not paths:
        print("no detonation reports")
    for path in paths:
        try:
            rep = json.loads(path.read_text())
            verdict = rep["verdict"] if rep.get("verdict") in VERDICTS else "UNKNOWN"
            findings = [f for f in rep["findings"] if isinstance(f, dict)]
        except (OSError, ValueError, KeyError, TypeError):
            print(f"{agent_safe(path.name)}: unreadable")
            continue
        print(f"{agent_safe(path.name)}: {verdict}" + (" (timed out)" if rep.get("timed_out") is True else ""))
        if a.agent:
            _agent_findings(findings)
        else:
            _print_findings(findings, show_info=False)
    return 0


def cmd_approve(a):
    lock = skills.load_lock()
    units = skills.discover(Path.cwd())
    if a.all:
        pending = [u for u in units if not skills.check(lock, u)[0]]
        if not pending:
            print("nothing to approve")
            return 0
        for u in pending:
            print(f"  {u['kind']:<8} {skills.sanitize('/'.join(u['names']), 60)}  {skills.sanitize(u['path'])}")
        if not _confirm(f"Trust these {len(pending)} units exactly as they are now (trust on first use)?"):
            return 1
        for u in pending:
            skills.approve(lock, u, note="bulk approve")
    else:
        target = str(Path(a.path).resolve()) if a.path else None
        match = [u for u in units if u["path"] == target or str(Path(u["path"]).resolve()) == target]
        if not match:
            raise SystemExit(f"{a.path} is not a discovered skill/command/plugin (see `skillgate status --all`)")
        u = match[0]
        snapshot = skills.file_map(u["path"])  # approve exactly what was reviewed
        entry = lock["units"].get(u["path"])
        if entry:
            changes = skills.diff_maps(entry["files"], snapshot)
            print("changes since last approval:\n  " + "\n  ".join(skills.sanitize(c) for c in changes[:50])
                  if changes else "no changes")
        findings = scan.scan(u["path"], set())
        _print_findings(findings, show_info=False)
        print(scan.summarize(findings))
        if not _confirm(f"Approve {skills.sanitize(u['path'])} as it is now?"):
            return 1
        if skills.file_map(u["path"]) != snapshot:
            raise SystemExit("files changed while you were reviewing; nothing approved")
        skills.approve(lock, u, note="manual approve")
    skills.save_lock(lock)
    print("lockfile updated")
    return 0


def cmd_revoke(a):
    lock = skills.load_lock()
    key = str(Path(a.path).resolve())
    hit = [k for k in lock["units"] if k == key or str(Path(k).resolve()) == key]
    for k in hit:
        del lock["units"][k]
    skills.save_lock(lock)
    print(f"revoked {len(hit)} entr{'y' if len(hit) == 1 else 'ies'}")
    return 0


WIN_SECRETS = ("AppData", ".ssh", ".aws", ".azure", ".gnupg", ".kube", ".docker")


def windows_secret_paths(mounts="/proc/mounts", osrelease="/proc/sys/kernel/osrelease"):
    """WSL: secret folders of every Windows profile on mounted drives.
    Resolved now because the sandbox's denyRead takes no wildcards; new profiles need a re-install."""
    if not skills.is_wsl(osrelease):
        return []
    try:
        lines = Path(mounts).read_text().splitlines()
    except OSError:
        return []
    out = []
    for line in lines:
        f = line.split()
        if len(f) > 2 and f[2] in ("9p", "drvfs", "virtiofs"):
            users = Path(f[1].replace("\\040", " "), "Users")
            for prof in sorted(users.glob("*")):
                out += [str(prof / s) for s in WIN_SECRETS if os.path.exists(prof / s)]
    return out


def settings_snippet():
    gate = lambda: {"type": "command", "command": str(BIN), "args": ["hook"], "onFailure": "block", "timeout": 30}
    secrets_ro = ["~/.ssh", "~/.gnupg", "~/.aws", "~/.mozilla", "~/.config/google-chrome", "~/.config/chromium",
                  "~/.config/BraveSoftware", "~/.config/Exodus", "~/.electrum", "~/.local/share/keyrings",
                  *windows_secret_paths()]
    def home_rel(p):
        p = Path(p)
        return "~/" + str(p.relative_to(Path.home())) if p.is_relative_to(Path.home()) else str(p)

    protected = ["~/.claude/skills", "~/.claude/plugins", "~/.claude/settings.json", home_rel(skills.STATE_DIR),
                 home_rel(BIN.parent.parent)]
    # Permission rules read "/x" as project-relative; absolute paths need "//x".
    rule = lambda p: ("/" + p if p.startswith("/") else p) + ("" if p.endswith(".json") else "/**")
    return {
        "disableSkillShellExecution": True,
        "permissions": {"deny": [f"Read({rule(p)})" for p in secrets_ro]
                        + [f"{t}({rule(p)})" for p in protected for t in ("Edit", "Write")]},
        "sandbox": {"enabled": True, "failIfUnavailable": True, "allowUnsandboxedCommands": False,
                    "filesystem": {"denyRead": secrets_ro, "denyWrite": protected}},
        "hooks": {
            "PreToolUse": [{"matcher": "Skill|Write|Edit|MultiEdit|NotebookEdit", "hooks": [gate()]}],
            "UserPromptExpansion": [{"hooks": [gate()]}],
            "PreSkillShellCommand": [{"matcher": "Bash|PowerShell", "hooks": [gate()]}],
            "SessionStart": [{"hooks": [{"type": "command", "command": str(BIN), "args": ["hook"], "timeout": 60}]}],
        },
    }


def cmd_install_settings(a):
    from . import install
    path = install.settings_path()
    try:
        cur, existed = install.read_settings(path)
    except ValueError as e:
        raise SystemExit(f"{path} is not valid JSON ({e}); fix it first, nothing changed")
    records, conflicts = install.merge(cur, settings_snippet())
    for c in conflicts:
        print(f"  kept yours: {c}")
    if not records:
        print(f"{path} already has skillgate's settings")
        return 0
    print(f"will add to {path} (existing entries are not changed):")
    for r in records:
        if r["op"] != "created":
            print(f"  + {'.'.join(r['path'])}: {json.dumps(r['value'])[:110]}")
    if not _confirm("Apply? A backup is made first."):
        return 1
    backup = install.write_settings(path, cur)
    install.save_manifest(path, existed, str(BIN), records, backup)
    print(f"done. backup: {backup or '(no previous file)'}; undo with uninstall.sh or `skillgate uninstall-settings`")
    return 0


def cmd_uninstall_settings(a):
    from . import install
    print(install.uninstall(str(BIN)))
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="skillgate", description="Quarantine, inspect, detonate and pin Claude Code skills.")
    sub = p.add_subparsers(dest="cmd", required=True)
    agent_help = "safe output for Claude: rule IDs, severities and file:line only, no text from skill files"
    s = sub.add_parser("scan", help="static triage of a skill directory")
    s.add_argument("path")
    s.add_argument("--agent", action="store_true", help=agent_help)
    s.set_defaults(fn=cmd_scan)
    for name, fn, hlp in (("detonate", cmd_detonate, "run a skill in the sandbox and report behaviour"),
                          ("add", cmd_add, "quarantine, inspect, optionally detonate, then install and pin")):
        s = sub.add_parser(name, help=hlp)
        s.add_argument("source" if name == "add" else "path")
        if name == "add":
            s.add_argument("--name", help="install under this name (default: source dir name)")
            s.add_argument("--project", metavar="DIR", help="install into DIR/.claude/skills instead of ~/.claude/skills")
            s.add_argument("--detonate", action="store_true", help="detonate with scripts + claude -p agent")
            s.add_argument("--force", action="store_true", help="allow install after a MALICIOUS verdict")
        s.add_argument("--scripts-only", action="store_true", help="detonate bundled scripts only (no agent, no credential)")
        s.add_argument("--timeout", type=int, default=600)
        s.add_argument("--keep", action="store_true", help="keep the sandbox run dir for inspection")
        s.add_argument("-v", "--verbose", action="store_true", help="also show info findings (execs, file changes)")
        s.set_defaults(fn=fn)
    s = sub.add_parser("status", help="compare installed skills/plugins against the lockfile")
    s.add_argument("--all", action="store_true", help="also list approved units")
    s.add_argument("--agent", action="store_true", help=agent_help)
    s.set_defaults(fn=cmd_status)
    s = sub.add_parser("report", help="summarize the latest detonation reports")
    s.add_argument("--last", type=int, default=5, metavar="N")
    s.add_argument("--agent", action="store_true", help=agent_help)
    s.set_defaults(fn=cmd_report)
    s = sub.add_parser("approve", help="pin a skill/command/plugin as it is now")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("path", nargs="?")
    g.add_argument("--all", action="store_true", help="trust every currently unapproved unit (first-time setup)")
    s.set_defaults(fn=cmd_approve)
    s = sub.add_parser("revoke", help="remove a unit from the lockfile")
    s.add_argument("path")
    s.set_defaults(fn=cmd_revoke)
    sub.add_parser("hook", help="Claude Code hook entry point (reads event JSON on stdin)").set_defaults(
        fn=lambda a: hook.main())
    sub.add_parser("settings", help="print the recommended settings.json snippet").set_defaults(
        fn=lambda a: print(json.dumps(settings_snippet(), indent=2)) or 0)
    sub.add_parser("install-settings", help="merge the settings into ~/.claude/settings.json (with backup)"
                   ).set_defaults(fn=cmd_install_settings)
    sub.add_parser("uninstall-settings", help="remove exactly what install-settings added").set_defaults(
        fn=cmd_uninstall_settings)
    a = p.parse_args(argv)
    return a.fn(a)
