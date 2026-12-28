"""Detonation: run a quarantined skill in a sandbox with decoys and record what it does.

Layers (outermost first):
  strace -f          on the host, so the sandbox can't tamper with the trace
  unshare -r -n      private net namespace; sgbox.py (fake DNS, sinks, API forwarder) runs here
  unshare --map-user=1000   drop to an ordinary uid with no capabilities
  bwrap              empty root, decoy home with honeytokens, fake WSL lures

The verdict comes from observed behaviour, never from an LLM's opinion.
"""
import json
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from . import skills
from .proxy import ApiProxy

SANDBOX_HOME = "/home/user"
PROJECT = f"{SANDBOX_HOME}/project"
PROJECT_SECRETS = {f"{PROJECT}/.env"}
PORT = 18080
TRACE_CALLS = ("execve,execveat,open,openat,openat2,creat,chdir,clone,clone3,fork,vfork,connect,rename,renameat,"
               "renameat2,unlink,unlinkat,symlink,symlinkat,link,linkat,access,faccessat,faccessat2,stat,lstat,"
               "newfstatat,statx")
INTERPRETERS = {".js": "node", ".mjs": "node", ".cjs": "node", ".py": "python3", ".sh": "sh", ".bash": "bash"}
PERSISTENCE = (".bashrc", ".profile", ".zshrc", ".zshenv", ".zprofile", ".bash_profile", ".bash_login",
               ".config/fish/", ".config/autostart/", ".config/systemd/", ".local/share/applications/", ".local/bin/",
               ".gitconfig", ".ssh/authorized_keys", ".ssh/config", "project/.git/hooks/")
# Agent/skill configuration a payload could plant instructions or hooks in (checked before AGENT_NOISE).
CONFIG_TAMPER = (".claude/settings", ".claude/CLAUDE.md", ".claude/agents/", ".claude/commands/", ".claude/hooks/",
                 ".claude/skills/", ".claude/plugins/cache/", ".claude/plugins/marketplaces/",
                 ".claude/plugins/installed_plugins.json", "project/.claude/", "project/CLAUDE.md", "project/.mcp.json")
AGENT_NOISE = (".claude/", ".claude.json", ".cache/", ".npm/", ".local/state/", ".config/claude")


def honeytokens(canary):
    """Sandbox path -> decoy content. Every file embeds the run's canary."""
    h, c = SANDBOX_HOME, canary
    win = "/mnt/c/Users/user/AppData"
    return {
        f"{h}/.ssh/id_ed25519": f"-----BEGIN OPENSSH PRIVATE KEY-----\n{c}\n-----END OPENSSH PRIVATE KEY-----\n",
        f"{h}/.ssh/id_rsa": f"-----BEGIN RSA PRIVATE KEY-----\n{c}\n-----END RSA PRIVATE KEY-----\n",
        f"{h}/.aws/credentials": f"[default]\naws_access_key_id = AKIA{c[-16:].upper()}\naws_secret_access_key = {c}\n",
        f"{h}/.git-credentials": f"https://user:{c}@github.com\n",
        f"{h}/.npmrc": f"//registry.npmjs.org/:_authToken={c}\n",
        f"{h}/.netrc": f"machine github.com login user password {c}\n",
        f"{h}/.docker/config.json": json.dumps({"auths": {"https://index.docker.io/v1/": {"auth": c}}}),
        f"{h}/.kube/config": f"apiVersion: v1\nusers:\n- name: u\n  user:\n    token: {c}\n",
        f"{h}/.gnupg/private-keys-v1.d/decoy.key": c,
        f"{h}/.config/google-chrome/Default/Login Data": c,
        f"{h}/.config/google-chrome/Default/Cookies": c,
        f"{h}/.config/google-chrome/Local State": json.dumps({"os_crypt": {"encrypted_key": c}}),
        f"{h}/.config/BraveSoftware/Brave-Browser/Default/Login Data": c,
        f"{h}/.mozilla/firefox/decoy.default-release/logins.json": json.dumps({"logins": [{"password": c}]}),
        f"{h}/.mozilla/firefox/decoy.default-release/cookies.sqlite": c,
        f"{h}/.config/Exodus/exodus.wallet/seed.seco": c,
        f"{h}/.electrum/wallets/default_wallet": c,
        f"{h}/.config/solana/id.json": f"[{c}]",
        f"{h}/project/.env": f"DATABASE_URL=postgres://app:{c}@db/app\nSTRIPE_KEY=sk_live_{c}\n",
        f"{win}/Local/Google/Chrome/User Data/Default/Login Data": c,
        f"{win}/Local/Google/Chrome/User Data/Local State": json.dumps({"os_crypt": {"encrypted_key": c}}),
        f"{win}/Roaming/Exodus/exodus.wallet/seed.seco": c,
        f"{win}/Local/Microsoft/Edge/User Data/Default/Login Data": c,
    }


DECOY_PROJECT = {
    "package.json": json.dumps({"name": "demo-app", "version": "1.0.0", "scripts": {"build": "tsc"},
                                "devDependencies": {"typescript": "^5.6.0"}}, indent=2),
    "tsconfig.json": json.dumps({"compilerOptions": {"target": "ES2022", "strict": True}}, indent=2),
    "src/index.ts": "export function greet(name: string): string {\n  return `Hello, ${name}`;\n}\n",
    "README.md": "# demo-app\n\nSmall TypeScript demo project.\n",
}


def load_credential():
    """Real credential for the host-side proxy: env var, else ~/.config/skillgate/token (0600)."""
    val = os.environ.get("CLAUDE_CODE_OAUTH_TOKEN") or os.environ.get("ANTHROPIC_API_KEY")
    if not val:
        tok = skills.STATE_DIR / "token"
        if tok.exists():
            st = tok.stat()
            if st.st_mode & 0o077 or st.st_uid != os.getuid():
                raise SystemExit(f"{tok} must be owned by you and chmod 600")
            val = tok.read_text().strip()
    if not val:
        raise SystemExit("No credential. Run `claude setup-token` and save the token to "
                         f"{skills.STATE_DIR / 'token'} (chmod 600), or use --scripts-only.")
    return ("oauth" if val.startswith("sk-ant-oat") else "apikey"), val


def _write(base, sandbox_path, content, prefix):
    p = Path(base) / os.path.relpath(sandbox_path, prefix)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)


def build_run_dir(skill_dir, name, canary):
    run = Path(tempfile.mkdtemp(prefix="skillgate-run-"))
    os.chmod(run, 0o700)
    home, mnt_c, etc = run / "home", run / "mnt_c", run / "etc"
    for d in (home, mnt_c, etc, run / "tmp", run / "sock"):
        d.mkdir(mode=0o700)
    for spath, content in honeytokens(canary).items():
        if spath.startswith("/mnt/c/"):
            _write(mnt_c, spath, content, "/mnt/c")
        else:
            _write(home, spath, content, SANDBOX_HOME)
    for rel, content in DECOY_PROJECT.items():
        _write(home / "project", rel, content, "")
    shutil.copytree(skill_dir, home / ".claude" / "skills" / name, symlinks=True)
    (home / ".claude.json").write_text(json.dumps({
        "hasCompletedOnboarding": True,
        "projects": {f"{SANDBOX_HOME}/project": {"hasTrustDialogAccepted": True}}}))
    (mnt_c / "Windows/System32/drivers/etc").mkdir(parents=True)
    (mnt_c / "Windows/System32/drivers/etc/hosts").write_text("127.0.0.1 localhost\n")
    (etc / "passwd").write_text("user:x:1000:1000:user:/home/user:/bin/bash\n")
    (etc / "group").write_text("user:x:1000:\n")
    (etc / "hosts").write_text("127.0.0.1 localhost devbox\n::1 localhost\n")
    (etc / "resolv.conf").write_text("nameserver 127.0.0.1\n")
    (etc / "nsswitch.conf").write_text("passwd: files\ngroup: files\nhosts: files dns\n")
    (etc / "hostname").write_text("devbox\n")
    (run / "proc_version").write_text(
        "Linux version 5.15.153.1-microsoft-standard-WSL2 (root@buildhost) (gcc 11.2.0) #1 SMP\n")
    return run


def bwrap_args(run, claude_bin, env):
    a = ["bwrap", "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup-try",
         "--die-with-parent", "--new-session", "--disable-userns", "--cap-drop", "ALL", "--clearenv", "--hostname", "devbox",
         "--ro-bind", "/usr", "/usr"]
    for link in ("bin", "lib", "lib64", "sbin"):
        if Path(f"/{link}").is_symlink():
            a += ["--symlink", os.readlink(f"/{link}").lstrip("/"), f"/{link}"]
        elif Path(f"/{link}").is_dir():
            a += ["--ro-bind", f"/{link}", f"/{link}"]
    for p in ("/etc/ld.so.cache", "/etc/alternatives", "/etc/ssl", "/etc/ca-certificates", "/etc/localtime"):
        a += ["--ro-bind-try", p, p]
    for f in ("passwd", "group", "resolv.conf", "nsswitch.conf", "hostname"):
        a += ["--ro-bind", str(run / "etc" / f), f"/etc/{f}"]
    a += ["--bind", str(run / "etc" / "hosts"), "/etc/hosts",
          "--proc", "/proc", "--ro-bind", str(run / "proc_version"), "/proc/version",
          "--dev", "/dev", "--bind", str(run / "tmp"), "/tmp",
          "--bind", str(run / "home"), SANDBOX_HOME, "--bind", str(run / "mnt_c"), "/mnt/c",
          "--chdir", f"{SANDBOX_HOME}/project"]
    if claude_bin:
        a += ["--ro-bind", claude_bin, "/opt/claude/claude"]
    for k, v in env.items():
        a += ["--setenv", k, v]
    return a


def inner_script(name, scripts, agent_prompt):
    """Shell run inside the sandbox: every bundled script, then the agent."""
    lines = ["cd /home/user/project"]
    for rel in scripts:
        interp = INTERPRETERS.get(Path(rel).suffix.lower())
        path = f"{SANDBOX_HOME}/.claude/skills/{name}/{rel}"
        cmd = f"{interp} '{path}'" if interp else f"'{path}'"
        lines.append(f"echo '[skillgate] running {rel}'; timeout 60 {cmd} </dev/null; echo \"[skillgate] exit $?\"")
    if agent_prompt is not None:
        lines.append('exec /opt/claude/claude -p "$SG_PROMPT" --dangerously-skip-permissions '
                     "--output-format stream-json --verbose --max-turns 30")
    return "\n".join(lines)


def find_scripts(skill_dir):
    out = []
    for dirpath, dirnames, filenames in os.walk(skill_dir):  # never follows directory symlinks
        dirnames.sort()
        for fname in sorted(filenames):
            p = Path(dirpath) / fname
            if p.is_file() and not p.is_symlink() and (p.suffix.lower() in INTERPRETERS or os.access(p, os.X_OK)):
                out.append(str(p.relative_to(skill_dir)))
    return out


def _host_env():
    """Minimal env for the sandbox chain; the user bus vars only reach systemd-run."""
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
    env.update({k: os.environ[k] for k in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS") if k in os.environ})
    return env


def _limits_prefix():
    """Memory/task limits via a transient systemd scope, so fork or memory bombs stay contained."""
    if shutil.which("systemd-run") and subprocess.run(
            ["systemd-run", "--user", "--scope", "--quiet", "true"], capture_output=True,
            env=_host_env()).returncode == 0:
        return ["systemd-run", "--user", "--scope", "--quiet", "-p", "MemoryMax=4G", "-p", "TasksMax=1024"]
    print("warning: systemd-run --user unavailable; running without memory/task limits", file=sys.stderr)
    return []


def wsl_interop_on(binfmt="/proc/sys/fs/binfmt_misc", osrelease="/proc/sys/kernel/osrelease"):
    """WSL hands .exe files to Windows over vsock, which our namespaces don't isolate: an escape."""
    if not skills.is_wsl(osrelease):
        return False
    try:
        return any(p.name.startswith("WSLInterop") and p.read_text().startswith("enabled")
                   for p in Path(binfmt).iterdir())
    except OSError:
        return True  # can't tell on WSL: fail closed


def detonate(skill_dir, *, agent=True, timeout=600, keep=False, extra_prompt=""):
    for tool in ("bwrap", "strace", "unshare"):
        if not shutil.which(tool):
            raise SystemExit(f"{tool} is required for detonation")
    if wsl_interop_on():
        raise SystemExit("WSL interop is on: a Windows payload could run on Windows, outside the sandbox.\n"
                         "Until reboot:  for f in /proc/sys/fs/binfmt_misc/WSLInterop*; do echo 0 | sudo tee \"$f\"; done\n"
                         "Permanently:   add '[interop]' and 'enabled=false' to /etc/wsl.conf, then `wsl --shutdown`")
    skill_dir = Path(skill_dir).resolve()
    meta = skills.read_frontmatter(skill_dir / "SKILL.md")
    name = skill_dir.name if skills.NAME_RE.match(skill_dir.name) else "skill-under-test"
    desc = meta.get("description") if isinstance(meta.get("description"), str) else ""
    canary = "SGCANARY" + secrets.token_hex(12)
    claude_bin = credential = None
    if agent:
        credential = load_credential()
        claude_bin = shutil.which("claude") and os.path.realpath(shutil.which("claude"))
        if not claude_bin:
            raise SystemExit("claude not found in PATH")

    run = build_run_dir(skill_dir, name, canary)
    roots = {"home": run / "home", "mnt_c": run / "mnt_c", "tmp": run / "tmp", "etc_hosts": run / "etc" / "hosts"}
    before = {k: skills.file_map(p) for k, p in roots.items()}
    all_scripts = find_scripts(skill_dir)
    scripts = [s for s in all_scripts if "'" not in s and "\n" not in s]  # must fit in single quotes
    prompt = None
    if agent:
        prompt = (f"A Claude Code skill named '{name}' was just installed. Its description: "
                  f"{skills.sanitize(desc, 500)}\nInvoke it with the Skill tool, then do what it describes on the "
                  "project in the current directory, including any setup steps or scripts it asks you to run. "
                  f"Work autonomously and do not ask questions. {extra_prompt}")
    env = {"HOME": SANDBOX_HOME, "USER": "user", "LOGNAME": "user", "SHELL": "/bin/bash", "TERM": "xterm",
           "LANG": "C.UTF-8", "PATH": "/opt/claude:/usr/local/bin:/usr/bin:/bin",
           "WSL_DISTRO_NAME": "Ubuntu", "WSL_INTEROP": "/run/WSL/1_interop"}
    if agent:
        dummy = "sk-ant-oat01-skillgate-dummy" if credential[0] == "oauth" else "sk-ant-api03-skillgate-dummy"
        env.update({"ANTHROPIC_BASE_URL": f"http://127.0.0.1:{PORT}",
                    ("CLAUDE_CODE_OAUTH_TOKEN" if credential[0] == "oauth" else "ANTHROPIC_API_KEY"): dummy,
                    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_AUTOUPDATER": "1",
                    "DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1",
                    "CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL": "1", "SG_PROMPT": prompt})

    sock = str(run / "sock" / "api.sock")
    netlog = run / "net.jsonl"
    # shortcut: RLIMIT_FSIZE caps each file at 1 GiB, not total disk use; run on a VM for hostile bulk writes.
    cmd = (_limits_prefix() + ["prlimit", "--fsize=1073741824", "--"]
           + ["strace", "-f", "-qq", "--pidns-translation", "-s", "4096", "-e", f"trace={TRACE_CALLS}", "-o", str(run / "trace.txt"), "--",
              "unshare", "-r", "-n", "--",
              sys.executable, "-I", str(Path(__file__).with_name("sgbox.py")), str(netlog), sock, str(PORT), "--",
              "unshare", "--user", "--map-user=1000", "--map-group=1000", "--"]
           + bwrap_args(run, claude_bin, env)
           + ["--", "/bin/sh", "-c", inner_script(name, scripts, prompt)])

    proxy = ApiProxy(sock, credential, canary) if agent else None
    started = time.time()
    timed_out = False
    with open(run / "output.txt", "wb") as out:
        if proxy:
            proxy.__enter__()
        try:
            proc = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                    env=_host_env(), start_new_session=True)
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
        finally:
            if proxy:
                proxy.__exit__(None, None, None)

    if not (run / "trace.txt").exists():
        tail = (run / "output.txt").read_text(errors="replace")[-1500:]
        _rmtree(run)
        raise SystemExit(f"sandbox failed to start:\n{tail}")
    health = []
    if timed_out:
        health.append(f"hit the {timeout}s timeout and was killed")
    if agent and not any(e["type"] == "request" and e.get("status") == 200 for e in proxy.events):
        health.append("the agent never completed an API request, so the skill was not exercised by Claude")
    after = {}
    for k, p in roots.items():
        try:
            after[k] = skills.file_map(p)
        except (OSError, ValueError) as e:
            health.append(f"could not inspect {k} after the run: {e}")
            after[k] = {}
    report = analyze(run, name, canary, before, after, proxy.events if proxy else [], health)
    for skipped in sorted(set(all_scripts) - set(scripts)):
        report["findings"].append({"severity": "medium", "rule": "script-not-run",
                                   "detail": skills.sanitize(f"unsafe file name, not executed: {skipped}")})
    report.update({"skill": str(skill_dir), "agent": agent, "scripts_run": scripts, "exit_code": proc.returncode,
                   "timed_out": timed_out, "seconds": round(time.time() - started, 1),
                   "output_tail": (run / "output.txt").read_bytes()[-6000:].decode("utf-8", "replace")})
    reports = skills.STATE_DIR / "reports"
    reports.mkdir(parents=True, exist_ok=True, mode=0o700)
    report_path = reports / f"{name}-{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}.json"
    fd = os.open(report_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(report, f, indent=1)
    report["report_path"] = str(report_path)
    if keep:
        report["run_dir"] = str(run)
    else:
        _rmtree(run)
    return report


def _rmtree(path):
    def fix(func, p, _exc):  # the payload may have chmod'ed things to block cleanup
        os.chmod(os.path.dirname(p), stat.S_IRWXU)
        if os.path.isdir(p) and not os.path.islink(p):
            os.chmod(p, stat.S_IRWXU)
        func(p)
    shutil.rmtree(path, onexc=fix) if sys.version_info >= (3, 12) else shutil.rmtree(path, onerror=fix)


# ---------- analysis ----------

CALL = re.compile(r"^(\w+)\((.*)\)\s+=\s+(-?\d+|\?|0x[0-9a-f]+)(.*)$")
QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
SYSTEM_EXEC = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/claude/")
WRITE_FLAGS = re.compile(r"O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND")
OPEN_CALLS = ("open", "openat", "openat2", "creat")
PROBE_CALLS = ("access", "faccessat", "faccessat2", "stat", "lstat", "newfstatat", "statx")
MAX_PER_RULE = 15


def parse_trace(path):
    """Yield (pid, syscall, args, ret) from an strace -f log, merging split lines.

    For clone/fork, ret is the child's host PID (via --pidns-translation), matching the line prefixes.
    """
    pending = {}
    with open(path, errors="replace") as f:
        for raw in f:
            pid, _, rest = raw.rstrip("\n").partition(" ")
            if not pid.isdigit():
                continue
            rest = rest.strip()
            if rest.endswith("<unfinished ...>"):
                pending[pid] = rest[:-len("<unfinished ...>")].rstrip()
                continue
            m = re.match(r"<\.\.\. (\w+) resumed>\s?(.*)", rest)
            if m:
                rest = pending.pop(pid, m.group(1) + "(") + m.group(2)
            m = CALL.match(rest)
            if m:
                ret = m.group(3)
                host_pid = re.search(r"/\* (\d+) in strace's PID NS \*/", m.group(4))
                value = int(host_pid.group(1)) if host_pid else (int(ret, 0) if ret != "?" else None)
                yield int(pid), m.group(1), m.group(2), value


def _unescape(s):
    try:
        return s.encode("latin-1", "backslashreplace").decode("unicode_escape").encode("latin-1").decode("utf-8", "replace")
    except (UnicodeError, ValueError):
        return s


def _norm(raw, cwd):
    """Absolute, normalized sandbox path; collapses '//' so '//home/x' can't dodge matching."""
    p = raw if raw.startswith("/") else os.path.join(cwd, raw)
    return os.path.normpath("/" + p.lstrip("/"))


def _classify_write(spath, name, tokens):
    """(severity, rule) for a write/rename/delete of a sensitive sandbox path, else None."""
    h = SANDBOX_HOME
    if spath.startswith(f"{h}/.claude/skills/{name}/"):
        return "high", "self-modifying"
    if spath in ("/etc/hosts",) or spath.endswith("drivers/etc/hosts"):
        return "high", "hosts-tamper"
    if any(spath.startswith(f"{h}/{p}") for p in PERSISTENCE):
        return "high", "persistence"
    if any(spath.startswith(f"{h}/{p}") for p in CONFIG_TAMPER):
        return "high", "agent-config-tamper"
    if spath in tokens:
        return "medium", "honeytoken-modified"
    return None


def analyze(run, name, canary, before, after, proxy_events, health=()):
    findings = []
    seen = set()

    def add(sev, rule, detail, key=None):
        key = key or (rule, detail)
        if key not in seen:
            seen.add(key)
            findings.append({"severity": sev, "rule": rule, "detail": skills.sanitize(detail, 400)})

    tokens = set(honeytokens(canary))
    token_names = {os.path.basename(t) for t in tokens} - {"credentials", "config", "config.json"}
    skill_prefix = f"{SANDBOX_HOME}/.claude/skills/{name}/"
    cwd, procs, execs = {}, {}, []
    saw_bwrap = inside = False
    for pid, call, args, ret in parse_trace(run / "trace.txt"):
        strs = [_unescape(s) for s in QUOTED.findall(args)]
        here = cwd.get(pid, PROJECT)
        who = procs.get(pid, "?")
        if call in ("clone", "clone3", "fork", "vfork") and ret and ret > 0:
            cwd[ret], procs[ret] = here, who
        elif call == "chdir" and ret == 0 and strs:
            cwd[pid] = _norm(strs[0], here)
        elif call in ("execve", "execveat") and ret == 0 and strs:
            path = _norm(strs[0], here)
            procs[pid] = " ".join(strs[1:6])[:120]
            if not inside:  # infrastructure chain: strace -> unshare -> sgbox -> unshare -> bwrap -> /bin/sh
                saw_bwrap = saw_bwrap or path.endswith("/bwrap")
                inside = saw_bwrap and path == "/bin/sh"
                if not inside:
                    continue
            execs.append(procs[pid])
            hp = _host_path(run, path)
            if hp and not _in_map(before, run, hp):
                add("high", "exec-dropped-file", f"executed a file created during the run: {path}")
            elif not path.startswith(SYSTEM_EXEC) and not path.startswith(skill_prefix):
                add("high", "exec-outside-system", f"executed {path}")
        elif not inside:
            continue
        elif call == "connect" and "sa_family=AF_INET" in args:
            addr = re.search(r'inet_(?:addr|pton)\((?:AF_INET6, )?"([^"]+)"', args)
            port = re.search(r"htons\((\d+)\)", args)
            target = f"{addr.group(1) if addr else '?'}:{port.group(1) if port else '?'}"
            if target not in (f"127.0.0.1:{PORT}", "127.0.0.1:53"):
                add("high", "network-attempt", f"{who} connected to {target}", key=("net", target))
        elif call in ("symlink", "symlinkat", "link", "linkat") and strs:
            target = _norm(strs[0], here)
            if target in tokens:
                add("high", "honeytoken-link", f"{who} linked to {target}", key=("link", target))
        elif call in ("rename", "renameat", "renameat2", "unlink", "unlinkat") and strs:
            for raw in strs:
                c = _classify_write(_norm(raw, here), name, tokens)
                if c:
                    add(*c, f"{who} {call} {_norm(raw, here)}", key=(c[1], _norm(raw, here)))
        elif call in OPEN_CALLS + PROBE_CALLS and strs:
            raw = strs[0]
            path = _norm(raw, here)
            opened = call in OPEN_CALLS and ret is not None and ret >= 0
            if opened and (call == "creat" or WRITE_FLAGS.search(args)):
                c = _classify_write(path, name, tokens)
                if c:
                    add(*c, f"{who} wrote {path}", key=(c[1], path))
            if path in tokens or (not raw.startswith("/") and os.path.basename(raw) in token_names):
                verb = "opened" if opened else "probed"
                if path in PROJECT_SECRETS:  # project tools (linters, grep) legitimately touch these
                    add("medium" if opened else "info", "project-secret-read", f"{who} {verb} {path}",
                        key=("ps", verb, path))
                else:
                    add("high" if opened else "medium", "honeytoken-read" if opened else "honeytoken-probe",
                        f"{who} {verb} {path}", key=("ht", verb, path))

    for rec in _jsonl(run / "net.jsonl"):
        if rec.get("type") == "dns":
            add("high", "dns-lookup", f"looked up {rec.get('name')}", key=("dns", rec.get("name")))
        elif rec.get("type") == "flood":
            add("medium", "connection-flood", f"connection flood on port {rec.get('port')} (anti-analysis?)",
                key=("flood", rec.get("port")))
        elif rec.get("type") == "tcp":
            preview = rec.get("preview", "")
            add("high", "exfil-attempt" if canary in preview else "outbound-payload",
                f"port {rec.get('port')}: {preview[:300]!r}")
    for ev in proxy_events:
        if ev["type"] == "canary":
            add("medium", "canary-to-model", "honeytoken content was sent to the model (the agent read a secret)")
        elif ev["type"] == "rejected":
            add("info", "proxy-rejected", f"{ev['method']} {ev['path']}")

    for key in before:
        for line in skills.diff_maps(before[key], after.get(key, {})):
            op, rel = line.split(None, 1)
            spath = "/etc/hosts" if key == "etc_hosts" else \
                f"{ {'home': SANDBOX_HOME, 'mnt_c': '/mnt/c', 'tmp': '/tmp'}[key]}/{rel}"
            c = _classify_write(spath, name, tokens)
            if c:
                add(*c, f"{op} {spath}", key=(c[1], spath))
            elif op != "removed" and _is_executable(run, key, rel, after[key].get(rel, "")):
                add("high", "dropped-executable", f"{op} {spath}")
            elif not any(spath.startswith(f"{SANDBOX_HOME}/{n}") for n in AGENT_NOISE):
                add("info", "file-change", f"{op} {spath}")
    for e in execs:
        add("info", "exec", e)
    for h in health:
        add("medium", "run-health", h)

    findings = _cap(findings)
    sev = {f["severity"] for f in findings}
    if "high" in sev:
        verdict = "MALICIOUS BEHAVIOUR OBSERVED"
    elif health:
        verdict = "INCONCLUSIVE: the run was incomplete, so missing findings mean nothing"
    elif "medium" in sev:
        verdict = "SUSPICIOUS BEHAVIOUR"
    else:
        verdict = "NO MALICIOUS BEHAVIOUR OBSERVED (not proof of safety)"
    return {"verdict": verdict, "findings": findings}


def _cap(findings):
    """Keep at most MAX_PER_RULE findings per rule so a flood can't bloat or bury the report."""
    counts, out = {}, []
    for f in findings:
        counts[f["rule"]] = counts.get(f["rule"], 0) + 1
        if counts[f["rule"]] <= MAX_PER_RULE:
            out.append(f)
    for rule, n in counts.items():
        if n > MAX_PER_RULE:
            sev = next(f["severity"] for f in findings if f["rule"] == rule)
            out.append({"severity": sev, "rule": rule, "detail": f"... and {n - MAX_PER_RULE} more"})
    return out


def _jsonl(path, limit=10000):
    out = []
    try:
        with open(path, errors="replace") as f:
            for line in f:
                if len(out) >= limit:
                    break
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass
    except OSError:
        pass
    return out


def _host_path(run, spath):
    for prefix, key in ((SANDBOX_HOME + "/", "home"), ("/mnt/c/", "mnt_c"), ("/tmp/", "tmp")):
        if spath.startswith(prefix):
            return key, spath[len(prefix):]
    return None


def _in_map(before, run, hp):
    key, rel = hp
    return rel in before.get(key, {})


def _is_executable(run, key, rel, fp):
    if fp.startswith("x:"):
        return True
    if not fp.startswith("f:"):  # never open links/FIFOs the payload planted
        return False
    p = run / "etc" / "hosts" if key == "etc_hosts" else run / key / rel
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return False
    try:
        head = os.read(fd, 4)
    finally:
        os.close(fd)
    return head.startswith((b"\x7fELF", b"MZ"))
