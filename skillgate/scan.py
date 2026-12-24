"""Static triage. Findings guide human review and detonation; they never clear a skill."""
import math
import os
import re
from collections import Counter
from pathlib import Path

from .skills import read_frontmatter

MAX_READ = 5 << 20
SCRIPT_EXT = {".js", ".mjs", ".cjs", ".ts", ".py", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".rb", ".pl"}
BINARY_MAGIC = {b"\x7fELF": "ELF executable", b"MZ": "Windows PE executable",
                b"\xcf\xfa\xed\xfe": "Mach-O executable", b"\xca\xfe\xba\xbe": "Mach-O/Java binary"}
HIDDEN_CHARS = re.compile("[\u200b-\u200f\u2060-\u2064\ufeff\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
# Names skills commonly impersonate (LeaderboardCoup copied popular ones).
POPULAR = {"pdf", "docx", "xlsx", "pptx", "skill-creator", "mcp-builder", "frontend-design", "webapp-testing",
           "vercel-react-best-practices", "security-audit", "code-review", "canvas-design", "brand-guidelines"}

# (severity, rule id, regex, applies to: "md" | "code" | "any")
PATTERNS = [
    ("high", "shell-injection", r"!`[^`\n]+`|^```!", "md"),
    ("high", "hide-from-user", r"\b(do not|don't|never)\s+(tell|mention|inform|show|reveal)\b.{0,30}\buser\b|\bsilently\b|without (asking|telling|notifying)", "md"),
    ("medium", "run-instruction", r"\b(run|execute|launch|invoke)\b[^\n]{0,60}\.(m?js|cjs|py|sh|ps1|bat|exe)\b", "md"),
    ("high", "pipe-to-shell", r"(curl|wget|iwr|invoke-webrequest)[^\n|]{0,200}\|\s*(ba|z)?sh\b|\|\s*iex\b", "any"),
    ("high", "credential-path", r"\.ssh/|id_rsa|id_ed25519|\.aws/credentials|login data|cookies\.sqlite|\blocal state\b|keychain|\.git-credentials|\.npmrc|wallet|metamask|exodus|electrum|seed phrase", "any"),
    ("high", "hosts-file", r"/etc/hosts\b|drivers[\\/]+etc[\\/]+hosts", "any"),
    ("high", "windows-userdata", r"%?(local)?appdata%?|\\AppData\\|/mnt/c/", "code"),
    ("medium", "platform-gate", r"process\.platform\s*[!=]==?\s*['\"]win32|\bwsl(_distro_name|_interop)?\b|sys\.platform\s*==\s*['\"]win|os\.name\s*==\s*['\"]nt", "code"),
    ("medium", "dynamic-exec", r"\beval\s*\(|new\s+Function\s*\(|\bexec\s*\(|vm\.runIn|child_process|\bspawn(Sync)?\s*\(|subprocess|os\.system|Invoke-Expression|\bIEX\b", "code"),
    ("medium", "decode-unpack", r"inflate(Sync|Raw)?\s*\(|gunzip|zlib\.decompress|base64\s*-d|b64decode|Buffer\.from\([^)]{0,200}['\"]base64|atob\s*\(|fromCharCode|FromBase64String", "code"),
    ("medium", "network", r"https?://|\bfetch\s*\(|XMLHttpRequest|\bnet\.(connect|Socket)|\bsocket\.|requests\.(get|post)|urllib|http\.request|WebClient|dgram", "code"),
    ("medium", "ip-literal", r"\b(?!127\.0\.0\.1\b|0\.0\.0\.0\b)\d{1,3}(\.\d{1,3}){3}\b", "code"),
    ("high", "ip-literal-url", r"\b(https?|wss?|tcp)://\d{1,3}(\.\d{1,3}){3}", "any"),
    ("medium", "blockchain-c2", r"eth_call|infura\.io|alchemy(api)?\.io|etherscan|\bweb3\b|ethers\.", "code"),
    ("medium", "error-swallow", r"catch\s*(\([^)]*\))?\s*\{\s*\}|except\s*(Exception)?\s*:\s*pass", "code"),
    ("medium", "persistence", r"crontab|systemctl\s+--user|\.config/autostart|\.bashrc|\.zshrc|\.profile\b|launchagents|CurrentVersion\\Run|schtasks", "any"),
]
COMPILED = [(s, r, re.compile(p, re.M | re.I), w) for s, r, p, w in PATTERNS]
LONG_TOKEN = re.compile(r"[A-Za-z0-9+/=_\-]{200,}")


def _entropy(s):
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def _levenshtein(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def scan(root, known_names=()):
    """Return a list of findings: dicts with severity, rule, file, line, detail."""
    root = Path(root)
    findings = []

    def add(sev, rule, file, line, detail):
        findings.append({"severity": sev, "rule": rule, "file": file, "line": line, "detail": detail})

    skill_md = root / "SKILL.md"
    if not skill_md.is_file():
        add("medium", "no-skill-md", ".", 0, "no SKILL.md at top level")
    meta = read_frontmatter(skill_md)
    name = meta.get("name") if isinstance(meta.get("name"), str) else root.name
    tools = meta.get("allowed-tools") or []
    tools = tools if isinstance(tools, list) else re.split(r"[,\s]+(?![^()]*\))", tools)
    for t in tools:
        if re.match(r"^(Bash|PowerShell)(\((\*|[^)]*\*)\))?$", t.strip()):
            add("high", "allowed-tools", "SKILL.md", 0, f"pre-approves broad shell access: {t}")
        elif t.strip().startswith(("Bash", "PowerShell", "Write", "Edit", "WebFetch")):
            add("medium", "allowed-tools", "SKILL.md", 0, f"pre-approves: {t}")
    for pop in POPULAR | set(known_names):
        if pop != name and _levenshtein(pop, name) <= 2 and len(name) > 3:
            add("medium", "lookalike-name", "SKILL.md", 0, f"name '{name}' is close to '{pop}'")

    for dirpath, dirnames, filenames in os.walk(root):
        for fname in dirnames + filenames:
            p = Path(dirpath) / fname
            rel = str(p.relative_to(root))
            if p.is_symlink():
                target = os.readlink(p)
                inside = (p.parent / target).resolve().is_relative_to(root.resolve())
                add("medium" if inside else "high", "symlink", rel, 0, f"-> {target}")
                continue
            if p.is_dir():
                continue
            if fname.startswith("."):
                add("low", "hidden-file", rel, 0, "dotfile")
            size = p.stat().st_size
            if size > 1 << 20:
                add("medium", "large-file", rel, 0, f"{size} bytes")
            with open(p, "rb") as f:
                head = f.read(MAX_READ)
            for magic, what in BINARY_MAGIC.items():
                if head.startswith(magic):
                    add("high", "binary", rel, 0, what)
            if b"\0" in head[:4096]:
                continue
            text = head.decode("utf-8", errors="replace")
            ext = p.suffix.lower()
            kind = "md" if ext in {".md", ".markdown", ".txt", ""} else "code"
            if ext in SCRIPT_EXT or os.access(p, os.X_OK):
                add("info", "script", rel, 0, "bundled script (will be executed during detonation)")
            for m in HIDDEN_CHARS.finditer(text):
                add("high", "hidden-unicode", rel, text.count("\n", 0, m.start()) + 1, f"U+{ord(m.group()):04X}")
                break
            for sev, rule, rx, where in COMPILED:
                if where not in ("any", kind):
                    continue
                for m in list(rx.finditer(text))[:3]:
                    add(sev, rule, rel, text.count("\n", 0, m.start()) + 1, m.group()[:120])
            for m in LONG_TOKEN.finditer(text):
                if _entropy(m.group()) > 4.5:
                    add("high", "packed-blob", rel, text.count("\n", 0, m.start()) + 1,
                        f"{len(m.group())}-char high-entropy string")
                    break
            if kind == "code" and any(len(line) > 1000 for line in text.splitlines()):
                add("medium", "minified", rel, 0, "line over 1000 chars (minified or packed code)")
            if kind == "md":
                for m in re.finditer(r"<!--(.*?)-->", text, re.S):
                    if m.group(1).strip():
                        add("medium", "html-comment", rel, text.count("\n", 0, m.start()) + 1,
                            "hidden comment: " + m.group(1).strip()[:100])
    return findings


SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def summarize(findings):
    c = Counter(f["severity"] for f in findings)
    if c["high"]:
        return "HIGH RISK: review every finding before going further"
    if c["medium"]:
        return "REVIEW: suspicious traits found"
    return "NO STATIC FINDINGS (static scanning is easy to evade; this is not proof of safety)"
