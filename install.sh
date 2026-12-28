#!/usr/bin/env bash
# Install skillgate: check dependencies, link the launcher, baseline existing skills,
# then merge settings (with backup). Undo everything with uninstall.sh.
set -euo pipefail

DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
SG="$DIR/bin/skillgate"
BIN_DIR="$HOME/.local/bin"
MIN_CLAUDE="2.1.332"  # first version with the PreSkillShellCommand hook

ask() { read -r -p "$1 [y/N] " a; [[ "$a" == [yY] ]]; }

# 0. Environment
((EUID)) || { echo "run as your normal user, not root: skillgate installs into your ~/.claude"; exit 1; }
[[ "$(cat /proc/sys/kernel/osrelease 2>/dev/null)" == *-Microsoft ]] &&
  { echo "WSL1 detected; skillgate needs WSL2 (wsl --set-version <distro> 2)"; exit 1; }
if [[ ! -x "$SG" ]] || grep -q $'\r' "$SG"; then
  echo "$SG is not executable or has Windows line endings."
  echo "Clone with git inside Linux/WSL (not Windows Git, not a copy from C:)."; exit 1
fi

# 1. Dependencies
missing=()
for t in python3 bwrap strace unshare prlimit; do command -v "$t" >/dev/null || missing+=("$t"); done
if ((${#missing[@]})); then
  echo "missing: ${missing[*]} (Debian/Ubuntu: sudo apt install bubblewrap strace util-linux python3)"; exit 1
fi
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || { echo "Python >= 3.10 required"; exit 1; }
unshare -r true 2>/dev/null || echo "warning: unprivileged user namespaces are off; detonation won't work"
command -v node >/dev/null || echo "note: node not found; JavaScript skills can't be detonated"
if v=$(claude --version 2>/dev/null | grep -oE '^[0-9]+(\.[0-9]+)+'); then
  printf '%s\n%s\n' "$MIN_CLAUDE" "$v" | sort -V -C || { echo "Claude Code $v is older than $MIN_CLAUDE; update first"; exit 1; }
else
  echo "warning: claude CLI not found; hooks need Claude Code >= $MIN_CLAUDE"
fi

# 2. Launcher
mkdir -p "$BIN_DIR"
if [[ -L "$BIN_DIR/skillgate" && "$(readlink -f "$BIN_DIR/skillgate")" == "$SG" ]]; then
  :
elif [[ -e "$BIN_DIR/skillgate" || -L "$BIN_DIR/skillgate" ]]; then
  echo "$BIN_DIR/skillgate already exists and is not this install; remove it first"; exit 1
else
  ln -s "$SG" "$BIN_DIR/skillgate" && echo "linked $BIN_DIR/skillgate"
fi
[[ ":$PATH:" == *":$BIN_DIR:"* ]] || echo "note: add $BIN_DIR to your PATH"

# 2b. The read-only /skillgate command (pinned in step 3 like any other skill)
CMD_DIR="${CLAUDE_CONFIG_DIR:-$HOME/.claude}/skills/skillgate"
if [[ ! -e "$CMD_DIR" && ! -L "$CMD_DIR" ]]; then
  mkdir -p "$CMD_DIR" && cp "$DIR/skill/SKILL.md" "$CMD_DIR/" && echo "added the /skillgate command"
elif ! diff -rq "$DIR/skill" "$CMD_DIR" >/dev/null 2>&1; then
  echo "note: $CMD_DIR differs from this version; to update: rm -r '$CMD_DIR', then run install.sh again"
fi

# 3. Baseline: approve what's installed now, before the hooks start blocking unapproved skills
echo; "$SG" status --all || true
echo; "$SG" approve --all || true
if ! "$SG" status >/dev/null; then
  echo "Unapproved skills will be BLOCKED once the hooks are active."
  ask "Continue anyway?" || { echo "stopped; settings unchanged"; exit 1; }
fi

# 4. Settings (shows every addition, asks, backs up settings.json first)
echo; "$SG" install-settings
echo; echo "skillgate installed. Restart Claude Code to load the hooks."
