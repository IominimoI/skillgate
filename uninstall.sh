#!/usr/bin/env bash
# Uninstall skillgate. Hooks go first: they fail closed, so hooks pointing at a
# deleted skillgate would block every skill.
set -euo pipefail

STATE_DIR="${SKILLGATE_HOME:-$HOME/.config/skillgate}"
INSTALL_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"

ask() { read -r -p "$1 [y/N] " a; [[ "$a" == [yY] ]]; }

# 1. Revert exactly what install-settings added (unique backup made first).
#    Must run before step 3 deletes the record of those changes.
SKILLGATE_HOME="$STATE_DIR" "$INSTALL_DIR/bin/skillgate" uninstall-settings
grep -ls 'skillgate' .claude/settings.json .claude/settings.local.json 2>/dev/null \
  | sed 's/^/note: project settings still mention skillgate: /' || true

# 1b. The /skillgate command, only if it is still our unmodified copy.
CMD_DIR="${CLAUDE_CONFIG_DIR:-$HOME/.claude}/skills/skillgate"
if [[ -d "$CMD_DIR" && ! -L "$CMD_DIR" ]] && diff -rq "$INSTALL_DIR/skill" "$CMD_DIR" >/dev/null 2>&1; then
  rm -r -- "$CMD_DIR" && echo "removed $CMD_DIR"
elif [[ -e "$CMD_DIR" || -L "$CMD_DIR" ]]; then
  echo "note: $CMD_DIR differs from skillgate's copy; left in place"
fi

# 2. Remove the launcher symlink, if it points here.
for link in "$HOME/.local/bin/skillgate" /usr/local/bin/skillgate; do
  if [[ -L "$link" && "$(readlink -f "$link")" == "$INSTALL_DIR/bin/skillgate" ]]; then
    rm "$link" && echo "removed $link"
  fi
done

# 3. State: lockfile, reports, quarantine, token.
if [[ -d "$STATE_DIR" ]] && ask "Delete $STATE_DIR (lockfile, reports, quarantine, token)?"; then
  rm -rf -- "$STATE_DIR" && echo "removed $STATE_DIR"
fi

# 4. The program itself.
note=""; [[ -e "$INSTALL_DIR/.git" ]] && note=" It is a git checkout; local changes would be lost."
if ask "Delete the skillgate program at $INSTALL_DIR?$note"; then
  rm -rf -- "$INSTALL_DIR" && echo "removed $INSTALL_DIR"
fi
echo "skillgate uninstalled"
