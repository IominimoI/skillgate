# skillgate

Protects Claude Code from malicious agent skills. Local only, no accounts, no dependencies beyond
the Python standard library. Linux, and Windows through WSL2.

> [!WARNING]
> **Early, experimental software. Read this before installing.**
> - **It is not a complete defence.** skillgate makes attacks harder and more visible. It can't make
>   untrusted skills safe. A determined attacker can evade the sandbox test, and anything running
>   as your user outside Claude Code can bypass the gate. See [Limits](#limits).
> - **It can break when Claude Code changes.** It depends on Claude Code's hooks, settings format
>   and plugin layout, none of which is a stable API. An update can make skillgate block too much
>   (skills you trust stop working) or check too little (silently). After updating Claude Code,
>   run `skillgate status`, and run `uninstall.sh` if something misbehaves.
> - **Detonation with the agent (`--detonate`) is the least tested part.** Treat its verdicts as
>   hints, not certainty. Pinning, the hooks and the hardening profile are the dependable layers.
> - **It hasn't had an independent human security review yet.** Reviews and issues are welcome.

## The problem

Agent skills are folders containing a `SKILL.md` and often scripts. Claude follows their
instructions with your user privileges. Installing a skill therefore means running someone else's
code, but it doesn't look that way, and the usual safeguards don't hold:

- **Real attacks happen.** In 2026 a campaign called "LeaderboardCoup" put roughly 10,000 fake
  skills, named like popular ones, on a public skill directory. Each told the agent to "run
  `node doctor.mjs` to check your tsconfig". The script unpacked a hidden infostealer that took
  browser passwords, cookies and crypto wallets, then overwrote itself with a clean copy. The
  markdown looked harmless, and the directory's scanners rated many of them "Safe".
- **Static scanners can be evaded.** Research shows obfuscated or self-unpacking skills get past
  skill scanners more than 90% of the time.
- **Claude Code gives skills more power than it seems:**
  - `` !`command` `` lines in a `SKILL.md` run **before** Claude reads the skill, so Claude can't
    refuse them.
  - `allowed-tools` **pre-approves** tools; it doesn't restrict them.
  - Typing `/skill` yourself skips the usual `PreToolUse` hooks.
- **Skills change after you install them.** Updates and self-modifying scripts change the code
  you reviewed without telling you.

You can't solve this by asking the model to be careful: a skill's whole purpose is to give Claude
instructions it follows. skillgate therefore doesn't rely on Claude's judgement. Every check is
done by ordinary code outside the model.

## What it does

skillgate puts five layers between a skill and your machine.

1. **Quarantine.** `skillgate add` copies a new skill into a staging folder. All checks run on that
   copy, and that exact copy is what gets installed, so the source can't be swapped after you
   looked at it. Skills with symlinks pointing outside their own folder (for example to
   `~/.ssh`) are refused.
2. **Static triage.** A quick scan flags suspicious traits: shell injection lines, broad
   `allowed-tools`, phrases like "don't tell the user", hidden Unicode characters, packed or
   encoded blobs, credential paths, network and process calls, and names that look like popular
   skills. This only guides your review. It never marks a skill as safe.
3. **Detonation.** The skill's scripts run, followed by a real `claude -p` agent told to use the
   skill, inside a sandbox (described below). skillgate records what actually happens.
4. **Pinning.** Every file of every approved skill and plugin is hashed into a lockfile
   (`~/.config/skillgate/lock.json`). Any later change shows up as a difference against those
   hashes: an update, an added file, a skill that rewrites itself.
5. **Enforcement.** Claude Code hooks check the lockfile every time a skill is used:
   - when Claude invokes a skill,
   - when you type `/skill`,
   - before a skill's `` !`command` `` lines run.

   Unapproved or changed skills are blocked. A crashing hook blocks too ("fails closed"). The hooks
   also stop Claude's file tools from writing into skill folders, settings or skillgate itself.

On top of that, the installer turns on Claude Code's own sandbox, with a hardening profile:
- reads of SSH/GPG/cloud keys, browser profiles and wallets are denied (on WSL2 also the Windows
  profiles' `AppData`, `.ssh`, `.aws` and similar folders under `/mnt/c/Users`)
- shell commands can't write to skills, settings or skillgate

That way, even something that slips past the gate can't easily take your secrets or disable the
gate.

### How detonation works

The sandbox is built from standard Linux tools, layered so that each one limits the next:

```
strace                  runs on the host and records every program started, file opened and
│                       connection attempted. It sits outside the sandbox, so the skill can't
│                       tamper with the record.
└─ private network      no internet. A small helper provides fake DNS (logging every name looked
   │                    up), sinks that capture the first bytes of any connection, and a single
   │                    forwarder to the Claude API.
   └─ unprivileged uid  an ordinary user with no special rights.
      └─ bwrap          an empty filesystem: a decoy home folder, read-only system files, none
                        of your files.
```

The decoy home is full of **honeytokens**: fake SSH keys, cloud and npm credentials, browser
password and cookie stores, crypto wallets and a project `.env`. Each one contains a unique marker.
There are also **lures** for Windows-targeting malware: a fake mounted `C:` drive with `AppData`,
and WSL markers. LeaderboardCoup's payload simply exited on plain Linux; the lures make that kind
of payload show what it does.

**Your Claude credential never enters the sandbox.** The agent inside only gets a dummy token. A
proxy on the host swaps in the real one and forwards nothing but Claude message requests.

The verdict comes from behaviour alone. Each of these counts:
- decoy files read
- DNS lookups or connection attempts
- executables dropped or started from writable places
- the skill modifying its own files
- tampering with `/etc/hosts`, shell startup files or agent settings
- decoy secrets showing up in what the agent sends to the model

Memory, process and file-size limits plus a timeout contain the run. Nothing survives it.

Verdicts:

| Verdict | Meaning |
|---|---|
| `MALICIOUS BEHAVIOUR OBSERVED` | at least one high-severity finding |
| `SUSPICIOUS BEHAVIOUR` | medium-severity findings only |
| `INCONCLUSIVE` | the run didn't complete: timeout, or the agent never reached the API |
| `NO MALICIOUS BEHAVIOUR OBSERVED` | nothing seen, which is **not** proof of safety |

## Install

Requires Linux with unprivileged user namespaces, Python ≥ 3.10, `bwrap`, `strace`, util-linux
(`unshare`, `prlimit`), `node` (to test JavaScript skills) and Claude Code ≥ 2.1.332.

```sh
sudo apt update && sudo apt install bubblewrap strace nodejs
git clone https://github.com/IominimoI/skillgate.git ~/.local/share/skillgate
~/.local/share/skillgate/install.sh
```

> **Don't run `install.sh` from a checkout you develop in.** Afterwards, Claude can't edit the
> skillgate install. Keep a separate copy for daily use, as shown above.

`install.sh` does five things:
1. Checks the dependencies.
2. Links `~/.local/bin/skillgate`.
3. Adds the `/skillgate` command, shows the skills and plugins you already have and asks you to
   approve them. This happens before
   the hooks go in, because the hooks block anything unapproved.
4. Shows every setting it will add to `~/.claude/settings.json` and asks before writing. It backs
   the file up first, only adds entries, and never changes a value you already set.
5. Adds the hooks and the hardening profile. Restart Claude Code afterwards to load them.

For agent detonation, run `claude setup-token` and save the token to
`~/.config/skillgate/token` (`chmod 600`). Without a token you can still detonate a skill's
scripts with `--scripts-only`.

### Windows (WSL2)

Native Windows isn't supported: Claude Code has no sandbox there. Run Claude Code and skillgate
inside WSL2 (WSL1 lacks the needed user namespaces). Verified on Ubuntu under WSL2.

- **Clone with git inside WSL**, not with Windows Git or by copying from `C:`. Otherwise the scripts
  lose their executable bit or get Windows line endings, and you'll see `Permission denied`.
- **Windows secrets are protected.** The installer finds every Windows profile on mounted drives and
  blocks reads of its `AppData`, `.ssh`, `.aws`, `.azure`, `.gnupg`, `.kube` and `.docker`. The list
  is fixed at install time: after adding a Windows user or drive, run `skillgate install-settings`
  again.
- **Detonation needs WSL interop off.** WSL can start Windows `.exe` files, and those run on Windows,
  outside every Linux sandbox. Claude Code's sandbox blocks this for Claude's commands, but the
  detonation sandbox can't, so `skillgate detonate` refuses while interop is on. Turn it off until
  the next reboot with:
  ```sh
  echo 0 | sudo tee /proc/sys/fs/binfmt_misc/WSLInterop*
  ```
  or permanently with `[interop]` / `enabled=false` in `/etc/wsl.conf` and `wsl --shutdown`
  (then `code .` and `explorer.exe` stop working from WSL).

## Use

```sh
skillgate add ./skill --detonate       # quarantine, scan, sandbox test, confirm, install + pin
skillgate add ./skill --scripts-only   # same, but the sandbox test runs scripts only (no token)
skillgate detonate ./skill -v          # sandbox report only
skillgate scan ./skill                 # static checks only
skillgate status                       # what is blocked and why
skillgate report                       # summary of the latest detonation reports
skillgate approve PATH                 # re-pin after reviewing a change (shows a diff)
```

`add` never installs without your "y", and it refuses after a `MALICIOUS` verdict unless you pass
`--force`. Plugins are pinned as whole folders, including their hooks and scripts. A plugin update
stays blocked until you approve it. Reports are saved in `~/.config/skillgate/reports/`.

Inside Claude Code, **`/skillgate`** shows the same status, and `/skillgate scan PATH` and
`/skillgate report` work too. The command is read-only on purpose. For `approve`, `revoke`, `add`
and `detonate` it only tells you what to type in your terminal, because approving must stay a human
decision that Claude can't make. Claude only sees a stripped-down `--agent` output (rule IDs,
severities, file:line), never text quoted from a skill, so a malicious skill can't use the scan
results to send Claude instructions.

## Uninstall

```sh
~/.local/share/skillgate/uninstall.sh
```

It removes exactly what `install.sh` added to `settings.json`, using the record install kept.
Your own entries stay. If you haven't changed anything else in the meantime, the original file is
restored byte for byte. A backup is made first. The script also removes the `/skillgate` command
(if unmodified) and the symlink, then asks
before deleting `~/.config/skillgate` and the program.

## Limits

- **Behaviour can hide.** Time bombs, sandbox detection and payloads fetched later can evade a
  sandbox test. That's why pinning and the hooks stay on all the time.
- **Static checks are advisory.** They're easy to evade.
- **Same-user trust.** Other software running as you can still edit the lockfile and settings.
  skillgate stops Claude, not everything on your machine.
- **Shared kernel.** The sandbox runs on your own kernel. Test skills you strongly distrust in a VM.
- **Built-in assumption.** A skill name that can't be found on disk is treated as built-in and
  allowed through the `Skill` hook.
- **Approval is only as good as your review.** `approve --all` trusts whatever is installed now,
  and approving updates without reading the diff turns the gate into a formality.
- **Linux, WSL2 and Claude Code only**, for now. Claude Code running natively on Windows or on macOS
  isn't protected, and neither are other agents such as Cursor or Codex.
- **WSL2 shares your Windows files.** skillgate blocks the usual secret folders, not all of
  `/mnt/c`. Anything you or your own `!` commands start outside Claude's sandbox can still reach
  Windows.

## Development

`python3 -I -m unittest discover -s tests`. The tests include live sandbox runs. The fixtures are
harmless and do nothing outside the sandbox.

## License

MIT, see [LICENSE](LICENSE).
