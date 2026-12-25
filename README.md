# skill-security-check

[![tests](https://github.com/BrahmiHOUSSEM/skill-security-check/actions/workflows/tests.yml/badge.svg)](https://github.com/BrahmiHOUSSEM/skill-security-check/actions/workflows/tests.yml)

A Claude Code skill that checks other AI agent skills **before** you install them, audits the ones you already have, and guides recovery if a bad one ran.

**Why:** in December 2026, researchers found thousands of malicious skills on skills.sh that installed a Windows password stealer. The instructions looked normal; the malware was hidden one file deeper.

- **Read-only.** It never runs what it scans, and the scanner makes no network calls.
- **No dependencies.** Just Python 3.8 or newer.
- **Clear verdict.** Do not install, Caution, or No red flags found.

## Install

You need [Git](https://git-scm.com/downloads) and [Python](https://www.python.org/downloads/). Read the files before you install them; that is the point of this skill.

**Windows (PowerShell)**

```powershell
git clone https://github.com/BrahmiHOUSSEM/skill-security-check.git
New-Item -ItemType Directory -Force "$env:USERPROFILE\.claude\skills" | Out-Null
Copy-Item -Recurse -Force skill-security-check\skill-security-check "$env:USERPROFILE\.claude\skills\"
```

**macOS / Linux**

```bash
git clone https://github.com/BrahmiHOUSSEM/skill-security-check.git
mkdir -p ~/.claude/skills
cp -r skill-security-check/skill-security-check ~/.claude/skills/
```

Then start a new Claude Code session.

## Use

Type `/skill-security-check`, or just ask:

- "Is this skill safe?" with a link
- "Scan my installed skills"
- "Am I infected?"

You can also run the scanner without Claude, from the cloned folder. On macOS and Linux, use `python3`.

```
python -I skill-security-check/scripts/scan.py PATH_TO_SKILL
python -I skill-security-check/scripts/scan.py --installed --settings --machine
```

Example output:

```
=== my-downloads/ts-helper
  [CRITICAL] check 1: Code inside @tsconfig, a config-only package in its real form - node_modules/@tsconfig/strictest/index.js
  [HIGH] check 2: Pre-approves broad command execution - SKILL.md:4
      > Bash(node *)

RESULT: CRITICAL - do not install or run
```

| Exit code | Meaning |
|---|---|
| 0 | Nothing serious matched |
| 1 | High: review the flagged lines, or files changed since a snapshot |
| 2 | Critical: do not install |
| 3 | Scan error |

Add `--json` for machine-readable output. `--snapshot FILE` and `--verify FILE` show which files changed over time.

## The 10 checks

1. Bundled `node_modules` that can hide a payload
2. `allowed-tools` that pre-approve commands for you
3. Your own permission "ask" rules
4. Commands that run before the model sees the skill
5. Hooks that run automatically
6. Installs that skip confirmation prompts
7. Hidden instructions in `CLAUDE.md`, `AGENTS.md` and similar files
8. Pinning the exact version you reviewed
9. Files that changed after install
10. Traces of a known infection, and how to recover

The scanner finds patterns. Claude then reads the files and judges what they mean.

## Limits

- A clean result does **not** prove a skill is safe.
- Expect false positives. Official install commands such as `curl ... | sh` are flagged too, so look at each line.
- The known-malware list (`references/iocs.json`) covers the December 2026 LeaderboardCoup campaign and will go out of date.
- Scanning a copy of this repo reports CRITICAL, because the repo contains the malware names it searches for.

## Contributing

False positives, missed detections and new indicators are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
