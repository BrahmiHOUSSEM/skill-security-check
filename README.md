# skill-security-check

A Claude Code skill that checks other AI agent skills **before** you install them, audits the ones you already have, and guides recovery if a bad one ran.

The scanner only reads files. It never runs what it scans, makes no network calls, and needs only Python 3.8+.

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

## Install

Read the files first; that is the point of this skill. Then copy the `skill-security-check` folder into `~/.claude/skills/` (on Windows, `%USERPROFILE%\.claude\skills\`).

## Use

Ask Claude "is this skill safe?" with a link, "scan my installed skills" or "am I infected?", or run the scanner directly:

```
python -I skill-security-check/scripts/scan.py PATH_TO_SKILL
python -I skill-security-check/scripts/scan.py --installed --settings --machine
```

Exit codes: 0 nothing serious, 1 high, 2 critical, 3 scan error.

## Limits

- A clean result does **not** prove a skill is safe. It is static pattern matching plus a careful read.
- Expect false positives; look at each flagged line.
- The known-malware list (`references/iocs.json`) covers the December 2026 LeaderboardCoup campaign and will go out of date.

## Credits

- The 10 checks are based on [this video](https://www.youtube.com/shorts/EPwRiodhc9c) by Tirtha Sarker, with corrections from the Claude Code documentation.
- Malware indicators come from [JFrog](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) and [SafeDep](https://safedep.io/blog/malicious-agent-skills-skills-sh-infostealer).

Not affiliated with any of them.
