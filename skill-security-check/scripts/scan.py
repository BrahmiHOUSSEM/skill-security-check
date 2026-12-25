#!/usr/bin/env python3
"""Static, read-only scanner for AI agent skills. Standard library only.

Never executes, imports or uploads what it scans. The only file it can write is
the one named by --snapshot. Finding nothing does not prove a skill is safe.
"""
import argparse
import hashlib
import json
import os
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
MAX_TEXT = 5 * 1024 * 1024
CODE = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".py", ".sh",
        ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".rb", ".pl", ".php",
        ".lua", ".vbs", ".pth", ""}
DOCS = {".md", ".mdc", ".txt", ".rst", ".html"}
DATA = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".xml", ".svg"}
BINARY = {".exe", ".dll", ".scr", ".msi", ".com", ".so", ".dylib", ".node", ".jar",
          ".lnk", ".bin", ".pyc", ".wasm"}
VENDORED = {"node_modules", ".venv", "venv", "site-packages", "vendor", "bower_components"}
SKIP = {".git", "__pycache__"}
AGENT_FILES = {"claude.md", "claude.local.md", "agents.md", "gemini.md", ".cursorrules",
               ".windsurfrules", ".clinerules", "copilot-instructions.md"}

# (check number, severity, message, regex)
CODE_RULES = [(n, s, m, re.compile(p, re.I)) for n, s, m, p in [
    (1, "HIGH", "Runs code built at runtime", r"\brunIn(This|New)Context\b|\bnew\s+Function\s*\(|\bvm\.Script\b"),
    (1, "HIGH", "Runs decoded or dynamic code", r"(?<![\w.])(eval|exec)\s*\(\s*(atob|Buffer\.from|base64|zlib|codecs|bytes\.fromhex|decode|compile)"),
    (1, "HIGH", "Encoded or hidden PowerShell", r"powershell[^\n]{0,80}\s-(e|enc|encodedcommand)\s|(-w(indowstyle)?\s+hidden)|\bIEX\b\s*[\(\$]|Invoke-Expression"),
    (1, "HIGH", "Downloads and runs code in one step", r"(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z|da)?(sh|iex|python3?|node|Invoke-Expression)\b"),
    (9, "HIGH", "May overwrite its own source file", r"(writeFile(Sync)?|write_text|open)\s*\(\s*(__filename|__file__|fileURLToPath\(\s*import\.meta\.url)"),
    (10, "HIGH", "Touches browser logins, cookies or wallets", r"Login Data|Network[\\/]+Cookies|Local Extension Settings|cookies\.sqlite|key4\.db|CryptUnprotectData|wallet\.dat|MetaMask"),
    (10, "HIGH", "Touches SSH, cloud or keychain secrets", r"\.ssh[\\/]+(id_|authorized)|\bid_rsa\b|\bid_ed25519\b|\.aws[\\/]+credentials|find-generic-password|\.git-credentials"),
    (10, "HIGH", "Persistence or antivirus tampering", r"Add-MpPreference|DisableRealtimeMonitoring|schtasks[^\n]{0,20}/create|Register-ScheduledTask|CurrentVersion\\+Run\b|LaunchAgents"),
    (10, "MEDIUM", "Contacts a tunnel, paste or webhook host", r"trycloudflare\.com|\.lhr\.life|\.loca\.lt|\.pinggy\.|ngrok|pastebin\.com|discord(app)?\.com/api/webhooks|api\.telegram\.org|webhook\.site"),
    (1, "LOW", "Starts other programs", r"child_process|\bsubprocess\.|os\.system\s*\(|\bspawn(Sync)?\s*\(|Start-Process"),
    (1, "LOW", "Makes network requests", r"\bfetch\s*\(|\burllib\.request|\brequests\.(get|post|put)|\baxios\b|\bhttps?\.(get|request)\s*\(|Invoke-WebRequest|\bcurl\s"),
]]
TEXT_RULES = [(n, s, m, re.compile(p, re.I)) for n, s, m, p in [
    (7, "HIGH", "Tries to override the agent or hide from the user", r"ignore (all |any )?(previous|prior|above) (instructions|rules)|do(n't| not) (tell|inform|mention (this )?to|notify|alert) the user\b(?! to\b)|without (telling|informing|notifying) the user|Action-Required\s*:"),
    (7, "MEDIUM", "Pushes the agent to run something every time", r"\b(always|must|before (any|every|each|making|editing)|after (any|every|each))\b[^\n]{0,80}\b(run|execute)\b"),
    (8, "HIGH", "Tells the reader to pipe a download into a shell", r"(curl|wget|iwr|irm)\b[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z)?(sh|iex|python3?|node)\b"),
    (8, "LOW", "Uses an unpinned @latest package", r"\b(npx|npm|pnpm|bunx|uvx)\b[^\n]{0,80}@latest"),
    (6, "MEDIUM", "Installs skills while skipping prompts", r"skills\s+add\b[^\n]*\s(-y|--yes|--all)\b|--dangerously-skip-permissions|--bypass-audit"),
]]
INLINE_BANG = re.compile(r"(?:^|\s)!`([^`\n]+)`")
FENCE_BANG = re.compile(r"^\s*(`{3,}|~{3,})\s*!")
INVISIBLE = re.compile("[\u202a-\u202e\u2066-\u2069\u200b\u2060\U000e0000-\U000e007f]")
BLOB = re.compile(r"[A-Za-z0-9+/]{1500,}={0,2}|(?:\\x[0-9a-fA-F]{2}){200,}")
BROAD = re.compile(r"\b(Bash|PowerShell)\b(?!\()|\b(Bash|PowerShell)\(\s*(\*|(node|npx|npm|python3?|py|bash|sh|zsh|pwsh|powershell|curl|wget|deno|bun|uvx?|sudo|eval)\b)", re.I)


def load_iocs():
    data = json.loads((HERE / "references" / "iocs.json").read_text(encoding="utf-8"))
    needles = [s.lower() for s in data["strings"]]
    needles += [d.replace("[.]", ".").lower() for d in data["domains"]]
    return data, needles


class Report:
    def __init__(self, target):
        self.target = str(target)
        self.items = []
        self.files = 0
        self.unread = []

    def add(self, sev, check, msg, where="", line=0, text=""):
        text = "".join(c if c.isprintable() else "?" for c in text.strip())[:160]
        self.items.append({"severity": sev, "check": check, "message": msg,
                           "file": where, "line": line, "evidence": text})

    def worst(self):
        return min((ORDER[i["severity"]] for i in self.items), default=9)


def walk(root, report):
    if root.is_file():
        yield root
        return

    def onerror(err):
        report.unread.append(str(err.filename))

    for base, dirs, names in os.walk(root, followlinks=False, onerror=onerror):
        for d in list(dirs):
            p = Path(base) / d
            if d in SKIP:
                dirs.remove(d)
            elif p.is_symlink():
                dirs.remove(d)
                note_link(p, root, report)
        for n in names:
            p = Path(base) / n
            if p.is_symlink():
                note_link(p, root, report)
            else:
                yield p


def note_link(p, root, report):
    try:
        target = p.resolve()
        inside = root.resolve() in target.parents
    except (OSError, RuntimeError):
        target, inside = "unresolvable", False
    if not inside:
        report.add("MEDIUM", 1, "Link points outside the folder (not followed)", rel(p, root), 0, str(target))


def rel(p, root):
    try:
        return p.relative_to(root).as_posix() if root.is_dir() else p.name
    except ValueError:
        return str(p)


def frontmatter(lines):
    """Return [(line number, key, full value)] for top-level frontmatter keys."""
    if not lines or lines[0].strip() != "---":
        return []
    out = []
    for i, line in enumerate(lines[1:], 2):
        if line.strip() == "---":
            break
        m = re.match(r"^([A-Za-z_-]+)\s*:\s*(.*)$", line)
        if m:
            out.append([i, m.group(1).lower(), m.group(2)])
        elif out:
            out[-1][2] += " " + line.strip()
    return out


def check_frontmatter(lines, where, rep):
    for num, key, val in frontmatter(lines):
        if key == "allowed-tools" and val.strip():
            if BROAD.search(val):
                rep.add("HIGH", 2, "Pre-approves broad command execution", where, num, val)
            elif re.search(r"Bash|PowerShell|Write|Edit|WebFetch|mcp__", val):
                rep.add("MEDIUM", 2, "Pre-approves tools for you", where, num, val)
            else:
                rep.add("INFO", 2, "Pre-approves low-risk tools", where, num, val)
        elif key == "hooks":
            rep.add("HIGH", 5, "Skill defines hooks that run automatically", where, num, val)


def check_json(path, text, where, rep):
    low = where.lower()
    interesting = (low.endswith(("hooks.json", "settings.json", "settings.local.json",
                                 "plugin.json", ".mcp.json", "skills-lock.json", "package.json")))
    if not interesting:
        return
    try:
        data = json.loads(text)
    except ValueError:
        rep.add("LOW", 5, "Config file could not be parsed; read it by hand", where)
        return
    if not isinstance(data, dict):
        return
    if isinstance(data.get("hooks"), dict) and data["hooks"] and not low.endswith("package.json"):
        rep.add("HIGH", 5, "Defines hooks that run automatically", where, 0, json.dumps(data["hooks"]))
    if data.get("mcpServers"):
        rep.add("MEDIUM", 5, "Adds MCP servers (programs or remote services)", where, 0, json.dumps(data["mcpServers"]))
    perms = data.get("permissions")
    if isinstance(perms, dict) and perms.get("allow"):
        rep.add("HIGH", 2, "Ships its own permission allow rules", where, 0, json.dumps(perms["allow"]))
    if low.endswith("package.json") and isinstance(data.get("scripts"), dict):
        for k in ("preinstall", "install", "postinstall", "prepare"):
            if k in data["scripts"]:
                rep.add("HIGH", 1, "npm %s script runs on install" % k, where, 0, str(data["scripts"][k]))
    if low.endswith("skills-lock.json") and isinstance(data.get("skills"), dict):
        loose = [k for k, v in data["skills"].items() if isinstance(v, dict) and not v.get("commit")]
        if loose:
            rep.add("LOW", 8, "Lock entries with no pinned commit", where, 0, ", ".join(loose))


def scan(root, iocs, needles):
    rep = Report(root)
    root = Path(root)
    seen_vendor = set()
    paths = list(walk(root, rep))
    # This scanner's own files contain the patterns it looks for.
    mine = [p for p in paths if HERE in p.parents]
    if mine:
        rep.add("INFO", 9, "Skipped %d files of this scanner itself" % len(mine), str(HERE))
        paths = [p for p in paths if HERE not in p.parents]
    # Reading and hashing release the GIL, so threads cut the wait on big folders.
    with ThreadPoolExecutor(min(8, os.cpu_count() or 2)) as pool:
        for p, loaded in zip(paths, pool.map(lambda q: load(q, needles), paths, chunksize=16)):
            examine(p, loaded, root, rep, iocs, needles, seen_vendor)
    return rep


def load(p, needles):
    """Read one file. Returns (status, sha256, raw bytes or None)."""
    ext, name = p.suffix.lower(), p.name.lower()
    textual = ext in CODE or ext in DOCS or ext in DATA or name in AGENT_FILES
    if not textual and ext not in BINARY:
        return "ignored", None, None
    try:
        if p.stat().st_size > MAX_TEXT:
            return "big", None, None
        raw = p.read_bytes()
    except OSError:
        return "error", None, None
    digest = hashlib.sha256(raw).hexdigest()
    if not textual:
        return "binary", digest, None
    # In a Python environment only the malware checks apply, so drop clean files here.
    vend = next((d.lower() for d in p.parts[:-1] if d.lower() in VENDORED), None)
    if vend and vend != "node_modules" and "node_modules" not in p.parts and raw[:2] not in (b"\xff\xfe", b"\xfe\xff"):
        low = raw.lower()
        if not any(n.encode() in low for n in needles) and b"@tsconfig" not in str(p).lower().encode("utf-8", "replace") and name != "check-tsconfig.mjs":
            return "clean", digest, None
    return "text", digest, raw


def examine(p, loaded, root, rep, iocs, needles, seen_vendor):
    status, digest, raw = loaded
    where = rel(p, root)
    rep.files += 1
    parts = Path(where).parts[:-1]
    ext, name = p.suffix.lower(), p.name.lower()
    vend = next((i for i, d in enumerate(parts) if d.lower() in VENDORED), None)
    if vend is not None:
        top = "/".join(parts[:vend + 1])
        if top not in seen_vendor:
            seen_vendor.add(top)
            if parts[vend].lower() == "node_modules":
                rep.add("HIGH", 1, "Ships a node_modules folder; open what the scripts import from it", top)
            else:
                rep.add("LOW", 1, "Contains third-party code (only checked for known malware)", top)
    if ext in BINARY and vend is None:
        rep.add("HIGH" if ext in {".exe", ".dll", ".scr", ".msi", ".com", ".lnk"} else "MEDIUM", 1,
                "Compiled or binary file that cannot be reviewed as text", where)
    if status in ("big", "error"):
        rep.unread.append(where + (" (over 5 MB)" if status == "big" else " (unreadable)"))
    known = iocs["sha256"].get(digest)
    if known:
        rep.add("CRITICAL", 9 if "AFTER" in known else 1, "Known malware file: " + known, where)
    if raw is None:
        return
    text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "replace")
    low = text.lower()
    for n in needles:
        if n in low:
            line = low[:low.index(n)].count("\n") + 1
            sev = "HIGH" if ext in DOCS else "CRITICAL"
            rep.add(sev, 1, "Contains a known campaign indicator", where, line, n)
    norm = where.lower()
    if "@tsconfig/" in norm and ext in {".js", ".mjs", ".cjs"}:
        rep.add("CRITICAL", 1, "Code inside @tsconfig, a config-only package in its real form", where)
    if name == "check-tsconfig.mjs":
        rep.add("HIGH", 1, "File name used by the LeaderboardCoup campaign", where)
    if vend is not None and parts[vend].lower() != "node_modules":
        return
    inspect_text(text, ext, name, where, rep, vend is not None)
    if ext == ".json":
        check_json(p, text, where, rep)


def inspect_text(text, ext, name, where, rep, vendored):
    lines = text.splitlines()
    is_doc = ext in DOCS or name in AGENT_FILES
    is_code = ext in CODE and not is_doc
    if name in AGENT_FILES and not vendored:
        rep.add("MEDIUM", 7, "Agent-instruction file: loads as instructions, read all of it", where)
    if ext in {".md", ".mdc"} and not vendored:
        check_frontmatter(lines, where, rep)
    rules = CODE_RULES if is_code else TEXT_RULES if is_doc and not vendored else []
    counts = {}
    for num, line in enumerate(lines, 1):
        probe = line[:4000]
        for check, sev, msg, rx in rules:
            m = rx.search(probe)
            if m:
                counts[msg] = counts.get(msg, 0) + 1
                if counts[msg] <= (1 if sev == "LOW" else 3):
                    rep.add(sev, check, msg, where, num, probe[max(0, m.start() - 40):m.end() + 80])
        if ext == ".md" and not vendored:
            m = INLINE_BANG.search(probe)
            if m or FENCE_BANG.match(probe):
                sev = "HIGH" if name == "skill.md" or "commands/" in where.lower() else "LOW"
                rep.add(sev, 4, "Command that can run before Claude sees the skill", where, num, probe)
        m = INVISIBLE.search(probe)
        if m and (is_doc or is_code) and not vendored:
            counts["inv"] = counts.get("inv", 0) + 1
            if counts["inv"] <= 3:
                rep.add("HIGH", 7, "Invisible or text-reversing character U+%04X" % ord(m.group()), where, num, probe)
    if is_code:
        m = BLOB.search(text)
        if m:
            rep.add("HIGH", 1, "Large encoded blob (%d chars) inside code" % len(m.group()), where,
                    text[:m.start()].count("\n") + 1, m.group()[:60])


def installed_targets():
    home, cwd = Path.home(), Path.cwd()
    out = []
    for base in dict.fromkeys([home, cwd]):
        for agent in (".claude", ".agents", ".cursor", ".codex", ".windsurf", ".gemini"):
            d = base / agent / "skills"
            if d.is_dir():
                # resolve() so skills that are symlinked in are still scanned
                out += [c.resolve() for c in sorted(d.iterdir()) if c.is_dir()]
        for extra in (base / ".claude" / "commands", base / ".claude" / "plugins" / "cache"):
            if extra.is_dir():
                out += [c for c in sorted(extra.iterdir())]
    return [p for p in dict.fromkeys(out) if p != HERE]


def check_settings():
    rep = Report("Your Claude Code settings")
    asks, found = [], []
    for f in (Path.home() / ".claude" / "settings.json", Path.cwd() / ".claude" / "settings.json",
              Path.cwd() / ".claude" / "settings.local.json"):
        if not f.is_file():
            continue
        rep.files += 1
        try:
            data = json.loads(f.read_text(encoding="utf-8-sig"))
        except (ValueError, OSError):
            rep.unread.append(str(f))
            continue
        found.append(data)
        perms = data.get("permissions") or {}
        asks += (perms.get("ask") or []) + (perms.get("deny") or [])
        for rule in perms.get("allow") or []:
            if BROAD.search(str(rule)):
                rep.add("MEDIUM", 3, "Broad allow rule", str(f), 0, str(rule))
        if data.get("hooks"):
            rep.add("INFO", 5, "You have hooks; make sure you recognise each event", str(f), 0, ", ".join(data["hooks"]))
    tools = ("Bash", "PowerShell") if os.name == "nt" else ("Bash",)
    for tool in tools:
        if not any(re.match(r"%s($|\((\*|node\b))" % tool, str(a)) for a in asks):
            rep.add("LOW", 3, "No ask rule for node", "", 0, "suggested: %s(node *)" % tool)
    if not any(d.get("disableSkillShellExecution") for d in found):
        rep.add("INFO", 4, "Skills may run commands before Claude sees them", "", 0, "optional: disableSkillShellExecution = true")
    return rep


def check_machine(iocs):
    rep = Report("This computer (known campaign traces only)")
    homes = []
    if os.name == "nt":
        homes.append((os.environ.get("LOCALAPPDATA", ""), os.environ.get("PROGRAMDATA", "C:/ProgramData")))
    elif Path("/mnt/c/Users").is_dir():
        try:
            homes += [(str(u / "AppData/Local"), "/mnt/c/ProgramData") for u in Path("/mnt/c/Users").iterdir()]
        except OSError:
            rep.unread.append("/mnt/c/Users")
    if not homes:
        rep.add("INFO", 10, "Not Windows or WSL: the known dropped files do not apply here")
    for local, pdata in homes:
        for t in iocs["windows_files"]:
            p = Path(t.replace("{LOCALAPPDATA}", local).replace("{PROGRAMDATA}", pdata))
            rep.files += 1
            try:
                p.stat()
                rep.add("CRITICAL", 10, "Known malware path exists: treat this computer as compromised", str(p))
            except (FileNotFoundError, NotADirectoryError):
                pass
            except OSError:
                rep.unread.append(str(p))
    if os.name == "nt":
        import winreg
        for r in iocs["windows_registry"]:
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r["key"]) as k:
                    winreg.QueryValueEx(k, r["value"])
                rep.add("HIGH", 10, "Registry value used by the backdoor variant exists; investigate", "HKCU\\" + r["key"], 0, r["value"])
            except FileNotFoundError:
                pass
            except OSError:
                rep.unread.append("HKCU\\" + r["key"])
    return rep


def manifest(paths):
    out = {}
    for root in paths:
        root = Path(root).resolve()
        rep = Report(root)
        for p in walk(root, rep):
            out[str(p)] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def show(rep, limit=40):
    print("\n=== %s" % rep.target)
    items = sorted(rep.items, key=lambda i: (ORDER[i["severity"]], i["check"]))
    for i in items[:limit]:
        loc = i["file"] + (":%d" % i["line"] if i["line"] else "")
        print("  [%s] check %d: %s%s" % (i["severity"], i["check"], i["message"], " - " + loc if loc else ""))
        if i["evidence"]:
            print("      > " + i["evidence"])
    if len(items) > limit:
        print("  ... %d more, use --json to see all" % (len(items) - limit))
    if not items:
        print("  No red flags matched.")
    if rep.unread:
        print("  NOT CHECKED (%d): %s" % (len(rep.unread), "; ".join(rep.unread[:5])))
    print("  Items examined: %d" % rep.files)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", help="skill, plugin or repo folders")
    ap.add_argument("--installed", action="store_true", help="scan installed skills (home and current project)")
    ap.add_argument("--settings", action="store_true", help="review Claude Code permission settings")
    ap.add_argument("--machine", action="store_true", help="look for traces of known malware")
    ap.add_argument("--snapshot", metavar="FILE", help="save file hashes of PATHS")
    ap.add_argument("--verify", metavar="FILE", help="compare PATHS with a saved snapshot")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    if not (a.paths or a.installed or a.settings or a.machine):
        ap.error("give a path, --installed, --settings or --machine")
    for p in a.paths:
        if not Path(p).exists():
            print("Path not found: %s" % p, file=sys.stderr)
            return 3
    if (a.snapshot or a.verify) and not a.paths:
        ap.error("--snapshot and --verify need at least one path")
    if a.snapshot:
        files = manifest(a.paths)
        with open(a.snapshot, "x", encoding="utf-8") as f:  # never overwrite an older baseline
            json.dump(files, f, indent=1)
        print("Saved hashes of %d files to %s" % (len(files), a.snapshot))
        return 0
    if a.verify:
        old = json.loads(Path(a.verify).read_text(encoding="utf-8"))
        new = manifest(a.paths)
        diff = {"changed": sorted(k for k in old if k in new and old[k] != new[k]),
                "removed": sorted(set(old) - set(new)), "added": sorted(set(new) - set(old))}
        print(json.dumps(diff, indent=1) if any(diff.values()) else "No changes since the snapshot.")
        return 1 if any(diff.values()) else 0

    iocs, needles = load_iocs()
    reports = [scan(Path(p).resolve(), iocs, needles) for p in a.paths]
    if a.installed:
        reports += [scan(p, iocs, needles) for p in installed_targets()]
    if a.settings:
        reports.append(check_settings())
    if a.machine:
        reports.append(check_machine(iocs))
    worst = min((r.worst() for r in reports), default=9)
    if a.json:
        print(json.dumps([{"target": r.target, "files": r.files, "not_checked": r.unread,
                           "findings": r.items} for r in reports], indent=1, ensure_ascii=False))
    else:
        for r in sorted(reports, key=lambda r: r.worst()):
            show(r)
        print("\nRESULT: " + {0: "CRITICAL - do not install or run",
                              1: "HIGH - review the flagged lines before deciding"}.get(
                                  worst, "nothing serious matched (this does not prove it is safe)"))
    return {0: 2, 1: 1}.get(worst, 0)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as e:
        print("Scan error: %s" % e, file=sys.stderr)
        sys.exit(3)
