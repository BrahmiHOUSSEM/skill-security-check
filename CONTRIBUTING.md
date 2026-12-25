# Contributing

Useful contributions: new malware indicators, false positives, missed detections, and support for more agents.

## Reporting

Open an issue with the scanner's output and the line it flagged or missed. **Never attach live malware** or link to a page that serves it. Give the file's SHA-256 and a public research link instead.

## Changing the scanner

- Standard library only, Python 3.8+.
- It must stay read-only: never run, import or upload what it scans, and make no network calls.
- Add a test for every new rule: one input it should catch and, where false positives are likely, one it should ignore. Test inputs must be inert text.

Run the tests from the repo root:

```
python -m unittest discover -s tests -v
```

## Adding indicators

Edit `skill-security-check/references/iocs.json`. Write domains with `[.]` so nobody opens them by accident, add the public source to `sources`, and update the `updated` date. Use strings specific to the malware; a common word would flag honest skills.

## Editing SKILL.md

Do not write an exclamation mark directly before a backticked command, or open a code fence with one. Claude Code would run it when the skill loads.
