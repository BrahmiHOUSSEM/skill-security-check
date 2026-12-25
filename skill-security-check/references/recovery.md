# Recovery: a malicious skill was found or ran

First decide which case applies.

| Evidence | Treat as |
|---|---|
| Bad skill present, no sign it was run | Exposed. Do "Contain" and "Clean up" |
| It ran, or may have, on Windows or WSL | Compromised. Do everything |
| It ran on macOS or ordinary Linux | For the December 2026 campaign, researchers saw machine details sent (IP, hostname, username) but no files stolen. For any other malware, assume compromised |
| Machine scan shows a dropped file | Compromised, even if every skill looks clean now |

Ways to tell if it ran: agent transcripts and shell history that mention the script, a file changed since install (`npx skills check`), or dropped files from `scan.py --machine`. A clean loader file is not proof, because this malware overwrites itself.

## 1. Contain
- Disconnect the affected computer from the network and stop using agents on it.
- Note the skill name, source, install time and file hashes before deleting anything.

## 2. Secure accounts, from a DIFFERENT clean device
Doing this on the infected machine hands over the new passwords too. The user does these steps; never ask for or handle their passwords.

1. Email account first, since it resets all the others.
2. For each important account: change the password, then **sign out of all devices / sessions**. Stolen cookies work without a password, so the sign-out matters as much as the change.
3. Check recovery email, phone, forwarding rules and connected apps for changes.
4. Revoke and reissue API keys, tokens and SSH keys that were on the machine (GitHub, npm, cloud, AI providers, `.env` files).
5. Crypto: create a new wallet with a new seed on a clean device and move funds there. A new password on the old wallet does not help.
6. Steam, Roblox, Discord and similar: revoke sessions and sign in again.
7. Watch bank and card activity.

## 3. Clean up
- Remove the skill from every agent folder (`.claude`, `.agents`, `.cursor`, project and home), plus any CLAUDE.md, AGENTS.md, `.cursorrules` or `.windsurfrules` that came with it. Confirm the exact list with the user first.
- Run a full scan with Microsoft Defender, including an Offline scan, and check for exclusions the user did not add.
- For a compromised Windows machine, recommend backing up documents only and reinstalling Windows. Later variants installed a backdoor, and removing one file does not prove it is gone.

## 4. Report
Report the skill to the registry and the repository host. For a work machine, tell the security team before cleaning anything.
