# What Fob protects, and what it doesn't

## Covered

| Threat | What stops it |
|---|---|
| Someone finds or copies the drive | Every key, name and log entry is encrypted with age. Passwords use scrypt at 256 MiB per guess, and weak ones are refused. |
| A tricked agent tries to send a key elsewhere | For services Fob knows, and keys saved with `--host`, `fob http` allows only those exact hosts, over HTTPS, and shows a warning when it refuses. It does not follow redirects, ignores proxy settings, and rejects headers that would change the credential or target. |
| An agent prints or logs a key | It never receives one from `fob http`. Replies and `fob run` output are scrubbed, including base64, hex and URL-encoded forms. |
| A tricked agent makes damaging changes | **Not stopped by default.** With `fob confirm on`, changes need approval in a desktop window and deletes always ask. |
| Someone edits files on the drive to redirect a key | A key's rules are encrypted with its value, and break-glass rules are checked again on use. Forging an entry needs a public key that is only stored encrypted. |
| An agent opens the password manager | Copying or viewing a value needs your password again, even while the drive is unlocked. The clipboard is cleared after 30 seconds and when the drive locks. |
| You walk away | Pulling the drive or sleep ends the process and kills programs it started. `fob confirm on` adds limits of 30 idle minutes and 8 hours. |

## Not covered

**Keys saved without a website.** If Fob doesn't recognise a service and you don't give a host, that key can be sent to any HTTPS address. A tricked agent could send it to an attacker. You would see a notification naming the website, but after the fact. Use `--host` for keys that matter. Saved logins, meaning entries with a username, are never sent to websites.

**Missed notifications.** Notifications tell you a key was used; they don't stop anything, and nobody may be watching. `fob log` keeps the full list.

**Agents misusing a key while the drive is plugged in.** Fob asks for one password per plug-in and then stays out of the way, so any agent or program running as you can use your everyday keys until you pull the drive. Keys tied to a host can't be sent elsewhere by `fob http`, but `fob run` gives the real value to any program it starts. If that is too much trust, use `fob confirm on`, or `--ask always` on the keys that matter.

**Malware running as you while the drive is unlocked.** It could log your password, copy the drive, replace this program, imitate its windows, or click its buttons. Ordinary USB drives have no secure chip, so nothing on one can prevent that. The break-glass drawer limits the damage: malware gets it only if you type that password on the infected machine. **After an attack, start on a clean device.**

**Agents that control your screen.** With `fob confirm on`, one with accessibility or screen control could press "Allow". Don't grant that to agents you wouldn't trust with the keys.

**Programs started with `fob run`.** They hold the real key and can do anything with it. Scrubbing catches accidents, not intent. A process that deliberately detaches itself can also outlive the drive.

**Files while a program uses them.** Most programs only accept a file's path, so `fob run` writes a real copy to `~/.fob/run`, readable only by your user account. It is deleted when the program ends, when you lock Fob, and when you pull the drive. If the computer loses power first, the copy stays until you next unlock Fob. Deleting a file doesn't guarantee its contents are gone from the disk, so turn on FileVault or your system's disk encryption. `.env` files are given as variables, so no copy is written unless the command asks for one with `{name}`.

**The original of a file you saved.** Fob doesn't delete it. Until you do, it is as exposed as before.

**Clipboard history.** Any program can read a value while it is on the clipboard. On a Mac, Fob marks what it copies so that clipboard apps which follow the convention skip it. `fob save` and `--clipboard` clear the clipboard after saving, but clipboard managers and other devices sharing your clipboard may have kept a copy. Any program can read the clipboard before you save.

**What an allowed request does.** Host pinning stops a key leaving, not misuse of the service it belongs to. Reads can expose private data. Use narrowly scoped tokens.

**A trojan planted on the drive.** An infected computer could alter the programs on it. After using a computer you don't trust, run the installer again from a clean one, which replaces them.

**The installer.** `curl … | sh` runs a script from this repository, so it trusts GitHub and the maintainer's account. The script checks a checksum, which catches a damaged download but not a malicious release. Releases are built by GitHub Actions from the public code, with a signed record of that. If you're signed in to the `gh` tool, the script checks the record; you can too, with `gh attestation verify fob.tar.gz --repo mylesndavid/fob`. The record proves where a file was built, not that the code is safe. To avoid all this, build it yourself.

**Rollback.** Someone with write access could restore an older copy of an encrypted file, or delete files. Keep a backup.

**Old copies.** Changing a password re-encrypts this drive. Copies made earlier still open with the old password, so replace the keys themselves if one is missing.

## Design notes

- `keys/daily.age` and `keys/breakglass.age` are X25519 identities, each encrypted with a password.
- Values are read from the drive only when used. The background process keeps the everyday identity in memory, never the break-glass one. It disables core dumps and debugger attachment. Go cannot guarantee that memory is wiped, so locking ends the process.
- That process runs from a copy in `~/.fob/run` and listens on a socket only your user account can open. Any program running as you can ask it for things; rules and approvals are what limit them.

## Reporting a problem

Please [report it privately](https://github.com/mylesndavid/fob/security/advisories/new) rather than opening a public issue. Never include a real key.
