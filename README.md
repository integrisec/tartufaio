# tartufaio 🐗

```
  +------------------------------------------------------------------+
  |                                                                  |
  |                    T  A  R  T  U  F  A  I  O                     |
  |                     SMB Share Secret Scanner                     |
  |                    "il cacciatore di tartufi"                    |
  |                                                                  |
  |          _______                                                 |
  |         (_______) .---.                                          |
  |         ( o   o )/     \           _______                       |
  |          \ ___ / | BAG |          / o   o \                      |
  |           \___/   \___/          (  (vvv)  )~~  *sniff sniff*    |
  |           /| |\     |             \_______/                      |
  |          / | | \    | <-- stick      | |                         |
  |         /  | |  \   |            ~~~-+-+~~~                      |
  |        /___|_|___\  |                                            |
  |                     |                                            |
  +------------------------------------------------------------------+
```

**tartufaio** (*il cacciatore di tartufi* — "the truffle hunter") (pronounced tar-too-FAH-yoh)
is a Bash script for automated secret scanning across SMB/CIFS network shares. It mounts each
share, runs [TruffleHog](https://github.com/trufflesecurity/trufflehog) against the filesystem,
saves the results, unmounts, and moves on — iterating through a list of UNC paths and a list of
credential sets automatically.

Designed for internal red team engagements, penetration tests, and security audits where
multiple shares and credential sets need to be evaluated quickly.

---

## Features

- Accepts a plain-text list of UNC/SMB paths (`//server/share` or `\\server\share`)
- Multi-credential support — supply a credential file with one `user:pass[:domain]` entry
  per line; each share is tried against all credentials in order
- **First-success mode** (default) — stops at the first credential that mounts a share
- **Try-all mode** (`-a`) — attempts every credential per share, producing a separate scan
  log for each successful mount (useful for spotting permission differences between accounts)
- Auto-installs `cifs-utils` (via `apt`, `dnf`, or `yum`) and TruffleHog if not present
- Mounts shares **read-only** — no modifications to target systems
- **Interactive run controls** — skip the current share, abort the whole run, or check
  progress at any time without killing the process (`s` / `q` / `p` + Enter)
- **Resumable** (`-r`) — a run that was aborted or interrupted can be restarted and will
  skip shares already completed instead of rescanning everything from the start
- Cleans up mount points automatically, even on crash or Ctrl-C (`trap EXIT`)
- Color-coded output; scan summary at the end
- Log filenames encode the actual server and share name:
  `trufflehog_<server>_<share>.log`

---

## Requirements

| Requirement | Notes |
|---|---|
| Linux (x86_64) | Tested on Ubuntu 22.04 / 24.04, RHEL 8/9 |
| `bash` ≥ 4.0 | Ships with all modern distros |
| `root` / `sudo` | Required for `mount`/`umount` |
| `cifs-utils` | Auto-installed if missing |
| `curl` or `wget` | Used to install TruffleHog if missing |
| TruffleHog ≥ 3.x | Auto-installed to `/usr/local/bin` if missing |

---

## Installation

```bash
git clone https://github.com/youruser/tartufaio.git
cd tartufaio
chmod +x tartufaio.sh
```

---

## Usage

```
sudo ./tartufaio.sh -i <shares_file> -o <output_folder> [OPTIONS]
```

## Example Usage

1) ```nxc smb ~/targets.txt -u 'DOMAIN\USER' -p 'PASSWORD' --log ~/results.txt --shares```
2) ```grep -aE "(READ|WRITE|READ,WRITE)" ~/results.txt | sed '/IPC\$\|print\$\|NETLOGON\|SYSVOL/d' > ~/smb-targets.txt```
3) ```awk '{printf "\\\\%s\\%s\r\n", $9, $12}' ~/smb-targets.txt > tartufaio-targets.txt # For IPs```
   or
   ```awk '{printf "\\\\%s.DOMAIN_FQDN\\%s\r\n", $11, $12}' ~/smb-targets.txt > ~/tartufaio-targets.txt # For hostnames```
4) ```sudo ./tartufaio.sh -i ~/tartufaio-targets.txt -o ~/tartufaio-results -c ~/creds.txt # or -p 'USER' -p 'PASSWORD' -d 'DOMAIN'```
5) Profit!

### Options

| Flag | Description | Default |
|---|---|---|
| `-i <file>` | UNC/SMB shares input file | *(required)* |
| `-o <dir>` | Output folder for scan logs | *(required)* |
| `-c <file>` | Credentials file (`user:pass[:domain]` per line) | *(prompted if omitted)* |
| `-u <user>` | Single SMB username — `DOMAIN\user` syntax accepted (alternative to `-c`) | — |
| `-p <pass>` | Single SMB password (alternative to `-c`) | — |
| `-d <domain>` | SMB domain/workgroup for use with `-u`/`-p` | `WORKGROUP` |
| `-m <dir>` | Base directory for the mount point | `/mnt/smb_scan` |
| `-a` | Try **all** credentials per share, not just the first that works | off |
| `-v` | Verbose/debug mode — print `[TRACE]` diagnostics for the interactive skip/abort/status signal path (noisy; useful for troubleshooting) | off |
| `-r` | Resume a previous run against the same `-o` folder, skipping shares already recorded as completed | off |
| `-h` | Show help and exit | — |

### Credential priority

`-c` credentials file > `-u`/`-p`/`-d` flags > interactive prompt

---

### Resuming an interrupted run (`-r`)

Every run writes a hidden progress file, `<output_folder>/.tartufaio_progress`, with one line
per finished share: its result (`success` / `fail` / `skipped`) and its UNC path. A share that
was still in progress when the run was aborted, killed, or otherwise stopped is **not**
recorded, so it gets retried.

To continue a run that stopped partway through, rerun the same command with `-r` added:

```bash
sudo ./tartufaio.sh -i shares.txt -o ~/secrets -c creds.txt -r
```

Already-completed shares are skipped (and still counted in the final summary); only the
remaining ones are (re)scanned.

Starting a **new** run against the same `-o` folder *without* `-r` backs up any existing
progress file (renamed with a timestamp suffix, e.g. `.tartufaio_progress.20261218110300.bak`)
and starts fresh from share 1.

---

### Interactive controls

While a scan is running, type a letter and press **Enter** in the same terminal:

| Key | Action |
|---|---|
| `s` | Skip the share currently being scanned and move on to the next one |
| `q` | Abort the entire run and exit (same effect as **Ctrl-C**) |
| `p` *(or just press Enter with nothing typed)* | Print current progress: elapsed time, shares processed, current target, success/fail/skip counts |

These controls require stdin to be an interactive terminal. If the script is run from cron,
a pipe, or anywhere else without a TTY, the `s`/`p` controls are unavailable (a one-line
notice is printed) — but **Ctrl-C always works** to abort, regardless of TTY.

> Skipping or aborting stops the in-progress TruffleHog scan immediately, unmounts the
> current share cleanly, and records the interruption in `scan_errors.log` before moving on
> (skip) or printing the final summary (abort). The one exception is the `mount` step itself
> (typically a second or two) — a `q` keypress won't interrupt a `mount` call already in
> flight, though Ctrl-C generally will, since it's delivered to the whole process group by
> the terminal.

---

## Input file formats

### Shares file (`-i`)

One UNC path per line. Both slash styles are accepted. Lines beginning with `#` and blank
lines are ignored.

```
# Domain file servers
//fileserver01/Finance
//fileserver01/HR
\\nas.corp.local\Backups

# Remote office
//ro-fs01/Public
```

### Credentials file (`-c`)

Format: `username:password[:domain]` — one set per line. The domain field is optional and
defaults to `WORKGROUP`. Passwords may be empty (guest / null session).

**Two ways to specify a domain** (both are supported, and may even be mixed on the same line):

1. **Colon syntax** — append the domain as a third, colon-delimited field:
   `username:password:DOMAIN`
2. **Backslash syntax** — write the domain directly in the username field, Windows-style:
   `DOMAIN\username:password`

If both are present (`DOMAIN\username:password:OTHERDOMAIN`), the explicit colon-delimited
domain field wins; the backslash is still stripped from the username either way.

Colons inside passwords are also supported. The parser splits on the **first** colon to
extract the username, and treats the **last** colon-delimited token as the domain (when it
is non-empty and contains no spaces). Everything in between is the password.

```
# Colon syntax
jsmith:P@ssw0rd!:CORP

# Backslash syntax — equivalent to the line above
CORP\jsmith:P@ssw0rd!

# Password containing colons
jsmith:P@ss:w0rd!:CORP

# Local administrator fallback (no domain)
administrator:Welcome1

# Guest / null session
guest:
```

> **Edge case:** if your password ends with a colon-delimited word-like token and you are
> not supplying a domain, the parser will interpret that final token as the domain. To avoid
> this, append a trailing colon to force no domain: `jsmith:P@ss:word:` — the empty final
> field is ignored and `WORKGROUP` is used.

> **Security note:** Restrict permissions on this file (`chmod 600 creds.txt`) and never
> commit it to version control. See `.gitignore`.

---

## Examples

**Single credential, stop at first success:**
```bash
sudo ./tartufaio.sh -i shares.txt -o /tmp/results -u jsmith -p 'P@ssw0rd!' -d CORP
```

**Credential file, stop at first success:**
```bash
sudo ./tartufaio.sh -i shares.txt -o /tmp/results -c creds.txt
```

**Credential file, try all credentials per share (`-a`):**
```bash
sudo ./tartufaio.sh -i shares.txt -o /tmp/results -c creds.txt -a
```

**Custom mount base:**
```bash
sudo ./tartufaio.sh -i shares.txt -o /tmp/results -c creds.txt -m /tmp/mnt
```

---

## Output

Each successfully scanned share produces a log file in the output folder:

```
/tmp/results/
  trufflehog_fileserver01_Finance.log        ← first (or only) successful credential
  trufflehog_fileserver01_Finance_2.log      ← second working credential (only with -a)
  trufflehog_nas.corp.local_Backups.log
  scan_errors.log                            ← mount/scan/skip/abort failures (if any)
  .tartufaio_progress                        ← hidden; tracks completed shares for -r
```

`scan_errors.log` also records shares that were skipped (`[SKIPPED]`) or cut short by an
abort (`[ABORTED]`) via the interactive controls, alongside ordinary mount and scan failures.

Each log file begins with a header identifying the share and the credential used:

```
# TruffleHog scan of: //fileserver01/Finance
# Mounted with:       jsmith@CORP
# Scan started:       2025-03-14T10:23:01Z
# ─────────────────────────────────────────────
<trufflehog output>
```

---

## Disclaimer

This tool is intended for **authorized security testing only**. Only run it against systems
you own or have explicit written permission to test. Unauthorized access to computer systems
is illegal. The authors accept no liability for misuse.

---

## License

MIT — see [LICENSE](LICENSE).
