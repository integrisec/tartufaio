# Changelog

All notable changes to tartufaio are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning follows [Semantic Versioning](https://semver.org/).

---

## [1.1.0] - 2026-12-17

### Added
- Interactive run controls: type `s`+Enter to skip the share currently being scanned, `q`+Enter
  (or Ctrl-C) to abort the entire run, and `p`+Enter (or just Enter) to print live progress
  (elapsed time, shares processed, current target, success/fail/skip counts).
- TruffleHog now runs as a background job internally (tracked by PID) so it can be signaled
  and interrupted mid-scan rather than blocking as an uninterruptible foreground pipeline.
- Skipped and aborted shares are recorded in `scan_errors.log` (`[SKIPPED]` / `[ABORTED]`) and
  counted separately in the final run summary.
- Graceful fallback when stdin isn't an interactive terminal (e.g. cron): a one-line notice is
  printed and the `s`/`p` controls are disabled, while Ctrl-C-based abort remains available.
- `-v` flag: verbose/debug mode that prints `[TRACE]` diagnostics for the interactive
  skip/abort/status signal path (keyboard input received, signal handlers firing, return
  codes propagating through `run_scan` → `scan_share` → the main loop). Off by default.
- The startup banner now shows the version number (`v${TARTUFAIO_VERSION}`), kept in sync
  automatically with future version bumps.
- `-r` flag: resume a previous run. Every run now writes a hidden progress file
  (`<output_folder>/.tartufaio_progress`) recording each share's result (success/fail/skipped)
  as it finishes; a share still in progress when the run stopped is not recorded, so it's
  retried. Passing `-r` against the same output folder skips shares already recorded as
  completed instead of rescanning everything from share 1. Starting a new run *without* `-r`
  backs up any existing progress file (timestamp-suffixed) before starting fresh.

### Changed
- Elapsed time (in the `p`/status report and the final run summary) now breaks down into
  days/hours/minutes/seconds instead of only minutes/seconds, so a long run reads as
  `19h 12m 16s` instead of `1152m 16s`. Leading zero units are omitted for short runs.
- Spelling in README.md changed to American English (`authorised`/`Unauthorised` →
  `authorized`/`Unauthorized`).

### Fixed
- The background keyboard listener stopped reading further commands after relaying a single
  `q` (abort), so a second `q`, `s`, or `p` typed later in the run had no effect and keypresses
  just appeared as inert text — forcing the user to fall back on repeated physical Ctrl-C
  presses. The listener now keeps running for the entire scan, including after an abort is
  requested, and is only torn down when the script actually exits. It also now reports a
  one-line warning if it ever genuinely loses access to `/dev/tty`, instead of dying silently.
- The main loop now breaks immediately in the same iteration once a share reports it was
  aborted, instead of waiting until the top of the next loop iteration to notice.
- Pressing `s`/`q`/Ctrl-C sometimes appeared to do nothing, or took many repeated presses
  before the run actually stopped or moved on, even though TruffleHog logged "Received
  signal, shutting down." / "cleaned temporary artifacts" each time. Root cause: some
  TruffleHog versions log that shutdown message on `SIGTERM` but then resume scanning
  instead of actually exiting the process, so a single `SIGTERM` isn't reliably enough to
  stop it. `stop_trufflehog()` now sends `SIGTERM` and arms an independent 5-second watchdog
  that escalates to `SIGKILL` if the process is still alive afterward — no further keypresses
  needed, and it doesn't depend on TruffleHog's own signal handling.
- `-o <dir>` (and `-m <dir>`) with a trailing slash (e.g. `-o ~/secrets/`) produced a double
  slash in derived paths, such as `~/secrets//scan_errors.log`. Trailing slashes are now
  stripped right after argument validation.
- Renamed the "Mode" summary label to "Credential mode" for clarity, since it describes the
  credential-trying strategy (`-a` try-all vs. stop-at-first-success), not a general run mode.
- Pressing Enter to check status (`p`) during a scan could cause the share to be wrongly
  treated as finished and unmounted mid-scan, appearing as an unintended skip. Root cause:
  Bash's `wait` builtin returns early when *any* trapped signal is delivered while it's
  blocked — not only ones meant to interrupt it — so the SIGUSR2 status signal was
  prematurely waking `wait` even though TruffleHog was still actually running. `run_scan`
  now loops `wait` until the process has genuinely exited, re-waiting if it was interrupted
  by an unrelated signal.
- `trufflehog` could fail to be found (`command not found`) on subsequent invocations after
  being auto-installed, because `sudo` often resets `PATH` to a `secure_path` that excludes
  `/usr/local/bin`. The script now explicitly prepends `/usr/local/bin` to `PATH` at startup.
- Credentials written with Windows-style `DOMAIN\username` syntax in the username field were
  silently defaulting to the `WORKGROUP` domain instead of the intended domain, causing
  authentication failures. The credentials parser (file, `-u` flag, and interactive prompt)
  now detects and correctly splits `DOMAIN\username` into its domain and username parts.

---

## [1.0.0] - 2025-03-14

### Added
- Initial release.
- Accepts a plain-text list of UNC/SMB paths (both `//server/share` and
  `\\server\share` syntax supported).
- Multi-credential file support (`-c`): one `user:pass[:domain]` entry per line;
  blank lines and `#` comments are ignored.
- **First-success mode** (default): the first credential that successfully mounts a
  share is used and remaining credentials are skipped for that share.
- **Try-all mode** (`-a`): every credential is attempted per share; each successful
  mount triggers an independent TruffleHog scan with its own numbered log file.
- Single-credential flags (`-u`, `-p`, `-d`) as a lighter alternative to `-c`.
- Interactive credential prompt fallback when neither `-c` nor `-u` is supplied.
- Auto-installation of `cifs-utils` via `apt-get`, `dnf`, or `yum`.
- Auto-installation of TruffleHog via the official install script (requires `curl`
  or `wget`).
- Shares mounted read-only (`ro`) to avoid any modifications to target systems.
- SMBv3 attempted first; falls back to kernel-negotiated version on failure.
- Log filenames derived from the actual server and share name:
  `trufflehog_<server>_<share>[_N].log`.
- Log files include a header recording the UNC path, credential used, and UTC
  timestamp.
- `scan_errors.log` collects mount and scan failures for later review.
- `trap EXIT` cleanup: mount point is always unmounted and removed, even on crash
  or Ctrl-C.
- Colour-coded terminal output (info / ok / warn / error).
- Scan summary printed at exit showing total / succeeded / failed share counts,
  credential set count, and active mode.
- ASCII art banner depicting a truffle hunter and hog on startup.
