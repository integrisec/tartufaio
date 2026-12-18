#!/usr/bin/env bash
# ==============================================================================
# tartufaio v1.1.0 — "il cacciatore di tartufi"
# SMB share secret scanner (mounts shares and runs TruffleHog against them)
#
# Usage:
#   sudo ./tartufaio.sh -i <shares_file> -o <output_folder> [OPTIONS]
#
# ── Input file (-i): one UNC path per line ────────────────────────────────────
#   //server1/share1
#   //server2/share2
#   \\server3\share3        (backslashes are accepted)
#   # lines starting with # are ignored, as are blank lines
#
# ── Credentials file (-c): one credential set per line ───────────────────────
#   Format:  username:password[:domain]
#   The domain field is optional; it defaults to WORKGROUP when omitted.
#   Lines starting with # and blank lines are ignored.
#
#   Two equivalent ways to specify a domain:
#     1. Colon syntax:     username:password:DOMAIN
#     2. Backslash syntax: DOMAIN\username:password
#
#   Example:
#     # domain admin (colon syntax)
#     jsmith:P@ssw0rd!:CORP
#     # domain admin (backslash syntax — equivalent)
#     CORP\jsmith:P@ssw0rd!
#     # local fallback account
#     administrator:Welcome1
#     # guest / null session
#     guest:
#
#   Each share is tried against every credential set in order.
#   The first successful mount wins; remaining credentials are skipped.
#   If no credential works the share is recorded in scan_errors.log.
#
# ── Options ───────────────────────────────────────────────────────────────────
#   -i <file>     Path to the UNC/SMB shares input file          (required)
#   -o <dir>      Path to the output folder for scan logs        (required)
#   -c <file>     Path to the credentials file                   (required
#                   unless -u/-p are used for a single credential)
#   -u <user>     Single SMB username  (alternative to -c; DOMAIN\user syntax ok)
#   -p <pass>     Single SMB password  (alternative to -c)
#   -d <domain>   SMB domain/workgroup used with -u/-p (default: WORKGROUP)
#   -m <dir>      Base directory for the mount point (default: /mnt/smb_scan)
#   -a            Try ALL credentials against every share, even after a
#                   successful mount. Each working credential gets its own
#                   scan and log file (e.g. trufflehog_server_share_2.log).
#   -v            Verbose/debug mode: print [TRACE] diagnostics for the
#                   interactive skip/abort/status signal path (useful for
#                   troubleshooting; noisy, off by default).
#   -r            Resume a previous run: skip any share already recorded as
#                   completed (succeeded, failed, or skipped) in that output
#                   folder's progress file, and continue from there.
#   -h            Show this help message
#
# ── Resuming an interrupted run (-r) ──────────────────────────────────────────
#   Every run writes a hidden progress file, <output_folder>/.tartufaio_progress,
#   recording one line per share as it finishes: its result (success/fail/
#   skipped) and its UNC path. A run that was aborted (q/Ctrl-C), killed, or
#   just stopped partway through can be restarted with the same -i/-o and -r
#   added; already-completed shares are skipped and only the remaining ones
#   are (re)scanned.
#
#   Starting a new run against the same -o WITHOUT -r backs up any existing
#   progress file (with a timestamp suffix) and starts fresh from share 1.
#
# ── Interactive controls (while running, type the letter then press Enter) ───
#   s             Skip the share currently being scanned and move to the next
#   q             Abort the entire run and exit (Ctrl-C does the same thing)
#   p   (or just press Enter with no letter)   Show current progress/status
#
#   These controls require stdin to be an interactive terminal. If none is
#   detected (e.g. run from cron or with stdin redirected), only Ctrl-C
#   (abort) is available.
#
# Requirements:
#   - Must be run as root (or with sudo) for mount/umount privileges
#   - cifs-utils must be installable via apt or yum/dnf
#   - Internet access to install trufflehog if not already present
# ==============================================================================

TARTUFAIO_VERSION="1.1.0"

set -euo pipefail

# ── PATH fixup ─────────────────────────────────────────────────────────────────
# sudo often resets PATH to the "secure_path" defined in /etc/sudoers, which
# frequently excludes /usr/local/bin — the directory the TruffleHog installer
# writes to. Without this, `trufflehog` is installed successfully but then
# "not found" on every subsequent invocation within the same sudo session.
# Prepend it defensively so the binary is always resolvable regardless of the
# inherited PATH.
export PATH="/usr/local/bin:${PATH}"

# ── Colour helpers ─────────────────────────────────────────────────────────────
RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

info()    { echo -e "${CYAN}[INFO]${RESET}  $*"; }
success() { echo -e "${GREEN}[OK]${RESET}    $*"; }
warn()    { echo -e "${YELLOW}[WARN]${RESET}  $*"; }
error()   { echo -e "${RED}[ERROR]${RESET} $*" >&2; }
die()     { error "$*"; exit 1; }
# debug: only prints when -v/--verbose is enabled. Used for the [TRACE]
# diagnostics along the interactive skip/abort/status signal path.
debug()   { [[ "$VERBOSE" == true ]] && echo "[TRACE] $*" >&2; true; }

# ── Defaults ───────────────────────────────────────────────────────────────────
INPUT_FILE=""
OUTPUT_DIR=""
CREDS_FILE=""
SINGLE_USER=""
SINGLE_PASS=""
SINGLE_DOMAIN="WORKGROUP"
MOUNT_BASE="/mnt/smb_scan"
MOUNT_POINT=""   # set in setup_mount_base
TRY_ALL=false    # set to true with -a
VERBOSE=false    # set to true with -v
RESUME=false     # set to true with -r
PROGRESS_FILE=""         # set once OUTPUT_DIR is known, in load_progress()
declare -A COMPLETED_SHARES=()   # normalized UNC -> result (success|fail|skipped)

# Parallel arrays holding the parsed credential sets loaded at startup
CRED_USERS=()
CRED_PASSES=()
CRED_DOMAINS=()

# ── Run-control state (interactive skip/abort/status) ──────────────────────────
MAIN_PID=$$          # the top-level script PID; keyboard watcher signals this
ABORT_REQUESTED=false
SKIP_CURRENT=false
TRUFFLEHOG_PID=""    # PID of the currently-running trufflehog process, if any
KEYWATCH_PID=""      # PID of the background keyboard-listener subshell, if any
TOTAL_SHARES=0
CURRENT_SHARE_NUM=0
CURRENT_SHARE_NAME=""
SUCCESS_COUNT=0
FAIL_COUNT=0
SKIP_COUNT=0

# ── Usage ──────────────────────────────────────────────────────────────────────
usage() {
    grep '^#' "$0" | grep -v '#!/' | sed 's/^# \{0,2\}//'
    exit 0
}

# ── Argument parsing ───────────────────────────────────────────────────────────
while getopts ":i:o:c:u:p:d:m:avrh" opt; do
    case $opt in
        i) INPUT_FILE="$OPTARG"   ;;
        o) OUTPUT_DIR="$OPTARG"   ;;
        c) CREDS_FILE="$OPTARG"   ;;
        u) SINGLE_USER="$OPTARG"  ;;
        p) SINGLE_PASS="$OPTARG"  ;;
        d) SINGLE_DOMAIN="$OPTARG";;
        m) MOUNT_BASE="$OPTARG"   ;;
        a) TRY_ALL=true           ;;
        v) VERBOSE=true           ;;
        r) RESUME=true            ;;
        h) usage ;;
        :) die "Option -$OPTARG requires an argument." ;;
        \?) die "Unknown option: -$OPTARG" ;;
    esac
done

# ── Privilege check ────────────────────────────────────────────────────────────
[[ $EUID -eq 0 ]] || die "This script must be run as root (try: sudo ./tartufaio.sh $*)"

# ── Validate required arguments ────────────────────────────────────────────────
[[ -n "$INPUT_FILE" ]] || die "Shares input file is required (-i)."
[[ -n "$OUTPUT_DIR" ]] || die "Output directory is required (-o)."
[[ -f "$INPUT_FILE" ]] || die "Shares input file not found: $INPUT_FILE"

# Strip any trailing slash(es) so later "${DIR}/file" concatenation never
# produces a double slash (e.g. -o ~/secrets/ would otherwise yield
# ~/secrets//scan_errors.log).
OUTPUT_DIR="${OUTPUT_DIR%/}"
MOUNT_BASE="${MOUNT_BASE%/}"

# ── Split DOMAIN\user syntax out of a username ─────────────────────────────────
# Accepts a username and the currently-resolved domain (pass "WORKGROUP" if no
# explicit domain was given elsewhere). If the username contains a backslash
# (Windows-style "DOMAIN\user"), splits it and returns the bare username and
# the backslash-derived domain — unless an explicit domain was already given
# (i.e. the incoming domain is not the literal default "WORKGROUP"), in which
# case the explicit domain wins and the backslash portion is still stripped
# from the username.
#
# Usage:  split_domain_user "<user>" "<current_domain>"
#         then read the globals SPLIT_USER and SPLIT_DOMAIN
SPLIT_USER=""
SPLIT_DOMAIN=""
split_domain_user() {
    local raw_user="$1" current_domain="$2"
    SPLIT_USER="$raw_user"
    SPLIT_DOMAIN="$current_domain"

    if [[ "$raw_user" == *\\* ]]; then
        local backslash_domain="${raw_user%%\\*}"
        local backslash_user="${raw_user#*\\}"
        if [[ -n "$backslash_domain" && -n "$backslash_user" ]]; then
            SPLIT_USER="$backslash_user"
            # Only apply the backslash-derived domain if no explicit domain
            # was already supplied elsewhere (still the WORKGROUP default).
            if [[ "$current_domain" == "WORKGROUP" ]]; then
                SPLIT_DOMAIN="$backslash_domain"
            fi
        fi
    fi
}

# ── Load credentials ───────────────────────────────────────────────────────────
# Priority: -c file  >  -u/-p/-d flags  >  interactive prompt
load_credentials() {
    if [[ -n "$CREDS_FILE" ]]; then
        # ── Credentials file mode ──────────────────────────────────────────────
        [[ -f "$CREDS_FILE" ]] || die "Credentials file not found: $CREDS_FILE"

        local lineno=0
        while IFS= read -r line || [[ -n "$line" ]]; do
            (( lineno++ )) || true
            # Trim leading/trailing whitespace
            line="${line#"${line%%[![:space:]]*}"}"
            line="${line%"${line##*[![:space:]]}"}"
            # Skip blanks and comments
            [[ -z "$line" || "$line" == \#* ]] && continue

            # Format: username:password[:domain]
            #
            # Parsing strategy that correctly handles colons inside passwords:
            #   - username  = everything before the FIRST colon
            #   - remainder = everything after the first colon
            #   - domain    = the segment after the LAST colon in remainder,
            #                 but only when it is non-empty and word-like
            #                 (no whitespace) — distinguishes a real domain
            #                 field from a password that happens to contain
            #                 a trailing colon-delimited token
            #   - password  = everything between the first and last colon
            #                 (or the entire remainder when no domain present)
            local u p d remainder
            u="${line%%:*}"           # everything up to the first colon
            remainder="${line#*:}"    # everything after the first colon

            if [[ "$remainder" == *:* ]]; then
                local last_field="${remainder##*:}"
                if [[ -n "$last_field" && "$last_field" != *[[:space:]]* ]]; then
                    # Non-empty, whitespace-free trailing field → treat as domain
                    d="$last_field"
                    p="${remainder%:*}"   # everything before the last colon
                else
                    # Looks like part of the password — no domain supplied
                    p="$remainder"
                    d="WORKGROUP"
                fi
            else
                # Only one colon in the line — remainder is purely the password
                p="$remainder"
                d="WORKGROUP"
            fi

            # username is mandatory
            if [[ -z "$u" ]]; then
                warn "Credentials file line $lineno: empty username — skipping."
                continue
            fi

            # ── DOMAIN\user syntax ──────────────────────────────────────────────
            # Many people naturally write Windows-style "DOMAIN\username" in the
            # username field rather than using a separate colon-delimited domain
            # field. Detect and split it. An explicit colon-delimited domain
            # field (set above, so $d is no longer "WORKGROUP") takes precedence.
            split_domain_user "$u" "$d"
            u="$SPLIT_USER"
            d="$SPLIT_DOMAIN"

            CRED_USERS+=("$u")
            CRED_PASSES+=("$p")
            CRED_DOMAINS+=("$d")
        done < "$CREDS_FILE"

        local count="${#CRED_USERS[@]}"
        [[ $count -gt 0 ]] || die "No valid credential entries found in: $CREDS_FILE"
        info "Loaded $count credential set(s) from $CREDS_FILE"

    elif [[ -n "$SINGLE_USER" ]]; then
        # ── Single credential via flags ────────────────────────────────────────
        if [[ -z "$SINGLE_PASS" ]]; then
            read -rsp "SMB Password for '${SINGLE_USER}': " SINGLE_PASS
            echo
        fi
        # -d defaults to "WORKGROUP" unless the caller explicitly set it, so a
        # DOMAIN\user in -u still gets honoured when -d was left at default.
        split_domain_user "$SINGLE_USER" "$SINGLE_DOMAIN"
        CRED_USERS=("$SPLIT_USER")
        CRED_PASSES=("$SINGLE_PASS")
        CRED_DOMAINS=("$SPLIT_DOMAIN")
        info "Using single credential: ${SPLIT_USER}@${SPLIT_DOMAIN}"

    else
        # ── Interactive prompt ─────────────────────────────────────────────────
        warn "No credentials file (-c) or username (-u) provided."
        warn "Falling back to interactive single-credential entry."
        local u p d
        read -rp  "SMB Username: " u
        read -rsp "SMB Password: " p; echo
        read -rp  "SMB Domain   [WORKGROUP]: " d
        d="${d:-WORKGROUP}"
        split_domain_user "$u" "$d"
        CRED_USERS=("$SPLIT_USER")
        CRED_PASSES=("$p")
        CRED_DOMAINS=("$SPLIT_DOMAIN")
    fi
}

# ── Create output directory ────────────────────────────────────────────────────
mkdir -p "$OUTPUT_DIR" || die "Cannot create output directory: $OUTPUT_DIR"
info "tartufaio v${TARTUFAIO_VERSION}"
info "Logs will be written to: $OUTPUT_DIR"

# ── Install cifs-utils if needed ───────────────────────────────────────────────
install_cifs_utils() {
    if ! command -v mount.cifs &>/dev/null; then
        info "Installing cifs-utils..."
        if command -v apt-get &>/dev/null; then
            apt-get update -qq && apt-get install -y cifs-utils
        elif command -v dnf &>/dev/null; then
            dnf install -y cifs-utils
        elif command -v yum &>/dev/null; then
            yum install -y cifs-utils
        else
            die "Cannot install cifs-utils: no supported package manager found (apt/dnf/yum)."
        fi
        success "cifs-utils installed."
    else
        success "cifs-utils already installed."
    fi
}

# ── Install TruffleHog if needed ───────────────────────────────────────────────
install_trufflehog() {
    if command -v trufflehog &>/dev/null; then
        success "TruffleHog already installed: $(trufflehog --version 2>&1 | head -1)"
        return
    fi

    info "TruffleHog not found. Installing..."

    if command -v curl &>/dev/null; then
        curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh \
            | sh -s -- -b /usr/local/bin
    elif command -v wget &>/dev/null; then
        wget -qO- https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh \
            | sh -s -- -b /usr/local/bin
    else
        die "Neither curl nor wget is available. Install one and retry."
    fi

    command -v trufflehog &>/dev/null \
        || die "TruffleHog installation failed — binary not found in PATH."
    success "TruffleHog installed: $(trufflehog --version 2>&1 | head -1)"
}

# ── Create mount base directory ────────────────────────────────────────────────
setup_mount_base() {
    MOUNT_POINT="${MOUNT_BASE}/target"
    if [[ -d "$MOUNT_POINT" ]]; then
        if mountpoint -q "$MOUNT_POINT" 2>/dev/null; then
            warn "Something is already mounted at $MOUNT_POINT — attempting unmount."
            umount "$MOUNT_POINT" || die "Cannot unmount existing share at $MOUNT_POINT"
        fi
    else
        mkdir -p "$MOUNT_POINT" || die "Cannot create mount point: $MOUNT_POINT"
    fi
    info "Mount point: $MOUNT_POINT"
}

# ── Count total shares up front (for progress reporting) ───────────────────────
count_total_shares() {
    local count=0
    local line
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        [[ -z "$line" || "$line" == \#* ]] && continue
        (( count++ )) || true
    done < "$INPUT_FILE"
    TOTAL_SHARES=$count
}

# ── Resume support (-r) ──────────────────────────────────────────────────────────
# Tracks which shares have already been fully processed (success, failed scan,
# or skipped) in a small progress file inside the output directory, so a run
# that was aborted or interrupted can be restarted with -r and pick up where
# it left off instead of rescanning everything from share 1.
load_progress() {
    PROGRESS_FILE="${OUTPUT_DIR}/.tartufaio_progress"

    if [[ "$RESUME" == true && -f "$PROGRESS_FILE" ]]; then
        local result unc loaded=0
        while IFS=$'\t' read -r result unc || [[ -n "$result" ]]; do
            [[ -z "$unc" ]] && continue
            COMPLETED_SHARES["$unc"]="$result"
            (( loaded++ )) || true
        done < "$PROGRESS_FILE"
        info "Resuming: ${loaded} previously-processed share(s) found — they will be skipped."
    elif [[ "$RESUME" == true ]]; then
        warn "Resume (-r) requested, but no progress file found at ${PROGRESS_FILE} — starting fresh."
        : > "$PROGRESS_FILE"
    else
        if [[ -f "$PROGRESS_FILE" ]]; then
            local backup="${PROGRESS_FILE}.$(date +%Y%m%d%H%M%S).bak"
            mv "$PROGRESS_FILE" "$backup"
            warn "Found an existing progress file from a previous run; moved it to $(basename "$backup")."
            warn "Pass -r to resume from it instead of starting a fresh run."
        fi
        : > "$PROGRESS_FILE"
    fi
}

# record_progress: mark a share as finished (success|fail|skipped) so a future
# -r run knows to skip it.
record_progress() {
    local unc="$1" result="$2"
    COMPLETED_SHARES["$unc"]="$result"
    printf '%s\t%s\n' "$result" "$unc" >> "$PROGRESS_FILE"
}

# format_elapsed: render a count of seconds as "Xd Yh Zm Ws", omitting any
# leading units that are zero (so short runs still just show "Zm Ws" instead
# of "0d 0h 2m 5s"), to keep long multi-hour/multi-day runs readable.
format_elapsed() {
    local total="$1"
    local dd=$(( total / 86400 ))
    local hh=$(( (total % 86400) / 3600 ))
    local mm=$(( (total % 3600) / 60 ))
    local ss=$(( total % 60 ))

    local out=""
    [[ $dd -gt 0 ]] && out+="${dd}d "
    [[ $dd -gt 0 || $hh -gt 0 ]] && out+="${hh}h "
    [[ $dd -gt 0 || $hh -gt 0 || $mm -gt 0 ]] && out+="${mm}m "
    out+="${ss}s"
    echo "$out"
}

# ── Status / progress report (triggered by 'p'+Enter, or SIGUSR2) ─────────────
print_status() {
    {
        echo
        echo -e "${BOLD}── Status ───────────────────────────────────────${RESET}"
        echo "  Elapsed       : $(format_elapsed "$SECONDS")"
        echo "  Progress      : ${CURRENT_SHARE_NUM} / ${TOTAL_SHARES} share(s)"
        echo "  Current share : ${CURRENT_SHARE_NAME:-(between shares)}"
        echo "  Succeeded     : ${SUCCESS_COUNT}"
        echo "  Failed        : ${FAIL_COUNT}"
        echo "  Skipped       : ${SKIP_COUNT}"
        echo -e "${BOLD}──────────────────────────────────────────────────${RESET}"
        echo
    } >&2
}

# ── Signal handlers for interactive controls ────────────────────────────────────
# on_skip: abandon the share currently being scanned and move to the next one.
# stop_trufflehog: send SIGTERM, then arm an independent watchdog that
# escalates to SIGKILL after a grace period if the process is still alive.
# Some TruffleHog versions log "shutting down" / "cleaned temporary
# artifacts" on SIGTERM but then re-enter their scan loop instead of
# actually exiting, requiring several signals before they truly stop. The
# watchdog guarantees forward progress without depending on the user
# pressing anything a second (or fifth) time.
KILL_GRACE_SECONDS=5
stop_trufflehog() {
    local pid="$TRUFFLEHOG_PID"
    [[ -z "$pid" ]] && return
    kill -0 "$pid" 2>/dev/null || return
    kill -TERM "$pid" 2>/dev/null || true
    (
        sleep "$KILL_GRACE_SECONDS"
        if kill -0 "$pid" 2>/dev/null; then
            debug "watchdog: PID $pid still alive ${KILL_GRACE_SECONDS}s after SIGTERM — sending SIGKILL"
            kill -KILL "$pid" 2>/dev/null || true
        fi
    ) &
}

on_skip() {
    SKIP_CURRENT=true
    warn "[SKIP] Skip requested — stopping current share scan..."
    stop_trufflehog
}

# on_abort: stop the whole run after cleaning up the current share.
on_abort() {
    debug "on_abort fired  (was ABORT_REQUESTED=$ABORT_REQUESTED, TRUFFLEHOG_PID=$TRUFFLEHOG_PID)"
    ABORT_REQUESTED=true
    warn "[ABORT] Abort requested — finishing current step and stopping..."
    stop_trufflehog
}

# on_status: just report progress; does not interrupt anything.
on_status() {
    print_status
}

# ── Background keyboard listener ────────────────────────────────────────────────
# Reads simple line-based commands from the controlling terminal so the user
# can skip/abort/check status without needing raw/no-echo terminal modes.
# Requires stdin to be an interactive terminal; silently does nothing otherwise
# (Ctrl-C still works for abort either way, since it's a real signal).
start_key_watcher() {
    if [[ ! -t 0 ]]; then
        info "No interactive terminal detected — 's'/'p' controls disabled (Ctrl-C to abort still works)."
        return
    fi

    (
        # Reset inherited traps in the subshell so it only ever does its own job.
        trap - USR1 USR2 INT TERM
        # IMPORTANT: keep listening for the whole run, even after an abort is
        # requested. The main script doesn't exit the instant 'q' is pressed
        # (it finishes cleaning up the current share first), so the watcher
        # needs to still be alive to relay a repeated 'q'/Ctrl-C if the user
        # presses it again, and to keep 'p' (status) working throughout. It is
        # only ever torn down by cleanup() when the whole script actually exits.
        while true; do
            if ! IFS= read -r cmd < /dev/tty; then
                # /dev/tty closed, EOF, or became unreadable. Report this
                # instead of dying silently, since a silently-dead watcher
                # looks identical to "the user's keypress did nothing".
                echo -e "\033[1;33m[WARN]\033[0m  Keyboard listener lost /dev/tty — 's'/'p'/'q' controls are no longer available (Ctrl-C still works)." >&2
                break
            fi
            # Trim whitespace and lowercase (pure bash, no extra processes)
            cmd="${cmd,,}"
            cmd="${cmd#"${cmd%%[![:space:]]*}"}"
            cmd="${cmd%"${cmd##*[![:space:]]}"}"
            debug "key watcher read: '$cmd'"
            case "$cmd" in
                s|skip)        kill -USR1 "$MAIN_PID" 2>/dev/null || true ;;
                q|quit|abort)  kill -INT  "$MAIN_PID" 2>/dev/null || true ;;
                p|status|"")   kill -USR2 "$MAIN_PID" 2>/dev/null || true ;;
            esac
        done
    ) &
    KEYWATCH_PID=$!
}

# ── Cleanup: unmount, stop background helpers, remove mount base ───────────────
cleanup() {
    if [[ -n "$TRUFFLEHOG_PID" ]] && kill -0 "$TRUFFLEHOG_PID" 2>/dev/null; then
        kill -TERM "$TRUFFLEHOG_PID" 2>/dev/null || true
    fi
    if [[ -n "$KEYWATCH_PID" ]] && kill -0 "$KEYWATCH_PID" 2>/dev/null; then
        kill "$KEYWATCH_PID" 2>/dev/null || true
    fi
    if [[ -n "$MOUNT_POINT" ]] && mountpoint -q "$MOUNT_POINT" 2>/dev/null; then
        warn "Cleaning up: unmounting $MOUNT_POINT"
        umount "$MOUNT_POINT" 2>/dev/null || true
    fi
    if [[ -d "$MOUNT_BASE" ]]; then
        rm -rf "$MOUNT_BASE" && info "Removed mount base: $MOUNT_BASE"
    fi
}
trap cleanup EXIT

# ── Convert UNC path to CIFS-friendly format ───────────────────────────────────
normalize_unc() {
    local raw="$1"
    echo "${raw//\\//}"
}

# ── Derive a safe log filename from a UNC path ─────────────────────────────────
# //server.domain.com/share/subdir  →  trufflehog_server.domain.com_share.log
# Only the server and share fields are used; any sub-path is intentionally ignored.
log_filename() {
    local unc="$1"
    # Strip leading slashes (normalised input always has //)
    local stripped="${unc#//}"
    # First path component = server, second = share
    local server="${stripped%%/*}"
    local remainder="${stripped#*/}"
    local share="${remainder%%/*}"
    echo "trufflehog_${server}_${share}.log"
}

# ── Try to mount a share with one credential set ───────────────────────────────
# Returns 0 on success, 1 on failure.
try_mount() {
    local unc="$1" user="$2" pass="$3" domain="$4"

    # Attempt SMBv3 first, then fall back to kernel-negotiated version
    if mount -t cifs "$unc" "$MOUNT_POINT" \
            -o "username=${user},password=${pass},domain=${domain},ro,vers=3.0" \
            2>/dev/null; then
        return 0
    fi

    if mount -t cifs "$unc" "$MOUNT_POINT" \
            -o "username=${user},password=${pass},domain=${domain},ro" \
            2>/dev/null; then
        return 0
    fi

    return 1
}

# ── Run TruffleHog against the currently-mounted share and write a log ─────────
# Args: $1 = unc  $2 = credential label  $3 = log file path
# Return codes: 0 = scan completed cleanly
#               1 = scan completed but trufflehog exited non-zero
#               2 = skipped by user ('s'+Enter)
#               3 = aborted by user ('q'+Enter or Ctrl-C)
run_scan() {
    local unc="$1" cred_label="$2" logfile="$3"

    info "Scanning with TruffleHog (credential: ${cred_label})..."

    {
        echo "# TruffleHog scan of: $unc"
        echo "# Mounted with:       $cred_label"
        echo "# Scan started:       $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
        echo "# ─────────────────────────────────────────────"
    } > "$logfile"

    # Run trufflehog in the background so its PID is trackable and it can be
    # signaled (skipped/aborted) while still streaming output live via tee.
    # Using process substitution (rather than a `| tee` pipeline) keeps $! as
    # trufflehog's own PID instead of tee's.
    trufflehog filesystem "$MOUNT_POINT" > >(tee -a "$logfile") 2>&1 &
    TRUFFLEHOG_PID=$!

    # IMPORTANT: `wait` returns as soon as ANY trapped signal is delivered
    # while it's blocked — not only ones meant to interrupt it. Since this
    # script traps SIGUSR2 for the 'p' (status) control, a plain status
    # request would otherwise make `wait` return prematurely while trufflehog
    # is still actually running, causing the share to be wrongly treated as
    # finished and unmounted out from under an in-progress scan (visible as
    # "pressing Enter for status also skips the share"). Loop until the
    # process has genuinely exited, re-waiting if `wait` was interrupted by
    # an unrelated signal.
    local scan_exit=0
    while true; do
        if wait "$TRUFFLEHOG_PID"; then
            scan_exit=0
        else
            scan_exit=$?
        fi

        if kill -0 "$TRUFFLEHOG_PID" 2>/dev/null; then
            continue   # still running — wait() was interrupted by an unrelated signal
        fi
        break
    done
    TRUFFLEHOG_PID=""

    debug "run_scan decision point: unc=$unc SKIP_CURRENT=$SKIP_CURRENT ABORT_REQUESTED=$ABORT_REQUESTED scan_exit=$scan_exit"

    if [[ "$SKIP_CURRENT" == true ]]; then
        warn "Scan of $unc skipped by user request."
        echo "[SKIPPED]      $unc  (credential: ${cred_label})" >> "${OUTPUT_DIR}/scan_errors.log"
        debug "run_scan returning 2 (skipped)"
        return 2
    fi

    if [[ "$ABORT_REQUESTED" == true ]]; then
        warn "Scan of $unc interrupted — aborting run."
        echo "[ABORTED]      $unc  (credential: ${cred_label})" >> "${OUTPUT_DIR}/scan_errors.log"
        debug "run_scan returning 3 (aborted)"
        return 3
    fi

    if [[ $scan_exit -eq 0 ]]; then
        success "Scan complete — log: $logfile"
        debug "run_scan returning 0 (success)"
        return 0
    else
        warn "TruffleHog exited non-zero (check $logfile)"
        echo "[SCAN ERROR]   $unc  (credential: ${cred_label})" \
            >> "${OUTPUT_DIR}/scan_errors.log"
        debug "run_scan returning 1 (scan error, exit=$scan_exit)"
        return 1
    fi
}

# ── Unmount helper ─────────────────────────────────────────────────────────────
do_umount() {
    local unc="$1"
    info "Unmounting $MOUNT_POINT ..."
    if umount "$MOUNT_POINT"; then
        success "Unmounted $unc"
    else
        warn "umount failed — trying lazy unmount"
        umount -l "$MOUNT_POINT" || error "Lazy unmount also failed for $MOUNT_POINT"
    fi
}

# ── Scan a single share (iterating through credential sets) ────────────────────
# In default mode: stop at the first successful credential.
# With -a (TRY_ALL): attempt every credential, scanning once per working set.
# Return codes: 0 = success   1 = all credentials failed
#               2 = skipped by user          3 = aborted by user
scan_share() {
    local unc_raw="$1"
    local unc
    unc=$(normalize_unc "$unc_raw")

    CURRENT_SHARE_NAME="$unc"
    SKIP_CURRENT=false   # reset per-share skip flag

    local base_log="${OUTPUT_DIR}/$(log_filename "$unc")"
    local cred_count="${#CRED_USERS[@]}"
    local any_mounted=false
    local scan_index=0   # counts successful scans for unique log naming
    local result="fail"  # fail | success | skipped | aborted

    info "──────────────────────────────────────────────────"
    info "Target          : $unc  (share ${CURRENT_SHARE_NUM}/${TOTAL_SHARES})"
    info "Credential mode : $( [[ "$TRY_ALL" == true ]] && echo "try ALL credentials (-a)" || echo "stop at first success" )"
    info "Trying $cred_count credential set(s)..."
    info "  [controls] 's'+Enter skip share | 'q'+Enter or Ctrl-C abort | 'p'+Enter status"

    local i
    for (( i = 0; i < cred_count; i++ )); do
        if [[ "$ABORT_REQUESTED" == true ]]; then
            result="aborted"
            break
        fi

        local u="${CRED_USERS[$i]}"
        local p="${CRED_PASSES[$i]}"
        local d="${CRED_DOMAINS[$i]}"
        local cred_label="${u}@${d}"

        info "  [$((i+1))/$cred_count] Trying: ${cred_label} ..."

        if ! try_mount "$unc" "$u" "$p" "$d"; then
            warn "  Credential set $((i+1)) failed: ${cred_label}"
            continue
        fi

        success "  Mounted with credential set $((i+1)): ${cred_label}"
        any_mounted=true
        (( scan_index++ )) || true

        # Build a unique log file name:
        #   first success  →  trufflehog_server_share.log
        #   subsequent     →  trufflehog_server_share_2.log, _3.log, …
        local logfile
        if [[ $scan_index -eq 1 ]]; then
            logfile="$base_log"
        else
            logfile="${base_log%.log}_${scan_index}.log"
        fi

        local run_rc=0
        run_scan "$unc" "$cred_label" "$logfile" || run_rc=$?
        debug "scan_share: run_scan returned run_rc=$run_rc  ABORT_REQUESTED=$ABORT_REQUESTED"
        do_umount "$unc"

        if [[ $run_rc -eq 2 ]]; then
            result="skipped"
            break
        elif [[ $run_rc -eq 3 ]]; then
            result="aborted"
            break
        fi

        result="success"

        # In default (first-success) mode, stop here
        if [[ "$TRY_ALL" == false ]]; then
            break
        fi

        info "  (-a) Continuing to next credential set..."
    done

    CURRENT_SHARE_NAME=""

    debug "scan_share: final result=$result for $unc"

    case "$result" in
        skipped)
            SKIP_COUNT=$((SKIP_COUNT + 1))
            return 2
            ;;
        aborted)
            return 3
            ;;
    esac

    if [[ "$any_mounted" == false ]]; then
        error "All $cred_count credential set(s) exhausted — cannot mount $unc"
        echo "[MOUNT FAILED] $unc  (tried $cred_count credential set(s))" \
            >> "${OUTPUT_DIR}/scan_errors.log"
        return 1
    fi

    [[ "$TRY_ALL" == true ]] && \
        info "Completed $scan_index successful scan(s) for $unc"

    return 0
}

# ── ASCII art banner ──────────────────────────────────────────────────────────
print_banner() {
    local version_line
    version_line="v${TARTUFAIO_VERSION}"
    printf -v version_line '%-66s' "        $version_line"

    cat << BANNER

  +------------------------------------------------------------------+
  |                                                                  |
  |     T  A  R  T  U  F  A  I  O                                   |
  |        SMB Share Secret Scanner                                  |
  |        "il cacciatore di tartufi"                                |
  |${version_line}|
  |                                                                  |
  |          _______                                                 |
  |         (_______) .---.                                          |
  |         ( o   o )/     \           _______                       |
  |          \ ___ / | BAG |          / o   o \                      |
  |           \___/   \___/          (  (vvv)  )~~  *sniff sniff*   |
  |           /| |\     |             \_______/                      |
  |          / | | \    | <-- stick      | |                         |
  |         /  | |  \   |            ~~~-+-+~~~                      |
  |        /___|_|___\  |                                            |
  |                     |                                            |
  +------------------------------------------------------------------+

BANNER
}

# ── Main ───────────────────────────────────────────────────────────────────────
main() {
    print_banner

    # Interactive controls: skip current share, abort entire run, check status.
    # Set these before anything else so the whole run (including setup steps)
    # is covered by Ctrl-C/abort handling.
    trap on_skip   USR1
    trap on_status USR2
    trap on_abort  INT TERM

    load_credentials
    install_cifs_utils
    install_trufflehog
    setup_mount_base
    load_progress
    count_total_shares
    start_key_watcher

    info "Controls: 's'+Enter = skip current share | 'q'+Enter or Ctrl-C = abort | 'p'+Enter = status"

    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$ABORT_REQUESTED" == true ]] && break

        # Trim leading/trailing whitespace
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        [[ -z "$line" || "$line" == \#* ]] && continue

        (( CURRENT_SHARE_NUM++ )) || true

        local norm_unc
        norm_unc=$(normalize_unc "$line")

        if [[ -n "${COMPLETED_SHARES[$norm_unc]+x}" ]]; then
            local prev_result="${COMPLETED_SHARES[$norm_unc]}"
            case "$prev_result" in
                success) (( SUCCESS_COUNT++ )) || true ;;
                skipped) (( SKIP_COUNT++ ))    || true ;;
                *)       (( FAIL_COUNT++ ))    || true ;;
            esac
            info "Resuming — already processed [${prev_result}], skipping: $norm_unc  (share ${CURRENT_SHARE_NUM}/${TOTAL_SHARES})"
            continue
        fi

        local rc=0
        scan_share "$line" || rc=$?
        debug "main loop: scan_share('$line') rc=$rc  ABORT_REQUESTED=$ABORT_REQUESTED  CURRENT_SHARE_NUM=$CURRENT_SHARE_NUM"

        case $rc in
            0) (( SUCCESS_COUNT++ )) || true; record_progress "$norm_unc" "success" ;;
            2) record_progress "$norm_unc" "skipped" ;;   # skip count already bumped inside scan_share
            3) ABORT_REQUESTED=true; break ;;   # stop immediately — don't wait for the next loop iteration; this share is NOT recorded, so -r will retry it
            *) (( FAIL_COUNT++ )) || true; record_progress "$norm_unc" "fail" ;;
        esac

    done < "$INPUT_FILE"

    debug "main loop exited: ABORT_REQUESTED=$ABORT_REQUESTED  CURRENT_SHARE_NUM=$CURRENT_SHARE_NUM"

    echo
    if [[ "$ABORT_REQUESTED" == true ]]; then
        echo -e "${YELLOW}${BOLD}=== Run Aborted by User ===${RESET}"
    else
        echo -e "${BOLD}=== Scan Summary ===${RESET}"
    fi
    echo -e "  Shares processed  : ${CURRENT_SHARE_NUM} / ${TOTAL_SHARES}"
    echo -e "  ${GREEN}Succeeded${RESET}         : ${SUCCESS_COUNT}"
    echo -e "  ${RED}Failed${RESET}            : ${FAIL_COUNT}"
    echo -e "  ${YELLOW}Skipped${RESET}           : ${SKIP_COUNT}"
    echo -e "  Credential sets   : ${#CRED_USERS[@]}"
    echo -e "  Credential mode   : $( [[ "$TRY_ALL" == true ]] && echo "try ALL credentials (-a)" || echo "stop at first success" )"
    echo -e "  Elapsed           : $(format_elapsed "$SECONDS")"
    echo -e "  Output folder     : ${OUTPUT_DIR}"
    [[ -f "${OUTPUT_DIR}/scan_errors.log" ]] && \
        echo -e "  ${YELLOW}Error log${RESET}         : ${OUTPUT_DIR}/scan_errors.log"
    echo
}

main "$@"
