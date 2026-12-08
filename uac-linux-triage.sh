#!/bin/bash
# uac-linux-triage.sh
#
# Rapid triage parser for UAC (Unix-like Artifacts Collector) output.
#
# Usage:
#   ./uac-linux-triage.sh [-o OUTPUT_DIR]
#
#   -o, --output-dir DIR   Directory to write all triage output files.
#                          Created if it does not exist.
#                          Default: ./triage-output/
#
# Examples:
#   ./uac-linux-triage.sh
#   ./uac-linux-triage.sh -o /cases/2026-12-INC001/triage/
#   ./uac-linux-triage.sh --output-dir /mnt/e/IR-Tools/results/
#
# Prerequisites:
#   tar, gzip, grep, awk, sort (standard on any Linux/WSL)
#   jq (optional, for enriched JSON process output) - sudo apt install jq
#
# Output per host (all written inside OUTPUT_DIR):
#   <host>-established-connections.txt   Active TCP connections
#   <host>-network-sockets.txt           Full raw socket dump
#   <host>-pslist-unique-hash.txt        Unique processes with executable hashes
#   <host>-ssh-auth-successes.txt        Successful SSH logins
#   <host>-crontab.txt                   All cron entries found
#   <host>-shell-history.txt             Shell history per user (bonus)

set -uo pipefail

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
CYAN='\033[0;36m'
GRAY='\033[0;90m'
NC='\033[0m'

# -------------------------------------------------------------------------
# Argument parsing
# -------------------------------------------------------------------------
OUTPUT_DIR="./triage-output"

usage() {
    echo "Usage: $(basename "$0") [-o OUTPUT_DIR]"
    echo ""
    echo "  -o, --output-dir DIR   Directory for all triage output (default: ./triage-output/)"
    echo "  -h, --help             Show this help"
    exit 0
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -o|--output-dir)
            OUTPUT_DIR="$2"
            shift 2
            ;;
        -h|--help)
            usage
            ;;
        *)
            echo -e "${RED}[!] Unknown option: $1${NC}"
            usage
            ;;
    esac
done

# Create output directory
mkdir -p "$OUTPUT_DIR" || {
    echo -e "${RED}[!] Cannot create output directory: $OUTPUT_DIR${NC}"
    exit 1
}
OUTPUT_DIR=$(realpath "$OUTPUT_DIR")

echo -e "${CYAN}  +------------------------------------------------------+${NC}"
echo -e "${CYAN}  |           UAC Linux Triage                           |${NC}"
echo -e "${GRAY}  |           github.com/L3ndzsec                        |${NC}"
echo -e "${CYAN}  +------------------------------------------------------+${NC}"
echo ""
echo -e "${GREEN}[*] UAC Linux Rapid Triage Parser${NC}"
echo -e "${GREEN}[*] Working directory: $(pwd)${NC}"
echo -e "${GREEN}[*] Output directory:  $OUTPUT_DIR${NC}"
echo ""

# Check required commands
for cmd in tar grep awk sort; do
    if ! command -v "$cmd" &>/dev/null; then
        echo -e "${RED}[!] Required command not found: $cmd — aborting.${NC}"
        exit 1
    fi
done

JQ_AVAILABLE=false
if command -v jq &>/dev/null; then
    JQ_AVAILABLE=true
fi

# -------------------------------------------------------------------------
# Helper: find UAC data root inside extracted directory
# -------------------------------------------------------------------------
find_uac_root() {
    local base_dir="$1"
    local marker
    marker=$(find "$base_dir" -maxdepth 3 -type d -name "live_response" 2>/dev/null | head -1)
    if [ -n "$marker" ]; then
        dirname "$marker"
    else
        echo "$base_dir"
    fi
}

# -------------------------------------------------------------------------
# Helper: find first matching file by candidate names under a root
# -------------------------------------------------------------------------
find_first() {
    local root="$1"
    shift
    for name in "$@"; do
        local result
        result=$(find "$root" -name "$name" 2>/dev/null | head -1)
        if [ -n "$result" ]; then
            echo "$result"
            return
        fi
    done
}

# -------------------------------------------------------------------------
# Main loop — process each UAC .tar.gz in current directory
# -------------------------------------------------------------------------
shopt -s nullglob
ARCHIVES=(*.tar.gz)

if [ ${#ARCHIVES[@]} -eq 0 ]; then
    echo -e "${RED}[!] No .tar.gz files found in current directory.${NC}"
    echo "    Place UAC collection archives here and re-run."
    exit 1
fi

echo -e "[*] Found ${#ARCHIVES[@]} archive(s) to process."
echo ""

for ARCHIVE in "${ARCHIVES[@]}"; do

    BASENAME=$(basename "$ARCHIVE" .tar.gz)

    # UAC default naming: uac-<hostname>-<os>-<timestamp>
    HOSTNAME=$(echo "$BASENAME" | sed 's/^uac-//' \
        | sed 's/-linux-[0-9]*$//' \
        | sed 's/-macos-[0-9]*$//' \
        | sed 's/-freebsd-[0-9]*$//' \
        | sed 's/-openbsd-[0-9]*$//')
    [ -z "$HOSTNAME" ] && HOSTNAME="$BASENAME"

    echo -e "${YELLOW}[+] Processing: $ARCHIVE${NC}"
    echo -e "    Host identifier: ${CYAN}$HOSTNAME${NC}"

    OUTDIR="$OUTPUT_DIR/$BASENAME"
    mkdir -p "$OUTDIR"

    if ! tar -zxf "$ARCHIVE" -C "$OUTDIR" 2>/dev/null; then
        echo -e "${RED}    [!] Extraction failed — skipping.${NC}"
        continue
    fi

    UAC_ROOT=$(find_uac_root "$OUTDIR")
    echo "    UAC data root: $UAC_ROOT"
    echo ""

    # =========================================================================
    # 1. NETWORK — Established connections
    # =========================================================================
    echo "    [>] Network: parsing established connections..."
    CONN_OUT="$OUTPUT_DIR/${BASENAME}-established-connections.txt"
    NET_ALL_OUT="$OUTPUT_DIR/${BASENAME}-network-sockets.txt"

    NET_FILE=$(find_first "$UAC_ROOT/live_response/network" \
        "netstat.txt" "netstat_-antuep.txt" "netstat_-an.txt" \
        "ss.txt" "ss_-anepo.txt" "sockstat.txt")

    {
        printf "# Established connections — %s\n" "$HOSTNAME"
        printf "# %-45s %-45s %s\n" "LocalAddress" "RemoteAddress" "PID/Program"
        printf "# %s\n" "-------------------------------------------------------------"
    } > "$CONN_OUT"

    if [ -n "$NET_FILE" ]; then
        cp "$NET_FILE" "$NET_ALL_OUT" 2>/dev/null || true
        grep -iE "ESTAB(LISHED)?" "$NET_FILE" 2>/dev/null \
            | grep -i "tcp" \
            | awk '{print $4, $5, $NF}' \
            | sort -u >> "$CONN_OUT" || true
    else
        echo "# No netstat or ss output found under live_response/network/" >> "$CONN_OUT"
        echo -e "    ${RED}[!] No network socket file found${NC}"
    fi

    COUNT=$(grep -vc "^#" "$CONN_OUT" 2>/dev/null || echo 0)
    echo -e "    ${GREEN}[+]${NC} Established connections: $COUNT entries → $CONN_OUT"

    # =========================================================================
    # 2. PROCESSES — Unique process list with hashes
    # =========================================================================
    echo "    [>] Processes: parsing pslist and executable hashes..."
    PS_OUT="$OUTPUT_DIR/${BASENAME}-pslist-unique-hash.txt"

    PS_FILE=$(find_first "$UAC_ROOT/live_response/process" \
        "ps.txt" "ps_auxwww.txt" "ps_aux.txt" "ps_-ef.txt")
    HASH_FILE=$(find_first "$UAC_ROOT/live_response/process" \
        "hash_running_processes.txt" "hash_executables.txt")

    {
        printf "# Process list with hashes — %s\n" "$HOSTNAME"
        printf "# %-20s %-8s %-55s %s\n" "User" "PID" "Executable" "Hash"
        printf "# %s\n" "-------------------------------------------------------------"
    } > "$PS_OUT"

    if [ -n "$HASH_FILE" ]; then
        sort -u "$HASH_FILE" 2>/dev/null >> "$PS_OUT" || true
        echo "    [i] Hash source: $(basename "$HASH_FILE")"
    fi

    if [ -n "$PS_FILE" ]; then
        awk 'NR>1 {print $1, $2, $NF}' "$PS_FILE" 2>/dev/null \
            | sort -k3 -u >> "$PS_OUT" || true
    fi

    COUNT=$(grep -vc "^#" "$PS_OUT" 2>/dev/null || echo 0)
    echo -e "    ${GREEN}[+]${NC} Process entries: $COUNT → $PS_OUT"

    # =========================================================================
    # 3. SSH AUTH — Successful logins
    # =========================================================================
    echo "    [>] Auth: parsing SSH login successes..."
    SSH_OUT="$OUTPUT_DIR/${BASENAME}-ssh-auth-successes.txt"

    AUTH_LOG=$(find "$UAC_ROOT" \
        \( -name "auth.log" -o -name "secure" -o -name "auth" \) \
        -not -name "*.gz" \
        2>/dev/null | head -1)

    {
        printf "# SSH auth successes — %s\n" "$HOSTNAME"
        printf "# %-12s %-12s %-8s %-20s %s\n" "Month" "Day" "Time" "User" "SourceIP"
        printf "# %s\n" "-------------------------------------------------------------"
    } > "$SSH_OUT"

    if [ -n "$AUTH_LOG" ]; then
        grep -E "Accepted (password|publickey)" "$AUTH_LOG" 2>/dev/null \
            | awk '{print $1, $2, $3, $9, $11}' \
            | sort -u >> "$SSH_OUT" || true
        echo "    [i] Auth log: $AUTH_LOG"
    else
        SYSLOG=$(find "$UAC_ROOT" -name "syslog" -not -name "*.gz" 2>/dev/null | head -1)
        if [ -n "$SYSLOG" ]; then
            grep -E "Accepted (password|publickey)" "$SYSLOG" 2>/dev/null \
                | awk '{print $1, $2, $3, $9, $11}' \
                | sort -u >> "$SSH_OUT" || true
            echo "    [i] Fallback to syslog: $SYSLOG"
        else
            echo "# No auth.log or secure log found — check files/logs/ manually" >> "$SSH_OUT"
            echo -e "    ${RED}[!] No auth log found${NC}"
        fi
    fi

    COUNT=$(grep -vc "^#" "$SSH_OUT" 2>/dev/null || echo 0)
    echo -e "    ${GREEN}[+]${NC} SSH auth successes: $COUNT entries → $SSH_OUT"

    # =========================================================================
    # 4. PERSISTENCE — Crontab entries
    # =========================================================================
    echo "    [>] Persistence: parsing crontab entries..."
    CRON_OUT="$OUTPUT_DIR/${BASENAME}-crontab.txt"

    {
        printf "# Crontab entries — %s\n" "$HOSTNAME"
        printf "# %s\n" "-------------------------------------------------------------"
    } > "$CRON_OUT"

    while IFS= read -r CRON_FILE; do
        CONTENT=$(grep -v "^#\|^[[:space:]]*$" "$CRON_FILE" 2>/dev/null || true)
        if [ -n "$CONTENT" ]; then
            printf "\n## Source: %s\n" "$CRON_FILE" >> "$CRON_OUT"
            echo "$CONTENT" >> "$CRON_OUT"
        fi
    done < <(find "$UAC_ROOT" \
        \( -name "crontab" -o -name "crontab.txt" -o -path "*/cron.d/*" \
           -o -path "*/cron.*/*" -o -path "*/spool/cron/*" \) \
        -type f -not -name "*.tar.gz" 2>/dev/null)

    COUNT=$(grep -vc "^#" "$CRON_OUT" 2>/dev/null || echo 0)
    echo -e "    ${GREEN}[+]${NC} Crontab entries: $COUNT → $CRON_OUT"

    # =========================================================================
    # 5. SHELL HISTORY — Per-user command history
    # =========================================================================
    echo "    [>] Shell history: parsing per-user command history..."
    HIST_OUT="$OUTPUT_DIR/${BASENAME}-shell-history.txt"

    {
        printf "# Shell history — %s\n" "$HOSTNAME"
        printf "# %s\n" "-------------------------------------------------------------"
    } > "$HIST_OUT"

    while IFS= read -r HIST_FILE; do
        UNAME=$(echo "$HIST_FILE" | grep -oP '(?<=/home/)[^/]+' 2>/dev/null \
            || (echo "$HIST_FILE" | grep -q "/root/" && echo "root") \
            || echo "unknown")
        SHELL_TYPE=$(basename "$HIST_FILE")
        printf "\n## User: %s (%s)\n" "$UNAME" "$SHELL_TYPE" >> "$HIST_OUT"
        cat "$HIST_FILE" 2>/dev/null >> "$HIST_OUT" || true
    done < <(find "$UAC_ROOT" \
        \( -name ".bash_history" -o -name ".zsh_history" \
           -o -name ".sh_history"  -o -name ".ash_history" \) \
        -type f 2>/dev/null)

    COUNT=$(grep -vc "^#" "$HIST_OUT" 2>/dev/null || echo 0)
    echo -e "    ${GREEN}[+]${NC} Shell history: $COUNT entries → $HIST_OUT"

    # =========================================================================
    # Summary for this host
    # =========================================================================
    echo ""
    echo -e "    ${CYAN}=== Triage output for: $HOSTNAME ===${NC}"
    for f in "$CONN_OUT" "$NET_ALL_OUT" "$PS_OUT" "$SSH_OUT" "$CRON_OUT" "$HIST_OUT"; do
        [ -f "$f" ] && printf "    %-55s %s lines\n" \
            "$f" "$(grep -vc '^#' "$f" 2>/dev/null || echo 0)"
    done
    echo ""
    echo "    Full UAC data: $UAC_ROOT"
    echo -e "    ${GREEN}------------------------------------------------------------${NC}"
    echo ""

done

echo -e "${GREEN}[*] All archives processed.${NC}"
