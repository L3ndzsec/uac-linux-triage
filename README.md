```
██╗   ██╗ █████╗  ██████╗           ██╗     ██╗███╗   ██╗██╗   ██╗██╗  ██╗
██║   ██║██╔══██╗██╔════╝           ██║     ██║████╗  ██║██║   ██║╚██╗██╔╝
██║   ██║███████║██║                ██║     ██║██╔██╗ ██║██║   ██║ ╚███╔╝
██║   ██║██╔══██║██║          -     ██║     ██║██║╚██╗██║██║   ██║ ██╔██╗
╚██████╔╝██║  ██║╚██████╗           ███████╗██║██║ ╚████║╚██████╔╝██╔╝ ██╗
 ╚═════╝ ╚═╝  ╚═╝ ╚═════╝           ╚══════╝╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝  ╚═╝


████████╗██████╗ ██╗ █████╗  ██████╗ ███████╗
╚══██╔══╝██╔══██╗██║██╔══██╗██╔════╝ ██╔════╝
   ██║   ██████╔╝██║███████║██║  ███╗█████╗
   ██║   ██╔══██╗██║██╔══██║██║   ██║██╔══╝
   ██║   ██║  ██║██║██║  ██║╚██████╔╝███████╗
   ╚═╝   ╚═╝  ╚═╝╚═╝╚═╝  ╚═╝ ╚═════╝ ╚══════╝
```

# uac-linux-triage

**Rapid Triage Parser for UAC (Unix-like Artifacts Collector) Output**

A single Bash script that processes one or more [UAC](https://github.com/tclahr/uac) `.tar.gz` collection archives and extracts key forensic artifacts into clean, reviewable flat files — network connections, running processes, SSH logins, cron persistence, and shell history — ready for immediate analyst review.

---

## Overview

Drop your UAC archives in a directory, run the script, and get structured triage output per host — no dependencies beyond standard Linux utilities.

Supports UAC archives from Linux, macOS, FreeBSD, and OpenBSD hosts. Hostname is automatically parsed from the UAC default archive naming convention (`uac-<hostname>-<os>-<timestamp>.tar.gz`).

---

## Prerequisites

| Tool | Required | Notes |
|---|---|---|
| `tar` | Yes | Archive extraction |
| `grep` | Yes | Log parsing |
| `awk` | Yes | Field extraction |
| `sort` | Yes | Deduplication |
| `jq` | No | Enriched JSON process output — `sudo apt install jq` |

All required tools are standard on any Linux or WSL environment.

---

## Usage

```bash
# Place UAC archives in the current directory, then:
./uac-linux-triage.sh

# Write output to a specific directory:
./uac-linux-triage.sh -o /cases/INC-ID-XXX/triage/

# Full flag reference:
./uac-linux-triage.sh --output-dir /mnt/e/IR-Tools/results/
```

**Options:**

| Flag | Description | Default |
|---|---|---|
| `-o`, `--output-dir DIR` | Directory to write all triage output | `./triage-output/` |
| `-h`, `--help` | Show usage and exit | — |

---

## Output

For each `.tar.gz` archive processed, the script writes the following files inside `OUTPUT_DIR`:

| File | Contents |
|---|---|
| `<host>-established-connections.txt` | Active TCP connections (ESTABLISHED state) |
| `<host>-network-sockets.txt` | Full raw socket dump from `netstat` / `ss` |
| `<host>-pslist-unique-hash.txt` | Unique running processes with executable hashes |
| `<host>-ssh-auth-successes.txt` | Successful SSH logins (password and publickey) |
| `<host>-crontab.txt` | All cron entries found across system and user crontabs |
| `<host>-shell-history.txt` | Shell history per user (bash, zsh, sh, ash) |

---

## Workflow

1. Scans the current directory for all `*.tar.gz` archives
2. Extracts each archive and locates the UAC `live_response/` data root
3. Parses each artifact category from UAC's standard directory structure:
   - **Network** — `live_response/network/` → `netstat.txt`, `ss.txt`, `sockstat.txt`
   - **Processes** — `live_response/process/` → `ps.txt`, `hash_running_processes.txt`
   - **SSH Auth** — `files/logs/` → `auth.log`, `secure`, falls back to `syslog`
   - **Cron** — crontab files across system-wide and per-user cron directories
   - **Shell history** — `.bash_history`, `.zsh_history`, `.sh_history`, `.ash_history`
4. Writes per-host output files and prints a summary with entry counts

---

## Example

```bash
$ ls
uac-web01-linux-20261201_143022.tar.gz
uac-db02-linux-20261201_143055.tar.gz

$ ./uac-linux-triage.sh -o ./output/

[*] UAC Linux Rapid Triage Parser
[*] Output directory: /cases/output

[+] Processing: uac-web01-linux-20261201_143022.tar.gz
    Host identifier: web01
    [+] Established connections: 14 entries
    [+] Process entries: 87 entries
    [+] SSH auth successes: 3 entries
    [+] Crontab entries: 2 entries
    [+] Shell history: 412 entries

[+] Processing: uac-db02-linux-20261201_143055.tar.gz
    ...

[*] All archives processed.
```

---

## Limitations

- Requires UAC archives with the standard `live_response/` directory structure
- Compressed log files (`.gz`) are not decoded — only plain-text logs are parsed
- Process hash output depends on UAC collecting `hash_running_processes.txt`
- SSH auth parsing targets `Accepted password` and `Accepted publickey` patterns; custom PAM or non-standard log formats may not match

---

## Disclaimer

This tool is intended for **authorized incident response and forensic investigations only**. Ensure you have proper authorization before collecting or processing artifacts from any system.
