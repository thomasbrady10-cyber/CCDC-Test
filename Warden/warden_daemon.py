#!/usr/bin/env python3
"""
================================================================================
WARDEN DAEMON — Continuous Linux Host Intrusion & Forensic Quarantine Monitor
================================================================================
PURPOSE:
    Runs continuously under systemd (`warden.service`), scanning every 5 seconds
    to detect, freeze, and package Red Team activity for CCDC Incident Reports
    (IRs) WITHOUT destroying forensic evidence or requiring any reboots:
      1. Systemd Watchdog Heartbeat (`notify_systemd`): Sends `WATCHDOG=1` to
         systemd over `$NOTIFY_SOCKET` using stdlib `socket` (zero pip deps) so
         systemd automatically restarts the daemon if Red Team freezes it.
      2. Kernel & Rootkit Integrity Monitor (`check_kernel_integrity`):
         Lightweight user-space ksentinel equivalent watching `/proc/sys/kernel/tainted`,
         `/proc/modules` vs `/sys/module/` (hidden LKMs), `ftrace` function hooks,
         and `/etc/ld.so.preload` userland rootkits — zero reboots required.
      3. Hidden Process / Bind-Mount Detector (`check_hidden_processes`):
         Inspects `/proc/mounts` and `/proc/<pid>/task/<pid>` to catch processes
         masked via `mount --bind /tmp /proc/<pid>`, unmasks them with
         `umount -l`, and freezes them with `SIGSTOP`.
      4. Reverse-Shell & C2 Process Quarantine (`quarantine_reverse_shells`):
         Freezes suspicious shells/interpreters holding external sockets via
         `SIGSTOP` and writes a complete IR evidence bundle into
         `/opt/warden/quarantine/IR_<timestamp>_pid<PID>_<proc>/`.
      5. Web Access Log Intrusion Scanner (`scan_web_logs`):
         Byte-offset tails (`seek`) Apache (`httpd`/`apache2`) and Nginx access
         logs for web-shell RCE and SQL injection payloads, logging the
         attacker IP and a plain-English IR summary.
      6. Unauthorized User, Rogue Service, Crontab & Shell Binary Guards.
================================================================================
"""

import os
import re
import pwd
import time
import shutil
import signal
import socket
import hashlib
import logging
import sqlite3
import subprocess
from datetime import datetime
from pathlib import Path

DB_PATH = "/opt/warden/warden.db"
LOG_PATH = "/opt/warden/warden.log"
QUARANTINE_DIR = Path("/opt/warden/quarantine")

# Internal trusted infrastructure peers that legitimate processes may talk to:
# Loopback + Debian Splunk (.20) + 2022 AD (.100) + 2019 MSSQL (.120)
TRUSTED_OUTBOUND_IPS = {
    "127.0.0.1",
    "::1",
    "172.20.240.20",
    "172.20.240.100",
    "172.20.240.120",
}

# Shells & scripting interpreters that should NEVER hold direct external sockets
SUSPICIOUS_SOCKET_PROCS = {
    "bash", "sh", "dash", "zsh", "ksh", "csh", "tcsh",
    "nc", "ncat", "netcat", "socat",
    "python", "python2", "python3", "perl", "ruby", "php", "lua",
}

# System interpreters left in place on disk (hashed instead of moved)
PROTECTED_SYSTEM_PATHS = {
    "/bin/bash", "/usr/bin/bash",
    "/bin/sh", "/usr/bin/sh",
    "/bin/dash", "/usr/bin/dash",
    "/usr/bin/python3", "/usr/bin/python",
    "/usr/bin/perl", "/usr/bin/php", "/usr/bin/ruby",
}

# Critical shell/nologin binaries watched for SHA-256 hash drift
WATCHED_BINARIES = [
    "/bin/bash",
    "/bin/sh",
    "/sbin/nologin",
    "/usr/sbin/nologin",
    "/bin/false",
    "/usr/bin/false",
]

# Common Apache (Rocky/Ubuntu) and Nginx access log paths
WEB_ACCESS_LOGS = [
    "/var/log/httpd/access_log",        # Rocky / RHEL Apache
    "/var/log/httpd/ssl_access_log",    # Rocky / RHEL Apache SSL
    "/var/log/apache2/access.log",      # Ubuntu / Debian Apache
    "/var/log/nginx/access.log",        # Nginx
]

# High-confidence web attack signatures (URL-encoded and decoded variants)
WEB_ATTACK_PATTERNS = [
    (re.compile(r"(python3?|perl|ruby|php)\s+(-c|-r)\b", re.I), "Remote Code Execution via scripting interpreter"),
    (re.compile(r"/bin/(ba|da|z|k)?sh\s+-i\b", re.I), "Interactive shell spawn attempt via HTTP"),
    (re.compile(r"\b(nc|ncat|netcat)\s+.*(-e|-c)\b", re.I), "Netcat reverse-shell execution attempt"),
    (re.compile(r"\bsocat\s+.*EXEC\b", re.I), "Socat command execution attempt"),
    (re.compile(r"\b(curl|wget)\s+.*\|\s*(ba)?sh\b", re.I), "Remote payload download-and-execute (curl/wget | sh)"),
    (re.compile(r"\bUNION\s+(ALL\s+)?SELECT\b", re.I), "SQL Injection (UNION SELECT) probing"),
    (re.compile(r"\b(xp_cmdshell|sp_executesql|INTO\s+OUTFILE)\b", re.I), "Database command/file write SQLi attempt"),
    (re.compile(r"\bDROP\s+(TABLE|DATABASE)\b", re.I), "Destructive SQL Injection (DROP) attempt"),
    (re.compile(r"(\.\./){3,}(etc/passwd|etc/shadow)", re.I), "Directory traversal targeting /etc/passwd or shadow"),
]

# Stateful runtime tracking sets/dicts
FROZEN_PIDS = set()
ALERTED_HIDDEN_PIDS = set()
LOG_OFFSETS = {}          # path (str) -> last read byte offset (int)
ALERTED_WEB_HITS = set()  # deduplication cache for (attacker_ip, rule_desc)

# Baseline kernel & rootkit telemetry state
KERNEL_BASELINE = {
    "tainted": None,
    "modules": set(),
    "ftrace_funcs": set(),
    "ld_preload": "",
}
ALERTED_KERNEL_EVENTS = set()

logging.basicConfig(
    level=logging.INFO,
    filename=LOG_PATH,
    filemode="a",
    format="%(asctime)s - %(levelname)s - [DAEMON] %(message)s",
)


# ------------------------------------------------------------------------------
# SYSTEMD WATCHDOG HEARTBEAT (STDLIB ONLY)
# ------------------------------------------------------------------------------
def notify_systemd(state: str):
    """
    Send sd_notify datagrams (e.g. 'READY=1', 'WATCHDOG=1') directly over
    $NOTIFY_SOCKET using Python's built-in socket module (no external pip deps).
    """
    addr = os.getenv("NOTIFY_SOCKET")
    if not addr:
        return
    if addr.startswith("@"):
        addr = "\0" + addr[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.sendto(state.encode("utf-8"), addr)
    except OSError:
        pass


# ------------------------------------------------------------------------------
# FORENSIC HELPERS & POLICY LOADER
# ------------------------------------------------------------------------------
def _read_trimmed(path: str) -> str:
    """Safely read and strip a small sysfs/procfs/etc text file."""
    try:
        return Path(path).read_text(errors="ignore").strip()
    except OSError:
        return ""


def sha256_file(path: str) -> str:
    """Compute SHA-256 digest of a file on disk (returns empty string if unreadable)."""
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def get_policy():
    """Fetch current allowed/blocked users and blocked services from warden.db."""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    allowed_users = {r[0] for r in cur.execute("SELECT name FROM allowed_users")}
    blocked_users = {r[0] for r in cur.execute("SELECT name FROM blocked_users")}
    blocked_svcs = {r[0] for r in cur.execute("SELECT name FROM blocked_services")}
    conn.close()
    return allowed_users, blocked_users, blocked_svcs


def explain_threat(proc_name: str, peer: str, cmdline: str, exe_path: str) -> str:
    """Generate a plain-English explanation for Incident Report (IR) forms."""
    p = proc_name.lower()
    reasons = []

    if p in {"bash", "sh", "dash", "zsh", "ksh", "csh", "tcsh"}:
        reasons.append(
            f"Interactive command shell ('{proc_name}') was caught holding an active "
            f"network socket to external IP {peer}. Standard shells never open raw "
            f"TCP connections on their own; this is a classic reverse-shell or bind-shell indicator."
        )
    elif p in {"nc", "ncat", "netcat", "socat"}:
        reasons.append(
            f"Raw network relay utility ('{proc_name}') established a socket to {peer}, "
            f"commonly used for manual reverse shells, port relays, or file exfiltration."
        )
    elif p in {"python", "python2", "python3", "perl", "ruby", "php", "lua"}:
        reasons.append(
            f"Scripting interpreter ('{proc_name}') opened an unauthorized outbound/external "
            f"socket to {peer}. Attackers frequently use one-liner scripts or web-shell "
            f"child processes to establish C2 callbacks."
        )
    else:
        reasons.append(
            f"Process '{proc_name}' held an unauthorized external network connection to {peer}."
        )

    if any(tmp_dir in exe_path or tmp_dir in cmdline for tmp_dir in ("/tmp/", "/dev/shm/", "/var/tmp/")):
        reasons.append(
            "Execution originated from a world-writable temporary directory (/tmp, /dev/shm, or /var/tmp), "
            "strongly indicating a dropped Red Team payload."
        )

    if "deleted" in exe_path:
        reasons.append(
            "The underlying binary on disk was deleted while running (fileless/self-deleting malware technique)."
        )

    return " ".join(reasons)


def build_parent_chain(pid: int) -> str:
    """Walk /proc/<pid>/status upward to reconstruct the full process ancestry tree."""
    chain = []
    curr = pid
    visited = set()
    while curr > 1 and curr not in visited:
        visited.add(curr)
        try:
            status_text = Path(f"/proc/{curr}/status").read_text(errors="ignore")
            name_m = re.search(r"^Name:\s*(.+)$", status_text, re.M)
            ppid_m = re.search(r"^PPid:\s*(\d+)$", status_text, re.M)
            uid_m = re.search(r"^Uid:\s*(\d+)", status_text, re.M)
            name = name_m.group(1).strip() if name_m else "?"
            uid = uid_m.group(1) if uid_m else "?"
            cmd = (
                Path(f"/proc/{curr}/cmdline")
                .read_bytes()
                .replace(b"\x00", b" ")
                .decode(errors="ignore")
                .strip()
            )
            chain.append(f"PID {curr} (UID {uid}) [{name}]: {cmd}")
            curr = int(ppid_m.group(1)) if ppid_m else 0
        except OSError:
            break
    return "\n  -> ".join(chain) if chain else "Unavailable"


# ------------------------------------------------------------------------------
# KERNEL & ROOTKIT INTEGRITY MONITOR (USER-SPACE KSENTINEL EQUIVALENT)
# ------------------------------------------------------------------------------
def init_kernel_baseline():
    """Capture clean kernel taint, loaded modules, ftrace hooks, and ld.so.preload on startup."""
    KERNEL_BASELINE["tainted"] = _read_trimmed("/proc/sys/kernel/tainted")

    mods_raw = _read_trimmed("/proc/modules")
    if mods_raw:
        KERNEL_BASELINE["modules"] = {line.split()[0] for line in mods_raw.splitlines() if line.strip()}

    for ftrace_path in ("/sys/kernel/tracing/enabled_functions", "/sys/kernel/debug/tracing/enabled_functions"):
        if os.path.exists(ftrace_path):
            raw = _read_trimmed(ftrace_path)
            KERNEL_BASELINE["ftrace_funcs"] = {line.split()[0] for line in raw.splitlines() if line.strip()}
            break

    KERNEL_BASELINE["ld_preload"] = _read_trimmed("/etc/ld.so.preload")


def check_kernel_integrity():
    """
    Lightweight user-space rootkit detector (zero reboots, zero kernel modules):
      1. Detects kernel taint bitmask changes (unsigned / out-of-tree LKM loaded).
      2. Detects newly loaded kernel modules OR modules hidden from /proc/modules
         that remain visible in /sys/module/.
      3. Detects unauthorized ftrace kernel function hooks.
      4. Detects userland LD_PRELOAD rootkits in /etc/ld.so.preload.
    """
    # 1. Check /proc/sys/kernel/tainted for unsigned/out-of-tree module insertion
    curr_taint = _read_trimmed("/proc/sys/kernel/tainted")
    if KERNEL_BASELINE["tainted"] is not None and curr_taint and curr_taint != KERNEL_BASELINE["tainted"]:
        key = f"taint:{curr_taint}"
        if key not in ALERTED_KERNEL_EVENTS:
            ALERTED_KERNEL_EVENTS.add(key)
            logging.critical(
                f"KERNEL INTEGRITY ALERT | /proc/sys/kernel/tainted changed "
                f"({KERNEL_BASELINE['tainted']} -> {curr_taint}) — possible unsigned/out-of-tree LKM rootkit loaded!"
            )

    # 2. Check /proc/modules vs baseline AND /sys/module/ vs /proc/modules (hidden LKM check)
    mods_raw = _read_trimmed("/proc/modules")
    if mods_raw:
        curr_mods = {line.split()[0] for line in mods_raw.splitlines() if line.strip()}
        for mod in curr_mods - KERNEL_BASELINE["modules"]:
            key = f"newmod:{mod}"
            if key not in ALERTED_KERNEL_EVENTS:
                ALERTED_KERNEL_EVENTS.add(key)
                logging.critical(
                    f"NEW KERNEL MODULE LOADED | module='{mod}' appeared in /proc/modules after baseline!"
                )

        # Rootkits often unlink themselves from /proc/modules but leave /sys/module/<name> behind
        sys_mod_dir = Path("/sys/module")
        if sys_mod_dir.is_dir():
            for entry in sys_mod_dir.iterdir():
                if (entry / "initstate").exists() and entry.name not in curr_mods:
                    key = f"hiddenmod:{entry.name}"
                    if key not in ALERTED_KERNEL_EVENTS:
                        ALERTED_KERNEL_EVENTS.add(key)
                        logging.critical(
                            f"HIDDEN LKM ROOTKIT DETECTED | module='{entry.name}' exists in /sys/module/ "
                            f"with initstate but is unlinked from /proc/modules!"
                        )

    # 3. Check ftrace enabled_functions for unexpected kernel hooks
    for ftrace_path in ("/sys/kernel/tracing/enabled_functions", "/sys/kernel/debug/tracing/enabled_functions"):
        if os.path.exists(ftrace_path):
            raw = _read_trimmed(ftrace_path)
            curr_ftrace = {line.split()[0] for line in raw.splitlines() if line.strip()}
            for fn in curr_ftrace - KERNEL_BASELINE["ftrace_funcs"]:
                key = f"ftrace:{fn}"
                if key not in ALERTED_KERNEL_EVENTS:
                    ALERTED_KERNEL_EVENTS.add(key)
                    logging.critical(
                        f"KERNEL FTRACE HOOK DETECTED | function='{fn}' hooked in {ftrace_path}!"
                    )
            break

    # 4. Check /etc/ld.so.preload for userland shared-library rootkits
    curr_preload = _read_trimmed("/etc/ld.so.preload")
    if curr_preload != KERNEL_BASELINE["ld_preload"]:
        key = f"preload:{curr_preload}"
        if key not in ALERTED_KERNEL_EVENTS:
            ALERTED_KERNEL_EVENTS.add(key)
            logging.critical(
                f"USERLAND ROOTKIT ALERT | /etc/ld.so.preload modified! Current contents: '{curr_preload}'"
            )


# ------------------------------------------------------------------------------
# PROCESS QUARANTINE (`SIGSTOP` + IR PACKET)
# ------------------------------------------------------------------------------
def quarantine_process(pid: int, proc_name: str, local_addr: str, peer: str):
    """
    Freeze a suspicious process via `SIGSTOP` (preserving /proc/<pid>) and write
    a full forensic Incident Report bundle under `/opt/warden/quarantine/`.
    """
    try:
        os.kill(pid, signal.SIGSTOP)
    except (ProcessLookupError, PermissionError):
        return

    FROZEN_PIDS.add(pid)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    ir_dir = QUARANTINE_DIR / f"IR_{ts}_pid{pid}_{proc_name}"
    ir_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(ir_dir, 0o700)

    try:
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\x00", b" ").decode(errors="ignore").strip()
    except OSError:
        cmdline = "<unreadable>"

    try:
        exe_path = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        exe_path = "<unknown>"

    try:
        cwd_path = os.readlink(f"/proc/{pid}/cwd")
    except OSError:
        cwd_path = "<unknown>"

    parent_chain = build_parent_chain(pid)
    explanation = explain_threat(proc_name, peer, cmdline, exe_path)

    bin_sha256 = "N/A"
    copied_note = "System interpreter left in place (not moved)."
    clean_exe = exe_path.replace(" (deleted)", "")
    if clean_exe and clean_exe not in PROTECTED_SYSTEM_PATHS:
        dest_bin = ir_dir / f"quarantined_binary_{Path(clean_exe).name}"
        try:
            shutil.copyfile(f"/proc/{pid}/exe", str(dest_bin))
            os.chmod(dest_bin, 0o600)
            bin_sha256 = sha256_file(str(dest_bin))
            copied_note = f"Copied executable to {dest_bin}"
        except OSError as exc:
            copied_note = f"Could not copy binary: {exc}"
    elif os.path.exists(clean_exe):
        bin_sha256 = sha256_file(clean_exe)

    try:
        env_raw = Path(f"/proc/{pid}/environ").read_bytes().replace(b"\x00", b"\n").decode(errors="ignore")
        (ir_dir / "environ.txt").write_text(env_raw)
    except OSError:
        pass

    fd_lines = []
    fd_dir = Path(f"/proc/{pid}/fd")
    if fd_dir.exists():
        for fd in sorted(fd_dir.iterdir(), key=lambda x: x.name):
            try:
                fd_lines.append(f"fd {fd.name} -> {os.readlink(fd)}")
            except OSError:
                pass
    (ir_dir / "open_files.txt").write_text("\n".join(fd_lines) + "\n")

    attacker_ip = peer.rsplit(":", 1)[0] if ":" in peer else peer
    report_text = f"""================================================================================
WARDEN AUTOMATED INCIDENT REPORT (IR) EVIDENCE PACKET
================================================================================
Timestamp         : {datetime.now().isoformat()}
Action Taken      : PROCESS FROZEN IN QUARANTINE (SIGSTOP) — NOT KILLED
Process Name      : {proc_name}
PID               : {pid}
Local Socket      : {local_addr}
Remote Attacker   : {peer}
Executable Path   : {exe_path}
Binary SHA-256    : {bin_sha256}
Binary Handling   : {copied_note}
Working Directory : {cwd_path}
Full Command Line : {cmdline}

PLAIN-ENGLISH EXPLANATION (WHY THIS WAS FLAGGED):
  {explanation}

PROCESS ANCESTRY TREE (PARENT -> CHILD):
  -> {parent_chain}

OPERATOR NEXT STEPS FOR INCIDENT RESPONSE:
  1. Ban attacker IP via: sudo gatekeeper  (Option 1 -> {attacker_ip})
  2. Review open_files.txt and environ.txt in this folder ({ir_dir})
  3. After submitting your Incident Report, terminate the frozen PID with:
       sudo kill -9 {pid}
     (Or if this was a false positive, resume it with: sudo kill -CONT {pid})
================================================================================
"""
    report_file = ir_dir / "incident_report.txt"
    report_file.write_text(report_text)
    os.chmod(report_file, 0o600)

    logging.critical(
        f"QUARANTINED PROCESS (SIGSTOP) | proc={proc_name} pid={pid} peer={peer} "
        f"ir_folder={ir_dir} reason='{explanation}'"
    )


# ------------------------------------------------------------------------------
# HIDDEN PROCESS / BIND-MOUNT DETECTOR (`/proc/<pid>`)
# ------------------------------------------------------------------------------
def check_hidden_processes():
    """
    Detect processes masked by Red Team bind mounts (`mount --bind /tmp /proc/<pid>`)
    via `/proc/mounts` and `/proc/<pid>/task/<pid>` verification. Unmounts the
    masking bind mount (`umount -l`) and freezes the exposed process (`SIGSTOP`).
    """
    proc_root = Path("/proc")
    detected_pids = {}

    # 1. Inspect /proc/mounts for explicit bind mounts over /proc/<pid>
    try:
        for line in Path("/proc/mounts").read_text(errors="ignore").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1].startswith("/proc/"):
                target_part = parts[1].split("/")[2]
                if target_part.isdigit():
                    pid = int(target_part)
                    detected_pids[pid] = f"Bind mount detected over {parts[1]} (source: {parts[0]})"
    except OSError:
        pass

    # 2. Verify /proc/<pid>/task/<pid> consistency across live PIDs
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return

    for entry in entries:
        pid_str = entry.name
        if not pid_str.isdigit():
            continue
        pid = int(pid_str)
        task_dir = entry / "task"
        main_thread_dir = task_dir / pid_str

        try:
            if not entry.exists():
                continue
            if not task_dir.is_dir() or not main_thread_dir.is_dir():
                detected_pids.setdefault(
                    pid,
                    f"Missing /proc/{pid}/task/{pid} — directory likely masked by a bind mount"
                )
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue

    # 3. Unmask, log, and quarantine any newly discovered hidden PIDs
    for pid, reason in detected_pids.items():
        if pid in ALERTED_HIDDEN_PIDS:
            continue
        ALERTED_HIDDEN_PIDS.add(pid)

        logging.critical(f"HIDDEN PROCESS DETECTED | PID={pid} | {reason}")
        subprocess.run(["umount", "-l", f"/proc/{pid}"], capture_output=True, check=False)

        if pid not in FROZEN_PIDS and os.path.exists(f"/proc/{pid}"):
            try:
                comm = Path(f"/proc/{pid}/comm").read_text(errors="ignore").strip() or "hidden_proc"
            except OSError:
                comm = "hidden_proc"
            quarantine_process(pid, comm, local_addr="N/A (bind-mounted)", peer="N/A (hidden PID)")


# ------------------------------------------------------------------------------
# REVERSE-SHELL SOCKET SCANNER (`ss -tnap`)
# ------------------------------------------------------------------------------
def quarantine_reverse_shells():
    """Inspect active ESTABLISHED TCP sockets and freeze unauthorized shell/C2 PIDs."""
    for tracked_pid in list(FROZEN_PIDS):
        if not os.path.exists(f"/proc/{tracked_pid}"):
            FROZEN_PIDS.discard(tracked_pid)

    res = subprocess.run(["ss", "-tnap"], capture_output=True, text=True, check=False)
    for line in res.stdout.splitlines():
        if "ESTAB" not in line:
            continue
        parts = line.split()
        if len(parts) < 5:
            continue

        local_addr = parts[3]
        peer = parts[4]
        peer_ip = peer.rsplit(":", 1)[0].strip("[]")
        if peer_ip in TRUSTED_OUTBOUND_IPS:
            continue

        proc_matches = re.findall(r'\("([^"]+)",pid=(\d+),', line)
        for proc_name, pid_str in proc_matches:
            pid = int(pid_str)
            if pid in FROZEN_PIDS:
                continue
            if proc_name.lower() in SUSPICIOUS_SOCKET_PROCS:
                quarantine_process(pid, proc_name, local_addr, peer)


# ------------------------------------------------------------------------------
# WEB ACCESS LOG SCANNER (BYTE-OFFSET TAILING)
# ------------------------------------------------------------------------------
def init_web_log_offsets():
    """Seek to the current EOF of existing web logs on startup so old history isn't re-alerted."""
    for log_path in WEB_ACCESS_LOGS:
        if os.path.isfile(log_path):
            try:
                LOG_OFFSETS[log_path] = os.path.getsize(log_path)
            except OSError:
                LOG_OFFSETS[log_path] = 0


def scan_web_logs():
    """
    Incrementally read only newly appended lines from Apache/Nginx access logs
    and alert when RCE, web-shell, or SQLi payloads are detected.
    """
    for log_path in WEB_ACCESS_LOGS:
        if not os.path.isfile(log_path):
            continue
        try:
            curr_size = os.path.getsize(log_path)
            last_offset = LOG_OFFSETS.get(log_path, 0)

            # Handle log rotation/truncation cleanly
            if curr_size < last_offset:
                last_offset = 0
            if curr_size == last_offset:
                continue

            with open(log_path, "r", errors="ignore") as f:
                f.seek(last_offset)
                new_lines = f.readlines()
                LOG_OFFSETS[log_path] = f.tell()

            for line in new_lines:
                decoded = re.sub(
                    r"%([0-9a-fA-F]{2})",
                    lambda m: chr(int(m.group(1), 16)),
                    line,
                )
                for pattern, description in WEB_ATTACK_PATTERNS:
                    if pattern.search(decoded):
                        src_ip = line.split()[0] if line.split() else "unknown"
                        dedup_key = (src_ip, description)
                        if dedup_key not in ALERTED_WEB_HITS:
                            ALERTED_WEB_HITS.add(dedup_key)
                            logging.critical(
                                f"WEB ATTACK DETECTED | src_ip={src_ip} | reason='{description}' "
                                f"| log={log_path} | request='{line.strip()[:250]}' "
                                f"| ACTION: Ban IP via `sudo gatekeeper` (Option 1 -> {src_ip})"
                            )
                        break
        except OSError:
            continue


# ------------------------------------------------------------------------------
# USER & SERVICE POLICY ENFORCEMENT
# ------------------------------------------------------------------------------
def enforce_users(allowed_users, blocked_users):
    """Lock rogue UID >= 1000 or explicitly blocked users and freeze their sessions."""
    for entry in pwd.getpwall():
        user = entry.pw_name
        if user in ("root", "sysadmin"):
            continue
        is_rogue = (user in blocked_users) or (entry.pw_uid >= 1000 and user not in allowed_users)
        if is_rogue and entry.pw_shell != "/sbin/nologin":
            logging.warning(f"LOCKING ROGUE USER: {user} (UID={entry.pw_uid})")
            subprocess.run(["usermod", "-L", "-s", "/sbin/nologin", user], check=False)
            subprocess.run(["pkill", "-STOP", "-u", user], check=False)


def enforce_services(blocked_svcs):
    """Stop, disable, mask, and move any blacklisted unit file into quarantine."""
    for svc in blocked_svcs:
        unit = svc if svc.endswith(".service") else f"{svc}.service"
        unit_path = Path(f"/etc/systemd/system/{unit}")
        if unit_path.exists():
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            logging.critical(f"QUARANTINING ROGUE SERVICE: {unit}")
            subprocess.run(["systemctl", "stop", unit], check=False)
            subprocess.run(["systemctl", "disable", unit], check=False)
            subprocess.run(["systemctl", "mask", unit], check=False)
            shutil.move(str(unit_path), str(QUARANTINE_DIR / f"{ts}_{unit}"))
            subprocess.run(["systemctl", "daemon-reload"], check=False)


# ------------------------------------------------------------------------------
# MAIN MONITORING LOOP
# ------------------------------------------------------------------------------
def main():
    logging.info("Warden forensic quarantine daemon started.")
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    init_web_log_offsets()
    init_kernel_baseline()

    baseline_hashes = {p: sha256_file(p) for p in WATCHED_BINARIES if os.path.exists(p)}
    crontab_path = Path("/etc/crontab")
    baseline_crontab = crontab_path.read_text() if crontab_path.exists() else ""

    # Tell systemd Type=notify that initialization succeeded and start watchdog timer
    notify_systemd("READY=1")

    while True:
        # Reset systemd's 15-second WatchdogSec timer on every pass
        notify_systemd("WATCHDOG=1")

        try:
            allowed_users, blocked_users, blocked_svcs = get_policy()
            check_kernel_integrity()
            check_hidden_processes()
            quarantine_reverse_shells()
            scan_web_logs()
            enforce_users(allowed_users, blocked_users)
            enforce_services(blocked_svcs)

            # Save tampered /etc/crontab to quarantine for IR evidence before reverting
            if crontab_path.exists():
                current_cron = crontab_path.read_text()
                if current_cron != baseline_crontab:
                    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
                    evidence_path = QUARANTINE_DIR / f"IR_{ts}_tampered_crontab.txt"
                    evidence_path.write_text(current_cron)
                    logging.critical(
                        f"TAMPER DETECTED in /etc/crontab — saved evidence to {evidence_path} and reverted!"
                    )
                    crontab_path.write_text(baseline_crontab)

            # Alert if any watched shell/nologin binary hash changes on disk
            for bin_path, orig_hash in baseline_hashes.items():
                curr_hash = sha256_file(bin_path)
                if curr_hash and curr_hash != orig_hash:
                    logging.critical(f"BINARY INTEGRITY ALERT: {bin_path} SHA-256 changed!")
                    baseline_hashes[bin_path] = curr_hash

        except Exception as exc:
            logging.error(f"Daemon loop error: {exc}")

        time.sleep(5)


if __name__ == "__main__":
    main()
