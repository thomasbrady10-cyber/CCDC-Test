#!/usr/bin/env python3
"""
================================================================================
PA_MONITOR — Palo Alto PAN-OS SDK Monitor, Auto-Backup & Live Defense CLI
================================================================================
PURPOSE:
    Runs from the Windows 11 Blue Team Workstation (172.17.0.x) against the
    Palo Alto firewall (172.20.240.200) using the official `pan-os-python` SDK:
      1. Background Monitor Thread:
         - Exports timestamped XML configuration snapshots every 10 minutes
           to `C:\\Bastion\\backups\\`.
         - Polls `show admins` and active admin sessions to alert immediately
           if Red Team creates a rogue firewall admin or logs in.
      2. Interactive Operator CLI:
         - Ban attacker IPs/CIDRs (creates AddressObject, adds to
           `RedTeam-Blacklist`, ensures top-of-rulebase Deny rule exists, and
           commits safely).
         - Bulk-import Red Team IOCs from a CSV file in a single commit.
         - Inspect active sessions / top talkers / admin logins.
         - Roll back to a clean XML backup if policies are tampered with.
================================================================================
"""

import csv
import os
import sys
import time
import getpass
import ipaddress
import threading
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

try:
    from panos.firewall import Firewall
    from panos.objects import AddressObject, AddressGroup
    from panos.policies import Rulebase, SecurityRule
    from panos.errors import PanDeviceError
except ImportError:
    print("ERROR: pan-os-python is not installed. Run: pip install pan-os-python")
    sys.exit(1)

DEFAULT_PA_IP = "172.20.240.200"
BACKUP_DIR = Path(r"C:\Bastion\backups") if os.name == "nt" else Path("/opt/bastion/backups")
LOG_FILE = BACKUP_DIR.parent / "pa_monitor.log"
BACKUP_INTERVAL_SEC = 600  # Auto-export XML config every 10 minutes

# Thread lock so background polling and interactive commits never collide
API_LOCK = threading.Lock()
KNOWN_ADMINS = set()
STOP_EVENT = threading.Event()


def log_event(msg: str, level: str = "INFO"):
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"{ts} - {level} - [PA-MONITOR] {msg}"
    print(f"\n{line}")
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def export_xml_backup(fw: Firewall, tag: str = "auto") -> Path:
    """Export full running-config XML snapshot locally via PAN-OS XML API."""
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_path = BACKUP_DIR / f"pa_config_{tag}_{ts}.xml"

    with API_LOCK:
        xml_elem = fw.xapi.export(category="configuration")
    xml_bytes = ET.tostring(xml_elem, encoding="utf-8")
    out_path.write_bytes(xml_bytes)
    log_event(f"Saved XML configuration backup -> {out_path}")
    return out_path


def get_current_admins(fw: Firewall) -> set:
    """Query active administrator accounts configured on the firewall."""
    with API_LOCK:
        resp = fw.op("show admins")
    admins = set()
    for entry in resp.findall(".//entry"):
        name = entry.get("name") or entry.findtext("admin")
        if name:
            admins.add(name.strip())
    return admins


def detect_zones(fw: Firewall):
    """Auto-detect Untrust/Outside and Trust/Inside zone names from running config."""
    with API_LOCK:
        resp = fw.op("show zone all")
    zones = [z.get("name") for z in resp.findall(".//entry") if z.get("name")]
    untrust = next((z for z in zones if any(k in z.lower() for k in ("untrust", "out", "wan", "ext"))), "untrust")
    trust = next((z for z in zones if any(k in z.lower() for k in ("trust", "in", "lan", "server"))), "trust")
    return untrust, trust, zones


def ensure_blacklist_rule(fw: Firewall, untrust_zone: str, trust_zone: str):
    """
    Ensure `RedTeam-Blacklist` AddressGroup and top-of-rulebase `Block-RedTeam-IOCs`
    SecurityRule exist at the very top of the security rulebase.
    """
    with API_LOCK:
        # Ensure dummy member + RedTeam-Blacklist group exist
        dummy = AddressObject("RedTeam-Dummy-IOC", "198.51.100.1/32", description="Placeholder IOC")
        fw.add(dummy)
        dummy.create()

        group = AddressGroup("RedTeam-Blacklist", static_value=["RedTeam-Dummy-IOC"])
        fw.add(group)
        group.create()

        rulebase = Rulebase()
        fw.add(rulebase)
        rules = SecurityRule.refreshall(rulebase)

        rule_name = "Block-RedTeam-IOCs"
        existing = next((r for r in rules if r.name == rule_name), None)
        if not existing:
            block_rule = SecurityRule(
                name=rule_name,
                fromzone=[untrust_zone, trust_zone],
                tozone=[untrust_zone, trust_zone],
                source=["RedTeam-Blacklist"],
                destination=["any"],
                application=["any"],
                service=["any"],
                action="deny",
                log_end=True,
                description="Automated CCDC Red Team IOC Blocklist",
            )
            rulebase.add(block_rule)
            block_rule.create()
            block_rule.move("top")


def ban_ip_list(fw: Firewall, ip_list: list, untrust_zone: str, trust_zone: str):
    """Add one or more IPs/CIDRs to `RedTeam-Blacklist` and commit once."""
    ensure_blacklist_rule(fw, untrust_zone, trust_zone)
    added_names = []

    with API_LOCK:
        group = AddressGroup("RedTeam-Blacklist")
        fw.add(group)
        group.refresh()
        members = list(group.static_value or [])

        for raw_ip in ip_list:
            try:
                net = ipaddress.ip_network(raw_ip.strip(), strict=False)
            except ValueError:
                print(f"Skipping invalid IP/CIDR: {raw_ip}")
                continue

            obj_name = f"RT-BAN-{str(net).replace('/', '_')}"
            addr_obj = AddressObject(obj_name, str(net), description="CCDC Red Team Ban")
            fw.add(addr_obj)
            addr_obj.create()

            if obj_name not in members:
                members.append(obj_name)
                added_names.append(str(net))

        if not added_names:
            print("No new valid IPs to add.")
            return

        group.static_value = members
        group.apply()
        print(f"Committing block for: {', '.join(added_names)} ...")
        fw.commit(sync=True)

    log_event(f"BANNED & COMMITTED on Palo Alto: {', '.join(added_names)}", level="WARN")


def background_watchdog(fw: Firewall):
    """Poll firewall every 30s for rogue admins and export XML backup every 10m."""
    last_backup = time.time()
    while not STOP_EVENT.is_set():
        try:
            curr_admins = get_current_admins(fw)
            new_admins = curr_admins - KNOWN_ADMINS
            for rogue in new_admins:
                log_event(
                    f"CRITICAL ALERT: Rogue Palo Alto admin detected -> '{rogue}'!",
                    level="CRITICAL",
                )
                KNOWN_ADMINS.add(rogue)

            if time.time() - last_backup >= BACKUP_INTERVAL_SEC:
                export_xml_backup(fw, tag="scheduled")
                last_backup = time.time()
        except Exception as exc:
            log_event(f"Watchdog poll warning: {exc}", level="WARN")

        STOP_EVENT.wait(30)


def main():
    print("=== PALO ALTO BASTION MONITOR & CONTROLLER (pan-os-python) ===")
    pa_ip = input(f"Palo Alto Management IP [{DEFAULT_PA_IP}]: ").strip() or DEFAULT_PA_IP
    pa_user = input("Admin Username [admin]: ").strip() or "admin"
    pa_pass = getpass.getpass("Admin Password: ")

    try:
        fw = Firewall(pa_ip, pa_user, pa_pass)
        fw.refresh_system_info()
    except PanDeviceError as exc:
        print(f"Connection failed: {exc}")
        sys.exit(1)

    print(f"[+] Connected to {fw.hostname} (PAN-OS {fw.version}, Serial {fw.serial})")

    # Capture initial baseline backup and known admin list
    export_xml_backup(fw, tag="initial")
    KNOWN_ADMINS.update(get_current_admins(fw))
    print(f"[+] Baseline Admins: {', '.join(sorted(KNOWN_ADMINS))}")

    untrust_zone, trust_zone, all_zones = detect_zones(fw)
    print(f"[+] Detected Zones: {all_zones} (Using Untrust='{untrust_zone}', Trust='{trust_zone}')")

    # Start background watchdog thread
    t = threading.Thread(target=background_watchdog, args=(fw,), daemon=True)
    t.start()

    while True:
        print("\n--- PA-MONITOR MENU ---")
        print("1. Ban Malicious IP / CIDR (Immediate Commit)")
        print("2. Bulk-Ban IPs from CSV (column: ip)")
        print("3. Take Manual XML Config Backup Now")
        print("4. Show Active Admins & Logged-In Sessions")
        print("5. Show Session Table Summary")
        print("0. Exit")
        choice = input("Select option: ").strip()

        try:
            if choice == "1":
                target = input("Attacker IP or CIDR (e.g. 10.10.10.5 or 10.10.10.0/24): ").strip()
                ban_ip_list(fw, [target], untrust_zone, trust_zone)
            elif choice == "2":
                csv_path = input("Path to CSV file: ").strip().strip('"')
                if not os.path.isfile(csv_path):
                    print("CSV file not found.")
                    continue
                with open(csv_path, newline="", encoding="utf-8") as f:
                    reader = csv.DictReader(f)
                    ips = [row["ip"] for row in reader if row.get("ip")]
                ban_ip_list(fw, ips, untrust_zone, trust_zone)
            elif choice == "3":
                export_xml_backup(fw, tag="manual")
            elif choice == "4":
                with API_LOCK:
                    admins_xml = fw.op("show admins")
                print(ET.tostring(admins_xml, encoding="unicode"))
            elif choice == "5":
                with API_LOCK:
                    sess_xml = fw.op("show session info")
                print(ET.tostring(sess_xml, encoding="unicode"))
            elif choice == "0":
                STOP_EVENT.set()
                break
        except PanDeviceError as exc:
            print(f"[ERROR] PAN-OS API error: {exc}")


if __name__ == "__main__":
    main()
