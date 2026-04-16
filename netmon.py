#!/usr/bin/env python3
# Copyright (c) 2025-2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""
Network Monitor - Real-time network connection monitoring and alerting
Author: Fran Rudes (@Erothan-11)
Usage: sudo python3 netmon.py [options]
"""

import argparse
import subprocess
import time
import sys
import os
import json
import re
from datetime import datetime
from collections import defaultdict

# --- Colors ---
class C:
    RED = "\033[0;31m"
    GREEN = "\033[0;32m"
    YELLOW = "\033[1;33m"
    CYAN = "\033[0;36m"
    MAGENTA = "\033[0;35m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    NC = "\033[0m"

    @staticmethod
    def disable():
        for attr in ["RED", "GREEN", "YELLOW", "CYAN", "MAGENTA", "BOLD", "DIM", "NC"]:
            setattr(C, attr, "")


# --- Suspicious ports ---
SUSPICIOUS_PORTS = {
    4444: "Metasploit default",
    5555: "Common backdoor",
    1234: "Common backdoor",
    31337: "Back Orifice",
    6666: "IRC backdoor",
    6667: "IRC",
    9001: "Tor",
    1337: "Leet port",
    12345: "NetBus",
    27374: "SubSeven",
    65535: "Max port (suspicious)",
}

KNOWN_SERVICES = {
    22: "SSH", 53: "DNS", 80: "HTTP", 443: "HTTPS", 25: "SMTP",
    110: "POP3", 143: "IMAP", 3306: "MySQL", 5432: "PostgreSQL",
    6379: "Redis", 8080: "HTTP-Proxy", 3389: "RDP", 445: "SMB",
    8443: "HTTPS-Alt", 27017: "MongoDB", 9090: "Prometheus",
}


def clear_screen():
    os.system("clear" if os.name != "nt" else "cls")


def get_connections():
    """Parse ss output into structured connection data."""
    connections = []
    try:
        result = subprocess.run(
            ["ss", "-tnpa"],
            capture_output=True, text=True, timeout=5
        )
        for line in result.stdout.strip().split("\n")[1:]:
            parts = line.split()
            if len(parts) < 5:
                continue

            state = parts[0]
            local = parts[3]
            remote = parts[4]
            process = parts[5] if len(parts) > 5 else ""

            # Parse addresses
            local_ip, local_port = rsplit_addr(local)
            remote_ip, remote_port = rsplit_addr(remote)

            # Extract process name
            proc_match = re.search(r'"([^"]+)"', process)
            proc_name = proc_match.group(1) if proc_match else "-"

            connections.append({
                "state": state,
                "local_ip": local_ip,
                "local_port": int(local_port) if local_port.isdigit() else 0,
                "remote_ip": remote_ip,
                "remote_port": int(remote_port) if remote_port.isdigit() else 0,
                "process": proc_name,
            })
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    return connections


def rsplit_addr(addr):
    """Split address into IP and port (handles IPv6)."""
    if addr.startswith("["):
        # IPv6
        bracket_end = addr.rfind("]")
        ip = addr[1:bracket_end]
        port = addr[bracket_end+2:] if bracket_end+2 < len(addr) else "0"
    elif addr.count(":") > 1:
        # IPv6 without brackets
        ip = addr
        port = "0"
    else:
        parts = addr.rsplit(":", 1)
        ip = parts[0] if len(parts) > 1 else addr
        port = parts[1] if len(parts) > 1 else "0"
    return ip, port


def get_arp_table():
    """Get current ARP table."""
    arp_entries = {}
    try:
        result = subprocess.run(
            ["ip", "neigh", "show"],
            capture_output=True, text=True, timeout=5
        )
        for line in result.stdout.strip().split("\n"):
            parts = line.split()
            if len(parts) >= 5 and parts[2] == "lladdr":
                ip = parts[0]
                mac = parts[4]
                arp_entries[ip] = mac
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    return arp_entries


def get_listening():
    """Get listening ports."""
    listeners = []
    try:
        result = subprocess.run(
            ["ss", "-tlnp"],
            capture_output=True, text=True, timeout=5
        )
        for line in result.stdout.strip().split("\n")[1:]:
            parts = line.split()
            if len(parts) < 4:
                continue
            local = parts[3]
            process = parts[5] if len(parts) > 5 else ""
            _, port = rsplit_addr(local)
            proc_match = re.search(r'"([^"]+)"', process)
            proc_name = proc_match.group(1) if proc_match else "-"
            listeners.append({
                "port": int(port) if port.isdigit() else 0,
                "process": proc_name,
                "address": local,
            })
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    return listeners


def detect_arp_spoofing(current_arp, previous_arp):
    """Detect ARP spoofing by comparing ARP tables."""
    alerts = []
    # Check for MAC changes
    for ip, mac in current_arp.items():
        if ip in previous_arp and previous_arp[ip] != mac:
            alerts.append(
                f"ARP SPOOFING: {ip} changed MAC from {previous_arp[ip]} to {mac}"
            )

    # Check for duplicate MACs (different IPs, same MAC)
    mac_to_ips = defaultdict(list)
    for ip, mac in current_arp.items():
        mac_to_ips[mac].append(ip)
    for mac, ips in mac_to_ips.items():
        if len(ips) > 1 and mac != "00:00:00:00:00:00":
            alerts.append(
                f"ARP DUPLICATE MAC: {mac} used by {', '.join(ips)}"
            )
    return alerts


def check_suspicious(connections):
    """Check connections for suspicious patterns."""
    alerts = []
    for conn in connections:
        if conn["state"] != "ESTAB":
            continue
        rport = conn["remote_port"]
        if rport in SUSPICIOUS_PORTS:
            alerts.append(
                f"Suspicious port {rport} ({SUSPICIOUS_PORTS[rport]}): "
                f"{conn['local_ip']}:{conn['local_port']} -> "
                f"{conn['remote_ip']}:{rport} [{conn['process']}]"
            )
    return alerts


def display_dashboard(connections, listeners, arp_table, alerts, stats, iteration):
    """Display the monitoring dashboard."""
    clear_screen()

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"\n{C.CYAN}{C.BOLD}  Network Monitor{C.NC}  {C.DIM}{now}{C.NC}  "
          f"{C.DIM}[refresh #{iteration}]{C.NC}\n")

    # Stats bar
    established = sum(1 for c in connections if c["state"] == "ESTAB")
    listening = len(listeners)
    total_alerts = len(alerts)

    print(f"  {C.GREEN}Established: {established}{C.NC}  "
          f"{C.CYAN}Listening: {listening}{C.NC}  "
          f"{C.YELLOW}ARP entries: {len(arp_table)}{C.NC}  "
          f"{C.RED}Alerts: {total_alerts}{C.NC}  "
          f"{C.DIM}Total seen: {stats['total_connections']}{C.NC}")
    print()

    # Alerts
    if alerts:
        print(f"  {C.RED}{C.BOLD}ALERTS{C.NC}")
        print(f"  {C.RED}{'─'*70}{C.NC}")
        for alert in alerts[-5:]:  # Show last 5
            print(f"  {C.RED}[!]{C.NC} {alert}")
        print()

    # Established connections
    estab = [c for c in connections if c["state"] == "ESTAB"]
    if estab:
        print(f"  {C.GREEN}{C.BOLD}ESTABLISHED CONNECTIONS{C.NC}")
        print(f"  {C.DIM}{'Local':<25s} {'Remote':<30s} {'Port':<8s} {'Service':<12s} {'Process':<15s}{C.NC}")
        print(f"  {C.DIM}{'─'*90}{C.NC}")
        for conn in estab[:15]:
            svc = KNOWN_SERVICES.get(conn["remote_port"], "")
            port_color = C.RED if conn["remote_port"] in SUSPICIOUS_PORTS else C.NC
            print(f"  {conn['local_ip']:<25s} {conn['remote_ip']:<30s} "
                  f"{port_color}{conn['remote_port']:<8d}{C.NC} {svc:<12s} "
                  f"{C.DIM}{conn['process']:<15s}{C.NC}")
        if len(estab) > 15:
            print(f"  {C.DIM}... and {len(estab) - 15} more{C.NC}")
        print()

    # Listening ports
    print(f"  {C.CYAN}{C.BOLD}LISTENING PORTS{C.NC}")
    print(f"  {C.DIM}{'Port':<10s} {'Service':<15s} {'Process':<20s} {'Address':<25s}{C.NC}")
    print(f"  {C.DIM}{'─'*70}{C.NC}")
    for l in listeners[:12]:
        svc = KNOWN_SERVICES.get(l["port"], "")
        print(f"  {l['port']:<10d} {svc:<15s} {l['process']:<20s} {C.DIM}{l['address']}{C.NC}")
    if len(listeners) > 12:
        print(f"  {C.DIM}... and {len(listeners) - 12} more{C.NC}")
    print()

    # Connection stats by remote IP
    ip_counts = defaultdict(int)
    for conn in connections:
        if conn["state"] == "ESTAB" and conn["remote_ip"] not in ("*", "0.0.0.0", "::"):
            ip_counts[conn["remote_ip"]] += 1

    if ip_counts:
        print(f"  {C.MAGENTA}{C.BOLD}TOP REMOTE IPs{C.NC}")
        print(f"  {C.DIM}{'─'*40}{C.NC}")
        for ip, count in sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:8]:
            bar = "█" * min(count, 30)
            print(f"  {ip:<25s} {count:>3d} {C.MAGENTA}{bar}{C.NC}")
        print()

    print(f"  {C.DIM}Press Ctrl+C to stop{C.NC}")


def log_event(log_file, event):
    """Log an event to file."""
    if not log_file:
        return
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(log_file, "a") as f:
        f.write(f"[{timestamp}] {event}\n")


def main():
    parser = argparse.ArgumentParser(
        description="Real-time network connection monitor with alerting"
    )
    parser.add_argument("-i", "--interval", type=int, default=3,
                       help="Refresh interval in seconds (default: 3)")
    parser.add_argument("--log", help="Log alerts to file")
    parser.add_argument("--no-color", action="store_true",
                       help="Disable colors")
    parser.add_argument("--json", help="Export connections to JSON file on exit")

    args = parser.parse_args()

    if args.no_color:
        C.disable()

    if os.geteuid() != 0:
        print(f"{C.RED}[!] This script should be run as root for full visibility{C.NC}")
        print(f"{C.YELLOW}[*] Running with limited permissions...{C.NC}\n")

    previous_arp = {}
    all_alerts = []
    stats = {"total_connections": 0, "total_alerts": 0}
    iteration = 0
    all_connections_log = []

    try:
        while True:
            iteration += 1

            connections = get_connections()
            listeners = get_listening()
            arp_table = get_arp_table()

            stats["total_connections"] += len([c for c in connections if c["state"] == "ESTAB"])

            # Check for alerts
            new_alerts = []

            # Suspicious ports
            suspicious = check_suspicious(connections)
            for alert in suspicious:
                if alert not in all_alerts:
                    new_alerts.append(alert)
                    log_event(args.log, f"SUSPICIOUS: {alert}")

            # ARP spoofing
            if previous_arp:
                arp_alerts = detect_arp_spoofing(arp_table, previous_arp)
                for alert in arp_alerts:
                    if alert not in all_alerts:
                        new_alerts.append(alert)
                        log_event(args.log, f"ARP: {alert}")

            all_alerts.extend(new_alerts)
            previous_arp = arp_table.copy()

            # Track connections for JSON export
            if args.json:
                for conn in connections:
                    if conn["state"] == "ESTAB":
                        conn["timestamp"] = datetime.now().isoformat()
                        all_connections_log.append(conn)

            display_dashboard(connections, listeners, arp_table, all_alerts, stats, iteration)

            time.sleep(args.interval)

    except KeyboardInterrupt:
        print(f"\n\n{C.CYAN}[*] Monitor stopped{C.NC}")
        print(f"  Total refreshes: {iteration}")
        print(f"  Total alerts: {len(all_alerts)}")

        if args.json and all_connections_log:
            with open(args.json, "w") as f:
                json.dump(all_connections_log, f, indent=2, default=str)
            print(f"  Connections exported to: {args.json}")

        if args.log:
            print(f"  Alerts logged to: {args.log}")
        print()


if __name__ == "__main__":
    main()
