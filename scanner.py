#!/usr/bin/env python3
"""
STRUGGLER Port Scanner v2.0
Author: Baqir Hassan
Description: A professional interactive port scanner for Kali Linux.
Run with: python3 scanner.py
"""

import socket
import threading
import concurrent.futures
import json
import os
import sys
import re
import time
import errno
import datetime
from typing import Optional

# ─────────────────────────────────────────────
# ANSI COLOR CODES
# ─────────────────────────────────────────────
class Colors:
    RESET   = "\033[0m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    MAGENTA = "\033[95m"
    WHITE   = "\033[97m"
    GRAY    = "\033[90m"
    BOLD    = "\033[1m"
    BG_BLACK = "\033[40m"

C = Colors()

# ─────────────────────────────────────────────
# SERVICE DICTIONARY
# ─────────────────────────────────────────────
SERVICE_DB = {
    # TCP Services
    21:   ("FTP",          "TCP", "DANGER",  "Anonymous login risk, cleartext creds"),
    22:   ("SSH",          "TCP", "SAFE",    "Encrypted remote shell"),
    23:   ("Telnet",       "TCP", "DANGER",  "Cleartext credentials, legacy protocol"),
    25:   ("SMTP",         "TCP", "CAUTION", "Mail server, abuse potential"),
    53:   ("DNS",          "TCP", "SAFE",    "Domain name resolution"),
    80:   ("HTTP",         "TCP", "CAUTION", "Cleartext web traffic"),
    110:  ("POP3",         "TCP", "CAUTION", "Mail retrieval, often cleartext"),
    135:  ("MSRPC",        "TCP", "DANGER",  "Windows RPC, common attack vector"),
    139:  ("NetBIOS",      "TCP", "DANGER",  "SMB legacy, LAN exposure risk"),
    143:  ("IMAP",         "TCP", "CAUTION", "Mail access protocol"),
    443:  ("HTTPS",        "TCP", "SAFE",    "Encrypted web traffic"),
    445:  ("SMB",          "TCP", "DANGER",  "EternalBlue target, ransomware vector"),
    993:  ("IMAPS",        "TCP", "SAFE",    "Encrypted IMAP"),
    995:  ("POP3S",        "TCP", "SAFE",    "Encrypted POP3"),
    1433: ("MSSQL",        "TCP", "DANGER",  "MS SQL Server, brute-force target"),
    1723: ("PPTP",         "TCP", "CAUTION", "VPN, weak encryption"),
    3306: ("MySQL",        "TCP", "CAUTION", "DB exposed, check access controls"),
    3389: ("RDP",          "TCP", "DANGER",  "Remote Desktop, BlueKeep target"),
    5432: ("PostgreSQL",   "TCP", "CAUTION", "DB exposed, verify authentication"),
    5900: ("VNC",          "TCP", "DANGER",  "Often no auth, desktop access"),
    6379: ("Redis",        "TCP", "DANGER",  "Often unauthenticated, data exposure"),
    8080: ("HTTP-Alt",     "TCP", "CAUTION", "Alternative HTTP port"),
    8443: ("HTTPS-Alt",    "TCP", "CAUTION", "Alternative HTTPS port"),
    27017:("MongoDB",      "TCP", "DANGER",  "NoSQL DB, often unauthenticated"),
    # UDP Services
    53:   ("DNS",          "UDP", "CAUTION", "DNS amplification attack risk"),
    67:   ("DHCP-Server",  "UDP", "SAFE",    "DHCP server, internal"),
    68:   ("DHCP-Client",  "UDP", "SAFE",    "DHCP client, internal"),
    69:   ("TFTP",         "UDP", "DANGER",  "No authentication, file transfer"),
    123:  ("NTP",          "UDP", "CAUTION", "NTP amplification risk"),
    137:  ("NetBIOS-NS",   "UDP", "DANGER",  "LAN name service, info leakage"),
    138:  ("NetBIOS-DG",   "UDP", "CAUTION", "Datagram service"),
    139:  ("NetBIOS-SS",   "UDP", "DANGER",  "Session service"),
    161:  ("SNMP",         "UDP", "DANGER",  "Default community string = full info"),
    162:  ("SNMP-Trap",    "UDP", "CAUTION", "SNMP alerts receiver"),
    500:  ("IKE/VPN",      "UDP", "CAUTION", "VPN negotiation, fingerprinting"),
    514:  ("Syslog",       "UDP", "SAFE",    "Log aggregation, internal use"),
    520:  ("RIP",          "UDP", "CAUTION", "Routing protocol, spoofing risk"),
    1194: ("OpenVPN",      "UDP", "CAUTION", "VPN service"),
    1900: ("UPnP",         "UDP", "DANGER",  "Universal Plug and Play, LAN exposure"),
    4500: ("IKE-NAT",      "UDP", "CAUTION", "IPsec NAT traversal"),
    5353: ("mDNS",         "UDP", "CAUTION", "Multicast DNS, info leakage"),
    5355: ("LLMNR",        "UDP", "DANGER",  "LLMNR poisoning attack vector"),
    6881: ("BitTorrent",   "UDP", "CAUTION", "P2P file sharing"),
    27015:("Game Server",  "UDP", "CAUTION", "Gaming, check if intentional"),
}

# Separate TCP/UDP maps for lookup
TCP_SERVICES = {k: v for k, v in SERVICE_DB.items() if v[1] == "TCP"}
UDP_SERVICES = {k: v for k, v in SERVICE_DB.items() if v[1] == "UDP"}

TOP_100_TCP = [
    21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,
    1723,3306,3389,5900,8080,8443,1433,5432,6379,27017,
    8888,9090,9200,2181,2222,2375,2376,3000,3001,4000,4040,
    4848,5000,5001,5555,5601,6000,6001,6443,7000,7001,7070,
    7777,8000,8001,8008,8009,8081,8082,8083,8085,8086,8087,
    8088,8089,8090,8091,8161,8180,8181,8443,8888,9000,9001,
    9002,9003,9090,9091,9092,9200,9300,9443,9999,10000,11211,
    15672,27017,28017,50000,50070,61616,102,389,636,1080,1099,
    2049,4444,4899,5800,6379,7474,8069,8983,9418
]

TOP_20_UDP = [
    53, 67, 68, 69, 123, 137, 138, 139, 161, 162,
    500, 514, 520, 1194, 1900, 4500, 5353, 5355, 6881, 27015
]

# Vulnerability hints for specific services
VULN_HINTS = {
    21:  "Try: anonymous FTP login (USER anonymous / PASS guest)",
    22:  "Check: SSH version for known CVEs (e.g., CVE-2023-38408)",
    23:  "Telnet is cleartext — capture credentials with Wireshark",
    80:  "Run: nikto -h http://TARGET | dirsearch | gobuster",
    443: "Check: SSL/TLS version, weak ciphers with testssl.sh",
    445: "Check: EternalBlue (MS17-010) with msfconsole exploit",
    3389:"Check: BlueKeep (CVE-2019-0708) with Metasploit",
    3306:"Try: mysql -u root -h TARGET — check empty password",
    5900:"VNC — try no auth or common passwords with hydra",
    6379:"Try: redis-cli -h TARGET — no auth required often",
    161: "snmpwalk -v2c -c public TARGET — dump full OID tree",
    1900:"UPnP scan: upnp-inspector or nmap --script upnp-info",
    137: "nbtscan TARGET — NetBIOS name table enumeration",
    69:  "TFTP — try tftpd-get to download config files",
}


# ─────────────────────────────────────────────
# UDP SCANNER CLASS
# ─────────────────────────────────────────────
class UDPScanner:
    """Handles UDP port probing with ICMP response detection."""

    def __init__(self, target: str, addr_family: int, timeout: float = 1.0):
        self.target = target
        self.addr_family = addr_family
        self.timeout = max(timeout, 1.0)  # UDP minimum timeout always 1.0s

    def scan_port(self, port: int) -> Optional[str]:
        """
        Probe a single UDP port.
        Returns: 'open', 'closed', or 'open|filtered'
        """
        try:
            sock = socket.socket(self.addr_family, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)
            sock.sendto(b'', (self.target, port))
            try:
                data, _ = sock.recvfrom(1024)
                return 'open'
            except socket.timeout:
                return 'open|filtered'
            except socket.error as e:
                if e.errno in (errno.ECONNREFUSED, 111):
                    return 'closed'
                return 'open|filtered'
        except Exception:
            return 'open|filtered'
        finally:
            try:
                sock.close()
            except Exception:
                pass


# ─────────────────────────────────────────────
# MAIN SCANNER CLASS
# ─────────────────────────────────────────────
class StrugglerScanner:
    """TCP + UDP scanning engine with IPv4/IPv6 auto-detection."""

    def __init__(self):
        self.target_raw = ""
        self.target_ip = ""
        self.addr_family = socket.AF_INET
        self.family_label = "IPv4"
        self.results = []          # list of dicts
        self.scan_cancelled = False
        self.lock = threading.Lock()
        self.ports_scanned = 0
        self.total_ports = 0
        self.open_count = 0
        self.start_time = 0.0

    def resolve_target(self, target: str) -> bool:
        """Resolve hostname/IP to address and detect IP version."""
        self.target_raw = target.strip()
        try:
            # IPv6 detection
            if ':' in self.target_raw:
                self.addr_family = socket.AF_INET6
                self.family_label = "IPv6"
                self.target_ip = self.target_raw
                return True
            # Hostname or IPv4
            info = socket.getaddrinfo(self.target_raw, None)
            if not info:
                return False
            family, _, _, _, sockaddr = info[0]
            self.addr_family = family
            self.target_ip = sockaddr[0]
            if family == socket.AF_INET6:
                self.family_label = "IPv6"
            else:
                self.family_label = "IPv4"
            return True
        except socket.gaierror:
            return False

    def ping_check(self) -> bool:
        """Quick reachability check using TCP connect to port 80 or ICMP-like."""
        try:
            sock = socket.socket(self.addr_family, socket.SOCK_STREAM)
            sock.settimeout(2.0)
            result = sock.connect_ex((self.target_ip, 80))
            sock.close()
            return True  # target responded (even refused = alive)
        except Exception:
            pass
        try:
            sock = socket.socket(self.addr_family, socket.SOCK_STREAM)
            sock.settimeout(2.0)
            result = sock.connect_ex((self.target_ip, 443))
            sock.close()
            return True
        except Exception:
            return False

    def grab_banner(self, port: int) -> Optional[str]:
        """Attempt TCP banner grab — receive first 128 bytes."""
        try:
            sock = socket.socket(self.addr_family, socket.SOCK_STREAM)
            sock.settimeout(2.0)
            sock.connect((self.target_ip, port))
            banner = sock.recv(128).decode('utf-8', errors='replace').strip()
            sock.close()
            return banner[:80] if banner else None
        except Exception:
            return None

    def tcp_scan_port(self, port: int) -> Optional[dict]:
        """Scan a single TCP port. Returns result dict or None if closed."""
        if self.scan_cancelled:
            return None
        try:
            sock = socket.socket(self.addr_family, socket.SOCK_STREAM)
            sock.settimeout(self._timeout)
            result = sock.connect_ex((self.target_ip, port))
            sock.close()
            with self.lock:
                self.ports_scanned += 1
            if result == 0:
                # Port is open
                banner = self.grab_banner(port)
                info = TCP_SERVICES.get(port, (f"Port-{port}", "TCP", "UNKNOWN", "Unknown service"))
                return {
                    "port": port,
                    "protocol": "TCP",
                    "status": "open",
                    "service": info[0],
                    "risk": info[2],
                    "note": info[3],
                    "banner": banner
                }
        except Exception:
            with self.lock:
                self.ports_scanned += 1
        return None

    def udp_scan_port(self, port: int) -> Optional[dict]:
        """Scan a single UDP port. Returns result dict or None if closed."""
        if self.scan_cancelled:
            return None
        udp = UDPScanner(self.target_ip, self.addr_family, self._udp_timeout)
        status = udp.scan_port(port)
        with self.lock:
            self.ports_scanned += 1
        if status in ('open', 'open|filtered'):
            info = UDP_SERVICES.get(port, (f"Port-{port}", "UDP", "UNKNOWN", "Unknown UDP service"))
            return {
                "port": port,
                "protocol": "UDP",
                "status": status,
                "service": info[0],
                "risk": info[2],
                "note": info[3],
                "banner": None
            }
        return None

    def run_scan(self, tcp_ports: list, udp_ports: list, timeout: float, vuln_mode: bool = False) -> list:
        """Run TCP and/or UDP scans using thread pools. Returns list of open port dicts."""
        self._timeout = timeout
        self._udp_timeout = max(timeout, 1.0)
        self.results = []
        self.ports_scanned = 0
        self.total_ports = len(tcp_ports) + len(udp_ports)
        self.open_count = 0
        self.scan_cancelled = False
        self.start_time = time.time()

        tcp_open = []
        udp_open = []

        # Calculate thread counts
        cpu_count = os.cpu_count() or 2
        tcp_threads = min(200, cpu_count * 50)
        udp_threads = 50

        try:
            # TCP scan
            if tcp_ports:
                with concurrent.futures.ThreadPoolExecutor(max_workers=tcp_threads) as executor:
                    futures = {executor.submit(self.tcp_scan_port, p): p for p in tcp_ports}
                    for future in concurrent.futures.as_completed(futures):
                        if self.scan_cancelled:
                            executor.shutdown(wait=False, cancel_futures=True)
                            break
                        result = future.result()
                        if result:
                            with self.lock:
                                self.open_count += 1
                            tcp_open.append(result)
                        self._print_progress(len(tcp_ports), len(udp_ports))

            # UDP scan
            if udp_ports and not self.scan_cancelled:
                with concurrent.futures.ThreadPoolExecutor(max_workers=udp_threads) as executor:
                    futures = {executor.submit(self.udp_scan_port, p): p for p in udp_ports}
                    for future in concurrent.futures.as_completed(futures):
                        if self.scan_cancelled:
                            executor.shutdown(wait=False, cancel_futures=True)
                            break
                        result = future.result()
                        if result:
                            with self.lock:
                                self.open_count += 1
                            udp_open.append(result)
                        self._print_progress(len(tcp_ports), len(udp_ports))

        except KeyboardInterrupt:
            self.scan_cancelled = True

        # Combine and sort
        self.results = sorted(tcp_open, key=lambda x: x["port"]) + \
                       sorted(udp_open, key=lambda x: x["port"])

        # Add vuln hints if vuln mode
        if vuln_mode:
            for r in self.results:
                hint = VULN_HINTS.get(r["port"])
                if hint:
                    r["vuln_hint"] = hint

        return self.results

    def _print_progress(self, tcp_total: int, udp_total: int):
        """Print a live ASCII progress bar."""
        if self.total_ports == 0:
            return
        pct = min(self.ports_scanned / self.total_ports, 1.0)
        bar_len = 30
        filled = int(bar_len * pct)
        bar = "█" * filled + "░" * (bar_len - filled)
        elapsed = time.time() - self.start_time
        eta = (elapsed / pct - elapsed) if pct > 0 else 0
        tcp_done = min(self.ports_scanned, tcp_total)
        udp_done = max(0, self.ports_scanned - tcp_total)
        print(
            f"\r{C.CYAN}[{bar}]{C.RESET} {int(pct*100)}% | "
            f"TCP:{tcp_done}/{tcp_total} UDP:{udp_done}/{udp_total} | "
            f"{C.GREEN}Open:{self.open_count}{C.RESET} | ETA:{int(eta)}s  ",
            end="", flush=True
        )


# ─────────────────────────────────────────────
# REPORT MANAGER CLASS
# ─────────────────────────────────────────────
class ReportManager:
    """Handles report export (TXT/JSON) and scan history (last 5 sessions)."""

    def __init__(self):
        self.history = []          # list of scan session dicts
        self.reports_dir = "./reports"

    def add_to_history(self, session: dict):
        """Store a scan session. Keep only last 5."""
        self.history.append(session)
        if len(self.history) > 5:
            self.history.pop(0)

    def _ensure_reports_dir(self):
        """Create ./reports/ directory if it doesn't exist."""
        os.makedirs(self.reports_dir, exist_ok=True)

    def export_txt(self, session: dict) -> str:
        """Save scan results as a readable TXT report. Returns file path."""
        self._ensure_reports_dir()
        ts = session.get("timestamp", datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))
        target = re.sub(r'[^\w\.\-]', '_', session.get("target", "unknown"))
        filename = f"{self.reports_dir}/scan_{target}_{ts}.txt"
        lines = []
        lines.append("=" * 60)
        lines.append("  STRUGGLER PORT SCANNER v2.0 — SCAN REPORT")
        lines.append("=" * 60)
        lines.append(f"  Target    : {session.get('target')} [{session.get('family')}]")
        lines.append(f"  Protocol  : {session.get('protocol_mode')}")
        lines.append(f"  Scan Type : {session.get('scan_type')}")
        lines.append(f"  Duration  : {session.get('duration'):.2f}s")
        lines.append(f"  Timestamp : {ts}")
        lines.append("=" * 60)
        lines.append("")
        results = session.get("results", [])
        if not results:
            lines.append("  No open ports found.")
        else:
            lines.append(f"  {'PROTO':<6} {'PORT':<7} {'STATUS':<16} {'SERVICE':<16} {'RISK':<10} NOTE")
            lines.append("  " + "-" * 80)
            for r in results:
                lines.append(
                    f"  [{r['protocol']:<4}] {r['port']:<6} {r['status']:<16} "
                    f"{r['service']:<16} {r['risk']:<10} {r['note']}"
                )
                if r.get("banner"):
                    lines.append(f"    Banner : {r['banner']}")
                if r.get("vuln_hint"):
                    lines.append(f"    Hint   : {r['vuln_hint']}")
        lines.append("")
        lines.append("=" * 60)
        lines.append("  Author: Baqir Hassan | STRUGGLER v2.0")
        lines.append("=" * 60)
        with open(filename, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))
        return filename

    def export_json(self, session: dict) -> str:
        """Save scan results as structured JSON. Returns file path."""
        self._ensure_reports_dir()
        ts = session.get("timestamp", datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))
        target = re.sub(r'[^\w\.\-]', '_', session.get("target", "unknown"))
        filename = f"{self.reports_dir}/scan_{target}_{ts}.json"
        # Build clean JSON structure
        output = {
            "tool": "STRUGGLER Port Scanner v2.0",
            "author": "Baqir Hassan",
            "timestamp": ts,
            "target": session.get("target"),
            "resolved_ip": session.get("resolved_ip"),
            "address_family": session.get("family"),
            "protocol_mode": session.get("protocol_mode"),
            "scan_type": session.get("scan_type"),
            "duration_seconds": round(session.get("duration", 0), 2),
            "total_open": len(session.get("results", [])),
            "results": []
        }
        for r in session.get("results", []):
            output["results"].append({
                "port": r["port"],
                "protocol": r["protocol"],
                "status": r["status"],
                "service": r["service"],
                "risk": r["risk"],
                "note": r["note"],
                "banner": r.get("banner"),
                "vuln_hint": r.get("vuln_hint")
            })
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(output, f, indent=2, ensure_ascii=False)
        return filename


# ─────────────────────────────────────────────
# UI CLASS
# ─────────────────────────────────────────────
class UI:
    """All display and menu logic for STRUGGLER."""

    def __init__(self):
        self.scanner = StrugglerScanner()
        self.report_mgr = ReportManager()
        self.last_session = None

    # ── Banner ──────────────────────────────
    def print_banner(self):
        os.system("clear")
        banner = f"""
{C.GREEN}{C.BOLD}
   ██████ ████████ ██████  ██    ██  ██████  ██████  ██      ███████ ██████  
  ██         ██    ██   ██ ██    ██ ██       ██       ██      ██      ██   ██ 
  ███████    ██    ██████  ██    ██ ██   ███ ██   ███ ██      █████   ██████  
       ██    ██    ██   ██ ██    ██ ██    ██ ██    ██ ██      ██      ██   ██ 
  ██████     ██    ██   ██  ██████   ██████   ██████  ███████ ███████ ██   ██ 
{C.RESET}
{C.GRAY}  ─────────────────────────────────────────────────────────────────────────────
{C.GREEN}    Port Scanner v2.0 {C.GRAY}|{C.CYAN} Author: Baqir Hassan {C.GRAY}|{C.YELLOW} For authorized use only
{C.GRAY}  ─────────────────────────────────────────────────────────────────────────────{C.RESET}
"""
        print(banner)

    # ── Ethical Warning ──────────────────────
    def show_disclaimer(self) -> bool:
        """Show legal disclaimer. Return True if accepted."""
        print(f"""
{C.YELLOW}╔══════════════════════════════════════════════════════════════╗
║              ⚠  LEGAL DISCLAIMER — READ CAREFULLY  ⚠        ║
╠══════════════════════════════════════════════════════════════╣
║  STRUGGLER is designed for authorized penetration testing    ║
║  and educational purposes ONLY.                              ║
║                                                              ║
║  Scanning systems WITHOUT explicit written permission from   ║
║  the owner is ILLEGAL and may violate computer fraud laws.   ║
║                                                              ║
║  The author (Baqir Hassan) is NOT responsible for any        ║
║  misuse or damage caused by this tool.                       ║
║                                                              ║
║  By continuing, you confirm that you have FULL LEGAL         ║
║  authorization to scan the target system.                    ║
╚══════════════════════════════════════════════════════════════╝{C.RESET}
""")
        print(f"  {C.GREEN}[1]{C.RESET} I accept the terms and have legal authorization")
        print(f"  {C.RED}[0]{C.RESET} Exit")
        choice = input(f"\n  {C.CYAN}Your choice:{C.RESET} ").strip()
        return choice == "1"

    # ── Main Menu ────────────────────────────
    def main_menu(self):
        """Display main menu and route to actions."""
        while True:
            self.print_banner()
            print(f"""
{C.BOLD}  ┌─────────────────────────────┐
  │         MAIN MENU           │
  ├─────────────────────────────┤
  │  {C.GREEN}[1]{C.RESET}{C.BOLD} New Scan                 │
  │  {C.CYAN}[2]{C.RESET}{C.BOLD} View Last Report          │
  │  {C.YELLOW}[3]{C.RESET}{C.BOLD} Export Report             │
  │  {C.MAGENTA}[4]{C.RESET}{C.BOLD} Scan History              │
  │  {C.WHITE}[5]{C.RESET}{C.BOLD} About / Help              │
  │  {C.RED}[0]{C.RESET}{C.BOLD} Exit                      │
  └─────────────────────────────┘{C.RESET}
""")
            choice = input(f"  {C.CYAN}Select option:{C.RESET} ").strip()
            if choice == "1":
                self.new_scan_flow()
            elif choice == "2":
                self.view_last_report()
            elif choice == "3":
                self.export_menu()
            elif choice == "4":
                self.view_history()
            elif choice == "5":
                self.show_help()
            elif choice == "0":
                print(f"\n  {C.GREEN}Goodbye. Stay legal. — STRUGGLER v2.0{C.RESET}\n")
                sys.exit(0)
            else:
                print(f"\n  {C.RED}[!] Invalid option. Please choose from the menu.{C.RESET}")
                time.sleep(1.2)

    # ── New Scan Flow ─────────────────────────
    def new_scan_flow(self):
        """Full interactive new scan: target → protocol → type → timeout → scan."""
        os.system("clear")
        print(f"\n{C.BOLD}{C.GREEN}  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        print(f"   NEW SCAN — STRUGGLER v2.0")
        print(f"  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{C.RESET}\n")

        # Step 1: Get target
        target = input(f"  {C.CYAN}Enter target (IP, IPv6, or hostname):{C.RESET} ").strip()
        if not target:
            print(f"  {C.RED}[!] No target entered.{C.RESET}")
            input("\n  Press Enter to continue...")
            return

        # Validate & resolve
        print(f"\n  {C.GRAY}[*] Resolving target...{C.RESET}")
        if not self.scanner.resolve_target(target):
            print(f"  {C.RED}[!] Cannot resolve target: {target}{C.RESET}")
            input("\n  Press Enter to continue...")
            return

        ip_display = f"[{self.scanner.target_ip}]" if self.scanner.family_label == "IPv6" else self.scanner.target_ip
        print(f"  {C.GREEN}[✓] Target   : {target} → {ip_display} [{self.scanner.family_label} — AF_INET{'6' if self.scanner.family_label == 'IPv6' else ''}]{C.RESET}")

        # Ping check
        print(f"  {C.GRAY}[*] Checking reachability...{C.RESET}")
        alive = self.scanner.ping_check()
        if not alive:
            print(f"  {C.YELLOW}[!] Target may be unreachable or blocking probes.{C.RESET}")
            print(f"  {C.YELLOW}    [1] Continue anyway   [2] Cancel{C.RESET}")
            override = input(f"\n  {C.CYAN}Choice:{C.RESET} ").strip()
            if override != "1":
                return
        else:
            print(f"  {C.GREEN}[✓] Target is reachable.{C.RESET}")

        # Step 2: Protocol selection
        protocol_mode = self._select_protocol()
        if protocol_mode is None:
            return

        # Root check for UDP
        do_udp = protocol_mode in ("UDP", "TCP+UDP")
        if do_udp and os.geteuid() != 0:
            print(f"\n  {C.YELLOW}╔════════════════════════════════════════════╗")
            print(f"  ║ ⚠ UDP scanning requires root privileges.   ║")
            print(f"  ║ Run with: sudo python3 scanner.py           ║")
            print(f"  ╚════════════════════════════════════════════╝{C.RESET}")
            print(f"\n  {C.GREEN}[1]{C.RESET} Continue anyway (results may be incomplete)")
            print(f"  {C.RED}[2]{C.RESET} Exit")
            rc = input(f"\n  {C.CYAN}Choice:{C.RESET} ").strip()
            if rc != "1":
                return

        # Step 3: Scan type
        scan_type, tcp_ports, udp_ports, vuln_mode = self._select_scan_type(protocol_mode)
        if scan_type is None:
            return

        # Step 4: Timeout
        timeout = self._select_timeout()

        # Summary before scan
        print(f"\n{C.BOLD}{C.CYAN}  ┌────────────────────────────────────────┐")
        print(f"  │           SCAN CONFIGURATION           │")
        print(f"  ├────────────────────────────────────────┤")
        print(f"  │  Target   : {target:<27}│")
        print(f"  │  IP       : {ip_display:<27}│")
        print(f"  │  Protocol : {protocol_mode:<27}│")
        print(f"  │  Type     : {scan_type:<27}│")
        print(f"  │  TCP ports: {len(tcp_ports):<27}│")
        print(f"  │  UDP ports: {len(udp_ports):<27}│")
        print(f"  │  Timeout  : {timeout}s{'':<25}│")
        print(f"  └────────────────────────────────────────┘{C.RESET}\n")
        go = input(f"  {C.GREEN}[ENTER] Start scan   [0] Cancel:{C.RESET} ").strip()
        if go == "0":
            return

        # Run scan
        print(f"\n  {C.GRAY}[*] Scanning in progress...{C.RESET}\n")
        start = time.time()
        try:
            results = self.scanner.run_scan(tcp_ports, udp_ports, timeout, vuln_mode)
        except KeyboardInterrupt:
            self.scanner.scan_cancelled = True
            results = self.scanner.results
            print(f"\n\n  {C.YELLOW}[!] Scan interrupted by user. Showing partial results.{C.RESET}")

        duration = time.time() - start
        print("\n")  # newline after progress bar

        # Build session
        session = {
            "timestamp": datetime.datetime.now().strftime("%Y%m%d_%H%M%S"),
            "target": target,
            "resolved_ip": self.scanner.target_ip,
            "family": self.scanner.family_label,
            "protocol_mode": protocol_mode,
            "scan_type": scan_type,
            "duration": duration,
            "tcp_count": len(tcp_ports),
            "udp_count": len(udp_ports),
            "results": results
        }
        self.last_session = session
        self.report_mgr.add_to_history(session)

        # Display results
        self._display_results(session)
        input(f"\n  {C.GRAY}Press Enter to return to main menu...{C.RESET}")

    # ── Protocol Selection ───────────────────
    def _select_protocol(self) -> Optional[str]:
        while True:
            print(f"""
{C.BOLD}  ┌─────────────────────────────────────────┐
  │       SELECT PROTOCOL                   │
  ├─────────────────────────────────────────┤
  │  {C.CYAN}[1]{C.RESET}{C.BOLD} TCP only                             │
  │  {C.MAGENTA}[2]{C.RESET}{C.BOLD} UDP only                             │
  │  {C.GREEN}[3]{C.RESET}{C.BOLD} TCP + UDP (full coverage)             │
  │  {C.RED}[0]{C.RESET}{C.BOLD} Back                                 │
  └─────────────────────────────────────────┘{C.RESET}
{C.YELLOW}  Note: UDP scanning is slower and requires root.
  Results may include 'open|filtered' ports.{C.RESET}
""")
            choice = input(f"  {C.CYAN}Select protocol:{C.RESET} ").strip()
            if choice == "1": return "TCP"
            elif choice == "2": return "UDP"
            elif choice == "3": return "TCP+UDP"
            elif choice == "0": return None
            else:
                print(f"  {C.RED}[!] Invalid choice.{C.RESET}")

    # ── Scan Type Selection ──────────────────
    def _select_scan_type(self, protocol_mode: str):
        while True:
            print(f"""
{C.BOLD}  ┌──────────────────────────────────────────────┐
  │         SELECT SCAN TYPE                     │
  ├──────────────────────────────────────────────┤
  │  {C.GREEN}[1]{C.RESET}{C.BOLD} Quick Scan       — Top common ports (fast) │
  │  {C.CYAN}[2]{C.RESET}{C.BOLD} Full Scan        — Ports 1–1024             │
  │  {C.YELLOW}[3]{C.RESET}{C.BOLD} Deep Scan        — Ports 1–65535 (slow)    │
  │  {C.MAGENTA}[4]{C.RESET}{C.BOLD} Custom Range     — You pick start/end      │
  │  {C.RED}[5]{C.RESET}{C.BOLD} Vuln Hint Scan   — Open ports + hints      │
  │  {C.GRAY}[0]{C.RESET}{C.BOLD} Back                                       │
  └──────────────────────────────────────────────┘{C.RESET}
""")
            choice = input(f"  {C.CYAN}Select type:{C.RESET} ").strip()
            do_tcp = protocol_mode in ("TCP", "TCP+UDP")
            do_udp = protocol_mode in ("UDP", "TCP+UDP")
            vuln = False

            if choice == "1":
                tcp_ports = TOP_100_TCP if do_tcp else []
                udp_ports = TOP_20_UDP if do_udp else []
                return "Quick Scan", tcp_ports, udp_ports, False

            elif choice == "2":
                tcp_ports = list(range(1, 1025)) if do_tcp else []
                udp_ports = list(range(1, 1025)) if do_udp else []
                return "Full Scan (1-1024)", tcp_ports, udp_ports, False

            elif choice == "3":
                print(f"\n  {C.YELLOW}[!] Deep Scan will check 65535 ports. This may take a long time.{C.RESET}")
                confirm = input(f"  {C.CYAN}Confirm? [y/N]:{C.RESET} ").strip().lower()
                if confirm != 'y':
                    continue
                tcp_ports = list(range(1, 65536)) if do_tcp else []
                udp_ports = list(range(1, 65536)) if do_udp else []
                return "Deep Scan (1-65535)", tcp_ports, udp_ports, False

            elif choice == "4":
                try:
                    start_p = int(input(f"  {C.CYAN}Start port:{C.RESET} ").strip())
                    end_p   = int(input(f"  {C.CYAN}End port:{C.RESET} ").strip())
                    if not (1 <= start_p <= 65535 and 1 <= end_p <= 65535 and start_p <= end_p):
                        print(f"  {C.RED}[!] Invalid range. Ports must be 1-65535, start ≤ end.{C.RESET}")
                        continue
                    tcp_ports = list(range(start_p, end_p + 1)) if do_tcp else []
                    udp_ports = list(range(start_p, end_p + 1)) if do_udp else []
                    return f"Custom ({start_p}-{end_p})", tcp_ports, udp_ports, False
                except ValueError:
                    print(f"  {C.RED}[!] Please enter valid numbers.{C.RESET}")

            elif choice == "5":
                tcp_ports = TOP_100_TCP if do_tcp else []
                udp_ports = TOP_20_UDP if do_udp else []
                return "Vuln Hint Scan", tcp_ports, udp_ports, True

            elif choice == "0":
                return None, [], [], False
            else:
                print(f"  {C.RED}[!] Invalid choice.{C.RESET}")

    # ── Timeout Selection ────────────────────
    def _select_timeout(self) -> float:
        while True:
            print(f"""
{C.BOLD}  ┌─────────────────────────────────────┐
  │        SELECT SCAN SPEED            │
  ├─────────────────────────────────────┤
  │  {C.GREEN}[1]{C.RESET}{C.BOLD} Fast    — 0.3s timeout (LAN)     │
  │  {C.CYAN}[2]{C.RESET}{C.BOLD} Normal  — 0.7s timeout (default) │
  │  {C.YELLOW}[3]{C.RESET}{C.BOLD} Careful — 1.5s timeout (WAN/FW)  │
  └─────────────────────────────────────┘{C.RESET}
""")
            choice = input(f"  {C.CYAN}Select speed:{C.RESET} ").strip()
            if choice == "1": return 0.3
            elif choice == "2": return 0.7
            elif choice == "3": return 1.5
            else:
                print(f"  {C.RED}[!] Invalid choice. Defaulting to Normal (0.7s){C.RESET}")
                return 0.7

    # ── Display Results ──────────────────────
    def _display_results(self, session: dict):
        """Print the scan results table and summary box."""
        results = session.get("results", [])
        target = session.get("target")
        family = session.get("family")
        protocol_mode = session.get("protocol_mode")
        duration = session.get("duration", 0)
        tcp_count = session.get("tcp_count", 0)
        udp_count = session.get("udp_count", 0)

        print(f"\n{C.BOLD}{C.GREEN}  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        print(f"   SCAN RESULTS — {target} [{family}]")
        print(f"  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{C.RESET}\n")

        has_udp_filtered = False

        if not results:
            print(f"  {C.GRAY}[i] No open ports found.{C.RESET}\n")
        else:
            print(f"  {C.BOLD}{'PROTO':<8} {'PORT':<7} {'STATUS':<18} {'SERVICE':<16} {'RISK':<10} NOTE{C.RESET}")
            print(f"  {'─'*90}")
            for r in results:
                proto = r["protocol"]
                port = r["port"]
                status = r["status"]
                service = r["service"]
                risk = r["risk"]
                note = r["note"]

                # Protocol badge color
                proto_str = f"{C.CYAN}[TCP]{C.RESET}" if proto == "TCP" else f"{C.MAGENTA}[UDP]{C.RESET}"

                # Risk color
                if risk == "DANGER":
                    risk_str = f"{C.RED}DANGER{C.RESET}"
                elif risk == "CAUTION":
                    risk_str = f"{C.YELLOW}CAUTION{C.RESET}"
                elif risk == "SAFE":
                    risk_str = f"{C.GREEN}SAFE{C.RESET}"
                else:
                    risk_str = f"{C.GRAY}UNKNOWN{C.RESET}"

                # Status color
                if status == "open":
                    status_str = f"{C.GREEN}open{C.RESET}"
                else:
                    status_str = f"{C.YELLOW}open|filtered{C.RESET}"
                    has_udp_filtered = True

                # Port display (IPv6 bracket wrap)
                if family == "IPv6":
                    port_display = f"[...]:{port}"
                else:
                    port_display = str(port)

                print(f"  {proto_str:<8} {port_display:<7} {status_str:<18} {service:<16} {risk_str:<10} {C.GRAY}{note}{C.RESET}")

                if r.get("banner"):
                    print(f"  {C.GRAY}         Banner: {r['banner']}{C.RESET}")
                if r.get("vuln_hint"):
                    print(f"  {C.RED}         ⚡ Hint: {r['vuln_hint']}{C.RESET}")

        if has_udp_filtered:
            print(f"\n  {C.GRAY}* open|filtered = no response received; port may be firewalled or truly open.{C.RESET}")

        # Count by risk
        danger_count = sum(1 for r in results if r["risk"] == "DANGER")
        caution_count = sum(1 for r in results if r["risk"] == "CAUTION")
        open_filtered = sum(1 for r in results if r["status"] == "open|filtered")
        tcp_open = sum(1 for r in results if r["protocol"] == "TCP" and r["status"] == "open")
        udp_open = sum(1 for r in results if r["protocol"] == "UDP")

        # Risk bar
        risk_bar = f"{C.RED}{'█' * danger_count}{C.YELLOW}{'█' * caution_count}{C.RESET}"

        # Summary box
        ip_display = f"[{self.scanner.target_ip}]" if family == "IPv6" else self.scanner.target_ip
        cancelled = " [PARTIAL]" if self.scanner.scan_cancelled else ""
        print(f"""
{C.BOLD}{C.GREEN}  ┌──────────────────────────────────────────────┐
  │       SCAN COMPLETE — STRUGGLER v2.0{cancelled:<9}│
  ├──────────────────────────────────────────────┤{C.RESET}
{C.BOLD}  │  Target   : {target:<33}│
  │  IP       : {ip_display:<33}│
  │  Protocol : {protocol_mode:<33}│
  │  Duration : {duration:.2f}s{'':<30}│
  │  TCP scan : {tcp_count} ports │ Open: {tcp_open:<19}│
  │  UDP scan : {udp_count} ports │ Open/Flt: {udp_open:<14}│
  │  Open|Filtered (UDP): {open_filtered:<23}│
  │  Risk     : {risk_bar} {danger_count} DANGER  {caution_count} CAUTION{' '*(13 - len(str(danger_count)) - len(str(caution_count)))}│
{C.GREEN}  └──────────────────────────────────────────────┘{C.RESET}
""")

    # ── View Last Report ─────────────────────
    def view_last_report(self):
        if not self.last_session:
            print(f"\n  {C.YELLOW}[!] No scan has been run in this session.{C.RESET}")
            input("\n  Press Enter to continue...")
            return
        os.system("clear")
        self._display_results(self.last_session)
        input(f"\n  {C.GRAY}Press Enter to return...{C.RESET}")

    # ── Export Menu ──────────────────────────
    def export_menu(self):
        if not self.last_session:
            print(f"\n  {C.YELLOW}[!] No scan results to export. Run a scan first.{C.RESET}")
            input("\n  Press Enter to continue...")
            return
        while True:
            print(f"""
{C.BOLD}  ┌────────────────────────────────┐
  │         EXPORT REPORT          │
  ├────────────────────────────────┤
  │  {C.GREEN}[1]{C.RESET}{C.BOLD} Save as TXT              │
  │  {C.CYAN}[2]{C.RESET}{C.BOLD} Save as JSON             │
  │  {C.RED}[3]{C.RESET}{C.BOLD} Back                     │
  └────────────────────────────────┘{C.RESET}
""")
            choice = input(f"  {C.CYAN}Select:{C.RESET} ").strip()
            if choice == "1":
                path = self.report_mgr.export_txt(self.last_session)
                print(f"\n  {C.GREEN}[✓] TXT report saved to: {path}{C.RESET}")
                input("\n  Press Enter to continue...")
            elif choice == "2":
                path = self.report_mgr.export_json(self.last_session)
                print(f"\n  {C.GREEN}[✓] JSON report saved to: {path}{C.RESET}")
                input("\n  Press Enter to continue...")
            elif choice == "3":
                return
            else:
                print(f"  {C.RED}[!] Invalid choice.{C.RESET}")

    # ── Scan History ─────────────────────────
    def view_history(self):
        history = self.report_mgr.history
        if not history:
            print(f"\n  {C.YELLOW}[!] No scan history in this session.{C.RESET}")
            input("\n  Press Enter to continue...")
            return
        while True:
            os.system("clear")
            print(f"\n{C.BOLD}{C.GREEN}  ━━━━ SCAN HISTORY (Last {len(history)}) ━━━━{C.RESET}\n")
            for i, s in enumerate(history, 1):
                print(f"  {C.CYAN}[{i}]{C.RESET} {s['timestamp']} | {s['target']} | {s['protocol_mode']} | {len(s['results'])} open")
            print(f"  {C.RED}[0]{C.RESET} Back")
            choice = input(f"\n  {C.CYAN}View session #:{C.RESET} ").strip()
            if choice == "0":
                return
            try:
                idx = int(choice) - 1
                if 0 <= idx < len(history):
                    os.system("clear")
                    self._display_results(history[idx])
                    input(f"\n  {C.GRAY}Press Enter to go back...{C.RESET}")
                else:
                    print(f"  {C.RED}[!] Invalid number.{C.RESET}")
            except ValueError:
                print(f"  {C.RED}[!] Enter a valid number.{C.RESET}")

    # ── Help / About ─────────────────────────
    def show_help(self):
        os.system("clear")
        print(f"""
{C.BOLD}{C.GREEN}  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
   STRUGGLER PORT SCANNER v2.0 — HELP & ABOUT
  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{C.RESET}

{C.BOLD}  USAGE:{C.RESET}
    python3 scanner.py              — Normal mode
    sudo python3 scanner.py         — Required for UDP scanning

{C.BOLD}  SCAN TYPES:{C.RESET}
    Quick     — Top 100 TCP / Top 20 UDP common ports
    Full      — Ports 1–1024 (standard service range)
    Deep      — Ports 1–65535 (comprehensive, slow)
    Custom    — You define start and end port numbers
    Vuln Hint — Quick scan + exploitation hints per port

{C.BOLD}  PROTOCOLS:{C.RESET}
    TCP       — Uses socket.SOCK_STREAM (reliable connect)
    UDP       — Uses socket.SOCK_DGRAM (requires root/sudo)
    TCP+UDP   — Both protocols combined

{C.BOLD}  RISK LEVELS:{C.RESET}
    {C.RED}DANGER{C.RESET}    — High risk ports (e.g., Telnet, SMB, RDP)
    {C.YELLOW}CAUTION{C.RESET}   — Medium risk (e.g., HTTP, MySQL)
    {C.GREEN}SAFE{C.RESET}      — Low risk (e.g., HTTPS, SSH)
    {C.GRAY}UNKNOWN{C.RESET}   — Port not in service database

{C.BOLD}  IPv6 SUPPORT:{C.RESET}
    Auto-detected. Targets with ':' use AF_INET6.
    IPv6 ports shown as: [2001:db8::1]:80

{C.BOLD}  EXPORTS:{C.RESET}
    Reports saved to ./reports/ as .txt or .json
    JSON includes protocol field per port result

{C.BOLD}  AUTHOR:{C.RESET}   Baqir Hassan
{C.BOLD}  VERSION:{C.RESET}  STRUGGLER v2.0
{C.BOLD}  TARGET:{C.RESET}   Kali Linux 2023+ / Python 3.8+
{C.BOLD}  LICENSE:{C.RESET}  For educational and authorized testing only
""")
        input(f"  {C.GRAY}Press Enter to return...{C.RESET}")


# ─────────────────────────────────────────────
# MAIN ENTRY POINT
# ─────────────────────────────────────────────
def main():
    """Launch STRUGGLER Port Scanner."""
    ui = UI()
    ui.print_banner()

    # First-run disclaimer
    if not ui.show_disclaimer():
        print(f"\n  {C.YELLOW}[!] You must accept the terms to use STRUGGLER. Exiting.{C.RESET}\n")
        sys.exit(0)

    # Enter main menu loop
    try:
        ui.main_menu()
    except KeyboardInterrupt:
        print(f"\n\n  {C.YELLOW}[!] Interrupted. Exiting STRUGGLER.{C.RESET}\n")
        sys.exit(0)


if __name__ == "__main__":
    main()


"""
USAGE DOCUMENTATION
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
STRUGGLER Port Scanner v2.0 is a fully interactive, menu-driven
port scanning tool designed for Kali Linux penetration testers and
cybersecurity students. Launch it with 'python3 scanner.py' (or
'sudo python3 scanner.py' for UDP scanning). No command-line flags
are required — all options are selected via numbered menus. The tool
supports TCP and UDP scanning, auto-detects IPv4/IPv6 targets, grabs
banners from open TCP ports, classifies each open port by risk level
(DANGER / CAUTION / SAFE), optionally shows exploitation hints, and
exports results as TXT or JSON reports to the ./reports/ directory.
Scan history for the last 5 sessions is kept in memory for review.
Use this tool ONLY on systems you are legally authorized to scan.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""
