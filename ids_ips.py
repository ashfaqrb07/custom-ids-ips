#!/usr/bin/env python3
"""
Custom IDS/IPS — main entry point.

Runs three detection engines concurrently:
  1. Packet-based port scan detector   (Scapy sniffing)
  2. Packet-based SYN flood detector   (Scapy sniffing, same sniffer)
  3. Log-based SSH brute-force detector (auth.log tailing)

Usage:
    sudo python3 ids_ips.py

Root privileges are required for raw packet sniffing (Scapy) and for
the IPS component to install iptables DROP rules.
"""

import os
import sys
import threading

import config
from detectors_packet import start_packet_sniffer
from detectors_logs import start_log_monitor


def check_root():
    if os.geteuid() != 0:
        print("[!] This script needs root privileges for packet sniffing and iptables.")
        print("    Re-run with: sudo python3 ids_ips.py")
        sys.exit(1)


def main():
    check_root()
    os.makedirs("logs", exist_ok=True)

    print("=" * 60)
    print(" Custom IDS/IPS — Real-Time Alerting System")
    print("=" * 60)
    print(f" Interface        : {config.INTERFACE}")
    print(f" Prevention (IPS) : {'ENABLED' if config.ENABLE_PREVENTION else 'disabled'}")
    print(f" Telegram alerts  : {'ENABLED' if config.TELEGRAM_ENABLED else 'disabled'}")
    print("=" * 60)

    threads = [
        threading.Thread(target=start_packet_sniffer, daemon=True, name="packet-sniffer"),
        threading.Thread(target=start_log_monitor, daemon=True, name="ssh-log-monitor"),
    ]

    for t in threads:
        t.start()

    print("[*] All detectors running. Press Ctrl+C to stop.\n")

    try:
        while True:
            for t in threads:
                t.join(timeout=1)
    except KeyboardInterrupt:
        print("\n[*] Shutting down IDS/IPS.")
        sys.exit(0)


if __name__ == "__main__":
    main()
