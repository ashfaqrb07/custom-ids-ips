"""
Packet-based detectors, built on Scapy:
  1. Port scan detection (many distinct destination ports from one source
     within a short window — classic Nmap-style signature).
  2. SYN flood / DoS detection (abnormally high rate of SYN packets from
     one source within a short window — anomaly-based).

Both detectors maintain a sliding window per source IP using deques of
timestamps, which is O(1) amortized and memory-bounded.
"""

import time
from collections import defaultdict, deque

from scapy.all import sniff, TCP, IP

import config
import alerting
import prevention

# source_ip -> deque[(timestamp, dst_port)]
_port_activity = defaultdict(deque)
# source_ip -> deque[timestamp]  (SYN packets only)
_syn_activity = defaultdict(deque)

_already_alerted_scan = {}
_already_alerted_flood = {}

_ALERT_COOLDOWN = 30  # seconds before re-alerting on the same IP/attack


def _cooldown_ok(tracker: dict, ip: str) -> bool:
    now = time.time()
    last = tracker.get(ip, 0)
    if now - last >= _ALERT_COOLDOWN:
        tracker[ip] = now
        return True
    return False


def _prune(dq: deque, window: float, now: float):
    while dq and now - dq[0][0] > window:
        dq.popleft()


def _prune_simple(dq: deque, window: float, now: float):
    while dq and now - dq[0] > window:
        dq.popleft()


def _handle_packet(pkt):
    if not pkt.haslayer(TCP) or not pkt.haslayer(IP):
        return

    src_ip = pkt[IP].src
    dst_port = pkt[TCP].dport
    flags = pkt[TCP].flags
    now = time.time()

    # --- SYN flood / DoS detection -----------------------------------
    if flags == "S":  # pure SYN, no ACK
        dq = _syn_activity[src_ip]
        dq.append(now)
        _prune_simple(dq, config.SYN_FLOOD_WINDOW, now)

        if len(dq) >= config.SYN_FLOOD_PACKET_THRESHOLD and _cooldown_ok(_already_alerted_flood, src_ip):
            action = "logged"
            if config.ENABLE_PREVENTION:
                action = prevention.block_ip(src_ip)
            alerting.raise_alert(
                attack_type="SYN Flood / DoS",
                source_ip=src_ip,
                details=f"{len(dq)} SYN packets within {config.SYN_FLOOD_WINDOW}s",
                action_taken=action,
            )

    # --- Port scan detection ------------------------------------------
    dq2 = _port_activity[src_ip]
    dq2.append((now, dst_port))
    _prune(dq2, config.PORT_SCAN_WINDOW, now)

    distinct_ports = {p for _, p in dq2}
    if len(distinct_ports) >= config.PORT_SCAN_PORT_THRESHOLD and _cooldown_ok(_already_alerted_scan, src_ip):
        action = "logged"
        if config.ENABLE_PREVENTION:
            action = prevention.block_ip(src_ip)
        alerting.raise_alert(
            attack_type="Port Scan",
            source_ip=src_ip,
            details=f"{len(distinct_ports)} distinct ports probed within {config.PORT_SCAN_WINDOW}s",
            action_taken=action,
        )


def start_packet_sniffer():
    print(f"[*] Starting packet sniffer on interface: {config.INTERFACE}")
    sniff(iface=config.INTERFACE, filter="tcp", prn=_handle_packet, store=False)
