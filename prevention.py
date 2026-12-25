"""
Prevention (IPS) module: blocks offending IPs using iptables and
automatically unblocks them after BLOCK_DURATION_SECONDS.
Requires the main process to run as root.
"""

import subprocess
import threading
import time

import config

_blocked_ips = set()
_blocked_lock = threading.Lock()


def _is_root() -> bool:
    return subprocess.run(["id", "-u"], capture_output=True, text=True).stdout.strip() == "0"


def block_ip(ip: str) -> str:
    """Adds an iptables DROP rule for the given IP. Returns a status string."""
    if not config.ENABLE_PREVENTION:
        return "prevention disabled"

    with _blocked_lock:
        if ip in _blocked_ips:
            return "already blocked"
        _blocked_ips.add(ip)

    if not _is_root():
        return "block skipped (script not run as root)"

    try:
        subprocess.run(
            ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"],
            check=True, capture_output=True,
        )
    except subprocess.CalledProcessError as e:
        return f"block failed: {e.stderr.decode().strip()}"

    if config.BLOCK_DURATION_SECONDS > 0:
        t = threading.Thread(target=_schedule_unblock, args=(ip,), daemon=True)
        t.start()

    return f"blocked via iptables (auto-unblock in {config.BLOCK_DURATION_SECONDS}s)" \
        if config.BLOCK_DURATION_SECONDS > 0 else "blocked via iptables (permanent)"


def _schedule_unblock(ip: str):
    time.sleep(config.BLOCK_DURATION_SECONDS)
    unblock_ip(ip)


def unblock_ip(ip: str):
    with _blocked_lock:
        if ip not in _blocked_ips:
            return
        _blocked_ips.discard(ip)

    if not _is_root():
        return

    subprocess.run(
        ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
        capture_output=True,
    )
