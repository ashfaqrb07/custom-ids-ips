"""
Log-based detector: SSH brute-force detection via /var/log/auth.log
tailing + regex, with per-IP sliding-window counting.
This demonstrates the "log monitoring and correlation" technique
required by the assignment, separate from the packet-based detectors.
"""

import re
import time
from collections import defaultdict, deque

import config
import alerting
import prevention

FAILED_LOGIN_RE = re.compile(
    r"Failed password for (?:invalid user )?\S+ from (?P<ip>[\d\.]+) port \d+ ssh2"
)

# source_ip -> deque[timestamp]
_failed_attempts = defaultdict(deque)
_already_alerted = {}
_ALERT_COOLDOWN = 30


def _cooldown_ok(ip: str) -> bool:
    now = time.time()
    last = _already_alerted.get(ip, 0)
    if now - last >= _ALERT_COOLDOWN:
        _already_alerted[ip] = now
        return True
    return False


def _prune(dq: deque, window: float, now: float):
    while dq and now - dq[0] > window:
        dq.popleft()


def _tail_file(path: str):
    """Generator that yields new lines appended to `path`, like `tail -f`."""
    with open(path, "r") as f:
        f.seek(0, 2)  # jump to end of file
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            yield line


def start_log_monitor():
    print(f"[*] Starting SSH brute-force log monitor on: {config.AUTH_LOG_PATH}")
    try:
        for line in _tail_file(config.AUTH_LOG_PATH):
            match = FAILED_LOGIN_RE.search(line)
            if not match:
                continue

            ip = match.group("ip")
            now = time.time()
            dq = _failed_attempts[ip]
            dq.append(now)
            _prune(dq, config.BRUTE_FORCE_WINDOW, now)

            if len(dq) >= config.BRUTE_FORCE_ATTEMPT_THRESHOLD and _cooldown_ok(ip):
                action = "logged"
                if config.ENABLE_PREVENTION:
                    action = prevention.block_ip(ip)
                alerting.raise_alert(
                    attack_type="SSH Brute Force",
                    source_ip=ip,
                    details=f"{len(dq)} failed login attempts within {config.BRUTE_FORCE_WINDOW}s",
                    action_taken=action,
                )
    except FileNotFoundError:
        print(f"[!] Could not open {config.AUTH_LOG_PATH}. "
              f"On some systems SSH logs live in /var/log/secure — update config.py.")
