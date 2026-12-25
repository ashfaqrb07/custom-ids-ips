"""
Alerting module: pushes real-time notifications to Telegram and
persists every alert to a local JSON log (used by the bonus web dashboard)
and a human-readable text log.
"""

import json
import os
import threading
import time
from datetime import datetime

import requests

import config

_lock = threading.Lock()


def _ensure_log_dir():
    os.makedirs(os.path.dirname(config.ALERT_LOG_JSON), exist_ok=True)


def _append_json_log(alert: dict):
    _ensure_log_dir()
    with _lock:
        data = []
        if os.path.exists(config.ALERT_LOG_JSON):
            try:
                with open(config.ALERT_LOG_JSON, "r") as f:
                    data = json.load(f)
            except (json.JSONDecodeError, FileNotFoundError):
                data = []
        data.append(alert)
        # keep the last 500 alerts so the file doesn't grow unbounded
        data = data[-500:]
        with open(config.ALERT_LOG_JSON, "w") as f:
            json.dump(data, f, indent=2)


def _append_text_log(line: str):
    _ensure_log_dir()
    with open(config.ALERT_LOG_TEXT, "a") as f:
        f.write(line + "\n")


def send_telegram(message: str):
    if not config.TELEGRAM_ENABLED:
        return
    if "PUT_YOUR" in config.TELEGRAM_BOT_TOKEN or "PUT_YOUR" in config.TELEGRAM_CHAT_ID:
        print("[!] Telegram not configured yet — skipping send. Edit config.py.")
        return
    url = f"https://api.telegram.org/bot{config.TELEGRAM_BOT_TOKEN}/sendMessage"
    try:
        requests.post(url, data={"chat_id": config.TELEGRAM_CHAT_ID, "text": message}, timeout=5)
    except requests.RequestException as e:
        print(f"[!] Failed to send Telegram alert: {e}")


def raise_alert(attack_type: str, source_ip: str, details: str, action_taken: str = "logged"):
    """Central entry point every detector calls when it flags something."""
    timestamp = datetime.now().isoformat(timespec="seconds")
    alert = {
        "timestamp": timestamp,
        "attack_type": attack_type,
        "source_ip": source_ip,
        "details": details,
        "action_taken": action_taken,
    }

    message = (
        f"🚨 IDS/IPS ALERT 🚨\n"
        f"Time: {timestamp}\n"
        f"Attack type: {attack_type}\n"
        f"Source IP: {source_ip}\n"
        f"Details: {details}\n"
        f"Action taken: {action_taken}"
    )

    print(f"[ALERT] {timestamp} | {attack_type} | {source_ip} | {details} | {action_taken}")
    _append_text_log(f"{timestamp} | {attack_type} | {source_ip} | {details} | {action_taken}")
    _append_json_log(alert)
    send_telegram(message)
