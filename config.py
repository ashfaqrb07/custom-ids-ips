"""
Configuration for the Custom IDS/IPS.
Edit the values below before running the system.
"""

# ---------------------------------------------------------------------------
# Network interface to monitor (check with `ip a`, e.g. "eth0", "wlan0")
# ---------------------------------------------------------------------------
INTERFACE = "eth0"

# ---------------------------------------------------------------------------
# Telegram alerting (create a bot via @BotFather, then message it once
# and use https://api.telegram.org/bot<token>/getUpdates to find your chat_id)
# ---------------------------------------------------------------------------
TELEGRAM_BOT_TOKEN = "PUT_YOUR_BOT_TOKEN_HERE"
TELEGRAM_CHAT_ID = "PUT_YOUR_CHAT_ID_HERE"
TELEGRAM_ENABLED = True

# ---------------------------------------------------------------------------
# Detection thresholds
# ---------------------------------------------------------------------------

# Port scan detection: an IP hitting >= PORT_SCAN_PORT_THRESHOLD distinct
# destination ports within PORT_SCAN_WINDOW seconds is flagged.
PORT_SCAN_PORT_THRESHOLD = 15
PORT_SCAN_WINDOW = 10  # seconds

# SYN flood / DoS detection: an IP sending >= SYN_FLOOD_PACKET_THRESHOLD
# SYN packets within SYN_FLOOD_WINDOW seconds is flagged.
SYN_FLOOD_PACKET_THRESHOLD = 100
SYN_FLOOD_WINDOW = 5  # seconds

# SSH brute-force detection: an IP with >= BRUTE_FORCE_ATTEMPT_THRESHOLD
# failed logins within BRUTE_FORCE_WINDOW seconds is flagged.
BRUTE_FORCE_ATTEMPT_THRESHOLD = 5
BRUTE_FORCE_WINDOW = 30  # seconds
AUTH_LOG_PATH = "/var/log/auth.log"  # Debian/Ubuntu/Mint default

# ---------------------------------------------------------------------------
# Prevention (IPS). If enabled, offending IPs are automatically dropped
# via iptables. Requires running the main script with sudo/root.
# ---------------------------------------------------------------------------
ENABLE_PREVENTION = True
BLOCK_DURATION_SECONDS = 300  # auto-unblock after 5 minutes (0 = permanent)

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
ALERT_LOG_JSON = "logs/alerts.json"   # consumed by the web dashboard
ALERT_LOG_TEXT = "logs/alerts.log"
