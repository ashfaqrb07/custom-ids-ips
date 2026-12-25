# Custom IDS/IPS with Real-Time Alerting

A working Intrusion Detection & Prevention System built for Linux Mint that detects
three attack types and sends real-time alerts to Telegram, with an optional live
web dashboard.

## What it detects

| # | Attack Type       | Technique                              | Source            |
|---|-------------------|-----------------------------------------|--------------------|
| 1 | Port Scan         | Signature-based (many ports, short time) | Live packet capture (Scapy) |
| 2 | SYN Flood / DoS   | Anomaly-based (SYN packet rate)          | Live packet capture (Scapy) |
| 3 | SSH Brute Force   | Log monitoring & correlation             | `/var/log/auth.log` |

**Prevention (IPS):** when an attack is confirmed, the offending IP is automatically
blocked with an `iptables DROP` rule for a configurable duration (default 5 minutes).

**Alerting:** every detection is pushed to Telegram in real time, and logged to
`logs/alerts.json` / `logs/alerts.log`.

**OS choice:** Linux (Debian-based / Linux Mint) was chosen because it gives native
access to `iptables` for prevention and a standard `/var/log/auth.log` for SSH
brute-force correlation, both of which are central to this design.

---

## 1. Install dependencies (Linux Mint)

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv nmap hydra hping3

cd custom-ids-ips
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## 2. Set up the Telegram bot (for real-time alerts)

1. In Telegram, message **@BotFather** → `/newbot` → follow the prompts. You'll get a
   **bot token** like `123456789:AAExampleTokenString`.
2. Send any message to your new bot (so it can message you back).
3. Visit this URL in your browser (replace `<TOKEN>`):
   `https://api.telegram.org/bot<TOKEN>/getUpdates`
4. Find `"chat":{"id":XXXXXXXXX` in the JSON response — that number is your **chat ID**.
5. Open `config.py` and paste both values in:
   ```python
   TELEGRAM_BOT_TOKEN = "123456789:AAExampleTokenString"
   TELEGRAM_CHAT_ID = "XXXXXXXXX"
   ```

## 3. Configure the network interface

Find your interface name:
```bash
ip a
```
Then set it in `config.py`:
```python
INTERFACE = "eth0"   # or "wlan0", "enp0s3", etc.
```

## 4. Run the IDS/IPS

Root privileges are required (raw packet sniffing + iptables):

```bash
sudo venv/bin/python3 ids_ips.py
```

You should see:
```
============================================================
 Custom IDS/IPS — Real-Time Alerting System
============================================================
 Interface        : eth0
 Prevention (IPS) : ENABLED
 Telegram alerts  : ENABLED
============================================================
[*] All detectors running. Press Ctrl+C to stop.
```

Leave this running in one terminal for the whole demo.

## 5. (Optional/Bonus) Run the web dashboard

In a second terminal:
```bash
source venv/bin/activate
python3 dashboard/dashboard.py
```
Open **http://localhost:5000** — it lists every alert live, auto-refreshing every 5s.

## 6. Demo: trigger each attack

Best done from a **second machine or VM you control** on the same network
(e.g. two VMs in VirtualBox/VMware on a host-only network). Never scan or attack
systems you don't own or have explicit permission to test.

```bash
cd test
chmod +x simulate_attacks.sh

# Port scan demo
./simulate_attacks.sh <target_ip> portscan

# SSH brute-force demo (target must have SSH running: sudo systemctl start ssh)
./simulate_attacks.sh <target_ip> bruteforce

# SYN flood demo
./simulate_attacks.sh <target_ip> synflood
```

Within seconds you should see console output, a Telegram message, a new row in the
dashboard, and (if prevention is enabled) the attacking IP dropped from `iptables`.

Verify a block manually:
```bash
sudo iptables -L INPUT -n --line-numbers
```

## Project structure

```
custom-ids-ips/
├── ids_ips.py           # main entry point — starts all detectors
├── config.py            # all thresholds, Telegram, iptables settings
├── alerting.py          # Telegram + JSON/text alert logging
├── prevention.py        # iptables auto-block/unblock logic
├── detectors_packet.py  # port scan + SYN flood detection (Scapy)
├── detectors_logs.py    # SSH brute-force detection (auth.log tailing)
├── dashboard/
│   └── dashboard.py     # bonus Flask web dashboard
├── test/
│   └── simulate_attacks.sh  # nmap / hydra / hping3 demo triggers
├── logs/                # alerts.json + alerts.log (created at runtime)
└── requirements.txt
```

## Tuning detection thresholds

All thresholds live in `config.py`:

- `PORT_SCAN_PORT_THRESHOLD` / `PORT_SCAN_WINDOW` — how many distinct ports in
  how many seconds counts as a scan.
- `SYN_FLOOD_PACKET_THRESHOLD` / `SYN_FLOOD_WINDOW` — SYN packet rate for DoS.
- `BRUTE_FORCE_ATTEMPT_THRESHOLD` / `BRUTE_FORCE_WINDOW` — failed SSH logins.

Lower the thresholds for a faster demo; raise them in a real environment to reduce
false positives.

## Credits

Group project for the Internet and Network Security course (SKJ3113), Universiti Sains Islam Malaysia (2025/26, Semester 2), by Ashfaq Rahman Bhuiyan, Bakhodir Yokubov and Mohammed G. A. Halayqa.

## Responsible use

`test/simulate_attacks.sh` is only for demonstrating the detector on machines you own or have permission to test. Keep your real Telegram bot token out of git: don't commit `config.py` after adding it.
