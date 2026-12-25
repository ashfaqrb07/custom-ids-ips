#!/usr/bin/env python3
"""
Bonus: simple web dashboard for alert visualization.
Reads logs/alerts.json (written by alerting.py) and auto-refreshes.

Run separately from the IDS/IPS engine:
    python3 dashboard/dashboard.py
Then open http://localhost:5000 in a browser.
"""

import json
import os
import sys

from flask import Flask, jsonify, render_template_string

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config

app = Flask(__name__)

PAGE = """
<!DOCTYPE html>
<html>
<head>
  <title>IDS/IPS Dashboard</title>
  <meta http-equiv="refresh" content="5">
  <style>
    body { font-family: Arial, sans-serif; background: #0f1117; color: #e6e6e6; margin: 2rem; }
    h1 { color: #ff5c5c; }
    table { width: 100%; border-collapse: collapse; margin-top: 1rem; }
    th, td { padding: 0.6rem; border-bottom: 1px solid #333; text-align: left; }
    th { background: #1a1d27; }
    tr:hover { background: #1a1d27; }
    .scan { color: #ffb84d; }
    .flood { color: #ff5c5c; }
    .brute { color: #5cd6ff; }
    .empty { color: #888; margin-top: 2rem; }
  </style>
</head>
<body>
  <h1>🛡 Custom IDS/IPS — Live Alert Dashboard</h1>
  <p>Auto-refreshes every 5 seconds. Total alerts: {{ alerts|length }}</p>
  {% if alerts %}
  <table>
    <tr><th>Time</th><th>Attack Type</th><th>Source IP</th><th>Details</th><th>Action Taken</th></tr>
    {% for a in alerts|reverse %}
    <tr>
      <td>{{ a.timestamp }}</td>
      <td>{{ a.attack_type }}</td>
      <td>{{ a.source_ip }}</td>
      <td>{{ a.details }}</td>
      <td>{{ a.action_taken }}</td>
    </tr>
    {% endfor %}
  </table>
  {% else %}
  <p class="empty">No alerts yet. Waiting for detections...</p>
  {% endif %}
</body>
</html>
"""


def load_alerts():
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), config.ALERT_LOG_JSON)
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r") as f:
            return json.load(f)
    except json.JSONDecodeError:
        return []


@app.route("/")
def index():
    return render_template_string(PAGE, alerts=load_alerts())


@app.route("/api/alerts")
def api_alerts():
    return jsonify(load_alerts())


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
