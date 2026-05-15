from __future__ import annotations

import os
import sys
from pathlib import Path

from flask import Flask, render_template_string

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from database import USBEventStore
from detector import load_config


TEMPLATE = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>USB Canary Dashboard</title>
  <style>
    body{font-family:Arial,sans-serif;margin:24px;background:#0f172a;color:#e2e8f0;}
    table{width:100%;border-collapse:collapse;margin:16px 0 32px;}
    th,td{border:1px solid #334155;padding:8px;vertical-align:top;}
    th{background:#1e293b;text-align:left;}
    .card{background:#111827;padding:16px;border:1px solid #334155;border-radius:12px;margin-bottom:16px;}
    .muted{color:#94a3b8;}
  </style>
</head>
<body>
  <h1>USB Canary</h1>
  <div class="card">
    <div class="muted">Recent events and registered devices from the local SQLite store.</div>
  </div>
  <h2>Devices</h2>
  <table>
    <tr><th>Fingerprint</th><th>Manufacturer</th><th>Product</th><th>Class</th><th>Trusted</th></tr>
    {% for dev in devices %}
    <tr>
      <td>{{ dev.fingerprint }}</td>
      <td>{{ dev.manufacturer }}</td>
      <td>{{ dev.product_name }}</td>
      <td>{{ dev.device_class }}</td>
      <td>{{ "yes" if dev.trusted else "no" }}</td>
    </tr>
    {% endfor %}
  </table>
  <h2>Events</h2>
  <table>
    <tr><th>Timestamp</th><th>Type</th><th>Severity</th><th>Title</th><th>Details</th></tr>
    {% for row in events %}
    <tr>
      <td>{{ row.ts }}</td>
      <td>{{ row.event_type }}</td>
      <td>{{ row.severity }}</td>
      <td>{{ row.title }}</td>
      <td>{{ row.details }}</td>
    </tr>
    {% endfor %}
  </table>
</body>
</html>
"""


def create_app() -> Flask:
    config = load_config(str(ROOT / "config.yaml"))
    store = USBEventStore(config["paths"]["database"])
    app = Flask(__name__)

    @app.route("/")
    def index() -> str:
        devices = store.devices()
        events = store.recent_events(limit=100)
        return render_template_string(TEMPLATE, devices=devices, events=events)

    return app


if __name__ == "__main__":
    app = create_app()
    app.run(host="127.0.0.1", port=5000, debug=True)

