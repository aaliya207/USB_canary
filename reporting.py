from __future__ import annotations

import html
from pathlib import Path
from typing import Any, Dict, Iterable, List

from database import USBEventStore
from utils import ensure_parent, utc_now_iso


class Reporter:
    def __init__(self, store: USBEventStore, reports_dir: str) -> None:
        self.store = store
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def generate_html(self, filename: str = "usb-canary-report.html") -> str:
        rows = self.store.recent_events(limit=500)
        devices = self.store.devices()
        output = self.reports_dir / filename
        body = [
            "<html><head><meta charset='utf-8'><title>USB Canary Report</title>",
            "<style>body{font-family:Arial,sans-serif;margin:24px;} table{border-collapse:collapse;width:100%;margin-bottom:24px;} td,th{border:1px solid #ccc;padding:8px;text-align:left;} th{background:#f4f4f4;} .high{background:#ffe3e3;} .critical{background:#ffc9c9;}</style>",
            "</head><body>",
            "<h1>USB Canary Report</h1>",
            f"<p>Generated {html.escape(utc_now_iso())}</p>",
            "<h2>Devices</h2>",
            "<table><tr><th>Fingerprint</th><th>Manufacturer</th><th>Product</th><th>Class</th><th>Trusted</th></tr>",
        ]
        for dev in devices:
            body.append(
                "<tr>"
                f"<td>{html.escape(str(dev.get('fingerprint', '')))}</td>"
                f"<td>{html.escape(str(dev.get('manufacturer', '')))}</td>"
                f"<td>{html.escape(str(dev.get('product_name', '')))}</td>"
                f"<td>{html.escape(str(dev.get('device_class', '')))}</td>"
                f"<td>{'yes' if dev.get('trusted') else 'no'}</td>"
                "</tr>"
            )
        body.append("</table>")
        body.append("<h2>Events</h2>")
        body.append("<table><tr><th>Timestamp</th><th>Type</th><th>Severity</th><th>Title</th><th>Details</th></tr>")
        for row in rows:
            sev = str(row.get("severity", ""))
            body.append(
                f"<tr class='{html.escape(sev)}'>"
                f"<td>{html.escape(str(row.get('ts', '')))}</td>"
                f"<td>{html.escape(str(row.get('event_type', '')))}</td>"
                f"<td>{html.escape(sev)}</td>"
                f"<td>{html.escape(str(row.get('title', '')))}</td>"
                f"<td>{html.escape(str(row.get('details', '')))}</td>"
                "</tr>"
            )
        body.append("</table></body></html>")
        output.write_text("\n".join(body), encoding="utf-8")
        return str(output)

    def export_json(self, filename: str = "usb-canary-report.json") -> str:
        output = self.reports_dir / filename
        return self.store.export_json(str(output))

    def export_csv(self, filename: str = "usb-canary-report.csv") -> str:
        output = self.reports_dir / filename
        return self.store.export_csv(str(output))

    def export_pdf(self, filename: str = "usb-canary-report.pdf") -> str | None:
        try:
            from reportlab.lib.pagesizes import letter
            from reportlab.pdfgen import canvas
        except Exception:
            return None

        output = self.reports_dir / filename
        c = canvas.Canvas(str(output), pagesize=letter)
        width, height = letter
        y = height - 40
        c.setFont("Helvetica-Bold", 16)
        c.drawString(40, y, "USB Canary Report")
        y -= 24
        c.setFont("Helvetica", 9)
        c.drawString(40, y, f"Generated {utc_now_iso()}")
        y -= 24
        c.setFont("Helvetica-Bold", 11)
        c.drawString(40, y, "Recent Events")
        y -= 18
        c.setFont("Helvetica", 8)
        for row in self.store.recent_events(limit=40):
            line = f"{row.get('ts', '')} | {row.get('severity', '')} | {row.get('title', '')}"
            c.drawString(40, y, line[:120])
            y -= 12
            if y < 40:
                c.showPage()
                y = height - 40
        c.save()
        return str(output)

