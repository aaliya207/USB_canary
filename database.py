from __future__ import annotations

import csv
import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from models import DetectionResult, USBDeviceSnapshot
from utils import ensure_parent, safe_json, utc_now_iso


class USBEventStore:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        ensure_parent(db_path)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    fingerprint TEXT PRIMARY KEY,
                    vendor_id TEXT,
                    product_id TEXT,
                    serial_number TEXT,
                    manufacturer TEXT,
                    product_name TEXT,
                    device_class TEXT,
                    is_removable INTEGER DEFAULT 0,
                    trusted INTEGER DEFAULT 0,
                    first_seen TEXT,
                    last_seen TEXT,
                    raw_json TEXT
                );

                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    details TEXT NOT NULL,
                    fingerprint TEXT,
                    metadata_json TEXT
                );
                """
            )

    def upsert_device(self, snapshot: USBDeviceSnapshot, trusted: bool = False) -> None:
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO devices (
                    fingerprint, vendor_id, product_id, serial_number,
                    manufacturer, product_name, device_class, is_removable,
                    trusted, first_seen, last_seen, raw_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    vendor_id=excluded.vendor_id,
                    product_id=excluded.product_id,
                    serial_number=excluded.serial_number,
                    manufacturer=excluded.manufacturer,
                    product_name=excluded.product_name,
                    device_class=excluded.device_class,
                    is_removable=excluded.is_removable,
                    trusted=excluded.trusted,
                    first_seen=devices.first_seen,
                    last_seen=excluded.last_seen,
                    raw_json=excluded.raw_json
                """,
                (
                    snapshot.fingerprint,
                    str(snapshot.vendor_id or ""),
                    str(snapshot.product_id or ""),
                    snapshot.serial_number,
                    snapshot.manufacturer,
                    snapshot.product_name,
                    snapshot.device_class,
                    1 if snapshot.is_removable else 0,
                    1 if trusted else 0,
                    now,
                    now,
                    safe_json(snapshot.raw),
                ),
            )

    def log_event(
        self,
        event_type: str,
        severity: str,
        title: str,
        details: str,
        fingerprint: str = "",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO events (ts, event_type, severity, title, details, fingerprint, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (utc_now_iso(), event_type, severity, title, details, fingerprint, safe_json(metadata or {})),
            )

    def recent_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def devices(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM devices ORDER BY last_seen DESC").fetchall()
        return [dict(row) for row in rows]

    def export_json(self, path: str) -> str:
        payload = {
            "devices": self.devices(),
            "events": self.recent_events(limit=10000),
        }
        ensure_parent(path)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=True)
        return path

    def export_csv(self, path: str) -> str:
        rows = self.recent_events(limit=10000)
        ensure_parent(path)
        with open(path, "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(
                handle,
                fieldnames=["id", "ts", "event_type", "severity", "title", "details", "fingerprint", "metadata_json"],
            )
            writer.writeheader()
            writer.writerows(rows)
        return path
