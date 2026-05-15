from __future__ import annotations

import argparse
import json
import os
import platform
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

try:
    import psutil
except Exception:  # pragma: no cover - optional dependency
    psutil = None

try:
    import usb.core
    import usb.util
except Exception:  # pragma: no cover - optional dependency
    usb = None

try:
    import yaml
except Exception:  # pragma: no cover - optional dependency
    yaml = None

from alerts import AlertManager
from analyzer import KeystrokeBurstDetector, ThreatAnalyzer, load_whitelist_entries
from database import USBEventStore
from models import DetectionResult, USBDeviceSnapshot
from reporting import Reporter
from security import SecurityActions
from utils import ensure_parent, normalize_hex, stable_fingerprint, utc_now_iso


DEFAULT_CONFIG = {
    "monitor": {
        "poll_interval_seconds": 3,
        "enable_keystroke_monitor": True,
        "enable_storage_scan": True,
        "watch_filesystem": False,
        "auto_disable_suspicious": False,
        "quarantine_mode": False,
        "keystroke_burst_window_seconds": 2,
        "keystroke_burst_threshold": 20,
    },
    "alerts": {
        "desktop_notifications": True,
        "sound_alerts": True,
        "webhook_url": "",
        "email": {
            "enabled": False,
            "smtp_host": "",
            "smtp_port": 587,
            "username": "",
            "password": "",
            "from": "",
            "to": "",
            "use_tls": True,
        },
    },
    "paths": {
        "whitelist": "whitelist.json",
        "database": "database/logs.db",
        "reports_dir": "reports",
    },
    "security": {
        "kill_switch_hotkey": "ctrl+shift+pause",
        "allow_soft_disable": False,
    },
}


def deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_config(path: str) -> Dict[str, Any]:
    if not Path(path).exists():
        return DEFAULT_CONFIG
    if yaml is None:
        return DEFAULT_CONFIG
    with open(path, "r", encoding="utf-8") as handle:
        loaded = yaml.safe_load(handle) or {}
    return deep_merge(DEFAULT_CONFIG, loaded)


def load_whitelist(path: str) -> List[Dict[str, Any]]:
    file_path = Path(path)
    if not file_path.exists():
        return []
    with open(file_path, "r", encoding="utf-8") as handle:
        payload = json.load(handle) or {}
    return load_whitelist_entries(payload)


def drive_type(path: str) -> int:
    if platform.system().lower() != "windows":
        return 0
    try:
        import ctypes

        return ctypes.windll.kernel32.GetDriveTypeW(f"{path.rstrip('\\')}\\")
    except Exception:
        return 0


def is_removable_mountpoint(path: str) -> bool:
    if platform.system().lower() != "windows":
        return False
    return drive_type(path) == 2  # DRIVE_REMOVABLE


def get_usb_devices() -> List[USBDeviceSnapshot]:
    devices: List[USBDeviceSnapshot] = []
    if usb is None:
        return devices
    try:
        for dev in usb.core.find(find_all=True):
            vendor_id = getattr(dev, "idVendor", None)
            product_id = getattr(dev, "idProduct", None)
            descriptor = {
                "vendor_id": normalize_hex(vendor_id),
                "product_id": normalize_hex(product_id),
                "serial_number": "",
                "manufacturer": "",
                "product_name": "",
                "device_class": "",
                "interface_classes": [],
            }
            try:
                descriptor["serial_number"] = str(dev.serial_number or "")
            except Exception:
                pass
            try:
                descriptor["manufacturer"] = str(dev.manufacturer or "")
            except Exception:
                pass
            try:
                descriptor["product_name"] = str(dev.product or "")
            except Exception:
                pass
            try:
                device_class = getattr(dev, "bDeviceClass", None)
                descriptor["device_class"] = {
                    0: "per-interface",
                    3: "hid",
                    8: "mass_storage",
                    9: "hub",
                    0xEF: "miscellaneous",
                }.get(device_class, f"class_{device_class}")
            except Exception:
                pass
            try:
                interfaces = []
                for cfg in dev:
                    for interface in cfg:
                        interfaces.append(str(getattr(interface, "bInterfaceClass", "")))
                descriptor["interface_classes"] = interfaces
            except Exception:
                pass
            fingerprint = stable_fingerprint(descriptor)
            devices.append(
                USBDeviceSnapshot(
                    fingerprint=fingerprint,
                    vendor_id=vendor_id,
                    product_id=product_id,
                    serial_number=descriptor["serial_number"],
                    manufacturer=descriptor["manufacturer"],
                    product_name=descriptor["product_name"],
                    device_class=descriptor["device_class"],
                    interface_classes=descriptor["interface_classes"],
                    raw=descriptor,
                )
            )
    except Exception:
        return devices
    return devices


def get_removable_mounts() -> Set[str]:
    mounts: Set[str] = set()
    if psutil is None:
        return mounts
    for part in psutil.disk_partitions(all=False):
        mountpoint = part.mountpoint
        if is_removable_mountpoint(mountpoint):
            mounts.add(mountpoint)
    return mounts


class USBCanary:
    def __init__(self, config_path: str = "config.yaml") -> None:
        self.config_path = config_path
        self.config = load_config(config_path)
        self.whitelist = load_whitelist(self.config["paths"]["whitelist"])
        self.store = USBEventStore(self.config["paths"]["database"])
        self.analyzer = ThreatAnalyzer(self.whitelist)
        self.alerts = AlertManager(self.config)
        self.security = SecurityActions(self.config)
        self.reporter = Reporter(self.store, self.config["paths"]["reports_dir"])
        self.running = False
        self.known_devices: Dict[str, USBDeviceSnapshot] = {}
        self.scanned_mounts: Set[str] = set()
        self.keystroke_analyzer = KeystrokeBurstDetector(
            window_seconds=int(self.config["monitor"]["keystroke_burst_window_seconds"]),
            burst_threshold=int(self.config["monitor"]["keystroke_burst_threshold"]),
        )
        self._keyboard_listener = None
        self._keyboard_thread = None

    def _handle_detection(self, detection: DetectionResult, snapshot: Optional[USBDeviceSnapshot] = None) -> None:
        payload = {
            "threat_type": detection.threat_type,
            "severity": detection.severity,
            "title": detection.title,
            "details": detection.details,
            "fingerprint": detection.device_fingerprint or (snapshot.fingerprint if snapshot else ""),
            "metadata": detection.metadata,
        }
        self.store.log_event(
            event_type=detection.threat_type,
            severity=detection.severity,
            title=detection.title,
            details=detection.details,
            fingerprint=payload["fingerprint"],
            metadata=payload["metadata"],
        )
        self.alerts.notify(detection.title, detection.details, detection.severity)
        self.alerts.send_webhook(payload)
        self.alerts.send_email(detection.title, detection.details)
        if self.config["monitor"].get("quarantine_mode") and "quarantine" in detection.recommended_actions:
            if snapshot and snapshot.mountpoints:
                for mountpoint in snapshot.mountpoints:
                    self.security.quarantine(mountpoint)
        if self.config["monitor"].get("auto_disable_suspicious") and "disable" in detection.recommended_actions:
            self.security.disable_device(payload)

    def _handle_device_seen(self, snapshot: USBDeviceSnapshot) -> None:
        trusted = self.analyzer.is_whitelisted(snapshot)
        self.store.upsert_device(snapshot, trusted=trusted)
        detections = self.analyzer.analyze_device(snapshot)
        for detection in detections:
            self._handle_detection(detection, snapshot)

    def _scan_mountpoint(self, mountpoint: str) -> None:
        detections = self.analyzer.analyze_storage(mountpoint)
        for detection in detections:
            self._handle_detection(detection)

    def _keyboard_callback(self, key: Any) -> None:
        try:
            key_repr = getattr(key, "char", None)
            if key_repr is None:
                key_repr = f"[{getattr(key, 'name', str(key)).lower()}]"
            result = self.keystroke_analyzer.add_key(key_repr, time.time())
            if result:
                self._handle_detection(result)
        except Exception:
            pass

    def start_keyboard_monitor(self) -> None:
        if not self.config["monitor"].get("enable_keystroke_monitor", True):
            return
        try:
            from pynput import keyboard
        except Exception:
            return
        self._keyboard_listener = keyboard.Listener(on_press=self._keyboard_callback)
        self._keyboard_listener.daemon = True
        self._keyboard_listener.start()

    def stop_keyboard_monitor(self) -> None:
        if self._keyboard_listener is not None:
            try:
                self._keyboard_listener.stop()
            except Exception:
                pass

    def scan_once(self) -> None:
        current_devices = {dev.fingerprint: dev for dev in get_usb_devices()}
        current_mounts = get_removable_mounts() if self.config["monitor"].get("enable_storage_scan", True) else set()

        new_devices = [dev for fp, dev in current_devices.items() if fp not in self.known_devices]
        removed_devices = [dev for fp, dev in self.known_devices.items() if fp not in current_devices]

        for dev in new_devices:
            self.store.log_event(
                event_type="device_connected",
                severity="info",
                title="USB device connected",
                details=f"{dev.manufacturer} {dev.product_name}".strip(),
                fingerprint=dev.fingerprint,
                metadata=dev.raw,
            )
            self._handle_device_seen(dev)

        for dev in removed_devices:
            self.store.log_event(
                event_type="device_removed",
                severity="info",
                title="USB device removed",
                details=f"{dev.manufacturer} {dev.product_name}".strip(),
                fingerprint=dev.fingerprint,
                metadata=dev.raw,
            )

        self.known_devices = current_devices

        for mountpoint in current_mounts:
            if mountpoint not in self.scanned_mounts:
                self.store.log_event(
                    event_type="storage_mounted",
                    severity="info",
                    title="Removable media mounted",
                    details=mountpoint,
                    metadata={"mountpoint": mountpoint},
                )
                self._scan_mountpoint(mountpoint)
                self.scanned_mounts.add(mountpoint)

        self.scanned_mounts = {m for m in self.scanned_mounts if m in current_mounts}

    def run(self) -> None:
        self.running = True
        self.start_keyboard_monitor()
        try:
            while self.running:
                self.scan_once()
                time.sleep(float(self.config["monitor"]["poll_interval_seconds"]))
        except KeyboardInterrupt:
            self.running = False
        finally:
            self.stop_keyboard_monitor()

    def stop(self) -> None:
        self.running = False
        self.stop_keyboard_monitor()

    def generate_reports(self) -> Dict[str, str | None]:
        return {
            "html": self.reporter.generate_html(),
            "json": self.reporter.export_json(),
            "csv": self.reporter.export_csv(),
            "pdf": self.reporter.export_pdf(),
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="USB Canary - USB threat monitor")
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml")
    parser.add_argument("--once", action="store_true", help="Run a single scan and exit")
    parser.add_argument("--report", action="store_true", help="Generate reports and exit")
    args = parser.parse_args()

    canary = USBCanary(args.config)
    if args.report:
        outputs = canary.generate_reports()
        for kind, path in outputs.items():
            if path:
                print(f"{kind}: {path}")
        return
    if args.once:
        canary.scan_once()
        return
    canary.run()


if __name__ == "__main__":
    main()
