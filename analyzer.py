from __future__ import annotations

import os
from collections import deque
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from models import DetectionResult, USBDeviceSnapshot
from utils import stable_fingerprint

SUSPICIOUS_EXTENSIONS = {
    ".exe",
    ".bat",
    ".cmd",
    ".com",
    ".dll",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".ps1",
    ".psm1",
    ".scr",
    ".lnk",
    ".hta",
}

SUSPICIOUS_AUTORUN_NAMES = {
    "autorun.inf",
    "desktop.ini",
}

HIGH_RISK_KEYWORDS = {
    "powershell",
    "cmd.exe",
    "curl ",
    "wget ",
    "iex",
    "invoke-webrequest",
    "downloadstring",
    "mshta",
    "rundll32",
    "certutil",
    "base64",
    "encodedcommand",
}


def load_whitelist_entries(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    entries = payload.get("trusted_devices", [])
    return [entry for entry in entries if isinstance(entry, dict)]


class ThreatAnalyzer:
    def __init__(self, whitelist: Sequence[Dict[str, Any]] | None = None) -> None:
        self.whitelist = list(whitelist or [])

    def is_whitelisted(self, snapshot: USBDeviceSnapshot) -> bool:
        if not snapshot.fingerprint:
            return False
        for entry in self.whitelist:
            if entry.get("fingerprint") == snapshot.fingerprint:
                return True
            vendor_id = str(entry.get("vendor_id", "")).lower()
            product_id = str(entry.get("product_id", "")).lower()
            serial = str(entry.get("serial_number", "")).strip()
            if vendor_id and product_id:
                candidate = stable_fingerprint(
                    {
                        "vendor_id": vendor_id,
                        "product_id": product_id,
                        "serial_number": serial,
                        "manufacturer": entry.get("manufacturer", ""),
                        "product_name": entry.get("product_name", ""),
                        "device_class": entry.get("device_class", ""),
                    }
                )
                if candidate == snapshot.fingerprint:
                    return True
        return False

    def analyze_device(self, snapshot: USBDeviceSnapshot) -> List[DetectionResult]:
        detections: List[DetectionResult] = []
        whitelisted = self.is_whitelisted(snapshot)
        interface_classes = {str(x).lower() for x in snapshot.interface_classes}
        device_class = snapshot.device_class.lower()

        if not whitelisted:
            detections.append(
                DetectionResult(
                    threat_type="unknown_device",
                    severity="medium",
                    title="Unknown USB device",
                    details="The device fingerprint is not present in the whitelist.",
                    device_fingerprint=snapshot.fingerprint,
                    recommended_actions=["review", "log"],
                    metadata=asdict(snapshot),
                )
            )

        hid_like = "hid" in device_class or "3" in interface_classes
        storage_like = "mass_storage" in device_class or "8" in interface_classes
        vendor_specific = "vendor_specific" in device_class

        if hid_like and not whitelisted:
            detections.append(
                DetectionResult(
                    threat_type="hid_spoofing",
                    severity="high" if storage_like or vendor_specific else "medium",
                    title="Potential HID spoofing",
                    details="The USB device looks like a keyboard or mouse and is not trusted.",
                    device_fingerprint=snapshot.fingerprint,
                    recommended_actions=["quarantine", "disable"],
                    metadata=asdict(snapshot),
                )
            )

        if hid_like and storage_like:
            detections.append(
                DetectionResult(
                    threat_type="composite_badusb",
                    severity="high",
                    title="Composite HID and storage device",
                    details="A single device exposes both HID and storage interfaces, which is common in BadUSB attacks.",
                    device_fingerprint=snapshot.fingerprint,
                    recommended_actions=["quarantine", "disable"],
                    metadata=asdict(snapshot),
                )
            )

        if snapshot.is_removable and not whitelisted:
            detections.append(
                DetectionResult(
                    threat_type="untrusted_removable_media",
                    severity="medium",
                    title="Untrusted removable media",
                    details="A removable device connected that is not on the approved list.",
                    device_fingerprint=snapshot.fingerprint,
                    recommended_actions=["scan", "monitor"],
                    metadata=asdict(snapshot),
                )
            )

        return detections

    def analyze_storage(self, mountpoint: str) -> List[DetectionResult]:
        detections: List[DetectionResult] = []
        root = Path(mountpoint)
        if not root.exists():
            return detections

        for current_root, dirs, files in os.walk(root):
            depth = Path(current_root).relative_to(root).parts
            if len(depth) >= 1:
                # Only inspect the root and one level of descendants for USB media.
                # That keeps the scan quick while still catching common droppers.
                dirs[:] = []
            if len(depth) > 1:
                continue
            for name in files:
                lowered = name.lower()
                full_path = Path(current_root) / name
                ext = full_path.suffix.lower()
                if lowered in SUSPICIOUS_AUTORUN_NAMES or ext in SUSPICIOUS_EXTENSIONS:
                    detections.append(
                        DetectionResult(
                            threat_type="suspicious_storage_file",
                            severity="high" if ext in {".exe", ".ps1", ".bat", ".cmd"} else "medium",
                            title="Suspicious file on removable media",
                            details=f"Found {full_path.name} on {mountpoint}.",
                            recommended_actions=["scan", "quarantine"],
                            metadata={"path": str(full_path), "mountpoint": mountpoint},
                        )
                    )
        return detections


class KeystrokeBurstDetector:
    def __init__(self, window_seconds: int = 2, burst_threshold: int = 20) -> None:
        self.window_seconds = window_seconds
        self.burst_threshold = burst_threshold
        self._events = deque()
        self._recent_text = deque(maxlen=120)

    def add_key(self, key_repr: str, timestamp: float) -> Optional[DetectionResult]:
        self._events.append(timestamp)
        self._recent_text.append(key_repr)
        while self._events and timestamp - self._events[0] > self.window_seconds:
            self._events.popleft()
        if len(self._events) >= self.burst_threshold:
            details = "Rapid keystroke burst detected, which can indicate an automated payload."
            payload = "".join(self._recent_text).lower()
            if any(keyword in payload for keyword in HIGH_RISK_KEYWORDS):
                details = "Rapid keystroke burst with suspicious command patterns detected."
            return DetectionResult(
                threat_type="rubber_ducky",
                severity="high",
                title="Potential Rubber Ducky activity",
                details=details,
                recommended_actions=["alert", "quarantine"],
                metadata={"burst_count": len(self._events), "window_seconds": self.window_seconds},
            )
        return None
