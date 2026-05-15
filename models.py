from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class USBDeviceSnapshot:
    fingerprint: str
    vendor_id: Optional[int] = None
    product_id: Optional[int] = None
    serial_number: str = ""
    manufacturer: str = ""
    product_name: str = ""
    device_class: str = ""
    interface_classes: List[str] = field(default_factory=list)
    mountpoints: List[str] = field(default_factory=list)
    is_removable: bool = False
    transport: str = "usb"
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class DetectionResult:
    threat_type: str
    severity: str
    title: str
    details: str
    device_fingerprint: str = ""
    recommended_actions: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

