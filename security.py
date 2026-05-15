from __future__ import annotations

import os
import platform
import subprocess
from typing import Any, Dict, Optional


class SecurityActions:
    def __init__(self, config: Dict[str, Any]) -> None:
        self.config = config

    def soft_block_mount(self, mountpoint: str) -> bool:
        if platform.system().lower() != "windows":
            return False
        if not self.config.get("security", {}).get("allow_soft_disable", False):
            return False
        drive = mountpoint.rstrip("\\/")
        if len(drive) == 2 and drive[1] == ":":
            try:
                subprocess.run(["mountvol", f"{drive}\\", "/P"], check=False, capture_output=True, text=True)
                return True
            except Exception:
                return False
        return False

    def quarantine(self, mountpoint: str | None = None) -> bool:
        if mountpoint:
            return self.soft_block_mount(mountpoint)
        return False

    def kill_switch(self) -> None:
        raise SystemExit("USB Canary kill switch triggered")

    def disable_device(self, snapshot: Dict[str, Any]) -> bool:
        if platform.system().lower() != "windows":
            return False

        metadata = snapshot.get("metadata", {}) if isinstance(snapshot, dict) else {}
        raw = metadata.get("raw", {}) if isinstance(metadata, dict) else {}
        vendor_id = str(raw.get("vendor_id", "")).replace("0x", "").lower()
        product_id = str(raw.get("product_id", "")).replace("0x", "").lower()
        if not vendor_id or not product_id:
            return False

        pattern = f"VID_{vendor_id.zfill(4)}&PID_{product_id.zfill(4)}"
        ps_script = (
            "$ErrorActionPreference='SilentlyContinue'; "
            f"Get-PnpDevice -PresentOnly | Where-Object {{$_.InstanceId -like '*{pattern}*'}} | "
            "Disable-PnpDevice -Confirm:$false"
        )
        try:
            subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
                check=False,
                capture_output=True,
                text=True,
            )
            return True
        except Exception:
            return False
