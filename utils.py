from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def ensure_parent(path: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)


def stable_fingerprint(payload: Dict[str, Any]) -> str:
    normalized = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(normalized).hexdigest()


def normalize_hex(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, int):
        return f"0x{value:04x}"
    text = str(value).strip().lower()
    if text.startswith("0x"):
        return text
    if text.isdigit():
        return f"0x{int(text):04x}"
    return text


def safe_json(data: Any) -> str:
    return json.dumps(data, ensure_ascii=True, sort_keys=True, default=str)


def path_exists(path: str) -> bool:
    try:
        return os.path.exists(path)
    except OSError:
        return False

