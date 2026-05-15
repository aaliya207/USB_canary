# USB Canary

USB Canary is a Windows-focused USB monitoring and detection tool for spotting suspicious removable media, HID spoofing patterns, composite BadUSB-style devices, and rapid keystroke automation.

It keeps a local event history in SQLite, can generate HTML/CSV/JSON/PDF reports, and includes an optional Flask dashboard for viewing recent activity.

## Features

- USB device discovery and connection logging
- Device whitelisting by fingerprint or vendor/product metadata
- Heuristic detection for:
  - unknown USB devices
  - HID spoofing
  - composite HID + storage devices
  - untrusted removable media
  - suspicious files on USB storage
  - Rubber Ducky-style keystroke bursts
- Desktop notifications and sound alerts
- Optional webhook and email alerts
- Local SQLite event and device history
- HTML, CSV, JSON, and optional PDF report export
- Optional local web dashboard

## Project Layout

- `detector.py` - main CLI entrypoint and monitor loop
- `gui/app.py` - optional Flask dashboard
- `analyzer.py` - device, storage, and keystroke threat heuristics
- `database.py` - SQLite storage and export helpers
- `reporting.py` - report generation
- `security.py` - best-effort quarantine and disable actions on Windows
- `alerts.py` - desktop, sound, webhook, and email alerts
- `models.py` - shared data models
- `utils.py` - helper utilities
- `config.yaml` - default configuration
- `whitelist.json` - trusted device list

## Requirements

- Windows is the primary supported environment
- Python 3.10+
- USB access libraries and optional desktop/reporting libraries from `requirements.txt`

Some dependencies are optional at runtime:

- `pynput` for keyboard monitoring
- `plyer` for desktop notifications
- `reportlab` for PDF export
- `watchdog` for filesystem watching

If an optional package is missing, USB Canary degrades gracefully and keeps running where possible.

## Installation

```powershell
pip install -r requirements.txt
```

If you prefer an isolated environment, create and activate a virtual environment first.

## Run the Monitor

Start the main application with:

```powershell
python detector.py
```

Useful flags:

```powershell
python detector.py --once
python detector.py --report
python detector.py --config config.yaml
```

- `--once` runs a single scan and exits
- `--report` generates reports from the local database and exits
- `--config` points to a different YAML config file

## Optional Dashboard

Launch the local Flask dashboard with:

```powershell
python gui\app.py
```

Then open:

```text
http://127.0.0.1:5000
```

The dashboard shows recent events and known devices from the local SQLite store.

## Configuration

Default settings live in `config.yaml`.

Important sections:

- `monitor`
  - polling interval
  - keystroke burst detection
  - removable media scanning
  - optional quarantine and auto-disable behavior
- `alerts`
  - desktop notifications
  - sound alerts
  - webhook URL
  - email settings
- `paths`
  - whitelist file
  - SQLite database path
  - reports output directory
- `security`
  - kill-switch hotkey
  - soft-disable permission for removable drives

## Whitelist Format

Trusted devices are stored in `whitelist.json`.

Example:

```json
{
  "trusted_devices": [
    {
      "label": "Example trusted keyboard",
      "fingerprint": "",
      "vendor_id": "0x0000",
      "product_id": "0x0000",
      "serial_number": ""
    }
  ]
}
```

You can whitelist by fingerprint or by matching vendor/product metadata.

## Reports and Data

USB Canary stores its local history in SQLite at:

```text
database/logs.db
```

Generated reports are written to:

```text
reports/
```

Report formats:

- HTML
- CSV
- JSON
- PDF, if `reportlab` is installed

## Detection Notes

The project uses heuristics, not a full malware scanner. That means:

- it can catch common suspicious patterns quickly
- it may produce false positives on unusual but legitimate devices
- it should be treated as a monitoring and triage tool, not a replacement for endpoint security

## Best-Practice Usage

- Start with monitoring only
- Add known-good devices to the whitelist
- Review detections before enabling quarantine or auto-disable
- Test on a non-production machine before using aggressive security actions

## Troubleshooting

- No devices detected:
  - make sure the needed USB libraries are installed
  - confirm the device is connected and visible to Windows
- Keyboard monitoring not working:
  - install `pynput`
  - run with sufficient permissions if needed
- PDF export missing:
  - install `reportlab`
- Dashboard fails to start:
  - ensure `Flask` is installed
  - check whether port `5000` is already in use


