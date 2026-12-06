# Auto-Minimize Idle Windows

A lightweight Windows background script in Python that automatically minimizes top-level windows that have remained unfocused for a configured number of minutes.

## Configuration
Edit `config.json` in this folder to customize:
- `idle_minutes`: Minutes of inactivity before minimizing (default: `15`)
- `check_interval_seconds`: Polling interval in seconds (default: `10`)
- `ignore_maximized`: Skip maximized windows when `true`
- `ignore_always_on_top`: Skip `WS_EX_TOPMOST` windows when `true`
- `excluded_processes`: Case-insensitive `.exe` names to skip
- `excluded_title_keywords`: Case-insensitive window title substrings to skip

## Usage
Run silently in the background with `pythonw.exe auto_minimize_idle.pyw`, or run `python auto_minimize_idle.pyw` in a terminal to debug.
