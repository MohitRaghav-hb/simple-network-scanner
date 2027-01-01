# Simple Network Scanner

A lightweight, multi-threaded TCP port scanner built in Python using the standard `socket` library. Designed as an introductory cybersecurity reconnaissance project.

## Why This Matters in Cybersecurity
Every assessment or attack starts with **reconnaissance**:
- If a port is **open**, a service is listening.
- If a service is listening, it becomes part of the system's **attack surface**.
- Security analysts and penetration testers map open ports first to understand what is exposed.

## Features
- Zero external dependencies (uses Python's built-in `socket` and `concurrent.futures`)
- Scans common ports by default (`21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080`)
- Supports custom ports and ranges (`-p 22,80,443` or `-p 1-1024`)
- Multi-threaded scanning for fast results (`-w`)
- Optional banner grabbing (`--banner`)

## Usage

Interactive mode:
```bash
python3 scanner.py
```

CLI mode:
```bash
# Scan common ports on localhost
python3 scanner.py 127.0.0.1

# Scan a custom port range with banner grabbing
python3 scanner.py 127.0.0.1 -p 1-1024 --banner

# Scan specific ports with a 0.5s timeout
python3 scanner.py scanme.nmap.org -p 22,80,443 -t 0.5
```

## Disclaimer
Only scan systems you own or have explicit permission to test (such as `127.0.0.1` or `scanme.nmap.org`).
