"""Simple Network Scanner.

A lightweight, multi-threaded TCP port scanner built with Python's standard
`socket` library for cybersecurity reconnaissance learning.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import socket
import sys

COMMON_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
}


def parse_ports(port_spec: str | None) -> list[int]:
    """Parse a comma-separated port list and/or dash-separated ranges."""
    if not port_spec:
        return sorted(COMMON_PORTS.keys())

    ports: set[int] = set()
    for part in port_spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_str, end_str = part.split("-", maxsplit=1)
            start, end = int(start_str), int(end_str)
            if not (1 <= start <= 65535 and 1 <= end <= 65535 and start <= end):
                raise ValueError(f"Invalid port range: '{part}' (must be 1-65535)")
            ports.update(range(start, end + 1))
        else:
            port = int(part)
            if not (1 <= port <= 65535):
                raise ValueError(f"Invalid port: {port} (must be 1-65535)")
            ports.add(port)

    if not ports:
        raise ValueError("No valid ports specified.")
    return sorted(ports)


def grab_banner(sock: socket.socket) -> str:
    """Attempt to read a short service banner from an open socket."""
    try:
        sock.settimeout(0.8)
        data = sock.recv(1024)
        if data:
            return data.decode("utf-8", errors="replace").strip().splitlines()[0][:80]
    except OSError:
        pass
    return ""


def scan_port(
    target_ip: str,
    port: int,
    timeout: float = 1.0,
    with_banner: bool = False,
) -> tuple[int, bool, str, str]:
    """Attempt a TCP connection to a single port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        result = sock.connect_ex((target_ip, port))
        if result == 0:
            service = COMMON_PORTS.get(port, "Unknown")
            banner = grab_banner(sock) if with_banner else ""
            return port, True, service, banner
        return port, False, "", ""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Simple TCP network port scanner using Python's socket library."
    )
    parser.add_argument(
        "target",
        nargs="?",
        help="Target IP address or hostname (prompts if omitted).",
    )
    parser.add_argument(
        "-p",
        "--ports",
        help="Ports or ranges to scan (e.g., '22,80,443' or '1-1024'). Defaults to common ports.",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=1.0,
        help="Connection timeout per port in seconds (default: 1.0).",
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=50,
        help="Number of concurrent worker threads (default: 50).",
    )
    parser.add_argument(
        "--banner",
        action="store_true",
        help="Attempt to grab a service banner from open ports.",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    target = args.target or input(
        "Enter target IP or hostname (e.g., 127.0.0.1 or scanme.nmap.org): "
    ).strip()

    if not target:
        print("Error: Target cannot be empty.", file=sys.stderr)
        return 1

    try:
        target_ip = socket.gethostbyname(target)
    except socket.gaierror:
        print(f"Error: Could not resolve hostname '{target}'.", file=sys.stderr)
        return 1

    try:
        ports_to_scan = parse_ports(args.ports)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print("-" * 55)
    print(f"Scanning target : {target} ({target_ip})")
    print(f"Ports to scan   : {len(ports_to_scan)}")
    print(f"Started at      : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("-" * 55)

    open_ports: list[tuple[int, str, str]] = []

    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as executor:
        futures = [
            executor.submit(scan_port, target_ip, port, args.timeout, args.banner)
            for port in ports_to_scan
        ]
        for future in as_completed(futures):
            port, is_open, service, banner = future.result()
            if is_open:
                open_ports.append((port, service, banner))

    if open_ports:
        print("\nOpen Ports Found:")
        for port, service, banner in sorted(open_ports):
            line = f"  [OPEN] Port {port:<5} ({service})"
            if banner:
                line += f"  | Banner: {banner}"
            print(line)
    else:
        print("\nNo open ports found in the specified range.")

    print("-" * 55)
    print("Scan complete. Only scan systems you own or have permission to test.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
