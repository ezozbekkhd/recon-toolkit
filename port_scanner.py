"""
port_scanner.py — Multi-threaded TCP port scanner with banner grabbing.

    Legal notice: Only run this against hosts you own or have explicit
    written authorization to test. Unauthorized scanning may violate
    computer misuse laws in your jurisdiction.

"""

import argparse
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

# A reasonable default set of commonly-interesting ports.
COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    465, 587, 993, 995, 1433, 1521, 2049, 3306, 3389, 5432, 5900,
    6379, 8000, 8080, 8443, 9200, 27017,
]


def parse_ports(port_arg: str) -> list[int]:
    """Parse '1-1000', '22,80,443', or 'common' into a sorted list of ports."""
    if port_arg == "common":
        return sorted(COMMON_PORTS)

    ports: set[int] = set()
    for chunk in port_arg.split(","):
        chunk = chunk.strip()
        if "-" in chunk:
            start, end = chunk.split("-", 1)
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(chunk))
    return sorted(p for p in ports if 0 < p <= 65535)


def grab_banner(sock: socket.socket) -> str:
    """Try to read a short banner from an already-connected socket."""
    try:
        sock.settimeout(1.0)
        data = sock.recv(256)
        return data.decode(errors="replace").strip()
    except Exception:
        return ""


def scan_port(target: str, port: int, timeout: float, do_banner: bool) -> dict | None:
    """Attempt a TCP connect to (target, port). Returns a result dict if open."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((target, port))
        if result == 0:
            banner = grab_banner(sock) if do_banner else ""
            try:
                service = socket.getservbyport(port, "tcp")
            except OSError:
                service = "unknown"
            return {"port": port, "service": service, "banner": banner}
        return None
    except (socket.timeout, OSError):
        return None
    finally:
        sock.close()


def scan(target: str, ports: list[int], threads: int, timeout: float, do_banner: bool) -> list[dict]:
    open_ports = []
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {
            pool.submit(scan_port, target, port, timeout, do_banner): port
            for port in ports
        }
        for future in as_completed(futures):
            res = future.result()
            if res:
                open_ports.append(res)
                banner_note = f" — {res['banner']}" if res["banner"] else ""
                print(f"[+] {target}:{res['port']} open ({res['service']}){banner_note}")
    return sorted(open_ports, key=lambda r: r["port"])


def resolve_target(target: str) -> str:
    try:
        return socket.gethostbyname(target)
    except socket.gaierror as e:
        print(f"[!] Could not resolve '{target}': {e}", file=sys.stderr)
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="Multi-threaded TCP port scanner (authorized use only).",
    )
    parser.add_argument("target", help="Hostname or IP address to scan")
    parser.add_argument(
        "-p", "--ports", default="common",
        help="Ports: 'common' (default), '1-1000', or '22,80,443'",
    )
    parser.add_argument("-t", "--threads", type=int, default=200, help="Concurrent threads (default: 200)")
    parser.add_argument("--timeout", type=float, default=0.75, help="Per-port timeout in seconds (default: 0.75)")
    parser.add_argument("--banner", action="store_true", help="Attempt banner grabbing on open ports")
    parser.add_argument("-o", "--output", help="Write results to a JSON file")
    args = parser.parse_args()

    ip = resolve_target(args.target)
    ports = parse_ports(args.ports)

    print(f"Scanning {args.target} ({ip}) — {len(ports)} ports, {args.threads} threads")
    start = time.time()
    open_ports = scan(ip, ports, args.threads, args.timeout, args.banner)
    elapsed = time.time() - start

    print(f"\nDone in {elapsed:.2f}s — {len(open_ports)} open port(s) found.")

    if args.output:
        report = {
            "target": args.target,
            "resolved_ip": ip,
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "ports_scanned": len(ports),
            "open_ports": open_ports,
        }
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"Results written to {args.output}")


if __name__ == "__main__":
    main()