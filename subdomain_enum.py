#!/usr/bin/env python3
"""
subdomain_enum.py — Subdomain enumerator combining wordlist brute-forcing
with passive Certificate Transparency (crt.sh) lookups.

    Legal notice: Only run this against domains you own or have explicit
    written authorization to test.

"""

import argparse
import json
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

try:
    import requests
except ImportError:
    requests = None

DEFAULT_WORDLIST = Path(__file__).parent / "wordlists" / "subdomains-top100.txt"


def load_wordlist(path: Path) -> list[str]:
    if not path.exists():
        print(f"[!] Wordlist not found: {path}", file=sys.stderr)
        sys.exit(1)
    with open(path) as f:
        return [line.strip() for line in f if line.strip() and not line.startswith("#")]


def resolve(host: str) -> str | None:
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        return None


def brute_force(domain: str, words: list[str], threads: int) -> dict[str, str]:
    found = {}
    candidates = [f"{w}.{domain}" for w in words]
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {pool.submit(resolve, host): host for host in candidates}
        for future in as_completed(futures):
            host = futures[future]
            ip = future.result()
            if ip:
                found[host] = ip
                print(f"[+] {host} -> {ip}")
    return found


def crtsh_lookup(domain: str) -> set[str]:
    """Query crt.sh's Certificate Transparency log search for subdomains."""
    if requests is None:
        print("[!] 'requests' not installed — skipping crt.sh lookup (pip install requests)", file=sys.stderr)
        return set()

    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        resp = requests.get(url, timeout=15)
        resp.raise_for_status()
        entries = resp.json()
    except Exception as e:
        print(f"[!] crt.sh lookup failed: {e}", file=sys.stderr)
        return set()

    names = set()
    for entry in entries:
        for name in entry.get("name_value", "").split("\n"):
            name = name.strip().lower()
            if name.endswith(domain) and "*" not in name:
                names.add(name)
    print(f"[i] crt.sh returned {len(names)} unique candidate name(s)")
    return names


def main():
    parser = argparse.ArgumentParser(
        description="Subdomain enumerator: wordlist brute-force + crt.sh (authorized use only).",
    )
    parser.add_argument("domain", help="Target apex domain, e.g. example.com")
    parser.add_argument("-w", "--wordlist", type=Path, default=DEFAULT_WORDLIST, help="Path to subdomain wordlist")
    parser.add_argument("-t", "--threads", type=int, default=50, help="Concurrent resolver threads (default: 50)")
    parser.add_argument("--no-brute", action="store_true", help="Skip wordlist brute-forcing")
    parser.add_argument("--crtsh", action="store_true", help="Also query crt.sh Certificate Transparency logs")
    parser.add_argument("-o", "--output", help="Write results to a JSON file")
    args = parser.parse_args()

    all_results: dict[str, str | None] = {}

    if not args.no_brute:
        words = load_wordlist(args.wordlist)
        print(f"Brute-forcing {len(words)} candidates against {args.domain}...")
        all_results.update(brute_force(args.domain, words, args.threads))

    if args.crtsh:
        print(f"\nQuerying crt.sh for {args.domain}...")
        crt_names = crtsh_lookup(args.domain)
        new_names = crt_names - all_results.keys()
        if new_names:
            print(f"Resolving {len(new_names)} new name(s) found via crt.sh...")
            with ThreadPoolExecutor(max_workers=args.threads) as pool:
                futures = {pool.submit(resolve, host): host for host in new_names}
                for future in as_completed(futures):
                    host = futures[future]
                    ip = future.result()
                    all_results[host] = ip  
                    if ip:
                        print(f"[+] {host} -> {ip}")

    live = {h: ip for h, ip in all_results.items() if ip}
    print(f"\nDone — {len(live)} live subdomain(s) out of {len(all_results)} candidate(s).")

    if args.output:
        with open(args.output, "w") as f:
            json.dump({"domain": args.domain, "results": all_results}, f, indent=2)
        print(f"Results written to {args.output}")


if __name__ == "__main__":
    main()