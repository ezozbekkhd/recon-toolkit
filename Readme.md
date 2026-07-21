# Recon Toolkit

A pair of lightweight, dependency-minimal reconnaissance tools written in Python:
a multi-threaded **TCP port scanner** and a **subdomain enumerator** that combines
wordlist brute-forcing with passive Certificate Transparency (crt.sh) lookups.

Built as a portfolio project to demonstrate offensive-security fundamentals:
networking, concurrency, and safe/ethical recon practices.

## ⚠️ Legal / Ethical Use

Only run these tools against hosts and domains you **own** or have **explicit
written authorization** to test (e.g. a bug bounty program's in-scope assets,
your own lab, or a CTF target). Unauthorized scanning can violate computer
misuse laws (e.g. CFAA in the US, similar statutes elsewhere). The author
takes no responsibility for misuse.

## Features

**`port_scanner.py`**
- Multi-threaded TCP connect scanning (`ThreadPoolExecutor`)
- Common-ports preset or custom ranges/lists (`-p 1-1000`, `-p 22,80,443`)
- Optional banner grabbing (`--banner`)
- JSON export (`-o results.json`)

**`subdomain_enum.py`**
- Wordlist-based brute-force subdomain resolution
- Optional passive lookup via crt.sh Certificate Transparency logs (`--crtsh`)
- JSON export (`-o results.json`)

## Installation

```bash
git clone http://github.com/ezozbekkhd/recon-toolkit
cd recon-toolkit
pip install -r requirements.txt
```

No dependencies are required for `port_scanner.py`. `subdomain_enum.py` only
needs `requests` if you use `--crtsh`.

## Usage

### Port scanner

```bash
# Scan common ports
python3 port_scanner.py example.com

# Scan a custom range with banner grabbing, save to JSON
python3 port_scanner.py 192.168.1.10 -p 1-1000 --banner -o scan.json

# Specific ports, more threads
python3 port_scanner.py example.com -p 22,80,443,8080 -t 500
```

### Subdomain enumerator

```bash
# Wordlist brute-force only
python3 subdomain_enum.py example.com

# Brute-force + crt.sh passive lookup, save to JSON
python3 subdomain_enum.py example.com --crtsh -o subs.json

# Use your own wordlist
python3 subdomain_enum.py example.com -w wordlists/custom.txt
```

## Example output

```
$ python3 port_scanner.py scanme.nmap.org -p 1-1000 --banner
Scanning scanme.nmap.org (45.33.32.156) — 1000 ports, 200 threads
[+] 45.33.32.156:22 open (ssh) — SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13
[+] 45.33.32.156:80 open (http)

Done in 2.14s — 2 open port(s) found.
```

## How it works

- **Port scanner**: opens a raw TCP connection (`socket.connect_ex`) to each
  target port concurrently. A successful connection means the port is open;
  optionally reads the first bytes the service sends back as a banner.
- **Subdomain enumerator**: resolves `<word>.<domain>` for every word in a
  wordlist via DNS (`socket.gethostbyname`), and optionally cross-references
  crt.sh's public Certificate Transparency log search to catch subdomains
  that a wordlist alone would miss.

## Roadmap / ideas for extending this

- Add UDP scanning support
- Add async I/O (`asyncio`) as an alternative to threading for the scanner
- Support wildcard-DNS detection in subdomain enum (to filter false positives)
- Add a simple HTML/Markdown report generator
- Rate-limiting / stealth options for the port scanner
