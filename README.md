# CodeAlpha Port Scanner (Lab MVP)

Lab-only TCP connect port scanner built with the Python standard library.

## Run
./venv/bin/python port_scanner.py --target 127.0.0.1 --ports 22,80,443,8000,8080 --out scan_report.json

## Sample Output
See scan_report.json (all tested loopback ports reported closed at the time of capture).

## Limitations
- TCP connect() checks only (no SYN stealth scan, OS/banner fingerprinting, or UDP probing).
- Restricted to loopback (127.0.0.1/localhost) by default, and private RFC1918 lab targets only with --allow-private.
