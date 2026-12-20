import argparse, ipaddress, json, socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

def is_allowed_target(target, allow_private):
    if target == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(target)
        return ip.is_loopback or (allow_private and ip.is_private)
    except ValueError:
        return False

def scan_port(target, port, timeout):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        status = sock.connect_ex((target, port))
        return {"port": port, "state": "open" if status == 0 else "closed"}

def main():
    parser = argparse.ArgumentParser(description="Lab-only TCP connect port scanner")
    parser.add_argument("--target", default="127.0.0.1")
    parser.add_argument("--ports", default="22,80,443,8000,8080")
    parser.add_argument("--timeout", type=float, default=0.5)
    parser.add_argument("--workers", type=int, default=20)
    parser.add_argument("--allow-private", action="store_true")
    parser.add_argument("--out", default="scan_report.json")
    args = parser.parse_args()

    if not is_allowed_target(args.target, args.allow_private):
        raise SystemExit("Blocked: lab/loopback target only.")

    ports = [int(p.strip()) for p in args.ports.split(",") if p.strip()]
    results = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(scan_port, args.target, port, args.timeout): port for port in ports}
        for fut in as_completed(futures):
            results.append(fut.result())

    results.sort(key=lambda r: r["port"])
    report = {"target": args.target, "scanned_at": datetime.now(timezone.utc).isoformat(), "results": results}
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    open_ports = [r["port"] for r in results if r["state"] == "open"]
    print(f"Target: {args.target} | Open ports: {open_ports} | Saved: {args.out}")

if __name__ == "__main__":
    main()
