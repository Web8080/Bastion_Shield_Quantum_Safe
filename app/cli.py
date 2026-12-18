#!/usr/bin/env python3
# Author: Victor Ibhafidon in collaboration with Muse
"""Command line interface: CI policy gate and discovery scans.

Examples:
  python3 app/cli.py scan ./src            # report findings
  python3 app/cli.py gate ./src            # exit 1 on quantum-vulnerable crypto
  python3 app/cli.py tls example.com       # inventory a live TLS endpoint
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import connectors  # noqa: E402
import engine  # noqa: E402

def main() -> int:
    parser = argparse.ArgumentParser(prog="bastion-shield-quantum-safe")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Scan a directory for cryptography")
    scan.add_argument("path")
    gate = sub.add_parser("gate", help="CI gate: fail on quantum-vulnerable cryptography")
    gate.add_argument("path")
    gate.add_argument("--allow", default="", help="Comma-separated algorithms to allow")
    tls = sub.add_parser("tls", help="Inventory a live TLS endpoint")
    tls.add_argument("host")
    tls.add_argument("--port", type=int, default=443)
    args = parser.parse_args()

    if args.command == "tls":
        print(json.dumps(connectors.scan_tls(args.host, args.port), indent=2))
        return 0
    result = engine.scan_directory(args.path)
    if "error" in result:
        print(result["error"], file=sys.stderr)
        return 2
    findings = result["findings"]
    print(f"Scanned {result['files_scanned']} files, {len(findings)} findings.")
    for f in findings:
        print(f"{f['source']}:{f['line']} {f['algorithm']} "
              f"[{f['quantum_status']}] -> {f['replacement']}")
    if args.command == "gate":
        allowed = {a.strip() for a in args.allow.split(",") if a.strip()}
        blocking = [f for f in findings
                    if f["quantum_status"] in ("vulnerable", "broken-classical")
                    and f["algorithm"] not in allowed]
        if blocking:
            print(f"\nPOLICY GATE FAILED: {len(blocking)} quantum-vulnerable or "
                  f"broken-classical findings. New classical cryptography is blocked; "
                  f"use ML-KEM and ML-DSA hybrid patterns.", file=sys.stderr)
            return 1
        print("\nPOLICY GATE PASSED: no blocking findings.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
