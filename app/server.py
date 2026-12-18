#!/usr/bin/env python3
# Author: Victor Ibhafidon in collaboration with Muse
"""Bastion Shield Quantum Safe - post-quantum cryptography transition platform.

Visibility, risk, dependencies and migration execution for the NCSC and
NSA CNSA 2.0 timelines. Standard library only.

Run:  python3 app/server.py [--port 8790]
Then: http://localhost:8790
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sqlite3
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import auth  # noqa: E402
import connectors  # noqa: E402
import engine  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC = os.path.join(ROOT, "app", "static")
DB_PATH = os.environ.get("BQS_DB", os.path.join(ROOT, "data", "quantum_safe.db"))
AUDIT_KEY = os.environ.get("BQS_AUDIT_KEY", "local-demo-audit-key-change-me").encode()
_lock = threading.Lock()

SEED_ASSETS = [
    # name, system, algorithm, protocol, version, criticality, exposure, shelf, migration_yrs, hndl, status, owner, vendor, depends_on
    ("Customer web TLS", "Online banking portal", "X25519", "TLS", "1.3", "critical", "internet", 15, 1.5, 1, "in-progress", "Platform Engineering", "Cloudflare edge", "Internal PKI"),
    ("API mTLS partner gateway", "Partner API gateway", "ECDH P-256", "TLS", "1.3", "critical", "partner", 12, 2, 1, "planned", "API Platform", "Kong", "Internal PKI"),
    ("Internal PKI root CA", "PKI", "RSA-4096", "X.509", "v3", "critical", "internal", 25, 3, 0, "discovered", "Security Engineering", "Microsoft AD CS", "HSM cluster"),
    ("Internal PKI issuing CA", "PKI", "RSA-2048", "X.509", "v3", "critical", "internal", 15, 2, 0, "planned", "Security Engineering", "Microsoft AD CS", "Internal PKI root CA"),
    ("HSM cluster", "Key management", "RSA-4096", "PKCS#11", "2.40", "critical", "isolated", 20, 3, 0, "not-started", "Security Engineering", "Thales Luna", ""),
    ("Site-to-site VPN", "Network", "DH-2048", "IKEv2", "2", "high", "internet", 10, 1, 1, "not-started", "Network Engineering", "Palo Alto", "Internal PKI"),
    ("Remote access VPN", "Network", "ECDH P-256", "IKEv2", "2", "high", "internet", 8, 1, 1, "in-progress", "Network Engineering", "Palo Alto", "Internal PKI"),
    ("Code signing pipeline", "CI/CD", "ECDSA P-256", "Sigstore", "1", "critical", "internal", 20, 1.5, 0, "planned", "Developer Platform", "GitHub Actions", "HSM cluster"),
    ("Firmware signing, payment terminals", "Payments hardware", "RSA-2048", "Proprietary", "1", "critical", "partner", 15, 4, 0, "discovered", "Payments Engineering", "Terminal vendor", "HSM cluster"),
    ("Database encryption at rest", "Core banking database", "AES-128", "TDE", "1", "critical", "internal", 20, 1, 0, "planned", "Data Platform", "Oracle", "HSM cluster"),
    ("Backup archive encryption", "Backup platform", "AES-256", "Proprietary", "2", "high", "isolated", 25, 0.5, 0, "migrated", "Infrastructure", "Veeam", "HSM cluster"),
    ("S/MIME executive email", "Email", "RSA-2048", "S/MIME", "4", "high", "internet", 15, 2, 1, "not-started", "Workplace IT", "Microsoft 365", "Internal PKI"),
    ("SSH bastion access", "Infrastructure access", "Ed25519", "SSH", "2", "high", "partner", 5, 0.5, 0, "in-progress", "Infrastructure", "OpenSSH", "Internal PKI"),
    ("Legacy mainframe file transfer", "Mainframe integration", "3DES", "FTPS", "1", "medium", "partner", 10, 3, 1, "discovered", "Core Systems", "IBM z/OS", ""),
    ("Public website TLS", "Marketing site", "X25519", "TLS", "1.3", "medium", "internet", 3, 0.5, 1, "hybrid-deployed", "Digital", "Cloudflare", ""),
    ("Quantum-safe pilot service", "Innovation lab", "ML-KEM-768", "TLS", "1.3", "low", "internal", 10, 0.5, 0, "hybrid-deployed", "Security Engineering", "OpenSSL 3.5", "Internal PKI"),
    ("Document signing service", "Digital signatures", "ML-DSA-65", "PAdES", "1", "high", "partner", 20, 1, 0, "in-progress", "Digital", "Internal build", "HSM cluster"),
    ("Password hashing, legacy app", "Legacy CRM", "SHA-1", "Proprietary", "1", "medium", "internal", 10, 1, 0, "discovered", "CRM Team", "Internal build", ""),
]

SEED_POLICIES = [
    ("TLS key establishment", "X25519MLKEM768 hybrid preferred, X25519 fallback until 2028, ML-KEM-768 only after 2031", "hybrid", 1),
    ("Internal signatures", "ML-DSA-65 for new services, ECDSA P-256 dual-sign during transition", "hybrid", 1),
    ("CNSA 2.0 scope systems", "ML-KEM-1024 and ML-DSA-87 only, AES-256, SHA-384 minimum", "strict-pqc", 0),
    ("Data at rest", "AES-256 minimum for data with shelf life over 10 years", "strict-pqc", 1),
    ("Legacy ban", "No new RSA, ECDH, ECDSA, DH, 3DES, SHA-1 or MD5 in new designs from 2027", "ban-legacy", 1),
]

def db() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db() -> None:
    with _lock, db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS assets (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, system TEXT,
            algorithm TEXT, protocol TEXT, protocol_version TEXT,
            criticality TEXT, exposure TEXT, shelf_life_years REAL,
            migration_years REAL, harvest_now_decrypt_later INTEGER,
            status TEXT, owner TEXT, vendor TEXT, depends_on TEXT,
            created_at TEXT, updated_at TEXT);
        CREATE TABLE IF NOT EXISTS policies (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, rule TEXT,
            mode TEXT, enabled INTEGER, updated_at TEXT);
        CREATE TABLE IF NOT EXISTS audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, actor TEXT,
            action TEXT, detail TEXT, prev_hash TEXT, entry_hash TEXT);
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, source TEXT,
            files_scanned INTEGER, findings INTEGER);
        """)
        auth.init_auth(conn)
        if conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0] == 0:
            now = datetime.now(timezone.utc).isoformat()
            for row in SEED_ASSETS:
                conn.execute(
                    "INSERT INTO assets (name,system,algorithm,protocol,protocol_version,"
                    "criticality,exposure,shelf_life_years,migration_years,"
                    "harvest_now_decrypt_later,status,owner,vendor,depends_on,created_at,updated_at)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (*row, now, now))
            for name, rule, mode, enabled in SEED_POLICIES:
                conn.execute("INSERT INTO policies (name,rule,mode,enabled,updated_at) VALUES (?,?,?,?,?)",
                             (name, rule, mode, enabled, now))
            audit(conn, "system", "seed", "Demo organisation inventory seeded (fictional data)")

def audit(conn, actor: str, action: str, detail: str) -> None:
    prev = conn.execute("SELECT entry_hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = prev[0] if prev else "GENESIS"
    ts = datetime.now(timezone.utc).isoformat()
    entry_hash = hmac.new(AUDIT_KEY, f"{prev_hash}|{ts}|{actor}|{action}|{detail}".encode(),
                          hashlib.sha256).hexdigest()
    conn.execute("INSERT INTO audit (ts,actor,action,detail,prev_hash,entry_hash) VALUES (?,?,?,?,?,?)",
                 (ts, actor, action, detail, prev_hash, entry_hash))

def verify_audit(conn) -> dict:
    rows = conn.execute("SELECT * FROM audit ORDER BY id").fetchall()
    prev = "GENESIS"
    for r in rows:
        expect = hmac.new(AUDIT_KEY, f"{prev}|{r['ts']}|{r['actor']}|{r['action']}|{r['detail']}".encode(),
                          hashlib.sha256).hexdigest()
        if expect != r["entry_hash"] or r["prev_hash"] != prev:
            return {"valid": False, "entries": len(rows), "broken_at": r["id"]}
        prev = r["entry_hash"]
    return {"valid": True, "entries": len(rows), "broken_at": None}

def assets(conn) -> list[dict]:
    return [dict(r) for r in conn.execute("SELECT * FROM assets ORDER BY id")]

def migration_plan(conn, crqc_year: int) -> dict:
    scored = []
    for a in assets(conn):
        risk = engine.score_asset(a, crqc_year)
        scored.append({**a, "risk": risk})
    waves = {"wave_1_by_2028_discovery": [], "wave_2_by_2031_highest_priority": [],
             "wave_3_by_2035_complete": [], "done_or_hybrid": []}
    for a in scored:
        if a["status"] in ("migrated", "hybrid-deployed", "retired"):
            waves["done_or_hybrid"].append(a)
        elif a["risk"]["score"] >= 50 or (a["risk"]["mosca"]["already_too_late"]
                                          and a["risk"]["quantum_status"] == "vulnerable"):
            waves["wave_2_by_2031_highest_priority"].append(a)
        elif a["risk"]["score"] >= 25:
            waves["wave_3_by_2035_complete"].append(a)
        else:
            waves["wave_3_by_2035_complete"].append(a)
    for wave in waves.values():
        wave.sort(key=lambda a: -a["risk"]["score"])
    return {"crqc_year_assumption": crqc_year, "timelines": engine.TIMELINES, "waves": waves}

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # quieter logs
        sys.stderr.write("%s %s\n" % (self.command, self.path))

    def send_json(self, obj, status=200, download=None):
        body = json.dumps(obj, indent=2).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        if download:
            self.send_header("Content-Disposition", f'attachment; filename="{download}"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length", 0))
        if length > 5_000_000:
            raise ValueError("Request too large")
        return json.loads(self.rfile.read(length) or b"{}")

    def do_GET(self):
        parsed = urlparse(self.path)
        path, qs = parsed.path, parse_qs(parsed.query)
        crqc = int(qs.get("crqc_year", ["2035"])[0])
        try:
            if path in ("/", "/index.html"):
                return self.serve_static("index.html", "text/html")
            if path.startswith("/static/"):
                name = os.path.basename(path)
                ctype = {"css": "text/css", "js": "application/javascript"}.get(
                    name.rsplit(".", 1)[-1], "text/plain")
                return self.serve_static(name, ctype)
            with db() as conn:
                if path == "/api/health":
                    return self.send_json({"status": "ok", "product": "Bastion Shield Quantum Safe",
                                           "version": "1.0.0", "audit": verify_audit(conn)})
                if path == "/api/overview":
                    return self.send_json(engine.posture(assets(conn), crqc))
                if path == "/api/assets":
                    out = [{**a, "risk": engine.score_asset(a, crqc)} for a in assets(conn)]
                    out.sort(key=lambda a: -a["risk"]["score"])
                    return self.send_json({"assets": out})
                if path == "/api/algorithms":
                    return self.send_json({"algorithms": [vars(a) for a in engine.ALGORITHMS.values()]})
                if path == "/api/plan":
                    return self.send_json(migration_plan(conn, crqc))
                if path == "/api/timelines":
                    return self.send_json({"timelines": engine.TIMELINES})
                if path == "/api/dependencies":
                    rows = assets(conn)
                    edges = [{"from": a["name"], "to": a["depends_on"],
                              "risk": engine.score_asset(a, crqc)["score"]}
                             for a in rows if a["depends_on"]]
                    blockers = {}
                    for e in edges:
                        blockers[e["to"]] = blockers.get(e["to"], 0) + 1
                    return self.send_json({"edges": edges,
                                           "blockers": sorted(blockers.items(), key=lambda x: -x[1])})
                if path == "/api/policies":
                    return self.send_json({"policies": [dict(r) for r in
                                          conn.execute("SELECT * FROM policies ORDER BY id")]})
                if path == "/api/audit":
                    return self.send_json({"verification": verify_audit(conn),
                                           "entries": [dict(r) for r in conn.execute(
                                               "SELECT * FROM audit ORDER BY id DESC LIMIT 100")]})
                if path == "/api/cbom":
                    return self.send_json(engine.cbom(assets(conn), "Demo organisation (fictional)"),
                                          download="cbom.cyclonedx.json")
                if path == "/api/report/board":
                    org = qs.get("org", ["Demo organisation (fictional)"])[0]
                    report = connectors.board_report(
                        org, engine.posture(assets(conn), crqc), migration_plan(conn, crqc))
                    body = ("<!-- Author: Victor Ibhafidon in collaboration with Muse -->\n\n"
                            + report).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/markdown; charset=utf-8")
                    self.send_header("Content-Disposition",
                                     'attachment; filename="pqc-board-report.md"')
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if path == "/api/tickets":
                    system = qs.get("system", ["jira"])[0]
                    scored = [{**a, "risk": engine.score_asset(a, crqc)} for a in assets(conn)]
                    return self.send_json(
                        {"system": system,
                         "tickets": connectors.remediation_tickets(scored, system)},
                        download=f"remediation-tickets-{system}.json")
                if path == "/api/vendor-letters":
                    scored = [{**a, "risk": engine.score_asset(a, crqc)} for a in assets(conn)]
                    return self.send_json({"letters": connectors.vendor_letters(scored)})
                if path == "/api/auth/me":
                    token = self.headers.get("Authorization", "").removeprefix("Bearer ")
                    return self.send_json({"user": auth.user_for_token(conn, token),
                                           "auth_required": os.environ.get("BQS_REQUIRE_AUTH") == "1"})
                if path == "/api/lab/hybrid":
                    return self.send_json(engine.hybrid_lab())
                if path == "/api/auth/login":
                    token = auth.login(conn, str(body.get("email", "")),
                                       str(body.get("password", "")))
                    if not token:
                        return self.send_json({"error": "Invalid credentials"}, 401)
                    audit(conn, str(body.get("email", "")), "auth.login", "Local account login")
                    return self.send_json({"token": token})
                if path == "/api/scan/tls":
                    result = connectors.scan_tls(str(body.get("host", "")),
                                                 int(body.get("port", 443)),
                                                 verify=bool(body.get("verify", True)))
                    audit(conn, "user", "scan.tls",
                          f"{result['host']}:{result['port']} {result['tls_version']} "
                          f"{result['certificate_algorithms']}")
                    return self.send_json(result)
                if path in ("/api/import/cbom", "/api/import/csv"):
                    imported = (connectors.parse_cbom(body.get("document", {}))
                                if path.endswith("cbom")
                                else connectors.parse_csv_inventory(str(body.get("text", ""))))
                    now = datetime.now(timezone.utc).isoformat()
                    fields = ["name", "system", "algorithm", "protocol", "protocol_version",
                              "criticality", "exposure", "shelf_life_years", "migration_years",
                              "harvest_now_decrypt_later", "status", "owner", "vendor", "depends_on"]
                    for item in imported:
                        conn.execute(
                            f"INSERT INTO assets ({','.join(fields)},created_at,updated_at)"
                            f" VALUES ({','.join('?' * len(fields))},?,?)",
                            (*[item.get(f, "") for f in fields], now, now))
                    audit(conn, "user", "import", f"{path}: {len(imported)} assets")
                    return self.send_json({"created": len(imported)})
                if path == "/api/lab/mldsa":
                    return self.send_json(engine.mldsa_lab())
            return self.send_json({"error": "Not found"}, 404)
        except Exception as exc:  # noqa: BLE001
            return self.send_json({"error": str(exc)}, 500)

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            body = self.read_json()
            with _lock, db() as conn:
                if path == "/api/assets":
                    now = datetime.now(timezone.utc).isoformat()
                    fields = ["name", "system", "algorithm", "protocol", "protocol_version",
                              "criticality", "exposure", "shelf_life_years", "migration_years",
                              "harvest_now_decrypt_later", "status", "owner", "vendor", "depends_on"]
                    values = [body.get(f, "" if f not in ("shelf_life_years", "migration_years",
                              "harvest_now_decrypt_later") else 0) for f in fields]
                    cur = conn.execute(
                        f"INSERT INTO assets ({','.join(fields)},created_at,updated_at)"
                        f" VALUES ({','.join('?' * len(fields))},?,?)", (*values, now, now))
                    audit(conn, "user", "asset.create", f"{body.get('name')} ({body.get('algorithm')})")
                    return self.send_json({"id": cur.lastrowid}, 201)
                if path.startswith("/api/assets/") and path.endswith("/status"):
                    asset_id = int(path.split("/")[3])
                    status = body.get("status", "")
                    if status not in engine.STATUS_FACTOR:
                        return self.send_json({"error": f"Unknown status {status}"}, 400)
                    conn.execute("UPDATE assets SET status=?, updated_at=? WHERE id=?",
                                 (status, datetime.now(timezone.utc).isoformat(), asset_id))
                    audit(conn, "user", "asset.status", f"asset {asset_id} -> {status}")
                    return self.send_json({"ok": True})
                if path == "/api/scan/text":
                    findings = engine.scan_text(body.get("text", ""), body.get("source", "pasted text"))
                    conn.execute("INSERT INTO scans (ts,source,files_scanned,findings) VALUES (?,?,?,?)",
                                 (datetime.now(timezone.utc).isoformat(), "pasted text", 0, len(findings)))
                    audit(conn, "user", "scan.text", f"{len(findings)} findings")
                    return self.send_json({"findings": findings, "files_scanned": 0})
                if path == "/api/scan/directory":
                    result = engine.scan_directory(body.get("path", ""))
                    if "error" not in result:
                        conn.execute("INSERT INTO scans (ts,source,files_scanned,findings) VALUES (?,?,?,?)",
                                     (datetime.now(timezone.utc).isoformat(), body.get("path", ""),
                                      result["files_scanned"], len(result["findings"])))
                        audit(conn, "user", "scan.directory",
                              f"{body.get('path')}: {result['files_scanned']} files, {len(result['findings'])} findings")
                    return self.send_json(result)
                if path == "/api/scan/import":
                    created = 0
                    now = datetime.now(timezone.utc).isoformat()
                    seen = set()
                    for f in body.get("findings", []):
                        key = (f.get("source"), f.get("algorithm"))
                        if key in seen or f.get("quantum_status") == "resistant":
                            continue
                        seen.add(key)
                        conn.execute(
                            "INSERT INTO assets (name,system,algorithm,protocol,protocol_version,"
                            "criticality,exposure,shelf_life_years,migration_years,"
                            "harvest_now_decrypt_later,status,owner,vendor,depends_on,created_at,updated_at)"
                            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            (f"Discovered: {f.get('algorithm')} in {f.get('source')}",
                             "Discovery scan", f.get("algorithm"), "", "", "high", "internal",
                             10, 2, 1, "discovered", "Unassigned", "", "", now, now))
                        created += 1
                    audit(conn, "user", "scan.import", f"{created} assets imported from scan")
                    return self.send_json({"created": created})
                if path.startswith("/api/policies/") and path.endswith("/toggle"):
                    policy_id = int(path.split("/")[3])
                    row = conn.execute("SELECT enabled, name FROM policies WHERE id=?", (policy_id,)).fetchone()
                    if not row:
                        return self.send_json({"error": "Policy not found"}, 404)
                    new_value = 0 if row[0] else 1
                    conn.execute("UPDATE policies SET enabled=?, updated_at=? WHERE id=?",
                                 (new_value, datetime.now(timezone.utc).isoformat(), policy_id))
                    audit(conn, "user", "policy.toggle", f"{row[1]} -> {'on' if new_value else 'off'}")
                    return self.send_json({"ok": True, "enabled": bool(new_value)})
                if path == "/api/auth/login":
                    token = auth.login(conn, str(body.get("email", "")),
                                       str(body.get("password", "")))
                    if not token:
                        return self.send_json({"error": "Invalid credentials"}, 401)
                    audit(conn, str(body.get("email", "")), "auth.login", "Local account login")
                    return self.send_json({"token": token})
                if path == "/api/scan/tls":
                    result = connectors.scan_tls(str(body.get("host", "")),
                                                 int(body.get("port", 443)),
                                                 verify=bool(body.get("verify", True)))
                    audit(conn, "user", "scan.tls",
                          f"{result['host']}:{result['port']} {result['tls_version']} "
                          f"{result['certificate_algorithms']}")
                    return self.send_json(result)
                if path in ("/api/import/cbom", "/api/import/csv"):
                    imported = (connectors.parse_cbom(body.get("document", {}))
                                if path.endswith("cbom")
                                else connectors.parse_csv_inventory(str(body.get("text", ""))))
                    now = datetime.now(timezone.utc).isoformat()
                    fields = ["name", "system", "algorithm", "protocol", "protocol_version",
                              "criticality", "exposure", "shelf_life_years", "migration_years",
                              "harvest_now_decrypt_later", "status", "owner", "vendor", "depends_on"]
                    for item in imported:
                        conn.execute(
                            f"INSERT INTO assets ({','.join(fields)},created_at,updated_at)"
                            f" VALUES ({','.join('?' * len(fields))},?,?)",
                            (*[item.get(f, "") for f in fields], now, now))
                    audit(conn, "user", "import", f"{path}: {len(imported)} assets")
                    return self.send_json({"created": len(imported)})
                if path == "/api/lab/mldsa":
                    return self.send_json(engine.mldsa_lab(
                        str(body.get("message") or "Bastion Shield Quantum Safe")[:500]))
                if path == "/api/reset-demo":
                    conn.execute("DELETE FROM assets"); conn.execute("DELETE FROM policies")
                    now = datetime.now(timezone.utc).isoformat()
                    for row in SEED_ASSETS:
                        conn.execute(
                            "INSERT INTO assets (name,system,algorithm,protocol,protocol_version,"
                            "criticality,exposure,shelf_life_years,migration_years,"
                            "harvest_now_decrypt_later,status,owner,vendor,depends_on,created_at,updated_at)"
                            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (*row, now, now))
                    for name, rule, mode, enabled in SEED_POLICIES:
                        conn.execute("INSERT INTO policies (name,rule,mode,enabled,updated_at) VALUES (?,?,?,?,?)",
                                     (name, rule, mode, enabled, now))
                    audit(conn, "user", "demo.reset", "Demo inventory reset to seed")
                    return self.send_json({"ok": True})
            return self.send_json({"error": "Not found"}, 404)
        except Exception as exc:  # noqa: BLE001
            return self.send_json({"error": str(exc)}, 500)

    def serve_static(self, name, ctype):
        path = os.path.join(STATIC, name)
        if not os.path.isfile(path):
            return self.send_json({"error": "Not found"}, 404)
        with open(path, "rb") as fh:
            body = fh.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

def main():
    parser = argparse.ArgumentParser(description="Bastion Shield Quantum Safe")
    parser.add_argument("--port", type=int, default=8790)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()
    init_db()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Bastion Shield Quantum Safe running at http://{args.host}:{args.port}")
    print("Demo data is fictional. Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")

if __name__ == "__main__":
    main()
