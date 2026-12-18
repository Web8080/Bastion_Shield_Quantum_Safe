# Author: Victor Ibhafidon in collaboration with Muse
"""Discovery connectors, imports, remediation exports and evidence reports.

Agentless first, per the approved fix plan: live TLS endpoint scanning,
CycloneDX CBOM import from incumbent platforms, CSV inventory import,
Jira and ServiceNow remediation ticket payloads, vendor dependency
letters and an NCSC evidence board report.
"""
from __future__ import annotations

import csv
import io
import json
import socket
import ssl
from datetime import datetime, timezone

# Signature and public-key algorithm OIDs seen in X.509 certificates.
OID_ALGORITHMS = {
    "1.2.840.113549.1.1.1": "RSA-2048",
    "1.2.840.113549.1.1.11": "RSA-2048",   # sha256WithRSAEncryption
    "1.2.840.113549.1.1.12": "RSA-4096",   # sha384WithRSAEncryption (size unknown, conservative)
    "1.2.840.113549.1.1.10": "RSA-2048",   # RSASSA-PSS
    "1.2.840.10045.2.1": "ECDSA P-256",    # id-ecPublicKey
    "1.2.840.10045.4.3.2": "ECDSA P-256",  # ecdsa-with-SHA256
    "1.2.840.10045.4.3.3": "ECDSA P-384",  # ecdsa-with-SHA384
    "1.3.101.112": "Ed25519",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}

def _der_oids(data: bytes) -> list[str]:
    """Extract OID strings from DER bytes with a tolerant TLV walk."""
    oids = []

    def read_len(buf, i):
        first = buf[i]; i += 1
        if first < 0x80:
            return first, i
        n = first & 0x7F
        return int.from_bytes(buf[i:i + n], "big"), i + n

    def walk(buf, start, end, depth=0):
        i = start
        while i < end and depth < 12:
            if i + 2 > end:
                return
            tag = buf[i]; i += 1
            if tag & 0x1F == 0x1F:  # multi-byte tag, skip
                while i < end and buf[i] & 0x80:
                    i += 1
                i += 1
            try:
                length, i = read_len(buf, i)
            except Exception:
                return
            content_end = min(i + length, end)
            if tag == 0x06 and length > 0:  # OID
                raw = buf[i:content_end]
                parts = [raw[0] // 40, raw[0] % 40]
                value = 0
                for byte in raw[1:]:
                    value = (value << 7) | (byte & 0x7F)
                    if not byte & 0x80:
                        parts.append(value); value = 0
                oids.append(".".join(str(p) for p in parts))
            elif tag & 0x20:  # constructed
                walk(buf, i, content_end, depth + 1)
            i = content_end

    walk(data, 0, len(data))
    return oids

def scan_tls(host: str, port: int = 443, timeout: float = 8.0, verify: bool = True) -> dict:
    """Connect to a live TLS endpoint and inventory what it presents.

    Reports negotiated protocol and cipher, certificate issuer, expiry
    and the signature/public-key algorithms found in the certificate.
    Hybrid post-quantum key exchange cannot be proven from a standard
    Python TLS client, so that field is reported as not observable
    rather than guessed.
    """
    host = host.strip().replace("https://", "").replace("http://", "").split("/")[0]
    if ":" in host and not host.startswith("["):
        maybe_host, maybe_port = host.rsplit(":", 1)
        if maybe_port.isdigit():
            host, port = maybe_host, int(maybe_port)
    context = ssl.create_default_context()
    if not verify:
        # Assessment of internal endpoints with self-signed certificates.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
            der = tls.getpeercert(binary_form=True)
            cipher = tls.cipher()
            version = tls.version()
    oids = _der_oids(der)
    algorithms = []
    for oid in oids:
        name = OID_ALGORITHMS.get(oid)
        if name and name not in algorithms:
            algorithms.append(name)
    expires = cert.get("notAfter", "")
    days_left = None
    try:
        expiry = datetime.strptime(expires, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days_left = (expiry - datetime.now(timezone.utc)).days
    except (ValueError, TypeError):
        pass
    issuer = dict(x[0] for x in cert.get("issuer", ())).get("organizationName", "")
    subject = dict(x[0] for x in cert.get("subject", ())).get("commonName", host)
    return {
        "host": host, "port": port, "tls_version": version,
        "cipher": cipher[0] if cipher else "",
        "cipher_bits": cipher[2] if cipher else None,
        "subject": subject, "issuer": issuer, "expires": expires,
        "days_until_expiry": days_left,
        "certificate_algorithms": algorithms or ["Unknown"],
        "algorithm_oids": [o for o in oids if o in OID_ALGORITHMS],
        "hybrid_pqc_key_exchange": "not observable from a standard TLS client, verify at the terminator",
        "asset": {
            "name": f"TLS endpoint {host}:{port}", "system": "Network discovery",
            "algorithm": (algorithms[0] if algorithms else "RSA-2048"),
            "protocol": "TLS", "protocol_version": version.replace("TLSv", "") if version else "",
            "criticality": "high", "exposure": "internet", "shelf_life_years": 10,
            "migration_years": 1.5, "harvest_now_decrypt_later": 1,
            "status": "discovered", "owner": "Unassigned", "vendor": issuer,
            "depends_on": "",
        },
    }

def parse_cbom(document: dict) -> list[dict]:
    """Import a CycloneDX CBOM from an incumbent platform into assets."""
    assets = []
    for comp in document.get("components", []):
        if comp.get("type") != "cryptographic-asset":
            continue
        props = {p.get("name"): p.get("value") for p in comp.get("properties", [])}
        crypto = comp.get("cryptoProperties", {})
        alg_props = crypto.get("algorithmProperties", {})
        assets.append({
            "name": comp.get("name", "Imported asset"),
            "system": alg_props.get("executionEnvironment", "CBOM import"),
            "algorithm": alg_props.get("parameterSetIdentifier", "Unknown"),
            "protocol": crypto.get("protocolProperties", {}).get("type", ""),
            "protocol_version": crypto.get("protocolProperties", {}).get("version", ""),
            "criticality": props.get("criticality", "high"),
            "exposure": props.get("exposure", "internal"),
            "shelf_life_years": float(props.get("shelf-life-years", 10)),
            "migration_years": float(props.get("migration-years", 2)),
            "harvest_now_decrypt_later": 1,
            "status": props.get("migration-status", "discovered"),
            "owner": props.get("owner", "Unassigned"),
            "vendor": alg_props.get("implementationPlatform", ""),
            "depends_on": props.get("depends-on", ""),
        })
    return assets

def parse_csv_inventory(text: str) -> list[dict]:
    """Import a CSV inventory. Required column: name, algorithm."""
    reader = csv.DictReader(io.StringIO(text))
    assets = []
    for row in reader:
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        if not row.get("name") or not row.get("algorithm"):
            continue
        assets.append({
            "name": row["name"], "system": row.get("system", "CSV import"),
            "algorithm": row["algorithm"], "protocol": row.get("protocol", ""),
            "protocol_version": row.get("protocol_version", ""),
            "criticality": row.get("criticality", "high") or "high",
            "exposure": row.get("exposure", "internal") or "internal",
            "shelf_life_years": float(row.get("shelf_life_years") or 10),
            "migration_years": float(row.get("migration_years") or 2),
            "harvest_now_decrypt_later": 1 if row.get("harvest_now_decrypt_later", "1") in ("1", "true", "yes") else 0,
            "status": row.get("status", "discovered") or "discovered",
            "owner": row.get("owner", "Unassigned"), "vendor": row.get("vendor", ""),
            "depends_on": row.get("depends_on", ""),
        })
    return assets

def remediation_tickets(scored_assets: list[dict], system: str = "jira") -> list[dict]:
    """Turn findings into owned remediation tickets, not just a report."""
    tickets = []
    for a in scored_assets:
        if a.get("status") in ("migrated", "hybrid-deployed", "retired"):
            continue
        risk = a["risk"]
        due = "2031-01-01" if risk["score"] >= 50 else "2035-01-01"
        summary = f"Migrate {a['name']} from {a['algorithm']} to {risk['replacement']}"
        description = (
            f"System: {a.get('system')}. Owner: {a.get('owner')}. "
            f"Priority score {risk['score']} ({risk['band']}). {risk['phase']}. "
            f"Mosca: shelf life {risk['mosca']['shelf_life_years']} years plus migration "
            f"{risk['mosca']['migration_years']} years against CRQC assumption "
            f"{risk['mosca']['crqc_year_assumption']}. {risk['mosca']['verdict']}")
        if system == "servicenow":
            tickets.append({"short_description": summary, "description": description,
                            "assignment_group": a.get("owner", ""), "due_date": due,
                            "priority": "1" if risk["score"] >= 70 else "2" if risk["score"] >= 50 else "3",
                            "category": "post-quantum migration"})
        else:
            tickets.append({"summary": summary, "description": description,
                            "assignee": a.get("owner", ""), "duedate": due,
                            "priority": "Highest" if risk["score"] >= 70 else "High" if risk["score"] >= 50 else "Medium",
                            "labels": ["pqc-migration", "ncsc-2028"]})
    return tickets

def vendor_letters(scored_assets: list[dict]) -> list[dict]:
    """Dependency letters to vendors, generated from the inventory."""
    by_vendor: dict[str, list[dict]] = {}
    for a in scored_assets:
        vendor = (a.get("vendor") or "").strip()
        if vendor and a.get("status") not in ("migrated", "retired"):
            by_vendor.setdefault(vendor, []).append(a)
    letters = []
    for vendor, items in sorted(by_vendor.items()):
        lines = [f"Dear {vendor} team,", "",
                 "We are completing our cryptographic discovery and initial migration "
                 "plan against the UK NCSC post-quantum timelines: discovery and plan "
                 "by 2028, highest-priority migration by 1 January 2031, complete by "
                 "2035. The following systems we operate depend on your products:", ""]
        for a in items:
            lines.append(f"- {a['name']} ({a.get('system')}), currently {a['algorithm']}, "
                         f"migration status {a.get('status')}")
        lines += ["",
                  "Please confirm: (1) your ML-KEM and ML-DSA support roadmap with dates, "
                  "(2) hybrid classical plus post-quantum options during transition, "
                  "(3) FIPS 140-3 validated module status, (4) CBOM export availability, "
                  "and (5) end-of-support dates for configurations that cannot support "
                  "post-quantum cryptography.",
                  "", "Thank you."]
        letters.append({"vendor": vendor, "systems": len(items), "letter": "\n".join(lines)})
    return letters

def board_report(org: str, posture: dict, plan: dict) -> str:
    """NCSC evidence board report in markdown."""
    lines = [
        f"# Post-quantum readiness board report: {org}",
        "",
        f"Generated {datetime.now(timezone.utc).strftime('%d %B %Y')} by Bastion Shield Quantum Safe.",
        "",
        "## Executive summary",
        "",
        f"- Cryptographic assets inventoried: {posture['total_assets']}",
        f"- Quantum-vulnerable assets: {posture['quantum_vulnerable']}",
        f"- Hybrid deployed or migrated: {posture['hybrid_or_migrated']} "
        f"({posture['readiness_percent']}%)",
        f"- Exposure index: {posture['exposure_index']} of 100",
        f"- Mosca breaches (act now): {posture['mosca_breaches']}",
        "",
        "## NCSC milestone position",
        "",
        "- By 2028: discovery and assessment complete, initial migration plan, "
        "suppliers told what is needed. This report and the accompanying CBOM are "
        "the evidence artefacts for that milestone.",
        "- By 1 January 2031: highest-priority migration complete. "
        f"{len(plan['waves']['wave_2_by_2031_highest_priority'])} assets are in this wave.",
        "- By 2035: migration complete. "
        f"{len(plan['waves']['wave_3_by_2035_complete'])} assets are in the completion wave, "
        f"{len(plan['waves']['done_or_hybrid'])} are hybrid or migrated.",
        "",
        "## Top priorities",
        "",
    ]
    for a in posture["top_priorities"]:
        lines.append(f"- {a['name']} ({a['algorithm']}, score {a['risk']['score']}): "
                     f"{a['risk']['replacement']}. Owner {a.get('owner')}.")
    lines += ["", "## Method and limits", "",
              "Priority scoring combines algorithm quantum status, criticality, exposure, "
              "data shelf life, harvest-now decrypt-later exposure and migration status. "
              "Mosca analysis uses a CRQC assumption year stated in the platform. "
              "Discovery coverage depends on connected sources; manual inventory alone "
              "is not evidence of absence.", ""]
    return "\n".join(lines)
