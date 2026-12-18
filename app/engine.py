# Author: Victor Ibhafidon in collaboration with Muse
"""Core domain engine for Bastion Shield Quantum Safe.

Pure standard library. Contains the algorithm registry, quantum risk
scoring, Mosca inequality assessment, migration recommendations aligned
to NCSC and NSA CNSA 2.0 timelines, a code/config discovery scanner,
CycloneDX CBOM export, and an honest hybrid key-combiner lab.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
from dataclasses import dataclass, field, asdict
from datetime import date

# ---------------------------------------------------------------- registry

@dataclass
class Algorithm:
    name: str
    family: str            # key-establishment | signature | symmetric | hash
    standard: str
    quantum_status: str    # vulnerable | resistant | weakened | broken-classical
    classical_bits: int
    quantum_bits: int
    nist_level: int | None
    cnsa2_approved: bool
    ncsc_recommended: bool
    replacement: str
    notes: str

ALGORITHMS: dict[str, Algorithm] = {a.name: a for a in [
    Algorithm("RSA-2048", "key-establishment", "PKCS#1 / FIPS 186", "vulnerable", 112, 0, None, False, False,
              "ML-KEM-768 (hybrid X25519MLKEM768 for TLS)", "Shor breaks factoring. Deprecated after 2030, disallowed after 2035 (NIST IR 8547)."),
    Algorithm("RSA-4096", "key-establishment", "PKCS#1 / FIPS 186", "vulnerable", 128, 0, None, False, False,
              "ML-KEM-1024 for CNSA 2.0 scope, ML-KEM-768 elsewhere", "Larger keys do not help against Shor, only slow classical attack."),
    Algorithm("ECDH P-256", "key-establishment", "SP 800-56A", "vulnerable", 128, 0, None, False, False,
              "Hybrid X25519MLKEM768, then ML-KEM-768", "Shor breaks discrete log on elliptic curves."),
    Algorithm("X25519", "key-establishment", "RFC 7748", "vulnerable", 128, 0, None, False, False,
              "Hybrid X25519MLKEM768", "Keep as the classical half of a hybrid during transition for classical cryptanalysis resilience."),
    Algorithm("ECDSA P-256", "signature", "FIPS 186-5", "vulnerable", 128, 0, None, False, False,
              "ML-DSA-65 (hybrid with ECDSA during transition)", "Forged signatures once a CRQC exists. Long-lived roots of trust move first."),
    Algorithm("ECDSA P-384", "signature", "FIPS 186-5", "vulnerable", 192, 0, None, False, False,
              "ML-DSA-87 for CNSA 2.0 scope, ML-DSA-65 elsewhere", "CNSA 2.0 requires ML-DSA-87 for National Security Systems."),
    Algorithm("Ed25519", "signature", "FIPS 186-5", "vulnerable", 128, 0, None, False, False,
              "ML-DSA-65", "Quantum-vulnerable despite strong classical security."),
    Algorithm("DSA-2048", "signature", "FIPS 186", "vulnerable", 112, 0, None, False, False,
              "ML-DSA-65", "Deprecated classically as well as quantum-vulnerable."),
    Algorithm("DH-2048", "key-establishment", "SP 800-56A", "vulnerable", 112, 0, None, False, False,
              "ML-KEM-768 hybrid", "Finite-field Diffie-Hellman falls to Shor."),
    Algorithm("ML-KEM-512", "key-establishment", "FIPS 203", "resistant", 128, 128, 1, False, False,
              "ML-KEM-768 preferred for margin", "NIST level 1. NCSC recommends ML-KEM-768 for most use cases."),
    Algorithm("ML-KEM-768", "key-establishment", "FIPS 203", "resistant", 192, 192, 3, False, True,
              "Already quantum-resistant", "NCSC recommended default. Deploy hybrid with X25519 in TLS (X25519MLKEM768)."),
    Algorithm("ML-KEM-1024", "key-establishment", "FIPS 203", "resistant", 256, 256, 5, True, True,
              "Already quantum-resistant", "The only ML-KEM parameter set approved in NSA CNSA 2.0."),
    Algorithm("ML-DSA-44", "signature", "FIPS 204", "resistant", 128, 128, 2, False, False,
              "ML-DSA-65 preferred for margin", "NIST level 2."),
    Algorithm("ML-DSA-65", "signature", "FIPS 204", "resistant", 192, 192, 3, False, True,
              "Already quantum-resistant", "NCSC recommended default for signatures."),
    Algorithm("ML-DSA-87", "signature", "FIPS 204", "resistant", 256, 256, 5, True, True,
              "Already quantum-resistant", "The only ML-DSA parameter set approved in NSA CNSA 2.0."),
    Algorithm("SLH-DSA-128", "signature", "FIPS 205", "resistant", 128, 128, 1, False, True,
              "Already quantum-resistant", "Hash-based, conservative choice. Not in CNSA 2.0. Large signatures."),
    Algorithm("LMS/XMSS", "signature", "SP 800-208", "resistant", 192, 192, 3, True, True,
              "Already quantum-resistant", "Stateful hash-based signatures for firmware and software signing in CNSA 2.0."),
    Algorithm("AES-128", "symmetric", "FIPS 197", "weakened", 128, 64, None, False, False,
              "AES-256", "Grover halves effective strength. Move long-lived data to AES-256."),
    Algorithm("AES-256", "symmetric", "FIPS 197", "resistant", 256, 128, None, True, True,
              "Already quantum-resistant", "CNSA 2.0 approved. Grover still leaves about 128-bit strength."),
    Algorithm("3DES", "symmetric", "SP 800-67", "broken-classical", 112, 56, None, False, False,
              "AES-256-GCM", "Deprecated classically. Remove regardless of quantum timeline."),
    Algorithm("SHA-1", "hash", "FIPS 180-4", "broken-classical", 80, 40, None, False, False,
              "SHA-384 or SHA-512", "Collision attacks are practical classically."),
    Algorithm("SHA-256", "hash", "FIPS 180-4", "weakened", 128, 85, None, False, False,
              "SHA-384 for CNSA 2.0 scope", "Adequate for most uses; CNSA 2.0 requires SHA-384 or SHA-512."),
    Algorithm("SHA-384", "hash", "FIPS 180-4", "resistant", 192, 128, None, True, True,
              "Already quantum-resistant", "CNSA 2.0 approved."),
    Algorithm("MD5", "hash", "RFC 1321", "broken-classical", 64, 32, None, False, False,
              "SHA-384", "Broken classically. Remove immediately."),
]}

# ---------------------------------------------------------------- timelines

TIMELINES = [
    {"authority": "UK NCSC", "date": "2028", "milestone": "Discovery and assessment complete, initial migration plan written, suppliers told what is needed",
     "detail": "Define migration goals, carry out a full discovery exercise, identify highest-priority work, dependencies, investment and long-lived hardware roots of trust."},
    {"authority": "UK NCSC", "date": "2031-01-01", "milestone": "Highest-priority migration complete, infrastructure ready for PQC",
     "detail": "Protect the most critical assets first. Refine the plan into a clear route to full migration by 2035. NCSC restated this date in December 2026."},
    {"authority": "UK NCSC", "date": "2035", "milestone": "Migration complete across all systems, services and products",
     "detail": "No quantum-vulnerable public-key cryptography left in production."},
    {"authority": "NSA CNSA 2.0", "date": "2027-01-01", "milestone": "CNSA 2.0 required in all new National Security System acquisitions",
     "detail": "ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512, LMS/XMSS for firmware signing. Flows down to vendors."},
    {"authority": "NSA CNSA 2.0", "date": "2030-12-31", "milestone": "Equipment and services that cannot support CNSA 2.0 phased out",
     "detail": "Software/firmware signing and traditional networking equipment exclusively CNSA 2.0 by 2030 in the category timetable."},
    {"authority": "NSA CNSA 2.0", "date": "2031-12-31", "milestone": "CNSA 2.0 mandated for use in National Security Systems",
     "detail": "Full quantum resistance for NSS, ahead of the 2035 whole-of-government goal."},
    {"authority": "NIST IR 8547", "date": "2030", "milestone": "RSA, ECDSA, EdDSA, DH and ECDH deprecated after 2030",
     "detail": "Transition to FIPS 203, 204 and 205 standards."},
    {"authority": "NIST IR 8547", "date": "2035", "milestone": "Quantum-vulnerable public-key algorithms disallowed after 2035",
     "detail": "Hard end of classical public-key cryptography in federal standards."},
]

# ---------------------------------------------------------------- risk model

CRITICALITY_WEIGHT = {"critical": 1.0, "high": 0.8, "medium": 0.55, "low": 0.3}
EXPOSURE_WEIGHT = {"internet": 1.0, "partner": 0.75, "internal": 0.45, "isolated": 0.2}
STATUS_FACTOR = {"not-started": 1.0, "discovered": 0.95, "planned": 0.85, "in-progress": 0.6,
                 "hybrid-deployed": 0.25, "migrated": 0.05, "retired": 0.0}

def algorithm_risk(algorithm: str) -> float:
    """0 to 100 base risk from the algorithm itself."""
    a = ALGORITHMS.get(algorithm)
    if a is None:
        return 60.0  # unknown cryptography is itself a finding
    return {"vulnerable": 90.0, "broken-classical": 100.0,
            "weakened": 45.0, "resistant": 5.0}[a.quantum_status]

def mosca(shelf_life_years: float, migration_years: float, crqc_year: int = 2035,
          today: date | None = None) -> dict:
    """Mosca inequality: if X + Y > Z, act now.

    X = how long the data must stay secret, Y = time to migrate,
    Z = years until a cryptographically relevant quantum computer.
    """
    today = today or date.today()
    z = max(crqc_year - today.year, 0)
    total = shelf_life_years + migration_years
    return {
        "shelf_life_years": shelf_life_years,
        "migration_years": migration_years,
        "years_to_crqc_assumption": z,
        "crqc_year_assumption": crqc_year,
        "x_plus_y": round(total, 1),
        "already_too_late": total > z,
        "margin_years": round(z - total, 1),
        "verdict": ("Act now: data harvested today could be decrypted before its secrecy life ends."
                    if total > z else
                    "Inside the window, provided migration starts on plan and the CRQC assumption holds."),
    }

def score_asset(asset: dict, crqc_year: int = 2035) -> dict:
    """Priority score 0 to 100 for one inventory asset."""
    base = algorithm_risk(asset.get("algorithm", ""))
    crit = CRITICALITY_WEIGHT.get(asset.get("criticality", "medium"), 0.55)
    expo = EXPOSURE_WEIGHT.get(asset.get("exposure", "internal"), 0.45)
    shelf = min(float(asset.get("shelf_life_years", 5)), 30) / 30.0
    hndl = 1.0 if asset.get("harvest_now_decrypt_later") else 0.4
    status = STATUS_FACTOR.get(asset.get("status", "not-started"), 1.0)
    raw = base * (0.35 + 0.25 * crit + 0.20 * expo + 0.20 * shelf) * (0.7 + 0.3 * hndl)
    score = round(min(raw, 100.0) * status, 1)
    band = ("critical" if score >= 70 else "high" if score >= 50 else
            "medium" if score >= 30 else "low" if score >= 10 else "minimal")
    a = ALGORITHMS.get(asset.get("algorithm", ""))
    # RSA and ECC serve both key establishment and signatures. Context
    # decides whether the replacement is ML-KEM or ML-DSA.
    context = f"{asset.get('name','')} {asset.get('protocol','')} {asset.get('system','')}".lower()
    signature_context = any(w in context for w in
                            ("signing", "s/mime", "x.509", "root ca", "issuing ca", "pki",
                             "certificate", "pades", "sigstore"))
    replacement = a.replacement if a else "Identify the algorithm, then map to ML-KEM / ML-DSA"
    if a and a.quantum_status == "vulnerable" and signature_context and a.family == "key-establishment":
        replacement = ("ML-DSA-87 for CNSA 2.0 scope, ML-DSA-65 elsewhere (hybrid dual-sign during transition)"
                       if "4096" in a.name or "384" in a.name else
                       "ML-DSA-65 (hybrid dual-sign with classical during transition)")
    m = mosca(float(asset.get("shelf_life_years", 5)),
              float(asset.get("migration_years", 2)), crqc_year)
    # NCSC phase assignment
    if asset.get("status") in ("migrated", "retired", "hybrid-deployed"):
        phase = "Done or hybrid in place, complete by 2035"
    elif score >= 50 or m["already_too_late"]:
        phase = "Highest priority, migrate by 1 Jan 2031 (NCSC)"
    elif score >= 25:
        phase = "Plan by 2028, migrate in the 2031 to 2035 wave"
    else:
        phase = "Complete by 2035 (NCSC)"
    return {
        "score": score, "band": band, "phase": phase, "mosca": m,
        "quantum_status": a.quantum_status if a else "unknown",
        "replacement": replacement,
        "cnsa2_approved": a.cnsa2_approved if a else False,
        "ncsc_recommended": a.ncsc_recommended if a else False,
    }

def posture(assets: list[dict], crqc_year: int = 2035) -> dict:
    scored = [{**a, "risk": score_asset(a, crqc_year)} for a in assets]
    active = [a for a in scored if a.get("status") != "retired"]
    vuln = [a for a in active if a["risk"]["quantum_status"] in ("vulnerable", "broken-classical")]
    migrated = [a for a in active if a.get("status") in ("migrated", "hybrid-deployed")]
    readiness = round(100 * len(migrated) / len(active), 1) if active else 100.0
    exposure_index = round(sum(a["risk"]["score"] for a in active) / len(active), 1) if active else 0.0
    return {
        "total_assets": len(active),
        "quantum_vulnerable": len(vuln),
        "hybrid_or_migrated": len(migrated),
        "readiness_percent": readiness,
        "exposure_index": exposure_index,
        "critical_band": sum(1 for a in active if a["risk"]["band"] == "critical"),
        "high_band": sum(1 for a in active if a["risk"]["band"] == "high"),
        "mosca_breaches": sum(1 for a in active if a["risk"]["mosca"]["already_too_late"]
                              and a["risk"]["quantum_status"] == "vulnerable"),
        "by_status": {s: sum(1 for a in active if a.get("status") == s)
                      for s in sorted({a.get("status", "") for a in active})},
        "by_algorithm": {s: sum(1 for a in active if a.get("algorithm") == s)
                         for s in sorted({a.get("algorithm", "") for a in active})},
        "top_priorities": sorted(active, key=lambda a: -a["risk"]["score"])[:8],
    }

# ---------------------------------------------------------------- scanner

SCAN_PATTERNS: list[tuple[str, str, str]] = [
    # pattern, algorithm label, finding note
    (r"\bRSA\b.{0,20}\b(2048|3072|4096)\b|\brsa[_-]?(2048|3072|4096)\b|generateKeyPair\(['\"]rsa['\"]|RSA\.generate\((2048|3072|4096)\)|KeyPairGenerator\.getInstance\(['\"]RSA['\"]\)",
     "RSA-2048", "RSA key generation or use. Quantum-vulnerable."),
    (r"\bECDSA\b|secp256r1|prime256v1|P-256|nistp256|elliptic\.P256|EC_KEY|ecdsa\.generate",
     "ECDSA P-256", "Elliptic-curve signatures. Quantum-vulnerable."),
    (r"\bsecp384r1\b|P-384|nistp384|elliptic\.P384", "ECDSA P-384", "Elliptic-curve signatures at P-384. Quantum-vulnerable."),
    (r"\bX25519\b|curve25519|Ed25519|ed25519", "X25519", "Curve25519 family. Quantum-vulnerable alone, keep as hybrid classical half."),
    (r"\bDiffieHellman\b|createDiffieHellman|DHParameterSpec|\bdhparam\b", "DH-2048", "Finite-field Diffie-Hellman. Quantum-vulnerable."),
    (r"\bML-?KEM\b|Kyber|kyber768|X25519MLKEM768|ml_kem", "ML-KEM-768", "Post-quantum key establishment present. Good."),
    (r"\bML-?DSA\b|Dilithium|dilithium|ml_dsa", "ML-DSA-65", "Post-quantum signatures present. Good."),
    (r"\bSLH-?DSA\b|SPHINCS|sphincs", "SLH-DSA-128", "Hash-based post-quantum signatures present."),
    (r"aes-128|AES_128|AES/CBC|createCipheriv\(['\"]aes-128", "AES-128", "AES-128 halves under Grover. Prefer AES-256 for long-lived data."),
    (r"aes-256|AES_256|AES/GCM|createCipheriv\(['\"]aes-256", "AES-256", "AES-256 is quantum-resistant for practical purposes."),
    (r"\b3DES\b|DESede|des-ede3", "3DES", "Triple DES is deprecated classically. Remove."),
    (r"\bSHA-?1\b|sha1\(|createHash\(['\"]sha1['\"]\)|MessageDigest\.getInstance\(['\"]SHA-?1['\"]\)",
     "SHA-1", "SHA-1 collisions are practical. Remove."),
    (r"\bMD5\b|md5\(|createHash\(['\"]md5['\"]\)", "MD5", "MD5 is broken classically. Remove."),
    (r"sha-?384|SHA-384|createHash\(['\"]sha384['\"]\)", "SHA-384", "SHA-384 is CNSA 2.0 approved."),
    (r"TLSv1\.[01]\b|SSLv3|TLS1_0|TLS1_1|ssl_protocols\s+TLSv1\.1", "SHA-1",
     "Legacy TLS version configured. Move to TLS 1.3 with hybrid PQC groups."),
    (r"ssl_certificate|BEGIN CERTIFICATE|BEGIN RSA PRIVATE KEY|BEGIN EC PRIVATE KEY",
     "RSA-2048", "Certificate or private key material referenced. Inventory the issuing PKI."),
]

def scan_text(text: str, source: str = "pasted text") -> list[dict]:
    findings = []
    lines = text.splitlines()
    for pattern, algorithm, note in SCAN_PATTERNS:
        rx = re.compile(pattern, re.IGNORECASE)
        for i, line in enumerate(lines, 1):
            if rx.search(line):
                risk = score_asset({"algorithm": algorithm, "criticality": "high",
                                    "exposure": "internal", "shelf_life_years": 10,
                                    "migration_years": 2, "status": "discovered",
                                    "harvest_now_decrypt_later": True})
                findings.append({
                    "source": source, "line": i, "algorithm": algorithm,
                    "note": note, "evidence": line.strip()[:180],
                    "quantum_status": risk["quantum_status"],
                    "replacement": risk["replacement"], "score": risk["score"],
                })
                if len(findings) >= 500:
                    return findings
    return sorted(findings, key=lambda f: -f["score"])

TEXT_EXTENSIONS = {".py", ".js", ".ts", ".java", ".go", ".rs", ".c", ".cpp", ".h",
                   ".conf", ".config", ".yaml", ".yml", ".toml", ".json", ".env",
                   ".sh", ".pem", ".crt", ".key", ".txt", ".md", ".xml", ".properties"}

def scan_directory(root: str, max_files: int = 2000) -> dict:
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        return {"error": f"Not a directory: {root}", "findings": [], "files_scanned": 0}
    findings, scanned = [], 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in
                       (".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build")]
        for name in filenames:
            if os.path.splitext(name)[1].lower() not in TEXT_EXTENSIONS:
                continue
            path = os.path.join(dirpath, name)
            try:
                if os.path.getsize(path) > 2_000_000:
                    continue
                with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                    text = fh.read()
            except OSError:
                continue
            scanned += 1
            findings.extend(scan_text(text, os.path.relpath(path, root)))
            if scanned >= max_files:
                return {"findings": findings, "files_scanned": scanned, "truncated": True}
    return {"findings": findings, "files_scanned": scanned, "truncated": False}

# ---------------------------------------------------------------- CBOM

def cbom(assets: list[dict], org: str = "Demo organisation") -> dict:
    """CycloneDX 1.6 style Cryptographic Bill of Materials."""
    components = []
    for a in assets:
        alg = ALGORITHMS.get(a.get("algorithm", ""))
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto/{a.get('id')}",
            "name": a.get("name"),
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": alg.family if alg else "unknown",
                    "parameterSetIdentifier": a.get("algorithm"),
                    "executionEnvironment": a.get("system"),
                    "implementationPlatform": a.get("vendor"),
                    "nistQuantumSecurityLevel": alg.nist_level if alg else None,
                },
                "protocolProperties": {"type": a.get("protocol"), "version": a.get("protocol_version")},
            },
            "properties": [
                {"name": "quantum-status", "value": alg.quantum_status if alg else "unknown"},
                {"name": "migration-status", "value": a.get("status", "")},
                {"name": "replacement", "value": alg.replacement if alg else ""},
                {"name": "owner", "value": a.get("owner", "")},
                {"name": "criticality", "value": a.get("criticality", "")},
            ],
        })
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"type": "application", "name": org},
                     "tools": [{"vendor": "Bastion Shield Technologies",
                                "name": "Bastion Shield Quantum Safe", "version": "1.0.0"}]},
        "components": components,
    }

# ---------------------------------------------------------------- hybrid lab

_P = 2**255 - 19
_A24 = 121665

def _x25519(scalar: bytes, u: int = 9) -> bytes:
    """RFC 7748 X25519, pure Python. For the lab only, not production."""
    k = bytearray(scalar)
    k[0] &= 248; k[31] &= 127; k[31] |= 64
    n = int.from_bytes(k, "little")
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in range(254, -1, -1):
        bit = (n >> t) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2; z2, z3 = z3, z2
        swap = bit
        A = (x2 + z2) % _P; AA = A * A % _P
        B = (x2 - z2) % _P; BB = B * B % _P
        E = (AA - BB) % _P
        C = (x3 + z3) % _P; D = (x3 - z3) % _P
        DA = D * A % _P; CB = C * B % _P
        x3 = (DA + CB) ** 2 % _P
        z3 = x1 * (DA - CB) ** 2 % _P
        x2 = AA * BB % _P
        z2 = E * (AA + _A24 * E) % _P
    if swap:
        x2, x3 = x3, x2; z2, z3 = z3, z2
    result = x2 * pow(z2, _P - 2, _P) % _P
    return result.to_bytes(32, "little")

def _hkdf_sha384(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha384).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha384).digest()
        out += block; counter += 1
    return out[:length]

def hybrid_lab() -> dict:
    """Run a real X25519 exchange and a real ML-KEM-768 encapsulation
    (FIPS 203, implemented in app/pqc.py and interoperability-verified)
    through a hybrid combiner, the pattern used by X25519MLKEM768 in
    TLS 1.3."""
    import time
    from pqc import MLKEM
    alice_priv, bob_priv = secrets.token_bytes(32), secrets.token_bytes(32)
    alice_pub, bob_pub = _x25519(alice_priv), _x25519(bob_priv)
    classical_a = _x25519(alice_priv, int.from_bytes(bob_pub, "little"))
    classical_b = _x25519(bob_priv, int.from_bytes(alice_pub, "little"))
    kem = MLKEM(768)
    t0 = time.perf_counter()
    ek, dk = kem.keygen()
    pq_secret_enc, ciphertext = kem.encaps(ek)
    pq_secret_dec = kem.decaps(dk, ciphertext)
    kem_ms = round((time.perf_counter() - t0) * 1000, 1)
    pq_secret = pq_secret_enc
    transcript = hashlib.sha384(alice_pub + bob_pub + ciphertext).digest()
    hybrid_key = _hkdf_sha384(classical_a + pq_secret, transcript,
                              b"BastionShieldQuantumSafe X25519MLKEM768 hybrid v1")
    classical_only = _hkdf_sha384(classical_a, transcript, b"classical-only")
    pq_broken = _hkdf_sha384(classical_a + secrets.token_bytes(32), transcript,
                             b"BastionShieldQuantumSafe X25519MLKEM768 hybrid v1")
    classical_broken = _hkdf_sha384(secrets.token_bytes(32) + pq_secret, transcript,
                                    b"BastionShieldQuantumSafe X25519MLKEM768 hybrid v1")
    tampered = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    return {
        "group": "X25519MLKEM768 (TLS 1.3 hybrid pattern)",
        "x25519_agreement_matches": classical_a == classical_b,
        "mlkem": {
            "parameter_set": "ML-KEM-768 (FIPS 203, NIST level 3, NCSC recommended)",
            "encapsulation_key_bytes": len(ek),
            "decapsulation_key_bytes": len(dk),
            "ciphertext_bytes": len(ciphertext),
            "shared_secret_agreement_matches": pq_secret_enc == pq_secret_dec,
            "tampered_ciphertext_implicit_rejection": kem.decaps(dk, tampered) != pq_secret,
            "keygen_encaps_decaps_ms": kem_ms,
            "encapsulation_key_sha384": hashlib.sha384(ek).hexdigest(),
            "ciphertext_sha384": hashlib.sha384(ciphertext).hexdigest(),
        },
        "alice_public_key": alice_pub.hex(),
        "bob_public_key": bob_pub.hex(),
        "classical_shared_secret_sha384": hashlib.sha384(classical_a).hexdigest(),
        "mlkem_shared_secret_sha384": hashlib.sha384(pq_secret).hexdigest(),
        "hybrid_session_key_sha384": hashlib.sha384(hybrid_key).hexdigest(),
        "classical_only_key_sha384": hashlib.sha384(classical_only).hexdigest(),
        "combiner_property": {
            "key_changes_if_pq_half_broken": pq_broken != hybrid_key,
            "key_changes_if_classical_half_broken": classical_broken != hybrid_key,
            "explanation": ("The session key depends on both secrets. An attacker must break "
                            "X25519 classically AND ML-KEM-768 to recover it. That is the "
                            "resilience hybrid deployment buys during transition, against "
                            "quantum attack and against classical cryptanalysis of either half."),
        },
        "implementation_note": ("ML-KEM-768, X25519, HKDF-SHA384 and the combiner are all real and "
                                "run live. The ML-KEM and ML-DSA implementations in app/pqc.py are "
                                "pure Python, interoperability-verified against independent "
                                "reference implementations at every parameter set. Pure Python is "
                                "not constant-time, so use a native library such as liboqs or "
                                "OpenSSL 3.5 for production secrets."),
    }


def mldsa_lab(message: str = "Bastion Shield Quantum Safe migration approved") -> dict:
    """Real ML-DSA-65 key generation, signing and verification (FIPS 204)."""
    import time
    from pqc import MLDSA
    dsa = MLDSA(65)
    t0 = time.perf_counter()
    pk, sk = dsa.keygen()
    keygen_ms = round((time.perf_counter() - t0) * 1000, 1)
    t0 = time.perf_counter()
    sig = dsa.sign(sk, message.encode())
    sign_ms = round((time.perf_counter() - t0) * 1000, 1)
    t0 = time.perf_counter()
    valid = dsa.verify(pk, message.encode(), sig)
    verify_ms = round((time.perf_counter() - t0) * 1000, 1)
    tampered_sig = sig[:-1] + bytes([sig[-1] ^ 1])
    return {
        "parameter_set": "ML-DSA-65 (FIPS 204, NIST level 3, NCSC recommended)",
        "message": message,
        "public_key_bytes": len(pk),
        "secret_key_bytes": len(sk),
        "signature_bytes": len(sig),
        "signature_valid": valid,
        "tampered_message_rejected": not dsa.verify(pk, (message + " (altered)").encode(), sig),
        "tampered_signature_rejected": not dsa.verify(pk, message.encode(), tampered_sig),
        "timings_ms": {"keygen": keygen_ms, "sign": sign_ms, "verify": verify_ms},
        "public_key_sha384": hashlib.sha384(pk).hexdigest(),
        "signature_sha384": hashlib.sha384(sig).hexdigest(),
        "hybrid_note": ("During transition, dual-sign with ML-DSA-65 and ECDSA P-256 so a "
                        "classical break of either scheme alone does not forge signatures. "
                        "CNSA 2.0 scope requires ML-DSA-87."),
    }
