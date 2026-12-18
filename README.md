<!-- Author: Victor Ibhafidon in collaboration with Muse -->

# Bastion Shield Quantum Safe

![Bastion Shield Quantum Safe dashboard](docs/dashboard.png)

Post-quantum cryptography transition assessment engine and reference
implementation: cryptographic visibility, risk prioritisation, dependency
mapping, migration planning and crypto agility policy, aligned to the UK
NCSC timelines and NSA CNSA 2.0.

Built for UK regulated mid-size organisations and supply-chain companies
that must show NCSC 2028 discovery evidence to customers, auditors and
insurers. The go-to-market is assessment first: a fixed-price readiness
assessment with this software as the engine and system of record, not a
head-on enterprise platform claim against IBM, SandboxAQ or Keyfactor.
See `docs/PRE_MORTEM_AND_FIX_PLAN.md` for the enterprise adoption
pre-mortem, wedge, integration roadmap and kill criteria behind that
positioning.

The problem it solves: organisations cannot migrate what they cannot see.
RSA and elliptic-curve cryptography sits inside TLS, VPNs, PKI, code
signing, firmware, email and databases. The NCSC expects discovery and a
plan by 2028, highest-priority migration by 1 January 2031 and completion
by 2035. NSA CNSA 2.0 requires ML-KEM-1024 and ML-DSA-87 in new National
Security System acquisitions from 1 January 2027. Hybrid deployment of
ML-KEM and ML-DSA alongside classical algorithms also gives resilience
against classical cryptanalytic attacks on either half, not only against
a future quantum computer.

## Run it

```bash
cd bastion-shield-quantum-safe
python3 app/server.py
```

Open http://localhost:8790

No dependencies. Python 3.10 or newer, standard library only. Data is
stored in `data/quantum_safe.db` (SQLite) and seeded with a fictional
demo organisation on first run.

Options: `python3 app/server.py --port 9000 --host 127.0.0.1`

## What is inside

- **Overview**: readiness, exposure index, quantum-vulnerable count,
  Mosca breaches, top priorities, regulatory timeline.
- **Inventory**: every cryptographic asset scored 0 to 100 from algorithm
  vulnerability, criticality, exposure, data shelf life, harvest-now
  decrypt-later exposure and migration status. Status changes are
  audited. Add your own assets.
- **Discovery scanner**: paste code or config, or scan a local directory.
  Detects RSA, ECDSA, X25519, DH, AES-128, 3DES, SHA-1, MD5, legacy TLS,
  and existing ML-KEM, ML-DSA and SLH-DSA. Import findings into the
  inventory as discovered assets.
- **Migration plan**: assets waved against NCSC dates. Highest priority
  by 1 Jan 2031, the rest planned by 2028 and complete by 2035, hybrid or
  migrated separated out. CRQC year assumption is adjustable in the
  header, because the plan must survive the assumption moving.
- **Dependencies**: which assets block others. PKI roots and HSMs usually
  block everything, so they migrate first.
- **Crypto agility**: policy control plane (hybrid preferred, strict
  CNSA 2.0 scope, legacy ban) with audited toggles, plus the full
  algorithm registry with FIPS references, CNSA 2.0 and NCSC flags.
- **Hybrid lab**: a real X25519 exchange and a real ML-KEM-768
  encapsulation through an HKDF-SHA384 hybrid combiner running live, the
  pattern behind X25519MLKEM768 in TLS 1.3, proving the session key
  depends on both halves.
- **ML-DSA lab**: real ML-DSA-65 key generation, signing, verification
  and tamper checks on a message you type.
- **Real post-quantum cryptography**: `app/pqc.py` implements ML-KEM
  (FIPS 203) at 512, 768 and 1024 and ML-DSA (FIPS 204) at 44, 65 and
  87 in pure Python with no dependencies. Both were verified for
  interoperability against independent reference implementations at
  every parameter set, in both directions: reference encapsulations
  decapsulate here and ours decapsulate there, reference signatures
  verify here and ours verify there.
- **Audit trail**: every change written to an HMAC-linked, tamper-evident
  chain, verified on the page.
- **CBOM export and import**: CycloneDX 1.6 style Cryptographic Bill of
  Materials download, plus import from incumbent platforms and CSV
  inventory import, so the product sits above existing tools.
- **Live TLS discovery**: connect to a real endpoint and inventory its
  protocol, cipher, certificate algorithms and expiry.
- **Evidence and remediation**: NCSC board report download, Jira and
  ServiceNow remediation ticket payloads, vendor dependency letters.
- **Accounts and RBAC**: local users with hashed passwords, sessions and
  viewer, analyst and admin roles. Set `BQS_REQUIRE_AUTH=1` outside
  localhost. OIDC and SAML SSO plug into the same role model.
- **CI policy gate**: `python3 app/cli.py gate ./src` fails the build on
  new quantum-vulnerable cryptography.
- **Docker deployment**: `docker compose up --build` with secrets from
  `.env`, healthcheck and non-root user. See
  `docs/DEPLOYMENT_AND_READINESS.md` for the honest 90% checklist and
  remaining 10%.

## Risk model

Priority score combines algorithm quantum status (vulnerable, weakened,
resistant, broken classically), asset criticality, network exposure,
data shelf life, harvest-now decrypt-later exposure and migration
status. The Mosca inequality (shelf life X plus migration time Y against
years to a cryptographically relevant quantum computer Z) flags assets
where data harvested today could be decrypted before its secrecy life
ends. Those are act-now regardless of score.

## Honest limits

- Demo inventory data is fictional.
- The ML-KEM and ML-DSA implementations are pure Python. They are
  correct and interoperability-verified, but they are not constant-time
  and must not protect production secrets against side-channel
  attackers. Production should use a native library such as liboqs or
  OpenSSL 3.5.
- The scanner is pattern based discovery, a starting point for a real
  inventory, not proof of absence.
- Timelines summarise NCSC guidance and NSA CNSA 2.0 as of December
  2026. Check primary sources before contractual reliance.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## API

`GET /api/health`, `/api/overview`, `/api/assets`, `/api/algorithms`,
`/api/plan`, `/api/timelines`, `/api/dependencies`, `/api/policies`,
`/api/audit`, `/api/cbom`, `/api/lab/hybrid`, `/api/lab/mldsa` (all accept `?crqc_year=`).
`POST /api/assets`, `/api/assets/<id>/status`, `/api/scan/text`,
`/api/scan/directory`, `/api/scan/import`, `/api/policies/<id>/toggle`,
`/api/reset-demo`.
