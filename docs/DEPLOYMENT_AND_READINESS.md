<!-- Author: Victor Ibhafidon in collaboration with Muse -->

# Deployment and readiness

## Run locally

```bash
python3 app/server.py
# http://localhost:8790
```

## Run self-hosted with Docker

```bash
cp .env.example .env   # set strong secrets first
docker compose up --build
```

## 90% readiness checklist

Done: inventory and risk scoring, Mosca analysis, NCSC and CNSA 2.0
waves, code and config scanner, live TLS endpoint discovery, CBOM
export and import, CSV import, remediation tickets for Jira and
ServiceNow, vendor dependency letters, NCSC board report, crypto
agility policies, HMAC audit chain, local accounts with RBAC, real
ML-KEM and ML-DSA at every parameter set, CI policy gate CLI, Docker
deployment, tests and CI.

Remaining 10%, honestly: cloud connectors for AWS, Azure and GCP with
customer credentials, AD CS and cert-manager discovery, OIDC and SAML
SSO, SIEM audit export, independent penetration test, SOC 2 or ISO
27001, design partner references, and paid assessment validation.
Those need customer access, budget and time, and are gated by the
30, 60, 90 day validation plan in the pre-mortem.
