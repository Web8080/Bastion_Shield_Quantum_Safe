<!-- Author: Victor Ibhafidon in collaboration with Muse -->

# Security

- Production cryptography boundary: validated modules only (OpenSSL 3.5,
  liboqs, cloud KMS or HSM). The pure Python ML-KEM and ML-DSA code in
  `app/pqc.py` is a reference implementation, interoperability-verified
  but not constant-time, and must not protect production secrets.
- Set `BQS_REQUIRE_AUTH=1`, a strong `BQS_ADMIN_PASSWORD` and a long
  random `BQS_AUDIT_KEY` for any non-local deployment.
- Terminate TLS in front of the app (reverse proxy or cloud load
  balancer) and restrict network access to assessment participants.
- Report vulnerabilities privately to the repository owner. Do not open
  public issues with exploit detail.
