# Author: Victor Ibhafidon in collaboration with Muse
"""Local accounts, password hashing, sessions and role-based access.

Enterprise SSO (OIDC and SAML) plugs in at the session layer: an identity
provider assertion maps to the same user record and role model. Local
accounts exist for self-hosted assessment deployments. Authentication is
enforced when BQS_REQUIRE_AUTH=1; the localhost demo defaults to open so
evaluation is frictionless, and that default is labelled in the UI data.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
import time

ROLES = {"viewer": 1, "analyst": 2, "admin": 3}
SESSION_TTL = 8 * 3600

def _hash(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)

def init_auth(conn: sqlite3.Connection) -> None:
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE,
        salt BLOB, password_hash BLOB, role TEXT, created_at REAL);
    CREATE TABLE IF NOT EXISTS sessions (
        token TEXT PRIMARY KEY, user_id INTEGER, expires_at REAL);
    """)
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        email = os.environ.get("BQS_ADMIN_EMAIL", "admin@localhost")
        password = os.environ.get("BQS_ADMIN_PASSWORD", "change-me-on-first-login")
        create_user(conn, email, password, "admin")

def create_user(conn, email: str, password: str, role: str = "analyst") -> int:
    if role not in ROLES:
        raise ValueError(f"Unknown role {role}")
    salt = secrets.token_bytes(16)
    cur = conn.execute(
        "INSERT INTO users (email,salt,password_hash,role,created_at) VALUES (?,?,?,?,?)",
        (email.lower(), salt, _hash(password, salt), role, time.time()))
    return cur.lastrowid

def login(conn, email: str, password: str) -> str | None:
    row = conn.execute("SELECT id,salt,password_hash FROM users WHERE email=?",
                       (email.lower(),)).fetchone()
    if not row:
        _hash(password, b"0" * 16)  # blunt timing difference
        return None
    if not hmac.compare_digest(_hash(password, row[1]), row[2]):
        return None
    token = secrets.token_urlsafe(32)
    conn.execute("INSERT INTO sessions (token,user_id,expires_at) VALUES (?,?,?)",
                 (token, row[0], time.time() + SESSION_TTL))
    return token

def user_for_token(conn, token: str | None) -> dict | None:
    if not token:
        return None
    row = conn.execute(
        "SELECT u.id,u.email,u.role,s.expires_at FROM sessions s "
        "JOIN users u ON u.id=s.user_id WHERE s.token=?", (token,)).fetchone()
    if not row or row[3] < time.time():
        return None
    return {"id": row[0], "email": row[1], "role": row[2]}

def require_role(user: dict | None, minimum: str) -> bool:
    if os.environ.get("BQS_REQUIRE_AUTH") != "1":
        return True
    return bool(user) and ROLES.get(user["role"], 0) >= ROLES[minimum]
