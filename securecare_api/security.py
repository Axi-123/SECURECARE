"""Opaque, revocable SQLite sessions shared across API workers."""
from contextlib import closing
from hashlib import sha256
import secrets
import time

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.security import APIKeyCookie
from securecare_core import access_ctrl, audit_ledger, auth_mgr, get_db_connection
from .schemas import Login, MFA, Person, Status

COOKIE = "__Host-securecare"
cookie = APIKeyCookie(name=COOKIE, auto_error=False)
router = APIRouter(prefix="/auth", tags=["Sessions"])


def init_sessions():
    with closing(get_db_connection()) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS api_sessions (
                digest TEXT PRIMARY KEY, username TEXT NOT NULL REFERENCES users(username),
                stage TEXT NOT NULL, expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS api_attempts (
                bucket TEXT PRIMARY KEY, count INTEGER NOT NULL, expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS api_used_codes (
                digest TEXT PRIMARY KEY, expires INTEGER NOT NULL);
        """)


def digest(value):
    return sha256((value or "").encode()).hexdigest()


def write_guard(x_securecare_request: str | None = Header(default=None)):
    """Cross-origin browser forms cannot supply this header. CORS is closed."""
    if x_securecare_request != "1":
        raise HTTPException(403, "Request header required")


def issue(db, username, stage, lifetime, response):
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    db.execute("DELETE FROM api_sessions WHERE expires <= ?", (now,))
    db.execute("INSERT INTO api_sessions VALUES (?, ?, ?, ?)",
               (digest(token), username, stage, now + lifetime))
    response.set_cookie(COOKIE, token, max_age=lifetime, secure=True, httponly=True, samesite="strict")


def principal(token=Depends(cookie)):
    with closing(get_db_connection()) as db:
        user = db.execute("""
            SELECT u.username, u.full_name, u.role FROM api_sessions s
            JOIN users u ON u.username=s.username
            WHERE s.digest=? AND s.stage='active' AND s.expires>? AND u.is_active=1
        """, (digest(token), int(time.time()))).fetchone()
    if user is None:
        raise HTTPException(401, "Authentication required")
    return dict(user)


def permit(*actions):
    def authorize(user=Depends(principal)):
        if not any(access_ctrl.is_action_allowed_for_role(user["role"], action) for action in actions):
            raise HTTPException(403, "Access denied")
        return user
    return Depends(authorize)


def limit_attempts(buckets):
    now = int(time.time())
    with closing(get_db_connection()) as db, db:
        db.execute("DELETE FROM api_attempts WHERE expires <= ?", (now,))
        for bucket, limit in buckets:
            key = digest(bucket)
            db.execute("""INSERT INTO api_attempts VALUES (?, 1, ?)
                ON CONFLICT(bucket) DO UPDATE SET count=count+1""", (key, now + 300))
            if db.execute("SELECT count FROM api_attempts WHERE bucket=?", (key,)).fetchone()[0] > limit:
                raise HTTPException(429, "Too many attempts")


@router.post("/login", response_model=Status, dependencies=[Depends(write_guard)])
def login(body: Login, request: Request, response: Response, token=Depends(cookie)):
    username = body.username.strip()
    limit_attempts([(f"ip:{request.client.host}", 100), (f"user:{username}", 12)])
    user = auth_mgr.authenticate_credentials(username, body.password.get_secret_value())
    if not user:
        raise HTTPException(401, "Invalid credentials")
    with closing(get_db_connection()) as db, db:
        db.execute("DELETE FROM api_sessions WHERE digest=?", (digest(token),))
        issue(db, username, "pending", 300, response)
    return {"status": "mfa_required"}


@router.post("/mfa", response_model=Person, dependencies=[Depends(write_guard)])
def verify(body: MFA, response: Response, token=Depends(cookie)):
    now = int(time.time())
    with closing(get_db_connection()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("""SELECT u.* FROM api_sessions s JOIN users u ON u.username=s.username
            WHERE s.digest=? AND s.stage='pending' AND s.expires>? AND u.is_active=1""",
            (digest(token), now)).fetchone()
        if not row:
            raise HTTPException(401, "Login required")
        # Consume on every attempt, including failure.
        db.execute("DELETE FROM api_sessions WHERE digest=?", (digest(token),))
        db.execute("DELETE FROM api_used_codes WHERE expires<=?", (now,))
        accepted = auth_mgr.verify_totp(row["totp_secret"], body.code)
        if accepted:
            replay_key = digest(row["totp_secret"] + ":" + body.code)
            accepted = db.execute("INSERT OR IGNORE INTO api_used_codes VALUES (?, ?)",
                                  (replay_key, now + 90)).rowcount == 1
        if accepted:
            issue(db, row["username"], "active", 1800, response)
    if not accepted:
        raise HTTPException(401, "Invalid authentication code")
    audit_ledger.log_event(row["username"], row["role"], "API_LOGIN", "AUTH", "SESSION", "SUCCESS")
    return dict(row)


@router.get("/me", response_model=Person)
def me(user=Depends(principal)):
    return user


@router.post("/logout", response_model=Status, dependencies=[Depends(write_guard)])
def logout(response: Response, token=Depends(cookie)):
    with closing(get_db_connection()) as db, db:
        db.execute("DELETE FROM api_sessions WHERE digest=?", (digest(token),))
    response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="strict")
    return {"status": "signed_out"}
