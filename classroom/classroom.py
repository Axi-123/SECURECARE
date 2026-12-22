"""Standalone classroom process. Never mount these routes in the main service."""
import base64
from contextlib import closing
import os
from pathlib import Path
import secrets
import sys
import tempfile
import time
from typing import Literal


def classroom():
    if any(n.startswith(("securecare_core", "securecare_api")) for n in sys.modules):
        raise RuntimeError("Classroom requires a fresh process")
    if os.getenv("RAILWAY_VOLUME_MOUNT_PATH") or any(k.startswith("SECURECARE_") for k in os.environ):
        raise RuntimeError("Do not attach existing data, credentials or storage")
    expected = os.environ["CLASSROOM_INVITE_SHA256"]
    cutoff = int(os.environ["CLASSROOM_EXPIRES"])
    if len(expected) != 64:
        raise RuntimeError("Missing invitation configuration")
    os.environ["PYTHON_DOTENV_DISABLED"] = "1"
    os.environ["SECURECARE_DATA_DIR"] = tempfile.mkdtemp(prefix="securecare-class-")
    os.environ["SECURECARE_MASTER_KEK_B64"] = base64.b64encode(secrets.token_bytes(32)).decode()
    for role in ("PATIENT", "PROVIDER", "RESEARCHER", "ADMIN"):
        os.environ[f"SECURECARE_{role}_PASSWORD"] = secrets.token_urlsafe(32)
        os.environ[f"SECURECARE_{role}_TOTP_SECRET"] = base64.b32encode(secrets.token_bytes(20)).decode()

    from fastapi import FastAPI, HTTPException, Depends, Response
    from fastapi.responses import FileResponse
    from pydantic import BaseModel, SecretStr
    from securecare_core import seed_database, get_db_connection, audit_ledger
    from securecare_api import security
    from securecare_api.web import app

    seed_database()
    server = FastAPI(lifespan=app.router.lifespan_context, docs_url=None, redoc_url=None, openapi_url=None)
    guard = [Depends(security.write_guard)]
    accounts = {"Patient": "patient_demo", "Provider": "provider_demo",
                "Researcher": "researcher_demo", "Administrator": "admin_demo"}

    class Invite(BaseModel):
        token: SecretStr

    class Selection(BaseModel):
        role: Literal["Patient", "Provider", "Researcher", "Administrator"]

    @server.middleware("http")
    async def headers(request, call_next):
        result = await call_next(request)
        result.headers["Referrer-Policy"] = "no-referrer"
        result.headers["Cache-Control"] = "no-store"
        result.headers["Content-Security-Policy"] = "frame-ancestors 'self'; object-src 'none'; base-uri 'none'"
        return result

    @server.get("/")
    @server.get("/signin")
    def landing():
        return FileResponse(Path(__file__).with_name("classroom.html"))

    @server.post("/classroom/invite", dependencies=guard)
    def accept(body: Invite, response: Response, token=Depends(security.cookie)):
        remaining = min(7200, cutoff - int(time.time()))
        if remaining <= 0 or not secrets.compare_digest(security.digest(body.token.get_secret_value()), expected):
            raise HTTPException(403, "Invalid or expired invitation")
        with closing(get_db_connection()) as db, db:
            db.execute("DELETE FROM api_sessions WHERE digest=?", (security.digest(token),))
            security.issue(db, accounts["Patient"], "classroom", remaining, response)
        return {"ready": True}

    def session(db, token):
        row = db.execute("SELECT stage, expires FROM api_sessions WHERE digest=? AND stage IN ('classroom','active')",
                         (security.digest(token),)).fetchone()
        if not row or min(cutoff, row["expires"]) <= int(time.time()):
            raise HTTPException(401, "Reopen the invitation")
        return row["expires"]

    @server.get("/classroom/session")
    def status(token=Depends(security.cookie)):
        with closing(get_db_connection()) as db:
            return {"expires": session(db, token)}

    @server.post("/classroom/role", dependencies=guard)
    def choose(body: Selection, response: Response, token=Depends(security.cookie)):
        with closing(get_db_connection()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            expiry = session(db, token)
            username = accounts[body.role]
            db.execute("DELETE FROM api_sessions WHERE digest=?", (security.digest(token),))
            security.issue(db, username, "active", expiry - int(time.time()), response)
            audit_ledger.log_event(username, body.role, "CLASSROOM_ROLE", "SESSION",
                                   "CLASSROOM", "SUCCESS", connection=db)
        return {"path": "/app/" + body.role.lower() + "/overview"}

    server.mount("/", app)
    return server


if __name__ == "__main__":
    os.umask(0o077)
    if hasattr(os, "getuid") and os.getuid() == 0:
        import pwd
        guest = pwd.getpwnam("nobody")
        os.setgroups([])
        os.setgid(guest.pw_gid)
        os.setuid(guest.pw_uid)
    import uvicorn
    uvicorn.run(classroom(), host="0.0.0.0", port=int(os.getenv("PORT", "8000")),
                workers=1, access_log=False, proxy_headers=False)
