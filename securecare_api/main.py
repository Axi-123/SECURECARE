from contextlib import asynccontextmanager, closing
import sqlite3

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException
from . import pilot
from securecare_core import provenance
from securecare_core import AccessControlError, cloud_adapter, get_db_connection, init_db
from . import schemas, security, workflows


@asynccontextmanager
async def lifespan(app):
    init_db()
    provenance.initialize()
    security.init_sessions()
    cloud_adapter.init_cloud_nodes()
    yield


app = FastAPI(title="SecureCare API", version="1.0.0", lifespan=lifespan,
    description="Use login and MFA on the same HTTPS origin. The server sets a Secure, HttpOnly "
                "session cookie. Supply X-SecureCare-Request with value 1 on writes.",
    responses={code: {"model": schemas.Error} for code in (401, 403, 404, 422, 429, 500, 503)})
app.include_router(security.router, prefix="/api/v1")
app.include_router(pilot.router, prefix="/api/v1")
app.include_router(workflows.router, prefix="/api/v1")


@app.middleware("http")
async def private_responses(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


def error(status, message):
    return JSONResponse({"error": message}, status_code=status, headers={"Cache-Control": "no-store"})


@app.exception_handler(HTTPException)
async def http_error(request, exc):
    return error(exc.status_code, exc.detail)


@app.exception_handler(RequestValidationError)
async def invalid_input(request, exc):
    return error(422, "Invalid request")


@app.exception_handler(AccessControlError)
async def denied(request, exc):
    return error(403, "Access denied")


@app.exception_handler(sqlite3.OperationalError)
async def storage_error(request, exc):
    return error(503, "Database unavailable")


@app.exception_handler(Exception)
async def unexpected(request, exc):
    return error(500, "Internal server error")


@app.get("/health", response_model=schemas.Status, tags=["Health"])
def health():
    with closing(get_db_connection()) as db:
        db.execute("SELECT 1 FROM api_sessions LIMIT 1").fetchone()
    return {"status": "ok"}
