"""Local same-origin entry point for the built React application and API."""
from pathlib import Path

from fastapi import HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .main import app

DIST = Path(__file__).resolve().parents[1] / "frontend" / "dist"
if not (DIST / "index.html").is_file():
    raise RuntimeError("Build the frontend with npm run build before starting SecureCare.")

app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="web-assets")


@app.get("/{route:path}", include_in_schema=False)
def web_page(route: str):
    public = {"", "features", "architecture", "documentation", "about", "signin", "mfa"}
    if route not in public and not route.startswith(("app/", "record/")):
        raise HTTPException(404, "Page unavailable")
    return FileResponse(DIST / "index.html")
