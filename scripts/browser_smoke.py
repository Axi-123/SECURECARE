"""Launch the built UI and API on a private loopback port using disposable synthetic data."""
import base64
from contextlib import closing
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]


def main():
    if not (ROOT / "frontend/dist/index.html").is_file():
        raise SystemExit("Frontend build missing. Run npm --prefix frontend run build first.")
    sys.path.insert(0, str(ROOT))
    from local_web_cert import certificate
    import uvicorn

    with tempfile.TemporaryDirectory() as temp, closing(socket.socket()) as sock:
        os.environ["SECURECARE_DATA_DIR"] = temp
        os.environ["SECURECARE_MASTER_KEK_B64"] = base64.b64encode(secrets.token_bytes(32)).decode()
        for role in ("PATIENT", "PROVIDER", "RESEARCHER", "ADMIN"):
            os.environ[f"SECURECARE_{role}_PASSWORD"] = secrets.token_urlsafe()
            os.environ[f"SECURECARE_{role}_TOTP_SECRET"] = base64.b32encode(secrets.token_bytes(20)).decode()
        from securecare_core import DEMO_USERS, seed_database
        from securecare_api.web import app
        seed_database()
        certificate(Path(temp))
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        config = uvicorn.Config(app, ssl_certfile=str(Path(temp) / "localhost.pem"),
                                ssl_keyfile=str(Path(temp) / "localhost.key"), log_level="warning")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            for _ in range(200):
                if server.started:
                    break
                time.sleep(0.05)
            if not server.started:
                raise RuntimeError("Test server did not start.")
            accounts = {r["role"]: dict(username=r["username"], password=r["password"], key=r["totp_secret"])
                        for r in DEMO_USERS.values()}
            subprocess.run(["node", "smoke.cjs"], cwd=ROOT / "frontend", input=json.dumps(accounts),
                           text=True, check=True, timeout=180,
                           env={**os.environ, "SECURECARE_SMOKE_ORIGIN": f"https://127.0.0.1:{port}"})
        finally:
            server.should_exit = True
            thread.join(10)


if __name__ == "__main__":
    main()
