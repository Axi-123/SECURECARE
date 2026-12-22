"""Single-process synthetic demo on a persistent Railway volume."""
import os
from pathlib import Path


def prepare():
    os.umask(0o077)
    if os.environ.get("RAILWAY_VOLUME_MOUNT_PATH") != "/data":
        raise RuntimeError("Attach the SecureCare volume at /data before starting")
    if os.environ.get("SECURECARE_DATA_DIR") != "/data/securecare":
        raise RuntimeError("Unexpected data path")
    folder = Path("/data/securecare")
    folder.mkdir(mode=0o700, exist_ok=True)
    if os.getuid() == 0:
        import pwd
        account = pwd.getpwnam("securecare")
        os.chown(folder, account.pw_uid, account.pw_gid)
        os.setgroups([])
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)
    os.environ["SECURECARE_DEMO_HELPERS"] = "false"


def application():
    from securecare_core import seed_database
    from securecare_api.web import app

    seed_database()
    return app


if __name__ == "__main__":
    prepare()
    import uvicorn
    uvicorn.run(application(), host="0.0.0.0", port=int(os.getenv("PORT", "8000")),
                workers=1, access_log=False, proxy_headers=False)
