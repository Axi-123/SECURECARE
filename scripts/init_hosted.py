"""Generate separate deployment variables once, outside the checkout."""
import base64
import os
from pathlib import Path
import secrets


def main():
    private = Path.home() / ".securecare"
    private.mkdir(mode=0o700, exist_ok=True)
    values = {"SECURECARE_MASTER_KEK_B64": base64.b64encode(secrets.token_bytes(32)).decode()}
    for role in ("PATIENT", "PROVIDER", "RESEARCHER", "ADMIN"):
        prefix = f"SECURECARE_{role}"
        values[prefix + "_PASSWORD"] = secrets.token_urlsafe(24)
        values[prefix + "_TOTP_SECRET"] = base64.b32encode(secrets.token_bytes(20)).decode()
    with open(private / "railway.env", "x", opener=lambda path, flags: os.open(path, flags, 0o600)) as out:
        for name, value in values.items():
            out.write(f"{name}={value}\n")
    print("Created private Railway variables under ~/.securecare. Never commit or share this file.")


if __name__ == "__main__":
    main()
