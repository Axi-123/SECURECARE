"""Create private configuration for a fresh, local synthetic-data demo."""
import base64
import os
from pathlib import Path
import secrets


def main():
    root = Path(__file__).resolve().parents[1]
    config = root / ".env"
    if config.exists():
        print("Local configuration already exists.")
        return
    if (root / "data/securecare.db").exists() or any((root / "data").rglob("*.enc.json")):
        raise SystemExit("Existing data found. Restore its original configuration and key.")

    values = {
        "SECURECARE_MASTER_KEK_B64": base64.b64encode(secrets.token_bytes(32)).decode(),
        "SECURECARE_DEMO_HELPERS": "true",
    }
    for role in ("PATIENT", "PROVIDER", "RESEARCHER", "ADMIN"):
        prefix = f"SECURECARE_{role}"
        values[f"{prefix}_PASSWORD"] = secrets.token_urlsafe(24)
        values[f"{prefix}_TOTP_SECRET"] = base64.b32encode(secrets.token_bytes(20)).decode()
    with open(config, "x", opener=lambda path, flags: os.open(path, flags, 0o600)) as output:
        for name, value in values.items():
            output.write(f"{name}={value}\n")
    print("Created private local configuration.")


if __name__ == "__main__":
    main()
