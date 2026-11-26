"""SecureCare Configuration Module.
Provides centralized path configuration, cryptographic defaults, role definitions,
and simulated cloud environment parameters.
"""

from __future__ import annotations
import os
from pathlib import Path
import base64
from dotenv import load_dotenv

# Base Paths
BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env", interpolate=False)
DATA_DIR = Path(os.environ.get("SECURECARE_DATA_DIR") or BASE_DIR / "data")
CLOUD_STORAGE_DIR = DATA_DIR / "cloud_storage"
DATABASE_PATH = DATA_DIR / "securecare.db"
MODEL_PATH = DATA_DIR / "isolation_forest.joblib"

# Ensure runtime directories exist
DATA_DIR.mkdir(parents=True, exist_ok=True)
CLOUD_STORAGE_DIR.mkdir(parents=True, exist_ok=True)
(CLOUD_STORAGE_DIR / "aws").mkdir(parents=True, exist_ok=True)
(CLOUD_STORAGE_DIR / "azure").mkdir(parents=True, exist_ok=True)
(CLOUD_STORAGE_DIR / "gcp").mkdir(parents=True, exist_ok=True)

try:
    MASTER_KEY = base64.b64decode(os.getenv("SECURECARE_MASTER_KEK_B64", ""), validate=True)
except ValueError as exc:
    raise ValueError("SECURECARE_MASTER_KEK_B64 must be valid Base64.") from exc
if len(MASTER_KEY) != 32:
    raise ValueError("Configure a 32-byte SECURECARE_MASTER_KEK_B64. See README.md.")

DEMO_HELPERS = os.getenv("SECURECARE_DEMO_HELPERS", "").lower() == "true"

# Roles
ROLE_PATIENT = "Patient"
ROLE_PROVIDER = "Provider"
ROLE_RESEARCHER = "Researcher"
ROLE_ADMIN = "Administrator"

ALL_ROLES = [ROLE_PATIENT, ROLE_PROVIDER, ROLE_RESEARCHER, ROLE_ADMIN]

# Cloud Provider Names
CLOUD_AWS = "AWS S3"
CLOUD_AZURE = "Azure Blob"
CLOUD_GCP = "Google Cloud Storage"
ALL_CLOUDS = [CLOUD_AWS, CLOUD_AZURE, CLOUD_GCP]

# MFA Issuer
MFA_ISSUER = "SecureCare-ZeroTrust"

# Demo Users Pre-configured with RFC-compliant 160-bit (32 Base32 chars) secrets
DEMO_USERS = {
    "patient_demo": {
        "username": "patient_demo",
        "password": os.getenv("SECURECARE_PATIENT_PASSWORD"),
        "role": ROLE_PATIENT,
        "full_name": "Jane Doe",
        "email": "jane.doe@securecare.local",
        "totp_secret": os.getenv("SECURECARE_PATIENT_TOTP_SECRET"),
    },
    "provider_demo": {
        "username": "provider_demo",
        "password": os.getenv("SECURECARE_PROVIDER_PASSWORD"),
        "role": ROLE_PROVIDER,
        "full_name": "Dr. Alice Smith",
        "email": "dr.smith@securecare.local",
        "totp_secret": os.getenv("SECURECARE_PROVIDER_TOTP_SECRET"),
    },
    "researcher_demo": {
        "username": "researcher_demo",
        "password": os.getenv("SECURECARE_RESEARCHER_PASSWORD"),
        "role": ROLE_RESEARCHER,
        "full_name": "Dr. Bob Vance",
        "email": "bob.vance@securecare.local",
        "totp_secret": os.getenv("SECURECARE_RESEARCHER_TOTP_SECRET"),
    },
    "admin_demo": {
        "username": "admin_demo",
        "password": os.getenv("SECURECARE_ADMIN_PASSWORD"),
        "role": ROLE_ADMIN,
        "full_name": "CyberOps Admin",
        "email": "admin@securecare.local",
        "totp_secret": os.getenv("SECURECARE_ADMIN_TOTP_SECRET"),
    },
}
