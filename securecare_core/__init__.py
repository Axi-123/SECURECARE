"""SecureCare Core Framework Package.
Independent, reusable security and healthcare data sharing engine.
"""

from securecare_core.config import (
    ROLE_PATIENT,
    ROLE_PROVIDER,
    ROLE_RESEARCHER,
    ROLE_ADMIN,
    CLOUD_AWS,
    CLOUD_AZURE,
    CLOUD_GCP,
    DEMO_USERS,
)
from securecare_core.database import init_db, get_db_connection
from securecare_core.auth import auth_mgr, AuthManager
from securecare_core.rbac import access_ctrl, AccessController, AccessControlError
from securecare_core.crypto import crypto_mgr, CryptoManager
from securecare_core.records import record_mgr, RecordManager
from securecare_core.consent import consent_mgr, ConsentManager
from securecare_core.anomaly_detector import anomaly_detector, AnomalyDetector
from securecare_core.audit import audit_ledger, AuditLedger
from securecare_core.cloud_storage import cloud_adapter, CloudStorageAdapter
from securecare_core.compliance import compliance_monitor, ComplianceMonitor
from securecare_core.synthetic_data import seed_database

__all__ = [
    "ROLE_PATIENT",
    "ROLE_PROVIDER",
    "ROLE_RESEARCHER",
    "ROLE_ADMIN",
    "CLOUD_AWS",
    "CLOUD_AZURE",
    "CLOUD_GCP",
    "DEMO_USERS",
    "init_db",
    "get_db_connection",
    "auth_mgr",
    "AuthManager",
    "access_ctrl",
    "AccessController",
    "AccessControlError",
    "crypto_mgr",
    "CryptoManager",
    "record_mgr",
    "RecordManager",
    "consent_mgr",
    "ConsentManager",
    "anomaly_detector",
    "AnomalyDetector",
    "audit_ledger",
    "AuditLedger",
    "cloud_adapter",
    "CloudStorageAdapter",
    "compliance_monitor",
    "ComplianceMonitor",
    "seed_database",
]
