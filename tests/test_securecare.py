"""Comprehensive Test Suite for SecureCare Core Framework.
Validates:
1. Authentication, password hashing, and PyOTP MFA.
2. Zero-Trust RBAC and unauthorized access denial.
3. AES-256-GCM envelope encryption and tamper rejection.
4. Patient consent grant, check, and revocation.
5. Dynamic access request lifecycle.
6. Isolation Forest anomaly detection and explainable risk scoring.
7. Blockchain-inspired SHA-256 audit ledger and tamper detection.
8. Multicloud storage replication and automatic disaster failover.
9. HIPAA Safe Harbor research de-identification.
"""

from __future__ import annotations
import pytest
import secrets
import tempfile
import shutil
from pathlib import Path
from securecare_core.config import (
    ROLE_PATIENT,
    ROLE_PROVIDER,
    ROLE_RESEARCHER,
    ROLE_ADMIN,
    CLOUD_AWS,
    CLOUD_AZURE,
    CLOUD_GCP,
)
from securecare_core.database import init_db
from securecare_core.auth import AuthManager
from securecare_core.rbac import AccessController, AccessControlError
from securecare_core.crypto import CryptoManager
from securecare_core.records import RecordManager
from securecare_core.consent import ConsentManager
from securecare_core.anomaly_detector import AnomalyDetector
from securecare_core.audit import AuditLedger
from securecare_core.cloud_storage import CloudStorageAdapter
from securecare_core.compliance import ComplianceMonitor


@pytest.fixture
def temp_env():
    """Create isolated temporary environment for tests."""
    temp_dir = tempfile.mkdtemp()
    db_path = Path(temp_dir) / "test_securecare.db"
    storage_root = Path(temp_dir) / "cloud_storage"

    init_db(db_path)
    adapter = CloudStorageAdapter(storage_root=storage_root)
    adapter.init_cloud_nodes(db_path=str(db_path))

    yield {
        "temp_dir": temp_dir,
        "db_path": str(db_path),
        "adapter": adapter,
    }

    shutil.rmtree(temp_dir, ignore_errors=True)


# ==========================================
# 1. AUTHENTICATION & MFA TESTS
# ==========================================
def test_password_hashing_and_verification():
    raw_pwd = secrets.token_urlsafe(24)
    pwd_hash, salt = AuthManager.hash_password(raw_pwd)

    assert pwd_hash != raw_pwd
    assert len(salt) == 32  # 16 bytes hex
    assert AuthManager.verify_password(raw_pwd, pwd_hash, salt) is True
    assert AuthManager.verify_password("WrongPassword!", pwd_hash, salt) is False


def test_totp_mfa_generation_and_validation(temp_env):
    db_path = temp_env["db_path"]
    secret = AuthManager.generate_totp_secret()
    assert len(secret) == 16 or len(secret) == 32

    password = secrets.token_urlsafe(24)
    # Create user
    user = AuthManager.create_user(
        username="mfa_test_user",
        password=password,
        role=ROLE_PATIENT,
        full_name="MFA Test",
        email="mfa@test.local",
        totp_secret=secret,
        db_path=db_path,
    )

    # Current TOTP code should succeed
    current_code = AuthManager.get_current_totp(secret)
    ok, auth_user, msg = AuthManager.authenticate_full(
        "mfa_test_user", password, current_code, db_path=db_path
    )
    assert ok is True
    assert auth_user["username"] == "mfa_test_user"

    # Bad TOTP code should fail
    bad_ok, _, bad_msg = AuthManager.authenticate_full(
        "mfa_test_user", password, "invalid", db_path=db_path
    )
    assert bad_ok is False
    assert "MFA" in bad_msg or "expired" in bad_msg


# ==========================================
# 2. ZERO-TRUST RBAC TESTS
# ==========================================
def test_zero_trust_deny_by_default():
    # Anonymous or undefined principal is denied
    allowed, reason = AccessController.evaluate_access(None, "read_personal_records")
    assert allowed is False
    assert "Deny-by-default" in reason

    # Role lacking capability is denied
    researcher = {"username": "res_1", "role": ROLE_RESEARCHER}
    allowed, reason = AccessController.evaluate_access(researcher, "create_clinical_record")
    assert allowed is False
    assert "lacks capability" in reason


def test_patient_isolation():
    # Patient cannot read another patient's record
    patient_alice = {"username": "alice", "role": ROLE_PATIENT}
    bob_record = {"patient_id": "bob", "record_id": "REC-BOB"}

    allowed, reason = AccessController.evaluate_access(
        patient_alice, "read_personal_records", resource=bob_record
    )
    assert allowed is False
    assert "cannot access record of 'bob'" in reason

    with pytest.raises(AccessControlError):
        AccessController.enforce(patient_alice, "read_personal_records", resource=bob_record)


def test_admin_separation_of_duties():
    admin = {"username": "sys_admin", "role": ROLE_ADMIN}
    allowed, reason = AccessController.evaluate_access(admin, "view_raw_clinical_payload")
    assert allowed is False
    assert "Separation of Duties" in reason


# ==========================================
# 3. ENCRYPTION & DECRYPTION TESTS
# ==========================================
def test_aes_gcm_envelope_encryption():
    crypto = CryptoManager()
    payload = {
        "diagnosis": "Cardiomegaly",
        "medication": "Amlodipine 5mg",
        "confidential_note": "Confidential patient consultation details.",
    }

    enc = crypto.encrypt_envelope(payload)
    assert "encrypted_payload" in enc
    assert "iv_b64" in enc
    assert "auth_tag_b64" in enc
    assert "encrypted_dek_b64" in enc

    # Decrypt and verify
    decrypted = crypto.decrypt_envelope(
        enc["encrypted_payload"],
        enc["iv_b64"],
        enc["auth_tag_b64"],
        enc["encrypted_dek_b64"],
    )
    assert decrypted == payload


def test_tampered_ciphertext_fails_auth_tag():
    crypto = CryptoManager()
    payload = {"status": "HEALTHY"}
    enc = crypto.encrypt_envelope(payload)

    # Corrupt payload
    payload = enc["encrypted_payload"]
    replacement = "B" if payload.startswith("A") else "A"
    tampered_payload = replacement + payload[1:]

    with pytest.raises(Exception):
        crypto.decrypt_envelope(
            tampered_payload,
            enc["iv_b64"],
            enc["auth_tag_b64"],
            enc["encrypted_dek_b64"],
        )


# ==========================================
# 4. PATIENT CONSENT & REVOCATION TESTS
# ==========================================
def test_consent_lifecycle(temp_env):
    db_path = temp_env["db_path"]
    patient = "patient_carol"
    provider = "dr_dave"

    # Initial check: no consent
    assert ConsentManager.has_active_consent(patient, provider, "Cardiology", db_path=db_path) is False

    # Grant consent
    grant = ConsentManager.grant_consent(patient, provider, "Cardiology", expires_days=30, db_path=db_path)
    consent_id = grant["consent_id"]

    assert ConsentManager.has_active_consent(patient, provider, "Cardiology", db_path=db_path) is True
    # Different ungranted category should be false
    assert ConsentManager.has_active_consent(patient, provider, "Psychiatry", db_path=db_path) is False

    # Immediate Revocation
    revoked = ConsentManager.revoke_consent(consent_id, patient, db_path=db_path)
    assert revoked is True

    # Check that consent is immediately revoked
    assert ConsentManager.has_active_consent(patient, provider, "Cardiology", db_path=db_path) is False


# ==========================================
# 5. DYNAMIC ACCESS REQUESTS
# ==========================================
def test_access_request_workflow(temp_env):
    db_path = temp_env["db_path"]
    requester = "dr_smith"
    patient = "patient_john"
    record_id = "REC-EMERGENCY-01"

    assert ConsentManager.is_request_approved(requester, record_id, db_path=db_path) is False

    # Submit request
    req = ConsentManager.submit_access_request(
        requester_id=requester,
        patient_id=patient,
        record_id=record_id,
        purpose="Emergency trauma intake",
        db_path=db_path,
    )
    assert req["status"] == "PENDING"

    # Patient approves request
    approved = ConsentManager.review_access_request(
        request_id=req["request_id"],
        patient_id=patient,
        approved=True,
        decision_note="Approved for emergency treatment",
        db_path=db_path,
    )
    assert approved is True

    # Now request is approved
    assert ConsentManager.is_request_approved(requester, record_id, db_path=db_path) is True


# ==========================================
# 6. ANOMALY DETECTION & RISK SCORING TESTS
# ==========================================
def test_isolation_forest_anomaly_detection():
    detector = AnomalyDetector()

    # Normal daytime request
    normal_event = {
        "hour_of_day": 14,
        "request_rate_per_min": 6.0,
        "failed_logins_last_hour": 0,
        "records_accessed_count": 2,
        "data_download_size_kb": 30.0,
        "ip_risk_score": 5.0,
        "off_hours_flag": 0,
    }
    normal_eval = detector.evaluate_telemetry(normal_event)
    assert normal_eval["is_anomaly"] is False
    assert normal_eval["risk_score"] < 50.0

    # Malicious bulk exfiltration attempt at 2 AM
    threat_event = {
        "hour_of_day": 2,
        "request_rate_per_min": 70.0,
        "failed_logins_last_hour": 5,
        "records_accessed_count": 50,
        "data_download_size_kb": 2500.0,
        "ip_risk_score": 95.0,
        "off_hours_flag": 1,
    }
    threat_eval = detector.evaluate_telemetry(threat_event)
    assert threat_eval["is_anomaly"] is True
    assert threat_eval["risk_score"] >= 75.0
    assert threat_eval["severity"] in ("HIGH", "CRITICAL")
    assert len(threat_eval["risk_factors"]) >= 2


# ==========================================
# 7. BLOCKCHAIN AUDIT LEDGER & TAMPER DETECTION
# ==========================================
def test_audit_ledger_chain_and_tamper_detection(temp_env):
    db_path = temp_env["db_path"]

    # Log 3 events
    AuditLedger.log_event(
        user_id="user_1",
        user_role=ROLE_PATIENT,
        action="LOGIN_SUCCESS",
        resource_type="AUTH",
        resource_id="SESSION_1",
        outcome="SUCCESS",
        db_path=db_path,
    )
    AuditLedger.log_event(
        user_id="dr_1",
        user_role=ROLE_PROVIDER,
        action="READ_RECORD",
        resource_type="RECORD",
        resource_id="REC-001",
        outcome="SUCCESS",
        db_path=db_path,
    )

    # Initial verification should pass
    is_valid, count, msg = AuditLedger.verify_integrity(db_path=db_path)
    assert is_valid is True
    assert count >= 2

    # Tamper with block #1 directly in database to simulate hostile database alteration
    import sqlite3
    conn = sqlite3.connect(db_path)
    conn.execute("UPDATE audit_ledger SET user_id = 'HACKER_ATTACKER' WHERE block_index = 1")
    conn.commit()
    conn.close()

    # Re-verify: must catch tampering at block #1
    tampered_valid, fail_idx, fail_msg = AuditLedger.verify_integrity(db_path=db_path)
    assert tampered_valid is False
    assert fail_idx == 1
    assert "Tamper Detected" in fail_msg or "Integrity Violation" in fail_msg


# ==========================================
# 8. MULTICLOUD STORAGE & FAILOVER TESTS
# ==========================================
def test_multicloud_failover(temp_env):
    adapter: CloudStorageAdapter = temp_env["adapter"]
    db_path = temp_env["db_path"]

    record_id = "REC-FAILOVER-TEST"
    package = {"encrypted_payload": "XYZ123", "iv_b64": "IV==", "auth_tag_b64": "TAG==", "encrypted_dek_b64": "DEK=="}

    # Store across multicloud
    adapter.store_multicloud(record_id, package, primary_cloud=CLOUD_AWS, db_path=db_path)

    # Normal retrieve: served by AWS
    retrieved, server, failed_over = adapter.retrieve_with_failover(record_id, primary_cloud=CLOUD_AWS, db_path=db_path)
    assert server == CLOUD_AWS
    assert failed_over is False

    # Simulate AWS Outage
    adapter.set_node_status(CLOUD_AWS, "OFFLINE", db_path=db_path)

    # Retrieve again: should automatically failover to Azure or GCP
    retrieved_fo, server_fo, failed_over_fo = adapter.retrieve_with_failover(record_id, primary_cloud=CLOUD_AWS, db_path=db_path)
    assert server_fo in (CLOUD_AZURE, CLOUD_GCP)
    assert failed_over_fo is True
    assert retrieved_fo["encrypted_payload"] == "XYZ123"


# ==========================================
# 9. HIPAA SAFE HARBOR DE-IDENTIFICATION
# ==========================================
def test_hipaa_safe_harbor_anonymization():
    raw_record = {
        "patient_id": "patient_private_007",
        "patient_name": "Eleanor Vance",
        "email": "eleanor@example.com",
        "ssn": "000-12-3456",
        "created_at": "2026-03-15T10:00:00",
        "clinical_data": {
            "patient_name": "Eleanor Vance",
            "patient_ssn": "000-12-3456",
            "age": 47,
            "condition": "Atrial Fibrillation",
        },
    }

    anon = CryptoManager.anonymize_for_research(raw_record)

    # Direct identifiers stripped
    assert "patient_name" not in anon
    assert "patient_id" not in anon
    assert "email" not in anon
    assert "ssn" not in anon
    assert "patient_ssn" not in anon["clinical_data"]
    assert "patient_name" not in anon["clinical_data"]

    # Subject pseudonym generated
    assert "subject_pseudonym" in anon
    assert anon["subject_pseudonym"].startswith("ANON-SUBJ-")

    # Age band generalized
    assert anon["clinical_data"]["age_group"] == "40-49"
    assert "age" not in anon["clinical_data"]

    # Date generalized to year
    assert anon["encounter_year"] == "2026"
