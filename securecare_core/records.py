"""SecureCare Healthcare Record Management Module.
Handles end-to-end encrypted record ingestion, zero-trust authorized retrieval,
multicloud replication, research anonymization, and audit ledger integration.
"""

from __future__ import annotations
import datetime
import uuid
from typing import Any, Dict, List, Optional
from securecare_core.config import (
    ROLE_PATIENT,
    ROLE_PROVIDER,
    ROLE_RESEARCHER,
    ROLE_ADMIN,
    CLOUD_AWS,
)
from securecare_core.database import get_db_connection
from securecare_core.crypto import crypto_mgr
from securecare_core.cloud_storage import cloud_adapter
from securecare_core.rbac import access_ctrl, AccessControlError
from securecare_core.consent import consent_mgr
from securecare_core.audit import audit_ledger


class RecordManager:
    """Manages healthcare electronic health records (EHR) with zero-trust access control."""

    @staticmethod
    def create_record(
        user: Dict[str, Any],
        patient_id: str,
        patient_name: str,
        title: str,
        record_type: str,
        diagnosis: str,
        clinical_data: Dict[str, Any],
        primary_cloud: str = CLOUD_AWS,
        db_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Create a new encrypted healthcare record and replicate to multicloud storage."""
        # Enforce provider capability
        access_ctrl.enforce(user, "create_clinical_record")

        record_id = f"REC-{uuid.uuid4().hex[:8].upper()}"

        # 1. Envelope encryption of clinical payload
        payload_to_encrypt = {
            "record_id": record_id,
            "patient_id": patient_id,
            "patient_name": patient_name,
            "title": title,
            "record_type": record_type,
            "diagnosis": diagnosis,
            "clinical_data": clinical_data,
            "created_by": user["username"],
            "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }

        enc_package = crypto_mgr.encrypt_envelope(payload_to_encrypt)

        # 2. Replicate encrypted package across cloud adapters
        replication_meta = cloud_adapter.store_multicloud(
            record_id=record_id,
            encrypted_package=enc_package,
            primary_cloud=primary_cloud,
            db_path=db_path,
        )

        # 3. Store record metadata & encrypted payload reference in relational DB
        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO records (
                record_id, patient_id, patient_name, provider_id, title,
                record_type, diagnosis, encrypted_payload, iv_b64,
                auth_tag_b64, encrypted_dek_b64, primary_cloud, replicated_clouds
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record_id,
                patient_id,
                patient_name,
                user["username"],
                title,
                record_type,
                diagnosis,
                enc_package["encrypted_payload"],
                enc_package["iv_b64"],
                enc_package["auth_tag_b64"],
                enc_package["encrypted_dek_b64"],
                primary_cloud,
                ",".join(replication_meta["replicated_to"]),
            ),
        )
        conn.commit()
        conn.close()

        # 4. Log immutable audit entry
        audit_ledger.log_event(
            user_id=user["username"],
            user_role=user["role"],
            action="CREATE_RECORD",
            resource_type="RECORD",
            resource_id=record_id,
            outcome="SUCCESS",
            details={
                "patient_id": patient_id,
                "record_type": record_type,
                "primary_cloud": primary_cloud,
            },
            db_path=db_path,
        )

        return {
            "record_id": record_id,
            "patient_id": patient_id,
            "title": title,
            "primary_cloud": primary_cloud,
            "status": "ENCRYPTED_AND_STORED",
        }

    @staticmethod
    def get_record_by_id(
        user: Dict[str, Any], record_id: str, db_path: Optional[str] = None
    ) -> Dict[str, Any]:
        """Fetch and decrypt a specific record with zero-trust authorization check."""
        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute("SELECT * FROM records WHERE record_id = ?", (record_id,))
        row = cur.fetchone()
        conn.close()

        if not row:
            raise ValueError(f"Record {record_id} not found.")

        rec_dict = dict(row)

        # Build context for zero-trust authorization
        has_consent = consent_mgr.has_active_consent(
            patient_id=rec_dict["patient_id"],
            provider_id=user["username"],
            record_type=rec_dict["record_type"],
            db_path=db_path,
        )
        has_approved_req = consent_mgr.is_request_approved(
            requester_id=user["username"], record_id=record_id, db_path=db_path
        )

        context = {
            "has_active_consent": has_consent,
            "has_approved_request": has_approved_req,
        }

        # Determine appropriate capability based on user role
        action = "read_personal_records" if user["role"] == ROLE_PATIENT else "view_authorized_records"
        if user["role"] == ROLE_RESEARCHER:
            action = "view_anonymized_records"

        allowed, reason = access_ctrl.evaluate_access(user, action, rec_dict, context)

        if not allowed:
            # Audit log unauthorized attempt
            audit_ledger.log_event(
                user_id=user["username"],
                user_role=user["role"],
                action="ATTEMPT_UNAUTHORIZED_RECORD_READ",
                resource_type="RECORD",
                resource_id=record_id,
                outcome="DENIED",
                details={"reason": reason},
                db_path=db_path,
            )
            raise AccessControlError(reason)

        # Retrieve encrypted package from multicloud storage (supports automatic failover)
        enc_package, serving_cloud, failed_over = cloud_adapter.retrieve_with_failover(
            record_id=record_id,
            primary_cloud=rec_dict["primary_cloud"],
            db_path=db_path,
        )

        # Decrypt payload using envelope decryption
        decrypted_payload = crypto_mgr.decrypt_envelope(
            encrypted_payload_b64=enc_package["encrypted_payload"],
            iv_b64=enc_package["iv_b64"],
            auth_tag_b64=enc_package["auth_tag_b64"],
            encrypted_dek_b64=enc_package["encrypted_dek_b64"],
        )

        # Audit successful read
        audit_ledger.log_event(
            user_id=user["username"],
            user_role=user["role"],
            action="READ_RECORD_SUCCESS",
            resource_type="RECORD",
            resource_id=record_id,
            outcome="SUCCESS",
            details={
                "serving_cloud": serving_cloud,
                "failover_active": failed_over,
            },
            db_path=db_path,
        )

        result = dict(rec_dict)
        result["payload"] = decrypted_payload
        result["serving_cloud"] = serving_cloud
        result["failed_over"] = failed_over
        return result

    @staticmethod
    def get_records_for_patient(
        user: Dict[str, Any], patient_id: str, db_path: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Retrieve list of records belonging to a patient."""
        access_ctrl.enforce(user, "read_personal_records", {"patient_id": patient_id})

        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute(
            "SELECT * FROM records WHERE patient_id = ? ORDER BY created_at DESC",
            (patient_id,),
        )
        rows = cur.fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def get_records_for_provider(
        user: Dict[str, Any], db_path: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Retrieve records that a provider is authorized to view (authored, consented, or approved)."""
        access_ctrl.enforce(user, "view_provider_patients")

        conn = get_db_connection(db_path)
        cur = conn.cursor()
        # Fetch records authored by provider OR where active consent/approval exists
        cur.execute("SELECT * FROM records ORDER BY created_at DESC")
        all_records = cur.fetchall()
        conn.close()

        authorized_records = []
        for r in all_records:
            rec_dict = dict(r)
            if rec_dict["provider_id"] == user["username"]:
                rec_dict["access_reason"] = "Authoring Clinician"
                authorized_records.append(rec_dict)
            elif consent_mgr.has_active_consent(
                rec_dict["patient_id"], user["username"], rec_dict["record_type"], db_path
            ):
                rec_dict["access_reason"] = "Active Patient Consent"
                authorized_records.append(rec_dict)
            elif consent_mgr.is_request_approved(
                user["username"], rec_dict["record_id"], db_path
            ):
                rec_dict["access_reason"] = "Approved Access Request"
                authorized_records.append(rec_dict)

        return authorized_records

    @staticmethod
    def get_records_for_research(
        user: Dict[str, Any], db_path: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Retrieve anonymized research-ready datasets with all PHI stripped."""
        access_ctrl.enforce(user, "view_anonymized_records")

        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute("SELECT * FROM records ORDER BY created_at DESC")
        all_records = cur.fetchall()
        conn.close()

        anonymized_list = []
        for r in all_records:
            rec_dict = dict(r)
            # Decrypt payload in secure enclave memory
            try:
                decrypted = crypto_mgr.decrypt_envelope(
                    rec_dict["encrypted_payload"],
                    rec_dict["iv_b64"],
                    rec_dict["auth_tag_b64"],
                    rec_dict["encrypted_dek_b64"],
                )
            except Exception:
                decrypted = {}

            # Construct clean record and apply HIPAA Safe Harbor Anonymization
            raw_for_anon = {
                "record_id": rec_dict["record_id"],
                "patient_id": rec_dict["patient_id"],
                "patient_name": rec_dict["patient_name"],
                "record_type": rec_dict["record_type"],
                "diagnosis": rec_dict["diagnosis"],
                "created_at": rec_dict["created_at"],
                "clinical_data": decrypted.get("clinical_data", {}) if isinstance(decrypted, dict) else {},
            }
            anon = crypto_mgr.anonymize_for_research(raw_for_anon)
            anonymized_list.append(anon)

        # Audit researcher query
        audit_ledger.log_event(
            user_id=user["username"],
            user_role=user["role"],
            action="RESEARCH_DATASET_ACCESSED",
            resource_type="DATASET",
            resource_id="COHORT_ALL",
            outcome="SUCCESS",
            details={"record_count": len(anonymized_list), "hipaa_anonymized": True},
            db_path=db_path,
        )

        return anonymized_list


record_mgr = RecordManager()
