"""SecureCare Patient Consent & Dynamic Access Request Module.
Implements fine-grained patient consent granting, immediate revocation, and clinical
access request workflows adhering to HIPAA Privacy Rule §164.508 and GDPR Article 7.
"""

from __future__ import annotations
import datetime
import uuid
from typing import Any, Dict, List, Optional
from securecare_core.database import get_db_connection
from securecare_core.audit import audit_ledger


class ConsentManager:
    """Manages patient consent directives and dynamic access requests."""

    @staticmethod
    def grant_consent(
        patient_id: str,
        provider_id: str,
        record_type: str = "ALL",
        expires_days: int = 90,
        db_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Patient grants explicit time-bounded access to a healthcare provider."""
        consent_id = f"CSNT-{uuid.uuid4().hex[:8].upper()}"
        expires_at = (
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=expires_days)
        ).isoformat()

        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO consent (consent_id, patient_id, provider_id, record_type, status, expires_at)
            VALUES (?, ?, ?, ?, 'GRANTED', ?)
            """,
            (consent_id, patient_id, provider_id, record_type, expires_at),
        )
        conn.commit()
        conn.close()

        # Audit log the consent grant
        audit_ledger.log_event(
            user_id=patient_id,
            user_role="Patient",
            action="GRANT_CONSENT",
            resource_type="CONSENT",
            resource_id=consent_id,
            outcome="SUCCESS",
            details={
                "provider_id": provider_id,
                "record_type": record_type,
                "expires_at": expires_at,
            },
            db_path=db_path,
        )

        return {
            "consent_id": consent_id,
            "patient_id": patient_id,
            "provider_id": provider_id,
            "record_type": record_type,
            "status": "GRANTED",
            "expires_at": expires_at,
        }

    @staticmethod
    def revoke_consent(
        consent_id: str, patient_id: str, db_path: Optional[str] = None
    ) -> bool:
        """Immediately revoke a previously granted consent directive."""
        revoked_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute(
            """
            UPDATE consent 
            SET status = 'REVOKED', revoked_at = ?
            WHERE consent_id = ? AND patient_id = ? AND status = 'GRANTED'
            """,
            (revoked_at, consent_id, patient_id),
        )
        conn.commit()
        affected = cur.rowcount
        conn.close()

        if affected > 0:
            audit_ledger.log_event(
                user_id=patient_id,
                user_role="Patient",
                action="REVOKE_CONSENT",
                resource_type="CONSENT",
                resource_id=consent_id,
                outcome="SUCCESS",
                details={"revoked_at": revoked_at},
                db_path=db_path,
            )
            return True
        return False

    @staticmethod
    def has_active_consent(
        patient_id: str,
        provider_id: str,
        record_type: str = "ALL",
        db_path: Optional[str] = None,
    ) -> bool:
        """Verify if active, non-expired, non-revoked consent exists."""
        conn = get_db_connection(db_path)
        cur = conn.cursor()
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        cur.execute(
            """
            SELECT id FROM consent 
            WHERE patient_id = ? 
              AND provider_id = ? 
              AND (record_type = ? OR record_type = 'ALL')
              AND status = 'GRANTED'
              AND (expires_at IS NULL OR expires_at > ?)
            LIMIT 1
            """,
            (patient_id, provider_id, record_type, now_iso),
        )
        row = cur.fetchone()
        conn.close()
        return row is not None

    @staticmethod
    def get_patient_consents(
        patient_id: str, db_path: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """List all consent directives for a patient."""
        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute(
            "SELECT * FROM consent WHERE patient_id = ? ORDER BY granted_at DESC",
            (patient_id,),
        )
        rows = cur.fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def submit_access_request(
        requester_id: str,
        patient_id: str,
        record_id: str,
        purpose: str,
        db_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Provider requests emergency or out-of-band access to a patient record."""
        request_id = f"REQ-{uuid.uuid4().hex[:8].upper()}"
        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO access_requests (request_id, requester_id, patient_id, record_id, purpose, status)
            VALUES (?, ?, ?, ?, ?, 'PENDING')
            """,
            (request_id, requester_id, patient_id, record_id, purpose),
        )
        conn.commit()
        conn.close()

        audit_ledger.log_event(
            user_id=requester_id,
            user_role="Provider",
            action="REQUEST_RECORD_ACCESS",
            resource_type="ACCESS_REQUEST",
            resource_id=request_id,
            outcome="SUCCESS",
            details={"patient_id": patient_id, "record_id": record_id, "purpose": purpose},
            db_path=db_path,
        )

        return {
            "request_id": request_id,
            "requester_id": requester_id,
            "patient_id": patient_id,
            "record_id": record_id,
            "purpose": purpose,
            "status": "PENDING",
        }

    @staticmethod
    def review_access_request(
        request_id: str,
        patient_id: str,
        approved: bool,
        decision_note: str = "",
        db_path: Optional[str] = None,
    ) -> bool:
        """Patient approves or denies a provider's access request."""
        status = "APPROVED" if approved else "DENIED"
        reviewed_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute(
            """
            UPDATE access_requests 
            SET status = ?, reviewed_at = ?, decision_note = ?
            WHERE request_id = ? AND patient_id = ? AND status = 'PENDING'
            """,
            (status, reviewed_at, decision_note, request_id, patient_id),
        )
        conn.commit()
        affected = cur.rowcount
        conn.close()

        if affected > 0:
            audit_ledger.log_event(
                user_id=patient_id,
                user_role="Patient",
                action=f"DECIDE_ACCESS_REQUEST_{status}",
                resource_type="ACCESS_REQUEST",
                resource_id=request_id,
                outcome="SUCCESS",
                details={"status": status, "decision_note": decision_note},
                db_path=db_path,
            )
            return True
        return False

    @staticmethod
    def is_request_approved(
        requester_id: str, record_id: str, db_path: Optional[str] = None
    ) -> bool:
        """Check if an access request for this record is currently approved."""
        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute(
            """
            SELECT id FROM access_requests 
            WHERE requester_id = ? AND record_id = ? AND status = 'APPROVED'
              AND NOT EXISTS (SELECT 1 FROM records r WHERE r.record_id = access_requests.record_id
                              AND r.patient_id <> access_requests.patient_id)
            LIMIT 1
            """,
            (requester_id, record_id),
        )
        row = cur.fetchone()
        conn.close()
        return row is not None

    @staticmethod
    def get_requests_for_patient(
        patient_id: str, db_path: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """List access requests directed to this patient."""
        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute(
            "SELECT * FROM access_requests WHERE patient_id = ? ORDER BY requested_at DESC",
            (patient_id,),
        )
        rows = cur.fetchall()
        conn.close()
        return [dict(r) for r in rows]

    @staticmethod
    def get_requests_for_provider(
        provider_id: str, db_path: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """List access requests submitted by this provider."""
        conn = get_db_connection(db_path)
        cur = conn.cursor()
        cur.execute(
            "SELECT * FROM access_requests WHERE requester_id = ? ORDER BY requested_at DESC",
            (provider_id,),
        )
        rows = cur.fetchall()
        conn.close()
        return [dict(r) for r in rows]


consent_mgr = ConsentManager()
