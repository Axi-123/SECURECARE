"""SecureCare Zero-Trust RBAC & ABAC Authorization Engine.
Implements strict deny-by-default access policies across Patient, Provider, Researcher,
and Administrator roles with contextual evaluation (consent, ownership, purpose of use).
"""

from __future__ import annotations
from typing import Any, Dict, Optional, Tuple
from securecare_core.config import (
    ROLE_PATIENT,
    ROLE_PROVIDER,
    ROLE_RESEARCHER,
    ROLE_ADMIN,
)


class AccessControlError(PermissionError):
    """Raised when an operation violates Zero Trust authorization rules."""
    pass


class AccessController:
    """Zero Trust deny-by-default authorization engine."""

    # Explicit capabilities granted to roles (action keys)
    ROLE_CAPABILITIES = {
        ROLE_PATIENT: {
            "read_personal_records",
            "view_personal_profile",
            "grant_consent",
            "revoke_consent",
            "view_consent_history",
            "review_access_requests",
            "view_access_history",
            "view_notifications",
            "download_personal_record",
        },
        ROLE_PROVIDER: {
            "view_authorized_records",
            "create_clinical_record",
            "submit_access_request",
            "share_record_securely",
            "view_provider_patients",
        },
        ROLE_RESEARCHER: {
            "view_anonymized_records",
            "export_anonymized_dataset",
            "view_research_analytics",
        },
        ROLE_ADMIN: {
            "manage_users",
            "view_all_users",
            "view_system_audit_ledger",
            "verify_ledger_integrity",
            "tamper_ledger_simulation",
            "view_threat_detection",
            "trigger_threat_simulation",
            "resolve_security_alerts",
            "view_cloud_nodes",
            "simulate_cloud_failover",
            "view_compliance_reports",
        },
    }

    @classmethod
    def is_action_allowed_for_role(cls, role: str, action: str) -> bool:
        """Check if base role has capability for action (deny-by-default)."""
        allowed_actions = cls.ROLE_CAPABILITIES.get(role, set())
        return action in allowed_actions

    @classmethod
    def evaluate_access(
        cls,
        user: Dict[str, Any],
        action: str,
        resource: Optional[Dict[str, Any]] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> Tuple[bool, str]:
        """Zero-Trust contextual policy evaluation.
        
        Evaluates role capability + contextual attributes (ownership, consent status, data tier).
        Returns: (is_authorized: bool, reason: str)
        """
        if not user or not user.get("username"):
            return False, "Deny-by-default: Anonymous or unauthenticated principal."

        role = user.get("role")
        username = user.get("username")

        # --- ADMINISTRATOR CONSTRAINTS (Separation of Duties) ---
        if role == ROLE_ADMIN:
            if action in ("view_raw_clinical_payload", "modify_patient_record", "read_personal_records", "view_authorized_records"):
                return (
                    False,
                    "Zero Trust Violation: Administrators cannot inspect or modify clinical health records directly (Separation of Duties).",
                )

        # 1. Base RBAC Check
        if not cls.is_action_allowed_for_role(role, action):
            return (
                False,
                f"Zero Trust Deny: Role '{role}' lacks capability '{action}'.",
            )

        # 2. Contextual & Attribute-Based Checks (ABAC)
        context = context or {}
        resource = resource or {}

        # --- PATIENT CONSTRAINTS ---
        if role == ROLE_PATIENT:
            # Patient can only read or manage records that belong to them
            if action in ("read_personal_records", "download_personal_record"):
                record_patient_id = resource.get("patient_id")
                if record_patient_id and record_patient_id != username:
                    return (
                        False,
                        f"Zero Trust Violation: Patient '{username}' cannot access record of '{record_patient_id}'.",
                    )
            if action in ("grant_consent", "revoke_consent", "review_access_requests"):
                target_patient = resource.get("patient_id")
                if target_patient and target_patient != username:
                    return (
                        False,
                        f"Zero Trust Violation: Cannot alter consent/requests for '{target_patient}'.",
                    )

        # --- PROVIDER CONSTRAINTS ---
        elif role == ROLE_PROVIDER:
            if action == "view_authorized_records":
                # Providers can view records only if:
                # 1) They are the authoring provider, OR
                # 2) Patient has granted active consent, OR
                # 3) An access request is APPROVED
                author_provider = resource.get("provider_id")
                has_consent = context.get("has_active_consent", False)
                has_approved_request = context.get("has_approved_request", False)

                if author_provider != username and not has_consent and not has_approved_request:
                    return (
                        False,
                        f"Zero Trust Block: Provider '{username}' lacks valid patient consent or approved access request.",
                    )

        # --- RESEARCHER CONSTRAINTS ---
        elif role == ROLE_RESEARCHER:
            # Researchers are strictly forbidden from viewing non-anonymized PHI
            is_anonymized = resource.get("is_anonymized", True)
            has_raw_phi = "patient_name" in resource or "ssn" in resource or "mrn" in resource
            if not is_anonymized or has_raw_phi:
                return (
                    False,
                    "Zero Trust Violation: Researcher cannot view identifiable Protected Health Information (PHI).",
                )

        # --- ADMINISTRATOR CONSTRAINTS ---
        elif role == ROLE_ADMIN:
            # Separation of duties: Admins manage security & infrastructure but MUST NOT inspect raw clinical notes directly
            if action in ("view_raw_clinical_payload", "modify_patient_record"):
                return (
                    False,
                    "Zero Trust Violation: Administrators cannot inspect or modify clinical health records directly (Separation of Duties).",
                )

        return True, "Zero Trust Authorization granted."

    @classmethod
    def enforce(
        cls,
        user: Dict[str, Any],
        action: str,
        resource: Optional[Dict[str, Any]] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Enforces access control. Raises AccessControlError immediately if not authorized."""
        allowed, reason = cls.evaluate_access(user, action, resource, context)
        if not allowed:
            raise AccessControlError(reason)


access_ctrl = AccessController()
