"""SecureCare Regulatory Compliance & Continuous Audit Module.
Evaluates system telemetry, encryption integrity, consent status, and audit ledgers against
HIPAA Security Rule (45 CFR § 164.312) and GDPR (Regulation EU 2016/679) technical controls.
"""

from __future__ import annotations
from typing import Any, Dict, List, Optional
from securecare_core.database import get_db_connection
from securecare_core.audit import audit_ledger


class ComplianceMonitor:
    """Continuously evaluates operational security against HIPAA and GDPR control frameworks."""

    HIPAA_CONTROLS = [
        {
            "citation": "§164.312(a)(1)",
            "title": "Access Control & Zero Trust RBAC",
            "requirement": "Implement technical policies and procedures to allow only authorized persons access to ePHI.",
            "implementation": "Deny-by-default Zero Trust AccessController with strict role and patient ownership boundaries.",
        },
        {
            "citation": "§164.312(a)(2)(iv)",
            "title": "Encryption and Decryption",
            "requirement": "Mechanism to encrypt and decrypt electronic protected health information (ePHI).",
            "implementation": "AES-256-GCM envelope encryption with ephemeral 256-bit DEK and master KEK.",
        },
        {
            "citation": "§164.312(b)",
            "title": "Audit Controls",
            "requirement": "Hardware, software, and/or procedural mechanisms that record and examine activity in information systems.",
            "implementation": "SHA-256 hash-linked immutable audit ledger recording every access, denial, and consent change.",
        },
        {
            "citation": "§164.312(c)(1)",
            "title": "Data Integrity Verification",
            "requirement": "Protect ePHI from improper alteration or destruction.",
            "implementation": "Cryptographic blockchain-inspired hash verification detecting any bitwise block tampering.",
        },
        {
            "citation": "§164.312(d)",
            "title": "Person or Entity Authentication",
            "requirement": "Procedures to verify that a person or entity seeking access to ePHI is the one claimed.",
            "implementation": "PBKDF2-HMAC-SHA256 salted password hashing + RFC 6238 TOTP Multi-Factor Authentication.",
        },
        {
            "citation": "§164.312(e)(1)",
            "title": "Transmission & Storage Security",
            "requirement": "Guard against unauthorized access to ePHI that is being transmitted over an electronic communications network.",
            "implementation": "Simulated multi-cloud encrypted replication (AWS S3, Azure Blob, GCP) with local replica failover.",
        },
    ]

    GDPR_CONTROLS = [
        {
            "article": "Article 5(1)(f)",
            "title": "Integrity and Confidentiality",
            "requirement": "Processed in a manner ensuring appropriate security including protection against unauthorized processing.",
            "implementation": "AES-256-GCM envelope encryption and role-based data isolation.",
        },
        {
            "article": "Article 6 & 7",
            "title": "Lawful Basis & Consent Management",
            "requirement": "Processing requires lawful consent; data subjects have right to withdraw consent at any time.",
            "implementation": "Patient-directed granular consent engine with server-enforced revocation.",
        },
        {
            "article": "Article 25",
            "title": "Data Protection by Design & Default",
            "requirement": "Implement appropriate technical and organizational measures to implement data-protection principles.",
            "implementation": "Zero-trust deny-by-default architecture; unconsented access is blocked before reaching storage.",
        },
        {
            "article": "Article 32",
            "title": "Security of Processing & Threat Detection",
            "requirement": "Process for regularly testing, assessing and evaluating the effectiveness of security measures.",
            "implementation": "Scikit-Learn Isolation Forest machine learning threat sentinel detecting anomalous access in real time.",
        },
        {
            "article": "Article 89",
            "title": "Safeguards for Scientific Research",
            "requirement": "Processing for scientific research shall be subject to appropriate safeguards including pseudonymisation.",
            "implementation": "Research projection uses subject pseudonyms and restricted fields.",
        },
    ]

    @classmethod
    def evaluate_live_compliance(
        cls, db_path: Optional[str] = None
    ) -> Dict[str, Any]:
        """Perform dynamic operational security assessment."""
        conn = get_db_connection(db_path)
        cur = conn.cursor()

        # 1. Check user MFA coverage
        cur.execute("SELECT COUNT(*) AS total, SUM(mfa_enabled) AS mfa_active FROM users")
        user_stats = dict(cur.fetchone())

        # 2. Check record encryption coverage
        cur.execute("SELECT COUNT(*) AS total_records FROM records")
        records_count = cur.fetchone()["total_records"]

        # 3. Check open critical alerts
        cur.execute("SELECT COUNT(*) AS critical_open FROM security_alerts WHERE severity = 'CRITICAL' AND status = 'OPEN'")
        critical_alerts = cur.fetchone()["critical_open"]

        # 4. Check audit ledger integrity
        is_chain_valid, verified_blocks, chain_err = audit_ledger.verify_integrity(db_path=db_path)

        envelope_count = cur.execute("""
            SELECT COUNT(*) FROM records
            WHERE length(encrypted_payload)>0 AND length(encrypted_dek_b64)>0
              AND length(iv_b64)>0 AND length(auth_tag_b64)>0
        """).fetchone()[0]
        consent_total, revoked = cur.execute("""
            SELECT COUNT(*), COUNT(CASE WHEN status='REVOKED' THEN 1 END) FROM consent
        """).fetchone()
        denied_reads = cur.execute("""
            SELECT COUNT(*) FROM audit_ledger
            WHERE action='ATTEMPT_UNAUTHORIZED_RECORD_READ' AND outcome='DENIED'
        """).fetchone()[0]
        research_reads = cur.execute("""
            SELECT COUNT(*) FROM audit_ledger WHERE action='RESEARCH_DATASET_ACCESSED'
        """).fetchone()[0]
        conn.close()

        total_users = user_stats.get("total") or 0
        mfa_users = user_stats.get("mfa_active") or 0
        mfa_pct = (mfa_users / total_users * 100) if total_users > 0 else 0

        # Scoring algorithm
        score = 100.0
        findings = []

        if mfa_pct < 100:
            deduction = (100 - mfa_pct) * 0.2
            score -= deduction
            findings.append(f"MFA not fully adopted across all users ({mfa_pct:.0f}% configured).")

        if not is_chain_valid:
            score -= 40.0
            findings.append(f"CRITICAL: Audit chain integrity failure: {chain_err}")

        if critical_alerts > 0:
            score -= min(25.0, critical_alerts * 10.0)
            findings.append(f"{critical_alerts} unaddressed CRITICAL security alerts require immediate response.")

        if records_count == 0:
            findings.append("No active electronic health records registered yet.")

        score = max(0.0, min(100.0, score))

        envelope = (
            f"{envelope_count} of {records_count} records contain all four envelope fields. "
            "This check inspects field presence.",
            "NO DATA" if not records_count else "OBSERVED" if envelope_count == records_count else "REVIEW",
        )
        ledger = (chain_err, "REVIEW" if not is_chain_valid else "OBSERVED" if verified_blocks else "NO DATA")
        access = (f"{denied_reads} denied clinical reads in the local ledger.",
                  "OBSERVED" if denied_reads else "NO EVENTS")
        evidence = {
            "§164.312(a)(1)": access,
            "§164.312(a)(2)(iv)": envelope,
            "§164.312(b)": ledger,
            "§164.312(c)(1)": ledger,
            "§164.312(d)": (f"{mfa_users} of {total_users} accounts have MFA enabled.",
                             "NO DATA" if not total_users else "OBSERVED" if mfa_users == total_users else "REVIEW"),
            "§164.312(e)(1)": ("Remote cloud transport is outside this local simulation.", "UNASSESSED"),
            "Article 5(1)(f)": envelope,
            "Article 6 & 7": (f"{consent_total} consent directives recorded; {revoked} revoked.",
                              "OBSERVED" if consent_total else "NO DATA"),
            "Article 25": access,
            "Article 32": (f"{critical_alerts} open critical alerts.", "REVIEW" if critical_alerts else "OBSERVED"),
            "Article 89": (f"{research_reads} research dataset reads logged. Re-identification risk requires review.",
                           "OBSERVED" if research_reads else "NO EVENTS"),
        }

        def observations(controls, reference):
            return [dict(control, evidence=evidence[control[reference]][0], status=evidence[control[reference]][1])
                    for control in controls]

        if envelope_count < records_count:
            findings.append(f"{records_count - envelope_count} records have incomplete envelope metadata.")
        if not total_users:
            findings.append("No accounts available for MFA coverage measurement.")
        return {
            "overall_score": round(score, 1),
            "status": "EXCELLENT" if score >= 90 else ("ACCEPTABLE" if score >= 75 else "REQUIRES_ATTENTION"),
            "mfa_coverage_pct": round(mfa_pct, 1),
            "records_secured": envelope_count,
            "chain_intact": is_chain_valid,
            "verified_blocks": verified_blocks if is_chain_valid else 0,
            "critical_alerts_open": critical_alerts,
            "findings": findings if findings else ["No exceptions in the measured account, envelope, alert and ledger checks."],
            "hipaa_controls": observations(cls.HIPAA_CONTROLS, "citation"),
            "gdpr_controls": observations(cls.GDPR_CONTROLS, "article"),
        }


compliance_monitor = ComplianceMonitor()
