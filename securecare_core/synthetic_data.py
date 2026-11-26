"""SecureCare Synthetic Data Generator & Database Seeder.
Initializes demo accounts, encrypted clinical records, consent directives,
multicloud storage files, and initial cryptographic audit ledger entries.
"""

from __future__ import annotations
from typing import Optional
from securecare_core.config import (
    DEMO_USERS,
    DATABASE_PATH,
    CLOUD_AWS,
    CLOUD_AZURE,
    CLOUD_GCP,
)
from securecare_core.database import init_db, get_db_connection
from securecare_core.auth import auth_mgr
from securecare_core.records import record_mgr
from securecare_core.consent import consent_mgr
from securecare_core.cloud_storage import cloud_adapter
from securecare_core.anomaly_detector import anomaly_detector


def seed_database(db_path: Optional[str] = None, force_reseed: bool = False) -> None:
    """Seed the database with initial users, encrypted records, consent, and audit records."""
    init_db(db_path)
    cloud_adapter.init_cloud_nodes(db_path)

    conn = get_db_connection(db_path)
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) AS count FROM users")
    user_count = cur.fetchone()["count"]
    conn.close()

    if user_count > 0 and not force_reseed:
        return

    if any(not u[field] for u in DEMO_USERS.values() for field in ("password", "totp_secret")):
        raise ValueError("Configure all demo credentials before seeding. See README.md.")

    # 1. Seed Demo Users
    for user_key, udata in DEMO_USERS.items():
        existing = auth_mgr.get_user_by_username(udata["username"], db_path)
        if not existing:
            auth_mgr.create_user(
                username=udata["username"],
                password=udata["password"],
                role=udata["role"],
                full_name=udata["full_name"],
                email=udata["email"],
                totp_secret=udata["totp_secret"],
                db_path=db_path,
            )

    provider_user = auth_mgr.get_user_by_username("provider_demo", db_path)

    # 2. Seed Realistic Clinical Electronic Health Records (EHR)
    records_to_seed = [
        {
            "patient_id": "patient_demo",
            "patient_name": "Jane Doe",
            "title": "Cardiology Comprehensive Consultation",
            "record_type": "Cardiology",
            "diagnosis": "Essential Primary Hypertension (ICD-10: I10)",
            "primary_cloud": CLOUD_AWS,
            "clinical_data": {
                "patient_name": "Jane Doe",
                "patient_ssn": "987-00-4321",
                "dob": "1982-04-14",
                "age": 44,
                "blood_pressure": "138/86 mmHg",
                "heart_rate": "72 bpm",
                "cholesterol": {"total": 204, "ldl": 118, "hdl": 54, "triglycerides": 160},
                "medications": ["Lisinopril 10mg PO Daily", "Atorvastatin 20mg QHS"],
                "physician_notes": "Patient reports mild exertion fatigue. Dietary sodium restriction advised. EKG shows normal sinus rhythm without ischemic ST changes.",
            },
        },
        {
            "patient_id": "patient_demo",
            "patient_name": "Jane Doe",
            "title": "Genomics & Pharmacogenomic Profile",
            "record_type": "Genomics",
            "diagnosis": "Pharmacogenetic Drug Metabolism Variant (CYP2C19 Intermediate)",
            "primary_cloud": CLOUD_AZURE,
            "clinical_data": {
                "patient_name": "Jane Doe",
                "patient_ssn": "987-00-4321",
                "dob": "1982-04-14",
                "age": 44,
                "gene_targets": ["BRCA1: Negative", "BRCA2: Negative", "CYP2C19: *1/*2 (Intermediate Metabolizer)"],
                "variants_detected": "c.681G>A in CYP2C19 exon 5, resulting in reduced clopidogrel biotransformation efficiency.",
                "clinical_guidance": "Consider alternative antiplatelet therapies (prasugrel/ticagrelor) if acute coronary intervention is indicated.",
            },
        },
        {
            "patient_id": "patient_demo",
            "patient_name": "Jane Doe",
            "title": "Endocrinology & Metabolic Assessment",
            "record_type": "Endocrinology",
            "diagnosis": "Pre-diabetes / Metabolic Syndrome (ICD-10: E11.9)",
            "primary_cloud": CLOUD_GCP,
            "clinical_data": {
                "patient_name": "Jane Doe",
                "patient_ssn": "987-00-4321",
                "dob": "1982-04-14",
                "age": 44,
                "hba1c": "6.1%",
                "fasting_glucose": "108 mg/dL",
                "bmi": 26.4,
                "plan": "Lifestyle modification with structured Mediterranean diet and 150 mins weekly aerobic exercise.",
            },
        },
        {
            "patient_id": "patient_synth_02",
            "patient_name": "Robert Taylor",
            "title": "Pulmonology & Spirometry Report",
            "record_type": "Pulmonology",
            "diagnosis": "Mild Persistent Asthma (ICD-10: J45.30)",
            "primary_cloud": CLOUD_AWS,
            "clinical_data": {
                "patient_name": "Robert Taylor",
                "patient_ssn": "987-00-9988",
                "dob": "1975-11-03",
                "age": 51,
                "fev1_fvc_ratio": "0.74",
                "fev1_percent_predicted": "81%",
                "medications": ["Fluticasone/Salmeterol 100/50 mcg 1 puff BID", "Albuterol HFA PRN"],
                "allergens": ["Grass pollen", "Dust mites"],
            },
        },
    ]

    for rec in records_to_seed:
        record_mgr.create_record(
            user=provider_user,
            patient_id=rec["patient_id"],
            patient_name=rec["patient_name"],
            title=rec["title"],
            record_type=rec["record_type"],
            diagnosis=rec["diagnosis"],
            clinical_data=rec["clinical_data"],
            primary_cloud=rec["primary_cloud"],
            db_path=db_path,
        )

    # 3. Seed Patient Consent
    # Jane Doe grants consent to Dr. Alice Smith for Cardiology records
    consent_mgr.grant_consent(
        patient_id="patient_demo",
        provider_id="provider_demo",
        record_type="Cardiology",
        expires_days=60,
        db_path=db_path,
    )

    # 4. Seed Dynamic Access Request
    # Dr. Alice Smith requests access to Jane Doe's Endocrinology record for holistic care review
    conn = get_db_connection(db_path)
    cur = conn.cursor()
    cur.execute(
        "SELECT record_id FROM records WHERE patient_id = 'patient_demo' AND record_type = 'Endocrinology'"
    )
    row = cur.fetchone()
    conn.close()

    if row:
        consent_mgr.submit_access_request(
            requester_id="provider_demo",
            patient_id="patient_demo",
            record_id=row["record_id"],
            purpose="Holistic care assessment: evaluating cardiovascular risk in context of metabolic glucose metrics.",
            db_path=db_path,
        )

    # 5. Seed baseline security alerts
    anomaly_detector.record_security_alert(
        severity="MEDIUM",
        threat_type="Port Scanning / Reconnaissance Probe",
        source_ip="198.51.100.23",
        user_id="anonymous",
        risk_score=52.0,
        details="Automated connection attempts to non-standard ports observed from external subnet.",
        db_path=db_path,
    )


if __name__ == "__main__":
    seed_database()
    print("Database seeding completed.")
