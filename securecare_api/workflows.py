from collections import Counter
from contextlib import closing
import re

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Response
from securecare_core import (ROLE_PATIENT, ROLE_PROVIDER, anomaly_detector, audit_ledger,
                             auth_mgr, cloud_adapter, compliance_monitor, consent_mgr,
                             get_db_connection, record_mgr)
from . import schemas as s
from .security import permit, write_guard

router = APIRouter()
writes = [Depends(write_guard)]


def changed(ok):
    if not ok:
        raise HTTPException(404, "Resource unavailable")
    return {"status": "updated"}


@router.get("/records", response_model=list[s.Record], tags=["Records"])
def records(user=permit("read_personal_records", "view_provider_patients")):
    if user["role"] == ROLE_PATIENT:
        return record_mgr.get_records_for_patient(user, user["username"])
    return record_mgr.get_records_for_provider(user)


@router.get("/records/{record_id}", response_model=s.RecordDetail, tags=["Records"])
def detail(record_id: s.Name, user=permit("read_personal_records", "view_provider_patients")):
    try:
        return record_mgr.get_record_by_id(user, record_id)
    except ValueError as exc:
        raise HTTPException(404, "Record unavailable") from exc
    except RuntimeError as exc:
        raise HTTPException(503, "Storage unavailable") from exc


@router.post("/records", response_model=s.RecordCreated, status_code=201, dependencies=writes, tags=["Records"])
def intake(body: s.Intake, user=permit("create_clinical_record")):
    return record_mgr.create_record(user, **body.model_dump())


@router.get("/providers", response_model=list[s.Person], tags=["Consent"])
def providers(user=permit("grant_consent")):
    with closing(get_db_connection()) as db:
        return [dict(r) for r in db.execute(
            "SELECT username, role, full_name FROM users WHERE role=? AND is_active=1", (ROLE_PROVIDER,))]


@router.get("/consents", response_model=list[s.Consent], tags=["Consent"])
def consents(user=permit("view_consent_history")):
    return consent_mgr.get_patient_consents(user["username"])


@router.post("/consents", response_model=s.Consent, status_code=201, dependencies=writes, tags=["Consent"])
def grant(body: s.Grant, user=permit("grant_consent")):
    provider = auth_mgr.get_user_by_username(body.provider_id)
    if not provider or provider["role"] != ROLE_PROVIDER:
        raise HTTPException(404, "Provider unavailable")
    return consent_mgr.grant_consent(user["username"], **body.model_dump())


@router.delete("/consents/{consent_id}", response_model=s.Status, dependencies=writes, tags=["Consent"])
def revoke(consent_id: s.Name, user=permit("revoke_consent")):
    return changed(consent_mgr.revoke_consent(consent_id, user["username"]))


@router.get("/access-requests", response_model=list[s.RequestEntry], tags=["Access requests"])
def requests(user=permit("review_access_requests", "submit_access_request")):
    if user["role"] == ROLE_PATIENT:
        return consent_mgr.get_requests_for_patient(user["username"])
    return consent_mgr.get_requests_for_provider(user["username"])


@router.post("/access-requests", response_model=s.RequestEntry, status_code=201, dependencies=writes, tags=["Access requests"])
def request_access(body: s.AccessRequest, user=permit("submit_access_request")):
    with closing(get_db_connection()) as db:
        row = db.execute("SELECT 1 FROM records WHERE record_id=? AND patient_id=?", (body.record_id, body.patient_id)).fetchone()
    if not row:
        raise HTTPException(404, "Record unavailable")
    return consent_mgr.submit_access_request(user["username"], **body.model_dump())


@router.patch("/access-requests/{request_id}", response_model=s.Status, dependencies=writes, tags=["Access requests"])
def review(request_id: s.Name, body: s.Decision, user=permit("review_access_requests")):
    return changed(consent_mgr.review_access_request(request_id, user["username"], **body.model_dump()))


def cohorts(user):
    # Only release structured categories, codes and demographic bands; clinical notes are free text.
    domains = {"Cardiology", "Genomics", "Endocrinology", "Pulmonology", "Neurology", "Oncology", "Radiology", "Laboratory"}
    result = []
    for row in record_mgr.get_records_for_research(user):
        age = str(row["clinical_data"].get("age_group", ""))
        code = re.search(r"\bICD-10:\s*([A-Z][0-9][A-Z0-9](?:\.[A-Z0-9]{1,4})?)\b", row["diagnosis"])
        result.append(s.Cohort(subject_pseudonym=row["subject_pseudonym"], encounter_year=row["encounter_year"],
            record_type=row["record_type"] if row["record_type"] in domains else "Other",
            diagnosis_code=code.group(1) if code else None,
            age_group=age if re.fullmatch(r"(?:[0-8]?0-[0-8]?9|90\+)", age) else None))
    return result


@router.get("/research/dataset", response_model=list[s.Cohort], tags=["Research"])
def dataset(user=permit("view_anonymized_records")):
    return cohorts(user)


@router.get("/research/export", response_model=list[s.Cohort], tags=["Research"])
def export(response: Response, user=permit("export_anonymized_dataset")):
    response.headers["Content-Disposition"] = 'attachment; filename="securecare-cohort.json"'
    return cohorts(user)


@router.get("/research/analytics", response_model=dict[str, int], tags=["Research"])
def analytics(user=permit("view_research_analytics")):
    return Counter(row.record_type for row in cohorts(user))


@router.get("/threats", response_model=list[s.Alert], tags=["Security operations"])
def threats(limit: int = Query(50, ge=1, le=200), user=permit("view_threat_detection")):
    return anomaly_detector.get_alerts(limit)


@router.post("/threats/simulate", response_model=s.Simulation, dependencies=writes, tags=["Security operations"])
def simulate(body: s.Scenario, user=permit("trigger_threat_simulation")):
    return anomaly_detector.simulate_threat(body.scenario, user["username"])


@router.post("/threats/{alert_id}/resolve", response_model=s.Status, dependencies=writes, tags=["Security operations"])
def resolve(alert_id: s.Name, user=permit("resolve_security_alerts")):
    return changed(anomaly_detector.update_alert_status(alert_id, "RESOLVED"))


@router.get("/audit", response_model=list[s.AuditEntry], tags=["Audit"])
def audit(limit: int = Query(50, ge=1, le=200), user=permit("view_access_history", "view_system_audit_ledger")):
    if user["role"] != ROLE_PATIENT:
        return audit_ledger.get_ledger(limit)
    with closing(get_db_connection()) as db:
        return [dict(r) for r in db.execute("""
            SELECT a.* FROM audit_ledger a WHERE a.user_id=? OR
            (a.resource_type='RECORD' AND EXISTS (
                SELECT 1 FROM records r WHERE r.record_id=a.resource_id AND r.patient_id=?))
            OR (a.resource_type='ACCESS_REQUEST' AND EXISTS (
                SELECT 1 FROM access_requests ar WHERE ar.request_id=a.resource_id AND ar.patient_id=?))
            ORDER BY a.block_index DESC LIMIT ?
        """, (user["username"], user["username"], user["username"], limit))]


@router.get("/audit/integrity", response_model=s.Integrity, tags=["Audit"])
def integrity(user=permit("verify_ledger_integrity")):
    valid, index, message = audit_ledger.verify_integrity()
    return dict(valid=valid, block_count_or_failure_index=index, message=message)


@router.post("/audit/simulate/{block}", response_model=s.TamperResult, dependencies=writes, tags=["Audit"])
def simulate_tamper(block: int = Path(ge=0, le=2147483647), user=permit("tamper_ledger_simulation")):
    result = audit_ledger.simulate_tampering_on_disposable_copy(block)
    if not result["success"]:
        raise HTTPException(404, "Block unavailable")
    return result


@router.get("/cloud/nodes", response_model=list[s.Node], tags=["Infrastructure"])
def nodes(user=permit("view_cloud_nodes", "view_provider_patients")):
    return cloud_adapter.get_nodes_status()


@router.patch("/cloud/nodes/{provider}", response_model=s.Status, dependencies=writes, tags=["Infrastructure"])
def node(provider: s.Cloud, body: s.NodeState, user=permit("simulate_cloud_failover")):
    return changed(cloud_adapter.set_node_status(provider, body.status))


@router.get("/compliance", response_model=s.Compliance, tags=["Security operations"])
def compliance(user=permit("view_compliance_reports")):
    return compliance_monitor.evaluate_live_compliance()


@router.get("/users", response_model=list[s.DirectoryEntry], tags=["Administration"])
def directory(user=permit("view_all_users")):
    with closing(get_db_connection()) as db:
        return [dict(r) for r in db.execute("SELECT username, role, full_name, email, mfa_enabled, is_active FROM users")]
