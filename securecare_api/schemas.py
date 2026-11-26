from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field, JsonValue, SecretStr

Name = Annotated[str, Field(min_length=1, max_length=128)]
Text = Annotated[str, Field(min_length=1, max_length=2048)]
Cloud = Literal["AWS S3", "Azure Blob", "Google Cloud Storage"]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Login(Input):
    username: Name
    password: Annotated[SecretStr, Field(min_length=1, max_length=1024)]


class MFA(Input):
    code: Annotated[str, Field(pattern=r"^[0-9]{6}$")]


class Status(BaseModel):
    status: str


class Error(BaseModel):
    error: str


class Person(BaseModel):
    username: str
    full_name: str
    role: str


class DirectoryEntry(Person):
    email: str
    mfa_enabled: bool
    is_active: bool


class Intake(Input):
    patient_id: Name
    patient_name: Name
    title: Text
    record_type: Name
    diagnosis: Text
    clinical_data: dict[str, JsonValue]
    primary_cloud: Cloud = "AWS S3"


class RecordCreated(Status):
    record_id: str
    patient_id: str
    title: str
    primary_cloud: Cloud


class Record(BaseModel):
    record_id: str
    patient_id: str
    patient_name: str
    provider_id: str
    title: str
    diagnosis: str
    record_type: str
    created_at: str
    primary_cloud: str


class RecordDetail(Record):
    payload: dict[str, JsonValue]
    serving_cloud: str
    failed_over: bool


class Grant(Input):
    provider_id: Name
    record_type: Name = "ALL"
    expires_days: int = Field(default=90, ge=1, le=3650)


class Consent(Status):
    consent_id: str
    provider_id: str
    patient_id: str
    record_type: str
    expires_at: str | None


class AccessRequest(Input):
    patient_id: Name
    record_id: Name
    purpose: Text


class RequestEntry(Status):
    request_id: str
    requester_id: str
    patient_id: str
    record_id: str
    purpose: str
    decision_note: str | None = None


class Decision(Input):
    approved: bool
    decision_note: str = Field(default="", max_length=2048)


class Cohort(BaseModel):
    diagnosis_code: str | None
    subject_pseudonym: str
    record_type: str
    encounter_year: str
    age_group: str | None


class Node(Status):
    provider_name: str
    region: str
    latency_ms: float
    stored_objects: int
    health_score: int


class NodeState(Input):
    status: Literal["ONLINE", "OFFLINE", "DEGRADED"]


class Scenario(Input):
    scenario: Literal["failed_logins", "excessive_downloads", "unusual_access"]


class Alert(Status):
    alert_id: str
    severity: str
    threat_type: str
    risk_score: float
    source_ip: str | None = None
    timestamp: str | None = None
    user_id: str | None = None


class Evaluation(BaseModel):
    is_anomaly: bool
    risk_score: float
    severity: str
    risk_factors: list[str]


class Simulation(BaseModel):
    scenario: str
    evaluation: Evaluation
    alert: Alert


class AuditEntry(BaseModel):
    block_index: int
    timestamp: str
    user_id: str
    user_role: str
    action: str
    outcome: str
    block_hash: str
    prev_hash: str


class Integrity(BaseModel):
    valid: bool
    block_count_or_failure_index: int
    message: str


class TamperResult(BaseModel):
    tampered_block_index: int
    detected_by_chain: bool
    detection_message: str


class Compliance(Status):
    overall_score: float
    mfa_coverage_pct: float
    records_secured: int
    chain_intact: bool
    verified_blocks: int
    critical_alerts_open: int
    findings: list[str]
    hipaa_controls: list[dict[str, str]]
    gdpr_controls: list[dict[str, str]]

