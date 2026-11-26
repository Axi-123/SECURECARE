# SecureCare Architecture & Core Framework Specification

## 1. Executive Summary

**SecureCare** is a modular, zero-trust multicloud healthcare cybersecurity framework designed to facilitate secure electronic protected health information (ePHI) exchange, dynamic patient-controlled consent, blockchain-inspired tamper-evident auditing, and AI-driven real-time threat intelligence.

The architecture strictly decouples security, cryptographic operations, access control, and storage logic into an independent Python package (`securecare_core`), enabling complete headless reusability across web microservices, mobile backends, and command-line automation.

---

## 2. Architectural Blueprint

```mermaid
flowchart TD
    subgraph Client_Layer ["Client & Access Layer"]
        User(["Principal (Patient / Provider / Researcher / Admin)"])
        MFA["PyOTP TOTP Authenticator (RFC 6238)"]
        UI["Streamlit Cybersecurity Dashboard (app.py)"]
    end

    subgraph Core_Engine ["securecare_core Framework"]
        AuthModule["auth.py: PBKDF2-HMAC-SHA256 + TOTP"]
        RBACModule{"rbac.py: Zero-Trust Deny-by-Default Engine"}
        ConsentModule["consent.py: Dynamic Consent & Access Requests"]
        CryptoModule["crypto.py: AES-256-GCM Envelope Encryption & HIPAA De-ID"]
        RecordModule["records.py: EHR Ingestion & Authorized Retrieval"]
        AIModule["anomaly_detector.py: Isolation Forest AI Sentinel"]
        LedgerModule["audit.py: SHA-256 Hash-Linked Audit Chain"]
        ComplianceModule["compliance.py: HIPAA & GDPR Continuous Monitor"]
        CloudAdapter["cloud_storage.py: Multicloud Adapter & Failover"]
    end

    subgraph Multicloud_Storage ["Simulated Multicloud Storage"]
        AWS[("AWS S3 Simulated Node")]
        Azure[("Azure Blob Simulated Node")]
        GCP[("Google Cloud Storage Simulated Node")]
    end

    subgraph Persistence ["Relational & Ledger Store"]
        SQLite[("SQLite: Relational Indexes & Hash Blocks")]
    end

    User -->|Credentials + TOTP| UI
    UI --> AuthModule
    AuthModule --> SQLite
    UI --> RBACModule
    RBACModule -->|Check Directives| ConsentModule
    RBACModule -->|Authorized| RecordModule
    RecordModule --> CryptoModule
    CryptoModule --> CloudAdapter
    CloudAdapter --> AWS
    CloudAdapter --> Azure
    CloudAdapter --> GCP
    UI -.->|Session Telemetry| AIModule
    AIModule -->|Alerts| SQLite
    RecordModule --> LedgerModule
    ConsentModule --> LedgerModule
    AuthModule --> LedgerModule
    LedgerModule --> SQLite
    ComplianceModule --> SQLite
```

---

## 3. Reusable Module Interfaces

### 3.1 `securecare_core.auth` — Identity & Multi-Factor Authentication
- **`AuthManager.hash_password(password: str, salt: Optional[str] = None) -> Tuple[str, str]`**: Salts and hashes passwords with PBKDF2-HMAC-SHA256 across 100,000 iterations.
- **`AuthManager.verify_password(password: str, stored_hash: str, salt: str) -> bool`**: Constant-time verification using `secrets.compare_digest`.
- **`AuthManager.generate_totp_secret() -> str`**: Generates a standard RFC 6238 Base32 secret.
- **`AuthManager.verify_totp(secret: str, code: str) -> bool`**: Validates a 6-digit TOTP token within a ±30s drift window.
- **`AuthManager.authenticate_full(username, password, totp_code, db_path) -> Tuple[bool, Optional[Dict], str]`**: Atomic 2-factor authentication pipeline.

### 3.2 `securecare_core.rbac` — Zero-Trust Authorization Engine
- **`AccessController.is_action_allowed_for_role(role: str, action: str) -> bool`**: Deny-by-default role permission evaluation.
- **`AccessController.evaluate_access(user: Dict, action: str, resource: Optional[Dict], context: Optional[Dict]) -> Tuple[bool, str]`**: Comprehensive Attribute-Based Access Control (ABAC) evaluating ownership, active consent, approved emergency requests, and role boundaries.
- **`AccessController.enforce(...)`**: Raises `AccessControlError` immediately upon policy breach.

### 3.3 `securecare_core.crypto` — AES-256-GCM Envelope Encryption & HIPAA De-Identification
- **`CryptoManager.encrypt_envelope(plaintext: Any) -> Dict[str, str]`**:
  1. Generates an ephemeral 256-bit Data Encryption Key (DEK).
  2. Encrypts payload with DEK using AES-256-GCM (12-byte IV + 16-byte authentication tag).
  3. Encrypts DEK using the 256-bit Master Key Encryption Key (KEK).
  4. Packages ciphertext, IV, tag, and encrypted DEK in Base64.
- **`CryptoManager.decrypt_envelope(encrypted_payload_b64, iv_b64, auth_tag_b64, encrypted_dek_b64) -> Dict | str`**:
  Decrypts DEK via KEK, then decrypts and validates payload integrity via authentication tag.
- **`CryptoManager.anonymize_for_research(record_dict: Dict) -> Dict`**:
  Applies **HIPAA Safe Harbor** standards: removes 18 direct identifiers (names, SSNs, MRNs, dates, locations) and aggregates ages into 10-year decade cohorts.

### 3.4 `securecare_core.consent` — Dynamic Consent & Access Requests
- **`ConsentManager.grant_consent(patient_id, provider_id, record_type, expires_days)`**: Emits time-bounded, category-specific patient consent directives.
- **`ConsentManager.revoke_consent(consent_id, patient_id) -> bool`**: Immediately revokes granted consent, halting any downstream provider access.
- **`ConsentManager.has_active_consent(patient_id, provider_id, record_type) -> bool`**: Real-time consent evaluation.
- **`ConsentManager.submit_access_request(requester_id, patient_id, record_id, purpose) -> Dict`**: Submits dynamic out-of-band clinical access requests.
- **`ConsentManager.review_access_request(request_id, patient_id, approved, decision_note) -> bool`**: Patient approval/denial workflow.

### 3.5 `securecare_core.records` — Healthcare Record Management
- **`RecordManager.create_record(user, patient_id, patient_name, title, record_type, diagnosis, clinical_data, primary_cloud)`**: Zero-trust authorized record ingestion with envelope encryption and multicloud replication.
- **`RecordManager.get_record_by_id(user, record_id) -> Dict`**: Fetches, validates zero-trust authorization, fails over if necessary, and decrypts payload.
- **`RecordManager.get_records_for_patient(user, patient_id) -> List[Dict]`**: Retrieves records owned by patient.
- **`RecordManager.get_records_for_provider(user) -> List[Dict]`**: Retrieves records authored by provider, covered by active consent, or approved via access request.
- **`RecordManager.get_records_for_research(user) -> List[Dict]`**: Retrieves de-identified research cohort.

### 3.6 `securecare_core.anomaly_detector` — Scikit-Learn AI Threat Sentinel
- **`AnomalyDetector.train_baseline_model()`**: Fits `sklearn.ensemble.IsolationForest` on benign healthcare access telemetry.
- **`AnomalyDetector.evaluate_telemetry(features: Dict) -> Dict`**: Evaluates 7-dimensional behavioral vectors (request rate, hour, failed logins, downloads, records enumerated, IP risk). Computes continuous 0–100 risk score and explainable attribution reasons.
- **`AnomalyDetector.simulate_threat(scenario: str, user_id: str)`**: Simulates attacks (credential stuffing, bulk exfiltration, off-hours access) and raises alerts.

### 3.7 `securecare_core.audit` — Blockchain-Inspired Hash-Linked Ledger
- **`AuditLedger.log_event(user_id, user_role, action, resource_type, resource_id, outcome, details, ip_address)`**: Appends a cryptographically linked SHA-256 block:
  $$\text{Hash}_n = \text{SHA256}(\text{Index}_n \mathbin{\Vert} \text{Timestamp} \mathbin{\Vert} \text{User} \mathbin{\Vert} \text{Action} \mathbin{\Vert} \text{Outcome} \mathbin{\Vert} \text{Details} \mathbin{\Vert} \text{Hash}_{n-1})$$
- **`AuditLedger.verify_integrity(db_path) -> Tuple[bool, int, Optional[str]]`**: Sequentially recalculates all hashes and verifies linkage.
- **`AuditLedger.simulate_tampering_on_disposable_copy(target_block_index) -> Dict`**: Alters a block in an isolated temporary clone to demonstrate tamper detection without affecting the operational database.

### 3.8 `securecare_core.cloud_storage` — Multicloud Storage & Disaster Failover
- **`CloudStorageAdapter.store_multicloud(record_id, encrypted_package, primary_cloud)`**: Writes encrypted payloads across simulated AWS S3, Azure Blob, and Google Cloud Storage nodes.
- **`CloudStorageAdapter.retrieve_with_failover(record_id, primary_cloud) -> Tuple[Dict, str, bool]`**: Reads from primary cloud; if the primary node is marked `OFFLINE`, fails over immediately to a healthy secondary cloud without data loss.
- **`CloudStorageAdapter.set_node_status(provider_name, new_status)`**: Injects outages (`ONLINE`, `DEGRADED`, `OFFLINE`).

### 3.9 `securecare_core.compliance` — Regulatory Audit & Posture Evaluation
- **`ComplianceMonitor.evaluate_live_compliance() -> Dict`**: Computes an automated compliance score (0–100%) against **HIPAA §164.312** (Access Control, Audit, Integrity, Encryption) and **GDPR** (Articles 5, 6, 7, 17, 32, 89).

---

## 4. End-to-End Cryptographic Sequence

```mermaid
sequenceDiagram
    autonumber
    participant Client as Application / User
    participant Auth as Auth Manager
    participant RBAC as Zero-Trust Policy
    participant Crypto as Crypto Manager
    participant Cloud as Multicloud Adapters
    participant Ledger as SHA-256 Audit Ledger

    Client->>Auth: Login (Username, Password, TOTP)
    Auth-->>Client: Session Context (Authenticated Role)
    Client->>RBAC: Request EHR Record (REC-ID)
    RBAC->>RBAC: Evaluate Role, Consent & Request Status
    alt Authorization Granted
        RBAC->>Cloud: Fetch Encrypted Package (Failover if Offline)
        Cloud-->>Crypto: Ciphertext + Auth Tag + Wrapped DEK
        Crypto->>Crypto: Decrypt DEK with KEK; Decrypt Payload with DEK
        Crypto-->>Client: Plaintext Clinical EHR
        Crypto->>Ledger: Log Event: READ_RECORD (Outcome: SUCCESS)
    else Authorization Denied
        RBAC->>Ledger: Log Event: ATTEMPT_UNAUTHORIZED_READ (Outcome: DENIED)
        RBAC-->>Client: AccessControlError Raised
    end
```
