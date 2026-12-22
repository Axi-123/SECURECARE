# Requirements Traceability Matrix (FR-01 to FR-18)

This document maps all Functional Requirements (**FR-01** through **FR-18**) to their concrete implementation modules in `securecare_core/`, interactive UI views in `app.py`, and automated unit test coverage in `tests/test_securecare.py`.

| Requirement ID | Requirement Description | Implementation Module | UI / Dashboard Location | Unit Test Mapping | Status |
|---|---|---|---|---|---|
| **FR-01** | User authentication with salted PBKDF2-HMAC-SHA256 password hashing (100,000 iterations). | `securecare_core/auth.py` (`AuthManager.hash_password`, `verify_password`) | Sidebar Login Form (`app.py`) | `tests/test_securecare.py::test_password_hashing_and_verification` | ✅ VERIFIED |
| **FR-02** | Time-based One-Time Password (TOTP) Multi-Factor Authentication (RFC 6238). | `securecare_core/auth.py` (`AuthManager.verify_totp`, `generate_totp_secret`) | Sidebar MFA Token Input & Quick-fill | `tests/test_securecare.py::test_totp_mfa_generation_and_validation` | ✅ VERIFIED |
| **FR-03** | Deny-by-default Zero Trust authorization engine blocking anonymous or unauthorized callers. | `securecare_core/rbac.py` (`AccessController.evaluate_access`, `enforce`) | Global Zero Trust policy middleware | `tests/test_securecare.py::test_zero_trust_deny_by_default` | ✅ VERIFIED |
| **FR-04** | Role-Based Access Control enforcing boundaries across Patient, Provider, Researcher, and Administrator. | `securecare_core/rbac.py` (`ROLE_CAPABILITIES`, separation of duties) | Role-specific views & navigation in `app.py` | `tests/test_securecare.py::test_patient_isolation`, `test_admin_separation_of_duties` | ✅ VERIFIED |
| **FR-05** | AES-256-GCM envelope encryption generating ephemeral 256-bit DEK wrapped in Master KEK. | `securecare_core/crypto.py` (`CryptoManager.encrypt_envelope`) | Provider Ingest Record Form (`app.py`) | `tests/test_securecare.py::test_aes_gcm_envelope_encryption` | ✅ VERIFIED |
| **FR-06** | Cryptographic integrity verification via AES-GCM 16-byte authentication tag rejection. | `securecare_core/crypto.py` (`CryptoManager.decrypt_envelope`) | Record Decryption Viewer (`app.py`) | `tests/test_securecare.py::test_tampered_ciphertext_fails_auth_tag` | ✅ VERIFIED |
| **FR-07** | Fine-grained patient consent granting with category scoping and expiration windows. | `securecare_core/consent.py` (`ConsentManager.grant_consent`) | Patient "Consent Management" page (`app.py`) | `tests/test_securecare.py::test_consent_lifecycle` | ✅ VERIFIED |
| **FR-08** | Instant patient consent revocation halting provider access downstream in real time. | `securecare_core/consent.py` (`ConsentManager.revoke_consent`) | Patient "Revoke Directive" button (`app.py`) | `tests/test_securecare.py::test_consent_lifecycle` | ✅ VERIFIED |
| **FR-09** | Out-of-band clinical access request lifecycle (submit, review, approve, deny). | `securecare_core/consent.py` (`ConsentManager.submit_access_request`, `review_access_request`) | Provider "Request Access" & Patient "Review Requests" (`app.py`) | `tests/test_securecare.py::test_access_request_workflow` | ✅ VERIFIED |
| **FR-10** | Research pseudonymization, field suppression and age/date generalization. | `securecare_core/crypto.py` (`CryptoManager.anonymize_for_research`) | Researcher "HIPAA De-Identified Cohorts" (`app.py`) | `tests/test_securecare.py::test_hipaa_safe_harbor_anonymization` | ✅ VERIFIED |
| **FR-11** | End-to-end encrypted clinical record ingestion and multicloud replication. | `securecare_core/records.py` (`RecordManager.create_record`) | Provider "Ingest Encrypted Record" (`app.py`) | `tests/test_securecare.py::test_multicloud_failover` | ✅ VERIFIED |
| **FR-12** | Simulated multicloud storage adapters (AWS, Azure, GCP) with simulated replica failover. | `securecare_core/cloud_storage.py` (`CloudStorageAdapter.retrieve_with_failover`) | Administrator "Multicloud Infrastructure" (`app.py`) | `tests/test_securecare.py::test_multicloud_failover` | ✅ VERIFIED |
| **FR-13** | Scikit-Learn Isolation Forest machine learning model training on baseline healthcare telemetry. | `securecare_core/anomaly_detector.py` (`AnomalyDetector.train_baseline_model`) | Initialized upon core startup & Admin Sentinel | `tests/test_securecare.py::test_isolation_forest_anomaly_detection` | ✅ VERIFIED |
| **FR-14** | Real-time anomaly detection and normalized 0–100 explainable risk scoring. | `securecare_core/anomaly_detector.py` (`AnomalyDetector.evaluate_telemetry`) | Admin "AI Threat Detection & Sentinel" (`app.py`) | `tests/test_securecare.py::test_isolation_forest_anomaly_detection` | ✅ VERIFIED |
| **FR-15** | Interactive attack simulation (credential stuffing, bulk exfiltration, off-hours access). | `securecare_core/anomaly_detector.py` (`AnomalyDetector.simulate_threat`) | Admin "Demonstration Threat Simulator" (`app.py`) | `tests/test_securecare.py::test_isolation_forest_anomaly_detection` | ✅ VERIFIED |
| **FR-16** | Blockchain-inspired SHA-256 hash-linked immutable audit ledger logging all security events. | `securecare_core/audit.py` (`AuditLedger.log_event`) | Admin & Patient "Audit Ledger" views (`app.py`) | `tests/test_securecare.py::test_audit_ledger_chain_and_tamper_detection` | ✅ VERIFIED |
| **FR-17** | Cryptographic audit chain verification and disposable-copy tamper detection demonstration. | `securecare_core/audit.py` (`AuditLedger.verify_integrity`, `simulate_tampering_on_disposable_copy`) | Admin "Audit Ledger & Tamper Proof" (`app.py`) | `tests/test_securecare.py::test_audit_ledger_chain_and_tamper_detection` | ✅ VERIFIED |
| **FR-18** | Continuous regulatory compliance assessment against HIPAA Security Rule §164.312 and GDPR. | `securecare_core/compliance.py` (`ComplianceMonitor.evaluate_live_compliance`) | Admin "Admin Overview & Compliance" (`app.py`) | Validated via `ComplianceMonitor` live checks | ✅ VERIFIED |

## Phase 2 API coverage

All business routes use the `/api/v1` prefix. Swagger UI is at `/docs` and the machine-readable contract is at `/openapi.json`. Public readiness is at `/health`. The following mappings supplement the original Streamlit matrix.

| Requirements | HTTP workflows | Live HTTPS integration tests in tests/test_api.py |
| --- | --- | --- |
| FR-01 to FR-04 | Password challenge, MFA, session identity and logout. Secure, HttpOnly, same-site cookies, server-enforced roles and resource scope. | test_sessions_and_contract, test_account_state_and_login_limits, test_clinical_authorization, test_research_and_operations |
| FR-05 to FR-06, FR-11 to FR-12 | Encrypted intake, authorized list/detail and replica failover. Provider monitoring and administrator node controls. | test_clinical_authorization, test_research_and_operations; existing crypto tests exercise integrity rejection |
| FR-07 to FR-09 | Provider directory, scoped grants, immediate revocation, record-bound requests and owner decisions. | test_clinical_authorization |
| FR-10 | Research cohort, domain counts and downloadable JSON. The API releases pseudonyms, encounter year, age band, recognized domain and extracted diagnosis code. | test_research_and_operations |
| FR-13 to FR-15 | Synthetic threat simulations, risk evaluation, incident listing and resolution. | test_research_and_operations and existing detector test |
| FR-16 to FR-18 | Patient-scoped and administrator ledger views, chain verification, isolated tamper simulation and operational compliance indicators. | test_clinical_authorization, test_research_and_operations |

## Phase 3 web interface

| Workflow | React routes | API coverage |
| --- | --- | --- |
| Public product and framework | /, /features, /architecture, /documentation, /about | Interactive architecture layers and local API documentation |
| Identity | /signin, /mfa | Password challenge, TOTP, current identity and logout |
| Patient | /app/patient/{overview,records,consent,requests,audit} | Authorized records and detail, provider directory, scoped consent and revocation, request decisions and audit history |
| Provider | /app/provider/{overview,patients,records,intake,requests,sharing,cloud} | Search authorized patients, ingest encrypted records, request access and monitor storage. Shared record links require the recipient's own session and existing read permission. |
| Researcher | /app/researcher/{overview,datasets,analytics,exports} | De-identified cohort, domain counts and authorized JSON download |
| Administrator | /app/administrator/{overview,threats,audit,cloud,users,compliance} | Risk simulations and resolution, integrity verification, disposable-copy tamper checks, simulated node status, directory and compliance observations |

Local startup uses Start-SecureCare.ps1. The built React client and FastAPI share a loopback HTTPS origin. Browser smoke coverage is defined in frontend/smoke.cjs and launched by scripts/browser_smoke.py against a disposable synthetic database and ephemeral accounts. Browser validation requires a successful frontend build, Microsoft Edge and Playwright for Node (or SECURECARE_PLAYWRIGHT pointing to its installed module).

Phase 3 verification passed with the installed lockfile: TypeScript, Vite production build, 17 backend tests and live Edge smoke tests covering public navigation, architecture selection, MFA and logout for all four roles, portal routes and the clinical record dialog. Rendered portal overviews and desktop, tablet and mobile home layouts were inspected.

## Phase 4 product verification

| Area | Implemented behavior | Verified result |
| --- | --- | --- |
| Patient and provider | Chronological health history, grouped findings and care plans, consent expiry and revocation, patient profiles and new encounters | Edge opened a timeline record, granted and revoked consent, created an encounter from its profile and reopened it using a protected shared link. |
| Research | Specialty, age band and year filters, encounter and subject statistics, selectable chart grouping, fresh authorization for filtered export | Edge selected a specialty, changed grouping and verified downloaded records against the selected specialty. |
| Security operations | Alert severity distribution, filterable incident timeline, audit integrity and selectable simulated storage nodes | Edge exercised severity filtering and changed a simulated node state. Backend tests verified chain integrity, isolated tamper detection and replica failover. |
| Control evidence | Existing compliance API reports MFA enrollment, envelope field coverage, audit checks, consent counts and security events. Unmeasured controls are identified. | An isolated API test removed envelope metadata and confirmed the report changed to REVIEW. |
| Local trust and compatibility | Optional Windows current-user development trust, fingerprint checks and removal instructions | Strict TLS accepted both loopback names and rejected an unrelated name. All four Streamlit dashboards rendered using temporary synthetic data. |

TypeScript, the production build, all 17 pytest tests and the four-role HTTPS browser suite passed. Mobile navigation and horizontal overflow checks passed in each role. No new API endpoints were required.

The session checkpoint includes the frontend lockfile, local launcher, browser smoke suite and control-evidence checks. Repository exclusions cover runtime data, sensitive extracts, credentials, certificate material and dependency directories.

## Hosted demonstration

Application revision `fa2ab16` · [Live service](https://securecare-production.up.railway.app/) · [Narrated walkthrough](https://axi-123.github.io/SECURECARE/demo/)

| Check | Evidence and boundary |
| --- | --- |
| Python and API | 18 tests passed, including the lab pilot test in [test_api.py](tests/test_api.py). Isolated synthetic accounts cover two doctors, consent withdrawal, approval expiry, field-level minimum groups and linked correction notices. |
| Web build | TypeScript and Vite production build passed. |
| Browser interactions | [Edge smoke suite](scripts/browser_smoke.py) passed against disposable data. Exercises consent changes, encounter creation, sharing, research filtering and admin workflows. |
| Hosted read-only checks | HTTPS health returned ok. Separate Edge contexts completed password and TOTP login, dashboard navigation, Lab pilot and logout. Patient 6 pages, provider 8, researcher 5 and administrator 7. Session checks returned 401 after logout. |
| Study release policy | [Policy and provenance](securecare_core/provenance.py) and [role endpoints](securecare_api/pilot.py) enforce eligibility and link versions to packages. Notifications cannot delete prior downloads. |
| Boundaries | The video uses captured synthetic screens and synthesized narration. Live checks did not mutate clinical data. These checks are neither a penetration test nor evidence of legal certification. |
